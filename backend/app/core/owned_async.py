# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Keep admitted operations owned until their established completion path ends.

This handles normal request cancellation, not process loss, global event-loop
shutdown, stuck kernel I/O, admission capacity or an operation deadline. Callers
must separately bound resources and provide recovery for interrupted processes.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Coroutine
from concurrent.futures import Future
from functools import wraps
from threading import Thread
from typing import Any, cast

import anyio

logger = logging.getLogger(__name__)

#: The operations of ``complete_before_stop`` under way, and when each must be over, on the
#: event loop's clock.
_until: dict[asyncio.Task[Any], float] = {}


def complete_before_cancellation[**P, R](
    function: Callable[P, Coroutine[Any, Any, R]],
) -> Callable[P, Coroutine[Any, Any, R]]:
    """Drain admitted work before propagating cancellation to its owner.

    AnyIO shields cancellation scopes; asyncio.shield protects the separately owned
    task from direct Task.cancel(). Repeated direct cancellation is remembered but
    does not detach the operation or let its database session close underneath it.
    The function's own return/exception/commit behavior is otherwise unchanged.
    """

    @wraps(function)
    async def owned(*args: P.args, **kwargs: P.kwargs) -> R:
        # Honor cancellation already pending before allocating a coroutine/task.
        await anyio.lowlevel.checkpoint()
        cancelled = None
        with anyio.CancelScope(shield=True):

            async def capture_outcome() -> tuple[R | None, Exception | None]:
                # A cancelled shield may log the child's later exception. Keep
                # ordinary failures in the owned result until this owner decides
                # whether to rethrow them or emit only a safe diagnostic.
                try:
                    return await function(*args, **kwargs), None
                except Exception as error:
                    return None, error

            operation = asyncio.create_task(capture_outcome())
            while not operation.done():
                try:
                    await asyncio.shield(operation)
                except asyncio.CancelledError as cancellation:
                    if operation.cancelled():
                        raise
                    cancelled = cancellation
            result, error = operation.result()
        # Work and its resource cleanup have drained before leaving the shield.
        # A scope cancellation can have remained pending throughout that drain;
        # it must win over either a normal result or a captured ordinary error.
        try:
            await anyio.lowlevel.checkpoint()
        except asyncio.CancelledError as pending:
            cancelled = cancelled or pending
        if cancelled is not None:
            if error is not None:
                logger.warning("Cancelled owned operation ended with %s", type(error).__name__)
            raise cancelled from None
        if error is not None:
            raise error
        return cast(R, result)

    return owned


def complete_before_stop[**P, R](
    function: Callable[P, Coroutine[Any, Any, R]],
) -> Callable[P, Coroutine[Any, Any, R]]:
    """``complete_before_cancellation``, for a write that must not end half way: a stop of
    FreeSDN waits for it as well (``admitted_work_done``).

    A stop cancels the requests that are left after their drain and does not wait for them:
    the teardown runs, and the process ends with whatever they were at (E587).
    """

    @wraps(function)
    async def noted(*args: P.args, **kwargs: P.kwargs) -> R:
        from app.core.controller_reach import REQUEST_SECONDS, request_time_left

        task = cast("asyncio.Task[Any]", asyncio.current_task())
        left = request_time_left()
        _until[task] = asyncio.get_running_loop().time() + (
            REQUEST_SECONDS if left is None else left
        )
        try:
            return await function(*args, **kwargs)
        finally:
            del _until[task]

    return complete_before_cancellation(noted)


async def answer_within[R](seconds: float, ask: Callable[[], Coroutine[Any, Any, R]]) -> R:
    """The answer of a question that may hang in the kernel, as on a dead NFS mount.

    ``ask`` gets a thread and an event loop of its own. After ``seconds`` (TimeoutError) both
    are left behind: nothing waits for them, not even the end of the process. So this is for a
    question, or for a change that may also be made later or not at all, and it may not use
    anything that belongs to this event loop.
    """
    answer: Future[R] = Future()
    answer.set_running_or_notify_cancel()  # so that a late answer finds it open

    def run() -> None:
        try:
            answer.set_result(asyncio.run(ask()))
        except BaseException as error:  # noqa: BLE001 - raised where it is waited for
            answer.set_exception(error)

    Thread(target=run, name="answer-within", daemon=True).start()
    return await asyncio.wait_for(asyncio.wrap_future(answer), seconds)


async def admitted_work_done() -> None:
    """Wait for the operations of ``complete_before_stop`` under way, each no longer than its
    request may take. With the requests' drain before it that ends inside gunicorn's graceful
    timeout: a request takes ``REQUEST_SECONDS`` at most, and none begins during a stop."""
    if _until:
        left = max(_until.values()) - asyncio.get_running_loop().time()
        await asyncio.wait(set(_until), timeout=max(0.0, left))
