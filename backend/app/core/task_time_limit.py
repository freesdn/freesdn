"""The Celery worker's soft time limit: whether an exception is it, and how a step that
must not be cut short makes it wait."""

from __future__ import annotations

import asyncio
import os
import signal
import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

#: How long after such a step the limit comes: what the step did is recorded by then.
_THEN_SECONDS = 5.0


def _the_workers_limit() -> tuple[int, Any] | None:
    """The signal of a worker's soft time limit and what handles it. None outside a worker's
    task and its main thread: to the API's own server that signal says to open its logs
    again."""
    from celery import current_task

    number: int | None = getattr(signal, "SIGUSR1", None)
    if (
        number is None
        or not current_task
        or threading.current_thread() is not threading.main_thread()
    ):
        return None
    handler = signal.getsignal(number)
    return (number, handler) if callable(handler) else None


def in_a_workers_task() -> bool:
    """Whether a Celery task runs this, and not a request."""
    from celery import current_task

    return bool(current_task and getattr(current_task.request, "id", None))


@asynccontextmanager
async def soft_limit_waits() -> AsyncIterator[None]:
    """While the block runs, the worker's soft time limit waits, and comes shortly after it
    when the task still runs then. The worker sends it as a signal, whose handler raises
    wherever the task is: between a firewall's load and its put-back it left the firewall
    with rules that cut FreeSDN off. Nothing changes outside a worker's task."""
    limit = _the_workers_limit()
    if limit is None:
        yield
        return
    number, handler = limit
    came: list[int] = []
    signal.signal(number, lambda *_args: came.append(1))
    try:
        yield
    finally:
        signal.signal(number, handler)
        if came:
            loop = asyncio.get_running_loop()

            def _again() -> None:
                # The loop of a task that ended is closed: the limit is not the next one's.
                if not loop.is_closed():
                    os.kill(os.getpid(), number)

            timer = threading.Timer(_THEN_SECONDS, _again)
            timer.daemon = True
            timer.start()


def time_limit_in(exc: BaseException) -> bool:
    """Whether ``exc`` is, or was raised from, the worker's soft time limit: it ends the
    task, never taken for a failed step that the task goes on past
    (a read wraps what it caught, and the pass went on; G05-8, M8:
    handlers inside a notification delivery caught it too)."""
    from celery.exceptions import SoftTimeLimitExceeded

    seen: set[int] = set()
    found: BaseException | None = exc
    while found is not None and id(found) not in seen:
        if isinstance(found, SoftTimeLimitExceeded):
            return True
        seen.add(id(found))
        found = found.__cause__ or found.__context__
    return False
