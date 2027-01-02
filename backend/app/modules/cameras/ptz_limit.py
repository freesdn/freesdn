# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The server ends a PTZ move that nobody ended (E1860).

A Hikvision camera asked to move turns until it is told to stop. The page sends the stop
when the button is let go; a browser that crashed, a lost network, an API call or an
automation rule without a stop sent none, and the camera turned on. ONVIF cameras are
given a time limit with the move itself (``PT5S``) and need nothing from here.

Each move of such a camera gets a mark, kept in Valkey because the stop may arrive at
another API process. When the limit of a move is over, it is still the last move and no
stop ended it, the stop is sent. Without Valkey the marks of this process decide: one stop
too many is better than a camera that turns on. Therefore only what the camera took ends a
limit: a preset it refused does not, nor a stop that overtook its move (E1865).

Automation runs in the API too, so everything that moves a camera starts its limit here.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Awaitable
from typing import Any, cast
from uuid import UUID, uuid4

from app.adapters.apply_context import is_ptz_stop
from app.core.redis_client import get_async_redis

logger = logging.getLogger(__name__)

#: How long a camera moves without another command. Longer than a button is held as a
#: rule: the page sends one move for the whole press.
MOVE_LIMIT_SECONDS = 15.0
#: Pauses before a stop that failed is sent again.
STOP_AGAIN_AFTER = (1.0, 3.0)
#: How long the stop of the API waits for the stops it sends to cameras still moving.
SHUTDOWN_SECONDS = 5.0
#: A command does not wait longer than this for Valkey.
_VALKEY_SECONDS = 1.0
_KEY = "freesdn:ptz:marks:{}"

#: What makes a camera move and end by itself.
_ENDS_ITSELF = frozenset({"preset", "patrol"})

#: By camera, as in Valkey: the mark of its ``last`` move, of the last one it ``answered``,
#: and of the last one that a stop, a preset or a patrol ``ended``. ``only_here`` is the mark
#: of a move that Valkey does not have, and is not in Valkey itself.
_here: dict[UUID, dict[str, str]] = {}
#: The running limits, and what wakes each before its time.
_limits: dict[asyncio.Task[None], asyncio.Event] = {}


def _needs_limit(adapter: Any) -> bool:
    """Whether a camera reached with ``adapter`` moves until it is told to stop."""
    return getattr(type(adapter), "ptz_move_ends_itself", False) is not True


async def before_ptz_command(adapter: Any, camera_id: UUID, action: str) -> str | None:
    """Right before a command goes to the camera; :func:`after_ptz_command` takes what this
    gives. The limit of a move starts here, so a request that breaks off, or an answer that
    never comes, leaves no camera turning."""
    if not _needs_limit(adapter):
        return None
    if is_ptz_stop(action) or action in _ENDS_ITSELF:
        # The move this command ends; every later one keeps its limit. A stop leaves it to
        # one without an answer too: that may still be on its way, and reach the camera after
        # the stop. A preset and a patrol do not, or the limit would cut them short.
        marks = await _stored(camera_id) or _here.get(camera_id, {})
        ended = action in _ENDS_ITSELF or marks.get("last") == marks.get("answered")
        return marks.get("last") if ended else None
    mark = uuid4().hex
    wake = asyncio.Event()
    task = asyncio.get_running_loop().create_task(_end_move(camera_id, mark, wake))
    _limits[task] = wake
    task.add_done_callback(lambda done: _limits.pop(done, None))
    here = _here.setdefault(camera_id, {})
    here["only_here"] = mark
    if await _note(camera_id, last=mark) and here.get("only_here") == mark:
        del here["only_here"]
    return mark


async def after_ptz_command(camera_id: UUID, action: str, mark: str | None) -> None:
    """The camera took the command. Not for one it refused: the move before it goes on."""
    if mark is None:
        return
    if is_ptz_stop(action) or action in _ENDS_ITSELF:
        await _note(camera_id, ended=mark)
    else:
        await _note(camera_id, answered=mark)


async def _note(camera_id: UUID, **marks: str) -> bool:
    """Keep the marks here and in Valkey; whether Valkey took them."""
    _here.setdefault(camera_id, {}).update(marks)
    try:
        async with asyncio.timeout(_VALKEY_SECONDS):
            valkey = get_async_redis(decode_responses=True)
            try:
                key = _KEY.format(camera_id)
                await cast("Awaitable[int]", valkey.hset(key, mapping=marks))
                await valkey.expire(key, int(MOVE_LIMIT_SECONDS) + 60)
            finally:
                await valkey.aclose()
    except Exception:  # noqa: BLE001 - the command itself must go out
        logger.warning("PTZ of camera %s: Valkey did not take the command's mark", camera_id)
        return False
    return True


async def _stored(camera_id: UUID) -> dict[str, str]:
    """The marks in Valkey; empty when it does not answer."""
    try:
        async with asyncio.timeout(_VALKEY_SECONDS):
            valkey = get_async_redis(decode_responses=True)
            try:
                key = _KEY.format(camera_id)
                return await cast("Awaitable[dict[str, str]]", valkey.hgetall(key))
            finally:
                await valkey.aclose()
    except Exception:  # noqa: BLE001 - see the text of this module
        return {}


async def _still_moves(camera_id: UUID, mark: str) -> bool:
    """Whether nothing came after ``mark``'s move, here or at another API process."""
    here = _here.get(camera_id, {})
    # Valkey names an older move as the last one when it did not take this one.
    shared = {} if here.get("only_here") == mark else await _stored(camera_id)
    return all(
        marks.get("last", mark) == mark and marks.get("ended") != mark for marks in (here, shared)
    )


async def _end_move(camera_id: UUID, mark: str, wake: asyncio.Event) -> None:
    """Send the stop when ``mark``'s move is still the last command after the limit."""
    await _wait(MOVE_LIMIT_SECONDS, wake)
    for pause in (*STOP_AGAIN_AFTER, None):
        if not await _still_moves(camera_id, mark):
            return
        if await _send_stop(camera_id):
            logger.info("PTZ of camera %s: no stop came, the server stopped it", camera_id)
            return
        if pause is not None:
            await _wait(pause, wake)
    logger.warning("PTZ of camera %s: no stop came, and it did not take the server's", camera_id)


async def _wait(seconds: float, wake: asyncio.Event) -> None:
    """``seconds``, or not at all when the API stops."""
    with contextlib.suppress(TimeoutError):
        async with asyncio.timeout(seconds):
            await wake.wait()


async def _send_stop(camera_id: UUID) -> bool:
    from app.db import async_session_factory
    from app.modules.cameras.service import PTZService

    try:
        async with async_session_factory() as db:
            result = await PTZService(db).control_ptz(camera_id, "stop")
    except Exception as exc:  # noqa: BLE001 - tried again, then logged by the caller
        logger.warning("PTZ of camera %s: the stop failed (%s)", camera_id, type(exc).__name__)
        return False
    return bool(result.get("success"))


async def end_moves_now() -> None:
    """The API stops: no limit would come to its end, so the stops go out at once."""
    for wake in _limits.values():
        wake.set()
    if _limits:
        await asyncio.wait(set(_limits), timeout=SHUTDOWN_SECONDS)
