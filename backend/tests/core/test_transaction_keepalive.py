# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A write's transactions are kept alive through a long transfer (release gate 20, G20-1).

The behaviour against Postgres (the transaction's idle time stays short while an ISO is
sent) is in ``tests/services/test_hypervisor_storage_operations.py``.
"""

from __future__ import annotations

import asyncio

from app.core import transaction_keepalive as keepalive


class _Connection:
    """A connection that counts its queries; a slow one takes ``delay`` per query."""

    def __init__(self, delay: float = 0.0, fails: bool = False) -> None:
        self.queries = 0
        self.running = 0
        self.delay = delay
        self.fails = fails

    async def execute(self, _statement):
        if self.fails:
            raise ConnectionError("server closed the connection")
        self.running += 1
        try:
            await asyncio.sleep(self.delay)
        finally:
            self.running -= 1
        self.queries += 1


async def test_each_target_is_pinged_while_the_block_runs_and_not_after():
    connection = _Connection()
    async with keepalive.keep_alive(connection, every=0.02):
        await asyncio.sleep(0.15)
    pinged = connection.queries
    await asyncio.sleep(0.1)

    assert pinged >= 3
    assert connection.queries == pinged


async def test_leaving_waits_for_a_ping_under_way():
    """A session runs one query at a time: the caller gets it back only when it is free."""
    connection = _Connection(delay=0.1)
    async with keepalive.keep_alive(connection, every=0.01):
        await asyncio.sleep(0.03)
        assert connection.running == 1

    assert connection.running == 0


async def test_a_failed_ping_never_breaks_the_write_and_others_go_on():
    broken, working = _Connection(fails=True), _Connection()
    async with keepalive.keep_alive(broken, working, every=0.02):
        await asyncio.sleep(0.12)

    assert working.queries >= 3


async def test_a_held_connection_is_pinged_until_it_is_released():
    hold = _Connection()
    keepalive.track(hold)
    try:
        async with keepalive.keep_alive(every=0.02):
            await asyncio.sleep(0.1)
    finally:
        keepalive.untrack(hold)
    pinged = hold.queries
    async with keepalive.keep_alive(every=0.02):
        await asyncio.sleep(0.1)

    assert pinged >= 2
    assert hold.queries == pinged


async def test_a_cancelled_write_leaves_no_ping_running():
    connection = _Connection(delay=0.05)

    async def write():
        async with keepalive.keep_alive(connection, every=0.01):
            await asyncio.sleep(10)

    task = asyncio.create_task(write())
    await asyncio.sleep(0.03)
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass

    assert connection.running == 0


async def test_a_tracked_turn_is_prolonged_while_the_block_runs(monkeypatch):
    prolonged: list[float] = []
    monkeypatch.setattr(
        "app.core.device_slot.prolong", lambda _lease, seconds: prolonged.append(seconds)
    )
    turn = object()
    keepalive.track_turn(turn)
    try:
        async with keepalive.keep_alive(every=0.02):
            await asyncio.sleep(0.1)
    finally:
        keepalive.untrack_turn(turn)
    count = len(prolonged)
    async with keepalive.keep_alive(every=0.02):
        await asyncio.sleep(0.06)

    assert count >= 3
    assert all(abs(seconds - 3 * 0.02) < 1e-9 for seconds in prolonged[:count])
    assert len(prolonged) == count


async def test_a_writes_session_is_kept_and_holds_taken_or_let_go_meanwhile_stay_so():
    """E208: a guarded load waits inside its request's transaction, which nobody kept. On
    leaving only that one is taken out again: a hold let go meanwhile does not come back
    (it would be pinged closed), one taken meanwhile stays, and so does the same session
    for a block around this one."""
    session, before, taken = _Connection(), _Connection(), _Connection()

    async def write() -> tuple[object, ...]:
        keepalive.track(before)
        with keepalive.kept_with(session):
            with keepalive.kept_with(session):
                keepalive.untrack(before)
                keepalive.track(taken)
            async with keepalive.keep_alive(every=0.02):
                await asyncio.sleep(0.1)
        return keepalive._HELD.get()

    # A task of its own: what it tracks ends with its context.
    left = await asyncio.create_task(write())

    assert left == (taken,)
    assert session.queries >= 2 and taken.queries >= 2
    assert before.queries == 0
