"""Row 70: a write's controller hold keeps its own transaction alive through a long send.

The hold's transaction holds the controller's lock (and the read-only switch's) from the
write's check to the end of its send. Nothing ran on it meanwhile, and PgBouncer ends a
client idle in a transaction after five minutes (``idle_transaction_timeout``): the locks
went with it, and a save of the controller's address could commit while the rest of a
long send went out. No database: the connection below counts its queries and refuses two
at once, as asyncpg does.
"""

from __future__ import annotations

import asyncio
from uuid import uuid4

import pytest

from app.core import controller_reach, transaction_keepalive
from app.core.controller_reach import ReachHold


class _Connection:
    def __init__(self, *, fail: bool = False) -> None:
        self.queries = 0
        self.busy = False
        self.overlaps = 0
        self.fail = fail
        self.rolled_back = False
        self.closed = False

    async def execute(self, _statement):
        if self.busy:
            self.overlaps += 1
            raise RuntimeError("another operation is in progress")
        self.busy = True
        try:
            await asyncio.sleep(0.004)
            if self.fail:
                raise ConnectionError("the pooler ended the client")
            self.queries += 1
        finally:
            self.busy = False

    async def rollback(self) -> None:
        self.rolled_back = True

    async def close(self) -> None:
        self.closed = True


@pytest.fixture
def quick(monkeypatch):
    monkeypatch.setattr(transaction_keepalive, "KEEPALIVE_SECONDS", 0.02)


async def test_a_hold_is_kept_alive_until_it_is_released(quick) -> None:
    connection = _Connection()
    hold = ReachHold(connection, uuid4())

    await asyncio.sleep(0.15)
    assert connection.queries >= 3, "nothing ran on the hold's transaction while it was held"

    await hold.release()
    pinged = connection.queries
    await asyncio.sleep(0.08)

    assert connection.queries == pinged, "the hold was still pinged after its release"
    assert connection.rolled_back and connection.closed


async def test_a_switch_only_hold_is_kept_alive_too(quick) -> None:
    connection = _Connection()
    hold = ReachHold(connection, None)

    await asyncio.sleep(0.1)
    await hold.release()

    assert connection.queries >= 2


async def test_its_beat_and_a_keep_alive_block_take_turns(quick) -> None:
    connection = _Connection()
    hold = ReachHold(connection, uuid4())
    try:
        async with transaction_keepalive.keep_alive(every=0.01):
            await asyncio.sleep(0.2)
    finally:
        await hold.release()

    assert connection.overlaps == 0
    assert connection.queries >= 8


async def test_a_ping_that_fails_stops_the_beat_and_the_release_still_ends_it(quick) -> None:
    connection = _Connection(fail=True)
    hold = ReachHold(connection, uuid4())

    await asyncio.sleep(0.1)
    await hold.release()

    assert connection.queries == 0
    assert connection.closed


async def test_a_hold_never_released_is_not_kept_alive_for_good(quick, monkeypatch) -> None:
    monkeypatch.setattr(controller_reach, "_HOLD_KEEPALIVE_LIMIT", 0.05, raising=False)
    connection = _Connection()
    hold = ReachHold(connection, uuid4())

    await asyncio.sleep(0.2)
    pinged = connection.queries
    await asyncio.sleep(0.08)

    assert 1 <= pinged <= 3
    assert connection.queries == pinged
    await hold.release()


def test_a_hold_made_outside_a_loop_starts_no_beat() -> None:
    hold = ReachHold(_Connection(), uuid4())

    assert getattr(hold, "_beat", None) is None
    # A plain test shares its context with the ones after it: they would find this hold.
    hold.untrack_here()
