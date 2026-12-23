# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Keep a write's transactions and device turn alive while it waits on a long transfer.

A staged write holds two transactions while it sends: the applying session's (its row
locks on the controller and site) and the controller hold's (``controller_reach``).
Neither runs a query while a large file goes to the device, and PgBouncer closes a
client that sits idle inside a transaction for five minutes
(``idle_transaction_timeout``; Postgres's own limit is ten). A Proxmox ISO can take
longer than that, so the apply lost its connection before it could record what the
device accepted (release gate 20, tracked High G20-1). ``keep_alive`` runs ``SELECT 1``
on each of them every ``KEEPALIVE_SECONDS`` while such a transfer runs. Everything
else keeps the rule: no network I/O inside a transaction.

The write's turn on its device (``device_slot.acquire_write_turn``) is renewed only to a
deadline fixed when it is taken, three minutes for a request, so another poll or write
could take the device midway through the same transfer. ``keep_alive`` moves that
deadline on at each beat; once the transfer ends, the turn lapses as before.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger(__name__)

#: Well inside PgBouncer's 300 s and Postgres's 600 s idle-in-transaction limits.
KEEPALIVE_SECONDS = 60.0

#: Connections whose transaction this task holds open until its write is done (the
#: controller hold); ``keep_alive`` keeps them alive too.
_HELD: ContextVar[tuple[Any, ...]] = ContextVar("held_transactions", default=())

#: The device turns (slot leases) this task's write holds; ``keep_alive`` prolongs them.
_TURNS: ContextVar[tuple[Any, ...]] = ContextVar("held_device_turns", default=())


def track(connection: Any) -> None:
    """Keep ``connection``'s transaction alive in this task's ``keep_alive`` blocks."""
    _HELD.set((*_HELD.get(), connection))


def untrack(connection: Any) -> None:
    _HELD.set(tuple(held for held in _HELD.get() if held is not connection))


@contextmanager
def kept_with(session: Any) -> Iterator[None]:
    """While the block runs, this task's ``keep_alive`` blocks keep ``session``'s open
    transaction too: a write waits for its device inside its request's and its ledger's,
    and neither is known to who waits."""
    _HELD.set((*_HELD.get(), session))
    try:
        yield
    finally:
        # Only what was added, once: a hold taken or let go meanwhile stays as it is, and
        # a block around this one may keep the same session.
        held = list(_HELD.get())
        for at in reversed(range(len(held))):
            if held[at] is session:
                del held[at]
                break
        _HELD.set(tuple(held))


def track_turn(lease: Any) -> None:
    """Keep ``lease`` (a device turn) for as long as this task's ``keep_alive`` blocks run."""
    _TURNS.set((*_TURNS.get(), lease))


def untrack_turn(lease: Any) -> None:
    _TURNS.set(tuple(held for held in _TURNS.get() if held is not lease))


def _prolong(turns: list[Any], seconds: float) -> None:
    from app.core.device_slot import prolong

    for lease in turns:
        try:
            prolong(lease, seconds)
        except Exception:
            logger.warning("could not keep a write's device turn", exc_info=True)


async def _ping(target: Any) -> None:
    if isinstance(target, AsyncSession) and not target.in_transaction():
        return  # nothing is open, and asking would open it
    # A session's own connection, not ``session.execute``: that would flush whatever the
    # session holds unflushed in the middle of the transfer.
    connection = await target.connection() if isinstance(target, AsyncSession) else target
    await connection.execute(text("SELECT 1"))


@asynccontextmanager
async def keep_alive(*sessions: Any, every: float | None = None) -> AsyncIterator[None]:
    """While the block runs, ``SELECT 1`` on each of ``sessions`` and of this task's
    tracked connections every ``every`` seconds (``KEEPALIVE_SECONDS``).

    The block must not use them itself: a session runs one query at a time. On leaving,
    a ping under way finishes first, so the caller has its session to itself again. A
    failed ping is logged and that target left alone: the write goes on, and finds out
    at its next query."""
    targets = list(dict.fromkeys([*sessions, *_HELD.get()]))
    turns = list(_TURNS.get())
    interval = KEEPALIVE_SECONDS if every is None else every
    # Three beats ahead: a turn renewed at each beat never reaches its deadline.
    _prolong(turns, 3 * interval)
    stop = asyncio.Event()

    async def beat() -> None:
        alive = list(targets)
        while alive or turns:
            try:
                await asyncio.wait_for(stop.wait(), interval)
                return
            except TimeoutError:
                pass
            _prolong(turns, 3 * interval)
            for target in list(alive):
                try:
                    await _ping(target)
                except Exception:
                    logger.warning("could not keep a write's transaction alive", exc_info=True)
                    alive.remove(target)

    task = asyncio.create_task(beat())
    try:
        yield
    finally:
        stop.set()
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            await task
            raise
