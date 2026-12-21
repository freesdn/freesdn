# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A login or logout one console is slow to answer does not hold the whole pool.

The shared adapter pool logged a new session in, and its cleanup logged old ones out,
under the one lock every lookup of the worker takes: a console slow to answer (up to
its timeout) held every request to every other controller meanwhile (tracked Medium,
UniFi piece). The login and the logout now run outside that lock; there is one login
at a time per controller and vendor, and a request that waited for it gets its session.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta
from typing import Any

import pytest

from app.adapters.pool import _RETIRED_GRACE_SECONDS, AdapterConnectionPool

SLOW = "10.0.0.1"
FAST = "10.0.0.2"


class _Gate:
    def __init__(self) -> None:
        self.waiting = asyncio.Event()
        self.answer = asyncio.Event()

    async def hold(self) -> None:
        self.waiting.set()
        await self.answer.wait()


class _Console:
    def __init__(self, host: str, gate: _Gate) -> None:
        self.host = host
        self.gate = gate
        self._connected = False
        self.logins = 0
        self.logouts = 0

    async def connect(self, **kwargs: Any) -> None:
        self.logins += 1
        if self.host == SLOW:
            await self.gate.hold()
        self._connected = True

    async def disconnect(self) -> None:
        self.logouts += 1
        if self.host == SLOW:
            await self.gate.hold()
        self._connected = False


def _pool(monkeypatch: pytest.MonkeyPatch, gate: _Gate) -> tuple[AdapterConnectionPool, list[Any]]:
    made: list[_Console] = []

    def _create(adapter_id: str, host: str, username: str, password: str, **kw: Any) -> _Console:
        console = _Console(host, gate)
        made.append(console)
        return console

    monkeypatch.setattr("app.adapters.pool.adapter_registry.create_adapter", _create)
    return AdapterConnectionPool(), made


async def _shared(pool: AdapterConnectionPool, controller: str, host: str) -> Any:
    return await pool.get_or_create_shared(
        adapter_id="unifi",
        controller_id=controller,
        host=host,
        username="u",
        password="p",
        settings_key="k",
    )


async def test_a_slow_login_does_not_hold_another_controllers_lookup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gate = _Gate()
    pool, _ = _pool(monkeypatch, gate)
    slow = asyncio.create_task(_shared(pool, "ctrl-slow", SLOW))
    try:
        await asyncio.wait_for(gate.waiting.wait(), 1)
        fast = await asyncio.wait_for(_shared(pool, "ctrl-fast", FAST), 1)
        assert fast.host == FAST
    finally:
        gate.answer.set()
        await slow


async def test_requests_that_wait_for_a_login_share_its_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gate = _Gate()
    pool, made = _pool(monkeypatch, gate)
    first = asyncio.create_task(_shared(pool, "ctrl-slow", SLOW))
    await asyncio.wait_for(gate.waiting.wait(), 1)
    others = [asyncio.create_task(_shared(pool, "ctrl-slow", SLOW)) for _ in range(5)]
    await asyncio.sleep(0)
    gate.answer.set()

    sessions = await asyncio.gather(first, *others)

    assert len({id(session) for session in sessions}) == 1
    assert len(made) == 1
    assert made[0].logins == 1


async def test_a_slow_logout_does_not_hold_a_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    gate = _Gate()
    pool, made = _pool(monkeypatch, gate)
    gate.answer.set()
    await _shared(pool, "ctrl-slow", SLOW)
    await _shared(pool, "ctrl-fast", FAST)
    gate.answer.clear()
    gate.waiting.clear()
    pool.max_idle_seconds = -1  # every pooled session is past its idle limit

    cleanup = asyncio.create_task(pool._cleanup_connections())
    try:
        await asyncio.wait_for(gate.waiting.wait(), 1)
        again = await asyncio.wait_for(_shared(pool, "ctrl-fast", FAST), 1)
        assert again.host == FAST
    finally:
        gate.answer.set()
        await cleanup
    assert made[0].logouts == 1


# 12-17 evening logic review (Medium): a slow login put its session back in the pool
# after its controller's sessions were closed, and acquire() held the pool's lock
# across its health check and its login.


@pytest.mark.parametrize("closing", ["close", "invalidate"])
async def test_a_login_that_ends_after_its_controller_was_closed_is_not_pooled(
    monkeypatch: pytest.MonkeyPatch, closing: str
) -> None:
    gate = _Gate()
    pool, made = _pool(monkeypatch, gate)
    slow = asyncio.create_task(_shared(pool, "ctrl-slow", SLOW))
    await asyncio.wait_for(gate.waiting.wait(), 1)
    if closing == "close":
        await pool.close_controller_connections("ctrl-slow")
    else:
        pool.invalidate_controller("ctrl-slow")
    gate.answer.set()

    session = await slow

    assert session is made[0]
    # 12-18 review (Medium): kept retired, never handed out, and logged out by the
    # cleanup loop; returned untracked, a caller that keeps only its client never did.
    assert [(c.adapter, c.is_healthy) for c in pool._connections["ctrl-slow"]] == [(session, False)]
    assert await _shared(pool, "ctrl-slow", SLOW) is not session
    # 12-18 recheck: its caller may still read with it past the retired grace (a shared
    # session counts no borrowers); it keeps a pooled session's idle limit.
    for conn in pool._connections["ctrl-slow"]:
        conn.last_used_at -= timedelta(seconds=_RETIRED_GRACE_SECONDS + 1)
    await pool._cleanup_connections()
    assert session.logouts == 0
    for conn in pool._connections["ctrl-slow"]:
        conn.last_used_at -= timedelta(seconds=3600)
    await pool._cleanup_connections()
    assert session.logouts == 1


async def _acquired(pool: AdapterConnectionPool, controller: str, host: str) -> Any:
    async with pool.acquire("unifi", controller, host, "u", "p") as adapter:
        return adapter


async def test_a_slow_health_check_does_not_hold_another_controllers_lookup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gate = _Gate()
    gate.answer.set()
    pool, made = _pool(monkeypatch, gate)
    await _acquired(pool, "ctrl-slow", SLOW)
    gate.answer.clear()
    gate.waiting.clear()

    async def _slow_ping() -> bool:
        await gate.hold()
        return True

    made[0].ping = _slow_ping
    checking = asyncio.create_task(_acquired(pool, "ctrl-slow", SLOW))
    try:
        await asyncio.wait_for(gate.waiting.wait(), 1)
        fast = await asyncio.wait_for(_shared(pool, "ctrl-fast", FAST), 1)
        assert fast.host == FAST
    finally:
        gate.answer.set()
        assert await checking is made[0]


async def test_a_slow_acquired_login_does_not_hold_another_controllers_lookup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gate = _Gate()
    pool, _ = _pool(monkeypatch, gate)
    logging_in = asyncio.create_task(_acquired(pool, "ctrl-slow", SLOW))
    try:
        await asyncio.wait_for(gate.waiting.wait(), 1)
        fast = await asyncio.wait_for(_shared(pool, "ctrl-fast", FAST), 1)
        assert fast.host == FAST
    finally:
        gate.answer.set()
        await logging_in


async def test_an_acquired_login_that_ends_after_its_controller_was_closed_is_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gate = _Gate()
    pool, made = _pool(monkeypatch, gate)
    logging_in = asyncio.create_task(_acquired(pool, "ctrl-slow", SLOW))
    try:
        await asyncio.wait_for(gate.waiting.wait(), 1)
        # Bounded: a login held under the pool's lock held the close until it ended.
        await asyncio.wait_for(pool.close_controller_connections("ctrl-slow"), 1)
    finally:
        gate.answer.set()
        await logging_in

    assert pool._connections.get("ctrl-slow", []) == []
    assert made[0].logouts == 1


# ── 12-18 review (Medium, blocker): the closings are read as a request comes in ──


@pytest.mark.parametrize("how", ["acquired", "shared"])
@pytest.mark.parametrize("closing", ["close", "invalidate"])
async def test_a_request_queued_behind_a_login_across_a_close_pools_nothing(
    monkeypatch: pytest.MonkeyPatch, how: str, closing: str
) -> None:
    """A logs in slowly while B, with the same settings from before a credential change,
    waits for it; the controller is closed. A was not pooled; B read the closings after
    its wait and pooled a login made with the old settings."""
    gate = _Gate()
    pool, made = _pool(monkeypatch, gate)
    take = _acquired if how == "acquired" else _shared
    first = asyncio.create_task(take(pool, "ctrl-slow", SLOW))
    await asyncio.wait_for(gate.waiting.wait(), 1)
    queued = asyncio.create_task(take(pool, "ctrl-slow", SLOW))
    await asyncio.sleep(0.05)  # B waits for A's login
    if closing == "close":
        await pool.close_controller_connections("ctrl-slow")
    else:
        pool.invalidate_controller("ctrl-slow")
    gate.answer.set()

    await asyncio.wait_for(asyncio.gather(first, queued), 2)

    assert len(made) == 2
    assert [c for c in pool._connections.get("ctrl-slow", []) if c.is_healthy] == []


async def test_a_connection_closed_while_it_is_checked_is_not_handed_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gate = _Gate()
    gate.answer.set()
    pool, made = _pool(monkeypatch, gate)
    await _acquired(pool, "ctrl-slow", SLOW)
    gate.answer.clear()
    gate.waiting.clear()

    async def _slow_ping() -> bool:
        await gate.hold()
        return True

    made[0].ping = _slow_ping
    checking = asyncio.create_task(_acquired(pool, "ctrl-slow", SLOW))
    await asyncio.wait_for(gate.waiting.wait(), 1)
    closing = asyncio.create_task(pool.close_controller_connections("ctrl-slow"))
    await asyncio.sleep(0.05)
    gate.answer.set()

    handed = await asyncio.wait_for(checking, 2)
    await closing

    assert handed is not made[0]
    assert made[0].logouts >= 1
