# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Tests for the shared adapter pool (PERF-CRIT-1+2+6).

The pool reuses a single connected adapter per ``(controller_id, vendor)``
tuple across requests so the controller dashboard with 9-13 tabs polling
doesn't reauthenticate 50+ times a minute.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from app.adapters.pool import AdapterConnectionPool


class _FakeAdapter:
    """Minimal stand-in for a real adapter. Tracks connect()/disconnect()
    calls so tests can assert reuse / eviction."""

    def __init__(self, host: str, username: str, password: str, **kwargs: Any) -> None:
        self.host = host
        self.username = username
        self.password = password
        self.kwargs = kwargs
        self._connected = False
        self.connect_calls = 0
        self.disconnect_calls = 0
        self.is_acquired = False

    async def connect(self, **kwargs: Any) -> None:
        self.connect_calls += 1
        self._connected = True

    async def disconnect(self) -> None:
        self.disconnect_calls += 1
        self._connected = False


def _patch_registry(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Replace the registry's create_adapter with a factory that emits
    :class:`_FakeAdapter` so we can assert on connect counts without
    touching real network code."""
    counters: dict[str, Any] = {"created": []}

    def _create(
        adapter_id: str,
        host: str,
        username: str,
        password: str,
        **kwargs: Any,
    ) -> _FakeAdapter:
        a = _FakeAdapter(host, username, password, **kwargs)
        counters["created"].append((adapter_id, a))
        return a

    monkeypatch.setattr("app.adapters.pool.adapter_registry.create_adapter", _create)
    return counters


# ─── PERF-CRIT-1: pool returns the same adapter for the same controller ─


@pytest.mark.asyncio
async def test_adapter_pool_returns_same_instance_for_same_controller(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    counters = _patch_registry(monkeypatch)
    pool = AdapterConnectionPool()

    first = await pool.get_or_create_shared(
        adapter_id="mikrotik",
        controller_id="ctrl-a",
        host="10.0.0.1",
        username="admin",
        password="x",
    )
    second = await pool.get_or_create_shared(
        adapter_id="mikrotik",
        controller_id="ctrl-a",
        host="10.0.0.1",
        username="admin",
        password="x",
    )

    assert first is second, "pool must reuse the same adapter for the same key"
    assert len(counters["created"]) == 1, "only one connect should happen"
    assert first.connect_calls == 1


@pytest.mark.asyncio
async def test_adapter_pool_distinct_controllers_get_distinct_adapters(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_registry(monkeypatch)
    pool = AdapterConnectionPool()

    a = await pool.get_or_create_shared("mikrotik", "ctrl-a", "10.0.0.1", "u", "p")
    b = await pool.get_or_create_shared("mikrotik", "ctrl-b", "10.0.0.2", "u", "p")
    assert a is not b


# ─── Concurrent requests share at most a small number of adapters ─────


@pytest.mark.asyncio
async def test_adapter_pool_concurrent_requests_share_clients(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """100 concurrent get-or-create calls for the same controller
    should result in ≤2 underlying httpx clients (the pool serialises
    via its asyncio.Lock so realistically all 100 share one client)."""
    counters = _patch_registry(monkeypatch)
    pool = AdapterConnectionPool()

    async def grab() -> _FakeAdapter:
        return await pool.get_or_create_shared(
            adapter_id="mikrotik",
            controller_id="ctrl-shared",
            host="10.0.0.1",
            username="u",
            password="p",
        )

    results = await asyncio.gather(*[grab() for _ in range(100)])
    distinct = {id(r) for r in results}
    assert len(distinct) == 1, f"100 concurrent grabs should share one adapter, got {len(distinct)}"
    assert len(counters["created"]) <= 2, (
        f"≤2 underlying clients expected; got {len(counters['created'])}"
    )


# ─── Credential / controller eviction ────────────────────────────────


@pytest.mark.asyncio
async def test_adapter_pool_evicts_on_credential_change(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """invalidate_controller marks every pooled connection unhealthy
    so the next request gets a fresh adapter (after cleanup)."""
    counters = _patch_registry(monkeypatch)
    pool = AdapterConnectionPool(
        max_idle_time_seconds=0,
        max_connection_age_seconds=0,
        cleanup_interval_seconds=60,
    )

    first = await pool.get_or_create_shared("mikrotik", "ctrl-a", "10.0.0.1", "u", "p")
    # Simulate credential rotation: invalidate, then force a cleanup
    # so the marked-unhealthy connection is reaped.
    pool.invalidate_controller("ctrl-a")
    await pool._cleanup_connections()

    second = await pool.get_or_create_shared("mikrotik", "ctrl-a", "10.0.0.1", "u", "p2")
    assert first is not second, "post-eviction, a fresh adapter must be issued"
    assert len(counters["created"]) == 2


@pytest.mark.asyncio
async def test_adapter_pool_closes_clients_on_shutdown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_registry(monkeypatch)
    pool = AdapterConnectionPool()

    a = await pool.get_or_create_shared("mikrotik", "ctrl-a", "10.0.0.1", "u", "p")
    b = await pool.get_or_create_shared("mikrotik", "ctrl-b", "10.0.0.2", "u", "p")
    await pool.stop()

    # Each pooled adapter received exactly one disconnect call.
    assert a.disconnect_calls == 1
    assert b.disconnect_calls == 1


# ─── Pool start/stop is idempotent + safe ────────────────────────────


@pytest.mark.asyncio
async def test_adapter_pool_stop_is_safe_when_never_started() -> None:
    pool = AdapterConnectionPool()
    # No connections, no background task — stop() should still complete.
    await pool.stop()


# ─── piece US rounds 1 and 2: a session is handed out only for its settings ─────────


async def _shared(pool: AdapterConnectionPool, key: str | None) -> Any:
    return await pool.get_or_create_shared(
        adapter_id="unifi",
        controller_id="ctrl-a",
        host="10.0.0.1",
        username="admin",
        password="x",
        settings_key=key,
    )


async def test_a_shared_session_is_handed_out_only_for_the_settings_it_logged_in_with(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The logic review, piece US (High 1), and both reviewers' High: a session is
    reused only for the settings it logged in with; other settings retire it; a caller
    that names no settings never gets a bound session. Whether a request's settings
    are the saved ones is asked of the database (``unifi_deps``; piece US)."""
    counters = _patch_registry(monkeypatch)
    pool = AdapterConnectionPool()

    old = await _shared(pool, "before")
    new = await _shared(pool, "after")
    assert new is not old
    assert await _shared(pool, "after") is new

    unbound = await _shared(pool, None)
    assert unbound is not new and unbound is not old
    assert len(counters["created"]) == 3
    healthy = [c.adapter for c in pool._connections["ctrl-a"] if c.is_healthy]  # noqa: SLF001
    assert healthy == [new, unbound]


async def test_retired_sessions_do_not_count_against_the_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    counters = _patch_registry(monkeypatch)
    pool = AdapterConnectionPool(max_connections_per_controller=1)
    for key in ("one", "two", "three"):
        await _shared(pool, key)
    assert len(pool._connections["ctrl-a"]) == 3  # noqa: SLF001 — all pooled, two retired
    assert len(counters["created"]) == 3


async def test_a_retired_session_is_closed_soon_after_its_last_use(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """a retired session stayed
    open with the console to the idle limit."""
    from datetime import UTC, datetime, timedelta

    from app.adapters.pool import _RETIRED_GRACE_SECONDS

    _patch_registry(monkeypatch)
    pool = AdapterConnectionPool()
    old = await _shared(pool, "before")
    new = await _shared(pool, "after")
    retired = next(c for c in pool._connections["ctrl-a"] if c.adapter is old)  # noqa: SLF001

    await pool._cleanup_connections()  # noqa: SLF001 — just retired: kept for its request
    assert old.disconnect_calls == 0
    retired.last_used_at = datetime.now(UTC) - timedelta(seconds=_RETIRED_GRACE_SECONDS + 1)
    await pool._cleanup_connections()  # noqa: SLF001

    assert old.disconnect_calls == 1
    assert [c.adapter for c in pool._connections["ctrl-a"]] == [new]  # noqa: SLF001


async def test_a_login_that_did_not_take_is_not_pooled(monkeypatch: pytest.MonkeyPatch) -> None:
    """a connect that answered False was pooled as
    healthy, and the next caller logged in on it again."""
    from app.adapters.exceptions import AdapterConnectionError

    counters = _patch_registry(monkeypatch)

    async def _refused(self: _FakeAdapter, **kwargs: Any) -> bool:
        self.connect_calls += 1
        return False

    monkeypatch.setattr(_FakeAdapter, "connect", _refused)
    pool = AdapterConnectionPool()

    with pytest.raises(AdapterConnectionError):
        await _shared(pool, "k")

    (_, adapter) = counters["created"][0]
    assert adapter.connect_calls == 1 and adapter.disconnect_calls == 1
    assert pool._connections.get("ctrl-a", []) == []  # noqa: SLF001


async def test_retire_takes_only_the_one_session(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_registry(monkeypatch)
    pool = AdapterConnectionPool()
    bound = await _shared(pool, "k")
    unbound = await _shared(pool, None)

    assert pool.retire("ctrl-a", bound) is True
    healthy = [c.adapter for c in pool._connections["ctrl-a"] if c.is_healthy]  # noqa: SLF001
    assert healthy == [unbound]


async def test_an_adopted_connection_is_handed_out_for_its_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """a fallback adapter adopted into the pool
    carried no settings key, so the next keyed lookup logged in again beside it."""
    counters = _patch_registry(monkeypatch)
    pool = AdapterConnectionPool()
    adopted = _FakeAdapter("10.0.0.1", "admin", "x")
    adopted._connected = True

    await pool.adopt(adopted, "unifi", "ctrl-a", "10.0.0.1", settings_key="saved")  # type: ignore[arg-type]

    assert await _shared(pool, "saved") is adopted
    assert counters["created"] == []
    assert await _shared(pool, "other") is not adopted  # other settings retire it


async def test_a_stop_closes_the_sessions_side_by_side_and_not_for_ever(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1413: each logout waits for its controller; one after the other they outlasted the
    stop, and one controller that never answered held all the others."""
    counters = _patch_registry(monkeypatch)
    monkeypatch.setattr("app.adapters.pool._STOP_SECONDS", 0.5)
    pool = AdapterConnectionPool()
    for n in range(3):
        await pool.get_or_create_shared(
            adapter_id="mikrotik",
            controller_id=f"c{n}",
            host=f"192.0.2.{n + 1}",
            username="u",
            password="p",
        )
    silent, *others = [adapter for _id, adapter in counters["created"]]

    async def never() -> None:
        silent.disconnect_calls += 1
        await asyncio.sleep(5)

    silent.disconnect = never
    began = asyncio.get_running_loop().time()
    await pool.stop()

    assert asyncio.get_running_loop().time() - began < 2
    assert [a.disconnect_calls for a in (silent, *others)] == [1, 1, 1]
    assert [a._connected for a in others] == [False, False]
