# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""An alert's events reach a plugin in order, per plugin, organization and alert (F63).

Each event is claimed by one worker. An alert's resolution claimed on one worker while
another still filed its firing's ticket found no ticket, and the ticket was never closed.
The events of an alert's life now wait for the alert's hold (across the workers) and its
turn (on one worker), in a task of the runtime; bounded, so none is left unhandled.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest

from app.core import events as events_module
from app.core.events import Event, EventBus
from app.plugins import sdk as sdk_module
from app.plugins.sdk import (
    PLUGIN_ALERT_HOLD_SECONDS,
    PLUGIN_ALERT_WAIT_SECONDS,
    FreeSDNPlugin,
)
from app.plugins.supervision import supervisor


class _OrderBus:
    """The bus as the workers see it: their handlers, the claims and the holds."""

    def __init__(self) -> None:
        self.handlers: list[Any] = []
        self.claims: set[str] = set()
        self.holds: dict[str, str] = {}
        self.stuck: set[str] = set()

    def subscribe(self, _pattern: str, handler: Any) -> str:
        self.handlers.append(handler)
        return f"subscription-{len(self.handlers)}"

    def unsubscribe(self, _subscription_id: str) -> None:
        pass

    async def claim_once(self, key: str, _seconds: int) -> bool | None:
        if key in self.claims:
            return False
        self.claims.add(key)
        return True

    async def hold(self, key: str, token: str, _seconds: int) -> bool | None:
        if key in self.stuck or key in self.holds:
            return False
        self.holds[key] = token
        return True

    async def release(self, key: str, token: str) -> None:
        if self.holds.get(key) == token:
            del self.holds[key]


class _Filing(FreeSDNPlugin):
    """Files a ticket on a firing (slowly, until the test lets it) and closes it on the
    resolution, recording each step."""

    def __init__(self, steps: list[str], filed: asyncio.Event) -> None:
        super().__init__()
        self.steps = steps
        self.filed = filed

    async def on_event(self, event: Any) -> None:
        if event.event_type == "alert.fired":
            self.steps.append("filing")
            await self.filed.wait()
            self.steps.append("filed")
        else:
            self.steps.append("closed")


def _runtime(org: UUID, steps: list[str], filed: asyncio.Event) -> _Filing:
    """The plugin's runtime for one organization, as one worker starts it."""
    runtime = _Filing(steps, filed)
    runtime._plugin_manifest_data = SimpleNamespace(
        event_subscriptions=["alert.*"],
        to_module_manifest=lambda: SimpleNamespace(id="ticketing", name="Ticketing"),
    )
    runtime._ctx = SimpleNamespace(  # type: ignore[assignment]
        organization_id=org, events=SimpleNamespace(subscribe=lambda _p: None)
    )
    runtime.bind_event_subscriptions()
    return runtime


def _alert_events(org: UUID) -> tuple[Event, Event]:
    alert_id = str(uuid4())
    fired = Event(
        event_type="alert.fired", payload={"alert_id": alert_id}, organization_id=str(org)
    )
    resolved = Event(
        event_type="alert.resolved", payload={"alert_id": alert_id}, organization_id=str(org)
    )
    return fired, resolved


async def _until(check: Any) -> None:
    for _ in range(400):
        if check():
            return
        await asyncio.sleep(0.005)
    raise AssertionError("never happened")


@pytest.fixture
def bus(monkeypatch: pytest.MonkeyPatch) -> _OrderBus:
    shared = _OrderBus()
    monkeypatch.setattr(events_module, "event_bus", shared)
    monkeypatch.setattr(sdk_module, "_ALERT_POLL_SECONDS", 0.005)
    return shared


async def test_a_resolution_on_another_worker_waits_for_its_firing(bus: _OrderBus) -> None:
    """The resolution claimed on worker B while worker A still filed the firing's ticket
    closed nothing (F63, High): it now waits for A's handling to end."""
    org = uuid4()
    steps: list[str] = []
    filed = asyncio.Event()
    _runtime(org, steps, filed)
    _runtime(org, steps, filed)
    worker_a, worker_b = bus.handlers
    fired, resolved = _alert_events(org)

    await worker_a(fired)
    await worker_b(fired)
    await _until(lambda: steps == ["filing"])
    await worker_b(resolved)
    await worker_a(resolved)
    for _ in range(20):
        await asyncio.sleep(0.005)
    assert steps == ["filing"]

    filed.set()
    await _until(lambda: len(steps) == 3)
    assert steps == ["filing", "filed", "closed"]
    assert bus.holds == {}


async def test_an_alerts_events_on_one_worker_go_in_order(bus: _OrderBus) -> None:
    """A local publish runs the handlers of two events at once: the resolution handled
    while the firing still filed found no ticket either."""
    org = uuid4()
    steps: list[str] = []
    filed = asyncio.Event()
    runtime = _runtime(org, steps, filed)
    (handler,) = bus.handlers
    fired, resolved = _alert_events(org)

    first = asyncio.create_task(handler(fired))
    second = asyncio.create_task(handler(resolved))
    await asyncio.wait_for(asyncio.gather(first, second), 2)
    await _until(lambda: steps == ["filing"])
    for _ in range(20):
        await asyncio.sleep(0.005)
    assert steps == ["filing"]

    filed.set()
    await _until(lambda: len(steps) == 3)
    assert steps == ["filing", "filed", "closed"]
    await _until(lambda: runtime._alert_turns == {})


async def test_a_hold_that_never_lapses_is_overtaken_after_the_wait(
    bus: _OrderBus, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An event is handled out of order rather than never."""
    monkeypatch.setattr(sdk_module, "PLUGIN_ALERT_WAIT_SECONDS", 0.05)
    org = uuid4()
    steps: list[str] = []
    _runtime(org, steps, asyncio.Event())
    (handler,) = bus.handlers
    _fired, resolved = _alert_events(org)
    bus.stuck.add(f"plugin:alert:ticketing:{org}:{resolved.payload['alert_id']}")

    await handler(resolved)

    await _until(lambda: steps == ["closed"])


async def test_without_an_answer_from_valkey_the_event_is_handled(
    bus: _OrderBus, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _no_answer(*_args: Any) -> bool | None:
        return None

    monkeypatch.setattr(bus, "hold", _no_answer)
    org = uuid4()
    steps: list[str] = []
    _runtime(org, steps, asyncio.Event())
    (handler,) = bus.handlers
    _fired, resolved = _alert_events(org)

    await handler(resolved)

    await _until(lambda: steps == ["closed"])


async def test_a_stop_takes_the_waiting_events_with_it(bus: _OrderBus) -> None:
    """Handled after its runtime stopped, a waiting event would run on a stopped
    runtime: the unbind cancels it, and the alert's turn goes with it."""
    org = uuid4()
    steps: list[str] = []
    filed = asyncio.Event()
    _runtime(org, steps, filed)
    stopping = _runtime(org, steps, filed)
    worker_a, worker_b = bus.handlers
    fired, resolved = _alert_events(org)

    await worker_a(fired)
    await _until(lambda: steps == ["filing"])
    await worker_b(resolved)
    await _until(lambda: len(stopping._alert_waiting) == 1)
    stopping.unbind_event_subscriptions()
    await _until(lambda: stopping._alert_waiting == set() and stopping._alert_turns == {})

    filed.set()
    for _ in range(20):
        await asyncio.sleep(0.005)
    assert steps == ["filing", "filed"]
    assert bus.holds == {}


async def test_another_event_is_still_handled_where_it_lands(bus: _OrderBus) -> None:
    """Only the events of an alert's life wait their turn; one that names no alert is
    handled at once, by the bus's own call."""
    org = uuid4()
    steps: list[str] = []
    runtime = _runtime(org, steps, asyncio.Event())
    (handler,) = bus.handlers

    await handler(Event(event_type="alert.resolved", payload={}, organization_id=str(org)))

    assert steps == ["closed"]
    assert runtime._alert_waiting == set()


def test_the_hold_outlasts_one_handling_and_the_wait_outlasts_the_hold() -> None:
    assert PLUGIN_ALERT_HOLD_SECONDS > supervisor.DEFAULT_TIMEOUT_SECONDS
    assert PLUGIN_ALERT_WAIT_SECONDS > PLUGIN_ALERT_HOLD_SECONDS


class _HoldValkey:
    """Valkey's SET NX and the release script, as far as the hold uses them."""

    def __init__(self) -> None:
        self.values: dict[str, str] = {}

    async def set(self, key: str, value: str, *, nx: bool, ex: int) -> bool | None:
        assert nx and ex == 45
        if key in self.values:
            return None
        self.values[key] = value
        return True

    async def eval(self, _script: str, _keys: int, key: str, token: str) -> int:
        if self.values.get(key) == token:
            del self.values[key]
            return 1
        return 0


async def test_a_hold_is_let_go_only_by_its_own_token() -> None:
    bus = EventBus.__new__(EventBus)
    client = _HoldValkey()
    bus._redis = client  # type: ignore[assignment]

    assert await bus.hold("plugin:alert:x", "a", 45) is True
    assert await bus.hold("plugin:alert:x", "b", 45) is False
    await bus.release("plugin:alert:x", "b")
    assert client.values == {"plugin:alert:x": "a"}
    await bus.release("plugin:alert:x", "a")
    assert client.values == {}
    assert "redis.call('get', KEYS[1]) == ARGV[1]" in EventBus._RELEASE_LUA


async def test_a_hold_without_valkey_has_no_answer() -> None:
    bus = EventBus.__new__(EventBus)
    bus._redis = None

    assert await bus.hold("plugin:alert:x", "a", 45) is None
    await bus.release("plugin:alert:x", "a")
