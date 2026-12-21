# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""One runtime per plugin and organization handles an event, across the API workers
(12-18, High). Every worker runs every plugin, and every worker's bus dispatches
an event published on any of them: each runtime handled it, and a ticketing plugin opened
one ticket per worker."""

from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest

from app.core import events as events_module
from app.core.events import REPUBLISH_HORIZON_SECONDS, Event, EventBus
from app.plugins.sdk import PLUGIN_EVENT_CLAIM_SECONDS, FreeSDNPlugin, _claim_seconds
from app.plugins.supervision import supervisor


class _SharedBus:
    """The bus as two workers see it: their handlers, and the claims they share."""

    def __init__(self, *, answered: bool = True) -> None:
        self.handlers: list[Any] = []
        self.claims: list[tuple[str, int]] = []
        self.answered = answered

    def subscribe(self, _pattern: str, handler: Any) -> str:
        self.handlers.append(handler)
        return f"subscription-{len(self.handlers)}"

    def unsubscribe(self, _subscription_id: str) -> None:
        pass

    async def claim_once(self, key: str, seconds: int) -> bool | None:
        if not self.answered:
            return None
        taken = any(claimed == key for claimed, _ in self.claims)
        self.claims.append((key, seconds))
        return not taken


class _Ticketing(FreeSDNPlugin):
    def __init__(self, seen: list[str]) -> None:
        super().__init__()
        self.seen = seen

    async def on_event(self, event: Any) -> None:
        self.seen.append(event.id)


def _worker_runtime(organization_id: UUID, seen: list[str]) -> _Ticketing:
    """The plugin's runtime for one organization, as one worker starts it."""
    runtime = _Ticketing(seen)
    runtime._plugin_manifest_data = SimpleNamespace(
        event_subscriptions=["alert.fired"],
        to_module_manifest=lambda: SimpleNamespace(id="ticketing", name="Ticketing"),
    )
    runtime._ctx = SimpleNamespace(  # type: ignore[assignment]
        organization_id=organization_id, events=SimpleNamespace(subscribe=lambda _p: None)
    )
    runtime.bind_event_subscriptions()
    return runtime


async def test_an_event_is_handled_once_per_plugin_and_organization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bus = _SharedBus()
    monkeypatch.setattr(events_module, "event_bus", bus)
    seen: list[str] = []
    org = uuid4()
    _worker_runtime(org, seen)
    _worker_runtime(org, seen)
    event = Event(event_type="alert.fired", payload={}, organization_id=str(org))

    for handler in bus.handlers:
        await handler(event)

    assert seen == [event.id]
    key, seconds = bus.claims[0]
    assert key == f"plugin:event:ticketing:{org}:{event.id}"
    # Past the bus's horizon for a firing retried with the same id: an hour's
    # claim let a worker started later handle a retried firing again.
    assert seconds > REPUBLISH_HORIZON_SECONDS


def test_other_events_are_claimed_for_an_hour() -> None:
    assert _claim_seconds("device.updated") == PLUGIN_EVENT_CLAIM_SECONDS
    assert _claim_seconds("alert.resolved") > REPUBLISH_HORIZON_SECONDS


async def test_a_worker_holding_the_plugin_in_quarantine_leaves_the_event_to_another(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The worker holding the plugin in quarantine won the claim and its guard then
    refused the event; the healthy worker skipped it, and no runtime handled it
    (High)."""
    bus = _SharedBus()
    monkeypatch.setattr(events_module, "event_bus", bus)
    seen: list[str] = []
    org = uuid4()
    _worker_runtime(org, seen)
    _worker_runtime(org, seen)
    event = Event(event_type="alert.fired", payload={}, organization_id=str(org))

    supervisor.health("ticketing").quarantined_until = time.monotonic() + 60
    try:
        await bus.handlers[0](event)
    finally:
        supervisor.reset("ticketing")
    await bus.handlers[1](event)

    assert seen == [event.id]


async def test_another_organizations_runtime_claims_its_own(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bus = _SharedBus()
    monkeypatch.setattr(events_module, "event_bus", bus)
    seen_a: list[str] = []
    seen_b: list[str] = []
    org_a, org_b = uuid4(), uuid4()
    _worker_runtime(org_a, seen_a)
    _worker_runtime(org_b, seen_b)
    first = Event(event_type="alert.fired", payload={}, organization_id=str(org_a))
    second = Event(event_type="alert.fired", payload={}, organization_id=str(org_b))

    for event in (first, second):
        for handler in bus.handlers:
            await handler(event)

    assert seen_a == [first.id] and seen_b == [second.id]


async def test_without_an_answer_from_valkey_each_runtime_handles_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With no Valkey no event reaches another worker; while a claim fails, losing the
    event on every worker would be worse than a second handling."""
    bus = _SharedBus(answered=False)
    monkeypatch.setattr(events_module, "event_bus", bus)
    seen: list[str] = []
    org = uuid4()
    _worker_runtime(org, seen)
    event = Event(event_type="alert.fired", payload={}, organization_id=str(org))

    await bus.handlers[0](event)

    assert seen == [event.id]


class _Valkey:
    def __init__(self, answer: Any = None, *, error: bool = False, stall: bool = False) -> None:
        self.answer = answer
        self.error = error
        self.stall = stall
        self.calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

    async def set(self, *args: Any, **kwargs: Any) -> Any:
        self.calls.append((args, kwargs))
        if self.error:
            raise ConnectionError("Valkey is away")
        if self.stall:
            await asyncio.Event().wait()
        return self.answer


def _bus_with(client: Any) -> EventBus:
    bus = EventBus.__new__(EventBus)
    bus._redis = client
    return bus


@pytest.mark.parametrize(
    ("client", "expected"),
    [
        (None, None),
        (_Valkey(True), True),
        (_Valkey(None), False),
        (_Valkey(error=True), None),
        (_Valkey(stall=True), None),
    ],
    ids=["no-valkey", "claimed", "taken", "error", "stalled"],
)
async def test_a_claim_says_who_has_it(
    client: Any, expected: bool | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(EventBus, "_CLAIM_TIMEOUT_SECONDS", 0.05)
    bus = _bus_with(client)

    assert await bus.claim_once("plugin:event:x", 60) is expected
    if client is not None:
        (args, kwargs), *_reads = client.calls
        assert args[0] == "plugin:event:x"
        assert isinstance(args[1], str) and len(args[1]) == 32
        assert kwargs == {"nx": True, "ex": 60}


class _TrippingBus(_SharedBus):
    """Another event's failure trips the quarantine while this claim is awaited."""

    async def claim_once(self, key: str, seconds: int) -> bool | None:
        supervisor.health("ticketing").quarantined_until = time.monotonic() + 60
        return await super().claim_once(key, seconds)


async def test_an_event_claimed_as_the_quarantine_trips_is_still_handled_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The quarantine tripped during the claim's await: this worker won the claim, its
    guard refused the event, and the other workers had left it to this one (
    High)."""
    bus = _TrippingBus()
    monkeypatch.setattr(events_module, "event_bus", bus)
    seen: list[str] = []
    org = uuid4()
    _worker_runtime(org, seen)
    event = Event(event_type="alert.fired", payload={}, organization_id=str(org))

    try:
        await bus.handlers[0](event)
        later = Event(event_type="alert.fired", payload={}, organization_id=str(org))
        await bus.handlers[0](later)
    finally:
        supervisor.reset("ticketing")

    # The claimed one is handled; the next is refused by the quarantine.
    assert seen == [event.id]


class _LostReply:
    """Valkey that takes a claim but loses the reply; a read answers what it holds."""

    def __init__(self, held_by: str | None = None, *, read_fails: bool = False) -> None:
        self.values: dict[str, str] = {} if held_by is None else {"plugin:event:x": held_by}
        self.read_fails = read_fails
        self.lost = False

    async def set(self, key: str, value: str, *, nx: bool, ex: int) -> bool | None:
        if key in self.values:
            return None
        self.values[key] = value
        if not self.lost:
            self.lost = True
            raise ConnectionError("the reply was lost")
        return True

    async def get(self, key: str) -> str | None:
        if self.read_fails:
            raise ConnectionError("Valkey is away")
        return self.values.get(key)


@pytest.mark.parametrize(
    ("client", "expected"),
    [
        (_LostReply(), True),
        (_LostReply(held_by="another-worker"), False),
        (_LostReply(read_fails=True), None),
    ],
    ids=["its-own", "another-had-it", "no-answer-at-all"],
)
async def test_a_claim_whose_reply_was_lost_is_read_back(
    client: Any, expected: bool | None
) -> None:
    """Taken as no answer, a worker handled the event beside the one that had it: a
    second ticket (High). Read back, the claim's own token is a win and
    another's a loss; only with no answer at all is the event handled anyway."""
    bus = _bus_with(client)

    assert await bus.claim_once("plugin:event:x", 60) is expected
