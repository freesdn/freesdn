# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""One person's bell message reaches nobody else (E1373).

``notification.created`` carries the title and the text of a message written for one user.
The realtime socket gives it to that user alone, and says that neither an administrator's
role nor a wildcard replaces being that user. A webhook without a list of events, a
connection, a rule and a plugin that listen to every event got the messages of all users.
A connection on every event that answers with a bell message even answered itself, without
an end.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest

from app.core.events import Event
from app.core.fabric.negotiator import Connection, Negotiator
from app.services.automation import AutomationEngine
from app.services.webhook_events import webhook_wants

ORG = str(uuid4())
BELL = "notification.created"
DEVICE = "device.status.changed"


def _event(kind: str) -> Event:
    return Event(event_type=kind, organization_id=ORG, payload={"user_id": str(uuid4())})


@pytest.mark.parametrize(
    "asked", [[], ["*"], ["#"], ["notification.*"], [BELL]], ids=lambda v: ",".join(v) or "none"
)
def test_a_webhook_does_not_get_it(asked: list[str]) -> None:
    assert webhook_wants(asked, BELL) is False


@pytest.mark.parametrize("asked", ["*", "notification.*", "notification.#", BELL])
async def test_a_connection_does_not_start_on_it(asked: str) -> None:
    engine = Negotiator(SimpleNamespace(), SimpleNamespace())  # type: ignore[arg-type]
    engine._claim_event = AsyncMock(return_value=True)  # type: ignore[method-assign]
    ran: list[str] = []

    async def run(connection: Connection, event: Event, *_: Any, **__: Any) -> dict[str, Any]:
        ran.append(event.event_type)
        return {}

    engine._run = run  # type: ignore[method-assign]
    engine.add_connection(
        Connection(id="c", organization_id=UUID(ORG), name="all", source_event=asked, steps=[])
    )

    assert engine.would_handle(_event(BELL)) is False
    assert await engine.handle_event(_event(BELL)) == [] and ran == []
    assert engine.would_handle(_event(DEVICE)) is (asked == "*")


async def test_a_rule_does_not_start_on_it(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.core import events

    heard: dict[str, Any] = {}
    monkeypatch.setattr(
        events.event_bus,
        "subscribe",
        lambda pattern, handler: heard.update({pattern: handler}) or "s",
    )
    engine = AutomationEngine()
    engine.process_event = AsyncMock(return_value=[])  # type: ignore[method-assign]
    await engine.start()

    await heard["*"](_event(BELL))
    engine.process_event.assert_not_awaited()
    await heard["*"](_event(DEVICE))
    engine.process_event.assert_awaited_once()


async def test_a_plugin_does_not_get_it(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.core import events
    from app.plugins.sdk import FreeSDNPlugin

    heard: dict[str, Any] = {}
    monkeypatch.setattr(
        events.event_bus,
        "subscribe",
        lambda pattern, handler: heard.update({pattern: handler}) or "s",
    )

    plugin = FreeSDNPlugin()
    plugin._plugin_manifest_data = SimpleNamespace(  # type: ignore[assignment]
        event_subscriptions=["*"],
        to_module_manifest=lambda: SimpleNamespace(id="listener", name="Listener"),
    )
    plugin._ctx = SimpleNamespace(  # type: ignore[assignment]
        organization_id=ORG, events=SimpleNamespace(subscribe=lambda _pattern: None)
    )
    plugin._run_event = AsyncMock()  # type: ignore[method-assign]
    plugin.bind_event_subscriptions()

    await heard["*"](_event(BELL))
    plugin._run_event.assert_not_awaited()
    await heard["*"](_event(DEVICE))
    plugin._run_event.assert_awaited_once()
