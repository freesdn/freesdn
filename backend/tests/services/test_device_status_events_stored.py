# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A device's status change is stored, so a pattern rule counts it (G05-1).

``device.status.changed`` went to the event bus only, and the alert rules' pattern
check reads stored events (``EventRecord``): a rule on device status never counted a
real transition. It is stored before it is published, as
the camera alerts are; a store that fails still publishes.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

from sqlalchemy import select

import app.core.events as events
from app.core.events import EventType, publish_device_event
from app.db.session import get_logdb_celery_factory
from app.models.events import EventRecord
from app.services.event_service import EventService
from tests.services.test_alert_rules_cadence_and_duration import (  # noqa: F401
    _drop_events,
    _evaluate,
    _rule,
    events_table,
    fleet,
)


async def _publish(
    fleet: Any,  # noqa: F811
    event_type: str,
    device_id: str,
    old: str = "online",
    new: str = "offline",
) -> None:
    await publish_device_event(
        event_type,
        device_id=device_id,
        site_id=str(fleet["site"]),
        organization_id=str(fleet["org"]),
        data={"name": "sw-1", "old_status": old, "new_status": new},
    )


async def _stored(fleet: Any) -> list[EventRecord]:  # noqa: F811
    async with get_logdb_celery_factory()() as logdb:
        rows = await logdb.execute(
            select(EventRecord).where(EventRecord.organization_id == fleet["org"])
        )
        return list(rows.scalars().all())


async def test_a_status_change_is_stored_and_a_pattern_rule_counts_it(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
) -> None:
    device_id = str(uuid4())
    try:
        await _rule(
            fleet,
            rule_type="pattern",
            conditions={
                "event_type": "device.status.changed",
                "min_count": 2,
                "time_window_seconds": 300,
            },
        )
        await _publish(fleet, EventType.DEVICE_STATUS_CHANGED, device_id)
        await _publish(fleet, EventType.DEVICE_STATUS_CHANGED, device_id, "offline", "online")

        stored = await _stored(fleet)
        assert [r.event_type for r in stored] == ["device.status.changed"] * 2
        assert {r.site_id for r in stored} == {fleet["site"]}
        assert {r.payload["device_id"] for r in stored} == {device_id}
        assert (await _evaluate(fleet))["alerts_fired"] == 1
    finally:
        await _drop_events(fleet)


async def test_another_device_event_is_not_stored(fleet, events_table) -> None:  # noqa: F811
    try:
        await _publish(fleet, EventType.DEVICE_UPDATED, str(uuid4()))
        assert await _stored(fleet) == []
    finally:
        await _drop_events(fleet)


async def test_a_store_that_fails_still_publishes(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
    monkeypatch,
) -> None:
    bus = AsyncMock()
    monkeypatch.setattr(events, "get_event_bus", lambda: bus)
    monkeypatch.setattr(
        EventService, "persist_event", AsyncMock(side_effect=RuntimeError("log db gone"))
    )

    await _publish(fleet, EventType.DEVICE_STATUS_CHANGED, str(uuid4()))

    (published,), _ = bus.publish.call_args
    assert published.event_type == "device.status.changed"
    assert await _stored(fleet) == []
