# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A replayed event reaches the consumers it is replayed for (E123).

``POST /events/replay`` published each stored event with its old id and time and without
its organization: webhooks and automation pass over an event without one, and automation
also refuses an id it has seen and a time over twelve hours old. The reply counted every
event as replayed all the same.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

from app.api.v1.endpoints.events import ReplayRequest, replay_events
from app.core.dependencies import CurrentUser
from app.core.events import EventCategory, EventPriority
from app.models.core import User
from app.services.automation import _event_admitted, _occurred_at
from app.services.event_service import EventService


def _record(**values: Any) -> SimpleNamespace:
    return SimpleNamespace(
        **{
            "id": uuid4(),
            "event_type": "device.status.changed",
            "payload": {"device_id": "d1", "new_status": "offline"},
            "category": EventCategory.DEVICE,
            "priority": EventPriority.HIGH,
            "source": "freesdn",
            "correlation_id": uuid4(),
            "causation_id": None,
            "event_meta": {"origin": "poll"},
            "organization_id": uuid4(),
            "timestamp": datetime.now(UTC) - timedelta(days=2),
            **values,
        }
    )


class _LogDB:
    """One batch of stored events, then none."""

    def __init__(self, records: list[Any]) -> None:
        self.batches = [records, []]

    async def execute(self, _statement: Any) -> Any:
        batch = self.batches.pop(0)
        return SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: batch))


async def _replay(*records: Any) -> list[Any]:
    published: list[Any] = []

    async def _publish(event: Any) -> None:
        published.append(event)

    count = await EventService(
        _LogDB(list(records)), SimpleNamespace(publish=_publish)
    ).replay_and_publish(start_time=datetime.now(UTC) - timedelta(days=3), delay_ms=0)
    assert count == len(published)
    return published


async def test_a_replayed_event_is_a_new_event_of_its_organization():
    record = _record()

    (event,) = await _replay(record)

    assert event.organization_id == str(record.organization_id)
    assert event.id != str(record.id) and UUID(event.id)
    assert _event_admitted(event.timestamp), "automation starts no run for an old event"
    assert (event.event_type, event.payload) == (record.event_type, record.payload)
    assert (event.category, event.priority) == (record.category, record.priority)
    # What it is a replay of, and when that happened.
    assert event.metadata["origin"] == "poll" and event.metadata["replayed"] is True
    assert event.metadata["replayed_event_id"] == str(record.id)
    assert _occurred_at(event) == record.timestamp
    assert event.correlation_id == str(record.correlation_id)


async def test_an_event_that_kept_when_it_occurred_still_says_so():
    occurred = datetime.now(UTC) - timedelta(days=5)
    record = _record(event_meta={"occurred_at": occurred.isoformat()}, correlation_id=None)

    (event,) = await _replay(record)

    assert _occurred_at(event) == occurred
    assert event.correlation_id == str(record.id)


async def test_a_replay_without_a_time_zone_is_in_utc(monkeypatch):
    """E975: a time without a zone was compared with one that has one, and the request
    answered 500."""
    asked: dict[str, Any] = {}

    async def _replayed(_self: Any, **window: Any) -> int:
        asked.update(window)
        return 0

    monkeypatch.setattr(EventService, "replay_and_publish", _replayed)
    monkeypatch.setattr("app.core.celery_app.acquire_solo_lock", lambda *_a, **_kw: "token")
    monkeypatch.setattr("app.core.celery_app.release_solo_lock", lambda *_a: None)
    start = datetime.now(UTC).replace(microsecond=0) - timedelta(hours=2)
    user = CurrentUser(
        user=User(id=uuid4(), organization_id=uuid4(), role="org_admin", email="a@example.com"),
        permissions=["*"],
    )

    for end in (None, start + timedelta(hours=1)):
        request = ReplayRequest(
            start_time=start.replace(tzinfo=None),
            end_time=end.replace(tzinfo=None) if end else None,
        )
        await replay_events(request, session=None, current_user=user)
        assert asked["start_time"] == start
        assert end is None or asked["end_time"] == end

    # One that names its zone keeps it.
    elsewhere = start.astimezone(timezone(timedelta(hours=2)))
    assert ReplayRequest(start_time=elsewhere).start_time == start
