# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""SORT row 144 (G10-3-M13): a distribution run's lifecycle event was fire-and-forget.

``gateway.distribution.completed`` / ``.failed`` was published once and forgotten: a
publish that reached no other process (the API's automation, when a worker publishes)
or a worker that stopped before it lost the event, and an automation waiting for the
run's end never ran. The record now holds the event as owed in the transaction that
records the end; a publish that reached another process clears the mark, and the lock
cleanup publishes what is still owed under the event's own id.

No database: the record is a namespace, the session a recorder. The database side is
in ``test_gateway_distribution_groups.py``.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

import app.modules.gateway.services.distribution_service as mod
from app.core.events import EventNotDelivered
from app.modules.gateway.models import DistributionStatus
from app.modules.gateway.services.distribution_service import DistributionService


class _Bus:
    """The event bus: what was published, and with which keywords; ``reaches`` says
    whether a publish reached another process."""

    def __init__(self, reaches: bool | list[bool] = True) -> None:
        self.reaches = reaches
        self.published: list[Any] = []
        self.keywords: list[dict[str, Any]] = []

    async def publish(self, event: Any, **kwargs: Any) -> None:
        self.keywords.append(kwargs)
        reaches = self.reaches.pop(0) if isinstance(self.reaches, list) else self.reaches
        if not reaches:
            raise EventNotDelivered(f"{event.event_type} reached no subscriber")
        self.published.append(event)


class _Session:
    """A session that answers the sweep's select with ``records`` and records the
    statements, commits and rollbacks in order."""

    def __init__(self, records: list[Any] | None = None) -> None:
        self.records = records or []
        self.log: list[Any] = []

    async def execute(self, stmt: Any) -> Any:
        if getattr(stmt, "is_select", False):
            self.log.append("select")
            rows = list(self.records)
            return SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: rows))
        self.log.append(("update", stmt.compile().params))
        return SimpleNamespace()

    async def commit(self) -> None:
        self.log.append("commit")

    async def rollback(self) -> None:
        self.log.append("rollback")


def _record(status: str = DistributionStatus.COMPLETED, **over: Any) -> SimpleNamespace:
    now = datetime.now(UTC)
    fields: dict[str, Any] = {
        "id": uuid4(),
        "organization_id": uuid4(),
        "site_id": uuid4(),
        "resource_type": "vlan",
        "resource_id": uuid4(),
        "action": "create",
        "status": status,
        "step_results": [{"status": "success"}],
        "rollback_plan": None,
        "completed_at": now,
        "created_at": now - timedelta(minutes=1),
        "lifecycle_announce_after": None,
        "lifecycle_announce_status": None,
    }
    fields.update(over)
    return SimpleNamespace(**fields)


@pytest.fixture
def bus(monkeypatch: pytest.MonkeyPatch) -> _Bus:
    the_bus = _Bus()
    monkeypatch.setattr(mod, "get_event_bus", lambda: the_bus)
    return the_bus


async def test_an_end_no_other_process_heard_stays_owed(bus: _Bus) -> None:
    bus.reaches = False
    record = _record()
    before = datetime.now(UTC)

    await DistributionService(db=_Session())._publish_lifecycle(record)  # does not raise

    assert bus.published == []
    assert record.lifecycle_announce_after is not None
    assert record.lifecycle_announce_after >= before + mod.LIFECYCLE_ANNOUNCE_CLAIM


async def test_an_end_another_process_heard_is_owed_no_more(bus: _Bus) -> None:
    record = _record()

    await DistributionService(db=_Session())._publish_lifecycle(record)

    assert [e.payload["distribution_id"] for e in bus.published] == [str(record.id)]
    # Required to reach another process: a worker's publish that reached none was lost.
    assert bus.keywords == [{"fanout_required": True}]
    assert record.lifecycle_announce_after is None


async def test_one_runs_end_is_one_event_however_often_it_is_published(bus: _Bus) -> None:
    record = _record()
    svc = DistributionService(db=_Session())

    await svc._publish_lifecycle(record)
    await svc._publish_lifecycle(record)
    failed = _record(DistributionStatus.FAILED, id=record.id)
    await svc._publish_lifecycle(failed)

    first, again, other = bus.published
    assert first.id == again.id
    assert other.id != first.id  # another end of the record is another event
    # Published again later: automation reads when the run ended, not when it was sent.
    assert first.metadata == {"occurred_at": record.completed_at.isoformat()}


async def test_a_rebuilt_runs_end_stays_owed_until_one_publish_reaches(bus: _Bus) -> None:
    record = _record()
    owed_at = datetime.now(UTC) + mod.LIFECYCLE_ANNOUNCE_CLAIM
    session = _Session()
    svc = DistributionService(db=session)
    event = svc._lifecycle_event(record)

    bus.reaches = False
    svc._recovered_events = [(record.id, owed_at, event)]
    await svc.publish_recovered()
    assert session.log == []  # still owed: the sweep sends it

    bus.reaches = True
    svc._recovered_events = [(record.id, owed_at, event)]
    await svc.publish_recovered()
    (kind, params), commit = session.log
    assert kind == "update" and commit == "commit"
    # Cleared only while the mark is the one this attempt set.
    assert set(params.values()) >= {record.id, owed_at}
    assert params.get("lifecycle_announce_after") is None


async def test_the_sweep_claims_then_publishes_the_owed_events(bus: _Bus) -> None:
    now = datetime.now(UTC)
    stale = _record(completed_at=now - timedelta(hours=13), lifecycle_announce_after=now)
    first = _record(lifecycle_announce_after=now)
    second = _record(lifecycle_announce_after=now)
    session = _Session([stale, first, second])
    bus.reaches = [True, False]

    sent = await DistributionService(db=session).announce_owed()

    assert sent == 1
    assert [e.payload["distribution_id"] for e in bus.published] == [str(first.id)]
    # The claims are committed before anything is published.
    assert session.log[:2] == ["select", "commit"]
    # One past the give-up horizon is dropped, not published.
    assert stale.lifecycle_announce_after is None
    # The one that went out is cleared; the one that did not keeps its claim.
    assert [entry[0] for entry in session.log[2:] if isinstance(entry, tuple)] == ["update"]
    assert second.lifecycle_announce_after is not None
    assert second.lifecycle_announce_after > now


async def test_the_lock_cleanup_publishes_the_owed_events(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.modules.gateway.tasks.distribution_tasks as tasks

    class _Ctx:
        async def __aenter__(self) -> Any:
            return SimpleNamespace(commit=AsyncMock())

        async def __aexit__(self, *exc: Any) -> bool:
            return False

    monkeypatch.setattr(tasks, "AsyncSessionLocal", lambda: _Ctx())
    monkeypatch.setattr(DistributionService, "cleanup_expired_locks", AsyncMock(return_value=0))
    monkeypatch.setattr(DistributionService, "recover_interrupted", AsyncMock(return_value=0))
    monkeypatch.setattr(DistributionService, "publish_recovered", AsyncMock())
    monkeypatch.setattr(DistributionService, "announce_owed", AsyncMock(return_value=3))

    assert await tasks._cleanup_locks() == {"cleaned": 0, "recovered": 0, "announced": 3}


def test_a_runs_end_is_an_event_published_again() -> None:
    """Each process remembers its id for the retry horizon, as an alert's."""
    from app.core.events import REPUBLISHED_EVENT_TYPES

    assert {"gateway.distribution.completed", "gateway.distribution.failed"} <= (
        REPUBLISHED_EVENT_TYPES
    )


async def test_a_run_rolled_back_before_the_sweep_is_announced_as_it_ended(bus: _Bus) -> None:
    """12-19 review: the sweep built the event from the status at sweep time, so a run
    rolled back meanwhile was announced as failed and its completion never went out."""
    record = _record()
    bus.reaches = False
    await DistributionService(db=_Session())._publish_lifecycle(record)
    assert record.lifecycle_announce_status == "completed"
    record.status = DistributionStatus.ROLLED_BACK  # a rollback, before the sweep
    record.lifecycle_announce_after = datetime.now(UTC)
    bus.reaches = True

    assert await DistributionService(db=_Session([record])).announce_owed() == 1

    (event,) = bus.published
    assert event.event_type == "gateway.distribution.completed"
    assert event.payload["status"] == "completed"
    assert event.id == DistributionService._lifecycle_event(_record(id=record.id)).id


async def test_an_end_owed_before_the_upgrade_is_announced_as_it_stands(bus: _Bus) -> None:
    now = datetime.now(UTC)
    record = _record(DistributionStatus.FAILED, lifecycle_announce_after=now)

    assert await DistributionService(db=_Session([record])).announce_owed() == 1

    assert [e.event_type for e in bus.published] == ["gateway.distribution.failed"]
