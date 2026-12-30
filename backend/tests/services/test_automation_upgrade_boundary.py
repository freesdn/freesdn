# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An event made before this installation's durable runs began starts no run (G03-3).

The previous release kept no durable record of an event it ran, only a Valkey claim
of 300 seconds. A retry of that event published after the upgrade (the same id and
time) came once the claim was gone and ran its actions again.
Migration 058 records when this release's durable runs began; an event made
before then starts no run, whatever Valkey says.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest_asyncio
from sqlalchemy import delete, select

from app.models.platform_settings import PlatformSetting
from app.services.automation import RUNS_SINCE_KEY, _runs_since
from tests.services.test_automation_durable_runs import _action, _runs, world  # noqa: F401


@pytest_asyncio.fixture
async def began(db_session):
    """Sets when durable runs began, and puts the row back as it was after."""
    kept = (
        await db_session.execute(
            select(PlatformSetting.value).where(PlatformSetting.key == RUNS_SINCE_KEY)
        )
    ).scalar_one_or_none()

    async def at(when: datetime | None) -> None:
        await db_session.execute(
            delete(PlatformSetting).where(PlatformSetting.key == RUNS_SINCE_KEY)
        )
        if when is not None:
            db_session.add(PlatformSetting(key=RUNS_SINCE_KEY, value={"at": when.isoformat()}))
        await db_session.commit()

    yield at
    await at(_runs_since(kept) if kept is not None else None)


async def _deliver(w: Any, made: datetime, event_id: str = "event-1") -> None:
    await w.runtime.process_event(
        "device.up",
        {"device": "sw1"},
        event_id=event_id,
        event_org_id=str(w.org.id),
        event_time=made,
    )
    await w.drain()


async def test_an_event_made_before_runs_began_starts_no_run(
    db_session,
    world,  # noqa: F811
    began,
) -> None:
    """The previous release's claim is gone: nothing here says it ran the event."""
    await world.rule(_action(1))
    since = datetime.now(UTC) - timedelta(minutes=1)
    await began(since)

    await _deliver(world, since - timedelta(minutes=6))

    assert await _runs(db_session) == []
    assert world.effects == []


async def test_an_event_made_after_runs_began_runs(
    db_session,
    world,  # noqa: F811
    began,
) -> None:
    await world.rule(_action(1))
    since = datetime.now(UTC) - timedelta(minutes=10)
    await began(since)

    await _deliver(world, since + timedelta(seconds=1))

    assert world.effects == [1]


async def test_a_time_without_a_zone_is_read_as_utc(
    db_session,
    world,  # noqa: F811
    began,
) -> None:
    await world.rule(_action(1))
    since = datetime.now(UTC) - timedelta(minutes=1)
    await began(since)

    await _deliver(world, (since - timedelta(seconds=30)).replace(tzinfo=None))

    assert world.effects == []


async def test_without_a_recorded_start_an_event_runs_as_before(
    db_session,
    world,  # noqa: F811
    began,
) -> None:
    await world.rule(_action(1))
    await began(None)

    await _deliver(world, datetime.now(UTC) - timedelta(hours=1))

    assert world.effects == [1]


async def test_a_database_that_cannot_say_runs_nothing(
    db_session,
    world,  # noqa: F811
    began,
    monkeypatch,
) -> None:
    from contextlib import asynccontextmanager

    import app.db.session as db_module

    await world.rule(_action(1))
    await began(datetime.now(UTC) - timedelta(hours=1))
    world.runtime._since = None  # read again, not the cached answer

    # Only the boundary's own read (its platform setting, by key) fails; every other read
    # works, so a run that the boundary let through would run, and a boundary not asked
    # at all leaves the read unmade (a failure on the first session landed on
    # the rule read, and the test passed with the check removed).
    real = db_module.AsyncSessionLocal
    asked = {"setting": 0}

    @asynccontextmanager
    async def _setting_down():
        async with real() as session:
            execute = session.execute

            async def _execute(statement, *args, **kwargs):
                if RUNS_SINCE_KEY in statement.compile().params.values():
                    asked["setting"] += 1
                    raise ConnectionError("database down")
                return await execute(statement, *args, **kwargs)

            session.execute = _execute
            try:
                yield session
            finally:
                del session.execute

    monkeypatch.setattr(db_module, "AsyncSessionLocal", _setting_down)

    await world.runtime.process_event(
        "device.up",
        {"device": "sw1"},
        event_id="event-1",
        event_org_id=str(world.org.id),
        event_time=datetime.now(UTC),
    )
    await world.drain()

    assert asked["setting"] == 1
    assert world.effects == []


async def test_an_event_republished_after_the_upgrade_keeps_when_it_happened(
    db_session,
    world,  # noqa: F811
    began,
) -> None:
    """An alert's resolution announced before the upgrade and published again after it
    has a new publish time: the boundary reads when it happened."""
    await world.rule(_action(1))
    since = datetime.now(UTC) - timedelta(minutes=1)
    await began(since)

    await world.runtime.process_event(
        "device.up",
        {"device": "sw1"},
        event_id="event-1",
        event_org_id=str(world.org.id),
        event_time=datetime.now(UTC),
        occurred_at=since - timedelta(minutes=6),
    )
    await world.drain()

    assert await _runs(db_session) == []
    assert world.effects == []


def test_the_occurred_at_metadata_is_read_from_the_event() -> None:
    from types import SimpleNamespace

    from app.services.automation import _occurred_at

    at = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
    assert _occurred_at(SimpleNamespace(metadata={"occurred_at": at.isoformat()})) == at
    assert _occurred_at(SimpleNamespace(metadata={"occurred_at": "2026-12-16T12:00:00"})) == at
    assert _occurred_at(SimpleNamespace(metadata={"occurred_at": "soon"})) is None
    assert _occurred_at(SimpleNamespace(metadata={})) is None


async def test_a_resolution_event_says_when_the_alert_resolved(monkeypatch) -> None:
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    from uuid import uuid4

    import app.services.alert_rules as alert_rules

    bus = SimpleNamespace(publish=AsyncMock())
    monkeypatch.setattr(alert_rules, "get_event_bus", lambda: bus)
    resolved = datetime(2026, 12, 16, 9, 30, tzinfo=UTC)
    alert = SimpleNamespace(
        id=uuid4(),
        resolved_by=None,
        resolved_at=resolved,
        organization_id=uuid4(),
        rule_id=None,
        severity="warning",
        title="t",
        message="m",
        device_id=None,
        site_id=None,
    )

    await alert_rules.AlertRuleService(None)._publish_resolved(alert)

    (event,), _ = bus.publish.await_args
    assert event.metadata == {"occurred_at": resolved.isoformat()}
