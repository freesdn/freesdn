# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Turning an agent schedule off and on keeps its notification settings.

PATCH /agents/schedules/{id} overwrote every field, and the page's
enable/disable toggle sends the schedule without its notification settings, so a
toggle cleared the schedule's notification channels and thresholds (agent walk on
the lab, 2026-12-10). Only what the caller sends changes now. A name clash is a
clean 409: create sent the database's own error text (the SQL statement),
and a rename onto another schedule's name answered 500. Real PostgreSQL.
"""

from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from app.api.v1.endpoints import agent_schedules
from app.api.v1.endpoints.agent_schedules import (
    AgentScheduleIn,
    create_schedule,
    update_schedule_endpoint,
)
from app.core.dependencies import CurrentUser
from app.models.agents import AgentSchedule, RemoteAgent
from app.models.core import Organization, Site, User


@pytest.fixture
async def schedule(db_session, monkeypatch: pytest.MonkeyPatch):
    org = Organization(id=uuid4(), name="Toggle", slug="toggle-" + uuid4().hex[:10])
    db_session.add(org)
    await db_session.flush()
    site = Site(id=uuid4(), organization_id=org.id, name="Core", slug="core-" + uuid4().hex[:8])
    db_session.add(site)
    await db_session.flush()
    row = AgentSchedule(
        organization_id=org.id,
        site_id=site.id,
        name="nightly",
        scan_type="quick",
        cron="0 3 * * *",
        targets=["10.0.0.0/30"],
        notification_channels={"email": {"to": ["noc@example.com"]}},
        notify_on_failure=True,
        notify_on_new_devices=3,
    )
    db_session.add(row)
    await db_session.commit()
    push = AsyncMock()
    monkeypatch.setattr(agent_schedules, "push_schedules_to_agents", push)
    user = CurrentUser(
        user=User(
            id=uuid4(),
            email=f"{uuid4().hex[:10]}@example.com",
            organization_id=org.id,
            role="org_admin",
            hashed_password="x",
            is_active=True,
        ),
        permissions=["*"],
    )
    return row, user, push


async def test_the_pages_toggle_keeps_the_notification_settings(db_session, schedule) -> None:
    row, user, push = schedule
    # Exactly what AgentSchedulesPanel's toggle sends.
    toggle = AgentScheduleIn(
        name=row.name,
        scan_type=row.scan_type,
        cron=row.cron,
        targets=row.targets,
        interface=None,
        enabled=False,
        agent_id=None,
    )

    answer = await update_schedule_endpoint(row.id, toggle, db_session, user)

    assert answer.enabled is False
    assert answer.notification_channels == {"email": {"to": ["noc@example.com"]}}
    assert answer.notify_on_failure is True
    assert answer.notify_on_new_devices == 3
    push.assert_awaited_once_with(db_session, site_id=row.site_id)


def test_a_schedule_with_a_metadata_address_in_its_network_can_be_switched_off() -> None:
    """E1552 refuses such a network for an agent's scan. One stored before could not be saved
    at all then, not even switched off."""
    stored = {"name": "s", "cron": "0 6 * * 0", "targets": ["100.100.100.0/24"]}
    assert AgentScheduleIn(**stored, enabled=False).targets == ["100.100.100.0/24"]
    with pytest.raises(ValidationError, match="includes the cloud-metadata address"):
        AgentScheduleIn(**stored)
    with pytest.raises(ValidationError):
        AgentScheduleIn(**{**stored, "targets": ["169.254.169.254"]}, enabled=False)


async def test_switching_on_asks_for_the_targets_that_are_stored(db_session, schedule) -> None:
    """Switched off, a schedule takes a network with a cloud-metadata address. Switched on
    without its targets, it kept that one, and the agent asked the address."""
    row, user, push = schedule
    kept = {"name": row.name, "cron": row.cron}
    off = AgentScheduleIn(**kept, targets=["100.100.100.0/24"], enabled=False)
    await update_schedule_endpoint(row.id, off, db_session, user)
    push.reset_mock()

    with pytest.raises(HTTPException) as refused:
        await update_schedule_endpoint(
            row.id, AgentScheduleIn(**kept, enabled=True), db_session, user
        )

    assert refused.value.status_code == 422
    assert "includes the cloud-metadata address" in refused.value.detail
    await db_session.refresh(row)
    assert row.enabled is False
    push.assert_not_awaited()
    fixed = AgentScheduleIn(**kept, targets=["100.100.100.0/26"], enabled=True)
    assert (await update_schedule_endpoint(row.id, fixed, db_session, user)).enabled is True


async def test_a_notification_setting_the_caller_sends_still_changes(db_session, schedule) -> None:
    row, user, _push = schedule
    change = AgentScheduleIn(
        name=row.name,
        cron=row.cron,
        notification_channels={},
        notify_on_failure=False,
        notify_on_new_devices=0,
    )

    answer = await update_schedule_endpoint(row.id, change, db_session, user)

    assert (answer.notification_channels, answer.notify_on_failure) == ({}, False)
    assert answer.notify_on_new_devices == 0
    assert answer.targets == ["10.0.0.0/30"], "a field the caller left out changed"


async def test_a_second_schedule_of_the_same_name_is_a_clean_409(db_session, schedule) -> None:
    row, user, _push = schedule
    clash = AgentScheduleIn(
        name=row.name,
        cron="0 5 * * *",
        notification_channels={"webhook": {"url": "https://hooks.example.com/T0/secret"}},
    )

    with pytest.raises(HTTPException) as refused:
        await create_schedule(clash, row.site_id, db_session, user)

    assert refused.value.status_code == 409
    assert refused.value.detail == "Schedule name already in use for this site"


async def test_renaming_onto_another_schedules_name_is_a_409(db_session, schedule) -> None:
    row, user, _push = schedule
    other = await create_schedule(
        AgentScheduleIn(name="weekly", cron="0 6 * * 0"), row.site_id, db_session, user
    )

    with pytest.raises(HTTPException) as refused:
        await update_schedule_endpoint(
            other.id, AgentScheduleIn(name=row.name, cron="0 6 * * 0"), db_session, user
        )

    assert refused.value.status_code == 409


async def test_a_schedule_of_a_deleted_agent_can_be_switched_off(db_session, schedule) -> None:
    """E1236: every edit was refused with 400, so it stayed on for an agent that is gone."""
    row, user, _push = schedule
    agent = RemoteAgent(
        organization_id=row.organization_id,
        site_id=row.site_id,
        name="gone",
        agent_key=uuid4().hex,
        deleted_at=datetime.now(UTC),
    )
    db_session.add(agent)
    await db_session.flush()
    row.agent_id = agent.id
    await db_session.commit()

    def _toggle(on: bool) -> AgentScheduleIn:
        return AgentScheduleIn(name=row.name, cron=row.cron, enabled=on, agent_id=row.agent_id)

    answer = await update_schedule_endpoint(row.id, _toggle(False), db_session, user)
    assert answer.enabled is False
    with pytest.raises(HTTPException) as refused:
        await update_schedule_endpoint(row.id, _toggle(True), db_session, user)
    assert refused.value.status_code == 400
    assert "was deleted" in refused.value.detail
