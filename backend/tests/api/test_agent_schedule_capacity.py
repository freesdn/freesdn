# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""No agent is given more schedules than it loads. Real PostgreSQL.

An agent loads its first 50 schedules and skips the rest; the API saved a 51st and
listed it, and it never ran (baseline review B33). Saving or switching on a schedule
that would give an agent of the site a 51st is a 409 now; a schedule switched off,
deleted, or pinned to another agent does not count. Fails on the old code, which saved
the 51st.
"""

from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select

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
async def full_site(db_session, monkeypatch: pytest.MonkeyPatch):
    """A site whose agents each run 50 schedules: 49 site-wide and one pinned."""
    org = Organization(id=uuid4(), name="Cap", slug="cap-" + uuid4().hex[:10])
    db_session.add(org)
    await db_session.flush()
    site = Site(id=uuid4(), organization_id=org.id, name="Core", slug="core-" + uuid4().hex[:8])
    db_session.add(site)
    await db_session.flush()
    agents = []
    for name in ("edge-a", "edge-b"):
        agent = RemoteAgent(
            id=uuid4(),
            agent_key=uuid4().hex + uuid4().hex,
            organization_id=org.id,
            site_id=site.id,
            name=name,
            status="offline",
            is_approved=True,
            is_enabled=True,
        )
        db_session.add(agent)
        agents.append(agent)
    await db_session.flush()
    for i in range(49):
        db_session.add(
            AgentSchedule(organization_id=org.id, site_id=site.id, name=f"s{i}", cron="0 3 * * *")
        )
    for agent in agents:
        db_session.add(
            AgentSchedule(
                organization_id=org.id,
                site_id=site.id,
                agent_id=agent.id,
                name=f"pinned-{agent.name}",
                cron="0 4 * * *",
            )
        )
    # Neither of these counts.
    db_session.add(
        AgentSchedule(
            organization_id=org.id, site_id=site.id, name="off", cron="0 5 * * *", enabled=False
        )
    )
    db_session.add(
        AgentSchedule(
            organization_id=org.id,
            site_id=site.id,
            name="gone",
            cron="0 5 * * *",
            deleted_at=datetime.now(UTC),
        )
    )
    await db_session.commit()
    monkeypatch.setattr(agent_schedules, "push_schedules_to_agents", AsyncMock())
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
    return site, agents, user


async def test_a_51st_schedule_for_an_agent_is_refused(db_session, full_site) -> None:
    site, (agent_a, _b), user = full_site
    for payload in (
        AgentScheduleIn(name="one-more", cron="0 6 * * *"),
        AgentScheduleIn(name="one-more", cron="0 6 * * *", agent_id=agent_a.id),
    ):
        with pytest.raises(HTTPException) as refused:
            await create_schedule(payload, site.id, db_session, user)
        assert refused.value.status_code == 409
        assert "at most 50 schedules" in refused.value.detail


async def test_a_schedule_saved_off_is_accepted_and_switching_it_on_is_refused(
    db_session, full_site
) -> None:
    site, _agents, user = full_site
    saved = await create_schedule(
        AgentScheduleIn(name="spare", cron="0 6 * * *", enabled=False), site.id, db_session, user
    )
    assert saved.enabled is False

    with pytest.raises(HTTPException) as refused:
        await update_schedule_endpoint(
            saved.id,
            AgentScheduleIn(name="spare", cron="0 6 * * *", enabled=True),
            db_session,
            user,
        )
    assert refused.value.status_code == 409


async def test_an_edit_that_adds_nothing_is_accepted(db_session, full_site) -> None:
    """A schedule already running moves no agent past 50 by changing its time; moving
    a pinned one to an agent that already runs 50 is refused."""
    site, (agent_a, agent_b), user = full_site
    pinned = (
        await db_session.execute(
            select(AgentSchedule).where(
                AgentSchedule.site_id == site.id, AgentSchedule.name == "pinned-edge-a"
            )
        )
    ).scalar_one()
    answer = await update_schedule_endpoint(
        pinned.id,
        AgentScheduleIn(name="pinned-edge-a", cron="0 7 * * *", agent_id=agent_a.id),
        db_session,
        user,
    )
    assert answer.cron == "0 7 * * *"

    # Moving it to edge-b would give edge-b 51.
    with pytest.raises(HTTPException):
        await update_schedule_endpoint(
            pinned.id,
            AgentScheduleIn(name="pinned-edge-a", cron="0 7 * * *", agent_id=agent_b.id),
            db_session,
            user,
        )
