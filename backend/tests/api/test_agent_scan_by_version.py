# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The Discovery page's deep scan is one the agent can finish.

Agent 1.0.4 ends every command after ten minutes and reports nothing of a scan it ended. The
page's "deep" ran as a quick scan there; sent as a full one, a /22 passed the ten minutes and
every host was lost. Such an agent gets the quick scan, and the job says so.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints.agents import run_interactive_scan
from app.api.v1.endpoints.discovery import (
    AgentScanRequest,
    get_agent_scan_status,
    start_agent_scan,
)
from app.core.dependencies import CurrentUser
from app.models.agents import AgentTask, RemoteAgent
from app.models.core import Organization, Site, User, UserRole
from app.schemas.agents import InteractiveScanRequest
from app.services.remote_agent import AgentRegistryService, AgentReport, AgentReportType


@pytest_asyncio.fixture
async def agent(db_session: AsyncSession) -> RemoteAgent:
    org = Organization(name=f"scan-{uuid4()}", slug=f"scan-{uuid4().hex[:8]}")
    db_session.add(org)
    await db_session.flush()
    site = Site(organization_id=org.id, name="Lab", slug=f"lab-{uuid4().hex[:6]}")
    db_session.add(site)
    await db_session.flush()
    row = RemoteAgent(
        agent_key=uuid4().hex,
        name="edge",
        organization_id=org.id,
        site_id=site.id,
        status="online",
        is_approved=True,
    )
    db_session.add(row)
    await db_session.commit()
    return row


@pytest.fixture
def user(agent: RemoteAgent) -> CurrentUser:
    account = User(
        id=uuid4(),
        email="admin@example.com",
        organization_id=agent.organization_id,
        role=UserRole.ORG_ADMIN,
        is_active=True,
    )
    return CurrentUser(account, ["discovery:run"])


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """The commands that go to the agent."""
    commands: list[Any] = []

    async def send_command(command: Any, wait_result: bool) -> None:
        commands.append(command)

    registry = SimpleNamespace(
        find_connection=lambda *_a, **_kw: SimpleNamespace(send_command=send_command),
        register_interactive_task=lambda _task: None,
        unregister_interactive_task=lambda _task: None,
    )
    monkeypatch.setattr(
        "app.api.v1.endpoints.agents.get_agent_registry", AsyncMock(return_value=registry)
    )
    bus = SimpleNamespace(publish=AsyncMock())
    monkeypatch.setattr("app.core.events.get_event_bus", lambda: bus)
    return commands


async def _scan(
    session: AsyncSession, agent: RemoteAgent, user: CurrentUser, scan_type: str, version: Any
) -> Any:
    agent.version = version
    await session.commit()
    request = AgentScanRequest(agent_id=agent.id, targets=["192.168.0.0/22"], scan_type=scan_type)
    return await start_agent_scan(request, user, session)


@pytest.mark.parametrize("version", ["1.0.4", "v1.0.4.0", "0.9", None, "unknown"])
async def test_an_older_agent_gets_the_quick_scan(
    db_session: AsyncSession, agent, user, sent, version: str | None
) -> None:
    started = await _scan(db_session, agent, user, "deep", version)

    assert [command.payload["scan_type"] for command in sent] == ["quick"]
    task = await db_session.get(AgentTask, started.task_id)
    assert task.task_data["scan_type"] == "quick"
    assert "quick scan" in started.message


@pytest.mark.parametrize("version", ["1.0.5", "1.1", "27.1.0"])
@pytest.mark.parametrize("scan_type", ["deep", "full"])
async def test_a_newer_agent_gets_the_full_scan(
    db_session: AsyncSession, agent, user, sent, scan_type: str, version: str
) -> None:
    started = await _scan(db_session, agent, user, scan_type, version)

    assert [command.payload["scan_type"] for command in sent] == ["full"]
    assert started.message == "Scan dispatched to agent 'edge'"
    assert (await get_agent_scan_status(started.task_id, user, db_session))["result"] is None


async def test_the_job_says_so_from_start_to_end(
    db_session: AsyncSession, agent, user, sent
) -> None:
    started = await _scan(db_session, agent, user, "deep", "1.0.4")
    service = AgentRegistryService.__new__(AgentRegistryService)
    progress = {"scanner": "ping", "progress": 40, "devices_found": 3}
    result = {"devices": [{"ip_address": "192.168.0.9"}], "total": 1}

    said = [(await get_agent_scan_status(started.task_id, user, db_session))["result"]]
    for kind, payload in (
        (AgentReportType.SCAN_PROGRESS, progress),
        (AgentReportType.SCAN_RESULT, result),
    ):
        report = AgentReport(type=kind, payload=payload, command_id=str(started.task_id))
        await service._apply_interactive_report(db_session, started.task_id, report)
        await db_session.commit()
        said.append((await get_agent_scan_status(started.task_id, user, db_session))["result"])

    assert all("Agent version 1.0.4" in job["note"] for job in said)
    assert (said[1]["devices_found"], said[2]["total"]) == (3, 1)


@pytest.mark.parametrize("scan_type", ["quick", "port", "camera"])
async def test_any_other_scan_is_sent_as_asked(
    db_session: AsyncSession, agent, user, sent, scan_type: str
) -> None:
    started = await _scan(db_session, agent, user, scan_type, "1.0.4")

    assert [command.payload["scan_type"] for command in sent] == [scan_type]
    assert started.message == "Scan dispatched to agent 'edge'"


# ── The scan started on the agent's own page ────────────────────


@pytest.mark.parametrize(
    ("version", "scan_type", "goes"),
    [
        ("1.0.4", "full", "quick"),
        (None, "full", "quick"),
        ("1.0.²", "full", "quick"),
        ("1.0.5", "full", "full"),
        ("1.0.4", "port", "port"),
    ],
)
async def test_the_agent_s_page_follows_the_same_rule(
    db_session: AsyncSession, agent, user, sent, version: str | None, scan_type: str, goes: str
) -> None:
    agent.version = version
    await db_session.commit()

    started = await run_interactive_scan(
        agent.id, InteractiveScanRequest(scan_type=scan_type), user, db_session
    )

    assert [command.payload["scan_type"] for command in sent] == [goes]
    task = await db_session.get(AgentTask, started.task_id)
    assert (task.task_data["scan_type"], started.scan_type) == (goes, goes)
    if goes == scan_type:
        assert (task.result, started.message) == (None, "Scan dispatched to agent 'edge'")
    else:
        assert task.result["note"] in started.message
        assert "quick scan" in task.result["note"]
