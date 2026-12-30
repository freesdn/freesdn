# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A command for an agent reaches it whichever API process handled the request.

An agent's socket lives in one API process, and pro and max run several. Every
command looked the socket up in the receiving process only, so on the lab
(2026-12-10, two workers) 4 of 10 concurrent scans answered 409 "Agent has no
active WebSocket connection" for an online agent and 12 of 12 schedule pushes
went nowhere. Two cross-instance buses on the run's Valkey stand for two API
processes: the request lands on A, the socket is held by B. Real PostgreSQL for
the schedule push.
"""

from __future__ import annotations

import asyncio
import hashlib
from contextlib import nullcontext
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.api.v1.endpoints import agent_schedules
from app.api.v1.endpoints import agents as agents_endpoint
from app.api.v1.endpoints import websocket as ws
from app.api.v1.endpoints.agent_schedules import push_schedules_to_agents
from app.core.config import settings
from app.services import websocket_pubsub
from app.services.remote_agent import (
    AgentCommand,
    AgentCommandType,
    AgentInfo,
    AgentNotFoundError,
    AgentRegistryService,
    CommandResult,
    RemoteAgentConnection,
)
from app.services.websocket_pubsub import _CONTROL_CHANNEL, WSCrossInstanceBus


class _HeldSocket:
    """The agent's connection as B holds it: records what it was told to send."""

    def __init__(self, agent_id: str, site_id: Any) -> None:
        self.info = AgentInfo(agent_id=agent_id, site_id=site_id, site_name="Core")
        self.sent: list[AgentCommand] = []

    async def send_command(self, command: AgentCommand, wait_result: bool = True):
        self.sent.append(command)
        if wait_result:
            return CommandResult(command_id=command.id, success=True, result={"answer": 42})
        return None


@pytest.fixture
async def processes(monkeypatch: pytest.MonkeyPatch):
    if not settings.REDIS_URL:
        pytest.skip("needs the run's Valkey")
    from app.core.redis_client import get_async_redis

    monkeypatch.setattr(websocket_pubsub, "AGENT_RELAY_ACK_TIMEOUT_SEC", 0.5)
    a_registry, b_registry = AgentRegistryService(None), AgentRegistryService(None)
    a_bus = WSCrossInstanceBus(str(settings.REDIS_URL))
    b_bus = WSCrossInstanceBus(str(settings.REDIS_URL))
    # This test process is A: the request is handled here.
    monkeypatch.setattr(agents_endpoint, "_agent_registry", a_registry)
    monkeypatch.setattr(websocket_pubsub, "_singleton", a_bus)

    async def b_control(payload: dict[str, Any]) -> None:
        with monkeypatch.context() as m:
            m.setattr(agents_endpoint, "_agent_registry", b_registry)
            m.setattr(websocket_pubsub, "_singleton", b_bus)
            await ws.handle_ws_control(payload)

    await a_bus.connect(on_targeted=AsyncMock(), on_control=AsyncMock())
    await b_bus.connect(on_targeted=AsyncMock(), on_control=b_control)
    probe = get_async_redis()
    try:
        for _ in range(100):
            (_, count), *_ = await probe.pubsub_numsub(_CONTROL_CHANNEL)
            if count >= 2:
                break
            await asyncio.sleep(0.02)
        assert count >= 2, "the two subscribers never reached Valkey"
        yield SimpleNamespace(a=a_registry, b=b_registry)
    finally:
        await a_bus.disconnect()
        await b_bus.disconnect()
        await probe.aclose()


def _hold_on_b(processes, site_id=None) -> _HeldSocket:
    agent_id, site_id = str(uuid4()), site_id or uuid4()
    held = _HeldSocket(agent_id, site_id)
    processes.b._connections[agent_id] = held
    return held


async def test_a_scan_handled_on_a_reaches_the_agent_held_on_b(processes) -> None:
    held = _hold_on_b(processes)
    command = AgentCommand(type=AgentCommandType.SCAN_NETWORK, payload={"targets": ["10.0.0.1/32"]})

    connection = processes.a.find_connection(
        held.info.agent_id, held.info.site_id, db_status="online"
    )
    assert isinstance(connection, RemoteAgentConnection)
    processes.a.register_interactive_task(command.id)
    assert await connection.send_command(command, wait_result=False) is None

    assert [(c.id, c.type, c.payload) for c in held.sent] == [
        (command.id, AgentCommandType.SCAN_NETWORK, {"targets": ["10.0.0.1/32"]})
    ]
    # The agent's reports arrive on B, so B must know the task is interactive.
    assert processes.b.is_interactive_task(command.id)


async def test_a_command_that_wants_its_result_gets_it_from_b(processes) -> None:
    held = _hold_on_b(processes)
    connection = processes.a.find_connection(
        held.info.agent_id, held.info.site_id, db_status="online"
    )

    result = await connection.send_command(
        AgentCommand(type=AgentCommandType.REPORT_STATUS), wait_result=True
    )

    assert (result.success, result.result) == (True, {"answer": 42})


async def test_no_process_holding_the_socket_is_an_honest_not_connected(processes) -> None:
    connection = processes.a.find_connection(str(uuid4()), uuid4(), db_status="online")

    with pytest.raises(AgentNotFoundError):
        await connection.send_command(AgentCommand(), wait_result=False)


async def test_b_refuses_a_command_naming_another_site(processes) -> None:
    held = _hold_on_b(processes)
    connection = processes.a.find_connection(held.info.agent_id, uuid4(), db_status="online")

    with pytest.raises(AgentNotFoundError):
        await connection.send_command(AgentCommand(), wait_result=False)
    assert held.sent == []


async def test_an_offline_agent_is_refused_before_anything_is_sent(processes) -> None:
    held = _hold_on_b(processes)

    assert (
        processes.a.find_connection(held.info.agent_id, held.info.site_id, db_status="offline")
        is None
    )
    # The process that holds the socket answers for itself, whatever the row says.
    assert (
        processes.b.find_connection(held.info.agent_id, held.info.site_id, db_status="offline")
        is held
    )


async def test_a_schedule_saved_on_a_is_pushed_to_the_agent_held_on_b(
    processes, db_session, monkeypatch
) -> None:
    from app.models.agents import AgentSchedule, RemoteAgent
    from app.models.core import Organization, Site

    org = Organization(id=uuid4(), name="Relay", slug="relay-" + uuid4().hex[:10])
    db_session.add(org)
    await db_session.flush()
    site = Site(id=uuid4(), organization_id=org.id, name="Core", slug="core-" + uuid4().hex[:8])
    db_session.add(site)
    await db_session.flush()
    agent = RemoteAgent(
        id=uuid4(),
        agent_key=hashlib.sha256(uuid4().bytes).hexdigest(),
        organization_id=org.id,
        site_id=site.id,
        name="relay-agent",
        status="online",
        is_approved=True,
        is_enabled=True,
    )
    db_session.add(agent)
    await db_session.flush()
    db_session.add(
        AgentSchedule(
            organization_id=org.id,
            site_id=site.id,
            agent_id=agent.id,
            name="nightly",
            scan_type="quick",
            cron="0 3 * * *",
            targets=["10.0.0.0/30"],
        )
    )
    await db_session.flush()
    held = _HeldSocket(str(agent.id), site.id)
    processes.b._connections[str(agent.id)] = held

    # The push reads in a session of its own, which does not see this test's rows.
    monkeypatch.setattr("app.db.async_session_factory", lambda: nullcontext(db_session))

    await push_schedules_to_agents(db_session, site_id=site.id, agent_id=agent.id)
    await asyncio.gather(*list(agent_schedules._ANSWER_READS))

    assert [c.type for c in held.sent] == [AgentCommandType.UPDATE_SCHEDULE]
    assert [s["name"] for s in held.sent[0].payload["schedules"]] == ["nightly"]
