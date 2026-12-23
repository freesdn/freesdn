# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A scan the agent could not finish is recorded as such, with what it found.

E355: a scan that ran out of time lost everything it had found. The agent now sends the
hosts with ``status: failed`` and the reason, the words a scheduled run already uses.
E371: an agent's error report says why under ``message``; the command's answer read
``error`` and told the operator nothing.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.api.v1.endpoints import agents, discovery
from app.services import remote_agent as ra
from app.services.remote_agent import AgentConnection, AgentInfo, AgentReport, AgentReportType

AGENT_ID = str(uuid4())


class _Db:
    def __init__(self, task) -> None:
        self.task = task

    async def execute(self, _statement):
        return SimpleNamespace(scalar_one_or_none=lambda: self.task)


def _task(status: str = "running"):
    return SimpleNamespace(
        id=uuid4(),
        agent_id=AGENT_ID,
        status=status,
        progress=40,
        result={"scanner": "ping", "devices_found": 1},
        started_at=None,
        completed_at=None,
        error_message=None,
    )


async def _apply(task, kind: AgentReportType, payload: dict) -> bool:
    registry = ra.AgentRegistryService.__new__(ra.AgentRegistryService)
    report = AgentReport(type=kind, payload=payload, command_id=str(task.id))
    report.agent_id = AGENT_ID
    return await registry._apply_interactive_report(_Db(task), task.id, report)


FOUND = [{"ip_address": "192.0.2.5"}]
STOPPED = "Stopped after 1800 seconds"


async def test_a_scan_out_of_time_keeps_its_hosts_and_says_why() -> None:
    task = _task()
    payload = {"devices": FOUND, "total": 1, "status": "failed", "error": STOPPED}

    assert await _apply(task, AgentReportType.SCAN_RESULT, payload) is True
    # The error that ends the command follows it and changes nothing.
    await _apply(task, AgentReportType.ERROR, {"message": "Command timed out"})

    assert task.status == "failed"
    assert task.error_message == STOPPED
    assert task.result == {"devices": FOUND, "total": 1}
    assert ra._result_recorded(task), "the agent's replay would save the hosts again"


async def test_a_finished_scan_is_still_completed() -> None:
    task = _task()
    await _apply(task, AgentReportType.SCAN_RESULT, {"devices": FOUND, "total": 1})
    assert (task.status, task.error_message) == ("completed", None)


async def test_a_late_result_is_still_saved_for_a_task_given_up_on() -> None:
    """The sweep marks a task failed after 30 minutes; it has no hosts recorded yet."""
    task = _task(status="failed")
    assert not ra._result_recorded(task)


@pytest.mark.parametrize("key", ["message", "error"])
async def test_the_answer_to_a_command_says_why_it_failed(key: str) -> None:
    connection = AgentConnection.__new__(AgentConnection)
    connection.info = AgentInfo(agent_id=AGENT_ID, site_id=uuid4(), site_name="Lab")
    connection._report_handlers = {}
    future = asyncio.get_running_loop().create_future()
    connection._pending_commands = {"cmd-1": future}

    await connection._handle_report(
        AgentReport(
            type=AgentReportType.ERROR, payload={key: "no route to host"}, command_id="cmd-1"
        )
    )

    answer = future.result()
    assert answer.success is False
    assert answer.error == "no route to host"


async def test_a_scan_from_the_discovery_page_gets_the_agents_whole_limit(monkeypatch) -> None:
    """Five minutes ended a port scan of one /24 before it was half done. The agent stops
    a command after 30 minutes, so that is what the server gives it."""
    org = uuid4()
    agent = SimpleNamespace(
        id=uuid4(),
        organization_id=org,
        site_id=None,
        status="online",
        name="lab",
        version="1.1.0",
    )
    connection = SimpleNamespace(send_command=AsyncMock())
    registry = SimpleNamespace(
        find_connection=lambda *_args, **_kwargs: connection,
        register_interactive_task=lambda _task_id: None,
    )
    monkeypatch.setattr(agents, "get_agent_registry", AsyncMock(return_value=registry))
    monkeypatch.setattr("app.core.site_access.assert_can_access_site", lambda *_a, **_k: None)
    monkeypatch.setattr(
        "app.core.events.get_event_bus", lambda: SimpleNamespace(publish=AsyncMock())
    )

    async def execute(_statement):
        return SimpleNamespace(scalar_one_or_none=lambda: agent)

    session = SimpleNamespace(
        execute=execute,
        add=lambda task: setattr(task, "id", uuid4()),
        commit=AsyncMock(),
        refresh=AsyncMock(),
    )
    request = discovery.AgentScanRequest(agent_id=agent.id, targets=["192.0.2.0/24"])

    await discovery.start_agent_scan(
        request, SimpleNamespace(id=uuid4(), organization_id=org), session
    )

    (command,) = connection.send_command.await_args.args
    assert command.timeout_seconds == 1800.0
