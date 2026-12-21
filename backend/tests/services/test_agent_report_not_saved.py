# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A report the server could not save is not acknowledged (12-19 review of R15).

The agent keeps a scan's result, an action's result or an error until the server
acknowledges it. The acknowledgement went out once the handlers returned, and the two
handlers that save such a report log a failed save and return: with the database
restarting, the agent was told the report was handled and dropped it, the task stayed
running until it timed out and its hosts were never saved. A save that failed because
the database could not be reached now leaves the report unacknowledged, and the agent
sends it again on its next connection. One that can never be saved is still
acknowledged, or the agent would send it on every connection. Database-free.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import exc as sa_exc

import app.db as app_db
from app.services.remote_agent import (
    AgentConnection,
    AgentInfo,
    AgentRegistryService,
    AgentReport,
    AgentReportType,
    ReportNotSaved,
)
from tests.services.test_agent_report_ack import _report, _Socket


async def _acks(frames: list[dict[str, Any]], fail: dict[str, BaseException]) -> list[str]:
    """The report ids a connection acknowledged, its handler raising ``fail[type]``."""
    socket = _Socket(frames)
    connection = AgentConnection(
        AgentInfo(agent_id=str(uuid4()), site_id=uuid4(), site_name="lab"), socket
    )
    handled: list[str] = []

    async def _handler(report: AgentReport) -> None:
        handled.append(report.type.value)
        if report.type.value in fail:
            raise fail[report.type.value]

    for kind in AgentReportType:
        connection.add_report_handler(kind, _handler)
    await connection.start()
    try:
        async with asyncio.timeout(5):
            while len(handled) < len(frames):
                await asyncio.sleep(0.01)
        await asyncio.sleep(0.1)  # the sender's turn
    finally:
        await connection.stop()
    return [f["report_id"] for f in socket.sent if f.get("type") == "report_ack"]


async def test_a_report_not_saved_is_not_acknowledged_and_the_next_one_is() -> None:
    frames = [
        _report("scan_result", command_id="c1", report_id="a" * 32),
        _report("action_result", command_id="c2", report_id="b" * 32),
    ]

    assert await _acks(frames, {"scan_result": ReportNotSaved()}) == ["b" * 32]


async def test_a_report_that_can_never_be_saved_is_still_acknowledged() -> None:
    frames = [_report("error", command_id="c1", report_id="c" * 32)]

    assert await _acks(frames, {"error": ValueError("not a report")}) == ["c" * 32]


class _Unreachable:
    """A session factory whose database cannot be reached (``error``)."""

    def __init__(self, error: BaseException) -> None:
        self.error = error

    def __call__(self) -> _Unreachable:
        return self

    async def __aenter__(self) -> Any:
        raise self.error

    async def __aexit__(self, *_a: Any) -> bool:
        return False


DOWN = [
    sa_exc.OperationalError("SELECT 1", {}, ConnectionRefusedError("refused")),
    sa_exc.InterfaceError("SELECT 1", {}, Exception("connection is closed")),
    sa_exc.TimeoutError("QueuePool limit reached"),
    ConnectionResetError("reset"),
    TimeoutError(),
]


AGENT_ID = str(uuid4())


def _registry() -> AgentRegistryService:
    """A registry with the reporting agent connected (its site known)."""
    registry = AgentRegistryService(None)  # type: ignore[arg-type]
    registry._connections[AGENT_ID] = SimpleNamespace(info=SimpleNamespace(site_id=uuid4()))
    return registry


def _result() -> AgentReport:
    report = AgentReport(
        type=AgentReportType.SCAN_RESULT,
        payload={"devices": [{"ip_address": "192.0.2.5"}], "total": 1},
        command_id=str(uuid4()),
    )
    report.agent_id = AGENT_ID
    return report


@pytest.mark.parametrize("error", DOWN, ids=lambda e: type(e).__name__)
async def test_both_savers_say_a_save_the_database_missed_was_not_made(
    monkeypatch: pytest.MonkeyPatch, error: BaseException
) -> None:
    monkeypatch.setattr(app_db, "async_session_factory", _Unreachable(error))
    registry = _registry()

    with pytest.raises(ReportNotSaved):
        await registry._persist_scan_result(_result())
    with pytest.raises(ReportNotSaved):
        await registry._update_interactive_task(_result())


async def test_a_save_that_failed_otherwise_is_logged_and_handled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(app_db, "async_session_factory", _Unreachable(KeyError("shape")))
    registry = _registry()

    await registry._persist_scan_result(_result())
    await registry._update_interactive_task(_result())
