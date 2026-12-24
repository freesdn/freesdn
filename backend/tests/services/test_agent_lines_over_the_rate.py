# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An agent that passes on more log lines than its connection takes stays online (E1130).

An agent up to 1.0.5 sends up to 100 syslog lines a second, and the server handled 10
messages a second of one connection and let the rest wait. The heartbeat, a scan's result
and the answers to the keepalive waited behind the lines, so a live agent read as offline
or lost its connection. The lines past the rate are dropped and counted now; everything
else still waits its turn.
"""

from __future__ import annotations

import asyncio
import json
import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from app.services import remote_agent as ra
from app.services.remote_agent import AgentConnection, AgentInfo, AgentReport


def _frame(kind: str, **payload) -> str:
    return json.dumps({"type": kind, "payload": payload})


LINE = _frame("log", source_ip="192.0.2.7", message="hello")
TRAP = _frame("device_event", event_type="snmp_trap", source_ip="192.0.2.7")


async def _receive(frames: list[str]) -> list[AgentReport]:
    """What the connection handles of these frames, that all came at once."""
    websocket = MagicMock()
    websocket.receive_text = AsyncMock(side_effect=[*frames, asyncio.CancelledError()])
    info = AgentInfo(agent_id=str(uuid4()), site_id=uuid4(), site_name="Lab")
    connection = AgentConnection(info, websocket)
    connection._running = True
    handled: list[AgentReport] = []

    async def handle(report: AgentReport) -> bool:
        handled.append(report)
        return True

    connection._handle_report = handle  # type: ignore[method-assign]
    async with asyncio.timeout(4):
        await connection._receiver_loop()
    return handled


async def test_a_heartbeat_and_a_result_get_through_a_flood_of_lines(caplog) -> None:
    """Old: 105 frames took 10 seconds, the heartbeat among the last."""
    frames = [*[LINE] * 60, *[TRAP] * 35, _frame("heartbeat"), *[LINE] * 8, _frame("scan_result")]
    with caplog.at_level(logging.WARNING, logger=ra.logger.name):
        kinds = [str(report.type) for report in await _receive(frames)]

    assert kinds.count("heartbeat") == 1
    assert kinds.count("scan_result") == 1
    # What the rate allows is still stored.
    assert 10 <= kinds.count("log") + kinds.count("device_event") < 40
    assert "syslog lines and traps" in caplog.text


async def test_no_other_report_is_dropped() -> None:
    """Whether an update was refused is said in an event too, and only until it arrived."""
    refused = _frame("device_event", event_type="agent_update", status="refused_after_rollback")
    frames = [*[LINE] * 10, refused, _frame("scan_progress"), _frame("action_result"), "{"]
    kinds = [str(report.type) for report in await _receive(frames)]
    assert kinds[10:13] == ["device_event", "scan_progress", "action_result"]


def test_a_flood_costs_a_bounded_look(monkeypatch: pytest.MonkeyPatch, caplog) -> None:
    """Past so many a second a line waits as well, and the count is said once a minute."""
    now = 1000.0
    clock = SimpleNamespace(monotonic=lambda: now)
    monkeypatch.setattr(ra, "time", clock)
    monkeypatch.setattr("app.core.ws_rbac.time", clock)
    lines = ra._LinesOverTheRate("agent-1")

    with caplog.at_level(logging.WARNING, logger=ra.logger.name):
        taken = [lines.dropped(LINE) for _ in range(lines.READ_PER_SECOND + 5)]
        assert taken == [True] * lines.READ_PER_SECOND + [False] * 5
        assert len(caplog.records) == 1

        now += lines.SAY_EVERY_SECONDS
        assert lines.dropped(LINE)
    assert len(caplog.records) == 2
    assert f"{lines.READ_PER_SECOND} dropped" in caplog.records[1].getMessage()
    assert not lines.dropped(_frame("log", message="x" * lines.LONGEST_FRAME))
