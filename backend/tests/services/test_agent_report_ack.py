# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A report the agent keeps is acknowledged once handled (R15).

The agent dropped a report once its frame was sent: one that left the agent just before
the connection dropped never reached the server, and nothing sent it again. The agent
now keeps a scan's result, an action's result or an error until the server acknowledges
it by the id it carries, and sends it again after a reconnect. Only those reports, and
only one naming an id, get an acknowledgement, after its handlers ran: an agent from
before sends no id and gets nothing new. Database-free.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any
from uuid import uuid4

import pytest

from app.services.remote_agent import (
    AgentConnection,
    AgentInfo,
    AgentReport,
    AgentReportType,
    report_ack,
)


class _Socket:
    """Hands out ``frames``, then waits; records what is sent."""

    def __init__(self, frames: list[dict[str, Any]]) -> None:
        self.frames = [json.dumps(frame) for frame in frames]
        self.sent: list[dict[str, Any]] = []
        self.idle = asyncio.Event()

    async def receive_text(self) -> str:
        if self.frames:
            return self.frames.pop(0)
        await self.idle.wait()
        raise RuntimeError("the socket closed")

    async def send_json(self, data: dict[str, Any]) -> None:
        self.sent.append(data)

    async def close(self, code: int = 1000) -> None:
        return None


def _report(kind: str, **extra: Any) -> dict[str, Any]:
    return {"type": kind, "payload": {"status": "completed"}, **extra}


async def _run(frames: list[dict[str, Any]], handled: list[str]) -> list[dict[str, Any]]:
    """Feed ``frames`` to a connection; what it sent once every frame was handled."""
    socket = _Socket(frames)
    connection = AgentConnection(
        AgentInfo(agent_id=str(uuid4()), site_id=uuid4(), site_name="lab"), socket
    )

    async def _handler(report: AgentReport) -> None:
        await asyncio.sleep(0.05)
        handled.append(report.type.value)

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
    return [frame for frame in socket.sent if frame.get("type") == "report_ack"]


async def test_a_kept_report_is_acknowledged_by_its_id_once_handled() -> None:
    handled: list[str] = []
    acks = await _run(
        [
            _report("scan_result", command_id="c1", report_id="a" * 32),
            _report("action_result", command_id="c2", report_id="b-1_2"),
            _report("error", command_id="c3", report_id="c" * 32),
        ],
        handled,
    )

    assert acks == [
        {"type": "report_ack", "report_id": "a" * 32},
        {"type": "report_ack", "report_id": "b-1_2"},
        {"type": "report_ack", "report_id": "c" * 32},
    ]
    assert handled == ["scan_result", "action_result", "error"]


async def test_a_report_naming_no_id_gets_nothing_new() -> None:
    """An agent from before 27.01 sends no id: it reads no frame it does not know."""
    handled: list[str] = []

    assert await _run([_report("scan_result", command_id="c1")], handled) == []
    assert handled == ["scan_result"]


async def test_reports_the_agent_does_not_keep_are_not_acknowledged() -> None:
    handled: list[str] = []
    frames = [
        _report("metrics", report_id="m1"),
        _report("scan_progress", command_id="c1", report_id="p1"),
    ]

    assert await _run(frames, handled) == []


async def test_the_news_of_an_update_is_acknowledged() -> None:
    """The agent repeats that it refuses a build until it knows that the server has it."""
    news = _report("device_event", report_id="u1")
    news["payload"] = {"event_type": "agent_update", "action": "auto_update"}
    other = _report("device_event", report_id="e1")
    other["payload"] = {"event_type": "device_seen"}

    assert await _run([other, news], []) == [{"type": "report_ack", "report_id": "u1"}]


@pytest.mark.parametrize("report_id", ["", "x" * 65, "a b", "ä1", 42, None, ["a"]])
def test_an_id_that_is_not_one_gets_no_acknowledgement(report_id: Any) -> None:
    data = _report("scan_result", report_id=report_id)

    assert report_ack(data, AgentReport.from_dict(data)) is None
