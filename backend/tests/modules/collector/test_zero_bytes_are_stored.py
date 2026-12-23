# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A log line or trap with a zero byte in it is kept.

PostgreSQL stores no NUL in text or JSONB. Some devices end every syslog line with one, and
an SNMP OCTET STRING may hold any byte. The row was refused and only a warning said so: such
a device had no log at all, while its events still reached the automation rules.
"""

from __future__ import annotations

import asyncio
from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints import agents as agents_api
from app.modules.collector.models import CollectorLog
from app.modules.collector.services.manager import build_allowlist
from app.modules.collector.services.snmp_trap import SNMPTrapReceiver, _SNMPProtocol
from app.modules.collector.services.syslog import SyslogReceiver, _SyslogProtocol
from app.services.remote_agent import AgentConnection, AgentInfo, AgentReport, AgentReportType

DEVICE = "192.0.2.9"


class _Resolver:
    """The device is known; which one it is does not matter here."""

    def __init__(self, org: UUID) -> None:
        self._ids = (org, uuid4())

    async def resolve(self, _ip: str, *_agent: Any) -> tuple[UUID, UUID]:
        return self._ids


@pytest.fixture
def org() -> UUID:
    return uuid4()


@pytest.fixture
def sessions(db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, org: UUID) -> Any:
    """The test's database for whoever opens a session of its own."""

    class _Session:
        async def __aenter__(self) -> AsyncSession:
            return db_session

        async def __aexit__(self, *exc: Any) -> bool:
            if exc[0] is not None:
                await db_session.rollback()
            return False

    monkeypatch.setattr("app.db.async_session_factory", _Session)
    monkeypatch.setattr(agents_api, "_agent_source_resolver", _Resolver(org))
    return _Session


async def _logs(session: AsyncSession, org: UUID) -> list[CollectorLog]:
    rows = await session.execute(
        select(CollectorLog)
        .where(CollectorLog.organization_id == org)
        .order_by(CollectorLog.timestamp)
    )
    return list(rows.scalars())


async def _receive(receiver: Any, protocol: Any, *datagrams: bytes) -> None:
    for data in datagrams:
        protocol.datagram_received(data, (DEVICE, 514))
        while receiver._inflight:
            await asyncio.sleep(0.001)


# ── The collector's own receivers ───────────────────────────────


async def test_every_line_of_a_device_is_stored(
    db_session: AsyncSession, sessions: Any, org: UUID
) -> None:
    receiver = SyslogReceiver(
        session_factory=sessions,
        resolver=_Resolver(org),
        allowlist=build_allowlist(["192.0.2.0/24"]),
    )
    await _receive(
        receiver,
        _SyslogProtocol(receiver),
        b"<34>Oct 11 22:14:15 fw01 kernel: link up",
        b"<34>Oct 11 22:14:16 fw01 kernel: link down\n\x00",
        b"<34>1 2026-12-22T10:00:00Z fw\x0001 app\x00 - - - link \x00flaps",
        b"no syslog at all\x00",
        b"<34>Oct 11 22:14:17 fw01 kernel: link up",
    )

    logs = await _logs(db_session, org)
    assert [log.message for log in logs] == [
        "link up",
        "link down",
        "link flaps",
        "no syslog at all",
        "link up",
    ]
    assert [log.hostname for log in logs] == ["fw01", "fw01", "fw01", None, "fw01"]
    assert logs[1].raw_data == "<34>Oct 11 22:14:16 fw01 kernel: link down"


def _tlv(tag: int, payload: bytes) -> bytes:
    return bytes([tag, len(payload)]) + payload


async def test_a_trap_with_a_zero_byte_in_a_value_is_stored(
    db_session: AsyncSession, sessions: Any, org: UUID
) -> None:
    name = _tlv(0x06, bytes([0x2B, 6, 1, 2, 1, 1, 5, 0]))  # 1.3.6.1.2.1.1.5.0, sysName
    when = _tlv(0x06, bytes([0x2B, 6, 1, 2, 1, 25, 1, 2, 0]))  # hrSystemDate, a DateAndTime
    varbinds = _tlv(0x30, name + _tlv(0x04, b"sw-core\x00")) + _tlv(
        0x30, when + _tlv(0x04, b"\x07\x6a\x0c\x16\x0a\x00\x00\x00")
    )
    pdu = _tlv(0xA7, _tlv(0x02, b"\x01") + _tlv(0x02, b"\x00") * 2 + _tlv(0x30, varbinds))
    packet = _tlv(0x30, _tlv(0x02, b"\x01") + _tlv(0x04, b"lab") + pdu)
    receiver = SNMPTrapReceiver(
        session_factory=sessions,
        resolver=_Resolver(org),
        allowlist=build_allowlist(["192.0.2.0/24"]),
    )
    await _receive(receiver, _SNMPProtocol(receiver), packet)

    (trap,) = await _logs(db_session, org)
    assert trap.varbinds["1.3.6.1.2.1.1.5.0"] == "sw-core"
    assert "1.3.6.1.2.1.25.1.2.0" in trap.varbinds


# ── What an agent forwards ──────────────────────────────────────


async def _forwarded(org: UUID, kind: AgentReportType, *payloads: dict[str, Any]) -> None:
    site, agent = uuid4(), uuid4()
    info = AgentInfo(agent_id=str(agent), site_id=site, site_name="Lab")
    connection = AgentConnection(info, websocket=None)
    connection.add_report_handler(AgentReportType.LOG, agents_api._make_log_report_handler(org))
    connection.add_report_handler(
        AgentReportType.DEVICE_EVENT, agents_api._make_device_event_handler(site, org, agent)
    )
    for payload in payloads:
        await connection._handle_report(AgentReport(type=kind, payload=payload))


async def test_every_line_an_agent_forwards_is_stored(
    db_session: AsyncSession, sessions: Any, org: UUID
) -> None:
    """The agent takes control characters out of the message, not out of the names."""
    line = {"source": "syslog", "source_ip": DEVICE, "severity": "error", "message": "link down"}
    await _forwarded(
        org,
        AgentReportType.LOG,
        {**line, "hostname": "fw01"},
        {**line, "hostname": "fw\x0001", "app_name": "kernel\x00", "proc_id": "7\x00"},
        {**line, "message": "link down\x00"},
    )

    logs = await _logs(db_session, org)
    assert [(log.message, log.hostname, log.app_name) for log in logs] == [
        ("link down", "fw01", None),
        ("link down", "fw01", "kernel"),
        ("link down", None, None),
    ]


async def test_a_trap_an_agent_forwards_is_stored(
    db_session: AsyncSession, sessions: Any, org: UUID
) -> None:
    trap = {"event_type": "snmp_trap", "source_ip": DEVICE, "snmp_version": "v2c"}
    await _forwarded(
        org, AgentReportType.DEVICE_EVENT, {**trap, "variables": {"1.3.6.1.2.1.1.5.0": "sw\x00"}}
    )

    (stored,) = await _logs(db_session, org)
    assert stored.varbinds == {"1.3.6.1.2.1.1.5.0": "sw"}
