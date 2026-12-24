# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A syslog line with an overlong name is kept, and an SNMP inform is answered (E1195).

A log row holds a host name of 255 characters and a program name of 100. An RFC 5424 line
with a longer one was refused by the database and lost. An inform, a trap that asks for an
answer, got none: its sender repeated it, and every repeat was stored as one more trap.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock
from uuid import UUID

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.collector.services.manager import build_allowlist
from app.modules.collector.services.snmp_trap import (
    SNMPTrapReceiver,
    _parse_snmp_trap,
    _SNMPProtocol,
)
from app.modules.collector.services.syslog import SyslogReceiver, _SyslogProtocol
from tests.modules.collector.test_trap_identity import _v2c
from tests.modules.collector.test_zero_bytes_are_stored import (
    DEVICE,
    _logs,
    _receive,
    _Resolver,
    org,
    sessions,
)

__all__ = ["org", "sessions"]  # the fixtures, used by name below

LINK_DOWN = "1.3.6.1.6.3.1.1.5.3"
INFORM = 0xA6


async def test_a_line_with_an_overlong_name_is_stored_cut_off(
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
        f"<34>1 2026-12-23T10:00:00Z {'h' * 300} app - - - long host".encode(),
        f"<34>1 2026-12-23T10:00:01Z sw01 {'p' * 101} - - - long program".encode(),
    )

    first, second = await _logs(db_session, org)
    assert (first.hostname, first.app_name, first.message) == ("h" * 255, "app", "long host")
    assert (second.hostname, second.app_name) == ("sw01", "p" * 100)
    assert "h" * 300 in first.raw_data


def _listening(sessions: Any, org: UUID, **options: Any) -> tuple[Any, Any, Any]:
    receiver = SNMPTrapReceiver(
        session_factory=sessions,
        resolver=_Resolver(org),
        allowlist=build_allowlist(["192.0.2.0/24"]),
        **options,
    )
    protocol = _SNMPProtocol(receiver)
    transport = MagicMock()
    transport.is_closing.return_value = False
    protocol.connection_made(transport)
    return receiver, protocol, transport


async def test_an_inform_is_stored_and_answered(
    db_session: AsyncSession, sessions: Any, org: UUID
) -> None:
    receiver, protocol, transport = _listening(sessions, org)
    inform = _v2c(LINK_DOWN, pdu=INFORM)

    await _receive(receiver, protocol, inform)

    assert [log.trap_type for log in await _logs(db_session, org)] == [LINK_DOWN]
    # The same message, request id and values included, as a Response.
    transport.sendto.assert_called_once_with(_v2c(LINK_DOWN, pdu=0xA2), (DEVICE, 514))


async def test_a_trap_is_not_answered(sessions: Any, org: UUID) -> None:
    receiver, protocol, transport = _listening(sessions, org)

    await _receive(receiver, protocol, _v2c(LINK_DOWN))

    transport.sendto.assert_not_called()


@pytest.mark.parametrize("why", ["community", "network", "database"])
async def test_an_inform_that_is_not_kept_gets_no_answer(
    sessions: Any, org: UUID, why: str
) -> None:
    """Its sender must not take it for received, and a stranger learns nothing."""

    def _down() -> Any:
        raise ConnectionError("the database is away")

    receiver, protocol, transport = _listening(
        _down if why == "database" else sessions,
        org,
        **({"community": "another"} if why == "community" else {}),
    )
    if why == "network":
        receiver._allowlist = build_allowlist(["198.51.100.0/24"])
    inform = _v2c(LINK_DOWN, pdu=INFORM)
    assert _parse_snmp_trap(inform, DEVICE) is not None

    await _receive(receiver, protocol, inform)

    transport.sendto.assert_not_called()
