# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1151: a syslog line is stored whole, with its severity, host and program.

The pattern for the BSD format wanted a program and took everything up to the first
colon of the line for it. A line without a program was cut in the middle of its text, or
of its timestamp, and one with a line break or an ISO timestamp lost its severity.

The lines below have the forms the devices are known for; none is a recording.
"""

from __future__ import annotations

import ipaddress
import time
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest

from app.modules.collector.services.events import CollectorEventPublisher
from app.modules.collector.services.syslog import _MAX_PARSE_BYTES, SyslogReceiver

DEVICE = "192.0.2.1"


async def _stored(line: str) -> Any:
    """The row the receiver stores for a datagram."""
    rows: list[Any] = []

    class _Session:
        async def __aenter__(self) -> _Session:
            return self

        async def __aexit__(self, *_exc: object) -> None:
            return None

        def add(self, row: Any) -> None:
            rows.append(row)

        async def commit(self) -> None:
            return None

    receiver = SyslogReceiver(
        session_factory=_Session,  # type: ignore[arg-type]
        allowlist=[ipaddress.ip_network(DEVICE)],
    )
    await receiver._process(line, DEVICE)
    [row] = rows
    return row


@pytest.mark.parametrize(
    ("line", "severity", "host", "program", "message"),
    [
        pytest.param(
            "<30>Dec 23 10:00:00 MikroTik dhcp,info defconf assigned 10.0.0.5 for "
            "AA:BB:CC:DD:EE:FF",
            "informational",
            "MikroTik",
            "",
            "dhcp,info defconf assigned 10.0.0.5 for AA:BB:CC:DD:EE:FF",
            id="routeros-bsd",
        ),
        pytest.param(
            "<28>2026-12-23T10:00:00.123+0100 MikroTik system,error,critical login failure "
            "for user admin from 10.0.0.9 via ssh",
            "warning",
            "MikroTik",
            "",
            "system,error,critical login failure for user admin from 10.0.0.9 via ssh",
            id="routeros-iso-time",
        ),
        pytest.param(
            "<134>Dec 23 10:00:00 filterlog[12345]: 5,,,1000000103,em0,match,block,in,4",
            "informational",
            "",
            "filterlog[12345]",
            "5,,,1000000103,em0,match,block,in,4",
            id="pfsense-bsd-no-hostname",
        ),
        pytest.param(
            "<134>1 2026-12-23T10:00:00.000000+01:00 pfSense.home.arpa filterlog 12345 - - "
            "5,,,1000000103,em0,match,block,in,4",
            "informational",
            "pfSense.home.arpa",
            "filterlog",
            "5,,,1000000103,em0,match,block,in,4",
            id="pfsense-rfc5424",
        ),
        pytest.param(
            "<134>Dec 23 10:00:00 OPNsense.localdomain filterlog[12345]: 5,,,abc,em0,match",
            "informational",
            "OPNsense.localdomain",
            "filterlog[12345]",
            "5,,,abc,em0,match",
            id="opnsense-bsd",
        ),
        pytest.param(
            "<134>1 2026-12-23T10:00:00+01:00 OPNsense.localdomain filterlog 12345 - [meta "
            'sequenceId="1"] 5,,,abc,em0,match',
            "informational",
            "OPNsense.localdomain",
            "filterlog",
            "5,,,abc,em0,match",
            id="opnsense-rfc5424",
        ),
        pytest.param(
            "<133>Dec 23 10:00:00 freepbx asterisk[2211]: NOTICE[2211][C-0001]: "
            "chan_pjsip.c:100 handler: no route",
            "notice",
            "freepbx",
            "asterisk[2211]",
            "NOTICE[2211][C-0001]: chan_pjsip.c:100 handler: no route",
            id="freepbx",
        ),
        pytest.param(
            "<4>Dec  3 10:00:00 pbx kernel: [  12.345678] eth0: link down",
            "warning",
            "pbx",
            "kernel",
            "[  12.345678] eth0: link down",
            id="linux-kernel",
        ),
        pytest.param(
            "<10>Dec 23 10:00:00 sw1 Port 3 down",
            "critical",
            "sw1",
            "",
            "Port 3 down",
            id="switch-without-a-program",
        ),
        pytest.param(
            "<30>Dec 23 10:00:00 020000aabbcc,UAP-AC-Pro-6.6.77+15402: hostapd[12]: ath0: STA "
            "02:00:00:00:00:01 IEEE 802.11: associated",
            "informational",
            "020000aabbcc,UAP-AC-Pro-6.6.77+15402",
            "hostapd[12]",
            "ath0: STA 02:00:00:00:00:01 IEEE 802.11: associated",
            id="unifi-access-point",
        ),
        pytest.param(
            "<14>Dec 23 2026 10:00:00 ap1 AA:BB:CC:DD:EE:FF joined",
            "informational",
            "ap1",
            "",
            "AA:BB:CC:DD:EE:FF joined",
            id="year-and-an-address-first",
        ),
        pytest.param(
            "<11>Dec 23 10:00:00 sw1 app: first line\nsecond line: 5",
            "error",
            "sw1",
            "app",
            "first line\nsecond line: 5",
            id="two-lines",
        ),
        pytest.param(
            "<187>123: sw1: Dec 23 10:00:00.123: %LINK-3-UPDOWN: Interface Gi0/1, down",
            "error",
            None,
            None,
            "123: sw1: Dec 23 10:00:00.123: %LINK-3-UPDOWN: Interface Gi0/1, down",
            id="numbered-line",
        ),
        pytest.param(
            "<11>Motion detection started, channel 3",
            "error",
            None,
            None,
            "Motion detection started, channel 3",
            id="a-priority-and-text",
        ),
        pytest.param(
            "Dec 23 10:00:00 sw1 app: no priority",
            None,
            None,
            None,
            "Dec 23 10:00:00 sw1 app: no priority",
            id="no-priority",
        ),
    ],
)
async def test_a_line_is_stored_whole(
    line: str, severity: str | None, host: str | None, program: str | None, message: str
) -> None:
    """E1151: "for AA" was cut off a DHCP lease, "Dec" was a hostname."""
    row = await _stored(line)

    assert (row.severity, row.hostname, row.app_name) == (severity, host, program)
    assert row.message == message
    assert row.raw_data == line


async def test_chatter_without_a_program_stays_below_the_event_floor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1151: a line whose severity was not read passed the floor of the automation rules,
    whatever the device had said."""
    published: list[str] = []

    async def publish(event: Any) -> None:
        published.append(event.payload["message"])

    monkeypatch.setattr("app.core.events.event_bus", SimpleNamespace(publish=publish))

    class _Known:
        async def resolve(self, _source_ip: str) -> tuple[UUID, UUID]:
            return uuid4(), uuid4()

    receiver = SyslogReceiver(
        allowlist=[ipaddress.ip_network(DEVICE)],
        resolver=_Known(),
        publisher=CollectorEventPublisher(),
    )
    await receiver._process("<14>Port 3 is up", DEVICE)
    await receiver._process("<11>Port 3 is down", DEVICE)

    assert published == ["Port 3 is down"]


@pytest.mark.parametrize(
    "line",
    [
        "<13>" + "A" * 9000,
        "<13>" + " " * 9000,
        "<13>" + " " * 4000 + "A" * 5000,
        "<13>" + ("A" * 255 + " " * 64) * 30,
        "<13>" + "a " * 4500,
        "<13>" + "a:" * 4500,
        "<13>" + ":" * 9000,
        "<13>" + "1" * 9000,
        "<13>Dec 23 10:00:00" + " " * 9000,
        "<13>Dec 23 10:00:00 " + ("A" * 254 + " ") * 36,
        "<13>1 " + ("A" * 63 + " ") * 140,
        "<13>Dec 23 10:00:00 " + "a," * 4500,
    ],
    ids=lambda line: f"{line[4:12]!r}",
)
async def test_a_long_hostile_line_costs_no_time(line: str) -> None:
    """E1151 leaves the bound: the event loop parses, so a line that takes seconds stops
    every receiver of the process."""
    assert len(line) > _MAX_PARSE_BYTES
    received = line[:_MAX_PARSE_BYTES]  # as the receiver cuts it
    started = time.perf_counter()
    for _ in range(20):
        await _stored(received)
    assert time.perf_counter() - started < 1.0
