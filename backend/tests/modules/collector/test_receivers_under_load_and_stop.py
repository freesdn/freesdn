# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What one packet, one port or one stop may do to the collector.

* E1450: a NetFlow v9 template with thousands of fields without a length was gone through
  for every four bytes of data; one packet of 32 KB held the whole process for 8 seconds.
* E1454: one receiver that could not bind stopped and started all of them every 30 seconds.
* E1455: a port that does not exist kept every receiver down.
* E1456: a stop while flows were stored lost the flows of that minute.
* E1461: every NetFlow packet cost a task, also from an address that is not allowed.
"""

from __future__ import annotations

import asyncio
import struct
from collections import OrderedDict
from ipaddress import ip_network
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import select

from app.core.dependencies import CurrentUser
from app.models.core import Organization, User
from app.modules.collector import api
from app.modules.collector import run as collector_run
from app.modules.collector.models import CollectorConfig
from app.modules.collector.services import manager as manager_module
from app.modules.collector.services import netflow
from app.modules.collector.services.netflow import NetFlowReceiver, _parse_v9
from app.modules.collector.services.syslog import SyslogReceiver

EXPORTER, STRANGER = "192.0.2.1", "198.51.100.9"
ALLOWED = [ip_network("192.0.2.0/24")]


def _packet(fields: list[tuple[int, int]], data: bytes) -> bytes:
    def flowset(number: int, body: bytes) -> bytes:
        return struct.pack("!HH", number, 4 + len(body)) + body

    template = struct.pack("!HH", 256, len(fields)) + b"".join(
        struct.pack("!HH", *field) for field in fields
    )
    return (
        struct.pack("!HHIIII", 9, 2, 1, 1_700_000_000, 1, 0)
        + flowset(0, template)
        + flowset(256, data)
    )


def test_a_field_without_a_length_costs_nothing() -> None:
    known: OrderedDict[int, list[tuple[int, int]]] = OrderedDict()
    packet = _packet([(8, 4)] + [(99, 0)] * 500, bytes([192, 0, 2, 7]) * 3)

    flows = _parse_v9(packet, known)

    assert [flow["source_ip"] for flow in flows] == ["192.0.2.7"] * 3
    assert known[256] == [(8, 4)]


async def test_a_packet_that_is_not_allowed_costs_no_task() -> None:
    receiver = NetFlowReceiver(allowlist=ALLOWED)
    protocol = netflow._NetFlowProtocol(receiver)
    before = len(asyncio.all_tasks())

    for _ in range(500):
        protocol.datagram_received(b"", (STRANGER, 2055))
    refused = len(asyncio.all_tasks()) - before
    for _ in range(3000):
        protocol.datagram_received(b"", (EXPORTER, 2055))
    at_once = len(asyncio.all_tasks()) - before
    await asyncio.sleep(0.05)

    assert (refused, at_once) == (0, 2048)
    assert (receiver._rejected_packets, receiver._dropped_packets) == (500, 3000 - 2048)
    assert receiver._inflight == 0


async def test_one_packet_does_not_pass_the_limit_of_waiting_flows() -> None:
    receiver = NetFlowReceiver(allowlist=ALLOWED)
    receiver._max_pending = 10

    await receiver._handle(_packet([(8, 4)], bytes([192, 0, 2, 7]) * 25), EXPORTER)

    assert (len(receiver._pending), receiver._dropped_packets) == (10, 15)


async def test_a_stop_waits_for_the_flows_that_are_being_stored(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    storing = asyncio.Event()
    stored: list[int] = []

    class _Slow:
        async def __aenter__(self) -> Any:
            return self

        async def __aexit__(self, *_exc: Any) -> bool:
            return False

        async def execute(self, statement: Any) -> None:
            storing.set()
            await asyncio.sleep(0.05)
            self.rows = len(statement._multi_values[0])

        async def commit(self) -> None:
            stored.append(self.rows)

    receiver = NetFlowReceiver(session_factory=_Slow, allowlist=ALLOWED)  # type: ignore[arg-type]
    receiver._pending = [{"source_ip": EXPORTER, "bytes_in": n} for n in range(3)]
    real_sleep = asyncio.sleep

    async def _soon(seconds: float) -> None:
        await real_sleep(0 if seconds == 60 and not storing.is_set() else seconds)

    monkeypatch.setattr(asyncio, "sleep", _soon)
    receiver._flush_task = asyncio.create_task(receiver._flush_loop())
    await asyncio.wait_for(storing.wait(), 5)
    receiver._pending = [{"source_ip": EXPORTER, "bytes_in": 9}]
    await receiver.stop()

    assert stored == [3, 1]  # each once, and what came in meanwhile too


@pytest.mark.parametrize("problem", [OSError("in use"), OverflowError("port must be 0-65535")])
async def test_one_port_that_cannot_be_bound_leaves_the_others_alone(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, problem: Exception
) -> None:
    done: list[str] = []

    async def _syslog_starts(self: Any) -> None:
        done.append("syslog on")

    async def _syslog_stops(self: Any) -> None:
        done.append("syslog off")

    async def _netflow_starts(self: Any) -> None:
        done.append("netflow tried")
        if done.count("netflow tried") < 3:
            raise problem

    async def _merged(_db: object) -> SimpleNamespace:
        return SimpleNamespace(
            snmp_enabled=False,
            snmp_port=162,
            snmp_community="",
            syslog_enabled=True,
            syslog_port=1514,
            netflow_enabled=True,
            netflow_port=2055,
            allowed_source_ips=[],
        )

    polls, over = [0], asyncio.Event()

    async def _published(_manager: object) -> None:
        polls[0] += 1
        if polls[0] >= 5:
            over.set()

    no_database: Any = lambda: None  # noqa: E731
    manager = manager_module.CollectorManager(session_factory=no_database)
    monkeypatch.setattr(SyslogReceiver, "start", _syslog_starts)
    monkeypatch.setattr(SyslogReceiver, "stop", _syslog_stops)
    monkeypatch.setattr(NetFlowReceiver, "start", _netflow_starts)
    monkeypatch.setattr(manager_module, "get_collector_manager", lambda: manager)
    monkeypatch.setattr(collector_run, "_load_merged_config", _merged)
    monkeypatch.setattr(collector_run, "_publish_status", _published)
    monkeypatch.setattr(collector_run, "_POLL_INTERVAL_SECONDS", 0.001)
    monkeypatch.setattr(collector_run, "_HEARTBEAT", tmp_path / "collector.alive")
    running = asyncio.create_task(collector_run._run())
    await asyncio.wait_for(over.wait(), 10)
    running.cancel()
    with pytest.raises(asyncio.CancelledError):
        await running

    assert done == ["syslog on", "netflow tried", "netflow tried", "netflow tried"]


@pytest.mark.parametrize("port", [0, 65_536])
def test_a_port_that_does_not_exist_is_refused(port: int) -> None:
    with pytest.raises(ValidationError):
        api.CollectorConfigUpdate(syslog_port=port)


async def test_two_receivers_cannot_have_the_same_port(db_session: Any) -> None:
    org = Organization(name="ports", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        username=uuid4().hex[:12],
        organization_id=org.id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    db_session.add(user)
    await db_session.commit()
    admin, org_id = CurrentUser(user=user, permissions=["collector.config"]), org.id

    async def save(**fields: Any) -> Any:
        return await api.update_config(
            api.CollectorConfigUpdate(**fields), current_user=admin, session=db_session
        )

    async def stored() -> Any:
        return await db_session.scalar(
            select(CollectorConfig.syslog_port).where(CollectorConfig.organization_id == org_id)
        )

    await save(syslog_enabled=True, snmp_enabled=True)  # the first save: the defaults differ
    await save(netflow_port=514)  # not switched on, so in nobody's way
    with pytest.raises(HTTPException) as refused:
        await save(syslog_port=162)

    assert refused.value.status_code == 400
    assert await stored() == 514
