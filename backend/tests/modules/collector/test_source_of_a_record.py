# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Which device a log line, a trap or a flow belongs to, when several have its address.

Private addresses repeat from site to site. The first device with the address got every
record, in no order: an operator of one site who gave a device of theirs the address of a
firewall in another one could read the firewall's lines.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import struct
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints import agents
from app.models.core import Organization, Site
from app.models.devices import Device
from app.modules.collector.models import CollectorLog
from app.modules.collector.services import manager
from app.modules.collector.services.netflow import NetFlowReceiver
from app.modules.collector.services.snmp_trap import SNMPTrapReceiver
from app.modules.collector.services.syslog import SyslogReceiver
from app.services.remote_agent import AgentReport, AgentReportType

ADDRESS = "192.0.2.10"


class _Lab:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

        class _Session:
            async def __aenter__(self) -> AsyncSession:
                return session

            async def __aexit__(self, *_exc: Any) -> None:
                return None

        self.sessions: Any = _Session
        self.resolver = manager.SourceResolver(self.sessions)

    async def organization(self) -> Organization:
        name = uuid4().hex
        org = Organization(name=name, slug=name)
        self.session.add(org)
        await self.session.flush()
        return org

    async def site(self, org: Organization) -> Site:
        name = uuid4().hex
        site = Site(name=name, slug=name, organization_id=org.id)
        self.session.add(site)
        await self.session.flush()
        return site

    async def device(self, site: Site, *, days_old: int = 0, **more: Any) -> Device:
        created = datetime.now(UTC) - timedelta(days=days_old)
        device = Device(
            name="d",
            site_id=site.id,
            ip_address=ADDRESS,
            device_type="other",
            created_at=created,
            **more,
        )
        self.session.add(device)
        await self.session.flush()
        return device


@pytest_asyncio.fixture
async def lab(db_session: AsyncSession) -> _Lab:
    return _Lab(db_session)


@pytest.mark.parametrize("one_organization", [True, False])
async def test_an_address_of_two_sites_belongs_to_no_device(
    lab: _Lab, caplog: pytest.LogCaptureFixture, one_organization: bool
) -> None:
    org = await lab.organization()
    await lab.device(await lab.site(org), days_old=1)
    other = org if one_organization else await lab.organization()
    await lab.device(await lab.site(other))
    caplog.set_level(logging.WARNING, logger=manager.__name__)

    for _record in range(3):
        assert await lab.resolver.resolve(ADDRESS) is None
    lab.resolver._cache.clear()  # A minute later
    assert await lab.resolver.resolve(ADDRESS) is None

    said = [record.getMessage() for record in caplog.records if record.name == manager.__name__]
    assert [ADDRESS in line for line in said] == [True]
    assert lab.resolver.ambiguous == {ADDRESS: 4}


async def test_a_deleted_device_leaves_the_address_to_the_other_one(lab: _Lab) -> None:
    org = await lab.organization()
    await lab.device(await lab.site(org), days_old=1, deleted_at=datetime.now(UTC))
    device = await lab.device(await lab.site(org))

    assert await lab.resolver.resolve(ADDRESS) == (org.id, device.id)


async def test_of_two_devices_of_one_site_it_is_always_the_older_one(lab: _Lab) -> None:
    """A firewall found by a scan and added to its module as well: its lines are not lost."""
    org = await lab.organization()
    site = await lab.site(org)
    await lab.device(site, external_id=f"gateway:{uuid4()}")
    device = await lab.device(site, days_old=1)

    assert await lab.resolver.resolve(ADDRESS) == (org.id, device.id)


class _Outage:
    """The database of a resolver, which can be away, and a clock."""

    def __init__(self, resolver: manager.SourceResolver, monkeypatch: pytest.MonkeyPatch) -> None:
        self.now = 1000.0
        self.away = False
        self.asked = 0
        working = resolver._session_factory

        def session() -> Any:
            self.asked += 1
            if self.away:
                raise ConnectionResetError("the database connection was lost")
            return working()

        resolver._session_factory = session
        monkeypatch.setattr(manager, "time", SimpleNamespace(monotonic=lambda: self.now))


async def test_a_lookup_that_fails_is_not_an_unknown_address(
    lab: _Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1155: one database error, and the records of a known device were dropped for the
    next minute as those of an address nobody has. Asked again it is, but not by every
    packet: each of them would wait for a database that does not answer."""
    org = await lab.organization()
    device = await lab.device(await lab.site(org))
    database = _Outage(lab.resolver, monkeypatch)

    database.away = True
    assert [await lab.resolver.resolve(ADDRESS) for _packet in range(3)] == [None] * 3
    assert database.asked == 1
    database.away = False
    database.now += 6

    assert await lab.resolver.resolve(ADDRESS) == (org.id, device.id)


async def test_a_known_device_stays_known_while_the_database_is_away(
    lab: _Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1155: its packets were counted as those of an unknown address and dropped."""
    org = await lab.organization()
    device = await lab.device(await lab.site(org))
    database = _Outage(lab.resolver, monkeypatch)
    known = (org.id, device.id)
    assert await lab.resolver.resolve(ADDRESS) == known

    database.away = True
    for _minute in range(3):
        database.now += 61
        assert [await lab.resolver.resolve(ADDRESS) for _packet in range(3)] == [known] * 3
    assert database.asked == 1 + 3

    # It came back, and the device is another one by now.
    device.deleted_at = datetime.now(UTC)
    await lab.session.flush()
    database.away = False
    database.now += 6
    assert await lab.resolver.resolve(ADDRESS) is None


async def test_packets_do_not_wait_for_a_database_that_hangs(
    lab: _Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1155: NetFlow has no limit on its packets in work. Those that come in while one
    asks go by the last answer."""
    org = await lab.organization()
    device = await lab.device(await lab.site(org))
    database = _Outage(lab.resolver, monkeypatch)
    known = (org.id, device.id)
    assert await lab.resolver.resolve(ADDRESS) == known
    hangs = asyncio.Event()
    real = lab.resolver._lookup

    async def _slow(*args: Any) -> Any:
        await hangs.wait()
        return await real(*args)

    monkeypatch.setattr(lab.resolver, "_lookup", _slow)
    database.now += 61
    first = asyncio.create_task(lab.resolver.resolve(ADDRESS))
    await asyncio.sleep(0)

    assert await asyncio.wait_for(lab.resolver.resolve(ADDRESS), 2) == known
    hangs.set()
    assert await first == known


async def test_the_status_counts_what_is_received_and_not_stored(
    lab: _Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1155: packets from an allowed address that is no device, or a device of two sites,
    were counted and shown nowhere: "Running", nothing refused, and an empty log. Neither
    is one that the database was not there to ask about."""
    org = await lab.organization()
    for _site in range(2):
        await lab.device(await lab.site(org))
    networks = [ipaddress.ip_network("192.0.2.0/24")]
    collector = manager.CollectorManager(lab.sessions)
    collector._syslog_receiver = SyslogReceiver(resolver=lab.resolver, allowlist=networks)
    collector._snmp_receiver = SNMPTrapReceiver(resolver=lab.resolver, allowlist=networks)
    collector._netflow_receiver = NetFlowReceiver(resolver=lab.resolver, allowlist=networks)
    trap = bytes.fromhex("3013020101040161a70b0201010201000201003000")
    flow = struct.pack("!HHIIIIBBH", 5, 1, 1, 1_700_000_000, 0, 1, 0, 0, 0) + bytes(48)

    for address, times in ((ADDRESS, 1), ("192.0.2.77", 2)):
        for _packet in range(times):
            await collector._syslog_receiver._process("<14>Port 3 is up", address)
            await collector._snmp_receiver._handle(trap, address)
            await collector._netflow_receiver._handle(flow, address)
    collector._syslog_receiver._max_inflight = 0
    assert not collector._syslog_receiver.admit(ADDRESS)
    _Outage(lab.resolver, monkeypatch).away = True
    await collector._syslog_receiver._process("<14>Port 3 is up", "192.0.2.78")
    await collector._snmp_receiver._handle(trap, "192.0.2.78")
    await collector._netflow_receiver._handle(flow, "192.0.2.78")

    status = collector.status()
    assert {
        name: (service["dropped_unknown_source"], service["dropped_ambiguous_source"])
        for name, service in status.items()
    } == {"syslog": (2, 1), "snmp_trap": (2, 1), "netflow": (2, 1)}
    assert [service["dropped_lookup_failed"] for service in status.values()] == [1, 1, 1]
    assert (status["syslog"]["dropped_overload"], status["snmp_trap"]["dropped_overload"]) == (1, 0)


async def test_a_record_of_an_agent_belongs_to_a_device_of_its_site(lab: _Lab) -> None:
    org, stranger = await lab.organization(), await lab.organization()
    one, two, empty = [await lab.site(org) for _site in range(3)]
    of_the_stranger = await lab.site(stranger)
    first, second = await lab.device(one, days_old=1), await lab.device(two)
    resolve = lab.resolver.resolve

    assert await resolve(ADDRESS, org.id, one.id) == (org.id, first.id)
    assert await resolve(ADDRESS, org.id, two.id) == (org.id, second.id)
    assert await resolve(ADDRESS, org.id, empty.id) is None
    assert await resolve(ADDRESS, stranger.id, of_the_stranger.id) is None

    # E1576: with one device left that has the address, it stays the device of its own
    # site. An agent of another site put its line on it, whose site may use the same
    # addresses for something else.
    second.deleted_at = datetime.now(UTC)
    await lab.session.flush()
    lab.resolver._cache.clear()
    assert await resolve(ADDRESS, org.id, empty.id) is None
    assert await resolve(ADDRESS, org.id, two.id) is None
    assert await resolve(ADDRESS, org.id, one.id) == (org.id, first.id)
    # This server's own receiver knows no site: the one device that has it is the sender.
    assert await resolve(ADDRESS) == (org.id, first.id)


async def test_the_lines_and_traps_of_two_agents_are_kept_apart(
    lab: _Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    org = await lab.organization()
    sites = [await lab.site(org) for _site in range(2)]
    known = [(await lab.device(site)).id for site in sites]
    monkeypatch.setattr("app.db.async_session_factory", lab.sessions)
    monkeypatch.setattr(agents, "_agent_source_resolver", None)

    for site in sites:
        line = AgentReport(
            type=AgentReportType.LOG, payload={"source_ip": ADDRESS, "message": "up"}
        )
        trap = AgentReport(
            type=AgentReportType.DEVICE_EVENT,
            payload={"event_type": "snmp_trap", "source_ip": ADDRESS, "trap_oid": "1.3.6"},
        )
        await agents._make_log_report_handler(org.id, site.id)(line)
        await agents._make_device_event_handler(site.id, org.id, uuid4())(trap)

    stored = await lab.session.execute(
        select(CollectorLog.source_type, CollectorLog.device_id)
        .where(CollectorLog.organization_id == org.id)
        .order_by(CollectorLog.timestamp)
    )
    assert [tuple(row) for row in stored] == [
        (kind, device) for device in known for kind in ("syslog", "snmp_trap")
    ]
