# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Which device a log line, a trap or a flow belongs to, when several have its address.

Private addresses repeat from site to site. The first device with the address got every
record, in no order: an operator of one site who gave a device of theirs the address of a
firewall in another one could read the firewall's lines.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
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

    # An agent that takes in the lines of another site, as one log server for all does.
    second.deleted_at = datetime.now(UTC)
    await lab.session.flush()
    lab.resolver._cache.clear()
    assert await resolve(ADDRESS, org.id, empty.id) == (org.id, first.id)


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
