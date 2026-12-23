# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A device whose source names no site stays in the site it is in.

A firewall gateway may have no site, and its device row then took the first of a
set of the organization's sites: whenever a site was added the order could change
and the row moved (the lab OPNsense's went to the new Lab Branch, 2026-12-09), and a
bulk job or a tunnel by site followed it to a site nobody put it in. Now a new row
takes the organization's oldest site and an existing one keeps its own, a deleted site
too (E488); a gateway that names a site still goes there. Real PostgreSQL, the firewall
module's own gateway source.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest_asyncio
from sqlalchemy import select

from app.core.crypto import encrypt_dict
from app.models.core import Organization, Site
from app.models.devices import Device
from app.modules.firewall.models import GatewayConnection
from app.modules.firewall.module import FirewallModule
from app.services.device_sync import DeviceSyncService

NOW = datetime.now(UTC)


def _source():
    return next(
        s for s in FirewallModule().get_device_sources() if s.external_id_prefix == "gateway"
    )


@pytest_asyncio.fixture
async def world(db_session):
    org = Organization(name="site fallback", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    # Made oldest first; ids random, so set order is not age order.
    sites = []
    for i in range(3):
        site = Site(name=f"s{i}", slug=uuid4().hex, organization_id=org.id)
        site.created_at = NOW - timedelta(days=30 - i)
        sites.append(site)
    db_session.add_all(sites)
    await db_session.flush()

    def gateway(name: str, site: Site | None) -> GatewayConnection:
        return GatewayConnection(
            org_id=org.id,
            site_id=site.id if site else None,
            name=name,
            vendor="opnsense",
            host=f"192.0.2.{len(name)}",
            port=443,
            verify_ssl=True,
            credentials=encrypt_dict({"username": "u", "password": "p"}),
            settings={},
            sync_enabled=False,
        )

    loose, placed = gateway("no-site", None), gateway("placed", sites[2])
    db_session.add_all([loose, placed])
    await db_session.flush()
    return SimpleNamespace(org=org, sites=sites, loose=loose, placed=placed)


async def _sync(db_session) -> None:
    rows = (
        await db_session.execute(
            select(Site.id, Site.organization_id)
            .where(Site.deleted_at.is_(None))
            .order_by(Site.created_at, Site.id)
        )
    ).all()
    site_org_map = {r.id: r.organization_id for r in rows}
    await DeviceSyncService._sync_source_batch(
        db_session, _source(), set(site_org_map), next(iter(site_org_map)), site_org_map
    )
    await db_session.flush()


async def _site_of(db_session, gw: GatewayConnection):
    return await db_session.scalar(
        select(Device.site_id).where(
            Device.external_id == f"gateway:{gw.id}", Device.deleted_at.is_(None)
        )
    )


async def test_a_new_row_without_a_site_takes_the_oldest_site(db_session, world) -> None:
    await _sync(db_session)
    assert await _site_of(db_session, world.loose) == world.sites[0].id
    assert await _site_of(db_session, world.placed) == world.sites[2].id


async def test_a_row_without_a_site_stays_where_it_is(db_session, world) -> None:
    await _sync(db_session)
    row = await db_session.scalar(
        select(Device).where(Device.external_id == f"gateway:{world.loose.id}")
    )
    row.site_id = world.sites[1].id
    newest = Site(name="new", slug=uuid4().hex, organization_id=world.org.id)
    db_session.add(newest)
    await db_session.flush()
    for _ in range(3):
        await _sync(db_session)
        assert await _site_of(db_session, world.loose) == world.sites[1].id


async def test_a_gateway_given_a_site_moves_its_row_there(db_session, world) -> None:
    await _sync(db_session)
    world.loose.site_id = world.sites[2].id
    await db_session.flush()
    await _sync(db_session)
    assert await _site_of(db_session, world.loose) == world.sites[2].id


async def test_a_row_in_a_deleted_site_is_not_pushed_into_another(db_session, world) -> None:
    """E488: it went to the oldest live site, which could then not be deleted either: its
    device came back there after every delete."""
    await _sync(db_session)
    row = await db_session.scalar(
        select(Device).where(Device.external_id == f"gateway:{world.loose.id}")
    )
    row.site_id = world.sites[1].id
    world.sites[1].deleted_at = world.sites[2].deleted_at = NOW
    await db_session.flush()
    await _sync(db_session)
    assert await _site_of(db_session, world.loose) == world.sites[1].id
    # The same for a gateway that is itself still in a deleted site.
    assert await _site_of(db_session, world.placed) == world.sites[2].id


async def test_a_deleted_row_without_a_site_comes_back_where_it_was(db_session, world) -> None:
    """E488."""
    await _sync(db_session)
    row = await db_session.scalar(
        select(Device).where(Device.external_id == f"gateway:{world.loose.id}")
    )
    row.site_id, row.deleted_at = world.sites[1].id, NOW
    await db_session.flush()
    await _sync(db_session)
    assert await _site_of(db_session, world.loose) == world.sites[1].id


async def test_a_gateway_in_a_deleted_site_gets_no_new_row(db_session, world) -> None:
    """E488: one was made in the oldest live site, where the gateway never was."""
    world.sites[2].deleted_at = NOW
    await db_session.flush()
    await _sync(db_session)
    assert await _site_of(db_session, world.placed) is None
    assert await _site_of(db_session, world.loose) == world.sites[0].id
