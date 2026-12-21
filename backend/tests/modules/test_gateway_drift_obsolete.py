# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Open drift events about a resource that is gone are closed as obsolete.

A drift event about a canonical VLAN, DHCP scope or DNS record stayed open for good once
the resource was deleted: no check saw it again and nothing could fix it (the lab
FreeSDN held 13 for two deleted VLANs, on a site whose role map was removed too). The
drift beat closes them on every site, and a manual check closes its site's, role map or
not. Real PostgreSQL: the sweep is one UPDATE with NOT IN subqueries.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest_asyncio
from sqlalchemy import select

from app.core.crypto import encrypt_dict
from app.models.core import Organization, Site
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.models import (
    CanonicalDHCPScope,
    CanonicalDNSRecord,
    CanonicalVLAN,
    DriftEvent,
    DriftResolution,
)
from app.modules.gateway.services.drift_service import DriftService


@pytest_asyncio.fixture
async def world(db_session):
    org = Organization(name="drift obsolete", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    sites = [Site(name=f"s{i}", slug=uuid4().hex, organization_id=org.id) for i in range(2)]
    db_session.add_all(sites)
    await db_session.flush()
    gw = GatewayConnection(
        org_id=org.id,
        site_id=sites[0].id,
        name="brain",
        vendor="mikrotik",
        host="192.0.2.14",
        port=443,
        verify_ssl=True,
        credentials=encrypt_dict({"username": "u", "password": "p"}),
        settings={},
        sync_enabled=False,
    )
    db_session.add(gw)
    await db_session.flush()

    def vlan(site: Site, tag: int, *, deleted: bool = False) -> CanonicalVLAN:
        return CanonicalVLAN(
            organization_id=org.id,
            site_id=site.id,
            vlan_id=tag,
            name=f"v{tag}",
            subnet=f"10.{tag}.0.0/24",
            gateway_ip=f"10.{tag}.0.1",
            deleted_at=datetime.now(UTC) if deleted else None,
        )

    live, gone, elsewhere = (
        vlan(sites[0], 40),
        vlan(sites[0], 41, deleted=True),
        vlan(sites[1], 42, deleted=True),
    )
    db_session.add_all([live, gone, elsewhere])
    await db_session.flush()

    def scope(v: CanonicalVLAN) -> CanonicalDHCPScope:
        return CanonicalDHCPScope(
            organization_id=org.id,
            site_id=v.site_id,
            vlan_id=v.id,
            range_start=f"10.{v.vlan_id}.0.100",
            range_end=f"10.{v.vlan_id}.0.150",
            subnet_mask="255.255.255.0",
            gateway=f"10.{v.vlan_id}.0.1",
        )

    live_scope, orphan_scope = scope(live), scope(gone)
    record = CanonicalDNSRecord(
        organization_id=org.id,
        site_id=sites[0].id,
        record_type="A",
        hostname="nas.lab",
        value="10.40.0.5",
    )
    db_session.add_all([live_scope, orphan_scope, record])
    await db_session.flush()

    events: dict[str, DriftEvent] = {}

    def event(
        key: str,
        resource_type: str,
        resource_id,
        *,
        site: Site = sites[0],
        resolution: str = DriftResolution.PENDING,
    ) -> None:
        events[key] = DriftEvent(
            organization_id=org.id,
            site_id=site.id,
            device_id=gw.id,
            drift_type="resource_missing",
            resource_type=resource_type,
            resource_id=resource_id,
            severity="warning",
            message=key,
            resolution=resolution,
        )

    event("live vlan", "vlan", live.id)
    event("deleted vlan", "vlan", gone.id)
    event("vlan never there", "vlan", uuid4())
    event("live scope", "dhcp_scope", live_scope.id)
    event("scope of a deleted vlan", "dhcp_scope", orphan_scope.id)
    event("scope removed", "dhcp_scope", uuid4())
    event("live record", "dns_record", record.id)
    event("record removed", "dns_record", uuid4())
    event("suppression", "dhcp", None)
    event("ignored, deleted vlan", "vlan", gone.id, resolution=DriftResolution.IGNORED)
    event("other site, deleted vlan", "vlan", elsewhere.id, site=sites[1])
    db_session.add_all(events.values())
    await db_session.commit()
    return sites, events


async def _resolutions(db_session, events: dict[str, DriftEvent]) -> dict[str, str]:
    ids = {e.id: k for k, e in events.items()}
    rows = (
        await db_session.execute(
            select(DriftEvent.id, DriftEvent.resolution, DriftEvent.resolved_at).where(
                DriftEvent.id.in_(ids)
            )
        )
    ).all()
    for _id, resolution, resolved_at in rows:
        if resolution == DriftResolution.OBSOLETE:
            assert resolved_at is not None
    return {ids[i]: str(r) for i, r, _ in rows}


GONE_ON_SITE_0 = {
    "deleted vlan",
    "vlan never there",
    "scope of a deleted vlan",
    "scope removed",
    "record removed",
}


async def test_a_sites_events_about_what_is_gone_are_closed(db_session, world) -> None:
    sites, events = world
    closed = await DriftService(db_session).close_obsolete_events(site_id=sites[0].id)
    await db_session.commit()
    assert closed == len(GONE_ON_SITE_0)
    got = await _resolutions(db_session, events)
    assert {k for k, r in got.items() if r == "obsolete"} == GONE_ON_SITE_0
    assert got["ignored, deleted vlan"] == "ignored"  # a resolved event keeps its own
    assert got["other site, deleted vlan"] == "pending"  # another site is not touched
    for key in ("live vlan", "live scope", "live record", "suppression"):
        assert got[key] == "pending", key


async def test_the_beat_sweep_takes_every_site(db_session, world) -> None:
    _sites, events = world
    assert await DriftService(db_session).close_obsolete_events() == len(GONE_ON_SITE_0) + 1
    await db_session.commit()
    assert (await _resolutions(db_session, events))["other site, deleted vlan"] == "obsolete"


async def test_a_manual_check_closes_them_without_a_role_map(db_session, world) -> None:
    sites, events = world
    assert await DriftService(db_session).check_site(sites[0].id) == []  # no role map
    await db_session.commit()
    got = await _resolutions(db_session, events)
    assert {k for k, r in got.items() if r == "obsolete"} == GONE_ON_SITE_0
