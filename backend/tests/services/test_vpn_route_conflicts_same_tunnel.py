# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The route conflict report does not count a tunnel against itself.

Found on fsdn-lab (2026-12-10): a site reached through a saved WireGuard connection has
a VPN config naming the connection's interface, with the far network as its remote
subnet. The connection's allowed IPs sit inside that subnet, so ``/vpn/routes/conflicts``
reported a "subset" warning between the connection and the site config: one tunnel,
two records, a warning that never goes away. A real overlap between two tunnels is
still reported.

Real PostgreSQL through the ``db_session`` savepoint fixture."""

from __future__ import annotations

from uuid import uuid4

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.core import Organization, Site
from app.models.vpn import SiteVPNConfiguration, VPNConnectionRecord
from app.services.vpn_integration import wireguard_interface_name
from app.services.vpn_route_conflicts import VPNRouteConflictService


async def _org(db: AsyncSession) -> tuple[object, object, object]:
    org = Organization(id=uuid4(), name="Routes probe", slug="routes-" + uuid4().hex[:10])
    db.add(org)
    await db.flush()
    sites = []
    for name in ("Branch", "Depot"):
        site = Site(
            id=uuid4(), organization_id=org.id, name=name, slug=f"{name.lower()}-{uuid4().hex[:8]}"
        )
        db.add(site)
        sites.append(site.id)
    await db.flush()
    return org.id, sites[0], sites[1]


def _config(org_id: object, site_id: object, iface: str | None, remote: list[str]) -> object:
    return SiteVPNConfiguration(
        id=uuid4(), organization_id=org_id, site_id=site_id, vpn_type="wireguard",
        vpn_source="manual", wireguard_interface=iface, remote_subnets=remote,
    )  # fmt: skip


async def test_a_tunnel_and_its_site_config_are_one_tunnel(db_session: AsyncSession) -> None:
    org_id, branch, _depot = await _org(db_session)
    conn = VPNConnectionRecord(
        id=uuid4(), name="to branch", vpn_type="wireguard", status="connected",
        organization_id=org_id, allowed_ips=["198.18.44.1/32"],
    )  # fmt: skip
    db_session.add(conn)
    db_session.add(_config(org_id, branch, wireguard_interface_name(conn.id), ["198.18.44.0/24"]))
    await db_session.flush()

    report = await VPNRouteConflictService(db_session).detect_conflicts(org_id)

    assert report["conflicts"] == []
    assert report["scanned_sources"] == 2


async def test_another_tunnel_to_the_same_network_is_still_a_conflict(
    db_session: AsyncSession,
) -> None:
    org_id, branch, depot = await _org(db_session)
    conn = VPNConnectionRecord(
        id=uuid4(), name="to branch", vpn_type="wireguard", status="connected",
        organization_id=org_id, allowed_ips=["198.18.44.1/32"],
    )  # fmt: skip
    db_session.add(conn)
    db_session.add(_config(org_id, branch, wireguard_interface_name(conn.id), ["198.18.44.0/24"]))
    db_session.add(_config(org_id, depot, "wg-other", ["198.18.44.0/24"]))
    await db_session.flush()

    report = await VPNRouteConflictService(db_session).detect_conflicts(org_id)

    pairs = sorted((c["source_a"], c["source_b"], c["overlap_type"]) for c in report["conflicts"])
    assert pairs == [
        ("site_config:Branch", "site_config:Depot", "exact"),
        ("wireguard:to branch", "site_config:Depot", "subset"),
    ]


def test_records_of_unknown_tunnels_are_compared_as_before() -> None:
    sources = [
        ("10.1.0.0/24", "a", "connection"),
        ("10.1.0.0/24", "b", "site_config"),
    ]
    assert len(VPNRouteConflictService._find_conflicts(sources)) == 1
    assert len(VPNRouteConflictService._find_conflicts(sources, [None, None])) == 1
    assert VPNRouteConflictService._find_conflicts(sources, ["wireguard:x", "wireguard:x"]) == []
