# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The route conflict report does not count a tunnel against itself.

Found on the lab (2026-12-10): a site reached through a saved WireGuard connection has
a VPN config naming the connection's interface, with the far network as its remote
subnet. The connection's allowed IPs sit inside that subnet, so ``/vpn/routes/conflicts``
reported a "subset" warning between the connection and the site config: one tunnel,
two records, a warning that never goes away. A real overlap between two tunnels is
still reported.

Real PostgreSQL through the ``db_session`` savepoint fixture."""

from __future__ import annotations

from uuid import uuid4

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.core import Organization, Site
from app.models.vpn import SiteToSiteTunnel, SiteVPNConfiguration, VPNConnectionRecord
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
    unknown, one = frozenset[str](), frozenset({"wireguard:x"})
    assert len(VPNRouteConflictService._find_conflicts(sources, [unknown, unknown])) == 1
    assert VPNRouteConflictService._find_conflicts(sources, [one, one | {"site:y"}]) == []


# ── site-to-site tunnels (E326) ──────────────────────────────────────────────


async def _joined(db: AsyncSession, org_id: object, a: object, b: object, nets: dict) -> None:
    """A tunnel as generate-keys leaves it: each side holds the other's networks."""
    db.add(
        SiteToSiteTunnel(
            id=uuid4(), organization_id=org_id, site_a_id=a, site_b_id=b, status="active",
            config_a={"allowed_ips": nets[b]}, config_b={"allowed_ips": nets[a]},
        )
    )  # fmt: skip
    await db.flush()


async def test_two_sites_with_the_same_network_joined_by_a_tunnel_conflict(
    db_session: AsyncSession,
) -> None:
    """E326: the report read a key nothing writes, so no keyed tunnel was ever in it."""
    org_id, branch, depot = await _org(db_session)
    await _joined(
        db_session, org_id, branch, depot,
        {branch: ["192.168.1.0/24"], depot: ["192.168.1.0/24", "10.5.0.0/24"]},
    )  # fmt: skip

    report = await VPNRouteConflictService(db_session).detect_conflicts(org_id)

    [conflict] = report["conflicts"]
    assert (conflict["subnet"], conflict["overlap_type"]) == ("192.168.1.0/24", "exact")
    assert {conflict["source_a"][-2:], conflict["source_b"][-2:]} == {":a", ":b"}
    assert report["scanned_sources"] == 3


async def test_a_site_in_two_tunnels_does_not_conflict_with_itself(
    db_session: AsyncSession,
) -> None:
    """E326, the control: the hub's networks stand in both of its tunnels, and FreeSDN's
    own connection to a site names that site's networks too."""
    org_id, branch, depot = await _org(db_session)
    hub = Site(id=uuid4(), organization_id=org_id, name="Hub", slug=f"hub-{uuid4().hex[:8]}")
    db_session.add(hub)
    await db_session.flush()
    nets = {
        hub.id: ["10.0.0.0/16", "10.0.7.0/24"], branch: ["10.1.0.0/24"], depot: ["10.2.0.0/24"],
    }  # fmt: skip
    await _joined(db_session, org_id, hub.id, branch, nets)
    await _joined(db_session, org_id, depot, hub.id, nets)
    db_session.add(_config(org_id, branch, "wg-branch", ["10.1.0.0/24"]))
    await db_session.flush()

    report = await VPNRouteConflictService(db_session).detect_conflicts(org_id)

    assert report["conflicts"] == []


def _between(org_id: object, site_id: object, remote: list[str], local: list[str]) -> object:
    config = _config(org_id, site_id, None, remote)
    config.local_subnets = local  # type: ignore[attr-defined]
    return config


async def test_two_sites_that_name_each_other_do_not_conflict(db_session: AsyncSession) -> None:
    """E1386: the network of one end is the far end of the other: an "error" for every pair
    of sites whose configs were filled in as the form asks."""
    org_id, branch, depot = await _org(db_session)
    db_session.add(_between(org_id, branch, ["10.2.0.0/24"], ["10.1.0.0/24"]))
    db_session.add(_between(org_id, depot, ["10.1.0.0/24"], ["10.2.0.0/24"]))
    await db_session.flush()

    assert (await VPNRouteConflictService(db_session).detect_conflicts(org_id))["conflicts"] == []


async def test_a_second_way_to_a_site_does_not_conflict(db_session: AsyncSession) -> None:
    """E1386: a primary and a backup config of one site lead to the same networks."""
    org_id, branch, _depot = await _org(db_session)
    for iface in ("wg-one", None):
        config = _config(org_id, branch, iface, ["10.1.0.0/16"])
        config.local_subnets = ["10.1.0.0/24"]  # type: ignore[attr-defined]
        db_session.add(config)
    await db_session.flush()

    assert (await VPNRouteConflictService(db_session).detect_conflicts(org_id))["conflicts"] == []


async def test_two_sites_with_one_local_network_conflict(db_session: AsyncSession) -> None:
    """The control: both sites are 192.168.1.0/24, and only one of them can be reached."""
    org_id, branch, depot = await _org(db_session)
    db_session.add(_between(org_id, branch, [], ["192.168.1.0/24"]))
    db_session.add(_between(org_id, depot, [], ["192.168.1.0/24"]))
    await db_session.flush()

    [conflict] = (await VPNRouteConflictService(db_session).detect_conflicts(org_id))["conflicts"]

    assert {conflict["source_a"], conflict["source_b"]} == {
        "site_config:Branch",
        "site_config:Depot",
    }


async def test_a_report_that_could_not_be_made_is_no_clean_one(monkeypatch) -> None:
    """E1386: an error of the database read as "no conflicts"."""
    from types import SimpleNamespace

    async def _fails(_stmt: object) -> object:
        raise RuntimeError("the database is away")

    service = VPNRouteConflictService(SimpleNamespace(execute=_fails))  # type: ignore[arg-type]
    with pytest.raises(RuntimeError):
        await service.detect_conflicts(uuid4())


async def test_a_site_limited_reader_does_not_learn_the_other_sites_networks(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E326: a side's networks are the far side's setting; the grant is on the site."""
    from app.core import site_access

    org_id, branch, depot = await _org(db_session)
    await _joined(
        db_session, org_id, branch, depot, {branch: ["10.1.0.0/24"], depot: ["10.2.0.0/24"]}
    )
    monkeypatch.setattr(site_access, "site_ids_for_request", lambda: {branch})
    svc = VPNRouteConflictService(db_session)

    await svc._collect_sources(org_id)

    assert [cidr for cidr, _label, _type in svc._site_networks] == ["10.1.0.0/24"]
