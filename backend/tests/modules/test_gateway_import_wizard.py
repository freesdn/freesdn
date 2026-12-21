# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The gateway import wizard, end to end on fake boxes (device-free).

Walked on fsdn-lab (2026-12-10, steps 1-3 on Lab Core and Main Site, then cancelled):
- the page's reconcile choices (import, adopt_brain, ...) were refused by the API, so the
  wizard could not finish once the brain had a VLAN;
- the roles were kept on the session only, and the apply step needs the site's role
  map, so a site without one had nothing distributed and still ended "verified";
- a gateway limb was read with the switch call get_vlans (a bare list): OpenWrt's scan
  failed with an AttributeError; RouterOS, OpenWrt and pfSense answer their VLAN read
  with a list, which the brain scan read as {"vlans": [...]} only;
- an imported VLAN had no subnet or gateway (VLAN rows carry none on OPNsense), which
  the distribution engine refuses, and the page read mismatches as vlan_tag + issue.
The payloads below are the adapters' own shapes on the lab boxes.
"""

from __future__ import annotations

from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app.core.crypto import encrypt_dict
from app.models.core import Organization, Site, User
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.api import import_api
from app.modules.gateway.models import CanonicalVLAN, NetworkRole
from app.modules.gateway.schemas import ImportSessionStep
from app.modules.gateway.services import import_service
from app.modules.gateway.services.distribution_service import DistributionService
from app.modules.gateway.services.import_service import ImportService
from app.modules.gateway.services.role_map_service import RoleMapService

# RouterOS (lab CHR): the VLAN read is a list with the address on the row.
CHR_VLANS = [
    {
        "id": "*1",
        "name": "vlan30",
        "vlan_id": 30,
        "interface": "ether2",
        "running": True,
        "disabled": False,
        "address": "10.30.0.1/24",
    }
]
# OpenWrt: a list of VLAN devices (eth1.30), no address on a limb.
OPENWRT_VLANS = [
    {
        "name": "lan30",
        "device": "eth1.30",
        "vlan_id": 30,
        "parent": "eth1",
        "status": "up",
        "ipv4_address": None,
        "ipv4_subnet": "",
    }
]
# OPNsense: {"vlans": [...]} with tag; the address is on the interface of the device.
OPNSENSE_VLANS = {
    "vlans": [{"device": "vlan01", "parent": "vtnet1", "tag": 20, "description": "GUESTS"}],
    "count": 1,
}
OPNSENSE_INTERFACES = {
    "interfaces": [
        {"device": "vtnet1", "ipv4_address": "10.251.1.1", "ipv4_subnet": "24"},
        {"device": "vlan01", "ipv4_address": "10.20.0.1", "ipv4_subnet": "24"},
    ]
}


def _ok(data):
    return SimpleNamespace(success=True, data=data)


class _Box:
    """A gateway as the wizard's adapter sees it."""

    def __init__(self, vlans, interfaces=None, leases=None):
        self.vlans = vlans
        self.interfaces = interfaces if interfaces is not None else {"interfaces": []}
        self.leases = leases if leases is not None else []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def get_interfaces(self):
        return _ok(self.interfaces)

    async def get_vlan_devices(self):
        return _ok(self.vlans)

    async def get_vlans(self, site_id=None):
        # BaseAdapter's switch read: a bare list, not an AdapterResult
        return []

    async def get_dhcp_leases(self):
        return _ok(self.leases)

    async def get_dns_overrides(self):
        return SimpleNamespace(success=False, data=None)


async def _site(db, *vendors: str):
    org = Organization(name="Import", slug=uuid4().hex)
    db.add(org)
    await db.flush()
    site = Site(name="Main", slug=uuid4().hex, organization_id=org.id)
    db.add(site)
    await db.flush()
    gws = []
    for vendor in vendors:
        gw = GatewayConnection(
            org_id=org.id,
            site_id=site.id,
            name=f"lab-{vendor}",
            vendor=vendor,
            host=f"{vendor}.example.test",
            credentials=encrypt_dict({"api_key": "k"}),
            settings={},
            is_online=True,
        )
        db.add(gw)
        gws.append(gw)
    await db.flush()
    return org, site, gws


@pytest.fixture
def boxes(monkeypatch):
    found: dict[str, _Box] = {}
    monkeypatch.setattr(import_service, "build_adapter", lambda gw: found[str(gw.id)])
    return found


@pytest.fixture
def distributed(monkeypatch):
    """The distribution engine's refusal rule, without its device writes."""
    calls: list[tuple[int, list[str]]] = []

    async def distribute(self, vlan, role_map, *, triggered_by=None, retries=None):
        brain = next((a for a in role_map.assignments if a.role == NetworkRole.BRAIN), None)
        DistributionService._reject_unroutable_vlan(vlan, brain)
        calls.append((vlan.vlan_id, sorted(str(a.role) for a in role_map.assignments)))
        return SimpleNamespace(id=uuid4(), status="completed", error_message=None)

    monkeypatch.setattr(DistributionService, "distribute_vlan", distribute)
    return calls


async def _scanned(db, boxes, *, brain_box, limb_box=None, brain_vendor="mikrotik"):
    vendors = (brain_vendor, "openwrt") if limb_box is not None else (brain_vendor,)
    org, site, gws = await _site(db, *vendors)
    boxes[str(gws[0].id)] = brain_box
    roles = [{"gateway_id": str(gws[0].id), "role": "brain"}]
    if limb_box is not None:
        boxes[str(gws[1].id)] = limb_box
        roles.append({"gateway_id": str(gws[1].id), "role": "limb"})
    svc = ImportService(db)
    session = await svc.start_session(org.id, site.id)
    session = await svc.submit_roles(session.id, roles, org_id=org.id)
    return svc, org, site, gws, session


async def test_the_scan_reads_each_vendor_shape(db_session, boxes) -> None:
    _, _, _, gws, session = await _scanned(
        db_session, boxes, brain_box=_Box(CHR_VLANS), limb_box=_Box(OPENWRT_VLANS)
    )
    assert session.conflicts == []
    assert session.scan_results["brain_vlans"] == [
        {
            "tag": 30,
            "description": "vlan30",
            "parent": "ether2",
            "device": "vlan30",
            "subnet": "10.30.0.0/24",
            "gateway_ip": "10.30.0.1",
        }
    ]
    assert [v["tag"] for v in session.scan_results["limb_vlans"][str(gws[1].id)]] == [30]


async def test_an_opnsense_vlan_takes_its_address_from_its_interface(db_session, boxes) -> None:
    _, _, _, _, session = await _scanned(
        db_session,
        boxes,
        brain_box=_Box(OPNSENSE_VLANS, OPNSENSE_INTERFACES),
        brain_vendor="opnsense",
    )
    (vlan,) = session.scan_results["brain_vlans"]
    assert (vlan["tag"], vlan["description"], vlan["parent"]) == (20, "GUESTS", "vtnet1")
    assert (vlan["subnet"], vlan["gateway_ip"]) == ("10.20.0.0/24", "10.20.0.1")


async def test_the_roles_become_the_site_role_map(db_session, boxes) -> None:
    org, site, gws = await _site(db_session, "mikrotik", "openwrt")
    spare = GatewayConnection(
        org_id=org.id,
        site_id=None,  # an org-level gateway: not discovered at the site, kept
        name="spare",
        vendor="opnsense",
        host="spare.example.test",
        credentials=encrypt_dict({"api_key": "k"}),
        settings={},
    )
    db_session.add(spare)
    await db_session.flush()
    await RoleMapService(db_session).upsert_role_map(
        org.id,
        site.id,
        [
            {"gateway_id": str(spare.id), "role": "brain"},
            {"gateway_id": str(gws[0].id), "role": "limb", "suppress_dhcp": True},
        ],
    )
    boxes[str(gws[0].id)] = _Box(CHR_VLANS)
    boxes[str(gws[1].id)] = _Box(OPENWRT_VLANS)
    svc = ImportService(db_session)
    session = await svc.start_session(org.id, site.id)
    await svc.submit_roles(
        session.id,
        [
            {"gateway_id": str(gws[0].id), "role": "brain"},
            {"gateway_id": str(gws[1].id), "role": "limb"},
        ],
        org_id=org.id,
    )

    role_map = await RoleMapService(db_session).get_role_map(site.id, org_id=org.id)
    roles = {str(a.gateway_id): (str(a.role), a.suppress_dhcp) for a in role_map.assignments}
    assert roles == {
        str(gws[0].id): ("brain", True),  # the wizard's brain, its settings kept
        str(gws[1].id): ("limb", False),
    }


async def test_the_page_choices_import_and_distribute(db_session, boxes, distributed) -> None:
    svc, org, site, _, session = await _scanned(
        db_session, boxes, brain_box=_Box(CHR_VLANS), limb_box=_Box(OPENWRT_VLANS)
    )
    session = await svc.submit_reconciliation(session.id, {"vlan:30": "import"}, org_id=org.id)

    vlan = await db_session.scalar(select(CanonicalVLAN).where(CanonicalVLAN.site_id == site.id))
    assert (vlan.vlan_id, vlan.subnet, vlan.gateway_ip) == (30, "10.30.0.0/24", "10.30.0.1")
    assert distributed == [(30, ["brain", "limb"])]
    assert len(session.distribution_ids) == 1
    assert session.verification_report["status"] == "verified"
    assert session.verification_report["imported"] == [30]


async def test_a_vlan_the_engine_refuses_is_reported(db_session, boxes, distributed) -> None:
    svc, org, site, _, session = await _scanned(
        db_session,
        boxes,
        brain_box=_Box(OPNSENSE_VLANS, {"interfaces": []}),  # no address on vlan01
        brain_vendor="opnsense",
    )
    session = await svc.submit_reconciliation(
        session.id, {"vlan:20": "adopt_brain", "vlan:99": "import"}, org_id=org.id
    )

    report = session.verification_report
    assert report["status"] == "mismatches_found"
    issues = {m["vlan_tag"]: m["issue"] for m in report["mismatches"]}
    assert set(issues) == {20, 99}
    assert issues[20].startswith("Not distributed: VLAN 20 needs a subnet")
    assert "did not find" in issues[99]
    assert distributed == []
    # the VLAN is kept as a FreeSDN VLAN to edit and distribute
    assert (
        await db_session.scalar(
            select(CanonicalVLAN.vlan_id).where(CanonicalVLAN.site_id == site.id)
        )
        == 20
    )


def _admin(org_id):
    from app.core.dependencies import CurrentUser

    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        organization_id=org_id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(user=user, permissions=["*"], accessible_site_ids=set())


async def test_the_step_route_takes_the_page_choices(db_session, boxes, distributed) -> None:
    svc, org, _, _, session = await _scanned(
        db_session, boxes, brain_box=_Box(CHR_VLANS), limb_box=_Box(OPENWRT_VLANS)
    )
    user = _admin(org.id)

    with pytest.raises(HTTPException) as refused:
        await import_api.advance_step(
            session.id,
            ImportSessionStep(payload={"decisions": {"vlan:30": "merge"}}),
            current_user=user,
            svc=svc,
        )
    assert refused.value.status_code == 400

    done = await import_api.advance_step(
        session.id,
        ImportSessionStep(payload={"decisions": {"vlan:30": "import"}}),
        current_user=user,
        svc=svc,
    )
    assert done.current_step == 6


async def test_roles_naming_a_gateway_the_wizard_did_not_find_are_refused(
    db_session, boxes
) -> None:
    org, site, gws = await _site(db_session, "mikrotik")
    boxes[str(gws[0].id)] = _Box(CHR_VLANS)
    svc = ImportService(db_session)
    session = await svc.start_session(org.id, site.id)

    with pytest.raises(HTTPException) as refused:  # a 400 with the reason, not a 500
        await import_api.advance_step(
            session.id,
            ImportSessionStep(payload={"roles": {str(uuid4()): "brain"}}),
            current_user=_admin(org.id),
            svc=svc,
        )
    assert refused.value.status_code == 400
    assert "not discovered" in refused.value.detail
