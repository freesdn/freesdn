# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The gateway import wizard, end to end on fake boxes (device-free).

Walked on the lab (2026-12-10, steps 1-3 on Lab Core and Main Site, then cancelled):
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

from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app.adapters.base import AdapterResult
from app.core.crypto import encrypt_dict
from app.models.core import Organization, Site, User
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.api import import_api
from app.modules.gateway.models import CanonicalVLAN, NetworkRole
from app.modules.gateway.schemas import ImportSessionStep
from app.modules.gateway.services import import_service
from app.modules.gateway.services.distribution_service import (
    DistributionError,
    DistributionService,
)
from app.modules.gateway.services.import_service import ImportService
from app.modules.gateway.services.role_map_service import RoleMapService
from app.services.adapter_staging import AdapterStagingService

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

    def __init__(self, vlans, interfaces=None, leases=None, scopes=None):
        self.vlans = vlans
        self.interfaces = interfaces if interfaces is not None else {"interfaces": []}
        self.leases = leases if leases is not None else []
        self.scopes = scopes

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

    async def get_dhcp_scopes(self):
        if self.scopes is None:  # an adapter without the read (pfSense)
            return AdapterResult.fail("not supported", error_code="NOT_SUPPORTED")
        return self.scopes if isinstance(self.scopes, AdapterResult) else _ok(self.scopes)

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


@pytest.mark.parametrize("removed", [False, True], ids=["moved", "removed"])
async def test_a_gateway_that_went_away_does_not_stop_the_wizard(
    db_session, boxes, removed: bool
) -> None:
    """E1606: a role map takes its site's own gateways only. One that was moved to another
    site after it was put in this map, or removed, is left out of what the wizard saves."""
    org, site, gws = await _site(db_session, "mikrotik", "openwrt")
    other = Site(name="other", slug=uuid4().hex, organization_id=org.id)
    db_session.add(other)
    await db_session.flush()
    moved = GatewayConnection(
        org_id=org.id,
        site_id=site.id,
        name="moved",
        vendor="opnsense",
        host="moved.example.test",
        credentials=encrypt_dict({"api_key": "k"}),
        settings={},
    )
    db_session.add(moved)
    await db_session.flush()
    await RoleMapService(db_session).upsert_role_map(
        org.id, site.id, [{"gateway_id": str(moved.id), "role": "limb"}]
    )
    if removed:
        moved.deleted_at = datetime.now(UTC)
    else:
        moved.site_id = other.id
    await db_session.flush()
    boxes[str(gws[0].id)] = _Box(CHR_VLANS)
    boxes[str(gws[1].id)] = _Box(OPENWRT_VLANS)
    svc = ImportService(db_session)
    session = await svc.start_session(org.id, site.id)

    await svc.submit_roles(
        session.id, [{"gateway_id": str(gws[0].id), "role": "brain"}], org_id=org.id
    )

    role_map = await RoleMapService(db_session).get_role_map(site.id, org_id=org.id)
    assert [str(a.gateway_id) for a in role_map.assignments] == [str(gws[0].id)]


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


@pytest.mark.parametrize("decisions", [{}, {"vlan:30": "ignore"}, {"vlan:30": "keep_both"}])
async def test_nothing_imported_is_not_verified(
    db_session, boxes, distributed, decisions: dict[str, str]
) -> None:
    """E447: "verified", and the brain was not read."""
    svc, org, _, _, session = await _scanned(db_session, boxes, brain_box=_Box(CHR_VLANS))
    session = await svc.submit_reconciliation(session.id, decisions, org_id=org.id)
    report = session.verification_report
    assert report["status"] == "nothing_to_verify"
    assert (report["imported"], report["mismatches"], distributed) == ([], [], [])


async def test_an_import_whose_brain_was_removed_is_not_verified(
    db_session, boxes, distributed
) -> None:
    """E447: "verified" too, with nothing to read it back from."""
    svc, org, _, gws, session = await _scanned(db_session, boxes, brain_box=_Box(CHR_VLANS))
    gws[0].deleted_at = datetime.now(UTC)
    await db_session.flush()
    session = await svc.submit_reconciliation(session.id, {"vlan:30": "import"}, org_id=org.id)
    report = session.verification_report
    assert (report["status"], report["imported"]) == ("mismatches_found", [30])
    assert "could not be read back" in report["mismatches"][-1]["issue"]


async def test_a_tag_twice_on_the_brain_is_one_vlan_and_is_said(
    db_session, boxes, distributed
) -> None:
    """E528: the last of the two was imported, here the one without an address, and
    nothing said that there was another."""
    spare = {"device": "vlan02", "parent": "vtnet2", "tag": 20, "description": "SPARE"}
    svc, org, site, _, session = await _scanned(
        db_session,
        boxes,
        brain_box=_Box({"vlans": [*OPNSENSE_VLANS["vlans"], spare]}, OPNSENSE_INTERFACES),
        brain_vendor="opnsense",
    )
    [shown] = session.scan_results["brain_vlans"]
    assert (shown["description"], shown["subnet"]) == ("GUESTS", "10.20.0.0/24")
    [conflict] = session.conflicts
    assert (conflict["type"], conflict["vlan_tag"]) == ("duplicate_tag", 20)
    assert "takes the one on vlan01, not the one on vlan02" in conflict["message"]

    await svc.submit_reconciliation(session.id, {"vlan:20": "import"}, org_id=org.id)
    vlan = await db_session.scalar(select(CanonicalVLAN).where(CanonicalVLAN.site_id == site.id))
    assert (vlan.name, vlan.subnet) == ("GUESTS", "10.20.0.0/24")


async def test_a_distributed_vlan_is_offered_under_its_name(db_session, boxes) -> None:
    """Review of E112: the wizard showed, and imported, FreeSDN's own marker."""
    row = {"id": 0, "if": "em1", "tag": 20, "descr": "[FreeSdn:managed] Office #a1b2c3"}
    *_, session = await _scanned(db_session, boxes, brain_box=_Box([row]), brain_vendor="pfsense")

    [vlan] = session.scan_results["brain_vlans"]
    assert vlan["description"] == "Office"


async def test_a_long_description_is_cut_to_the_name_it_becomes(
    db_session, boxes, distributed
) -> None:
    """E528: cut at 255 while the column holds 64, it failed the import."""
    long = {**CHR_VLANS[0], "description": "Guests of the second floor, " * 4}
    svc, org, site, _, session = await _scanned(db_session, boxes, brain_box=_Box([long]))
    session = await svc.submit_reconciliation(session.id, {"vlan:30": "import"}, org_id=org.id)
    assert session.verification_report["imported"] == [30]
    vlan = await db_session.scalar(select(CanonicalVLAN).where(CanonicalVLAN.site_id == site.id))
    assert vlan.name == long["description"][:64]


# The brain hands out leases on VLAN 30; the limb's scope rows as OpenWrt's adapter gives
# them, for the DHCP section of lan30 (eth1.30).
_LEASES = [{"address": "10.30.0.50", "interface": "vlan30"}]


def _limb_scope(**state) -> dict:
    return {"scopes": [{"interface": "lan30", "names": ["eth1.30", "lan30", "vlan30"], **state}]}


@pytest.mark.parametrize(
    ("scopes", "reported"),
    [
        ({"scopes": []}, []),
        (_limb_scope(enabled=False, answers=False), []),
        ({"scopes": [{"interface": "lan", "names": ["br-lan", "lan"], "enabled": True}]}, []),
        (None, ["dhcp_not_checked"]),  # the limb's adapter cannot read it
        (_limb_scope(enabled=True, answers=True), ["double_dhcp"]),
        (_limb_scope(enabled=False, answers=True), ["double_dhcp"]),  # static hosts only
        (AdapterResult.fail("the box did not answer"), ["scan_error"]),
    ],
)
async def test_double_dhcp_is_a_limb_that_answers_dhcp_itself(
    db_session, boxes, scopes, reported: list[str]
) -> None:
    """E449: every limb that only carried a VLAN the brain serves was reported. Its review:
    one whose DHCP servers FreeSDN cannot read then passed for one that has none."""
    _, _, _, gws, session = await _scanned(
        db_session,
        boxes,
        brain_box=_Box(CHR_VLANS, leases=_LEASES),
        limb_box=_Box(OPENWRT_VLANS, scopes=scopes),
    )
    assert [c["type"] for c in session.conflicts] == reported
    if reported == ["double_dhcp"]:
        [conflict] = session.conflicts
        assert (conflict["vlan_tag"], conflict["limb"]) == (30, str(gws[1].id))
    # The page shows a conflict's ``vlan_tag`` and ``message``.
    if reported == ["dhcp_not_checked"]:
        [conflict] = session.conflicts
        assert (conflict["vlan_tag"], conflict["limb"]) == (30, str(gws[1].id))
        assert conflict["message"].startswith(
            f"Could not check whether {gws[1].name} hands out DHCP on VLAN 30 as well as the "
            "brain: FreeSDN cannot read this from this type of gateway"
        )
    if reported == ["scan_error"]:
        assert session.conflicts[0]["error"] == "DHCP servers could not be read"
        assert session.conflicts[0]["message"] == f"{gws[1].name}: DHCP servers could not be read"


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


def _admin(org_id, permissions=("*",)):
    from app.core.dependencies import CurrentUser

    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        organization_id=org_id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(user=user, permissions=list(permissions), accessible_site_ids=set())


@pytest.fixture
def writable(monkeypatch):
    """Read-only mode, off until a test turns it on."""
    mode = SimpleNamespace(read_only=False)

    async def read_only_now(_self):
        return mode.read_only

    monkeypatch.setattr(AdapterStagingService, "read_only_now", read_only_now)
    return mode


async def _step(svc, session, user, payload):
    return await import_api.advance_step(
        session.id, ImportSessionStep(payload=payload), current_user=user, svc=svc
    )


async def _nothing_stored(db, session) -> bool:
    """The session waits at the reconcile step as before, and no VLAN was made."""
    await db.refresh(session)
    vlans = select(CanonicalVLAN.id).where(CanonicalVLAN.site_id == session.site_id)
    return (
        session.current_step == 4
        and not session.reconciliation_decisions
        and (await db.scalars(vlans)).all() == []
    )


@pytest.mark.parametrize("choice", ["import", "adopt_brain"])
async def test_taking_a_vlan_over_needs_the_permission_to_distribute(
    db_session, boxes, distributed, writable, choice
) -> None:
    """The reconcile step distributes each VLAN it takes over, with ``gateway.import``
    alone. The steps that start no distribution need no more than that, as before."""
    org, site, gws = await _site(db_session, "mikrotik")
    boxes[str(gws[0].id)] = _Box(CHR_VLANS)
    svc = ImportService(db_session)
    session = await svc.start_session(org.id, site.id)
    importer = _admin(org.id, ["gateway.import"])
    await _step(svc, session, importer, {"roles": {str(gws[0].id): "brain"}})

    with pytest.raises(HTTPException) as refused:
        await _step(svc, session, importer, {"decisions": {"vlan:30": choice}})
    assert refused.value.status_code == 403
    assert "gateway.distribute" in str(refused.value.detail)
    assert await _nothing_stored(db_session, session)
    assert distributed == []

    both = _admin(org.id, ["gateway.import", "gateway.distribute"])
    done = await _step(svc, session, both, {"decisions": {"vlan:30": choice}})
    assert done.current_step == 6
    assert distributed == [(30, ["brain"])]


async def test_leaving_the_vlans_alone_needs_no_permission_to_distribute(
    db_session, boxes, distributed, writable
) -> None:
    svc, org, _, _, session = await _scanned(db_session, boxes, brain_box=_Box(CHR_VLANS))
    writable.read_only = True
    importer = _admin(org.id, ["gateway.import"])
    done = await _step(svc, session, importer, {"decisions": {"vlan:30": "ignore"}})
    assert done.current_step == 6
    assert distributed == []


async def test_a_vlan_is_not_taken_over_in_read_only_mode(
    db_session, boxes, distributed, writable
) -> None:
    """The VLAN was stored, its distribution refused, and the import was over."""
    svc, org, _, _, session = await _scanned(db_session, boxes, brain_box=_Box(CHR_VLANS))
    writable.read_only = True
    with pytest.raises(HTTPException) as refused:
        await _step(svc, session, _admin(org.id), {"decisions": {"vlan:30": "import"}})
    assert refused.value.status_code == 403
    assert "Read-only mode is on" in refused.value.detail
    assert await _nothing_stored(db_session, session)

    writable.read_only = False
    done = await _step(svc, session, _admin(org.id), {"decisions": {"vlan:30": "import"}})
    assert done.current_step == 6
    assert distributed == [(30, ["brain"])]


async def test_the_step_route_takes_the_page_choices(
    db_session, boxes, distributed, writable
) -> None:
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


async def test_an_import_that_stops_half_way_says_what_was_done(
    db_session, boxes, monkeypatch
) -> None:
    """E1543: it went back to the choices without a word, one VLAN imported by then, and a
    second try was told that this VLAN is managed already."""
    vlans = [{**CHR_VLANS[0], "name": f"vlan{t}", "vlan_id": t} for t in (30, 40, 50)]
    svc, org, site, _, session = await _scanned(db_session, boxes, brain_box=_Box(vlans))
    assert [v["tag"] for v in session.scan_results["brain_vlans"]] == [30, 40, 50]
    done: list[int] = []

    async def distribute(self, vlan, role_map, **_kw):
        if done:
            raise ConnectionResetError("db-1.internal went away")
        done.append(vlan.vlan_id)
        raise DistributionError("no address on the brain")

    monkeypatch.setattr(DistributionService, "distribute_vlan", distribute)
    choices = {f"vlan:{t}": "import" for t in (30, 40, 50)}
    session = await svc.submit_reconciliation(session.id, choices, org_id=org.id)

    report = session.verification_report
    assert (session.status, session.current_step) == ("completed", 6)
    assert (report["status"], report["imported"]) == ("mismatches_found", [30, 40])
    assert [(m["vlan_tag"], m["type"]) for m in report["mismatches"]] == [
        (30, "not_distributed"),
        (None, "stopped"),
        (50, "not_applied"),
    ]
    assert "stopped after VLAN 40" in report["mismatches"][1]["issue"]
    assert "db-1.internal" not in str(report)
    kept = await db_session.scalars(
        select(CanonicalVLAN.vlan_id).where(CanonicalVLAN.site_id == site.id)
    )
    assert sorted(kept) == [30, 40]


async def test_an_import_that_did_nothing_can_be_sent_again(
    db_session, boxes, distributed, monkeypatch
) -> None:
    svc, org, _, _, session = await _scanned(db_session, boxes, brain_box=_Box(CHR_VLANS))
    session_id, choice = session.id, {"vlan:30": "import"}

    async def fails(*_a, **_kw):
        raise ConnectionResetError("gone")

    with monkeypatch.context() as patch:
        patch.setattr(ImportService, "_apply_decisions", fails)
        with pytest.raises(ConnectionResetError):
            await svc.submit_reconciliation(session_id, choice, org_id=org.id)

    session = await svc.submit_reconciliation(session_id, choice, org_id=org.id)
    assert session.verification_report["status"] == "verified"
