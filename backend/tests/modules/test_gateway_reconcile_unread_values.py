# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The Reconcile tab's import and alignment say only what they read. Real PostgreSQL.

* E112: "Import from brain" read ``name``, ``subnet`` and ``gateway_ip`` off the VLAN
  row, which no brain gives that way (pfSense and OPNsense hold the address on the
  interface, RouterOS in ``address``): every VLAN already in FreeSDN lost its subnet and
  gateway, and one made on the brain came in as 0.0.0.0/0 with DHCP on.
* E113: a device that could not be read counted as one that misses every VLAN, or, with
  nothing measured at all, as 100 % aligned.
* E431: OPNsense answers ``{"vlans": [...], "count": n}``, and both read it as a list.

The rows are the adapters' own shapes on the lab boxes.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import select

from app.adapters.pfsense import client as pfsense_client
from app.modules.gateway.models import (
    CanonicalAddressGroup,
    CanonicalDHCPScope,
    CanonicalVLAN,
    ManagementState,
    NetworkRole,
    SiteRoleAssignment,
    SiteRoleMap,
)
from app.modules.gateway.services import reconciliation_service
from app.modules.gateway.services.canonical_service import CanonicalService
from app.modules.gateway.services.distribution_service import (
    DistributionError,
    DistributionService,
)
from app.modules.gateway.services.reconciliation_service import ReconciliationService
from tests.adapters.test_pfsense_v2_contract import _lab_box, make_adapter
from tests.modules.test_gateway_import_wizard import (
    CHR_VLANS,
    OPNSENSE_INTERFACES,
    OPNSENSE_VLANS,
    _Box,
    _site,
)

# pfSense: the tag is a number, the address is on the interface assigned to em1.20.
PFSENSE_VLANS = [{"id": 0, "if": "em1", "tag": 20, "pcp": None, "descr": "", "vlanif": "em1.20"}]
FAILED = SimpleNamespace(success=False, data=None, error="the box did not answer")


class _Device(_Box):
    """Notes whether it was connected at each read."""

    connected = False

    def __init__(self, *args: Any) -> None:
        super().__init__(*args)
        self.connected_reads: list[bool] = []

    async def __aenter__(self) -> Any:
        self.connected = True
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        self.connected = False
        return False

    async def get_vlan_devices(self) -> Any:
        self.connected_reads.append(self.connected)
        return FAILED if self.vlans is None else await super().get_vlan_devices()

    async def get_interfaces(self) -> Any:
        self.connected_reads.append(self.connected)
        return FAILED if self.interfaces is FAILED else await super().get_interfaces()


async def _world(db, monkeypatch, *boxes: tuple[str, _Device]):
    """A site whose first box is the brain and the others limbs."""
    org, site, gws = await _site(db, *(vendor for vendor, _ in boxes))
    role_map = SiteRoleMap(organization_id=org.id, site_id=site.id)
    role_map.assignments = [
        SiteRoleAssignment(
            gateway_id=gw.id,
            device_type="gateway",
            role=NetworkRole.LIMB if i else NetworkRole.BRAIN,
        )
        for i, gw in enumerate(gws)
    ]
    db.add(role_map)
    await db.flush()
    found = {gw.id: box for gw, (_, box) in zip(gws, boxes, strict=True)}

    async def adapter(_self: Any, gateway_id: Any) -> Any:
        return found[gateway_id]

    monkeypatch.setattr(ReconciliationService, "_get_gateway_adapter", adapter)
    return org, site, role_map


def _vlan(org: Any, site: Any, tag: int, **fields: Any) -> CanonicalVLAN:
    return CanonicalVLAN(
        organization_id=org.id,
        site_id=site.id,
        vlan_id=tag,
        **{
            "name": "Office",
            "subnet": f"10.{tag}.0.0/24",
            "gateway_ip": f"10.{tag}.0.1",
            "external_ids": {},
            **fields,
        },
    )


async def test_values_the_brain_did_not_give_keep_what_freesdn_has(db_session, monkeypatch) -> None:
    """E112: a pfSense VLAN with no interface address and no description."""
    org, site, role_map = await _world(
        db_session, monkeypatch, ("pfsense", _Device(PFSENSE_VLANS, {"interfaces": []}))
    )
    known = _vlan(org, site, 20)
    db_session.add(known)
    await db_session.flush()

    result = await ReconciliationService(db_session).import_from_brain(role_map, org_id=org.id)

    assert (known.name, known.subnet, known.gateway_ip) == ("Office", "10.20.0.0/24", "10.20.0.1")
    assert (result.unchanged, result.updated, result.errors) == (1, 0, [])


@pytest.mark.parametrize("by_hand", [False, True])
async def test_an_import_takes_the_vlans_scope_and_address_group_along(
    db_session, monkeypatch, by_hand: bool
) -> None:
    """E648: the VLAN got the brain's network, and they kept the old one. One that somebody
    changed stays, as with an edit."""
    org, site, role_map = await _world(
        db_session, monkeypatch, ("opnsense", _Device(OPNSENSE_VLANS, OPNSENSE_INTERFACES))
    )
    await CanonicalService(db_session).create_vlan(
        org.id,
        site_id=site.id,
        vlan_id=20,
        name="Office",
        subnet="10.20.0.0/16",
        gateway_ip="10.20.9.1",
        dhcp_range_start="10.20.0.100",
        dhcp_range_end="10.20.0.200",
    )
    scope = (await db_session.scalars(select(CanonicalDHCPScope))).one()
    group = (await db_session.scalars(select(CanonicalAddressGroup))).one()
    if by_hand:
        scope.gateway, group.members = "10.20.9.2", ["10.20.0.0/16", "192.0.2.7"]
    await db_session.flush()

    service = ReconciliationService(db_session)
    await service.import_from_brain(role_map, org_id=org.id, dry_run=True)
    assert (scope.subnet_mask, group.members[0]) == ("255.255.0.0", "10.20.0.0/16")
    await service.import_from_brain(role_map, org_id=org.id)
    await db_session.commit()
    db_session.expire_all()

    scope = (await db_session.scalars(select(CanonicalDHCPScope))).one()
    group = (await db_session.scalars(select(CanonicalAddressGroup))).one()
    assert (scope.range_start, scope.range_end) == ("10.20.0.100", "10.20.0.200")
    if by_hand:
        assert (scope.subnet_mask, scope.gateway) == ("255.255.0.0", "10.20.9.2")
        assert group.members == ["10.20.0.0/16", "192.0.2.7"]
    else:
        assert (scope.subnet_mask, scope.gateway) == ("255.255.255.0", "10.20.0.1")
        assert group.members == ["10.20.0.0/24"]
    assert group.description == "[FreeSdn:managed] GUESTS subnet"


@pytest.mark.parametrize("dhcp_enabled", [True, False])
async def test_an_import_does_not_move_the_subnet_from_under_the_range(
    db_session, monkeypatch, dhcp_enabled: bool
) -> None:
    """Review of E648: the VLAN took the brain's subnet and kept its range in the old one.
    With DHCP off the range is not used, as in an edit."""
    org, site, role_map = await _world(
        db_session, monkeypatch, ("opnsense", _Device(OPNSENSE_VLANS, OPNSENSE_INTERFACES))
    )
    vlan = await CanonicalService(db_session).create_vlan(
        org.id,
        site_id=site.id,
        vlan_id=20,
        name="Office",
        subnet="10.21.0.0/24",
        gateway_ip="10.21.0.1",
        dhcp_range_start="10.21.0.100",
        dhcp_range_end="10.21.0.200",
    )
    vlan.dhcp_enabled = dhcp_enabled
    await db_session.flush()
    service = ReconciliationService(db_session)

    tried = await service.import_from_brain(role_map, org_id=org.id, dry_run=True)
    result = await service.import_from_brain(role_map, org_id=org.id)
    await db_session.flush()

    scope = (await db_session.scalars(select(CanonicalDHCPScope))).one()
    assert (vlan.name, vlan.dhcp_range_start) == ("GUESTS", "10.21.0.100")
    assert tried.errors == result.errors
    if dhcp_enabled:
        assert (vlan.subnet, vlan.gateway_ip) == ("10.21.0.0/24", "10.21.0.1")
        assert scope.gateway == "10.21.0.1"
        [said] = result.errors
        assert "VLAN 20 is 10.20.0.0/24 on the brain" in said
        assert "(10.21.0.100 to 10.21.0.200) is not in that" in said
        assert result.vlans[0]["subnet"] == "10.21.0.0/24"
    else:
        assert (vlan.subnet, vlan.gateway_ip) == ("10.20.0.0/24", "10.20.0.1")
        assert result.errors == []


async def test_interfaces_that_cannot_be_read_blank_nothing_and_are_said(
    db_session, monkeypatch
) -> None:
    """E112: the address is on the interface, and that read failed."""
    org, site, role_map = await _world(
        db_session, monkeypatch, ("opnsense", _Device(OPNSENSE_VLANS, FAILED))
    )
    known = _vlan(org, site, 20)
    db_session.add(known)
    await db_session.flush()

    result = await ReconciliationService(db_session).import_from_brain(role_map, org_id=org.id)

    assert (known.name, known.subnet, known.gateway_ip) == ("GUESTS", "10.20.0.0/24", "10.20.0.1")
    [error] = result.errors
    assert "interfaces could not be read" in error


@pytest.mark.parametrize(
    ("vendor", "box", "expected"),
    [
        (
            "opnsense",
            _Device(OPNSENSE_VLANS, OPNSENSE_INTERFACES),
            (20, "GUESTS", "10.20.0.0/24", "10.20.0.1"),
        ),
        ("mikrotik", _Device(CHR_VLANS), (30, "vlan30", "10.30.0.0/24", "10.30.0.1")),
    ],
)
async def test_a_new_vlan_comes_in_with_the_brains_own_address(
    db_session, monkeypatch, vendor: str, box: _Device, expected: tuple[Any, ...]
) -> None:
    """E112: it came in as 0.0.0.0/0, with DHCP on. E431: OPNsense's failed the import."""
    org, _site_row, role_map = await _world(db_session, monkeypatch, (vendor, box))

    result = await ReconciliationService(db_session).import_from_brain(role_map, org_id=org.id)

    assert result.created == 1
    made = (await db_session.execute(select(CanonicalVLAN))).scalar_one()
    assert (made.vlan_id, made.name, made.subnet, made.gateway_ip) == expected
    assert (made.dhcp_enabled, made.management_state) == (False, ManagementState.ADOPTED)


# One tag on two ports of the box, as OPNsense takes it; the address is on the second.
_TWICE = {
    "vlans": [
        {"device": "vlan02", "parent": "vtnet2", "tag": 20, "description": "SPARE"},
        *OPNSENSE_VLANS["vlans"],
    ],
    "count": 2,
}


@pytest.mark.parametrize("known", [False, True])
async def test_a_tag_twice_on_the_brain_comes_in_once_and_is_said(
    db_session, monkeypatch, known: bool
) -> None:
    """E528: the second insert broke the unique index, and the whole
    import with it. A VLAN FreeSDN has took the last row's name."""
    org, site, role_map = await _world(
        db_session, monkeypatch, ("opnsense", _Device(_TWICE, OPNSENSE_INTERFACES))
    )
    if known:
        db_session.add(_vlan(org, site, 20))
        await db_session.flush()

    result = await ReconciliationService(db_session).import_from_brain(role_map, org_id=org.id)

    vlan = (await db_session.execute(select(CanonicalVLAN))).scalar_one()
    assert (vlan.vlan_id, vlan.name) == (20, "GUESTS")
    assert (vlan.subnet, vlan.gateway_ip) == ("10.20.0.0/24", "10.20.0.1")
    assert (result.created, result.updated, len(result.vlans)) == (not known, known, 1)
    assert result.errors == [
        "VLAN 20 is on the brain more than once: FreeSDN takes the one on vlan01, not the one on "
        "vlan02"
    ]


# Both ports of the tag have an address.
_BOTH = {
    "interfaces": [
        {"device": "vlan02", "ipv4_address": "10.99.0.1", "ipv4_subnet": "24"},
        *OPNSENSE_INTERFACES["interfaces"],
    ]
}


@pytest.mark.parametrize(
    ("port", "subnet", "after"),
    [
        ("vlan01", "10.5.0.0/24", ("GUESTS", "10.20.0.0/24", "10.20.0.1")),  # by its port
        ("", "10.20.0.7/24", ("GUESTS", "10.20.0.0/24", "10.20.0.1")),  # by its network
        ("", "10.5.0.0/24", None),
        ("vlan07", "10.5.0.0/24", None),
    ],
)
async def test_a_tag_on_two_ports_does_not_move_a_vlan_to_another_network(
    db_session, monkeypatch, port: str, subnet: str, after: tuple[str, str, str] | None
) -> None:
    """Review of E528: the first of the two with an address was taken, here vlan02's
    10.99.0.0/24, whichever of them the VLAN was. Where nothing tells, it is left alone, and
    the page says so: it shows the alignment report's ``errors``, read after each import."""
    org, site, role_map = await _world(
        db_session, monkeypatch, ("opnsense", _Device(_TWICE, _BOTH))
    )
    [brain] = role_map.assignments
    known = _vlan(org, site, 20, subnet=subnet, gateway_ip="10.5.0.1")
    known.external_ids = {str(brain.gateway_id): port} if port else {}
    db_session.add(known)
    await db_session.flush()
    before = (known.name, known.subnet, known.gateway_ip)
    service = ReconciliationService(db_session)

    result = await service.import_from_brain(role_map, org_id=org.id)
    report = await service.check_alignment(role_map, org_id=org.id)

    assert (known.name, known.subnet, known.gateway_ip) == (after or before)
    assert ([v["vlan_id"] for v in result.vlans], result.orphaned) == ([20], [])
    assert (result.updated, result.unchanged) == ((1, 0) if after else (0, 1))
    [said] = result.errors
    if after:
        assert "takes the one on vlan01, not the one on vlan02" in said
        assert report.errors == []
    else:
        assert "vlan02 with 10.99.0.0/24, vlan01 with 10.20.0.0/24" in said
        assert "leaves that VLAN as it is" in said
        assert report.errors == [said]


@pytest.mark.parametrize(
    ("stored", "name", "subnet", "gateway", "now"),
    [
        # Somebody set the other one's subnet and gateway, as the message asks for.
        ("vlan01", "SPARE", "10.99.0.0/24", "10.99.0.1", "vlan02"),
        # Its network moved to the other port, and the old port got a new one.
        ("vlan02", "GUESTS", "10.20.0.0/24", "10.20.0.1", "vlan01"),
    ],
    ids=["set-by-hand", "moved"],
)
async def test_the_vlans_own_network_wins_over_the_port_it_was_on(
    db_session, monkeypatch, stored: str, name: str, subnet: str, gateway: str, now: str
) -> None:
    """Review of E528: the stored port came first, so each import took the correction back
    that FreeSDN itself had asked for. The port goes along, also when nothing else changes."""
    org, site, role_map = await _world(
        db_session, monkeypatch, ("opnsense", _Device(_TWICE, _BOTH))
    )
    [brain] = role_map.assignments
    known = _vlan(org, site, 20, name=name, subnet=subnet, gateway_ip=gateway)
    known.external_ids = {str(brain.gateway_id): stored}
    db_session.add(known)
    await db_session.flush()
    service = ReconciliationService(db_session)

    await service.import_from_brain(role_map, org_id=org.id, dry_run=True)
    assert known.external_ids == {str(brain.gateway_id): stored}
    for _ in range(2):
        result = await service.import_from_brain(role_map, org_id=org.id)
        await db_session.flush()
        await db_session.refresh(known)
        assert (known.name, known.subnet, known.gateway_ip) == (name, subnet, gateway)
        assert known.external_ids == {str(brain.gateway_id): now}
        assert (result.updated, result.unchanged) == (0, 1)
        [said] = result.errors
        assert f"takes the one on {now}, not the one on {stored}" in said


# What an import up to 26.12 stored: the parent interface as the port, 0.0.0.0/0 for an
# address it could not read, and on OpenWrt, which gave no parent, the bare address.
_CHR_TWICE = [
    {**CHR_VLANS[0], "name": "vlan20", "vlan_id": 20, "address": "10.20.0.1/24"},
    {"name": "spare", "vlan_id": 20, "interface": "ether3", "address": "10.99.0.1/24"},
]
_PFSENSE_TWICE = [
    *PFSENSE_VLANS,
    {"id": 1, "if": "em2", "tag": 20, "descr": "", "vlanif": "em2.20"},
]
_PFSENSE_ADDRESSES = {
    "interfaces": [
        {"if": "em1.20", "ipaddr": "10.20.0.1", "subnet": "24"},
        {"if": "em2.20", "ipaddr": "10.99.0.1", "subnet": "24"},
    ]
}
_WRT = {"vlan_id": 20, "ipv4_subnet": "24"}
_OPENWRT_TWICE = [
    {**_WRT, "name": "lan20", "device": "eth0.20", "parent": "eth0", "ipv4_address": "10.20.0.1"},
    {**_WRT, "name": "spare", "device": "eth1.20", "parent": "eth1", "ipv4_address": "10.99.0.1"},
]


@pytest.mark.parametrize(
    ("vendor", "box", "port", "subnet", "gateway", "now"),
    [
        ("mikrotik", _Device(_CHR_TWICE), "ether3", "0.0.0.0/0", "0.0.0.0", "spare"),
        (
            "pfsense",
            _Device(_PFSENSE_TWICE, _PFSENSE_ADDRESSES),
            "em2",
            "0.0.0.0/0",
            "0.0.0.0",
            "em2.20",
        ),
        ("openwrt", _Device(_OPENWRT_TWICE), "", "10.99.0.1", "10.99.0.1", "eth1.20"),
    ],
    ids=["mikrotik", "pfsense", "openwrt"],
)
async def test_a_vlan_an_older_version_imported_is_known_again(
    db_session,
    monkeypatch,
    vendor: str,
    box: _Device,
    port: str,
    subnet: str,
    gateway: str,
    now: str,
) -> None:
    """Review of E528, the upgrade: none of the brain's two rows looked like the VLAN."""
    org, site, role_map = await _world(db_session, monkeypatch, (vendor, box))
    [brain] = role_map.assignments
    known = _vlan(org, site, 20, subnet=subnet, gateway_ip=gateway)
    known.external_ids = {str(brain.gateway_id): port}
    db_session.add(known)
    await db_session.flush()

    result = await ReconciliationService(db_session).import_from_brain(role_map, org_id=org.id)

    assert (known.subnet, known.gateway_ip) == ("10.99.0.0/24", "10.99.0.1")
    assert known.external_ids == {str(brain.gateway_id): now}
    assert result.updated == 1


# OpenWrt: ``wan`` and ``wan6`` are two networks on one device, eth0.2.
_WAN = {"device": "eth0.2", "vlan_id": 2, "parent": "eth0", "status": "up"}
OPENWRT_WAN = [
    {**_WAN, "name": "wan6", "ipv4_address": None, "ipv4_subnet": ""},
    {**_WAN, "name": "wan", "ipv4_address": "192.0.2.10", "ipv4_subnet": "24"},
]


@pytest.mark.parametrize("dry_run", [True, False])
async def test_two_networks_on_one_vlan_device_are_one_vlan(
    db_session, monkeypatch, dry_run: bool
) -> None:
    """E528: two rows with one tag; the import failed whole, and the dry run promised two."""
    org, _site_row, role_map = await _world(
        db_session, monkeypatch, ("openwrt", _Device(OPENWRT_WAN))
    )

    result = await ReconciliationService(db_session).import_from_brain(
        role_map, org_id=org.id, dry_run=dry_run
    )

    assert (result.created, result.errors) == (1, [])
    [vlan] = result.vlans
    assert (vlan["vlan_id"], vlan["name"], vlan["subnet"]) == (2, "wan", "192.0.2.0/24")
    made = (await db_session.execute(select(CanonicalVLAN))).scalars().all()
    assert [v.vlan_id for v in made] == ([] if dry_run else [2])


async def test_two_networks_on_one_vlan_device_are_no_choice(db_session, monkeypatch) -> None:
    """Review of E528: a WAN that got another address was "on the brain more than once", and
    FreeSDN could not tell eth0.2 from eth0.2."""
    org, site, role_map = await _world(db_session, monkeypatch, ("openwrt", _Device(OPENWRT_WAN)))
    known = _vlan(org, site, 2, name="wan", subnet="198.51.100.0/24", gateway_ip="198.51.100.7")
    db_session.add(known)
    await db_session.flush()
    service = ReconciliationService(db_session)

    report = await service.check_alignment(role_map, org_id=org.id)
    result = await service.import_from_brain(role_map, org_id=org.id)

    assert (known.subnet, known.gateway_ip) == ("192.0.2.0/24", "192.0.2.10")
    assert (report.errors, result.errors, result.updated) == ([], [], 1)


async def test_a_brain_read_twice_gets_the_time_for_two_reads(db_session, monkeypatch) -> None:
    """Review of E528: for a tag that is there twice the alignment reads the interfaces too,
    and both had to answer in the time of one."""

    class _Slow(_Device):
        async def get_vlan_devices(self) -> Any:
            await asyncio.sleep(0.7)
            return await super().get_vlan_devices()

        async def get_interfaces(self) -> Any:
            await asyncio.sleep(0.7)
            return await super().get_interfaces()

    monkeypatch.setattr(reconciliation_service, "_DEVICE_TIMEOUT", 1.0)
    org, site, role_map = await _world(db_session, monkeypatch, ("opnsense", _Slow(_TWICE, _BOTH)))
    db_session.add(_vlan(org, site, 20))
    await db_session.flush()

    report = await ReconciliationService(db_session).check_alignment(role_map, org_id=org.id)

    assert (report.aligned, report.errored) == (1, 0)


async def _distributed(vendor: str, monkeypatch) -> _Device:
    """The brain after FreeSDN distributed the VLAN "Office" to it: the description its
    plan sends, on pfSense as the adapter writes it."""
    marker = "[FreeSdn:managed] Office"
    if vendor == "opnsense":
        return _Device({"vlans": [{"device": "vlan01", "tag": 20, "description": marker}]})
    monkeypatch.setattr(pfsense_client, "_is_adapter_read_only", lambda: False)
    adapter = make_adapter(_lab_box())
    made = await adapter.create_vlan_interface(20, name="Office", description=marker)
    assert made.success, made.error
    box = _Device((await adapter.get_vlan_devices()).data)
    assert box.vlans[0]["descr"].startswith(f"{marker} #")
    return box


@pytest.mark.parametrize("vendor", ["pfsense", "opnsense"])
@pytest.mark.parametrize("stored", ["Office", "[FreeSdn:managed] Office #a1b2c3", None])
async def test_freesdns_own_marker_is_no_name(
    db_session, monkeypatch, vendor: str, stored: str | None
) -> None:
    """Review of E112: the import took the marker of a VLAN FreeSDN had distributed for
    the operator's label. "Office" became "[FreeSdn:managed] Office #a1b2c3", and the
    next distribution put a marker before it. One FreeSDN no longer has comes back
    under its name, and a name an earlier import spoiled is put right."""
    box = await _distributed(vendor, monkeypatch)
    org, site, role_map = await _world(db_session, monkeypatch, (vendor, box))
    if stored:
        db_session.add(_vlan(org, site, 20, name=stored))
        await db_session.flush()

    await ReconciliationService(db_session).import_from_brain(role_map, org_id=org.id)

    assert (await db_session.execute(select(CanonicalVLAN))).scalar_one().name == "Office"


_LONG = "Guests of the second floor and the meeting rooms, Office"


@pytest.mark.parametrize(
    ("label", "stored", "name"),
    [
        ("[FreeSdn:managed] [FreeSdn:managed] Office", "Office", "Office"),
        (
            "[FreeSdn:managed] [FreeSdn:managed] Office",
            "[FreeSdn:managed] [FreeSdn:managed] Office",
            "Office",
        ),
        (f"[FreeSdn:managed] {_LONG}", f"[FreeSdn:managed] {_LONG}"[:64], _LONG),
        (f"[FreeSdn:managed] {_LONG} #a1b2c3", f"[FreeSdn:managed] {_LONG}"[:64], _LONG),
        ("[FreeSdn:managed] Lab", f"[FreeSdn:managed] {_LONG}"[:64], _LONG[:46].strip()),
        (f"[FreeSdn:managed] {_LONG}", "Guests", "Guests"),  # the user's own, shorter
    ],
)
async def test_a_name_taken_from_a_marker_is_put_right_whole(
    db_session, monkeypatch, label: str, stored: str, name: str
) -> None:
    """Review of E112: each import took one marker away, and a name cut to the column's 64
    characters with its marker stayed cut."""
    box = _Device({"vlans": [{"device": "vlan01", "tag": 20, "description": label}]})
    org, site, role_map = await _world(db_session, monkeypatch, ("opnsense", box))
    known = _vlan(org, site, 20, name=stored)
    db_session.add(known)
    await db_session.flush()

    await ReconciliationService(db_session).import_from_brain(role_map, org_id=org.id)

    assert known.name == name


def test_the_marker_a_distribution_writes_reads_back_as_the_name() -> None:
    from app.modules.gateway.managed_marker import managed_marker, managed_name

    vlan = CanonicalVLAN(vlan_id=20, name="Lab #2", subnet="10.20.0.0/24", gateway_ip="10.20.0.1")
    plan = DistributionService(None)._build_vlan_plan(vlan, SimpleNamespace(device_id="b"), [], {})
    [params] = [s["params"] for s in plan["steps"] if s["action"] == "create_vlan_interface"]

    assert params["description"] == managed_marker("Lab #2") == "[FreeSdn:managed] Lab #2"
    assert managed_name(params["description"]) == "Lab #2"
    assert managed_name(params["description"] + " #0f1e2d") == "Lab #2"
    assert (managed_name("Office"), managed_name(None), managed_name("[FreeSdn:managed]")) == (
        None,
        None,
        "",
    )


async def test_a_new_vlan_with_no_address_on_the_brain_is_not_sent_out(
    db_session, monkeypatch
) -> None:
    """E112: 0.0.0.0/0 passed the engine's check and went to the devices."""
    org, _site_row, role_map = await _world(
        db_session, monkeypatch, ("pfsense", _Device(PFSENSE_VLANS))
    )

    await ReconciliationService(db_session).import_from_brain(role_map, org_id=org.id)

    made = (await db_session.execute(select(CanonicalVLAN))).scalar_one()
    assert (made.subnet, made.gateway_ip) == ("", "")
    with pytest.raises(DistributionError, match="needs a subnet"):
        await DistributionService(db_session).distribute_vlan(made, role_map)


async def test_a_device_that_cannot_be_read_is_an_error_not_a_missing_vlan(
    db_session, monkeypatch
) -> None:
    """E113, E431: the failed read counted as "this device has no VLANs"."""
    org, site, role_map = await _world(
        db_session,
        monkeypatch,
        ("opnsense", _Device(OPNSENSE_VLANS, OPNSENSE_INTERFACES)),
        ("openwrt", _Device(None)),
    )
    db_session.add(_vlan(org, site, 20))
    await db_session.flush()

    report = await ReconciliationService(db_session).check_alignment(role_map, org_id=org.id)

    assert (report.aligned, report.missing, report.errored) == (1, 0, 1)
    assert report.score == 100.0  # of what was measured
    [error] = [i for i in report.items if i.status == "error"]
    assert error.details["message"] == "the box did not answer"


async def test_a_site_where_nothing_was_measured_is_not_aligned(db_session, monkeypatch) -> None:
    """E113: every device failed, and the page showed 100 %."""
    org, site, role_map = await _world(db_session, monkeypatch, ("mikrotik", _Device(None)))
    db_session.add(_vlan(org, site, 30))
    await db_session.flush()

    report = await ReconciliationService(db_session).check_alignment(role_map, org_id=org.id)

    assert (report.errored, report.missing, report.score) == (1, 0, 0.0)


async def test_a_routeros_brains_vlans_are_compared(db_session, monkeypatch) -> None:
    """E113: RouterOS, OpenWrt and pfSense answer a list; the device is connected first."""
    box = _Device(CHR_VLANS)
    org, site, role_map = await _world(db_session, monkeypatch, ("mikrotik", box))
    db_session.add_all([_vlan(org, site, 30), _vlan(org, site, 31)])
    await db_session.flush()

    report = await ReconciliationService(db_session).check_alignment(role_map, org_id=org.id)

    assert (report.aligned, report.missing, report.score) == (1, 1, 50.0)
    assert box.connected_reads == [True]


async def test_an_opnsense_brains_vlans_are_compared(db_session, monkeypatch) -> None:
    """E431: its answer's keys were read as the rows, which ended the whole check."""
    box = _Device(
        {"vlans": [*OPNSENSE_VLANS["vlans"], {"device": "vlan02", "tag": "21"}], "count": 2}
    )
    org, site, role_map = await _world(db_session, monkeypatch, ("opnsense", box))
    db_session.add_all([_vlan(org, site, 20), _vlan(org, site, 30)])
    await db_session.flush()

    report = await ReconciliationService(db_session).check_alignment(role_map, org_id=org.id)

    assert {(i.vlan_id, i.status) for i in report.items} == {
        (20, "aligned"),
        (30, "missing"),
        (21, "extra"),
    }
    assert report.errored == 0
