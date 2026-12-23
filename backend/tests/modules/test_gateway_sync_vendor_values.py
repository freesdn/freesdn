# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Gateway sync parses vendor values before writing typed columns. Real PostgreSQL.

The imported tables have Integer and Boolean columns, and the three brain
adapters answer in different dialects:

* RouterOS answers every value as a string (``"mtu": "1500"``,
  ``"disabled": "false"``). asyncpg refuses a str for an integer parameter, so
  a MikroTik gateway's interface section rolled back on every sync and its
  Interfaces tab stayed empty.
* The OPNsense adapter normalises interfaces to ``mac_address`` /
  ``ipv4_address`` / ``ipv4_subnet`` / ``vlan_id`` / ``link_type``; the writer
  read only pfSense's raw names (``macaddr`` / ``ipaddr`` / ``subnet`` /
  ``vlan`` / ``type``), so OPNsense interfaces landed with none of them.
* OPNsense's NAT API answers ``{"rows": [...]}`` with ``"enabled": "1"``; the
  writer read ``data["rules"]``, so NAT was never imported.

Each test fails on the previous sync_service.py.
"""

from __future__ import annotations

from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.core.crypto import encrypt_dict
from app.models.core import Organization, Site
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.models import (
    ImportedFirewallRule,
    ImportedInterface,
    ImportedNATRule,
    ImportedVPNTunnel,
)
from app.modules.gateway.services import sync_service
from app.modules.gateway.services.sync_service import SyncService


def _ok(data):
    return SimpleNamespace(success=True, data=data)


class _Adapter:
    def __init__(self, interfaces=None, nat=None, rules=None, vpn=None):
        self._interfaces = interfaces
        self._nat = nat
        self._rules = rules
        self._vpn = vpn

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        return False

    async def get_firewall_rules(self):
        return _ok(self._rules or {"rules": []})

    async def get_nat_rules(self):
        return _ok(self._nat or {"rules": []})

    async def get_vpn_status(self):
        return _ok(self._vpn or {})

    async def get_interfaces(self):
        return _ok(self._interfaces or {"interfaces": []})

    async def get_dhcp_leases(self):
        return _ok({"leases": []})


async def _gateway(db, vendor):
    org = Organization(name="Vendor values", slug=uuid4().hex)
    db.add(org)
    await db.flush()
    site = Site(name="office", slug=uuid4().hex, organization_id=org.id)
    db.add(site)
    await db.flush()
    gw = GatewayConnection(
        org_id=org.id,
        site_id=site.id,
        name=vendor,
        vendor=vendor,
        host=f"{vendor}.example.test",
        credentials=encrypt_dict({"username": "u"}),
        settings={},
    )
    db.add(gw)
    await db.flush()
    return gw


async def _rows(db, model, gw):
    return (await db.execute(select(model).where(model.device_id == gw.id))).scalars().all()


async def test_routeros_string_values_land_as_integers_and_booleans(db_session, monkeypatch):
    gw = await _gateway(db_session, "mikrotik")
    adapter = _Adapter(
        interfaces={
            "interfaces": [
                {
                    ".id": "*1",
                    "name": "ether1",
                    "type": "ether",
                    "mtu": "1500",
                    "mac-address": "AA:BB:CC:00:10:01",
                    "running": "true",
                    "disabled": "false",
                },
                {".id": "*2", "name": "vlan30", "type": "vlan", "mtu": "auto", "disabled": "true"},
            ],
            "addresses": [],
        },
        rules=[{".id": "*A", "action": "accept", "disabled": "true", "packets": "42"}],
    )
    monkeypatch.setattr(sync_service, "build_adapter", lambda _gw: adapter)

    result = await SyncService(db_session).sync_gateway(gw.id)

    assert result["status"] == "success"
    ifaces = {i.name: i for i in await _rows(db_session, ImportedInterface, gw)}
    assert set(ifaces) == {"ether1", "vlan30"}
    assert ifaces["ether1"].mtu == 1500
    assert ifaces["ether1"].mac_address == "AA:BB:CC:00:10:01"
    assert ifaces["ether1"].is_up is True and ifaces["ether1"].is_enabled is True
    assert ifaces["vlan30"].mtu is None and ifaces["vlan30"].is_enabled is False
    (rule,) = await _rows(db_session, ImportedFirewallRule, gw)
    assert rule.is_enabled is False and rule.hit_count == 42


async def test_opnsense_normalised_interface_fields_are_stored(db_session, monkeypatch):
    gw = await _gateway(db_session, "opnsense")
    adapter = _Adapter(
        interfaces={
            "interfaces": [
                {
                    "name": "LAN",
                    "description": "LAN",
                    "identifier": "lan",
                    "device": "igc1",
                    "status": "up",
                    "enabled": True,
                    "link_type": "vlan",
                    "mtu": 1500,
                    "mac_address": "aa:bb:cc:00:20:01",
                    "ipv4_address": "192.0.2.1",
                    "ipv4_subnet": "24",
                    "vlan_id": 30,
                    "parent_interface": "igc0",
                }
            ]
        }
    )
    monkeypatch.setattr(sync_service, "build_adapter", lambda _gw: adapter)

    await SyncService(db_session).sync_gateway(gw.id)

    (iface,) = await _rows(db_session, ImportedInterface, gw)
    assert (iface.mac_address, iface.ipv4_address, iface.ipv4_subnet) == (
        "aa:bb:cc:00:20:01",
        "192.0.2.1",
        "24",
    )
    assert (iface.vlan_tag, iface.if_type, iface.parent_interface, iface.is_up) == (
        30,
        "vlan",
        "igc0",
        True,
    )


async def test_opnsense_nat_rows_are_imported(db_session, monkeypatch):
    gw = await _gateway(db_session, "opnsense")
    adapter = _Adapter(
        nat={
            "rows": [
                {"uuid": "n1", "enabled": "1", "description": "outbound"},
                {"uuid": "n2", "enabled": "0", "description": "parked"},
            ],
            "rowCount": 2,
        }
    )
    monkeypatch.setattr(sync_service, "build_adapter", lambda _gw: adapter)

    await SyncService(db_session).sync_gateway(gw.id)

    nat = {n.external_id: n.is_enabled for n in await _rows(db_session, ImportedNATRule, gw)}
    assert nat == {"n1": True, "n2": False}


async def test_opnsense_source_nat_row_lands_as_source_nat(db_session, monkeypatch):
    # OPNsense 26.7's source NAT rows are flat and carry the target as text
    # ("wanip"): stored as given, the row failed the reply and the imported NAT
    # list answered 500 (fsdn-lab, 2026-12-19); it was also labelled DNAT.
    gw = await _gateway(db_session, "opnsense")
    adapter = _Adapter(
        nat={
            "rows": [
                {
                    "uuid": "s1",
                    "enabled": "1",
                    "description": "outbound lan",
                    "source_net": "10.251.1.0/24",
                    "destination_net": "any",
                    "target": "wanip",
                    "nonat": "0",
                }
            ],
            "rowCount": 1,
        }
    )
    monkeypatch.setattr(sync_service, "build_adapter", lambda _gw: adapter)

    await SyncService(db_session).sync_gateway(gw.id)

    (row,) = await _rows(db_session, ImportedNATRule, gw)
    assert row.nat_type == "snat"
    assert row.source == {"address": "10.251.1.0/24"}
    assert row.destination == {"address": "any"}
    assert row.translation == {"address": "wanip"}


_LONG = "Allow the whole of the office to reach the printers " * 12


@pytest.mark.parametrize(
    ("vendor", "rules", "expected"),
    [
        (
            # pfSense: ids are numbers, the verdict is ``type``, the name ``descr``, and an
            # empty protocol is null.
            "pfsense",
            [
                {"id": 0, "type": "block", "protocol": None, "descr": "no telnet"},
                {"id": 1, "type": "reject", "protocol": "tcp/udp", "descr": ""},
                {"id": 2, "type": "pass", "protocol": "tcp", "descr": _LONG},
            ],
            [
                ("0", "no telnet", "block", "any"),
                ("1", "rule-1", "reject", "tcp/udp"),
                ("2", _LONG[:100], "pass", "tcp"),
            ],
        ),
        (
            "mikrotik",
            [
                {".id": "*1", "chain": "input", "action": "drop", "comment": "no telnet"},
                {".id": "*2", "chain": "forward", "action": "accept", "protocol": "tcp"},
                {".id": "*3", "chain": "forward", "action": "fasttrack-connection"},
            ],
            [
                ("*1", "no telnet", "block", "any"),
                ("*2", "rule-1", "pass", "tcp"),
                ("*3", "rule-2", "fasttrack-connection", "any"),
            ],
        ),
        (
            # OpenWrt: the verdict is ``target``, the protocol ``proto``, maybe a list.
            "openwrt",
            {
                "rules": [
                    {"id": "r1", "name": "guest", "target": "REJECT", "proto": ["tcp", "udp"]},
                    {"id": "r2", "name": "", "target": "DROP", "proto": ""},
                    {"id": "r3", "name": "web", "target": "ACCEPT", "proto": "tcp"},
                ]
            },
            [
                ("r1", "guest", "reject", "tcp udp"),
                ("r2", "rule-1", "block", "any"),
                ("r3", "web", "pass", "tcp"),
            ],
        ),
        (
            "opnsense",
            {"rules": [{"uuid": "u1", "action": "block", "description": "no telnet"}, {"id": 7}]},
            [("u1", "no telnet", "block", "any"), ("7", "rule-1", "unknown", "any")],
        ),
    ],
)
async def test_each_vendors_rules_land_with_their_own_verdict(
    db_session, monkeypatch, vendor, rules, expected
):
    """E116: pfSense's and OpenWrt's block rules were listed as pass rules, and one
    numeric id or long name lost every rule of the gateway."""
    gw = await _gateway(db_session, vendor)
    monkeypatch.setattr(sync_service, "build_adapter", lambda _gw: _Adapter(rules=rules))

    result = await SyncService(db_session).sync_gateway(gw.id)

    assert result["synced"]["firewall_rules"] == len(expected), result
    rows = sorted(await _rows(db_session, ImportedFirewallRule, gw), key=lambda r: r.rule_index)
    assert [(r.external_id, r.name, r.action, r.protocol) for r in rows] == expected


async def test_pfsense_nat_and_tunnels_with_numeric_ids_are_stored(db_session, monkeypatch):
    """E116: PostgreSQL refuses a number for the text id, and the section was lost."""
    gw = await _gateway(db_session, "pfsense")
    adapter = _Adapter(
        nat=[{"id": 3, "interface": "wan", "source": "lan", "target": "", "descr": "outbound"}],
        vpn={"wireguard": {"tunnels": [{"id": 0, "name": "tun_wg0", "descr": "office"}]}},
    )
    monkeypatch.setattr(sync_service, "build_adapter", lambda _gw: adapter)

    result = await SyncService(db_session).sync_gateway(gw.id)

    assert result["status"] == "success", result
    (nat,) = await _rows(db_session, ImportedNATRule, gw)
    (tunnel,) = await _rows(db_session, ImportedVPNTunnel, gw)
    assert (nat.external_id, nat.name) == ("3", "outbound")
    assert (tunnel.external_id, tunnel.name, tunnel.vpn_type, tunnel.status) == (
        "0",
        "office",
        "wireguard",
        "unknown",  # the row says nothing of a handshake (E445)
    )
