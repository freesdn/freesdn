# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Imported NAT and rule sides are dicts, whatever shape the vendor answers in.

The gateway sync stored each vendor's ``source``, ``destination`` and ``target`` as
given and called every NAT row destination NAT. OPNsense 26.7's source NAT rows carry
``target`` as text (``"wanip"``), so ``GET /firewall/dashboard/nat-rules`` answered 500
for the whole organization (fsdn-lab, 2026-12-19, the all-areas read sweep), and its
outbound rules were labelled destination NAT. pfSense gives its sides as text, OpenWrt's
``target`` is the rule's kind, and OPNsense 26 and RouterOS spell a side in flat keys,
which were stored as ``{}``. DB-free; the sync's write is covered against PostgreSQL in
test_gateway_sync_vendor_values.py.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

from app.modules.gateway.schemas import ImportedNATResponse, ImportedRuleResponse
from app.modules.gateway.services import sync_service

# The shape of a source NAT row on the lab OPNsense 26.7 (values made up).
OPNSENSE_SNAT = {
    "uuid": "6b0c",
    "enabled": "1",
    "description": "outbound lan",
    "interface": "wan",
    "source_net": "10.251.1.0/24",
    "source_port": "",
    "source_not": "0",
    "destination_net": "any",
    "destination_port": "",
    "destination_not": "1",
    "target": "wanip",
    "target_port": "",
    "nonat": "0",
}


def _stored(**fields):
    row = {
        "id": uuid4(),
        "site_id": uuid4(),
        "device_id": uuid4(),
        "external_id": "n1",
        "name": "outbound",
        "description": None,
        "nat_type": "dnat",
        "source": {},
        "destination": {},
        "translation": {},
        "is_enabled": True,
        "last_synced_at": datetime.now(UTC),
    }
    row.update(fields)
    return SimpleNamespace(**row)


def test_a_nat_row_stored_with_a_plain_target_is_listed():
    reply = ImportedNATResponse.model_validate(_stored(translation="wanip", source="any"))
    assert reply.translation == {"address": "wanip"}
    assert reply.source == {"address": "any"}
    assert reply.destination == {}


def test_a_rule_stored_with_plain_sides_is_listed():
    reply = ImportedRuleResponse.model_validate(
        SimpleNamespace(
            id=uuid4(),
            site_id=uuid4(),
            device_id=uuid4(),
            external_id="r1",
            name="allow lan",
            description=None,
            rule_index=0,
            direction="in",
            action="pass",
            protocol="any",
            source="lan",
            destination=None,
            is_enabled=True,
            hit_count=0,
            last_hit=None,
            last_synced_at=datetime.now(UTC),
        )
    )
    assert reply.source == {"address": "lan"}
    assert reply.destination == {}


def test_opnsense_source_nat_is_source_nat_with_its_target():
    nat_type, source, destination, translation = sync_service._nat_fields("opnsense", OPNSENSE_SNAT)
    assert nat_type == "snat"
    assert source == {"address": "10.251.1.0/24"}
    assert destination == {"address": "any"}
    assert translation == {"address": "wanip"}


def test_opnsense_no_nat_rule_says_so():
    row = {**OPNSENSE_SNAT, "nonat": "1", "target": ""}
    assert sync_service._nat_fields("opnsense", row)[3] == {"no_nat": True}


def test_pfsense_outbound_mapping_sides_are_dicts():
    row = {
        "source": "10.251.2.0/24",
        "sourceport": "",
        "destination": "any",
        "dstport": "443",
        "target": "198.51.100.7",
        "natport": "",
        "nonat": False,
    }
    assert sync_service._nat_fields("pfsense", row) == (
        "snat",
        {"address": "10.251.2.0/24"},
        {"address": "any", "port": "443"},
        {"address": "198.51.100.7"},
    )


def test_routeros_chain_decides_the_kind():
    dst = {
        "chain": "dstnat",
        "action": "dst-nat",
        "dst-address": "198.51.100.7",
        "dst-port": "8443",
        "protocol": "tcp",
        "to-addresses": "10.251.4.20",
        "to-ports": "443",
    }
    assert sync_service._nat_fields("mikrotik", dst) == (
        "dnat",
        {},
        {"address": "198.51.100.7", "port": "8443"},
        {"address": "10.251.4.20", "port": "443", "action": "dst-nat"},
    )
    masq = {"chain": "srcnat", "action": "masquerade", "src-address": "10.251.4.0/24"}
    assert sync_service._nat_fields("mikrotik", masq) == (
        "snat",
        {"address": "10.251.4.0/24"},
        {},
        {"action": "masquerade"},
    )


def test_openwrt_target_is_the_kind_not_an_address():
    forward = {
        "target": "DNAT",
        "src": "wan",
        "src_ip": "",
        "src_port": "",
        "src_dip": "",
        "src_dport": "8080",
        "dest": "lan",
        "dest_ip": "10.251.3.20",
        "dest_port": "80",
    }
    assert sync_service._nat_fields("openwrt", forward) == (
        "dnat",
        {"zone": "wan"},
        {"port": "8080"},
        {"zone": "lan", "address": "10.251.3.20", "port": "80"},
    )
    snat = {
        "target": "SNAT",
        "src": "lan",
        "src_ip": "10.251.3.0/24",
        "src_dip": "198.51.100.9",
        "dest": "wan",
        "dest_ip": "",
    }
    assert sync_service._nat_fields("openwrt", snat) == (
        "snat",
        {"zone": "lan", "address": "10.251.3.0/24"},
        {"zone": "wan"},
        {"address": "198.51.100.9"},
    )


def test_another_vendor_keeps_its_type_and_a_dict_target():
    row = {"type": "dnat", "source": {"address": "any"}, "target": "10.0.0.5"}
    assert sync_service._nat_fields("unifi", row) == (
        "dnat",
        {"address": "any"},
        {},
        {"address": "10.0.0.5"},
    )


def test_rule_sides_from_flat_keys():
    opn = {"source_net": "lan", "destination_net": "10.251.1.1", "destination_port": "443"}
    assert sync_service._rule_side(opn, "source") == {"address": "lan"}
    assert sync_service._rule_side(opn, "destination") == {
        "address": "10.251.1.1",
        "port": "443",
    }
    ros = {"src-address": "10.251.4.0/24", "dst-port": "22"}
    assert sync_service._rule_side(ros, "source") == {"address": "10.251.4.0/24"}
    assert sync_service._rule_side(ros, "destination") == {"port": "22"}
    nested = {"source": {"network": "lan"}, "destination": "any"}
    assert sync_service._rule_side(nested, "source") == {"network": "lan"}
    assert sync_service._rule_side(nested, "destination") == {"address": "any"}
