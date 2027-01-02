# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OpenWrt writes (ubus + UCI), replayed from recordings of a REAL lab router.

Same idea as ``test_pfsense_write_cassette.py``: each scenario is a whole write
lifecycle on the device (create, read back, change, read back, delete, read
again) through the adapter entry points the staged appliers call
(``services/adapter_openwrt_firewall.py``, ``adapter_openwrt_dhcp.py``) and the
gateway pages call. The firewall rule uses fw4's own option names (the OpenWrt
tab); the others use the gateway API's names, which reach OpenWrt unchanged
(``vendor_body`` has no OpenWrt translator). Every adapter write commits its UCI
config and reloads the service itself; there is no separate apply step.

An anonymous UCI section's FreeSDN id is made from its options, so it changes
with every edit: each step reads the list again and finds its row by content.

RECORD ONLY AGAINST A DISPOSABLE LAB ROUTER (a VM; take a snapshot first), with
FREESDN_RECORD_WRITES set to the same host as FREESDN_RECORD_HOST (see
``require_lab_write_target``). Objects are named "FreeSDN cassette ... (safe to
delete)" / ``fsdn-cassette``, use TEST-NET addresses, a documentation MAC and
lab-LAN addresses outside the DHCP pool, and are removed again; a leftover from
an interrupted recording is removed first.

Absent cassettes skip (public CI). The fake-router test records and replays
every scenario against an in-memory OpenWrt answering ubus like the lab box.
"""

from __future__ import annotations

import copy
import ipaddress
import json
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import pytest

from app.adapters.apply_context import apply_window
from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
from tests.fixtures_harness import use_cassette

LAB_HOST = "10.251.3.250"  # the lab LAN, outside its DHCP pool (.100-.249)


async def _rows(adapter: Any, read: str, key: str, match: Callable[[dict], bool]) -> list:
    result = await getattr(adapter, read)()
    assert result.success, result.error
    return [r for r in result.data[key] if match(r)]


def _body(kind: str, page: dict[str, Any]) -> dict[str, Any]:
    from app.modules.firewall.gateway_bodies import vendor_body

    return vendor_body("openwrt", kind, page)


async def _fw4(adapter: Any) -> dict[str, Any]:
    """What fw4 loaded, read from the router itself: ``nft --terse --json list
    ruleset`` (LuCI's firewall status page runs it; terse leaves out the set
    elements). The set types, the zone chains and the rule comments."""
    out = await adapter._api.call(
        "file",
        "exec",
        {"command": "/usr/sbin/nft", "params": ["--terse", "--json", "list", "ruleset"]},
    )
    items = [
        item
        for item in json.loads(out["stdout"])["nftables"]
        if next(iter(item.values())).get("table") == "fw4"
    ]
    return {
        "sets": {i["set"]["name"]: i["set"]["type"] for i in items if "set" in i},
        "chains": {i["chain"]["name"] for i in items if "chain" in i},
        "comments": {i["rule"].get("comment", "") for i in items if "rule" in i},
    }


RULE_NAME = "FreeSDN cassette rule (safe to delete)"
RULE = {  # the OpenWrt tab's body: fw4's own option names
    "name": RULE_NAME,
    "src": "wan",
    "dest": "lan",
    "proto": "tcp",
    "src_ip": "192.0.2.10",  # TEST-NET: no real source matches
    "dest_ip": LAB_HOST,
    "dest_port": "18443",
    "target": "ACCEPT",
    "enabled": False,
}


async def rule_lifecycle(adapter: Any) -> None:
    async def ours() -> list[dict[str, Any]]:
        return await _rows(
            adapter, "get_firewall_rules", "rules", lambda r: r.get("name") == RULE_NAME
        )

    for leftover in await ours():
        cleared = await adapter.delete_firewall_rule(leftover["id"])
        assert cleared.success, cleared.error

    created = await adapter.create_firewall_rule(RULE)
    assert created.success, created.error
    [row] = await ours()
    assert row["enabled"] is False, row  # created disabled, held disabled
    assert (row["src"], row["dest"], row["target"]) == ("wan", "lan", "ACCEPT"), row
    assert (row["src_ip"], row["dest_ip"], row["dest_port"]) == ("192.0.2.10", LAB_HOST, "18443")

    toggled = await adapter.toggle_firewall_rule(row["id"], True)
    assert toggled.success, toggled.error
    [row] = await ours()
    assert row["enabled"] is True, row

    edited = await adapter.update_firewall_rule(row["id"], {"dest_port": "8443", "enabled": False})
    assert edited.success, edited.error
    [row] = await ours()
    assert row["dest_port"] == "8443" and row["enabled"] is False, row
    assert row["dest_ip"] == LAB_HOST and row["src_ip"] == "192.0.2.10", row  # kept

    deleted = await adapter.delete_firewall_rule(row["id"])
    assert deleted.success, deleted.error
    assert await ours() == []


PF_NAME = "FreeSDN cassette port forward (safe to delete)"
PORT_FORWARD_PAGE = {
    "interface": "wan",
    "protocol": "tcp",
    "source_net": "192.0.2.0/24",  # TEST-NET: no real source matches
    "destination_port": "18443",
    "target_ip": LAB_HOST,
    "target_port": "443",
    "description": PF_NAME,
    "enabled": False,
}


async def port_forward_lifecycle(adapter: Any) -> None:
    async def ours() -> list[dict[str, Any]]:
        return await _rows(
            adapter, "get_port_forwards", "port_forwards", lambda r: r.get("name") == PF_NAME
        )

    for leftover in await ours():
        cleared = await adapter.delete_port_forward(leftover["id"])
        assert cleared.success, cleared.error

    created = await adapter.create_port_forward(_body("port_forward", PORT_FORWARD_PAGE))
    assert created.success, created.error
    [row] = await ours()
    assert row["enabled"] is False and row["interface"] == "wan", row
    assert (row["src_ip"], row["src_dport"]) == ("192.0.2.0/24", "18443"), row
    assert (row["dest_ip"], row["dest_port"]) == (LAB_HOST, "443"), row

    page = {**PORT_FORWARD_PAGE, "target_port": "8443"}
    edited = await adapter.update_port_forward(row["id"], _body("port_forward", page))
    assert edited.success, edited.error
    [row] = await ours()
    assert row["dest_port"] == "8443" and row["src_dport"] == "18443", row
    assert row["enabled"] is False and row["src_ip"] == "192.0.2.0/24", row

    deleted = await adapter.delete_port_forward(row["id"])
    assert deleted.success, deleted.error
    assert await ours() == []


SNAT_NAME = "FreeSDN cassette source NAT (safe to delete)"
SOURCE_NAT_PAGE = {
    "interface": "wan",
    "protocol": "tcp",
    "source_net": LAB_HOST,
    "destination_net": "192.0.2.30",  # TEST-NET
    "destination_port": "18443",
    "target": "10.250.0.13",  # the lab router's WAN address
    "description": SNAT_NAME,
    "enabled": False,
}


async def source_nat_lifecycle(adapter: Any) -> None:
    async def ours() -> list[dict[str, Any]]:
        return await _rows(
            adapter, "get_source_nat_rules", "rules", lambda r: r.get("name") == SNAT_NAME
        )

    for leftover in await ours():
        cleared = await adapter.delete_source_nat_rule(leftover["id"])
        assert cleared.success, cleared.error

    created = await adapter.create_source_nat_rule(_body("source_nat", SOURCE_NAT_PAGE))
    assert created.success, created.error
    [row] = await ours()
    assert row["enabled"] is False and (row["src"], row["dest"]) == ("lan", "wan"), row
    assert (row["src_ip"], row["dest_ip"], row["dest_port"]) == (LAB_HOST, "192.0.2.30", "18443")
    assert row["src_dip"] == "10.250.0.13", row

    page = {**SOURCE_NAT_PAGE, "destination_port": "8443"}
    edited = await adapter.update_source_nat_rule(row["id"], _body("source_nat", page))
    assert edited.success, edited.error
    [row] = await ours()
    assert row["dest_port"] == "8443" and row["src_dip"] == "10.250.0.13", row
    assert row["enabled"] is False, row

    deleted = await adapter.delete_source_nat_rule(row["id"])
    assert deleted.success, deleted.error
    assert await ours() == []


STATIC_MAPPING_PAGE = {
    "interface": "lan",
    "mac_address": "00:00:5e:00:53:01",  # documentation MAC range (RFC 7042)
    "ip_address": LAB_HOST,
    "hostname": "fsdn-cassette",
    "description": "FreeSDN cassette static mapping (safe to delete)",
}


async def static_mapping_lifecycle(adapter: Any) -> None:
    def match(r: dict[str, Any]) -> bool:
        return str(r.get("mac_address", "")).lower() == "00:00:5e:00:53:01"

    async def ours() -> list[dict[str, Any]]:
        return await _rows(adapter, "get_dhcp_static_mappings", "static_mappings", match)

    for leftover in await ours():
        cleared = await adapter.delete_dhcp_static_mapping(leftover["id"])
        assert cleared.success, cleared.error

    created = await adapter.create_dhcp_static_mapping(
        _body("dhcp_static_mapping", STATIC_MAPPING_PAGE)
    )
    assert created.success, created.error
    [row] = await ours()
    assert row["ip_address"] == LAB_HOST and row["hostname"] == "fsdn-cassette", row

    page = {**STATIC_MAPPING_PAGE, "ip_address": "10.251.3.251"}
    edited = await adapter.update_dhcp_static_mapping(row["id"], _body("dhcp_static_mapping", page))
    assert edited.success, edited.error
    [row] = await ours()
    assert row["ip_address"] == "10.251.3.251" and row["hostname"] == "fsdn-cassette", row

    deleted = await adapter.delete_dhcp_static_mapping(row["id"])
    assert deleted.success, deleted.error
    assert await ours() == []


HOST_OVERRIDE_PAGE = {
    "hostname": "fsdn-cassette",
    "domain": "example.com",
    "server": "192.0.2.40",
    "description": "FreeSDN cassette host override (safe to delete)",
}


async def host_override_lifecycle(adapter: Any) -> None:
    def match(r: dict[str, Any]) -> bool:
        return r.get("hostname") == "fsdn-cassette.example.com"

    async def ours() -> list[dict[str, Any]]:
        return await _rows(adapter, "get_dns_overrides", "overrides", match)

    for leftover in await ours():
        cleared = await adapter.delete_dns_override(leftover["id"])
        assert cleared.success, cleared.error

    created = await adapter.create_dns_override(_body("dns_override", HOST_OVERRIDE_PAGE))
    assert created.success, created.error
    [row] = await ours()
    assert row["ip_address"] == "192.0.2.40", row

    page = {**HOST_OVERRIDE_PAGE, "server": "192.0.2.41"}
    edited = await adapter.update_dns_override(row["id"], _body("dns_override", page))
    assert edited.success, edited.error
    [row] = await ours()
    assert row["ip_address"] == "192.0.2.41", row

    deleted = await adapter.delete_dns_override(row["id"])
    assert deleted.success, deleted.error
    assert await ours() == []


DOMAIN_OVERRIDE_PAGE = {
    "domain": "fsdn-cassette.example.com",
    "server": "192.0.2.50",
    "description": "FreeSDN cassette domain override (safe to delete)",
}


async def domain_override_lifecycle(adapter: Any) -> None:
    def match(r: dict[str, Any]) -> bool:
        return r.get("domain") == DOMAIN_OVERRIDE_PAGE["domain"]

    async def ours() -> list[dict[str, Any]]:
        return await _rows(adapter, "get_dns_domain_overrides", "domain_overrides", match)

    for leftover in await ours():
        cleared = await adapter.delete_dns_domain_override(leftover["id"])
        assert cleared.success, cleared.error

    created = await adapter.create_dns_domain_override(
        _body("dns_domain_override", DOMAIN_OVERRIDE_PAGE)
    )
    assert created.success, created.error
    [row] = await ours()
    assert row["server"] == "192.0.2.50", row

    page = {**DOMAIN_OVERRIDE_PAGE, "server": "192.0.2.51"}
    edited = await adapter.update_dns_domain_override(row["id"], _body("dns_domain_override", page))
    assert edited.success, edited.error
    [row] = await ours()
    assert row["server"] == "192.0.2.51" and "192.0.2.50" not in json.dumps(row), row

    deleted = await adapter.delete_dns_domain_override(row["id"])
    assert deleted.success, deleted.error
    assert await ours() == []


ROUTE_PAGE = {
    "network": "198.51.100.0/24",  # TEST-NET-2
    "gateway": "10.250.0.1",  # the lab router's WAN gateway
    "interface": "wan",
    "description": "FreeSDN cassette static route (safe to delete)",
}


async def static_route_lifecycle(adapter: Any) -> None:
    def match(r: dict[str, Any]) -> bool:
        return str(r.get("target")) == ROUTE_PAGE["network"]

    async def ours() -> list[dict[str, Any]]:
        return await _rows(adapter, "get_static_routes", "routes", match)

    async def kernel() -> list[dict[str, Any]]:
        return await _rows(
            adapter,
            "get_routing_table",
            "routing_table",
            lambda r: r.get("destination") == ROUTE_PAGE["network"],
        )

    for leftover in await ours():
        cleared = await adapter.delete_static_route(leftover["id"])
        assert cleared.success, cleared.error

    created = await adapter.create_static_route(_body("static_route", ROUTE_PAGE))
    assert created.success, created.error
    [row] = await ours()
    assert row["gateway"] == "10.250.0.1" and row["interface"] == "wan", row
    [live] = await kernel()  # netifd installed it
    assert live["gateway"] == "10.250.0.1" and live["interface"] == "wan", live

    edited = await adapter.update_static_route(
        row["id"], _body("static_route", {**ROUTE_PAGE, "metric": 7})
    )
    assert edited.success, edited.error
    [row] = await ours()
    assert row["metric"] == 7 and row["gateway"] == "10.250.0.1", row
    [live] = await kernel()
    assert live["metric"] == 7, live

    deleted = await adapter.delete_static_route(row["id"])
    assert deleted.success, deleted.error
    assert await ours() == [] and await kernel() == []


ROUTE_EDITS = "FreeSDN cassette route edits (safe to delete)"


def _route_edit(**fields: Any) -> dict[str, Any]:
    """An edit as the gateway page sends it: ``StaticRouteRequest`` dumped with
    ``exclude_unset`` (network and gateway are required, so always there)."""
    from app.modules.firewall.gateway_bodies import vendor_body
    from app.modules.firewall.schemas import StaticRouteRequest

    sent = StaticRouteRequest(**fields).model_dump(exclude_unset=True)
    return vendor_body("openwrt", "static_route", sent, partial=True)


async def static_route_edits(adapter: Any) -> None:
    """A route made as LuCI makes one (target and netmask apart), then edited from
    the gateway page: a new network as CIDR (the old netmask must not win, since
    netifd lets ``netmask`` override a prefix), switched off and on again
    (netifd's ``disabled``: the route leaves the kernel table and comes back), and
    a second route created off. Each step is read back in UCI and in the routes
    netifd installed."""

    async def ours() -> list[dict[str, Any]]:
        return await _rows(
            adapter,
            "get_static_routes",
            "routes",
            lambda r: str(r.get("description", "")).startswith(ROUTE_EDITS),
        )

    async def kernel(network: str) -> list[dict[str, Any]]:
        return await _rows(
            adapter, "get_routing_table", "routing_table", lambda r: r.get("destination") == network
        )

    for leftover in await ours():
        cleared = await adapter.delete_static_route(leftover["id"])
        assert cleared.success, cleared.error

    created = await adapter.create_static_route(
        {
            "interface": "wan",
            "target": "198.51.100.0",  # TEST-NET-2
            "netmask": "255.255.255.0",
            "gateway": "10.250.0.1",
            "description": ROUTE_EDITS,
        }
    )
    assert created.success, created.error
    [row] = await ours()
    assert (row["target"], row["netmask"], row["enabled"]) == (
        "198.51.100.0",
        "255.255.255.0",
        True,
    ), row
    assert len(await kernel("198.51.100.0/24")) == 1

    edited = await adapter.update_static_route(
        row["id"], _route_edit(network="198.51.100.0/25", gateway="10.250.0.1")
    )
    assert edited.success, edited.error
    [row] = await ours()
    assert (row["target"], row["netmask"]) == ("198.51.100.0/25", ""), row
    assert await kernel("198.51.100.0/24") == []
    assert len(await kernel("198.51.100.0/25")) == 1

    edited = await adapter.update_static_route(
        row["id"], _route_edit(network="198.51.100.0/25", gateway="10.250.0.1", enabled=False)
    )
    assert edited.success, edited.error
    [row] = await ours()
    assert row["enabled"] is False, row
    assert await kernel("198.51.100.0/25") == []

    edited = await adapter.update_static_route(
        row["id"], _route_edit(network="198.51.100.0/25", gateway="10.250.0.1", enabled=True)
    )
    assert edited.success, edited.error
    [row] = await ours()
    assert row["enabled"] is True, row
    assert len(await kernel("198.51.100.0/25")) == 1

    from app.modules.firewall.gateway_bodies import vendor_body
    from app.modules.firewall.schemas import StaticRouteRequest

    def new_route(**fields: Any) -> dict[str, Any]:
        # A new route as the gateway page sends it (``model_dump()``, whole).
        sent = StaticRouteRequest(gateway="10.250.0.1", **fields).model_dump()
        return vendor_body("openwrt", "static_route", sent)

    created = await adapter.create_static_route(
        new_route(
            network="198.51.100.128/25",
            interface="wan",
            description=f"{ROUTE_EDITS} 2",
            enabled=False,
        )
    )
    assert created.success, created.error
    [second] = [r for r in await ours() if r["description"] == f"{ROUTE_EDITS} 2"]
    assert (second["enabled"], second["interface"]) == (False, "wan"), second
    assert await kernel("198.51.100.128/25") == []

    # An interface the router does not have: netifd would keep the route and never
    # install it, so FreeSDN refuses it and writes nothing.
    refused = await adapter.create_static_route(
        new_route(
            network="198.51.100.192/26",
            interface="fsdn_nosuch",
            description=f"{ROUTE_EDITS} 3",
        )
    )
    assert not refused.success and refused.error_code == "INVALID_CONFIG", refused
    assert len(await ours()) == 2

    for item in await ours():
        deleted = await adapter.delete_static_route(item["id"])
        assert deleted.success, deleted.error
    assert await ours() == []
    assert await kernel("198.51.100.0/25") == [] and await kernel("198.51.100.128/25") == []


NAT_EDITS = "FreeSDN cassette source NAT edits (safe to delete)"


async def nat_edits(adapter: Any) -> None:
    """A source NAT rule created on, then switched off by an edit as the gateway
    page sends it (``exclude_unset``: just ``enabled``); fw4 loads it, then leaves
    it out. The NAT list shows its source match (``src_ip``, ``src_port``)."""
    from app.modules.firewall.gateway_bodies import vendor_body
    from app.modules.firewall.schemas import SourceNATRuleRequest

    async def ours() -> list[dict[str, Any]]:
        return await _rows(
            adapter, "get_source_nat_rules", "rules", lambda r: r.get("name") == NAT_EDITS
        )

    loaded = f"!fw4: {NAT_EDITS}"
    for leftover in await ours():
        cleared = await adapter.delete_source_nat_rule(leftover["id"])
        assert cleared.success, cleared.error

    page = {
        **SOURCE_NAT_PAGE,
        "source_port": "40000-40100",
        "description": NAT_EDITS,
        "enabled": True,
    }
    created = await adapter.create_source_nat_rule(_body("source_nat", page))
    assert created.success, created.error
    [row] = await ours()
    assert row["enabled"] is True, row
    assert loaded in (await _fw4(adapter))["comments"]  # fw4 loaded it

    [listed] = await _rows(adapter, "get_nat_rules", "rules", lambda r: r.get("name") == NAT_EDITS)
    assert (listed["src_ip"], listed["src_port"], listed["target"]) == (
        LAB_HOST,
        "40000-40100",
        "SNAT",
    ), listed

    sent = SourceNATRuleRequest(enabled=False).model_dump(exclude_unset=True)
    edited = await adapter.update_source_nat_rule(
        row["id"], vendor_body("openwrt", "source_nat", sent, partial=True)
    )
    assert edited.success, edited.error
    [row] = await ours()
    assert row["enabled"] is False and row["src_dip"] == "10.250.0.13", row
    assert row["src_port"] == "40000-40100", row
    assert loaded not in (await _fw4(adapter))["comments"]  # fw4 leaves it out

    deleted = await adapter.delete_source_nat_rule(row["id"])
    assert deleted.success, deleted.error
    assert await ours() == []


ALIAS_PAGE = {
    "name": "fsdn_cassette_alias",
    "alias_type": "host",
    "content": ["192.0.2.60"],  # TEST-NET
    "description": "FreeSDN cassette alias (safe to delete)",
    "enabled": True,
}


async def alias_lifecycle(adapter: Any) -> None:
    name = ALIAS_PAGE["name"]

    async def ours() -> list[dict[str, Any]]:
        return await _rows(adapter, "get_aliases", "aliases", lambda r: r.get("name") == name)

    for leftover in await ours():
        cleared = await adapter.delete_alias(leftover["id"])
        assert cleared.success, cleared.error

    # What fw4 would skip or drop is refused before anything is written.
    spaced = await adapter.create_alias(_body("alias", {**ALIAS_PAGE, "name": "fsdn cassette"}))
    assert not spaced.success and spaced.error_code == "INVALID_ALIAS_NAME", spaced
    mixed = {**ALIAS_PAGE, "content": ["192.0.2.60", "2001:db8::60"]}
    refused = await adapter.create_alias(_body("alias", mixed))
    assert not refused.success and refused.error_code == "INVALID_ALIAS_ENTRY", refused

    created = await adapter.create_alias(_body("alias", ALIAS_PAGE))
    assert created.success, created.error
    [row] = await ours()
    assert (row["entries"], row["family"], row["enabled"]) == (["192.0.2.60"], "ipv4", True)
    assert (await _fw4(adapter))["sets"][name] == "ipv4_addr"  # fw4 loaded it
    # The same set again is reported, not refused (a retried distribution meets the
    # one it made); nothing is written. Other entries are refused (unit tests).
    again = await adapter.create_alias(_body("alias", ALIAS_PAGE))
    assert again.success and again.data["already_existed"] is True, again

    page = {**ALIAS_PAGE, "content": ["192.0.2.60", "198.51.100.0/24"], "description": "edited"}
    edited = await adapter.update_alias(row["id"], _body("alias", page))
    assert edited.success, edited.error
    [row] = await ours()
    assert row["entries"] == ["192.0.2.60", "198.51.100.0/24"], row
    assert row["description"] == "edited", row

    # An IPv4 set made IPv6 in place stopped every later firewall load (fw4
    # "set already exists with different datatype"): refused, nothing written.
    six = {**ALIAS_PAGE, "content": ["2001:db8::60"]}
    refused = await adapter.update_alias(row["id"], _body("alias", six))
    assert not refused.success and refused.error_code == "ALIAS_FAMILY_CHANGE", refused
    [kept] = await ours()
    assert kept["entries"] == row["entries"] and kept["family"] == "ipv4", kept

    page = {**ALIAS_PAGE, "enabled": False}
    edited = await adapter.update_alias(row["id"], _body("alias", page))
    assert edited.success, edited.error
    [row] = await ours()
    assert (row["entries"], row["enabled"]) == (["192.0.2.60"], False), row
    assert name not in (await _fw4(adapter))["sets"]  # fw4 leaves a disabled set out

    deleted = await adapter.delete_alias(row["id"])
    assert deleted.success, deleted.error
    assert await ours() == []

    # An IPv6 set is one of its own, and fw4 loads it as one.
    six = {**ALIAS_PAGE, "content": ["2001:db8::60", "2001:db8:1::/48"]}
    created = await adapter.create_alias(_body("alias", six))
    assert created.success, created.error
    [row] = await ours()
    assert (row["family"], row["entries"]) == ("ipv6", ["2001:db8::60", "2001:db8:1::/48"])
    assert (await _fw4(adapter))["sets"][name] == "ipv6_addr"
    deleted = await adapter.delete_alias(row["id"])
    assert deleted.success, deleted.error
    assert await ours() == [] and name not in (await _fw4(adapter))["sets"]


VLAN_ID = 3999
VLAN_IFACE = f"vlan{VLAN_ID}"
VLAN_ALIAS = f"FreeSdn_VLAN{VLAN_ID}_net"


async def distribution_lifecycle(adapter: Any) -> None:
    """The distribution engine's three brain steps, called as it calls them
    (``DistributionService``: VLAN interface, DHCP scope, alias), then its
    retraction in its order. The VLAN rides on the LAN bridge (br-lan.3999)
    with TEST-NET-1 and touches no lab address."""

    async def vlans() -> list[dict[str, Any]]:
        result = await adapter.get_vlan_devices()
        assert result.success, result.error
        return [v for v in result.data if v["vlan_id"] == VLAN_ID]

    async def dhcp_section() -> dict[str, Any] | None:
        raw = await adapter._api.uci_get_all("dhcp")
        return raw.get("values", raw).get(f"dhcp_{VLAN_IFACE}")

    async def scope_rows() -> list[dict[str, Any]]:
        result = await adapter.get_dhcp_scopes()
        assert result.success, result.error
        return [s for s in result.data["scopes"] if s["interface"] == VLAN_IFACE]

    for step in (
        adapter.delete_alias(name=VLAN_ALIAS),
        adapter.delete_dhcp_scope(VLAN_IFACE),
        adapter.delete_vlan_interface(vlan_id=VLAN_ID),
    ):
        cleared = await step
        assert cleared.success, cleared.error

    made = await adapter.create_vlan_interface(
        vlan_id=VLAN_ID,
        name="fsdn-cassette",
        subnet="192.0.2.0/24",
        gateway_ip="192.0.2.1",
        description="[FreeSdn:managed] fsdn-cassette",
    )
    assert made.success, made.error
    assert (made.data["device"], made.data["firewall_zone"]) == ("br-lan.3999", VLAN_IFACE)
    [vlan] = await vlans()
    assert (vlan["parent"], vlan["ipv4_address"], vlan["ipv4_subnet"]) == (
        "br-lan",
        "192.0.2.1",
        "24",
    )
    assert vlan["status"] == "up", vlan
    assert f"input_{VLAN_IFACE}" in (await _fw4(adapter))["chains"]  # its own zone

    scope = await adapter.create_dhcp_scope(
        interface=VLAN_IFACE,
        range_start="192.0.2.100",
        range_end="192.0.2.150",
        gateway="192.0.2.1",
        subnet="192.0.2.0/24",
    )
    assert scope.success, scope.error
    section = await dhcp_section()
    assert section is not None
    assert (section["interface"], section["start"], section["limit"]) == (VLAN_IFACE, "100", "51")
    dhcp_rule = f"!fw4: FreeSDN: allow DHCP on {VLAN_IFACE}"
    assert dhcp_rule in (await _fw4(adapter))["comments"]
    # The drift checks know the scope by the engine's name for the interface.
    [row] = await scope_rows()
    assert (row["names"], row["enabled"], row["range_start"], row["range_end"]) == (
        ["br-lan.3999", VLAN_IFACE],
        True,
        "192.0.2.100",
        "192.0.2.150",
    )

    subnet = await adapter.create_alias(
        name=VLAN_ALIAS,
        type="network",
        members=["192.0.2.0/24"],
        description="[FreeSdn:managed] fsdn-cassette subnet",
    )
    assert subnet.success, subnet.error
    assert (await _fw4(adapter))["sets"][VLAN_ALIAS] == "ipv4_addr"

    for step in (
        adapter.delete_alias(name=VLAN_ALIAS),
        adapter.delete_dhcp_scope(VLAN_IFACE),
        adapter.delete_vlan_interface(vlan_id=VLAN_ID),
    ):
        undone = await step
        assert undone.success and not (undone.data or {}).get("already_absent"), undone
    assert await vlans() == [] and await dhcp_section() is None
    assert await scope_rows() == []
    live = await _fw4(adapter)
    assert VLAN_ALIAS not in live["sets"] and dhcp_rule not in live["comments"]
    assert f"input_{VLAN_IFACE}" not in live["chains"]


WG_NAME = "fsdnwgc"
WG_PEER = "fsdn-cassette peer"
# A public key nobody holds the private key of (32 bytes of 7).
WG_PEER_KEY = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="


async def wireguard_lifecycle(adapter: Any) -> None:
    """The gateway page's WireGuard writes, with the bodies its dialogs send: an
    interface created (its key pair made at apply time, stored redacted), read back,
    its port changed; a peer on it, read back, changed; the interface's delete refused
    while the peer is there; the peer and the interface deleted, nothing left. Each
    peer change takes the interface down and up again (netifd's reload does not apply
    peers). 198.18.41.0/24 (the benchmarking range) and a TEST-NET-1 endpoint."""

    async def servers() -> list[dict[str, Any]]:
        return await _rows(
            adapter, "get_wireguard_servers", "servers", lambda r: r["name"] == WG_NAME
        )

    async def peers() -> list[dict[str, Any]]:
        return await _rows(adapter, "get_wireguard_peers", "peers", lambda r: r["name"] == WG_PEER)

    for leftover in await peers():  # an interrupted recording
        assert (await adapter.delete_wireguard_peer(leftover["id"])).success
    for leftover in await servers():
        assert (await adapter.delete_wireguard_server(leftover["id"])).success

    page = {"name": WG_NAME, "listen_port": 51871, "tunnel_address": "198.18.41.1/24"}
    made = await adapter.create_wireguard_server(_body("wireguard_server", page))
    assert made.success, made.error
    [server] = await servers()
    assert (server["listen_port"], server["addresses"]) == (51871, ["198.18.41.1/24"])
    edited = await adapter.update_wireguard_server(
        server["id"], _body("wireguard_server", {**page, "listen_port": 51872})
    )
    assert edited.success, edited.error
    [server] = await servers()
    assert server["listen_port"] == 51872

    peer_page = {
        "name": WG_PEER,
        "public_key": WG_PEER_KEY,
        "tunnel_address": "198.18.41.2/32",
        "endpoint_address": "192.0.2.50",
        "endpoint_port": 51873,
        "keepalive": 25,
        "server": server["id"],
    }
    added = await adapter.create_wireguard_peer(_body("wireguard_peer", peer_page))
    assert added.success, added.error
    [peer] = await peers()
    assert (peer["public_key"], peer["endpoint_host"], peer["endpoint_port"]) == (
        WG_PEER_KEY,
        "192.0.2.50",
        51873,
    )
    assert (peer["allowed_ips"], peer["persistent_keepalive"]) == (["198.18.41.2/32"], 25)
    moved = {
        **peer_page,
        "tunnel_address": "198.18.41.3/32",
        "endpoint_address": "192.0.2.51",
        "endpoint_port": 51874,
        "keepalive": 30,
    }
    changed = await adapter.update_wireguard_peer(peer["id"], _body("wireguard_peer", moved))
    assert changed.success, changed.error
    [peer] = await peers()
    assert (peer["endpoint_host"], peer["endpoint_port"], peer["allowed_ips"]) == (
        "192.0.2.51",
        51874,
        ["198.18.41.3/32"],
    )
    assert peer["persistent_keepalive"] == 30

    refused = await adapter.delete_wireguard_server(server["id"])
    assert not refused.success and refused.error_code == "CONFLICT", refused
    gone = await adapter.delete_wireguard_peer(peer["id"])
    assert gone.success and not (gone.data or {}).get("already_absent"), gone
    gone = await adapter.delete_wireguard_server(server["id"])
    assert gone.success and not (gone.data or {}).get("already_absent"), gone
    assert await servers() == [] and await peers() == []


OVPN_NAME = "fsdn_cassette"


async def openvpn_lifecycle(adapter: Any) -> None:
    """The gateway page's OpenVPN writes, with the bodies its dialogs send: the create
    refused with the reason (the instance's certificate and key files are the router's),
    nothing made; the admin's instance (made over ubus here, as LuCI makes it: no
    certificates, so it stays off) changed as OpenVPN's own options, switched on and
    off, a certificate and a server's server address refused with nothing changed, then
    deleted. 198.18.42.0/24 and 198.18.43.0/24 (the benchmarking range)."""

    async def ours() -> list[dict[str, Any]]:
        return await _rows(
            adapter, "get_openvpn_status", "instances", lambda r: r["name"] == OVPN_NAME
        )

    for leftover in await ours():  # an interrupted recording
        assert (await adapter.delete_openvpn_instance(leftover["id"])).success

    page = {
        "description": "fsdn-cassette ovpn",
        "role": "server",
        "protocol": "udp",
        "port": 11962,
        "dev_type": "tun",
        "enabled": True,
        "tunnel_network": "198.18.42.0/24",
    }
    refused = await adapter.create_openvpn_instance(_body("openvpn_instance", page))
    assert not refused.success and refused.error_code == "NOT_SUPPORTED", refused
    assert await ours() == []

    made = {"enabled": "0", "proto": "udp", "port": "11962", "dev": "tun"}
    made["server"] = "198.18.42.0 255.255.255.0"
    await adapter._api.uci_add("openvpn", "openvpn", name=OVPN_NAME, values=made)
    await adapter._api.uci_commit("openvpn")
    [row] = await ours()
    assert (row["enabled"], row["proto"], row["port"]) == (False, "udp", "11962")

    async def edit(body: dict[str, Any]) -> Any:
        return await adapter.update_openvpn_instance(row["id"], _body("openvpn_instance", body))

    changed = await edit({"protocol": "tcp", "port": 11963, "tunnel_network": "198.18.43.0/24"})
    assert changed.success, changed.error
    [row] = await ours()
    assert (row["proto"], row["port"], row["dev"]) == ("tcp-server", "11963", "tun")
    for on in (True, False):
        switched = await edit({"enabled": on})
        assert switched.success, switched.error
        [row] = await ours()
        assert row["enabled"] is on
    for body in ({"certificate": "5f0c1a2b"}, {"remote": "192.0.2.61"}):
        bad = await edit(body)
        assert not bad.success and bad.error_code == "INVALID_CONFIG", bad
    [after] = await ours()
    assert after == row

    gone = await adapter.delete_openvpn_instance(row["id"])
    assert gone.success, gone.error
    assert await ours() == []


Scenario = Callable[[Any], Awaitable[None]]
SCENARIOS: list[tuple[str, Scenario]] = [
    ("rule_lifecycle", rule_lifecycle),
    ("port_forward_lifecycle", port_forward_lifecycle),
    ("source_nat_lifecycle", source_nat_lifecycle),
    ("static_mapping_lifecycle", static_mapping_lifecycle),
    ("host_override_lifecycle", host_override_lifecycle),
    ("domain_override_lifecycle", domain_override_lifecycle),
    ("static_route_lifecycle", static_route_lifecycle),
    ("static_route_edits", static_route_edits),
    ("nat_edits", nat_edits),
    ("alias_lifecycle", alias_lifecycle),
    ("distribution_lifecycle", distribution_lifecycle),
    ("wireguard_lifecycle", wireguard_lifecycle),
    ("openvpn_lifecycle", openvpn_lifecycle),
]


async def _adapter() -> Any:
    # OpenWrt ubus over uhttpd; port→scheme (80=http, 443=https) inside the client.
    return await cassette_adapter(
        "openwrt",
        host="openwrt.invalid",
        username="replay",
        password="replay",
        port=80,
        verify_ssl=False,
    )


async def _run(name: str, scenario: Scenario) -> None:
    with use_cassette(f"openwrt/write_{name}", verify_ssl=False):
        async with await _adapter() as adapter:
            with apply_window():
                await scenario(adapter)


@pytest.mark.parametrize(("name", "scenario"), SCENARIOS, ids=[n for n, _ in SCENARIOS])
async def test_write_lifecycle_replays(name: str, scenario: Scenario) -> None:
    require_lab_write_target()
    await _run(name, scenario)


# ---- the scenarios against an in-memory OpenWrt (runs in CI) -----------------

_SID = "5e551011" * 4  # the fake's ubus session id


class _LabOpenWrt:
    """ubus over HTTP as the lab OpenWrt 25.12 answers it: a session from
    ``session login``, UCI sections by name (anonymous ones ``cfgXXXXXX``), an
    empty value in ``uci set`` removes the option, netifd installs the
    committed ``route`` sections on a network reload and brings up the
    configured interfaces, and ``nft --terse --json list ruleset`` shows what
    fw4 renders from the firewall config (its sets, zone chains and rules)."""

    def __init__(self) -> None:
        self.config: dict[str, dict[str, dict[str, Any]]] = {
            "firewall": {
                "cfg01e63d": {".type": "defaults", "input": "REJECT", "forward": "REJECT"},
                "cfg02dc81": {".type": "zone", "name": "lan", "network": ["lan"]},
                "cfg03dc81": {".type": "zone", "name": "wan", "network": ["wan"], "masq": "1"},
                "cfg0592bd": {
                    ".type": "rule",
                    "name": "Allow-DHCP-Renew",
                    "src": "wan",
                    "proto": "udp",
                    "dest_port": "68",
                    "target": "ACCEPT",
                },
            },
            "dhcp": {
                "cfg01411c": {".type": "dnsmasq", "domain": "lan", "local": "/lan/"},
                "lan": {".type": "dhcp", "interface": "lan", "start": "100", "limit": "150"},
            },
            "network": {
                "lan": {".type": "interface", "device": "br-lan", "proto": "static"},
                "wan": {".type": "interface", "device": "eth1", "proto": "static"},
            },
            "openvpn": {  # the package's own example, off
                "sample_server": {
                    ".type": "openvpn",
                    "enabled": "0",
                    "proto": "udp",
                    "port": "1194",
                    "dev": "tun",
                    "server": "10.8.0.0 255.255.255.0",
                },
            },
        }
        self.calls: list[tuple[str, str]] = []
        self.routes: dict[str, list[dict[str, Any]]] = {}
        self._next = 0x20
        # fw4 replaces its table on a restart that loads (a new handle); one it
        # refuses leaves the table, and its handle, as they were.
        self.fw4_handle = 1
        self.refuse_load = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        sent = json.loads(request.content)
        if isinstance(sent, list):  # several calls in one request: an answer to each
            return httpx.Response(200, json=[self.reply(call) for call in sent])
        return httpx.Response(200, json=self.reply(sent))

    def reply(self, call: dict[str, Any]) -> dict[str, Any]:
        sid, obj, method, args = call["params"]
        if (obj, method) == ("session", "login"):
            reply: list[Any] = [0, {"ubus_rpc_session": _SID, "timeout": 300}]
        elif sid != _SID:
            reply = [6]  # UBUS_STATUS_PERMISSION_DENIED
        else:
            self.calls.append((obj, method))
            reply = self._answer(obj, method, args)
        return {"jsonrpc": "2.0", "id": call["id"], "result": reply}

    def _answer(self, obj: str, method: str, args: dict[str, Any]) -> list[Any]:
        if obj == "uci":
            sections = self.config.setdefault(args.get("config", ""), {})
            if method == "get":
                values = {
                    name: {".anonymous": name.startswith("cfg"), ".name": name, ".index": i, **s}
                    for i, (name, s) in enumerate(sections.items())
                }
                return [0, {"values": values}]
            if method == "add":
                self._next += 1
                name = args.get("name") or f"cfg{self._next:06x}"
                sections[name] = {".type": args["type"], **args.get("values", {})}
                return [0, {"section": name}]
            if method == "set":
                if args["section"] not in sections:
                    return [4]  # UBUS_STATUS_NOT_FOUND
                if [] in args["values"].values():
                    return [2]  # UBUS_STATUS_INVALID_ARGUMENT, as rpcd answers
                section = sections[args["section"]]
                for key, value in args["values"].items():
                    if value == "":
                        section.pop(key, None)
                    else:
                        section[key] = value
                return [0]
            if method == "delete":
                if "option" in args:
                    section = sections.get(args["section"], {})
                    return [0] if section.pop(args["option"], None) is not None else [4]
                return [0] if sections.pop(args["section"], None) is not None else [4]
            return [0]  # commit
        if (obj, method) in (("network", "reload"), ("network", "restart")):
            self.routes = {}
            for section in self.config["network"].values():
                if section[".type"] != "route" or section.get("disabled") == "1":
                    continue
                target, _, mask = section["target"].partition("/")
                if section.get("netmask"):  # netifd: the option overrides the prefix
                    mask = str(ipaddress.ip_network(f"0.0.0.0/{section['netmask']}").prefixlen)
                self.routes.setdefault(section["interface"], []).append(
                    {
                        "target": target,
                        "mask": int(mask or 32),
                        "nexthop": section.get("gateway", "0.0.0.0"),
                        "metric": int(section.get("metric", 0)),
                    }
                )
            return [0]
        if (obj, method) == ("network.interface", "dump"):
            dump = []
            for name, section in self.config["network"].items():
                entry: dict[str, Any] = {
                    "interface": name,
                    "up": True,
                    "device": section.get("device", ""),
                    "route": self.routes.get(name, []),
                }
                if section.get("ipaddr"):
                    mask = ipaddress.ip_network(f"0.0.0.0/{section['netmask']}").prefixlen
                    entry["ipv4-address"] = [{"address": section["ipaddr"], "mask": mask}]
                dump.append(entry)
            return [0, {"interface": dump}]
        if (obj, method) == ("rpc-sys", "packagelist"):
            # The lab box since the approved VPN packages (2026-12-09).
            packages = {"luci-base": "26.0", "wireguard-tools": "1.0.20260223-r1"}
            return [0, {"packages": {**packages, "openvpn-openssl": "2.7.8-r1"}}]
        if (obj, method) == ("file", "exec") and args["command"] == "/usr/sbin/nft":
            return [0, {"code": 0, "stdout": json.dumps(self._ruleset())}]
        if (obj, method) == ("rc", "init") and args.get("name") == "firewall":
            if args.get("action") == "restart" and not self.refuse_load:
                self.fw4_handle += 1
            return [0]  # rc answers 0 whether fw4 loaded or not
        return [0]

    def _ruleset(self) -> dict[str, Any]:
        items: list[dict[str, Any]] = [{"metainfo": {"json_schema_version": 1}}]
        items.append({"table": {"family": "inet", "name": "fw4", "handle": self.fw4_handle}})
        for section in self.config["firewall"].values():
            on = section.get("enabled", "1") == "1"
            body = {"family": "inet", "table": "fw4"}
            if section[".type"] == "zone":
                items.append({"chain": {**body, "name": f"input_{section['name']}"}})
            elif section[".type"] == "ipset" and on:
                kind = "ipv6_addr" if "6" in section.get("family", "") else "ipv4_addr"
                items.append({"set": {**body, "name": section["name"], "type": kind}})
            elif section[".type"] == "rule" and on:
                chain = f"input_{section.get('src', '')}"
                comment = f"!fw4: {section.get('name', '')}"
                items.append({"rule": {**body, "chain": chain, "comment": comment}})
            elif section[".type"] == "redirect" and on and section.get("target") == "SNAT":
                chain = f"srcnat_{section.get('dest', '')}"
                comment = f"!fw4: {section.get('name', '')}"
                items.append({"rule": {**body, "chain": chain, "comment": comment}})
        return {"nftables": items}


@pytest.mark.parametrize(("name", "scenario"), SCENARIOS, ids=[n for n, _ in SCENARIOS])
async def test_scenarios_record_and_replay_against_a_fake_router(
    name: str, scenario: Scenario, tmp_path, monkeypatch
) -> None:
    box = _LabOpenWrt()
    before = copy.deepcopy(box.config)
    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    monkeypatch.setenv("FREESDN_RECORD_FIXTURES", "1")
    monkeypatch.setenv("FREESDN_RECORD_HOST", "openwrt.lab.invalid")
    monkeypatch.setenv("FREESDN_RECORD_USERNAME", "root")
    monkeypatch.setenv("FREESDN_RECORD_PASSWORD", "lab-secret")
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", lambda **_: httpx.MockTransport(box))

    monkeypatch.delenv("FREESDN_RECORD_WRITES", raising=False)
    with pytest.raises(pytest.skip.Exception, match="never production"):
        require_lab_write_target()
    monkeypatch.setenv("FREESDN_RECORD_WRITES", "openwrt.lab.invalid")

    await _run(name, scenario)
    assert box.config == before  # the lifecycle cleaned up
    assert ("uci", "commit") in box.calls
    assert ("network", "restart") not in box.calls  # a reload; restart bounced every link
    saved = (tmp_path / "openwrt" / f"write_{name}.json").read_text(encoding="utf-8")
    assert "lab-secret" not in saved and _SID not in saved

    monkeypatch.delenv("FREESDN_RECORD_FIXTURES")
    await _run(name, scenario)  # replay: same calls, same bodies and targets, no device


async def test_a_route_named_on_no_interface_goes_on_lan_and_an_edit_keeps_its_own(
    tmp_path, monkeypatch
) -> None:
    """The gateway page sends ``interface: None`` when the user picks none: a new
    route goes on lan (as before), an edit leaves the route's interface alone, and
    an edit naming an interface the router lacks is refused."""
    from app.modules.firewall.gateway_bodies import vendor_body
    from app.modules.firewall.schemas import StaticRouteRequest

    box = _LabOpenWrt()
    # The fake router is reached through the harness's recording transport.
    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    monkeypatch.setenv("FREESDN_RECORD_FIXTURES", "1")
    monkeypatch.setenv("FREESDN_RECORD_HOST", "openwrt.lab.invalid")
    monkeypatch.setenv("FREESDN_RECORD_USERNAME", "root")
    monkeypatch.setenv("FREESDN_RECORD_PASSWORD", "lab-secret")
    monkeypatch.setenv("FREESDN_RECORD_WRITES", "openwrt.lab.invalid")
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", lambda **_: httpx.MockTransport(box))
    sent = StaticRouteRequest(network="198.51.100.0/24", gateway="192.168.1.254").model_dump()
    assert sent["interface"] is None

    async def scenario(adapter: Any) -> None:
        created = await adapter.create_static_route(vendor_body("openwrt", "static_route", sent))
        assert created.success, created.error
        [(name, section)] = [
            (n, s) for n, s in box.config["network"].items() if s[".type"] == "route"
        ]
        assert section["interface"] == "lan"
        [row] = (await adapter.get_static_routes()).data["routes"]

        edit = StaticRouteRequest(network="198.51.100.0/25", gateway="192.168.1.254")
        edited = await adapter.update_static_route(
            row["id"],
            vendor_body(
                "openwrt", "static_route", edit.model_dump(exclude_unset=True), partial=True
            ),
        )
        assert edited.success, edited.error
        assert box.config["network"][name]["interface"] == "lan"
        assert box.config["network"][name]["target"] == "198.51.100.0/25"
        # An anonymous section's id follows its content: read it again, as the page does.
        [row] = (await adapter.get_static_routes()).data["routes"]

        moved = await adapter.update_static_route(row["id"], {"interface": "fsdn_nosuch"})
        assert not moved.success and moved.error_code == "INVALID_CONFIG", moved
        assert box.config["network"][name]["interface"] == "lan"
        moved = await adapter.update_static_route(row["id"], {"interface": "wan"})
        assert moved.success, moved.error
        assert box.config["network"][name]["interface"] == "wan"

    await _run("route_interface_unit", scenario)


async def test_a_firewall_change_fw4_refuses_is_not_reported_as_done(tmp_path, monkeypatch) -> None:
    """``rc init firewall restart`` answers 0 even when fw4 refuses the new ruleset
    (lab 25.12: an ipset's family changed in place). The write says so, and so does
    the operator's restart; once fw4 loads again, writes succeed."""
    box = _LabOpenWrt()
    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    monkeypatch.setenv("FREESDN_RECORD_FIXTURES", "1")
    monkeypatch.setenv("FREESDN_RECORD_HOST", "openwrt.lab.invalid")
    monkeypatch.setenv("FREESDN_RECORD_USERNAME", "root")
    monkeypatch.setenv("FREESDN_RECORD_PASSWORD", "lab-secret")
    monkeypatch.setenv("FREESDN_RECORD_WRITES", "openwrt.lab.invalid")
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", lambda **_: httpx.MockTransport(box))
    rule = {"name": "fsdn refused rule", "src": "wan", "proto": "tcp", "target": "DROP"}

    async def scenario(adapter: Any) -> None:
        box.refuse_load = True
        created = await adapter.create_firewall_rule(rule)
        # Refused without the rule too: taken back, and the reason was there before.
        assert not created.success and created.error_code == "CONFLICT", created
        assert "took the change back" in created.error
        assert rule["name"] not in [r.get("name") for r in box.config["firewall"].values()]
        restarted = await adapter.restart_service("firewall")
        assert not restarted.success and restarted.error_code == "FIREWALL_NOT_LOADED"
        handle = box.fw4_handle

        box.refuse_load = False
        restarted = await adapter.restart_service("firewall")
        assert restarted.success, restarted.error
        assert box.fw4_handle == handle + 1
        created = await adapter.create_firewall_rule(rule)
        assert created.success, created.error
        [row] = [
            r
            for r in (await adapter.get_firewall_rules()).data["rules"]
            if r.get("name") == rule["name"]
        ]
        deleted = await adapter.delete_firewall_rule(row["id"])
        assert deleted.success, deleted.error

    await _run("fw4_refusal_unit", scenario)


@pytest.mark.parametrize("bad", ["eth0; reboot", "wan lan", "", "x" * 33, "../wan"])
def test_the_route_interface_is_a_uci_name(bad: str) -> None:
    from pydantic import ValidationError

    from app.modules.firewall.schemas import StaticRouteRequest

    with pytest.raises(ValidationError):
        StaticRouteRequest(network="198.51.100.0/24", gateway="192.0.2.1", interface=bad)


@pytest.mark.parametrize("vendor", ["opnsense", "pfsense"])
def test_other_gateways_never_receive_the_route_interface(vendor: str) -> None:
    from app.modules.firewall.gateway_bodies import vendor_body
    from app.modules.firewall.schemas import StaticRouteRequest

    sent = StaticRouteRequest(
        network="198.51.100.0/24", gateway="192.0.2.1", interface="wan"
    ).model_dump()
    assert "interface" not in vendor_body(vendor, "static_route", sent)
