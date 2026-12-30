# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""DHCP scopes on a MikroTik or OpenWrt brain, as the drift checks read them.

Only OPNsense listed its DHCP scopes. Every other adapter answered the base adapter's
NOT_SUPPORTED, so the drift check on a MikroTik or OpenWrt brain (OPNsense cannot be one)
saw no scope, and a distributed VLAN's scope deleted on the router went unseen. The rows
below are the routers' own shapes: RouterOS 7.25 REST (the lab CHR) and OpenWrt 25.12 UCI.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

from app.adapters.mikrotik import dhcp_scopes as routeros
from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.openwrt import dhcp_scopes as openwrt
from app.adapters.openwrt.adapter import OpenWRTAdapter

# RouterOS: the engine's server for VLAN 3999 sits on the VLAN interface, which carries
# the VLAN's own name; a hand-made server on the LAN port; a disabled and an invalid one.
SERVERS = [
    {
        ".id": "*1",
        "address-pool": "FreeSdn_vlan3999_pool",
        "disabled": "false",
        "dynamic": "false",
        "interface": "fsdn-cassette",
        "invalid": "false",
        "lease-time": "1d",
        "name": "FreeSdn_vlan3999",
    },
    {
        ".id": "*2",
        "address-pool": "lan-pool",
        "disabled": "false",
        "interface": "ether2",
        "invalid": "false",
        "lease-time": "30m",
        "name": "lan",
    },
    {
        ".id": "*3",
        "address-pool": "static-only",
        "disabled": "true",
        "interface": "ether3",
        "invalid": "false",
        "name": "off",
    },
    {
        ".id": "*4",
        "address-pool": "gone-pool",
        "disabled": "false",
        "interface": "*9",
        "invalid": "true",
        "name": "orphan",
    },
    {
        ".id": "*5",
        "address-pool": "lan-pool",
        "disabled": "false",
        "interface": "ether4",
        "invalid": "true",
        "name": "idle",
    },
]
POOLS = [
    {".id": "*1", "name": "FreeSdn_vlan3999_pool", "ranges": "192.0.2.100-192.0.2.150"},
    {".id": "*2", "name": "lan-pool", "ranges": "10.251.4.100-10.251.4.200,10.251.4.10"},
]
VLANS = [
    {".id": "*5", "name": "fsdn-cassette", "vlan-id": "3999", "interface": "fsdn-cassette-br"},
]


def test_routeros_servers_are_scopes_named_as_the_engine_names_them() -> None:
    rows = {r["name"]: r for r in routeros.scopes(SERVERS, POOLS, VLANS)}
    engine = rows["FreeSdn_vlan3999"]
    assert engine["interface"] == "fsdn-cassette"
    assert engine["names"] == ["FreeSdn_vlan3999", "fsdn-cassette", "vlan3999"]
    assert (engine["enabled"], engine["range_start"], engine["range_end"]) == (
        True,
        "192.0.2.100",
        "192.0.2.150",
    )
    assert rows["lan"]["names"] == ["ether2", "lan"]
    assert (rows["lan"]["range_start"], rows["lan"]["range_end"]) == (
        "10.251.4.100",
        "10.251.4.200",
    )
    # Its pool has a second range, which the drift check has to see (review of 12-29, S4).
    assert rows["lan"]["more_ranges"] == [("10.251.4.10", "10.251.4.10")]
    assert "more_ranges" not in engine
    assert rows["off"]["enabled"] is False
    # RouterOS's own flag, reported as it is: an invalid server is not a switched-off one
    assert (rows["idle"]["enabled"], rows["idle"]["invalid"]) == (True, True)
    # Its interface was removed (*9 is what is left of its name): it runs nowhere (E1539).
    assert (rows["orphan"]["enabled"], rows["orphan"]["invalid"]) == (False, True)
    assert rows["lan"]["invalid"] is False
    assert rows["off"]["range_start"] is None  # static-only: no pool


def test_a_routeros_server_for_static_hosts_only_hands_out_no_range() -> None:
    """Review of 12-29: ``static-only`` is no pool. The row said that the server hands out
    addresses, and its range counted as one that could not be read, on every drift check."""
    static = {**SERVERS[0], "address-pool": "static-only"}
    [row] = routeros.scopes([static], POOLS, VLANS)
    assert (row["enabled"], row["answers"]) == (False, True)  # as on OpenWrt
    [off] = routeros.scopes([{**static, "disabled": "true"}], POOLS, VLANS)
    assert (off["enabled"], off["answers"]) == (False, False)
    rows = {r["name"]: r for r in routeros.scopes(SERVERS, POOLS, VLANS)}
    assert (rows["lan"]["enabled"], rows["lan"]["answers"]) == (True, True)
    assert (rows["orphan"]["enabled"], rows["orphan"]["answers"]) == (False, False)


async def test_the_mikrotik_adapter_lists_them() -> None:
    adapter = MikroTikAdapter(
        host="10.0.0.1", username="admin", password="x", port=80, use_ssl=False, verify_ssl=False
    )
    adapter._api = SimpleNamespace(  # type: ignore[assignment]
        get_dhcp_servers=AsyncMock(return_value=SERVERS),
        get_ip_pools=AsyncMock(return_value=POOLS),
        get_vlan_interfaces=AsyncMock(return_value=VLANS),
    )
    result = await adapter.get_dhcp_scopes()
    assert result.success and result.data["count"] == 5

    adapter._api.get_ip_pools = AsyncMock(side_effect=TimeoutError())
    failed = await adapter.get_dhcp_scopes()
    assert failed.success is False
    assert failed.error == "The DHCP servers could not be read (TimeoutError)"


# OpenWrt: the stock lan and wan sections, and the engine's section for VLAN 3999 on
# the interface it made (device eth1.3999).
DHCP = {
    "values": {
        "lan": {
            ".type": "dhcp",
            "interface": "lan",
            "start": "100",
            "limit": "150",
            "leasetime": "12h",
            "dhcpv4": "server",
        },
        "wan": {".type": "dhcp", "interface": "wan", "ignore": "1"},
        "dhcp_vlan3999": {
            ".type": "dhcp",
            "interface": "vlan3999",
            "start": "100",
            "limit": "51",
            "leasetime": "24h",
        },
        "odhcpd": {".type": "odhcpd", "maindhcp": "0"},
        "cfg01411c": {".type": "dnsmasq", "domainneeded": "1"},
    }
}
NETWORK = {
    "values": {
        "lan": {
            ".type": "interface",
            "device": "br-lan",
            "proto": "static",
            "ipaddr": "10.251.3.1",
            "netmask": "255.255.255.0",
        },
        "wan": {".type": "interface", "device": "eth0", "proto": "dhcp"},
        "vlan3999": {
            ".type": "interface",
            "device": "eth1.3999",
            "proto": "static",
            "ipaddr": "192.0.2.1/24",
        },
        "br_lan": {".type": "device", "name": "br-lan", "type": "bridge"},
    }
}


def _sections(raw: dict[str, Any], kind: str) -> list[tuple[str, dict[str, Any]]]:
    return [(n, s) for n, s in raw["values"].items() if s.get(".type") == kind]


def test_openwrt_sections_are_scopes_named_as_the_engine_names_them() -> None:
    rows = {
        r["name"]: r
        for r in openwrt.scopes(_sections(DHCP, "dhcp"), _sections(NETWORK, "interface"))
    }
    assert set(rows) == {"lan", "wan", "dhcp_vlan3999"}
    vlan = rows["dhcp_vlan3999"]
    assert vlan["names"] == ["eth1.3999", "vlan3999"]
    assert (vlan["enabled"], vlan["range_start"], vlan["range_end"]) == (
        True,
        "192.0.2.100",
        "192.0.2.150",
    )
    assert (rows["lan"]["range_start"], rows["lan"]["range_end"]) == (
        "10.251.3.100",
        "10.251.3.249",
    )
    assert rows["wan"]["enabled"] is False
    assert rows["wan"]["range_start"] is None  # no static address


def test_an_openwrt_section_serving_static_hosts_only_still_answers() -> None:
    """a section with ``dynamicdhcp`` off hands out no range,
    but dnsmasq still answers its static hosts there. The row said off, and the drift
    check took a limb's static-only server for DHCP suppressed."""
    sections = [
        ("lan", {".type": "dhcp", "interface": "lan", "dynamicdhcp": "0"}),
        ("wan", {".type": "dhcp", "interface": "wan", "ignore": "yes"}),
        ("guest", {".type": "dhcp", "interface": "guest", "dhcpv4": "disabled"}),
    ]
    rows = {r["name"]: r for r in openwrt.scopes(sections, _sections(NETWORK, "interface"))}
    assert (rows["lan"]["enabled"], rows["lan"]["answers"]) == (False, True)
    assert (rows["wan"]["enabled"], rows["wan"]["answers"]) == (False, False)
    assert (rows["guest"]["enabled"], rows["guest"]["answers"]) == (False, False)


def test_an_openwrt_section_without_an_address_of_its_interface_serves_nothing() -> None:
    """Review of 12-29: dnsmasq's init script passes over an interface that gets its address
    by DHCP, has none, or is not there. The drift check said at every run that the range could
    not be read."""
    section = ("vlan20", {"interface": "vlan20", "start": "100", "limit": "50"})
    own = {"proto": "static", "ipaddr": "192.0.2.1", "netmask": "255.255.255.0"}

    def read(*nets: tuple[str, dict[str, Any]], **over: str) -> tuple[bool, bool]:
        [row] = openwrt.scopes([(section[0], {**section[1], **over})], list(nets))
        return row["enabled"], row["answers"]

    assert read(("vlan20", own)) == (True, True)
    assert read(("vlan20", {**own, "proto": "dhcp"})) == (False, False)
    assert read(("vlan20", {"proto": "none"})) == (False, False)
    # Without the option the router takes "none" (netifd), whatever address stands there.
    assert read(("vlan20", {**own, "proto": ""})) == (False, False)
    assert read(("vlan20", {k: v for k, v in own.items() if k != "proto"})) == (False, False)
    assert read() == (False, False)
    # Newer versions have the option for IPv4 alone, and it counts first.
    assert read(("vlan20", own), dynamicdhcpv4="0") == (False, True)
    assert read(("vlan20", own), dynamicdhcp="0", dynamicdhcpv4="1") == (True, True)


def test_an_openwrt_section_is_known_by_its_interface_not_its_own_name() -> None:
    """A section named ``vlan30`` that serves ``lan`` was known as vlan30 too, so a
    suppression rule or a brain check for vlan30 read lan's DHCP as vlan30's. dnsmasq
    skips a section that names no interface: it serves nothing."""
    sections = [
        ("vlan30", {".type": "dhcp", "interface": "lan"}),
        ("cfg0a1b2c", {".type": "dhcp", "start": "100", "limit": "50"}),
    ]
    rows = {r["name"]: r for r in openwrt.scopes(sections, _sections(NETWORK, "interface"))}
    assert "vlan30" not in rows["vlan30"]["names"]
    assert "lan" in rows["vlan30"]["names"] and rows["vlan30"]["enabled"]
    assert rows["cfg0a1b2c"]["names"] == []
    assert (rows["cfg0a1b2c"]["enabled"], rows["cfg0a1b2c"]["answers"]) == (False, False)


def test_an_openwrt_range_ends_where_it_was_asked_to() -> None:
    """E1495: the start is moved to .2 (the first address is the router's), and the count was
    not lowered with it: a range to .50 handed out .51."""

    def handed_out(start: str, end: str, subnet: str = "192.0.2.0/24") -> tuple[int, int]:
        offset, count = OpenWRTAdapter._ip_range_to_offset(start, end, subnet)
        return offset, offset + count - 1

    assert handed_out("192.0.2.1", "192.0.2.50") == (2, 50)
    assert handed_out("192.0.2.0", "192.0.2.50") == (2, 50)
    assert handed_out("192.0.2.1", "192.0.2.50", "") == (2, 50)
    assert handed_out("192.0.2.100", "192.0.2.150") == (100, 150)
    assert handed_out("192.0.2.130", "192.0.2.140", "192.0.2.128/25") == (2, 12)


async def test_the_openwrt_adapter_lists_them() -> None:
    adapter = OpenWRTAdapter(host="192.0.2.55", username="owned", password="synthetic")
    answers = {"dhcp": DHCP, "network": NETWORK}
    adapter._api.uci_get_all = AsyncMock(side_effect=lambda config: answers[config])  # type: ignore[method-assign]
    result = await adapter.get_dhcp_scopes()
    assert result.success and result.data["count"] == 3

    adapter._api.uci_get_all = AsyncMock(side_effect=ConnectionError())  # type: ignore[method-assign]
    failed = await adapter.get_dhcp_scopes()
    assert failed.success is False
    assert failed.error == "The DHCP settings could not be read (ConnectionError)"
