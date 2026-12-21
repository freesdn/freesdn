# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The brain's subnet sync finds each brain's site networks and leaves its uplink out.

It parsed a CIDR in ``address`` or ``subnet`` on a list or dict of interfaces, which no
brain gives: the sync added nothing on the lab OpenWrt (2026-12-10) or on any of the
four. It also took every network it found, the uplink's included, and ``Site.subnets``
is a trust boundary (VoIP provisioning, site-to-site routes). The rows below are each
brain's answer as the lab firewalls give it."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest

from app.services.brain_vpn import BrainVPNService, brain_site_networks

OPENWRT = [
    {"name": "fsdnvpn", "device": "fsdnvpn", "proto": "wireguard", "enabled": True,
     "ipv4_address": "198.18.44.1", "ipv4_subnet": "24", "ipv4_gateway": None},
    {"name": "lan", "device": "br-lan", "proto": "static", "enabled": True,
     "ipv4_address": "10.251.3.1", "ipv4_subnet": "24", "ipv4_gateway": None},
    {"name": "loopback", "device": "lo", "proto": "static", "enabled": True,
     "ipv4_address": "127.0.0.1", "ipv4_subnet": "8", "ipv4_gateway": None},
    {"name": "wan", "device": "eth1", "proto": "static", "enabled": True,
     "ipv4_address": "10.250.0.13", "ipv4_subnet": "24", "ipv4_gateway": "10.250.0.1"},
    {"name": "wan6", "device": "eth1", "proto": "dhcpv6", "enabled": True,
     "ipv4_address": None, "ipv4_subnet": "", "ipv4_gateway": None},
]  # fmt: skip
OPNSENSE = [
    {"name": "LAN", "device": "vtnet1", "enabled": True, "is_wan": False,
     "ipv4_address": "10.251.1.1", "ipv4_subnet": "24", "ipv4_gateway": ""},
    {"name": "WAN", "device": "vtnet0", "enabled": True, "is_wan": True,
     "ipv4_address": "10.250.0.11", "ipv4_subnet": "24", "ipv4_gateway": "WAN_GW"},
    {"name": "Loopback", "device": "lo0", "enabled": True, "is_wan": False,
     "ipv4_address": "127.0.0.1", "ipv4_subnet": "8", "ipv4_gateway": ""},
    {"name": "Unassigned Interface", "device": "wg0", "enabled": True, "is_wan": False,
     "ipv4_address": None, "ipv4_subnet": "", "ipv4_gateway": ""},
]  # fmt: skip
PFSENSE = {
    "interfaces": [
        {"id": "wan", "if": "vtnet0", "enable": True, "descr": "WAN", "typev4": "static",
         "ipaddr": "10.250.0.12", "subnet": 24, "gateway": "WANGW"},
        {"id": "lan", "if": "vtnet1", "enable": True, "descr": "LAN", "typev4": "static",
         "ipaddr": "10.251.2.1", "subnet": 24, "gateway": ""},
    ],
    "statistics": [],
}  # fmt: skip
ROUTEROS = {
    "interfaces": [
        {"name": "ether1", "type": "ether", "disabled": "false"},
        {"name": "ether2", "type": "ether", "disabled": "false"},
        {"name": "lo", "type": "loopback", "disabled": "false"},
    ],
    "addresses": [
        {"address": "10.250.0.14/24", "interface": "ether1", "network": "10.250.0.0",
         "dynamic": "false", "disabled": "false"},
        {"address": "10.251.4.1/24", "interface": "ether2", "network": "10.251.4.0",
         "dynamic": "false", "disabled": "false"},
    ],
}  # fmt: skip
ROUTEROS_ROUTES = [
    {"dst-address": "0.0.0.0/0", "gateway": "10.250.0.1", "static": "true"},
    {"dst-address": "10.251.4.0/24", "gateway": "ether2", "connect": "true"},
]


@pytest.mark.parametrize(
    ("interfaces", "routes", "expected"),
    [
        (OPENWRT, [], ["10.251.3.0/24"]),
        (OPNSENSE, [], ["10.251.1.0/24"]),
        (PFSENSE, [], ["10.251.2.0/24"]),
        (ROUTEROS, ROUTEROS_ROUTES, ["10.251.4.0/24"]),
    ],
    ids=["openwrt", "opnsense", "pfsense", "routeros"],
)
def test_every_brain_gives_its_lan_and_not_its_uplink(
    interfaces: Any, routes: Any, expected: list[str]
) -> None:
    found, uplink_known = brain_site_networks(interfaces, routes)
    assert found == expected
    assert uplink_known


def test_a_routeros_dhcp_address_is_the_uplink_without_routes() -> None:
    addresses = [{**ROUTEROS["addresses"][0], "dynamic": "true"}, ROUTEROS["addresses"][1]]
    found, uplink_known = brain_site_networks({**ROUTEROS, "addresses": addresses})
    assert found == ["10.251.4.0/24"]
    assert uplink_known


def test_tunnel_networks_stay_out() -> None:
    """A tunnel's network leads to other sites (and a site's subnets become a
    site-to-site tunnel's routes)."""
    routeros = {
        "interfaces": [*ROUTEROS["interfaces"], {"name": "wg-office", "type": "wg"}],
        "addresses": [*ROUTEROS["addresses"],
                      {"address": "10.200.0.1/24", "interface": "wg-office"}],
    }  # fmt: skip
    assert brain_site_networks(routeros, ROUTEROS_ROUTES)[0] == ["10.251.4.0/24"]
    pfsense_wg = {"if": "tun_wg0", "enable": True, "ipaddr": "10.201.0.1", "subnet": 24}
    pfsense = {"interfaces": [*PFSENSE["interfaces"], pfsense_wg]}
    assert brain_site_networks(pfsense)[0] == ["10.251.2.0/24"]


@pytest.mark.parametrize(
    "row",
    [
        {"name": "dmz", "ipv4_address": "10.251.9.1", "ipv4_subnet": "24", "enabled": False},
        {"name": "host", "ipv4_address": "10.251.9.1", "ipv4_subnet": "32"},
        {"name": "public", "ipv4_address": "8.8.0.1", "ipv4_subnet": "16"},
        {"name": "linklocal", "ipv4_address": "169.254.3.1", "ipv4_subnet": "16"},
        {"name": "dhcp", "ipaddr": "dhcp", "subnet": ""},
    ],
    ids=["disabled", "host-route", "broad-public", "link-local", "no-address"],
)
def test_networks_a_site_must_not_hold_stay_out(row: dict[str, Any]) -> None:
    assert brain_site_networks([*OPENWRT, row])[0] == ["10.251.3.0/24"]


def _brain(interfaces: Any, routes: Any = None, *, routes_ok: bool = True) -> Any:
    def answer(data: Any, ok: bool = True) -> Any:
        return SimpleNamespace(success=ok, data=data if ok else None, error="down")

    return SimpleNamespace(
        get_interfaces=AsyncMock(return_value=answer(interfaces)),
        get_static_routes=AsyncMock(return_value=answer(routes, routes_ok)),
    )


async def test_the_sync_reads_the_brain() -> None:
    service = BrainVPNService(AsyncMock())
    found = await service._discover_subnets_from_adapter(
        _brain(ROUTEROS, ROUTEROS_ROUTES), "mikrotik"
    )
    assert found == ["10.251.4.0/24"]


async def test_an_unknown_uplink_is_refused() -> None:
    """No row names a gateway and the routes cannot be read: either network may be
    the provider's, so none is added."""
    service = BrainVPNService(AsyncMock())
    with pytest.raises(ValueError, match="uplink"):
        await service._discover_subnets_from_adapter(_brain(ROUTEROS, routes_ok=False), "mikrotik")


async def test_a_router_without_a_default_route_gives_every_network() -> None:
    """Its routes were read and none goes out: an isolated router."""
    service = BrainVPNService(AsyncMock())
    found = await service._discover_subnets_from_adapter(
        _brain(ROUTEROS, [ROUTEROS_ROUTES[1]]), "mikrotik"
    )
    assert found == ["10.250.0.0/24", "10.251.4.0/24"]


async def test_an_unreadable_interface_list_is_an_error() -> None:
    service = BrainVPNService(AsyncMock())
    brain = _brain(None)
    brain.get_interfaces = AsyncMock(
        return_value=SimpleNamespace(success=False, data=None, error="timeout")
    )
    with pytest.raises(ValueError, match="interfaces"):
        await service._discover_subnets_from_adapter(brain, "openwrt")
