# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Static DHCP maps on an OPNsense without ISC DHCP (a stock 26.x).

ISC DHCP left OPNsense core (it is the os-isc-dhcp plugin on 26.x), so on a
stock 26.x its ``/api/dhcpv4/*`` paths answer 404 (seen on the lab's 26.7) and
a static map is one of:

- a Dnsmasq host with a hardware address (Dnsmasq is the 26.x default DHCP
  server; a host without one is a DNS-only entry), served when its address is
  in the network of an interface that has a Dnsmasq DHCP range;
- a Kea DHCPv4 reservation, which belongs to the Kea subnet holding its address.

These helpers are pure: the client reads the box and writes the result.
"""

from __future__ import annotations

import ipaddress
from typing import Any

# FreeSDN's gateway API names and ISC's staticmap names, one meaning each.
_NAMES = {
    "mac_address": "mac",
    "mac": "mac",
    "ip_address": "ip",
    "ipaddr": "ip",
    "hostname": "hostname",
    "description": "description",
    "descr": "description",
    # The page names the DHCP server's interface; on 26.x the address decides
    # which server and network hold the map, so it is not sent.
    "interface": "interface",
}


class StaticMapFieldError(ValueError):
    """A static map field no 26.x DHCP server has; the message is safe to show."""


def static_map_fields(mapping: dict[str, Any]) -> dict[str, str]:
    """``mapping`` (gateway API or ISC names) as one set of meanings.

    Raises :class:`StaticMapFieldError` for a field neither naming has:
    Dnsmasq and Kea drop a field they do not know, so an ISC-only setting
    (gateway, DNS servers, ...) would be lost while the write said "saved"."""
    unknown = sorted(str(key) for key in mapping if key not in _NAMES)
    if unknown:
        raise StaticMapFieldError(
            "OPNsense without ISC DHCP keeps a static map's MAC address, IP address, "
            f"hostname and description only, not {', '.join(unknown)}. Nothing was written."
        )
    return {
        _NAMES[key]: str(value).strip()
        for key, value in mapping.items()
        if value is not None and _NAMES[key] != "interface"
    }


def dnsmasq_host(fields: dict[str, str]) -> dict[str, str]:
    """A Dnsmasq ``host`` body (26.7 Dnsmasq.xml ``hosts.host``)."""
    names = {"hostname": "host", "ip": "ip", "mac": "hwaddr", "description": "descr"}
    return {names[key]: value for key, value in fields.items() if key in names}


def kea_reservation(fields: dict[str, str], subnet: str | None) -> dict[str, str]:
    """A Kea ``reservation`` body (26.7 KeaDhcpv4.xml ``reservations.reservation``);
    ``subnet`` is the uuid of the Kea subnet holding the address (None: unchanged)."""
    names = {
        "ip": "ip_address",
        "mac": "hw_address",
        "hostname": "hostname",
        "description": "description",
    }
    body = {names[key]: value for key, value in fields.items() if key in names}
    if subnet:
        body["subnet"] = subnet
    return body


def _v4(text: Any) -> ipaddress.IPv4Address | None:
    try:
        return ipaddress.IPv4Address(str(text).strip())
    except ValueError:
        return None


def _v4_network(text: Any) -> ipaddress.IPv4Network | None:
    try:
        network = ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
        return None
    return network if isinstance(network, ipaddress.IPv4Network) else None


def dnsmasq_networks(
    ranges: list[dict[str, Any]], interfaces: list[dict[str, Any]]
) -> list[ipaddress.IPv4Network]:
    """The IPv4 networks Dnsmasq hands out addresses in: each interface network
    (``/api/interfaces/overview/export`` ``addr4``) that holds the start of a
    Dnsmasq DHCP range (``searchRange``)."""
    networks = [
        net
        for row in interfaces
        if isinstance(row, dict) and (net := _v4_network(row.get("addr4") or "")) is not None
    ]
    starts = [
        start
        for row in ranges
        if isinstance(row, dict) and (start := _v4(row.get("start_addr"))) is not None
    ]
    return [net for net in networks if any(start in net for start in starts)]


def kea_subnet_for(ip: str, subnets: list[dict[str, Any]]) -> str | None:
    """The uuid of the Kea subnet (``searchSubnet`` rows) holding ``ip``."""
    address = _v4(ip)
    if address is None:
        return None
    for row in subnets:
        if not isinstance(row, dict):
            continue
        net = _v4_network(row.get("subnet") or "")
        if net is not None and address in net and row.get("uuid"):
            return str(row["uuid"])
    return None


def serves(ip: str, networks: list[ipaddress.IPv4Network]) -> bool:
    address = _v4(ip)
    return address is not None and any(address in net for net in networks)
