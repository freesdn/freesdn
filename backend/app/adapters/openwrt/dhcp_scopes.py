# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OpenWrt's UCI ``dhcp`` sections as the scope rows the drift checks read.

A section serves a logical interface (``option interface``); a row names it and every name
it goes by (``names``): the interface, its device and, on a VLAN device (``eth1.30``,
``br-lan.30``), ``vlan<tag>``, the distribution engine's name for it. The section's own
name is not one of them: a section named ``vlan30`` that serves ``lan`` is lan's DHCP,
and dnsmasq skips a section that names no interface. The
range comes from ``start`` (an offset from the network address) and ``limit`` (a count),
OpenWrt's defaults 100 and 150, on the interface's static address.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

_VLAN_DEVICE = re.compile(r".+\.(\d{1,4})")


def _one(value: Any) -> str:
    if isinstance(value, list):
        value = value[0] if value else ""
    return str(value or "")


def _address(net: dict[str, Any]) -> ipaddress.IPv4Interface | None:
    ip, mask = _one(net.get("ipaddr")), _one(net.get("netmask"))
    try:
        if "/" in ip:
            return ipaddress.IPv4Interface(ip)
        if ip and mask:
            return ipaddress.IPv4Interface(f"{ip}/{mask}")
    except ValueError:
        return None
    return None


def _range(section: dict[str, Any], net: dict[str, Any]) -> tuple[str | None, str | None]:
    address = _address(net)
    if address is None:
        return None, None
    try:
        first = int(str(section.get("start", "100")))
        count = int(str(section.get("limit", "150")))
        base = int(address.network.network_address)
        start = ipaddress.IPv4Address(base + first)
        end = ipaddress.IPv4Address(base + first + max(count, 1) - 1)
    except ValueError:
        return None, None
    return str(start), str(end)


#: UCI's spellings of a boolean, as OpenWrt's ``config_get_bool`` reads them; any
#: other value is the option's default.
_UCI_TRUE = frozenset({"1", "on", "true", "yes", "enabled"})
_UCI_FALSE = frozenset({"0", "off", "false", "no", "disabled"})


def _uci_bool(section: dict[str, Any], option: str, default: bool) -> bool:
    value = section.get(option)
    if isinstance(value, str):
        if value in _UCI_TRUE:
            return True
        if value in _UCI_FALSE:
            return False
    return default


def answers(section: dict[str, Any]) -> bool:
    """Whether dnsmasq answers DHCP on a UCI ``dhcp`` section's interface at all, as
    its init script reads it: not ``ignore`` (any of UCI's true spellings: ``1``,
    ``yes``, ``on``, ``true``, ``enabled``), not ``dhcpv4 disabled`` (the stock ``wan``
    section is off this way). A section with ``dynamicdhcp`` off still answers its
    static hosts: a DHCP server runs there."""
    return (
        not _uci_bool(section, "ignore", False)
        and str(section.get("dhcpv4", "")).lower() != "disabled"
    )


def serves(section: dict[str, Any]) -> bool:
    """Whether a UCI ``dhcp`` section hands out IPv4 leases from its range: it
    :func:`answers`, and ``dynamicdhcp`` is not off (leases to static hosts only).
    ``ignore "yes"`` and ``dynamicdhcp "0"`` were read as serving, and a create
    reported the VLAN's range handed out."""
    return answers(section) and _uci_bool(section, "dynamicdhcp", True)


def scopes(
    dhcp_sections: list[tuple[str, dict[str, Any]]],
    interfaces: list[tuple[str, dict[str, Any]]],
) -> list[dict[str, Any]]:
    """One row per ``dhcp`` section. ``enabled``: it hands out leases from its range
    (:func:`serves`); ``answers``: a DHCP server runs on its interface at all
    (:func:`answers`), static hosts only included, which is what a suppression rule
    keeps off."""
    nets = dict(interfaces)
    rows = []
    for name, section in dhcp_sections:
        interface = str(section.get("interface") or "")
        net = nets.get(interface) or {}
        device = _one(net.get("device") or net.get("ifname"))
        names = {n for n in (interface, device) if n}
        vlan = _VLAN_DEVICE.fullmatch(device)
        if vlan:
            names.add(f"vlan{int(vlan.group(1))}")
        start, end = _range(section, net)
        rows.append(
            {
                "name": name,
                "interface": interface,
                "names": sorted(names),
                # dnsmasq's init script skips a section without ``interface``.
                "enabled": bool(interface) and serves(section),
                "answers": bool(interface) and answers(section),
                "range_start": start,
                "range_end": end,
                "lease_time": section.get("leasetime"),
                "backend": "dnsmasq",
            }
        )
    return rows
