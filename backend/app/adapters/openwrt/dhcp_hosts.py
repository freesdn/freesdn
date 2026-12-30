# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A DHCP reservation (a UCI ``host`` section) looked at before it is written.

dnsmasq does not start with two reservations for one address, nor with a MAC address, an
address or a name it cannot read, and the networks behind the router are then without DHCP
and DNS (``dnsmasq --test``, 2.93 on the lab OpenWrt 25.12). It takes two addresses for one
MAC in one network and hands out only one, and an address in none of its networks and never
hands it out (E1605). One MAC with an address in each of two networks is right.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from typing import Any

_OCTET = r"(?:[0-9A-Fa-f]{2}|\*)"  # dnsmasq takes * for any octet
_MAC = re.compile(rf"{_OCTET}(?::{_OCTET}){{5}}")
_OTHER_MAC = re.compile(r"[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{12}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
_OFF = frozenset({"0", "off", "false", "no", "disabled"})


def _macs(value: Any) -> list[str]:
    """The MAC addresses of a section's ``mac``: a list, or several with spaces."""
    texts = value if isinstance(value, list) else [value or ""]
    return [mac for text in texts for mac in str(text).split()]


def mac_form(value: Any) -> str | None:
    """``value`` in dnsmasq's form (02-00-.. and 0200.. are names to it), or None when it
    is no MAC address."""
    out = []
    for mac in _macs(value):
        if _OTHER_MAC.fullmatch(mac):
            digits = mac.replace("-", "")
            mac = ":".join(digits[i : i + 2] for i in range(0, 12, 2))
        if not _MAC.fullmatch(mac):
            return None
        out.append(mac)
    return " ".join(out)


def _address(value: Any) -> ipaddress.IPv4Address | None:
    try:
        return ipaddress.IPv4Address(str(value or ""))
    except ValueError:
        return None


def networks(
    interfaces: Iterable[tuple[str, dict[str, Any]]], live: Any
) -> list[ipaddress.IPv4Network]:
    """The router's IPv4 networks: those of its configuration, and of ``network.interface
    dump`` for an interface that got its address from outside."""
    pairs: list[tuple[Any, Any]] = []
    for _, section in interfaces:
        addresses = section.get("ipaddr") or []
        for address in addresses if isinstance(addresses, list) else [addresses]:
            pairs.append((address, section.get("netmask")))
    dump = live.get("interface") if isinstance(live, dict) else None
    for interface in dump if isinstance(dump, list) else []:
        for row in interface.get("ipv4-address") or [] if isinstance(interface, dict) else []:
            if isinstance(row, dict):
                pairs.append((row.get("address"), row.get("mask")))
    found = []
    for address, mask in pairs:
        text = str(address)
        try:
            net = ipaddress.IPv4Interface(text if "/" in text else f"{text}/{mask}").network
        except ValueError:
            continue
        if not net.is_loopback and net not in found:
            found.append(net)
    return found


def problem(
    values: dict[str, Any],
    current: dict[str, Any],
    others: list[dict[str, Any]],
    nets: list[ipaddress.IPv4Network],
) -> tuple[str, str] | None:
    """Why this reservation is not written, with its error code; None when it is right.
    ``current`` is the section an edit changes, ``others`` the router's other
    reservations. An edit that leaves the address and the MAC alone is not held up by what
    was there before it."""
    mac, ip, name = values.get("mac"), values.get("ip"), values.get("name")
    if mac and mac_form(mac) is None:
        return "INVALID_CONFIG", f"{mac!r} is not a MAC address"
    if ip and ip != "ignore" and _address(ip) is None:
        return "INVALID_CONFIG", f"{ip!r} is not an IPv4 address"
    if name and not _NAME.fullmatch(str(name)):
        return "INVALID_CONFIG", (
            f"{name!r} is not a host name: it takes letters, digits, '-', '_' and '.'"
        )
    new = {**current, **values}
    address = _address(new.get("ip"))
    macs = set((mac_form(new.get("mac")) or "").lower().split())
    before = set((mac_form(current.get("mac")) or "").lower().split())
    if address is None or (address == _address(current.get("ip")) and macs == before):
        return None
    in_use = [o for o in others if str(o.get("enable", "1")).lower() not in _OFF]
    for other in in_use:
        if _address(other.get("ip")) == address:
            whose = other.get("name") or " ".join(_macs(other.get("mac"))) or "another device"
            return "CONFLICT", (
                f"{address} is already reserved for {whose}, and OpenWrt's DHCP and DNS server "
                "does not start with two reservations for one address"
            )
    for other in in_use:
        there = _address(other.get("ip"))
        twice = macs & set((mac_form(other.get("mac")) or "").lower().split())
        if twice and there and any(address in net and there in net for net in nets):
            return "CONFLICT", (
                f"{min(twice)} already has {there} reserved in the same network, and OpenWrt "
                "would hand out only one of the two: change that reservation instead"
            )
    if nets and not any(address in net for net in nets):
        return "INVALID_CONFIG", (
            f"{address} is in none of the router's networks "
            f"({', '.join(str(net) for net in nets)}), so OpenWrt would never hand it out"
        )
    return None
