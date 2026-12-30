# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OpenWrt's UCI ``dhcp`` sections as the scope rows the drift checks read.

A section serves a logical interface (``option interface``); a row names it and every name
it goes by (``names``): the interface, its device and, on a VLAN device (``eth1.30``,
``br-lan.30``, or any name with a ``config device`` section that gives its ``vid``),
``vlan<tag>``, the distribution engine's name for it. The section's own
name is not one of them: a section named ``vlan30`` that serves ``lan`` is lan's DHCP,
and dnsmasq skips a section that names no interface. The
range comes from ``start`` (an offset from the network address) and ``limit`` (a count),
OpenWrt's defaults 100 and 150, on the interface's static address.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from typing import Any

from app.adapters import dhcp_scope_notes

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


def usual_range(subnet: str) -> tuple[str | None, str | None]:
    """The range a section gets in ``subnet`` where the VLAN has none of its own."""
    return _range({}, {"ipaddr": subnet})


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
    :func:`answers`, and ``dynamicdhcp`` is not off (leases to static hosts only), nor
    its ``dynamicdhcpv4``, which counts before it on newer versions. ``ignore "yes"`` and
    ``dynamicdhcp "0"`` were read as serving, and a create reported the VLAN's range
    handed out (gate 10,)."""
    both = _uci_bool(section, "dynamicdhcp", True)
    return answers(section) and _uci_bool(section, "dynamicdhcpv4", both)


def _has_own_address(net: dict[str, Any]) -> bool:
    """Whether the interface has a static IPv4 address. dnsmasq's init script passes over the
    ``dhcp`` section of any other one, and of one that is not there: nothing is served. An
    interface without a ``proto`` has none (netifd), so no address either."""
    return net.get("proto") == "static" and bool(_one(net.get("ipaddr")))


#: dnsmasq's names for the two options FreeSDN sets, as ``option:<name>`` spells them.
_OPTION_CODES = {"dns-server": "6", "domain-name": "15"}
_LEASE = re.compile(r"(\d+)([smhdw]?)")
_LEASE_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
_DOMAIN = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,252})")


def _options(section: dict[str, Any]) -> list[str]:
    """A section's ``dhcp_option`` entries (``6,192.0.2.53``: a number, then values)."""
    value = section.get("dhcp_option") or []
    entries = [str(v) for v in value] if isinstance(value, list) else str(value).split()
    out = []
    for entry in entries:
        code, comma, rest = entry.partition(",")
        code = _OPTION_CODES.get(code.removeprefix("option:"), code)
        out.append(f"{code}{comma}{rest}")
    return out


#: The lease time of a new DHCP scope nobody set one for: a day, as the VLAN page shows
#: and every release wrote. OpenWrt's own default is 12 hours.
NEW_SCOPE_LEASE = dhcp_scope_notes.NEW_SCOPE_LEASE


def lease_text(seconds: int) -> str:
    """A lease time as dnsmasq reads it. Hours only when they say it whole: 5400 s
    was written as 1h (E527)."""
    return f"{seconds // 3600}h" if seconds >= 3600 and seconds % 3600 == 0 else f"{seconds}s"


def _lease_seconds(value: Any) -> int | str:
    text = str(value or "12h").strip().lower()  # OpenWrt's own default
    found = _LEASE.fullmatch(text)
    return int(found[1]) * _LEASE_UNITS[found[2]] if found else text


def bad_answers(dns_servers: list[str] | None, domain_name: str | None) -> str | None:
    """Why a scope cannot hand these out; None when it can. dnsmasq reads them from a
    file of its own, so nothing but an address and a name is written there."""
    for server in dns_servers or []:
        try:
            ipaddress.IPv4Address(server)
        except ValueError:
            return f"a DHCP scope names DNS servers by IPv4 address, not {server!r}"
    if domain_name and not _DOMAIN.fullmatch(domain_name):
        return f"{domain_name!r} is not a domain name"
    return None


def with_answers(
    section: dict[str, Any], dns_servers: list[str] | None, domain_name: str | None
) -> list[str]:
    """``section``'s ``dhcp_option`` list with these DNS servers (6) and this domain (15)
    in it, and its other options as they are. Each by itself: None leaves what the section
    says, an empty list or name takes it out, which leaves the router's own answer."""
    asked = {code for code, value in (("6", dns_servers), ("15", domain_name)) if value is not None}
    kept = [entry for entry in _options(section) if entry.partition(",")[0] not in asked]
    if dns_servers:
        kept.append(",".join(["6", *dns_servers]))
    if domain_name:
        kept.append(f"15,{domain_name}")
    return kept


def answers_of(section: dict[str, Any]) -> dict[str, str]:
    """What a section tells its clients besides an address, by what it is called."""
    options = dict(entry.partition(",")[::2] for entry in _options(section))
    lease = _lease_seconds(section.get("leasetime"))
    return {
        "DNS servers": options.get("6") or "the router itself",
        "domain": options.get("15") or "the router's own",
        "lease time": f"{lease} s" if isinstance(lease, int) else lease,
    }


def cleared(
    section: dict[str, Any],
    dns_servers: list[str] | None,
    domain_name: str | None,
    lease_time: int | None,
) -> dict[str, list[str]]:
    """The answer's ``cleared`` field for what ``section`` has now
    (``dhcp_scope_notes.cleared_of``)."""
    options = dict(entry.partition(",")[::2] for entry in _options(section))
    lease = _lease_seconds(section.get("leasetime"))
    return dhcp_scope_notes.cleared_of(
        dns_servers=(dns_servers, not options.get("6")),
        domain_name=(domain_name, not options.get("15")),
        lease_time=(lease_time, lease == NEW_SCOPE_LEASE),
    )


def _vlan_tag(device: str, devices: dict[str, dict[str, Any]]) -> int | None:
    """The VLAN a device carries: the ``vid`` of its own section (``type 8021q``, whose
    name is free: such a VLAN was not recognised, and its DHCP kept running beside the
    brain's, E263), else the tag its name ends in."""
    section = devices.get(device) or {}
    if str(section.get("type") or "").lower() in ("8021q", "8021ad"):
        vid = str(section.get("vid") or "").strip()
        if vid.isdigit():
            return int(vid)
    vlan = _VLAN_DEVICE.fullmatch(device)
    return int(vlan.group(1)) if vlan else None


def interfaces_on_vlan(
    vlan_id: int,
    interfaces: Iterable[tuple[str, dict[str, Any]]],
    devices: Iterable[tuple[str, dict[str, Any]]],
) -> list[str]:
    """The interfaces whose device carries this VLAN, whatever they are called."""
    by_device = {str(section.get("name") or ""): section for _, section in devices}
    return sorted(
        name
        for name, net in interfaces
        if _vlan_tag(_one(net.get("device") or net.get("ifname")), by_device) == vlan_id
    )


def other_range(section: dict[str, Any], subnet: str, asked: tuple[int, int]) -> str | None:
    """The range a section hands out in ``subnet`` when it is not the one ``asked`` for
    (``start``, an offset, and ``limit``, a count); None when it is."""
    start, limit = str(section.get("start", "100")), str(section.get("limit", "150"))
    if (start, limit) == (str(asked[0]), str(asked[1])):
        return None
    try:
        begin = ipaddress.IPv4Network(subnet, strict=False).network_address + int(start)
        return f"{begin}-{begin + max(int(limit), 1) - 1}"
    except ValueError:
        return f"another range (start {start}, limit {limit})"


def scopes(
    dhcp_sections: list[tuple[str, dict[str, Any]]],
    interfaces: list[tuple[str, dict[str, Any]]],
    devices: Iterable[tuple[str, dict[str, Any]]] = (),
) -> list[dict[str, Any]]:
    """One row per ``dhcp`` section. ``enabled``: it hands out leases from its range
    (:func:`serves`); ``answers``: a DHCP server runs on its interface at all
    (:func:`answers`), static hosts only included, which is what a suppression rule
    keeps off. Neither where the interface has no address of its own: the range there was
    one that "could not be read", at every drift check."""
    nets = dict(interfaces)
    by_device = {str(section.get("name") or ""): section for _, section in devices}
    rows = []
    for name, section in dhcp_sections:
        interface = str(section.get("interface") or "")
        net = nets.get(interface) or {}
        device = _one(net.get("device") or net.get("ifname"))
        names = {n for n in (interface, device) if n}
        tag = _vlan_tag(device, by_device)
        if tag is not None:
            names.add(f"vlan{tag}")
        start, end = _range(section, net)
        # dnsmasq's init script skips a section without ``interface``, too.
        runs = bool(interface) and _has_own_address(net)
        rows.append(
            {
                "name": name,
                "interface": interface,
                "names": sorted(names),
                "enabled": runs and serves(section),
                "answers": runs and answers(section),
                "range_start": start,
                "range_end": end,
                "lease_time": section.get("leasetime"),
                "backend": "dnsmasq",
            }
        )
    return rows
