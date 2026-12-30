# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An OPNsense's DHCPv4 scopes, one row per range or subnet, whichever server holds it.

Checked on the lab OPNsense 26.7 (2026-12-07). The scope read asked only ISC
(``GET dhcpv4/settings/get``), which no OPNsense has: ISC DHCP's MVC API is leases and
service control (OPNsense's source, 23.7 to 26.1), so the read failed. The drift checks that read
it (a VLAN's scope missing on the brain, DHCP still on where a rule suppresses it)
then saw nothing. A 26.x box hands out addresses from:

* Dnsmasq DHCP ranges (``POST dnsmasq/settings/searchRange``; the 26.x default
  server). A row names its ``interface`` (``lan``), ``start_addr``, ``end_addr``,
  ``domain`` and ``lease_time``; the lab box has one, on ``lan``. Dnsmasq serves a
  range when its ``enable`` is on and it listens on the range's interface
  (``dnsmasq.interface``; none selected means every interface).
* Kea DHCPv4 subnets (``POST kea/dhcpv4/searchSubnet``). A row has a ``subnet`` and
  ``pools`` (``a-b`` lines) and no interface: the subnet belongs to the interface
  whose network it is. Kea serves it when ``general.enabled`` is on and it listens
  there (``general.interfaces``; none selected means none). The lab box has no Kea
  subnet (Kea is off), so this follows the fields FreeSDN's own Kea write sends.

``names`` lists what a check may call a scope's interface: the identifier
(``opt1``), the device (``vlan01``), for a VLAN the distribution engine's
``vlan<tag>`` (the export's ``vlan_tag``), and the name in FreeSDN's marker when
FreeSDN made the scope. Only IPv4 is read: an IPv6 Dnsmasq range is skipped.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from app.adapters.opnsense import vlan_l3


def _selected(field: Any) -> list[str]:
    """The options a multi-select setting (an OPNsense ``get`` answer) has selected."""
    if not isinstance(field, dict):
        return []
    return [
        str(name)
        for name, option in field.items()
        if isinstance(option, dict) and str(option.get("selected", "0")) in ("1", "true", "True")
    ]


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


def _tag(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        tag = int(str(value).strip())
    except ValueError:
        return None
    return tag if 1 <= tag <= 4094 else None


def _names(identifier: str, interfaces: list[dict[str, Any]], *extra: str | None) -> list[str]:
    row = next((r for r in interfaces if identifier and vlan_l3.assigned(r) == identifier), None)
    names: list[str | None] = [identifier]
    if row is not None:
        names.append(str(row.get("device") or "").strip())
        tag = _tag(row.get("vlan_tag"))
        if tag is not None:
            names.append(f"vlan{tag}")
    names.extend(extra)
    out: list[str] = []
    for name in names:
        if name and name not in out:
            out.append(name)
    return out


def _holding(address: ipaddress.IPv4Address | None, interfaces: list[dict[str, Any]]) -> str:
    """The assigned interface whose network holds ``address``, or ""."""
    if address is None:
        return ""
    for row in interfaces:
        identifier = vlan_l3.assigned(row)
        if identifier and any(address in net.network for net in vlan_l3.networks(row)):
            return identifier
    return ""


def _owning(network: ipaddress.IPv4Network, interfaces: list[dict[str, Any]]) -> str:
    """The assigned interface whose network is ``network``, or ""."""
    for row in interfaces:
        identifier = vlan_l3.assigned(row)
        if identifier and any(net.network == network for net in vlan_l3.networks(row)):
            return identifier
    return ""


def _pools(pools: Any) -> list[tuple[str, str]]:
    """The pools of a Kea subnet (``a-b`` or a CIDR), each as (first, last); empty ones for
    a pool that cannot be read."""
    out: list[tuple[str, str]] = []
    for item in filter(None, map(str.strip, str(pools or "").replace(",", "\n").splitlines())):
        network = _v4_network(item) if "/" in item else None
        if "-" in item:
            first, last = (part.strip() for part in item.split("-", 1))
            out.append((first, last))
        else:
            out.append((str(network[0]), str(network[-1])) if network else ("", ""))
    return out


def static_only(row: dict[str, Any]) -> bool:
    """Whether a Dnsmasq range is in its static mode: Dnsmasq serves the static hosts there
    and hands out no address, and OPNsense takes only a start address for it."""
    return "static" in str(row.get("mode") or "").split(",")


def handed_out(row: dict[str, Any]) -> list[tuple[str, str]]:
    """The ranges of one Dnsmasq range or Kea subnet as OPNsense lists it (``_pools``)."""
    if static_only(row):
        return []
    if "start_addr" in row or "end_addr" in row:
        return [(str(row.get("start_addr") or ""), str(row.get("end_addr") or ""))]
    return _pools(row.get("pools"))


def _scope(
    *,
    interface: str,
    enabled: bool,
    start: str,
    end: str,
    backend: str,
    names: list[str],
    raw: dict[str, Any],
    uuid: str = "",
    managed: bool = False,
    domain: str = "",
    lease: str = "",
) -> dict[str, Any]:
    return {
        "interface": interface,
        "enabled": enabled,
        "range_start": start,
        "range_end": end,
        "gateway": "",
        "domain_name": domain,
        "dns_servers": [],
        "ntp_servers": [],
        "default_lease_time": lease,
        "max_lease_time": lease,
        "backend": backend,
        "uuid": uuid,
        "managed": managed,
        "names": names,
        "raw": raw,
    }


def dnsmasq_scopes(
    settings: dict[str, Any], ranges: list[dict[str, Any]], interfaces: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    on = str(settings.get("enable")) == "1"
    listen = _selected(settings.get("interface"))
    out: list[dict[str, Any]] = []
    for row in ranges:
        start = _v4(row.get("start_addr"))
        if start is None:
            continue
        identifier = str(row.get("interface") or "").strip() or _holding(start, interfaces)
        marked = vlan_l3.marked_name(row.get("description"))
        answers = on and bool(identifier) and (not listen or identifier in listen)
        # Its one address read as a range that could not be read, at every drift check.
        static = static_only(row)
        out.append(
            _scope(
                interface=identifier,
                enabled=answers and not static,
                start="" if static else str(start),
                end="" if static else str(row.get("end_addr") or "").strip(),
                backend="dnsmasq",
                names=_names(identifier, interfaces, marked),
                raw=row,
                uuid=str(row.get("uuid") or ""),
                managed=marked is not None,
                domain=str(row.get("domain") or ""),
                lease=str(row.get("lease_time") or ""),
            )
            | ({"answers": answers} if static else {})
        )
    return out


def kea_scopes(
    general: dict[str, Any], subnets: list[dict[str, Any]], interfaces: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    on = str(general.get("enabled")) == "1"
    listen = _selected(general.get("interfaces"))
    out: list[dict[str, Any]] = []
    for row in subnets:
        network = _v4_network(row.get("subnet") or "")
        if network is None:
            continue
        identifier = _owning(network, interfaces)
        marked = vlan_l3.marked_name(row.get("description"))
        (start, end), *more = _pools(row.get("pools")) or [("", "")]
        answers = on and bool(identifier) and identifier in listen
        # Listed without a pool: it serves its reservations, and hands out no range.
        no_pool = "pools" in row and not str(row["pools"] or "").strip()
        out.append(
            _scope(
                interface=identifier,
                enabled=answers and not no_pool,
                start=start,
                end=end,
                backend="kea",
                names=_names(identifier, interfaces, marked),
                raw=row,
                uuid=str(row.get("uuid") or ""),
                managed=marked is not None,
            )
            | ({"more_ranges": more} if more else {})
            | ({"answers": answers} if no_pool else {})
        )
    return out


def scopes(sources: dict[str, Any]) -> list[dict[str, Any]]:
    """Every scope in ``OPNsenseClient.dhcp_scope_sources``'s answer: Dnsmasq's
    ranges, then Kea's subnets. A server this box does not route is None there and
    adds nothing."""
    interfaces = [r for r in sources.get("interfaces") or [] if isinstance(r, dict)]
    out: list[dict[str, Any]] = []
    dnsmasq = sources.get("dnsmasq")
    if isinstance(dnsmasq, dict):
        out += dnsmasq_scopes(dnsmasq, list(sources.get("ranges") or []), interfaces)
    kea = sources.get("kea")
    if isinstance(kea, dict):
        out += kea_scopes(kea, list(sources.get("subnets") or []), interfaces)
    return out
