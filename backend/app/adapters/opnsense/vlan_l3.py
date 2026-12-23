# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A routed VLAN on OPNsense: what the box already has, and what it still needs.

OPNsense's API cannot give an interface an address. Checked on the lab's 26.7: the
26.7 assignment API (``/api/interfaces/assignment``) attaches a device to a new
interface and stores nothing else, and an interface's address is set only in the
Interfaces page of the GUI. So the distribution engine's brain step does not build a
routed VLAN on OPNsense itself: it uses one the operator built, and otherwise refuses
before writing anything, naming the steps (``manual_steps``).

Pure helpers over ``/api/interfaces/overview/export`` rows: ``identifier`` is the
interface name OPNsense uses everywhere else (``lan``, ``opt1``), empty for a device
that is not assigned; ``device`` the device (``vlan01`` for a 26.7 VLAN); ``ipv4`` a
list of ``{"ipaddr": "a.b.c.d/nn"}``.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

# The distribution engine names a VLAN's DHCP scope "vlan<tag>" (distribution_service);
# FreeSDN marks what it makes for it with this description.
_ENGINE_NAME = re.compile(r"vlan(\d{1,4})")


def engine_tag(name: str) -> int | None:
    """The VLAN tag in the engine's ``vlan<tag>`` name, or None."""
    m = _ENGINE_NAME.fullmatch(name.strip())
    if not m:
        return None
    tag = int(m.group(1))
    return tag if 1 <= tag <= 4094 else None


def scope_marker(name: str) -> str:
    """The description FreeSDN writes on the DHCP scope it makes for ``name``."""
    return f"[FreeSdn:managed] {name.strip()}"


def marked_name(description: Any) -> str | None:
    """The name in FreeSDN's DHCP scope marker (``scope_marker``), or None."""
    prefix = scope_marker("")
    text = str(description or "").strip()
    if not text.startswith(prefix):
        return None
    return text[len(prefix) :].strip() or None


def rows(export: Any) -> list[dict[str, Any]]:
    return [r for r in export if isinstance(r, dict)] if isinstance(export, list) else []


def assigned(row: dict[str, Any]) -> str:
    """The row's interface name (``opt1``), or "" for a device nobody assigned."""
    return str(row.get("identifier") or "").strip()


def interface_named(name: str, export: Any) -> dict[str, Any] | None:
    """The assigned interface called ``name`` (``opt1``), or the one on device ``name``."""
    name = name.strip()
    if not name:
        return None
    found = [r for r in rows(export) if assigned(r)]
    for row in found:
        if assigned(row) == name:
            return row
    for row in found:
        if str(row.get("device") or "") == name:
            return row
    return None


def networks(row: dict[str, Any]) -> list[ipaddress.IPv4Interface]:
    """The IPv4 addresses (with their networks) an export row carries: its ``ipv4``
    list and its ``addr4`` (26.7 has both; ``addr4`` is the first address)."""
    texts = [e.get("ipaddr") for e in row.get("ipv4") or [] if isinstance(e, dict)]
    texts.append(row.get("addr4"))
    out: list[ipaddress.IPv4Interface] = []
    for text in texts:
        try:
            address = ipaddress.IPv4Interface(str(text).strip())
        except ValueError:
            continue
        if address not in out:
            out.append(address)
    return out


def carries(row: dict[str, Any], address: str) -> bool:
    """Whether the interface has ``address`` as one of its own addresses."""
    try:
        wanted = ipaddress.IPv4Address(address.strip())
    except ValueError:
        return False
    return any(net.ip == wanted for net in networks(row))


def network_of(row: dict[str, Any], address: str) -> ipaddress.IPv4Network | None:
    """The interface's network that holds ``address``, or None."""
    try:
        wanted = ipaddress.IPv4Address(address.strip())
    except ValueError:
        return None
    for net in networks(row):
        if wanted in net.network:
            return net.network
    return None


def covers(subnet: Any, wanted: list[ipaddress.IPv4Network]) -> bool:
    """Whether ``subnet`` (CIDR text) shares addresses with one of ``wanted``."""
    try:
        network = ipaddress.IPv4Network(str(subnet).strip(), strict=False)
    except ValueError:
        return False
    return any(network.overlaps(n) for n in wanted)


def _prefix(subnet: str) -> str:
    try:
        return f"/{ipaddress.IPv4Network(subnet.strip(), strict=False).prefixlen}"
    except ValueError:
        return ""


def manual_steps(
    *,
    tag: int,
    parent: str,
    gateway_ip: str,
    subnet: str,
    vlan_device: str | None,
    interface: dict[str, Any] | None,
) -> str:
    """Why FreeSDN cannot make VLAN ``tag`` a routed network here, and the steps in
    OPNsense that do (only those still missing)."""
    address = f"{gateway_ip}{_prefix(subnet)}"
    steps: list[str] = []
    if not vlan_device:
        steps.append(f"add VLAN {tag} on {parent} (Interfaces > Devices > VLAN)")
    if interface is None:
        steps.append(f"assign {vlan_device or 'that VLAN'} (Interfaces > Assignments)")
        steps.append(f"enable the new interface with the static address {address}")
    else:
        name = str(interface.get("description") or "").strip() or assigned(interface)
        have = ", ".join(str(n) for n in networks(interface)) or "no address"
        steps.append(
            f"give {assigned(interface)} ({name}, now {have}) the static address {address}"
        )
    return (
        "OPNsense's API cannot give an interface an address, so FreeSDN cannot make "
        f"VLAN {tag} a routed network with gateway {address}. Nothing was changed. "
        f"In OPNsense: {'; '.join(steps)}. Then distribute again: FreeSDN finds the "
        "interface and carries on."
    )
