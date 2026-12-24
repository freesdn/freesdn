# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The gateway of a static route by its name, from the address somebody entered.

OPNsense and pfSense take the name of one of their gateways there, never an address, and the
page's example is an address: the firewall refused it, and nothing said which names there are.
"""

from __future__ import annotations

from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import Any

# How many gateways a refusal names.
_NAMED = 10


def as_address(value: Any) -> IPv4Address | IPv6Address | None:
    """``value`` as an address, without the zone of a link-local one; None for anything else,
    as the name of a gateway (which holds no dot or colon)."""
    try:
        return ip_address(str(value or "").strip().split("%", 1)[0])
    except ValueError:
        return None


def family_of(address: IPv4Address | IPv6Address) -> str:
    """How both firewalls call the address family of a gateway."""
    return "inet6" if address.version == 6 else "inet"


def named_by_address(address: IPv4Address | IPv6Address, gateways: dict[str, Any]) -> str | None:
    """The one of ``gateways`` (name to address) that has ``address``; None when none has it,
    or more than one."""
    names = [name for name, has in gateways.items() if as_address(has) == address]
    return names[0] if len(names) == 1 else None


def why_not_named(address: IPv4Address | IPv6Address, gateways: dict[str, Any]) -> str:
    """What to say then. ``gateways``: those a route to this kind of address can take."""
    names = [name for name, has in gateways.items() if as_address(has) == address]
    said = (
        f"More than one gateway of this firewall has the address {address}"
        if names
        else f"No enabled gateway of this firewall has the address {address}"
    )
    listed = ", ".join(
        f"{name} ({has})" if (has := as_address(gateways[name])) else name
        for name in (names or list(gateways))[:_NAMED]
    )
    way_on = (
        f"enter the name of one of its gateways: {listed}"
        if listed
        else f"it has no enabled IPv{address.version} gateway, so add one there first"
    )
    return f"{said}, and a static route goes by a gateway's name: {way_on}. Nothing was changed."
