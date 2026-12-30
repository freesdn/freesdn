# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""RouterOS DHCP servers as the scope rows the drift checks read.

A row names its ``interface`` and every name that interface goes by (``names``): the
server's own name and, on a VLAN interface, ``vlan<tag>``. The distribution engine calls
a brain's VLAN interface ``vlan<tag>`` while on RouterOS it carries the VLAN's own name
(``create_vlan_interface``), and names its server ``FreeSdn_vlan<tag>``.
"""

from __future__ import annotations

import re
from typing import Any

_ENGINE_PREFIX = "FreeSdn_"

#: An interface that was removed, as RouterOS names it in the rows that were on it.
_GONE = re.compile(r"\*[0-9A-Fa-f]+")


#: What RouterOS puts in a DHCP server's ``address-pool`` for no pool at all.
STATIC_ONLY = "static-only"


def interface_is_gone(interface: Any) -> bool:
    """Whether a DHCP server or an address names an interface that was removed. RouterOS
    keeps such a row and shows the old interface's id (``*A``) where its name was (lab CHR,
    2026-12-26). The row does nothing, and an interface made again with the old name does
    not get it back."""
    return bool(_GONE.fullmatch(str(interface or "")))


def _true(value: Any) -> bool:
    return value is True or str(value).strip().lower() in {"true", "yes"}


def _ranges(pool: dict[str, Any] | None) -> list[tuple[str | None, str | None]]:
    """A pool's ranges (``a-b``, or one address, by commas); one of None for none."""
    out: list[tuple[str | None, str | None]] = []
    for item in str((pool or {}).get("ranges") or "").split(","):
        start, _, end = item.strip().partition("-")
        if start or end:
            out.append((start.strip() or None, (end or start).strip() or None))
    return out or [(None, None)]


def other_range(pool: dict[str, Any], made: str) -> str | None:
    """The ranges of an address pool as text, unless they are the one ``made``
    ("first-last") alone."""
    first, _, last = made.partition("-")
    ranges = _ranges(pool)
    if ranges == [(first, last)]:
        return None
    return ", ".join(f"{a}-{b}" if a and b else "a range that could not be read" for a, b in ranges)


def scopes(
    servers: list[dict[str, Any]],
    pools: list[dict[str, Any]],
    vlan_interfaces: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """``/ip/dhcp-server`` rows with their pool's range (the first; ``more_ranges``: any
    other) and the names their interface goes by. ``answers`` is false for a disabled
    server, and for one whose interface was removed: it serves nobody, and it hid a scope
    that is missing. ``enabled`` is false for one with no pool (``static-only``) too: it
    answers its static hosts and hands out no range. ``invalid`` is RouterOS's own flag,
    which it also sets on a server it cannot run right now: the lab CHR marked the engine's
    new server invalid on a VLAN of an empty bridge (2026-12-10). Treating that as off would
    call a scope that is there missing."""
    tags: dict[str, int] = {}
    for vlan in vlan_interfaces:
        try:
            tags[str(vlan.get("name") or "")] = int(str(vlan.get("vlan-id")))
        except (TypeError, ValueError):
            continue
    pool_by_name = {str(p.get("name") or ""): p for p in pools}
    rows = []
    for server in servers:
        name = str(server.get("name") or "")
        interface = str(server.get("interface") or "")
        names = {n for n in (name, interface) if n}
        if interface in tags:
            names.add(f"vlan{tags[interface]}")
        if name.startswith(_ENGINE_PREFIX) and len(name) > len(_ENGINE_PREFIX):
            names.add(name[len(_ENGINE_PREFIX) :])
        pool_name = str(server.get("address-pool") or "")
        (start, end), *more = _ranges(pool_by_name.get(pool_name))
        answers = not (_true(server.get("disabled")) or interface_is_gone(interface))
        rows.append(
            {
                "id": server.get(".id"),
                "name": name,
                "interface": interface,
                "names": sorted(names),
                "enabled": answers and pool_name != STATIC_ONLY,
                "answers": answers,
                "invalid": _true(server.get("invalid")),
                "pool": pool_name or None,
                "range_start": start,
                "range_end": end,
                **({"more_ranges": more} if more else {}),
                "lease_time": server.get("lease-time"),
                "backend": "routeros",
            }
        )
    return rows
