# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""MikroTik edits that empty a property RouterOS cannot clear: refused, with the reason.

A MikroTik edit is a RouterOS PATCH of the fields that changed. Checked on RouterOS
7.25.2 (the lab CHR, 2026-12-08) with throwaway rows, field by field:

- An empty time or number is refused (400): a DHCP server's or a lease's ``lease-time``,
  a DNS record's ``ttl``, a route's ``distance``, a hotspot user profile's
  ``session-timeout``, a simple queue's ``max-limit`` and ``limit-at``, a bridge's
  ``mtu`` and ``name``.
- An empty reference to another row is taken as a name prefix that matches every name:
  refused as ambiguous when two or more rows could match, quietly set to the only one
  otherwise (a DHCP server's, hotspot server's or hotspot user profile's
  ``address-pool``, a pool's ``next-pool``, a lease's ``server``, a queue's ``parent``,
  the neighbour discovery's ``discover-interface-list``).
- ``unset`` is no command on pools, DHCP servers, DNS records and hotspot servers, and
  where it exists it takes none of those fields.
- Some fields DO clear with an empty value, to RouterOS's own "none" (``CLEARABLE``): a
  comment (gone); a hotspot server's ``idle-timeout`` (``none``) and
  ``addresses-per-mac`` (``unlimited``); a hotspot user profile's ``rate-limit`` (no
  limit), ``idle-timeout`` (``none``) and ``shared-users`` (``unlimited``); the
  neighbour discovery's ``protocol`` (none: discovery off).

So an edit of the features below that empties any other field is refused when it is
staged (nothing stored) and again when it is applied (a change staged before this
check). The pages send only the fields they changed and say the same before staging.

A key that is no property's name is refused for every MikroTik feature, at the same two
points (``refuse_odd_names``): ``!name``, one with a space, and what tells RouterOS which
rows a request is for (``numbers``, ``.id``). So is a WireGuard port that RouterOS would
store as another one (``refuse_other_ports``).
"""

from __future__ import annotations

from typing import Any

from fastapi import HTTPException

from app.adapters.wireguard_link import is_port

# Feature -> what the operator calls it, for the message.
NO_CLEAR_FEATURES: dict[str, str] = {
    "mikrotik.dhcp.server": "DHCP server",
    "mikrotik.dhcp.lease_static": "static lease",
    "mikrotik.dns.static": "DNS record",
    "mikrotik.ip.pool": "address pool",
    "mikrotik.routing.static_route": "route",
    "mikrotik.hotspot.server": "hotspot server",
    "mikrotik.hotspot.user_profile": "hotspot user profile",
    "mikrotik.queues.simple": "simple queue",
    "mikrotik.interfaces.bridge": "bridge",
    "mikrotik.system.neighbor.settings": "router's neighbour discovery",
}
# The fields an empty value clears, as checked on the router. A hotspot server keeps
# no comment at all (refused by the hotspot service whatever its value).
_COMMENT = frozenset({"comment"})
CLEARABLE: dict[str, frozenset[str]] = {
    "mikrotik.hotspot.server": frozenset({"idle-timeout", "addresses-per-mac"}),
    "mikrotik.hotspot.user_profile": _COMMENT
    | frozenset({"rate-limit", "idle-timeout", "shared-users"}),
    # An empty protocol list switches discovery off (RouterOS shows protocol "").
    "mikrotik.system.neighbor.settings": frozenset({"protocol"}),
}


def refuse_odd_names(feature: str, payload: dict[str, Any], *, staged: bool) -> None:
    """Refuse a MikroTik change with a key that is no property's name (400).

    RouterOS reads ``"!name": ""`` as "clear ``name``". What a change could cut off is
    judged by the plain names, so a cleared match, gateway or peer address went to the
    router without a question; beside a value for ``name`` the value wins, and for some
    names RouterOS answers 200 and does nothing. An empty value says "clear it" already,
    and no property's name holds a space.

    ``numbers`` names the rows a ``set`` is for, and beside it RouterOS ignores ``.id``: the
    change went to another rule than the one that was checked and asked about (RouterOS
    7.25.3, lab CHR, E844). A name with a dot in front (``.id``, ``.proplist``, ``.query``) is
    no property either.
    """
    if not feature.startswith("mikrotik."):
        return
    odd = sorted(k for k in payload if k.startswith("!") or any(c.isspace() for c in k))
    rows = sorted(k for k in payload if k.startswith(".") or k.lower() == "numbers")
    if not odd and not rows:
        return
    named = ", ".join(repr(key[:64]) for key in (odd or rows)[:5])
    if odd:
        again = "with the plain names"
        why = (
            f"RouterOS has no property named {named}: a name has no ! in front and no space "
            "in it. To clear a property, send its name with an empty value"
        )
    else:
        again = "without it"
        why = (
            f"{named} is no property: it tells RouterOS which rows a request is for, and a "
            "change names its row by its target"
        )
    advice = (
        "nothing was staged"
        if staged
        else f"nothing was written: discard this change and stage it again {again}"
    )
    raise HTTPException(400, detail=f"{why}; {advice}")


def refuse_scripts(feature: str, payload: dict[str, Any], *, staged: bool) -> None:
    """Refuse a MikroTik change that gives the router a script to run (400).

    A DHCP server's ``lease-script``, a PPP profile's ``on-up`` and a hotspot profile's
    ``on-login`` are run by the router at the next lease or sign-in. Such a change asked for
    no more than another line of its menu, while a restart of the same router asks for an
    administrator and a yes (E1365). RouterOS takes these names in full and in small letters
    only (7.25.3, lab CHR). An empty value is a clear, judged with the others there.
    """
    if not feature.startswith("mikrotik."):
        return
    names = sorted(
        key
        for key, value in payload.items()
        if (name := key.lower().replace("_", "-")).startswith("on-") or name.endswith("script")
        if value not in (None, "")
    )
    if names:
        advice = "nothing was staged" if staged else "nothing was written: discard this change"
        raise HTTPException(
            400,
            detail=(
                f"{', '.join(repr(name[:64]) for name in names[:5])} holds a script that the "
                "router runs by itself, and FreeSDN sets none. Set it on the router; " + advice
            ),
        )


#: The two ports RouterOS does not check.
_WIREGUARD_PORTS = {
    "mikrotik.vpn.wireguard.interface": "listen-port",
    "mikrotik.vpn.wireguard.peer": "endpoint-port",
}


def refuse_other_ports(feature: str, payload: dict[str, Any], *, staged: bool) -> None:
    """Refuse a WireGuard port that is none (400).

    RouterOS takes a number above 65535 there modulo 65536 and answers 200: 99999 was stored
    as 34463, and the change said applied. A listen port of 0 becomes a random one. For an
    endpoint, 0 is how RouterOS says that there is no port, and it is stored as sent. The
    firewall, IPsec, RADIUS and walled garden menus refuse a port out of range themselves
    (7.25.3, lab CHR, E870). An empty value is left to the router.
    """
    name = _WIREGUARD_PORTS.get(feature, "")
    value = payload.get(name)
    if value is None or value == "" or is_port(value):
        return
    none = name == "endpoint-port"
    if none and str(value) == "0":
        return
    advice = (
        "nothing was staged"
        if staged
        else "nothing was written: discard this change and stage it again with a valid port"
    )
    raise HTTPException(
        400,
        detail=(
            f"{name} must be a port from 1 to 65535{', or 0 for none' if none else ''}, not "
            f"{str(value)[:32]!r}; {advice}"
        ),
    )


def clearable(feature: str) -> frozenset[str]:
    """The fields of ``feature`` that an edit may empty."""
    return CLEARABLE.get(feature, _COMMENT)


def emptied_fields(feature: str, payload: dict[str, Any]) -> list[str]:
    """The fields an edit empties that RouterOS cannot clear, sorted."""
    keep = clearable(feature)
    return sorted(k for k, v in payload.items() if k not in keep and v in (None, ""))


def refuse_emptied_fields(
    feature: str, operation: str, payload: dict[str, Any], *, staged: bool
) -> None:
    """Refuse an edit of a ``NO_CLEAR_FEATURES`` row that empties a field (400).

    ``staged``: True when the change is being staged, False when a stored change is
    being applied; only the advice differs.
    """
    what = NO_CLEAR_FEATURES.get(feature)
    if what is None or operation != "update":
        return
    cleared = emptied_fields(feature, payload)
    if not cleared:
        return
    may = ", ".join(sorted(clearable(feature)))
    advice = (
        "nothing was staged: set the value you want, or change it on the router itself"
        if staged
        else "nothing was written: discard this change and stage the value you want"
    )
    raise HTTPException(
        400,
        detail=(
            f"FreeSDN cannot clear {', '.join(cleared)} of a MikroTik {what}: RouterOS "
            f"takes no empty value there (only {may} can be emptied); {advice}"
        ),
    )
