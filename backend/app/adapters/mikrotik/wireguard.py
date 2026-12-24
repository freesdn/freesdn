# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""RouterOS WireGuard (``/interface/wireguard`` and its peers) in the gateway page's
shapes, and one side of a FreeSDN site-to-site tunnel as RouterOS objects.

RouterOS answers every value as text: ports, byte counts and flags as strings, the
keepalive and the time since the last handshake as durations (``25s``, ``1m5s``,
``1d02:03:04``). An interface's ``private-key`` and a peer's ``preshared-key`` and
``private-key`` are never copied into a row. Rows carry no RouterOS ids: the page
edits WireGuard on OPNsense and OpenWrt only, so it shows no delete button here."""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from typing import Any

from app.adapters.wireguard_link import TunnelSide, wireguard_public_key

#: WireGuard drops a session this long after its last handshake (REJECT_AFTER_TIME).
WG_SESSION_SECONDS = 180

_UNITS = (("w", 604800), ("d", 86400), ("h", 3600), ("m", 60), ("s", 1))
_DURATION = re.compile(
    r"(?:(?P<w>\d+)w)?(?:(?P<d>\d+)d)?"
    r"(?:(?P<clock>\d+:\d{2}:\d{2})|(?:(?P<h>\d+)h)?(?:(?P<m>\d+)m(?!s))?(?:(?P<s>\d+)s)?)"
    r"(?:(?P<ms>\d+)ms)?"
)


def duration_seconds(value: Any) -> float | None:
    """A RouterOS duration (``1w2d3h4m5s``, ``25s``, ``500ms``, ``1d02:03:04``) in
    seconds; None when there is none or it is not one."""
    text = str(value or "").strip()
    if not text:
        return None
    if text.isdigit():
        return float(text)
    match = _DURATION.fullmatch(text)
    if match is None:
        return None
    parts = match.groupdict()
    seconds = sum(int(parts[unit] or 0) * size for unit, size in _UNITS)
    if parts["clock"]:
        hours, minutes, secs = (int(x) for x in parts["clock"].split(":"))
        seconds += hours * 3600 + minutes * 60 + secs
    return seconds + int(parts["ms"] or 0) / 1000


def _rows(value: Any) -> list[dict[str, Any]]:
    return [r for r in value if isinstance(r, dict)] if isinstance(value, list) else []


def _int(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _text(value: Any) -> str:
    return "" if value is None else str(value)


def _enabled(row: dict[str, Any]) -> bool:
    return _text(row.get("disabled")).lower() not in ("true", "yes")


def _handshake(row: dict[str, Any], now: float) -> int:
    """The last handshake as epoch seconds (0: none yet). RouterOS gives its age."""
    age = duration_seconds(row.get("last-handshake"))
    return int(now - age) if age is not None else 0


def _live(handshake: int, now: float) -> bool:
    return handshake > 0 and now - handshake < WG_SESSION_SECONDS


def _peer_name(row: dict[str, Any]) -> str:
    return _text(row.get("comment") or row.get("name") or row.get("public-key"))


def _endpoint(row: dict[str, Any]) -> tuple[str, int | None]:
    """The configured endpoint, else the one the peer last came from."""
    host = _text(row.get("endpoint-address")) or _text(row.get("current-endpoint-address"))
    port = _int(row.get("endpoint-port")) or _int(row.get("current-endpoint-port"))
    return host, port


def servers(interfaces: Any, peers: Any, addresses: Any) -> dict[str, Any]:
    """``/interface/wireguard`` with each interface's peers (by public key) and its
    addresses from ``/ip/address``; ``status`` is RouterOS's ``running``."""
    rows = []
    for row in _rows(interfaces):
        name = _text(row.get("name"))
        rows.append(
            {
                "name": name,
                "device": name,
                "description": _text(row.get("comment")),
                "enabled": _enabled(row),
                "public_key": _text(row.get("public-key")),
                "listen_port": _int(row.get("listen-port")),
                "tunnel_address": ", ".join(
                    _text(a.get("address"))
                    for a in _rows(addresses)
                    if a.get("interface") == name and a.get("address")
                ),
                "mtu": _int(row.get("mtu")),
                "peers": [
                    _text(p.get("public-key")) for p in _rows(peers) if p.get("interface") == name
                ],
                "status": "up" if _text(row.get("running")).lower() == "true" else "down",
            }
        )
    return {"servers": rows, "count": len(rows)}


def peers(rows: Any, now: float) -> dict[str, Any]:
    """``/interface/wireguard/peers`` in the page's columns; ``connected`` while the
    last handshake is younger than a WireGuard session."""
    out = []
    for row in _rows(rows):
        handshake = _handshake(row, now)
        host, port = _endpoint(row)
        keepalive = duration_seconds(row.get("persistent-keepalive"))
        out.append(
            {
                "name": _peer_name(row),
                "enabled": _enabled(row),
                "tunnel": _text(row.get("interface")),
                "public_key": _text(row.get("public-key")),
                "endpoint_address": host,
                "endpoint_port": port,
                "tunnel_address": ", ".join(
                    p.strip() for p in _text(row.get("allowed-address")).split(",") if p.strip()
                ),
                "keepalive": int(keepalive) if keepalive else None,
                "last_handshake": (
                    datetime.fromtimestamp(handshake, UTC).isoformat() if handshake > 0 else None
                ),
                "transfer_rx": _int(row.get("rx")) or 0,
                "transfer_tx": _int(row.get("tx")) or 0,
                "connected": _live(handshake, now),
            }
        )
    return {"peers": out, "count": len(out)}


def handshakes(rows: Any, now: float) -> dict[str, Any]:
    """The peers as the page's handshake rows (epoch seconds, 0 for none yet), with
    OPNsense's words for the state."""
    out = []
    for row in _rows(rows):
        handshake = _handshake(row, now)
        host, port = _endpoint(row)
        out.append(
            {
                "peer": _peer_name(row),
                "public_key": _text(row.get("public-key")),
                "interface": _text(row.get("interface")),
                "endpoint": f"{host}:{port}" if host and port else host,
                "latest_handshake": handshake,
                "transfer_rx": _int(row.get("rx")) or 0,
                "transfer_tx": _int(row.get("tx")) or 0,
                "status": "online" if _live(handshake, now) else "offline",
            }
        )
    return {"handshakes": out, "count": len(out)}


#: How RouterOS takes a peer without these: an empty port is refused (RouterOS 7.25.3, lab
#: CHR, 2026-12-22).
_NO_VALUE = {"endpoint-address": "", "endpoint-port": "0", "persistent-keepalive": "0s"}


class OwnPeerError(ValueError):
    """Which peer of a tunnel side's interface FreeSDN made cannot be told; the message says
    what to do."""


def own_peer(peers: list[dict[str, Any]], side: TunnelSide) -> dict[str, Any] | None:
    """The peer an earlier push made, among ``peers`` on the side's interface: the one with
    its comment, else the one with the other side's key. None: the interface has no peer."""
    marked = [row for row in peers if _text(row.get("comment")) == side.name]
    mine = marked or [r for r in peers if _text(r.get("public-key")) == side.peer_public_key]
    if len(mine) == 1 or not peers:
        return mine[0] if mine else None
    raise OwnPeerError(
        f"FreeSDN cannot tell which peer on the WireGuard interface {side.name} of the router "
        "is its own, so nothing was pushed. Remove the peers there that are not used, or give "
        f"the peer that is the other gateway the comment {side.name}; FreeSDN overwrites the "
        "key and the addresses of the peer with that comment, so give it to no other"
    )


def _networks(value: Any) -> set[str]:
    found = set()
    for part in filter(None, (p.strip() for p in _text(value).split(","))):
        try:
            found.add(str(ipaddress.ip_network(part, strict=False)))
        except ValueError:
            found.add(part)
    return found


def _same(key: str, held: Any, wanted: str) -> bool:
    """Whether the router's value for ``key`` is the one a push sends."""
    if key in ("allowed-address", "endpoint-address"):
        return _networks(held) == _networks(wanted)
    if key == "persistent-keepalive":
        return (duration_seconds(held) or 0) == (duration_seconds(wanted) or 0)
    if key == "endpoint-port":
        return (_int(held) or 0) == (_int(wanted) or 0)
    return _text(held) == wanted


def _change(row: dict[str, Any], wanted: dict[str, str]) -> dict[str, str]:
    change = {key: value for key, value in wanted.items() if not _same(key, row.get(key), value)}
    return change if _enabled(row) else {**change, "disabled": "false"}


def interface_change(row: dict[str, Any], side: TunnelSide) -> dict[str, str]:
    """What a push changes of the side's interface ``row``. The private key is in it only
    when the interface has another one, told by its public key."""
    body = interface_body(side)
    change = _change(row, {key: body[key] for key in ("listen-port", "mtu")})
    if _text(row.get("public-key")) != side.public_key:
        change["private-key"] = side.private_key
    return change


def peer_change(row: dict[str, Any], side: TunnelSide) -> dict[str, str]:
    """What a push changes of FreeSDN's peer ``row`` on that interface."""
    return _change(row, {**_NO_VALUE, **peer_body(side)})


def values_before(row: dict[str, Any], change: dict[str, str]) -> dict[str, str]:
    """What ``change`` replaces in ``row``, as RouterOS takes it back. A private key the
    router did not tell, or not the one the interface has, is ""."""
    held = {**row, "disabled": "false" if _enabled(row) else "true"}
    before = {key: _text(held.get(key)) or _NO_VALUE.get(key, "") for key in change}
    if "private-key" in before:
        try:
            told = wireguard_public_key(before["private-key"]) == _text(row.get("public-key"))
        except ValueError:
            told = False
        if not told:
            before["private-key"] = ""
    return before


def interface_body(side: TunnelSide) -> dict[str, str]:
    """The tunnel side's interface (``/interface/wireguard``)."""
    return {
        "name": side.name,
        "listen-port": str(side.listen_port),
        "private-key": side.private_key,
        "mtu": str(side.mtu or 1420),
        "comment": "FreeSDN site-to-site tunnel",
    }


def peer_body(side: TunnelSide) -> dict[str, str]:
    """The other side as a peer on that interface, marked with the side's name."""
    body = {
        "interface": side.name,
        "public-key": side.peer_public_key,
        "allowed-address": ",".join(side.networks),
        "comment": side.name,
    }
    if side.peer_host:
        body["endpoint-address"] = side.peer_host
    if side.peer_port:
        body["endpoint-port"] = side.peer_port
    if side.keepalive:
        body["persistent-keepalive"] = f"{side.keepalive}s"
    return body
