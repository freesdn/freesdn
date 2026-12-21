# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""RouterOS OpenVPN in the gateway page's shapes (lab CHR 7.25.2).

RouterOS 7 keeps OpenVPN servers as a list (``/interface/ovpn-server/server``; one
object, with ``enabled``, before 7.17), each client as an ``/interface/ovpn-client``
interface, and each connected client as a PPP session (``/ppp/active``, service
``ovpn``). Values are text: ports and flags as strings, the uptime as a duration.

Rows are built from named fields only, so a client's ``password`` never reaches one.
Instance rows carry no RouterOS ids: FreeSDN has no RouterOS OpenVPN instance writes, and
the page offers delete for an instance with one. A session row's ``id`` is its
``/ppp/active`` id, which the page's kill sends back."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app.adapters.mikrotik.wireguard import duration_seconds


def _rows(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, dict):
        return [value]
    return [r for r in value if isinstance(r, dict)] if isinstance(value, list) else []


def _text(value: Any) -> str:
    return "" if value is None else str(value)


def _yes(value: Any) -> bool:
    return str(value).strip().lower() in ("true", "yes")


def _enabled(row: dict[str, Any]) -> bool:
    if "enabled" in row:  # the single server object before RouterOS 7.17
        return _yes(row["enabled"])
    return not _yes(row.get("disabled"))


def _common(row: dict[str, Any], role: str, fallback: str) -> dict[str, Any]:
    name = _text(row.get("name")) or fallback
    mode = _text(row.get("mode"))
    return {
        "role": role,
        "name": name,
        "description": _text(row.get("comment")) or name,
        "enabled": _enabled(row),
        "mode": mode,
        "dev_type": {"ip": "tun", "ethernet": "tap"}.get(mode, ""),
        "proto": _text(row.get("protocol")).upper(),
        "port": _text(row.get("port")),
        "cipher": _text(row.get("cipher")),
        "auth": _text(row.get("auth")),
    }


def instances(servers: Any, clients: Any) -> list[dict[str, Any]]:
    """``/interface/ovpn-server/server`` and ``/interface/ovpn-client`` as the page's
    instance rows: a server with its port, a client with the server it connects to
    and whether its interface is up."""
    rows = [
        {
            **_common(row, "server", "ovpn-server"),
            "require_client_certificate": _yes(row.get("require-client-certificate")),
        }
        for row in _rows(servers)
    ]
    rows += [
        {
            **_common(row, "client", "ovpn-client"),
            "remote": _text(row.get("connect-to")),
            "username": _text(row.get("user")),
            "running": _yes(row.get("running")),
        }
        for row in _rows(clients)
    ]
    return rows


def sessions(active: Any, now: float) -> dict[str, Any]:
    """``/ppp/active`` rows of service ``ovpn``: the session id, who is connected, from
    where, the tunnel address, since when and the data cipher."""
    rows = []
    for row in _rows(active):
        if _text(row.get("service")).lower() != "ovpn":
            continue
        up = duration_seconds(row.get("uptime"))
        since = (
            datetime.fromtimestamp(now - up, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            if up is not None
            else ""
        )
        rows.append(
            {
                "id": _text(row.get(".id")),
                "username": _text(row.get("name")),
                "real_address": _text(row.get("caller-id")),
                "virtual_address": _text(row.get("address")),
                "connected_since": since,
                "uptime": _text(row.get("uptime")),
                "data_channel_cipher": _text(row.get("encoding")),
            }
        )
    return {"sessions": rows, "count": len(rows)}
