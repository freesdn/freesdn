# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OPNsense IPsec Connections as the gateway page's tunnel rows.

OPNsense keeps two IPsec configurations: the legacy tunnel table
(``/api/ipsec/tunnel/searchPhase1`` and ``searchPhase2``) and Connections (swanctl,
``/api/ipsec/connections/searchConnection`` and ``searchChild``), where OPNsense 26.7
sets a new tunnel up. FreeSDN read only the legacy table, so a working tunnel made
under Connections showed an empty list (lab OPNsense 26.7 with a live tunnel to the
lab pfSense, 2026-12-05).

Whether one is up comes from the session reads: ``sessions/searchPhase1`` names each
loaded connection by its uuid (``connected`` true or false), and
``sessions/searchPhase2``, a POST with the connection's uuid as ``id``, lists its
installed child SAs by child uuid.
"""

from __future__ import annotations

from typing import Any

from app.adapters.opnsense.plugin_reads import text


def _str(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _on(value: Any) -> bool:
    return value is True or value in ("1", "true")


def connected(sessions: list[dict[str, Any]]) -> set[str]:
    """The uuids of the connections ``sessions/searchPhase1`` lists as up."""
    return {text(row.get("name")) for row in sessions if _on(row.get("connected"))}


def installed(child_sessions: list[dict[str, Any]]) -> set[str]:
    """The child uuids ``sessions/searchPhase2`` lists with an installed SA."""
    return {
        text(row.get("name"))
        for row in child_sessions
        if _str(row.get("state")).upper() == "INSTALLED"
    }


def connection_rows(connections: list[dict[str, Any]], up: set[str]) -> list[dict[str, Any]]:
    return [
        {
            "uuid": text(row.get("uuid")),
            "kind": "connection",
            "description": _str(row.get("description")),
            "local_gateway": _str(row.get("local_addrs")),
            "remote_gateway": _str(row.get("remote_addrs")),
            "ike_version": _str(row.get("%version")) or _str(row.get("version")),
            "proposals": _str(row.get("proposals")),
            "enabled": _on(row.get("enabled")),
            "connected": text(row.get("uuid")) in up,
        }
        for row in connections
    ]


def child_rows(children: list[dict[str, Any]], up: set[str]) -> list[dict[str, Any]]:
    return [
        {
            "uuid": text(row.get("uuid")),
            "kind": "child",
            "connection": _str(row.get("connection")),
            "description": _str(row.get("description")),
            "mode": _str(row.get("mode")),
            "esp_proposals": _str(row.get("esp_proposals")),
            "local": _str(row.get("local_ts")),
            "remote": _str(row.get("remote_ts")),
            "enabled": _on(row.get("enabled")),
            "connected": text(row.get("uuid")) in up,
        }
        for row in children
    ]
