# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What the running router says, as the gateway page's rows: its services, its tracked
connections, its WireGuard handshakes and the packets its firewall logged."""

from __future__ import annotations

import re
from typing import Any

#: Rows of the connection table shown at most (as OPNsense and pfSense).
STATE_ROWS = 1000

#: A handshake older than this is a session that ended (WireGuard's own limit, as the
#: other gateways' rows).
WG_SESSION_SECONDS = 180


def _text(value: Any) -> str:
    return "" if value is None else str(value)


def _number(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


# ---- Services --------------------------------------------------------------------


def _service(name: str, status: str, instances: int) -> dict[str, Any]:
    return {
        "name": name,
        "status": status,
        "running": status == "running",
        "instances": instances,
    }


def _done(instance: dict[str, Any]) -> bool:
    """A process that ended well and is not to be started again: it did its work."""
    return instance.get("exit_code") == 0 and "respawn" not in instance


def services(listed: Any, scripts: Any) -> list[dict[str, Any]]:
    """procd's services (``service list``) and the stopped ones it no longer names.

    ``loaded``: the service was started and keeps no process. ``firewall`` loads its
    rules and ends, and always read as stopped. A stopped service leaves procd's list, and
    it was gone from the page with the button that starts it; the router's init scripts
    (``rc list``) still name it. A script without ``running`` there is a boot step, no
    service. ``scripts`` is no dict when the login may not read them (E1602).
    """
    rows: dict[str, dict[str, Any]] = {}
    for name, service in (listed if isinstance(listed, dict) else {}).items():
        if not isinstance(service, dict):
            continue
        found = service.get("instances")
        instances = found if isinstance(found, dict) else {}
        processes = [i for i in instances.values() if isinstance(i, dict)]
        if any(process.get("running", False) for process in processes):
            status = "running"
        elif all(_done(process) for process in processes):
            status = "loaded"
        else:
            status = "stopped"
        rows[name] = _service(name, status, len(instances))
    for name, script in (scripts if isinstance(scripts, dict) else {}).items():
        if name not in rows and isinstance(script, dict) and "running" in script:
            rows[name] = _service(name, "running" if script["running"] is True else "stopped", 0)
    return [rows[name] for name in sorted(rows)]


# ---- Connections -----------------------------------------------------------------


def _endpoint(address: Any, port: Any) -> str:
    addr, number = _text(address), _text(port)
    if not addr or not number:
        return addr
    return f"[{addr}]:{number}" if ":" in addr else f"{addr}:{number}"


def connections(listed: Any, counted: Any, limit: int = STATE_ROWS) -> dict[str, Any]:
    """LuCI's ``getConntrackList`` rows as the diagnostics page's. ``count`` is every
    tracked connection, and ``truncated`` says that not all are shown: also when the login
    may read their number and not the list (E1604)."""
    entries = [r for r in listed if isinstance(r, dict)] if isinstance(listed, list) else []
    rows = [
        {
            "protocol": _text(row.get("layer4")),
            "source": _endpoint(row.get("src"), row.get("sport")),
            "destination": _endpoint(row.get("dst"), row.get("dport")),
            "bytes": row.get("bytes"),
            "packets": row.get("packets"),
            "expires_in": _text(row.get("timeout")),
        }
        for row in entries[:limit]
    ]
    # The two are read one after the other: the list is the newer word.
    count = len(entries) if isinstance(listed, list) else _number(counted)
    return {"connections": rows, "count": count, "truncated": count > len(rows)}


# ---- WireGuard -------------------------------------------------------------------


def _by_peer(text: Any) -> dict[tuple[str, str], list[str]]:
    """``wg show all <what>``: interface, public key and the values, by tabs."""
    found = {}
    for line in str(text or "").splitlines():
        interface, _, rest = line.partition("\t")
        key, *values = rest.split("\t")
        if interface and key and values:
            found[(interface, key)] = values
    return found


def handshakes(
    shown: dict[str, str], names: dict[tuple[str, str], str], now: float
) -> dict[str, Any]:
    """``wg show all`` as the page's handshake rows (epoch seconds, 0 for none yet), with
    the other gateways' words for the state. ``names``: the peers' descriptions."""
    moved, reached = _by_peer(shown.get("transfer")), _by_peer(shown.get("endpoints"))
    rows = []
    for peer, (latest, *_) in _by_peer(shown.get("latest-handshakes")).items():
        interface, key = peer
        received, sent = (moved.get(peer, []) + ["0", "0"])[:2]
        endpoint = reached.get(peer, [""])[0]
        handshake = _number(latest)
        live = handshake > 0 and now - handshake < WG_SESSION_SECONDS
        rows.append(
            {
                "peer": names.get(peer) or key,
                "public_key": key,
                "interface": interface,
                "endpoint": "" if endpoint == "(none)" else endpoint,
                "latest_handshake": handshake,
                "transfer_rx": _number(received),
                "transfer_tx": _number(sent),
                "status": "online" if live else "offline",
            }
        )
    return {"handshakes": rows, "count": len(rows)}


# ---- Firewall log ----------------------------------------------------------------

#: The packet in netfilter's words, after the text of the rule that logs it. fw4 writes
#: "reject wan in: ", "drop wan invalid ct state: " or "MSSFIX wan out: " there, and a rule
#: with a ``log`` text of its own that text, so only the packet says whose line it is.
_LOGGED_PACKET = re.compile(r"IN=\S* OUT=\S*(?:\s|$)")


def is_firewall_line(entry: dict[str, Any]) -> bool:
    """A packet the firewall logged: the kernel says so. The words looked for before
    (``REJECT``, ``nft``) are not in fw4's lines, and dnsmasq's "no-nftset" was shown
    instead (E1599). logd names the kernel as the facility; a log read as text has it in
    the line."""
    message, facility = _text(entry.get("message")), entry.get("facility")
    kernel = facility == "kern" or (not facility and " kernel: " in f" {message}")
    return kernel and bool(_LOGGED_PACKET.search(message))
