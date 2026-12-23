# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Status of a Tailscale or NetBird node, from the vendors' own CLI JSON.

Shared by FreeSDN's own clients (``services/vpn_integration.py``) and the routers that
run them as a plugin or package (OPNsense's ``os-tailscale`` and ``os-netbird`` hand the
CLI's JSON through their API). Only named fields leave: never a login link, a key, a
peer's public endpoints or the tailnet's user names.
"""

from __future__ import annotations

from typing import Any

# A tailnet or mesh can be large; a gateway page lists this many peers at most.
MAX_PEERS = 500


def netbird_address(value: Any) -> str:
    """A NetBird address without its prefix length ("100.92.1.2/16" -> "100.92.1.2")."""
    return str(value or "").split("/", 1)[0].strip()


def netbird_time(value: Any) -> str:
    """A NetBird timestamp, or "" for none: Go writes its zero time
    ("0001-01-01T00:00:00Z") for a peer that never completed a handshake."""
    text = str(value or "")
    return "" if text.startswith("0001-01-01") else text


def parse_netbird_status(data: dict[str, Any]) -> dict[str, Any]:
    """Parse ``netbird status --json`` (NetBird 0.82, ``client/status/status.go``).

    NetBird's own keys: ``netbirdIp`` (its own address with the prefix length, and
    each peer's), a peer's ``status`` ("Connected", "Connecting" or "Idle"),
    ``connectionType`` ("P2P", "Relayed" or "-") and ``networks``. Until 2026-12-09
    FreeSDN read ``ip``, ``connStatus``, ``direct`` and ``routes``, which NetBird never
    sends: no address for FreeSDN or any peer, and every peer disconnected.
    """
    # `or {}` / `or []` guard the NeedsLogin state: a reachable-but-not-yet-
    # authenticated daemon emits `"peers": null` (and null management/signal),
    # so `.get(k, {})` returns None and the parse would crash — reporting
    # management_state="Error" for a correctly-wired daemon.
    peers = []
    for peer in (data.get("peers") or {}).get("details") or []:
        if not isinstance(peer, dict):
            continue
        fqdn = str(peer.get("fqdn") or "")
        address = netbird_address(peer.get("netbirdIp"))
        peers.append(
            {
                "id": fqdn or address,
                "name": fqdn.split(".")[0],
                "hostname": fqdn,
                "ip": address,
                # lower case, as the VPN page's labels and colours are keyed
                "status": str(peer.get("status") or "disconnected").lower(),
                "direct": peer.get("connectionType") == "P2P",
                "relay": str(peer.get("relayAddress") or ""),
                "last_handshake": netbird_time(peer.get("lastWireguardHandshake")),
                "routes": [str(n) for n in peer.get("networks") or [] if n],
            }
        )

    mgmt = data.get("management") or {}
    signal = data.get("signal") or {}
    management_connected = mgmt.get("connected", False)
    signal_connected = signal.get("connected", False)

    return {
        "connected": management_connected and signal_connected,
        # "Connected", "Connecting", "Idle" (`netbird down`), "NeedsLogin", "LoginFailed" or
        # "SessionExpired"; "" from a version that does not say
        "daemon_status": str(data.get("daemonStatus") or ""),
        "management_state": "Running" if management_connected else "Disconnected",
        "signal_state": "Running" if signal_connected else "Disconnected",
        "management_url": mgmt.get("url", ""),
        "self_ip": netbird_address(data.get("netbirdIp")),
        "fqdn": data.get("fqdn", ""),
        # `netbird status --json` does not name its WireGuard interface
        "interface": "",
        "peers": peers,
        "peer_count": len(peers),
        "connected_peers": sum(1 for p in peers if p["status"] == "connected"),
    }


def _tailscale_node(node: dict[str, Any]) -> dict[str, Any]:
    ips = node.get("TailscaleIPs") or []
    return {
        "hostname": str(node.get("HostName") or ""),
        "dns_name": str(node.get("DNSName") or "").rstrip("."),
        "tailscale_ips": [ip for ip in ips if isinstance(ip, str)] if isinstance(ips, list) else [],
        "os": str(node.get("OS") or ""),
        "online": node.get("Online") is True,
        "exit_node": node.get("ExitNode") is True,
        # a direct path has a current address; a relayed one only its DERP region
        "direct": bool(node.get("CurAddr")),
        "relay": str(node.get("Relay") or ""),
    }


def tailnet_status(data: Any) -> dict[str, Any] | None:
    """``tailscale status --json`` (tailscale's ``ipnstate.Status``), or None when it is
    not that: the OPNsense plugin answers ``{"error": ...}`` while tailscaled is down.

    Left out on purpose: ``AuthURL`` (while NeedsLogin it is a link that adds the node to
    whoever opens it), keys, ``Addrs``/``CurAddr`` (peers' public endpoints) and ``User``
    (login names).
    """
    if not isinstance(data, dict) or not isinstance(data.get("BackendState"), str):
        return None
    peers_raw = data.get("Peer") or {}
    peers = (
        [_tailscale_node(p) for p in peers_raw.values() if isinstance(p, dict)]
        if isinstance(peers_raw, dict)
        else []
    )
    self_raw = data.get("Self")
    tailnet = data.get("CurrentTailnet") or {}
    return {
        "backend_state": data["BackendState"],
        "self": _tailscale_node(self_raw) if isinstance(self_raw, dict) else None,
        "magic_dns_suffix": str(tailnet.get("MagicDNSSuffix") or "")
        if isinstance(tailnet, dict)
        else "",
        "peers": peers[:MAX_PEERS],
        "peer_count": len(peers),
        "online_peers": sum(1 for p in peers if p["online"]),
    }


def netbird_mesh(data: Any) -> dict[str, Any] | None:
    """A router's ``netbird status --json`` as the gateway page shows it, or None when it
    is not that: OPNsense's ``os-netbird`` answers ``[]`` while the daemon is down or not
    logged in (the CLI then prints text, not JSON)."""
    if not isinstance(data, dict) or not isinstance(data.get("management"), dict):
        return None
    status = parse_netbird_status(data)
    peers = status["peers"]
    return {
        "connected": bool(status["connected"]),
        "management_connected": status["management_state"] == "Running",
        "signal_connected": status["signal_state"] == "Running",
        "management_url": str(status["management_url"] or ""),
        "self_ip": status["self_ip"],
        "fqdn": str(status["fqdn"] or ""),
        "daemon_version": str(data.get("daemonVersion") or ""),
        "peers": [
            {key: p[key] for key in ("hostname", "ip", "status", "direct", "routes")}
            for p in peers[:MAX_PEERS]
        ],
        "peer_count": len(peers),
        "connected_peers": status["connected_peers"],
    }
