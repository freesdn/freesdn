# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""RouterOS IPsec (``/ip/ipsec/...``) in the gateway page's shapes: the tunnels view
(phase 1 from the peers, phase 2 from the policies) and the status view (the IKE SAs
from ``active-peers``, the installed policies as the SPD), as pfSense's adapter gives
them.

RouterOS answers every value as text. Rows are built field by field: an identity's
``secret`` never leaves this module, and ``/ip/ipsec/installed-sa`` (whose rows carry
the ESP ``enc-key`` and ``auth-key``) is never read. A phase 1 is connected when an
established IKE SA's remote address falls in its peer's address; a phase 2 when its
policy's ``ph2-state`` is ``established``. The negotiated algorithms are not in
``active-peers``: a row names the profile's only algorithm, or none when the profile
offers several. Rows carry no RouterOS ids (the page has no IPsec writes for MikroTik).
Recorded against a live tunnel to the lab OPNsense (``ipsec/live_tunnel_mikrotik``)."""

from __future__ import annotations

import ipaddress
from typing import Any

from app.adapters.mikrotik.wireguard import duration_seconds


def _rows(value: Any) -> list[dict[str, Any]]:
    return [r for r in value if isinstance(r, dict)] if isinstance(value, list) else []


def _text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _on(value: Any) -> bool:
    return _text(value).lower() in ("true", "yes")


def _int(value: Any) -> int | None:
    try:
        return int(_text(value))
    except ValueError:
        return None


def _host(address: Any) -> str:
    """A peer address as the page shows it: ``10.0.0.1/32`` as ``10.0.0.1``."""
    text = _text(address)
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return text
    full = network.max_prefixlen == network.prefixlen
    return str(network.network_address) if full else str(network)


def _within(address: Any, network: Any) -> bool:
    try:
        return ipaddress.ip_address(_text(address)) in ipaddress.ip_network(
            _text(network), strict=False
        )
    except ValueError:
        return False


def _family(address: Any) -> str:
    try:
        version = ipaddress.ip_network(_text(address), strict=False).version
    except ValueError:
        return ""
    return "inet6" if version == 6 else "inet"


def _ike_version(peer: dict[str, Any]) -> str:
    return "ikev2" if _text(peer.get("exchange-mode")).lower() == "ike2" else "ikev1"


def _only(value: Any) -> str:
    """A profile's algorithm when it offers exactly one (then it is the negotiated one)."""
    parts = [p for p in _text(value).split(",") if p]
    return parts[0] if len(parts) == 1 else ""


def _established(active: Any) -> list[dict[str, Any]]:
    return [a for a in _rows(active) if _text(a.get("state")).lower() == "established"]


def _peer_of(remote: Any, peers: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The configured peer an IKE SA's remote address belongs to (the narrowest)."""
    best: dict[str, Any] | None = None
    best_len = -1
    for peer in peers:
        try:
            network = ipaddress.ip_network(_text(peer.get("address")), strict=False)
        except ValueError:
            continue
        if _within(remote, network) and network.prefixlen > best_len:
            best, best_len = peer, network.prefixlen
    return best


def _proposal_text(proposal: dict[str, Any] | None) -> str:
    if not proposal:
        return ""
    parts = [
        _text(proposal.get("enc-algorithms")),
        _text(proposal.get("auth-algorithms")),
        _text(proposal.get("pfs-group")),
    ]
    return "/".join(p for p in parts if p)


def tunnels(
    peers: Any, identities: Any, policies: Any, proposals: Any, active: Any
) -> dict[str, Any]:
    """``/ip/ipsec/peer`` as phase 1 rows and the non-template ``/ip/ipsec/policy`` rows
    as phase 2 rows; never an identity's secret."""
    peer_rows = _rows(peers)
    up = _established(active)
    auth = {
        _text(i.get("peer")): _text(i.get("auth-method"))
        for i in _rows(identities)
        if not _on(i.get("disabled"))
    }
    by_name = {_text(p.get("name")): p for p in _rows(proposals)}
    phase1 = [
        {
            "description": _text(peer.get("name")),
            "remote_gateway": _host(peer.get("address")),
            "ike_version": _ike_version(peer),
            "protocol": _family(peer.get("address")),
            "interface": _text(peer.get("local-address")),
            "mode": _text(peer.get("exchange-mode")),
            "authentication_method": auth.get(_text(peer.get("name")), ""),
            # RouterOS 7 names a passive peer ``responder`` (older: ``passive``).
            "passive": _on(peer.get("responder")) or _on(peer.get("passive")),
            "enabled": not _on(peer.get("disabled")),
            "connected": any(_peer_of(a.get("remote-address"), peer_rows) is peer for a in up),
        }
        for peer in peer_rows
    ]
    phase2 = [
        {
            "description": _text(row.get("comment"))
            or f"{_text(row.get('src-address'))} -> {_text(row.get('dst-address'))}",
            "peer": _text(row.get("peer")),
            "mode": "tunnel" if _on(row.get("tunnel")) else "transport",
            "protocol": _text(row.get("ipsec-protocols")) or "esp",
            "action": _text(row.get("action")) or "encrypt",
            "level": _text(row.get("level")) or "require",
            "proposal": _proposal_text(by_name.get(_text(row.get("proposal")))),
            "local": _text(row.get("src-address")),
            "remote": _text(row.get("dst-address")),
            "enabled": not _on(row.get("disabled")),
            "connected": _text(row.get("ph2-state")).lower() == "established",
        }
        for row in _rows(policies)
        if not _on(row.get("template"))
    ]
    return {"phase1": phase1, "phase2": phase2}


def status(active: Any, peers: Any, profiles: Any, policies: Any) -> dict[str, Any]:
    """The IKE SAs (``/ip/ipsec/active-peers``) and the installed policies as the SPD."""
    peer_rows = _rows(peers)
    by_profile = {_text(p.get("name")): p for p in _rows(profiles)}
    sad = []
    for row in _rows(active):
        peer = _peer_of(row.get("remote-address"), peer_rows) or {}
        profile = by_profile.get(_text(peer.get("profile")), {})
        uptime = duration_seconds(row.get("uptime"))
        version = (2 if _ike_version(peer) == "ikev2" else 1) if peer else None
        sad.append(
            {
                "connection": _text(peer.get("name")),
                "state": _text(row.get("state")),
                "version": version,
                "local_host": _text(row.get("local-address")),
                "remote_host": _text(row.get("remote-address")),
                "remote_id": _text(row.get("id")),
                "encryption": _only(profile.get("enc-algorithm")),
                "integrity": _only(profile.get("hash-algorithm")),
                "dh_group": _only(profile.get("dh-group")),
                "established": int(uptime) if uptime is not None else None,
                "child_sas": _int(row.get("ph2-total")),
            }
        )
    spd = [
        {
            "src": _text(row.get("src-address")),
            "dst": _text(row.get("dst-address")),
            "proto": _text(row.get("protocol")) or "all",
            "connection": _text(row.get("peer")),
            "state": _text(row.get("ph2-state")),
        }
        for row in _rows(policies)
        if not any(_on(row.get(k)) for k in ("template", "disabled", "invalid"))
        and _on(row.get("active"))
    ]
    return {"sad": sad, "spd": spd}
