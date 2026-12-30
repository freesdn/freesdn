# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""One side of a site-to-site WireGuard tunnel, in FreeSDN's own shape.

``POST /vpn/tunnels/{id}/generate-keys`` stores, for each side, that side's own
private key (encrypted) and listen port, the other side's public key and endpoint
(``host:port`` or none, for a side behind NAT that only dials out), the networks
behind the other side, a keepalive and an optional MTU. The tunnel routes and
``push-config`` hand it to the gateway's ``push_vpn_config`` with the private key
decrypted and the tunnel's id (``app.services.vpn_orchestration.push_payload``).

``tunnel_side`` checks such a config once, for every adapter: a side that cannot
work is refused before anything is written. Each adapter then makes its own objects
from the checked side, named ``s2s-<mark>`` so ``remove_vpn_config`` finds them.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


class TunnelSideError(ValueError):
    """The side cannot work; the message says why (no key material in it)."""


def tunnel_mark(tunnel_id: Any) -> str:
    """The mark FreeSDN gives what it pushes for a site-to-site tunnel: ``fsdn`` and
    the first 12 hex digits of the tunnel's id (a WireGuard name allows 64 characters
    of ``[0-9a-zA-Z._-]``, too few for a template's name and the whole id)."""
    digits = re.sub(r"[^0-9a-f]", "", str(tunnel_id or "").lower())
    return f"fsdn{digits[:12]}" if len(digits) >= 12 else ""


def side_name(tunnel_id: Any) -> str:
    """What a gateway calls the objects it makes for one tunnel side ("" without an id)."""
    mark = tunnel_mark(tunnel_id)
    return f"s2s-{mark}" if mark else ""


def wireguard_public_key(private_key: str) -> str:
    """The public key of a base64 WireGuard private key; ValueError when it is not one."""
    raw = _key_bytes(private_key)
    if raw is None:
        raise ValueError("not a WireGuard key")
    public = X25519PrivateKey.from_private_bytes(raw).public_key()
    return base64.b64encode(
        public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode()


def _key_bytes(value: Any) -> bytes | None:
    try:
        raw = base64.b64decode(str(value or ""), validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw if len(raw) == 32 else None


#: What a field that holds a WireGuard key is called, by the vendors and by FreeSDN, without
#: its punctuation.
_KEY_FIELDS = ("publickey", "pubkey", "privatekey", "privkey", "presharedkey", "psk")

#: What a peer of RouterOS takes in place of a key (lab router 7.25.3, 2026-12-29): "auto",
#: the router makes the key, and "none", no private key. It refuses "none" for a preshared one.
ROUTEROS_PEER_WORDS = {"presharedkey": ("auto",), "privatekey": ("auto", "none")}

#: What a WireGuard key is, for a refusal. The key itself is never in one.
KEY_WANTED = "is no WireGuard key: 44 characters that end in =, as WireGuard's own tools print it"


def is_wireguard_key(value: Any) -> bool:
    """32 bytes in base64, written the one way WireGuard itself reads."""
    raw = _key_bytes(value) if isinstance(value, str) else None
    return raw is not None and base64.b64encode(raw).decode() == value


def bad_wireguard_keys(
    fields: Mapping[str, Any],
    *,
    all_wireguard: bool = True,
    words: Mapping[str, Collection[str]] | None = None,
) -> list[str]:
    """The names in ``fields`` of the keys that are none (E1713). An empty one is not judged:
    no preshared key, or a key the device makes. ``all_wireguard``: every field belongs to
    WireGuard; else only one whose name says so (UniFi's ``x_wireguard_private_key``).
    ``words``: what the device takes in place of a key, by the field."""
    bad = []
    for name, value in fields.items():
        plain = re.sub(r"[^a-z]", "", str(name).lower())
        if value in (None, "") or not (
            plain in _KEY_FIELDS
            if all_wireguard
            else "wireguard" in plain and plain.endswith(_KEY_FIELDS)
        ):
            continue
        if not is_wireguard_key(value) and value not in (words or {}).get(plain, ()):
            bad.append(str(name))
    return bad


def _split_endpoint(value: Any) -> tuple[str, str]:
    """``host:port`` (``[v6]:port``) as host and port; a bare host has no port."""
    text = str(value or "").strip()
    if text.startswith("[") and "]" in text:
        host, _, rest = text[1:].partition("]")
        return host, rest.removeprefix(":")
    if text.count(":") == 1:
        host, _, port = text.partition(":")
        return host, port
    return text, ""


def is_port(value: Any) -> bool:
    """Whether ``value`` is a port from 1 to 65535."""
    text = str(value)
    return re.fullmatch(r"[0-9]{1,5}", text) is not None and 0 < int(text) < 65536


#: Added to a failed push that may have left part of the side on the device.
UNSETTLED_SIDE = (
    "; part of this side may be on the device, so check it before pushing the tunnel again"
)


def push_unsettled(exc: BaseException, *, made: bool) -> bool:
    """True when a failed tunnel push may have changed the device: part of the side
    was made and not removed again, or the failure is not a refusal by the rule the
    write ledger counts writes with (``write_refused``): a connection that closed after
    a write left (``CloseError``) was taken for a refusal here while the ledger counted
    the write as possibly made. Not so a read that was lost before the first write: the
    other side was then left with its new keys, though this one had kept its old ones
    and the push could be undone (E1150)."""
    from app.adapters.apply_context import nothing_sent, write_refused

    return made or not (nothing_sent(exc) or write_refused(exc))


def replaced_note(
    box: str, replaced: list[str], *, complete: bool, applied: bool = True, clean: bool = True
) -> tuple[str, bool]:
    """What a failed push says about the side an earlier push of the same tunnel
    made (``replaced``: what was removed of it), and whether that leaves the box
    unsettled: removed only in part (``complete`` False), or removed from the
    configuration and not applied (``applied`` False). Only a clean refusal of the
    new side (``clean``) says the box has none now."""
    if not replaced:
        return "", False
    if not complete:
        return (
            "; part of the side pushed before for this tunnel was removed "
            f"({', '.join(replaced)}) and the rest may still be on this {box}"
            + ("" if applied else "; nothing was applied, so all of it may still be running"),
            True,
        )
    if not applied:
        return (
            "; the side pushed before for this tunnel was removed from the configuration, "
            f"but this {box} did not apply that, so it may still be running",
            True,
        )
    if not clean:
        return "; the configuration pushed before for this tunnel was removed", False
    return (
        f"; the side pushed before for this tunnel was removed, so this {box} has none now",
        False,
    )


def peer_elsewhere(
    box: str, name: str, places: Iterable[str], *, done: str = "pushed", moved: bool = False
) -> str:
    """Why nothing is ``done`` when ``box`` has no tunnel called ``name`` while the peer
    FreeSDN calls so is on other tunnels (``places``). It was taken for one left without its
    tunnel and deleted from the running tunnel an operator had renamed (E1065, E1102).
    ``moved``: there is a tunnel of the name, and the peer is not on it."""
    there = f"FreeSDN's peer {name} is on another WireGuard tunnel of this {box}, "
    there += f"{', '.join(places)}, and "
    if moved:
        return (
            f"{there}not on the tunnel {name}, so nothing was {done}. Put it back on the "
            f"tunnel {name}, or remove it"
        )
    return (
        f"{there}none is called {name}, so nothing was {done}. If that tunnel was renamed, "
        f"call it {name} again; if it is not the one FreeSDN made, remove the peer {name} "
        "from it"
    )


#: What a push that is done may have to say: somebody has to know it, or do something.
SWITCHED_ON = "it was switched off before and is on now"
KEY_LOST = "its peer was made new, so a preshared key set on it by hand has to be entered again"

#: The same, asked about before the push (E1574).
KEY_MAY_GO = (
    "this push takes the other side's address away, which pfSense does only with a new peer. A "
    "preshared key set on the peer by hand is gone then, and pfSense does not tell FreeSDN "
    "whether it has one. If it has, keep a copy of it and enter it again on pfSense afterwards"
)

#: The same of the undo of a push (E1619).
KEY_MAY_GO_UNDONE = (
    "this push gives the other side an address, and if the push has to be undone, pfSense takes "
    "that address away only with a new peer. A preshared key set on the peer by hand is gone "
    "then, and pfSense does not tell FreeSDN whether it has one. If it has, keep a copy of it, "
    "to enter it again on pfSense should the push fail"
)


def to_act_on(message: str | None) -> str:
    """Of the answer of a push, only that (E1103)."""
    return "; ".join(note for note in (SWITCHED_ON, KEY_LOST) if note in (message or ""))


def removal_unsettled(box: str, removed: list[str]) -> str:
    """Why a failed removal leaves the tunnel's state on ``box`` unknown."""
    if removed:
        return (
            f"; it removed {', '.join(removed)} first, so part of the tunnel may still be "
            f"on this {box}: check it"
        )
    return f"; the answer was lost, so the tunnel may still be on this {box}: check it"


@dataclass(frozen=True)
class TunnelSide:
    name: str  # s2s-<mark>: what the gateway's objects are called
    private_key: str = field(repr=False)
    public_key: str
    listen_port: int
    peer_public_key: str
    peer_host: str  # "" when the other side only dials out
    peer_port: str
    networks: tuple[str, ...]  # behind the other side, as CIDRs
    keepalive: int | None
    mtu: int | None


def is_tunnel_side(config: Any) -> bool:
    """A push config in this shape (rather than a template's vendor sections)."""
    return isinstance(config, dict) and "peer_public_key" in config


def pushed_vpn_type(config: Any) -> str:
    """The service a push of ``config`` writes on a gateway that has several (OPNsense):
    its ``vpn_type``, lower case; a config without one is pushed as WireGuard. The undo
    of that push removes and applies only this service."""
    vpn_type = config.get("vpn_type") if isinstance(config, dict) else None
    return str(vpn_type or "wireguard").lower()


def tunnel_side(config: dict[str, Any]) -> TunnelSide:
    """The checked side; TunnelSideError says why it cannot work."""
    name = side_name(config.get("tunnel_id"))
    if not name:
        raise TunnelSideError("The push names no tunnel")
    private_key = str(config.get("private_key") or "")
    try:
        public_key = wireguard_public_key(private_key)
    except ValueError:
        raise TunnelSideError(
            "The tunnel's private key for this side is not a WireGuard key"
        ) from None
    peer_key = str(config.get("peer_public_key") or "")
    if _key_bytes(peer_key) is None:
        raise TunnelSideError("The other side's public key is not a WireGuard key")
    keepalive, mtu = config.get("persistent_keepalive"), config.get("mtu")
    try:
        port = int(config.get("listen_port") or 0)
        networks = tuple(
            str(ipaddress.ip_network(str(n), strict=False)) for n in config.get("allowed_ips") or []
        )
        keepalive_n = None if keepalive in (None, "") else int(keepalive)
        mtu_n = None if mtu in (None, "") else int(mtu)
    except (TypeError, ValueError):
        raise TunnelSideError(
            "The tunnel's port, networks, keepalive or MTU are not valid"
        ) from None
    if not 0 < port < 65536 or not networks:
        raise TunnelSideError("The tunnel has no listen port or no networks behind the other side")
    host, peer_port = _split_endpoint(config.get("peer_endpoint"))
    if peer_port and not is_port(peer_port):
        # RouterOS takes a larger one modulo 65536 and says nothing (E870).
        raise TunnelSideError(
            "The port of the other side's endpoint (peer_endpoint) is not one from 1 to 65535"
        )
    return TunnelSide(
        name=name,
        private_key=private_key,
        public_key=public_key,
        listen_port=port,
        peer_public_key=peer_key,
        peer_host=host,
        peer_port=peer_port,
        networks=networks,
        keepalive=keepalive_n,
        mtu=mtu_n,
    )
