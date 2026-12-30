# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Gateway MikroTik VPN service
=========================================

Read-and-stage for MikroTik RouterOS VPN config across all four
protocols the platform supports natively (IPsec, WireGuard, L2TP, PPTP).
Mirrors the shape of ``adapter_opnsense_firewall.py`` so the same
Pending Changes UX applies to MikroTik. The contract:

- Reads run live against the controller.
- Writes are STAGED in ``core.adapter_pending_changes`` (table is
  vendor-agnostic despite the historical name).
- Apply uses the existing dispatcher in ``gateway_vpn.apply_change``
  and the dual-gate (``ADAPTER_READ_ONLY=false`` AND ``force=true``).

Supported features::

    mikrotik.vpn.ipsec.peer            create | update | delete
    mikrotik.vpn.ipsec.identity        create | update | delete
    mikrotik.vpn.ipsec.policy          create | update | delete
    mikrotik.vpn.ipsec.profile         create | update | delete
    mikrotik.vpn.ipsec.proposal        create | update | delete
    mikrotik.vpn.wireguard.interface   create | update | delete
    mikrotik.vpn.wireguard.peer        create | update | delete
    mikrotik.vpn.l2tp_server           update         (singleton settings)
    mikrotik.vpn.pptp_server           update         (singleton settings)

Production safety: a managed MikroTik may be carrying production
traffic. Nothing here writes to the live device — every write is staged. The applier passes
``force=True`` so the universal ``ADAPTER_READ_ONLY`` gate at the
client layer lets the sanctioned write through; every write outside
this applier is refused at the bottom of the stack.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from fastapi import HTTPException

from app.adapters.mikrotik.adapter import _id_key
from app.adapters.wireguard_link import ROUTEROS_PEER_WORDS
from app.services.adapter_base import GatewayServiceBase
from app.services.adapter_mikrotik_interfaces import (
    listed_row,
    management_address,
    refuse_cutting_off,
)
from app.services.adapter_redaction import redact_secrets

# the shared ``redact_secrets`` helper now
# normalises hyphens and covers the bulk of these names. We keep
# only RouterOS-specific entries the shared allowlist does not yet
# include.
#
# ``public-key`` is intentionally NOT in this VPN service's mask
# set: WireGuard public keys are public artefacts (the entire
# protocol is built on the assumption they're shared), and the UI
# uses them as the stable peer identifier in the peers tab. We keep
# ``private-key`` masked (which is what actually matters via the
# shared list) and let the public key flow through this layer. Note:
# the shared helper still masks ``public_key`` globally — the
# contract there is conservative and applies across all adapters,
# so a follow-up to that helper would be needed to fully expose
# public keys in WireGuard read responses.
_ROUTEROS_VPN_SENSITIVE: frozenset[str] = frozenset(
    {
        "shared-secret",  # IPsec / xAuth shared secret
        "auth-secret",  # IPsec / routing auth secret
    }
)


def _mask_routeros(payload: Any, depth: int = 0) -> Any:
    if depth >= 16:
        return payload
    if isinstance(payload, dict):
        return {
            k: (
                "***"
                if isinstance(k, str) and k.lower() in _ROUTEROS_VPN_SENSITIVE
                else _mask_routeros(v, depth + 1)
            )
            for k, v in payload.items()
        }
    if isinstance(payload, list):
        return [_mask_routeros(i, depth + 1) for i in payload]
    return payload


def _redact_items(items: list[Any]) -> list[Any]:
    return [_mask_routeros(redact_secrets(i)) for i in items]


def _redact_item(item: Any) -> Any:
    return _mask_routeros(redact_secrets(item))


# (feature, operation) → bound client method name. The applier
# uses this to dispatch — same pattern OPNsense / pfSense services use.
_APPLY: dict[tuple[str, str], str] = {
    # IPsec — peers
    ("mikrotik.vpn.ipsec.peer", "create"): "add_ipsec_peer",
    ("mikrotik.vpn.ipsec.peer", "update"): "update_ipsec_peer",
    ("mikrotik.vpn.ipsec.peer", "delete"): "delete_ipsec_peer",
    # IPsec — identities
    ("mikrotik.vpn.ipsec.identity", "create"): "add_ipsec_identity",
    ("mikrotik.vpn.ipsec.identity", "update"): "update_ipsec_identity",
    ("mikrotik.vpn.ipsec.identity", "delete"): "delete_ipsec_identity",
    # IPsec — policies
    ("mikrotik.vpn.ipsec.policy", "create"): "add_ipsec_policy",
    ("mikrotik.vpn.ipsec.policy", "update"): "update_ipsec_policy",
    ("mikrotik.vpn.ipsec.policy", "delete"): "delete_ipsec_policy",
    # IPsec — profiles
    ("mikrotik.vpn.ipsec.profile", "create"): "add_ipsec_profile",
    ("mikrotik.vpn.ipsec.profile", "update"): "update_ipsec_profile",
    ("mikrotik.vpn.ipsec.profile", "delete"): "delete_ipsec_profile",
    # IPsec: proposals (phase 2 algorithms; a policy names one)
    ("mikrotik.vpn.ipsec.proposal", "create"): "add_ipsec_proposal",
    ("mikrotik.vpn.ipsec.proposal", "update"): "update_ipsec_proposal",
    ("mikrotik.vpn.ipsec.proposal", "delete"): "delete_ipsec_proposal",
    # WireGuard — interfaces
    ("mikrotik.vpn.wireguard.interface", "create"): "add_wireguard_interface",
    ("mikrotik.vpn.wireguard.interface", "update"): "update_wireguard_interface",
    ("mikrotik.vpn.wireguard.interface", "delete"): "delete_wireguard_interface",
    # WireGuard — peers
    ("mikrotik.vpn.wireguard.peer", "create"): "add_wireguard_peer",
    ("mikrotik.vpn.wireguard.peer", "update"): "update_wireguard_peer",
    ("mikrotik.vpn.wireguard.peer", "delete"): "delete_wireguard_peer",
    # L2TP / PPTP — singleton server settings (no target_id, no create/delete)
    ("mikrotik.vpn.l2tp_server", "update"): "update_l2tp_server",
    ("mikrotik.vpn.pptp_server", "update"): "update_pptp_server",
}


# Features whose target identifier is per-row and required on update/delete.
_ROW_SCOPED_FEATURES: frozenset[str] = frozenset(
    {
        "mikrotik.vpn.ipsec.peer",
        "mikrotik.vpn.ipsec.identity",
        "mikrotik.vpn.ipsec.policy",
        "mikrotik.vpn.ipsec.profile",
        "mikrotik.vpn.ipsec.proposal",
        "mikrotik.vpn.wireguard.interface",
        "mikrotik.vpn.wireguard.peer",
    }
)

# Singleton-config features (whole-resource update, no id).
_SINGLETON_FEATURES: frozenset[str] = frozenset(
    {
        "mikrotik.vpn.l2tp_server",
        "mikrotik.vpn.pptp_server",
    }
)


# ── IPsec policy lockout guard ───────────────────────────────────────
#
# An enabled, non-template IPsec policy that matches a packet decides what happens to it:
# ``action=discard`` drops it; ``action=encrypt`` at level ``require`` or ``unique`` (the
# default) holds it until a security association is up, and drops it when none comes. A
# policy whose addresses cover the router's management address and FreeSDN's cut FreeSDN
# off with nothing to undo it but the router's console.
#
# The guard does not count on table order. On the lab CHR (RouterOS 7.25.2, 2026-12-08)
# an ``action=none`` policy above a ``discard`` policy with the same addresses did not
# keep FreeSDN's traffic out of it: the router stopped answering FreeSDN the moment the
# discard policy went in (a scheduler the recording had set removed it five minutes
# later). So a policy that matches FreeSDN's traffic and drops or holds it is refused
# unless it already did so, unchanged, before the change (FreeSDN reaches the router now,
# so something lets that traffic through: an SA that is up, say); and while one like that
# is there, an ``action=none`` policy matching the same traffic stays.

#: The fields that decide what a policy does to a packet it matches.
_IPSEC_VERDICT_KEYS = (
    "src-address",
    "dst-address",
    "protocol",
    "src-port",
    "dst-port",
    "action",
    "level",
    "peer",
    "tunnel",
    "sa-src-address",
    "sa-dst-address",
)


def _is_on(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return isinstance(value, str) and value.strip().lower() in ("true", "yes")


def _covers(network: Any, address: str | None) -> bool:
    """Whether a policy's address field takes in ``address``. An empty field is the
    RouterOS default (every address); an unknown address (None) or a field this cannot
    read counts as taken in, so the guard errs toward refusing."""
    text = str(network or "").strip()
    if not text or address is None:
        return True
    try:
        return ipaddress.ip_address(address) in ipaddress.ip_network(text, strict=False)
    except ValueError:
        return True


def _port_matches(value: Any, port: int | None) -> bool:
    """A policy port against the flow's port. ``port`` None is FreeSDN's side: a source
    port the system picks, so a policy naming one port catches one connection at most."""
    text = str(value or "").strip().lower()
    if text in ("", "any", "0"):
        return True
    if port is None:
        return False
    try:
        return int(text) == port
    except ValueError:
        return True


def _catches_management(
    policy: dict[str, Any], router: str, port: int | None, freesdn: list[str]
) -> bool:
    """Whether ``policy`` matches FreeSDN's traffic to the router, either way round."""
    if str(policy.get("protocol") or "").strip().lower() not in ("", "all", "tcp", "6"):
        return False
    src, dst = policy.get("src-address"), policy.get("dst-address")
    sport, dport = policy.get("src-port"), policy.get("dst-port")
    peers: list[str | None] = [*freesdn] if freesdn else [None]
    for peer in peers:
        if (
            _covers(src, router)
            and _covers(dst, peer)
            and _port_matches(sport, port)
            and _port_matches(dport, None)
        ):
            return True
        if (
            _covers(src, peer)
            and _covers(dst, router)
            and _port_matches(sport, None)
            and _port_matches(dport, port)
        ):
            return True
    return False


def _holds_traffic(policy: dict[str, Any]) -> bool:
    action = str(policy.get("action") or "encrypt").strip().lower()
    if action == "discard":
        return True
    level = str(policy.get("level") or "require").strip().lower()
    return action == "encrypt" and level in ("require", "unique")


def _matching(
    table: list[dict[str, Any]],
    router: str,
    port: int | None,
    freesdn: list[str],
    *,
    holding: bool,
) -> list[dict[str, Any]]:
    """The enabled, installed, non-template policies that match FreeSDN's traffic and
    drop or hold it (``holding``), or let it through untouched (``action=none``)."""
    rows = []
    for row in table:
        if any(_is_on(row.get(k)) for k in ("disabled", "template", "invalid")):
            continue
        if not _catches_management(row, router, port, freesdn):
            continue
        action = str(row.get("action") or "encrypt").strip().lower()
        if (holding and _holds_traffic(row)) or (not holding and action == "none"):
            rows.append(row)
    return rows


def _verdict(row: dict[str, Any]) -> tuple[str, ...]:
    return (str(row.get(".id", "")), *(str(row.get(k, "")) for k in _IPSEC_VERDICT_KEYS))


def _describe(row: dict[str, Any]) -> str:
    return (
        f"{row.get('src-address') or 'any'} -> {row.get('dst-address') or 'any'} "
        f"(action {row.get('action') or 'encrypt'})"
    )


def _policy_table_after(
    table: list[dict[str, Any]],
    operation: str,
    target_id: str | None,
    payload: dict[str, Any],
) -> list[dict[str, Any]]:
    """The policy table as the router would hold it after the change; refused when the
    change names a policy the router does not list."""
    rows = [dict(r) for r in table if isinstance(r, dict)]
    fields = {k: v for k, v in payload.items() if k != "place-before"}
    if operation == "create":
        row = {**fields, ".id": "(new)"}
        index = len(rows)
    else:
        row = listed_row(rows, target_id, "IPsec policy")
        index = rows.index(row)
        rows.pop(index)
        if operation == "delete":
            return rows
        # A changed policy is judged as if the router installs it: its old ``invalid``
        # mark may not survive the change.
        row = {**{k: v for k, v in row.items() if k != "invalid"}, **fields}
    before = payload.get("place-before")
    if before is not None:
        place = _id_key(str(before))
        index = next((i for i, r in enumerate(rows) if _id_key(str(r.get(".id"))) == place), index)
    rows.insert(min(index, len(rows)), row)
    return rows


def _local_source_toward(router: str) -> str | None:
    """The address this host sends from to reach ``router`` (a UDP connect picks the
    route and sends nothing)."""
    try:
        family = socket.AF_INET6 if ipaddress.ip_address(router).version == 6 else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.connect((router, 9))
            return str(probe.getsockname()[0])
    except (OSError, ValueError):
        return None


async def refuse_ipsec_lockout(
    client: Any,
    router: str | None,
    freesdn_addresses: Callable[[], Awaitable[list[str]]],
    *,
    operation: str,
    target_id: str | None,
    payload: dict[str, Any],
) -> None:
    """Refuse an IPsec policy change that would put FreeSDN's traffic to the router in a
    policy that drops it or holds it for a security association, or take away a policy
    with action none for that traffic while such a policy is there. A policy that already
    held that traffic, unchanged, passes (FreeSDN reaches the router now).
    ``freesdn_addresses`` is read only when the change could matter."""
    if not router:
        return
    if operation == "create" and not (
        _holds_traffic(payload)
        and not any(_is_on(payload.get(k)) for k in ("disabled", "template"))
    ):
        return  # a new policy that passes traffic or is off changes nothing for FreeSDN
    table = [r for r in await client.get_ipsec_policies() if isinstance(r, dict)]
    after_table = _policy_table_after(table, operation, target_id, payload)
    freesdn = await freesdn_addresses()
    port = getattr(client, "port", None)
    port = port if isinstance(port, int) else None
    holders_before = {_verdict(r) for r in _matching(table, router, port, freesdn, holding=True)}
    holders_after = _matching(after_table, router, port, freesdn, holding=True)
    new = [r for r in holders_after if _verdict(r) not in holders_before]
    problem = ""
    if new:
        held = (
            "drop it"
            if str(new[0].get("action")).strip().lower() == "discard"
            else "hold it until a security association is up"
        )
        problem = f"the IPsec policy {_describe(new[0])} would match that traffic and {held}"
    elif holders_after:
        bypass_after = {
            _verdict(r) for r in _matching(after_table, router, port, freesdn, holding=False)
        }
        lost = [
            r
            for r in _matching(table, router, port, freesdn, holding=False)
            if _verdict(r) not in bypass_after
        ]
        if lost:
            problem = (
                f"it takes away the IPsec policy {_describe(lost[0])} that matches that "
                f"traffic while {_describe(holders_after[0])} matches it too"
            )
    if not problem:
        return
    source = ", ".join(freesdn) if freesdn else "an address it could not tell"
    raise HTTPException(
        409,
        detail=(
            f"FreeSDN reaches this router at {router} from {source}: {problem}, which "
            "could cut FreeSDN off from the router (RouterOS does not let a policy with "
            "action none above it keep that traffic out). Nothing was changed; make this "
            "change on the router itself"
        ),
    )


class GatewayMikrotikVpnService(GatewayServiceBase):
    """Live reads + staged writes for MikroTik VPN config."""

    SUPPORTED_CONTROLLER_TYPE = "mikrotik"
    STAGED_WRITES = _APPLY
    NO_TARGET = frozenset({"mikrotik.vpn.l2tp_server", "mikrotik.vpn.pptp_server"})
    WIREGUARD_ROWS = {
        "mikrotik.vpn.wireguard.peer": "get_wireguard_peers",
        "mikrotik.vpn.wireguard.interface": "get_wireguard_interfaces",
    }
    WIREGUARD_WORDS = {"mikrotik.vpn.wireguard.peer": ROUTEROS_PEER_WORDS}

    async def _management_address(self, client: Any) -> str | None:
        return await management_address(str(getattr(client, "host", "") or ""))

    async def _freesdn_addresses(self, client: Any, router: str) -> list[str]:
        """Where the router sees FreeSDN come from: this host's source address toward
        it, and the addresses of the router's open sessions for FreeSDN's login (an
        address translated on the way shows there)."""
        found = {a for a in [_local_source_toward(router)] if a}
        user = getattr(client, "username", None)
        for row in await client.get_active_sessions():
            if isinstance(row, dict) and row.get("name") == user and row.get("address"):
                found.add(str(row["address"]))
        return sorted(found)

    # ── Live reads ─ IPsec ────────────────────────────────────────────

    async def list_ipsec_peers(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        is_superuser: bool = False,
    ) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(
            controller_id, organization_id, is_superuser=is_superuser
        )
        client = await self._get_client(ctrl)
        return {
            "controller_id": controller_id,
            "items": _redact_items(await client.get_ipsec_peers()),
            "fetched_at": datetime.now(UTC),
        }

    async def list_ipsec_identities(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        is_superuser: bool = False,
    ) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(
            controller_id, organization_id, is_superuser=is_superuser
        )
        client = await self._get_client(ctrl)
        return {
            "controller_id": controller_id,
            "items": _redact_items(await client.get_ipsec_identities()),
            "fetched_at": datetime.now(UTC),
        }

    async def list_ipsec_policies(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        is_superuser: bool = False,
    ) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(
            controller_id, organization_id, is_superuser=is_superuser
        )
        client = await self._get_client(ctrl)
        return {
            "controller_id": controller_id,
            "items": _redact_items(await client.get_ipsec_policies()),
            "fetched_at": datetime.now(UTC),
        }

    async def list_ipsec_profiles(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        is_superuser: bool = False,
    ) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(
            controller_id, organization_id, is_superuser=is_superuser
        )
        client = await self._get_client(ctrl)
        return {
            "controller_id": controller_id,
            "items": _redact_items(await client.get_ipsec_profiles()),
            "fetched_at": datetime.now(UTC),
        }

    async def list_ipsec_proposals(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        is_superuser: bool = False,
    ) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(
            controller_id, organization_id, is_superuser=is_superuser
        )
        client = await self._get_client(ctrl)
        return {
            "controller_id": controller_id,
            "items": _redact_items(await client.get_ipsec_proposals()),
            "fetched_at": datetime.now(UTC),
        }

    async def list_ipsec_active(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        is_superuser: bool = False,
    ) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(
            controller_id, organization_id, is_superuser=is_superuser
        )
        client = await self._get_client(ctrl)
        return {
            "controller_id": controller_id,
            "items": _redact_items(await client.get_ipsec_active()),
            "fetched_at": datetime.now(UTC),
        }

    # ── Live reads ─ WireGuard ────────────────────────────────────────

    async def list_wireguard_interfaces(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        is_superuser: bool = False,
    ) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(
            controller_id, organization_id, is_superuser=is_superuser
        )
        client = await self._get_client(ctrl)
        return {
            "controller_id": controller_id,
            "items": _redact_items(await client.get_wireguard_interfaces()),
            "fetched_at": datetime.now(UTC),
        }

    async def list_wireguard_peers(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        is_superuser: bool = False,
    ) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(
            controller_id, organization_id, is_superuser=is_superuser
        )
        client = await self._get_client(ctrl)
        return {
            "controller_id": controller_id,
            "items": _redact_items(await client.get_wireguard_peers()),
            "fetched_at": datetime.now(UTC),
        }

    # ── Live reads ─ L2TP / PPTP ──────────────────────────────────────

    async def get_l2tp_server(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        is_superuser: bool = False,
    ) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(
            controller_id, organization_id, is_superuser=is_superuser
        )
        client = await self._get_client(ctrl)
        return {
            "controller_id": controller_id,
            "item": _redact_item(await client.get_l2tp_server()),
            "fetched_at": datetime.now(UTC),
        }

    async def get_pptp_server(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        is_superuser: bool = False,
    ) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(
            controller_id, organization_id, is_superuser=is_superuser
        )
        client = await self._get_client(ctrl)
        return {
            "controller_id": controller_id,
            "item": _redact_item(await client.get_pptp_server()),
            "fetched_at": datetime.now(UTC),
        }

    # ── Apply path ───────────────────────────────────────────────────

    def build_applier(self, change: Any) -> Any:
        """Return an awaitable that pushes ``change`` to the controller.

        Every call passes ``force=True`` to the MikroTik client so it
        satisfies the client-layer read-only check — that gate is
        the bottom-of-stack safety; this applier is the top of the
        sanctioned write path. The dispatcher
        (``gateway_vpn.apply_change``) is what actually opens the gate
        via ``AdapterStagingService.apply_change``'s dual-gate check.
        """

        async def _apply(c: Any) -> Any:
            ctrl = await self._resolve_controller_or_gateway(c.controller_id, c.organization_id)
            client = await self._get_client(ctrl)
            payload = c.payload or {}
            target_id = c.target_id

            method_name = _APPLY.get((c.feature, c.operation))
            if method_name is None:
                raise HTTPException(
                    400,
                    detail=(f"no applier for feature={c.feature!r} operation={c.operation!r}"),
                )
            method = getattr(client, method_name, None)
            if method is None:
                raise HTTPException(
                    501,
                    detail=(
                        f"MikroTik adapter has no method {method_name!r}; missing implementation"
                    ),
                )

            # Singleton features: PATCH the whole resource. No id.
            if c.feature in _SINGLETON_FEATURES:
                if c.operation != "update":
                    raise HTTPException(
                        400,
                        detail=(
                            f"{c.feature!r} only supports the 'update' "
                            f"operation (got {c.operation!r})"
                        ),
                    )
                return await method(payload, force=True)

            if c.feature == "mikrotik.vpn.ipsec.policy":
                router = await self._management_address(client)

                async def freesdn_addresses() -> list[str]:
                    return await self._freesdn_addresses(client, str(router))

                await refuse_ipsec_lockout(
                    client,
                    router,
                    freesdn_addresses,
                    operation=c.operation,
                    target_id=target_id,
                    payload=payload,
                )

            # A tunnel interface FreeSDN comes in through, as any other interface.
            if c.feature == "mikrotik.vpn.wireguard.interface" and target_id:
                router = await self._management_address(client)
                if router:
                    await refuse_cutting_off(
                        client,
                        await client.get_wireguard_interfaces(),
                        target_id,
                        router,
                        operation=c.operation,
                        payload=payload,
                    )

            # Row-scoped features: create(payload), update(id, payload),
            # delete(id).
            if c.feature in _ROW_SCOPED_FEATURES:
                if c.operation == "create":
                    return await method(payload, force=True)
                if c.operation == "update":
                    if not target_id:
                        raise HTTPException(
                            400,
                            detail=(f"update on {c.feature!r} requires target_id"),
                        )
                    return await method(target_id, payload, force=True)
                if c.operation == "delete":
                    if not target_id:
                        raise HTTPException(
                            400,
                            detail=(f"delete on {c.feature!r} requires target_id"),
                        )
                    return await method(target_id, force=True)

            raise HTTPException(400, detail=f"unhandled feature={c.feature!r}")

        return _apply
