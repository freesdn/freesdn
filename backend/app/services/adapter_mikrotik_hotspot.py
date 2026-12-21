# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Gateway MikroTik Hotspot service
============================================

Read-and-stage for MikroTik RouterOS Hotspot (captive portal) config:

- Hotspot servers (per-interface)
- Hotspot profiles (login templates, RADIUS bindings)
- Hotspot users (local accounts)
- Hotspot user-profiles (rate / quota templates)
- Walled garden entries
- Active sessions / hosts (read-only)

Supported features::

    mikrotik.hotspot.server          create | update | delete
    mikrotik.hotspot.profile         create | update | delete
    mikrotik.hotspot.user            create | update | delete
    mikrotik.hotspot.user_profile    create | update | delete
    mikrotik.hotspot.walled_garden   create |        | delete

Production safety: every write is staged. The applier passes
``force=True`` so the read-only gate at the client layer lets the
sanctioned write through. A hotspot server that would run on the
interface FreeSDN reaches the router through is refused (409): it would
block FreeSDN as a host that has not logged in.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from fastapi import HTTPException

from app.services.adapter_base import GatewayServiceBase
from app.services.adapter_mikrotik_clears import refuse_emptied_fields
from app.services.adapter_mikrotik_interfaces import (
    _switches_off,
    management_address,
    refuse_management_lockout,
)
from app.services.adapter_redaction import redact_secrets

# the shared ``redact_secrets`` helper now covers
# ``passphrase`` and ``radius-secret`` (via hyphen-aware
# normalisation). Only ``shared-secret`` is RouterOS-specific and
# not in the shared list, so the per-service mask is reduced to
# that one entry.
_ROUTEROS_HOTSPOT_SENSITIVE: frozenset[str] = frozenset(
    {
        "shared-secret",
    }
)


def _mask_routeros(payload: Any, depth: int = 0) -> Any:
    if depth >= 16:
        return payload
    if isinstance(payload, dict):
        return {
            k: (
                "***"
                if isinstance(k, str) and k.lower() in _ROUTEROS_HOTSPOT_SENSITIVE
                else _mask_routeros(v, depth + 1)
            )
            for k, v in payload.items()
        }
    if isinstance(payload, list):
        return [_mask_routeros(i, depth + 1) for i in payload]
    return payload


def _redact_items(items: list[Any]) -> list[Any]:
    return [_mask_routeros(redact_secrets(i)) for i in items]


async def refuse_hotspot_lockout(
    client: Any,
    address: str | None,
    *,
    operation: str,
    target_id: str | None,
    payload: dict[str, Any],
) -> None:
    """Refuse a hotspot server that would run on the interface FreeSDN reaches the router
    through.

    A running hotspot server sends every host on its interface that has not logged in to
    its login page and rejects that host's other traffic to the router, FreeSDN's REST
    calls included; only the router's console could undo it. A server created or edited
    switched off passes, and so does an edit that leaves a running server where it is
    (FreeSDN still reaches the router, so something already lets it through). RouterOS
    creates a server switched off unless told otherwise (recorded on 7.25), so a create
    that does not say ``disabled`` passes; switching it on there is refused.
    """
    if not address or operation not in ("create", "update"):
        return
    before: dict[str, Any] = {}
    if operation == "update":
        before = next(
            (
                row
                for row in await client.get_hotspot_servers()
                if isinstance(row, dict) and row.get(".id") == target_id
            ),
            {},
        )
    interface = str(payload.get("interface", before.get("interface", "")) or "")
    if not interface:
        return
    # Without ``disabled`` an edit keeps the server's state, and a new one starts off.
    off = not before or _switches_off(before)
    if "disabled" in payload:
        off = _switches_off(payload)
    if off:
        return
    if before and not _switches_off(before) and before.get("interface") == interface:
        return
    await refuse_management_lockout(
        client, "", address, name=interface, change="running a hotspot server on it"
    )


_APPLY: dict[tuple[str, str], str] = {
    # Hotspot server (per-interface)
    ("mikrotik.hotspot.server", "create"): "add_hotspot_server",
    ("mikrotik.hotspot.server", "update"): "update_hotspot_server",
    ("mikrotik.hotspot.server", "delete"): "delete_hotspot_server",
    # Hotspot profile (login templates)
    ("mikrotik.hotspot.profile", "create"): "add_hotspot_profile",
    ("mikrotik.hotspot.profile", "update"): "update_hotspot_profile",
    ("mikrotik.hotspot.profile", "delete"): "delete_hotspot_profile",
    # Hotspot user (local account)
    ("mikrotik.hotspot.user", "create"): "add_hotspot_user",
    ("mikrotik.hotspot.user", "update"): "update_hotspot_user",
    ("mikrotik.hotspot.user", "delete"): "delete_hotspot_user",
    # Hotspot user-profile (rate / quota template)
    ("mikrotik.hotspot.user_profile", "create"): "add_hotspot_user_profile",
    ("mikrotik.hotspot.user_profile", "update"): "update_hotspot_user_profile",
    ("mikrotik.hotspot.user_profile", "delete"): "delete_hotspot_user_profile",
    # Walled garden — no update verb on the client
    ("mikrotik.hotspot.walled_garden", "create"): "add_hotspot_walled_garden_entry",
    ("mikrotik.hotspot.walled_garden", "delete"): "delete_hotspot_walled_garden_entry",
}


class GatewayMikrotikHotspotService(GatewayServiceBase):
    """Live reads + staged writes for MikroTik Hotspot config."""

    SUPPORTED_CONTROLLER_TYPE = "mikrotik"
    STAGED_WRITES = _APPLY

    async def _management_address(self, client: Any) -> str | None:
        return await management_address(str(getattr(client, "host", "") or ""))

    def prepare_staged_change(
        self,
        *,
        feature: str,
        operation: str,
        payload: dict[str, Any],
        target_id: str | None,
    ) -> tuple[dict[str, Any], str | None]:
        """Refuse a hotspot change that could never apply before it is staged.

        RouterOS keeps no comment on a hotspot server and refuses the whole change
        ("unknown parameter comment", 7.25), so such a change could never apply. An
        edit that empties a field RouterOS cannot clear is refused too
        (``adapter_mikrotik_clears``).
        """
        payload, target_id = super().prepare_staged_change(
            feature=feature, operation=operation, payload=payload, target_id=target_id
        )
        if (
            feature == "mikrotik.hotspot.server"
            and isinstance(payload, dict)
            and "comment" in payload
        ):
            raise HTTPException(
                400,
                detail=(
                    "RouterOS keeps no comment on a hotspot server and refuses a change "
                    "that sets one: leave the comment out; nothing was staged"
                ),
            )
        refuse_emptied_fields(feature, operation, payload, staged=True)
        return payload, target_id

    # ── Live reads ───────────────────────────────────────────────────

    async def list_servers(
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
            "items": _redact_items(await client.get_hotspot_servers()),
            "fetched_at": datetime.now(UTC),
        }

    async def list_profiles(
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
            "items": _redact_items(await client.get_hotspot_profiles()),
            "fetched_at": datetime.now(UTC),
        }

    async def list_users(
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
            "items": _redact_items(await client.get_hotspot_users()),
            "fetched_at": datetime.now(UTC),
        }

    async def list_user_profiles(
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
            "items": _redact_items(await client.get_hotspot_user_profiles()),
            "fetched_at": datetime.now(UTC),
        }

    async def list_active(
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
            "items": _redact_items(await client.get_hotspot_active()),
            "fetched_at": datetime.now(UTC),
        }

    async def list_hosts(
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
            "items": _redact_items(await client.get_hotspot_hosts()),
            "fetched_at": datetime.now(UTC),
        }

    async def list_walled_garden(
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
            "items": _redact_items(await client.get_hotspot_walled_garden()),
            "fetched_at": datetime.now(UTC),
        }

    # ── Apply path ───────────────────────────────────────────────────

    def build_applier(self, change: Any) -> Any:
        async def _apply(c: Any) -> Any:
            ctrl = await self._resolve_controller_or_gateway(c.controller_id, c.organization_id)
            client = await self._get_client(ctrl)
            payload = c.payload or {}
            # A change staged before the stage-time check (adapter_mikrotik_clears).
            refuse_emptied_fields(c.feature, c.operation, payload, staged=False)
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

            if c.feature == "mikrotik.hotspot.server" and c.operation in ("create", "update"):
                await refuse_hotspot_lockout(
                    client,
                    await self._management_address(client),
                    operation=c.operation,
                    target_id=target_id,
                    payload=payload,
                )

            # All hotspot features are row-scoped:
            #   create(payload), update(id, payload), delete(id).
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
            raise HTTPException(
                400,
                detail=(f"unhandled operation={c.operation!r} for feature={c.feature!r}"),
            )

        return _apply
