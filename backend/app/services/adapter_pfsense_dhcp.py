# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Gateway pfSense DHCP service
========================================

Read-and-stage for pfSense DHCP. Mirrors ``adapter_pfsense_firewall.py``:
live reads, staged writes, shared apply dispatcher.

- Reads run live against the controller.
- Writes are STAGED in ``core.adapter_pending_changes`` (table is
  vendor-agnostic despite the historical name).
- Apply uses the shared dispatcher in ``gateway_vpn.apply_change``
  and the dual-gate (``ADAPTER_READ_ONLY=false`` AND ``force=true``).

Supported features::

    pfsense.dhcp.static_mapping   create | delete   (delete: target_id = the
                                                     mapping's MAC, payload
                                                     {"interface": "lan"})
    pfsense.dhcp.server           update            (target_id = interface,
                                                     e.g. 'lan')

REST API v2 ids are list positions that shift, so a static mapping is
deleted by its MAC (and optionally its DHCP server interface), never by a
number: see ``adapter_pfsense_keys``. The key is checked when the delete is
staged and again when it is applied.

The applier passes ``force=True`` to the pfSense client so the write
actually reaches the firewall — every write outside the applier is
refused at the client layer by the ``ADAPTER_READ_ONLY`` gate.

Note: pfSense client does not currently expose an ``update`` for
static mappings, an ``apply`` for the dhcpd config, or a delete-server
verb. Those features are omitted until the adapter grows them — see
report at end of staging task.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from fastapi import HTTPException

from app.adapters.validation import validate_id
from app.services.adapter_pfsense_keys import static_mapping_key
from app.services.adapter_pfsense_opened import PfsenseStagedService

# (feature, operation) → bound client method name.
#
# ``static_mapping.update`` is omitted — pfSense client has no
# update verb. ``server.update`` keys off the interface name carried
# in ``target_id`` (e.g. ``lan``, ``opt1``).
_APPLY: dict[tuple[str, str], str] = {
    ("pfsense.dhcp.static_mapping", "create"): "add_dhcp_static_mapping",
    ("pfsense.dhcp.static_mapping", "delete"): "delete_dhcp_static_mapping",
    ("pfsense.dhcp.server", "update"): "update_dhcp_server",
}


def _server_interface(target_id: Any) -> str:
    if not target_id:
        raise HTTPException(
            400,
            detail=(
                "update on pfsense.dhcp.server requires target_id (interface name, e.g. 'lan')"
            ),
        )
    # ``target_id`` is the interface name and lands in the pfSense URL query. DB-stored
    # values must be re-validated before they reach the client to block a path-traversal
    # smuggle from a corrupted staging row.
    return validate_id(target_id, label="interface")


class GatewayPfsenseDhcpService(PfsenseStagedService):
    """Live reads + staged writes for pfSense DHCP config."""

    SUPPORTED_CONTROLLER_TYPE = "pfsense"
    # A change the applier has no entry for is refused when staged, not left pending
    # for an apply that can only fail (lab sweep 2026-12-10).
    STAGED_WRITES = _APPLY
    NO_TARGET = frozenset({"pfsense.dhcp.static_mapping"})

    # ── Live reads ───────────────────────────────────────────────────

    async def list_servers(self, controller_id: UUID, organization_id: UUID) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(controller_id, organization_id)
        client = await self._get_client(ctrl)
        servers = await client.get_dhcp_servers()
        return {
            "controller_id": controller_id,
            "items": servers,
            "fetched_at": datetime.now(UTC),
        }

    async def list_leases(self, controller_id: UUID, organization_id: UUID) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(controller_id, organization_id)
        client = await self._get_client(ctrl)
        leases = await client.get_dhcp_leases()
        return {
            "controller_id": controller_id,
            "items": leases,
            "fetched_at": datetime.now(UTC),
        }

    async def list_static_mappings(
        self,
        controller_id: UUID,
        organization_id: UUID,
        interface: str = "lan",
    ) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(controller_id, organization_id)
        client = await self._get_client(ctrl)
        mappings = await client.get_dhcp_static_mappings(interface)
        return {
            "controller_id": controller_id,
            "interface": interface,
            "items": mappings,
            "fetched_at": datetime.now(UTC),
        }

    # ── Stage path ───────────────────────────────────────────────────

    def prepare_staged_change(
        self,
        *,
        feature: str,
        operation: str,
        payload: dict[str, Any],
        target_id: str | None,
    ) -> tuple[dict[str, Any], str | None]:
        """A static-mapping delete is stored as its stable key.

        A delete that names no MAC (or names a list position) is refused when
        it is staged, not when it is applied. The stored row carries the
        normalized MAC as ``target_id`` and only ``{"interface": ...}`` as its
        payload.
        """
        payload, target_id = super().prepare_staged_change(
            feature=feature, operation=operation, payload=payload, target_id=target_id
        )
        if feature == "pfsense.dhcp.static_mapping" and operation == "delete":
            mac, interface = static_mapping_key(target_id, payload)
            return ({"interface": interface} if interface else {}), mac
        return payload, target_id

    async def staged_object(
        self, client: Any, feature: str, operation: str, target_id: Any, payload: dict[str, Any]
    ) -> dict[str, Any]:
        if feature == "pfsense.dhcp.server":
            return dict(await client.get_dhcp_server(_server_interface(target_id)))
        mac, interface = static_mapping_key(target_id, payload)
        return dict(await client.get_dhcp_static_mapping(mac, interface=interface))

    # ── Apply path ───────────────────────────────────────────────────

    def build_applier(self, change: Any) -> Any:
        """Return an awaitable that pushes ``change`` to the controller.

        Every call passes ``force=True`` to the pfSense client so it
        satisfies the client-layer read-only check.
        """

        async def _apply(c: Any) -> Any:
            # Fast-fail BEFORE building a network client.
            method_name = _APPLY.get((c.feature, c.operation))
            if method_name is None:
                raise HTTPException(
                    400,
                    detail=(f"no applier for feature={c.feature!r} operation={c.operation!r}"),
                )

            ctrl = await self._resolve_controller_or_gateway(c.controller_id, c.organization_id)
            client = await self._get_client(ctrl)
            payload = c.payload or {}
            target_id = c.target_id

            method = getattr(client, method_name, None)
            if method is None:
                raise HTTPException(
                    501,
                    detail=(
                        f"pfSense adapter has no method {method_name!r}; missing implementation"
                    ),
                )

            if c.feature == "pfsense.dhcp.static_mapping":
                if c.operation == "create":
                    return await method(payload, force=True)
                if c.operation == "delete":
                    # Re-validated from the stored row. The client resolves
                    # the mapping's current position from this MAC (and
                    # interface) right before it deletes.
                    mac, interface = static_mapping_key(target_id, payload)
                    return await method(mac, interface=interface, force=True)
            if c.feature == "pfsense.dhcp.server":
                if c.operation == "update":
                    return await method(_server_interface(target_id), payload, force=True)
            raise HTTPException(400, detail=f"unhandled feature={c.feature!r}")

        return self.unless_changed(_apply)
