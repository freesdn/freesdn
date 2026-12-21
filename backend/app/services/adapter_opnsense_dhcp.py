# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Gateway OPNsense DHCP service
=========================================

Read-and-stage for OPNsense DHCP: static maps in the server that hands
out their address (a Dnsmasq host or a Kea reservation) and Kea DHCPv4
subnets (OPNsense 24.7+). ISC DHCP has no API for its static maps or
settings on any OPNsense (lease search and service control only), so
FreeSDN does not write to it. Same shape as ``adapter_opnsense_firewall.py``: live reads, staged writes,
shared apply dispatcher.

- Reads run live against the controller.
- Writes are STAGED in ``core.adapter_pending_changes``.
- Apply uses the shared dispatcher in ``gateway_vpn.apply_change``
  and the dual-gate (``ADAPTER_READ_ONLY=false`` AND ``force=true``).

Supported features::

    opnsense.dhcp.static_mapping   create | update | delete   (a Dnsmasq host or
                                   Kea reservation, see adapters/opnsense/dhcp26.py)
    opnsense.dhcp.apply            create  (reload the Dnsmasq and Kea DHCP servers
                                   that are on)
    opnsense.dhcp.kea_subnet       create | update | delete   (KEA 24.7+)
    opnsense.dhcp.kea_apply        create  (commit KEA config)

The applier passes ``force=True`` to the OPNsense client so the write
actually reaches the controller — every write outside the applier is
refused at the client layer by the ``ADAPTER_READ_ONLY`` gate.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from fastapi import HTTPException

from app.adapters.opnsense.client import NotInEffectError, StaticMapNotFoundError
from app.adapters.opnsense.dhcp26 import StaticMapFieldError
from app.adapters.validation import validate_id
from app.core.url_secrets import reply_text
from app.services.adapter_base import GatewayServiceBase
from app.services.adapter_opnsense_firewall import search_rows

# (feature, operation) → bound client method name.
_APPLY: dict[tuple[str, str], str] = {
    # Static maps (a Dnsmasq host or a Kea reservation).
    ("opnsense.dhcp.static_mapping", "create"): "add_dhcp_static_mapping",
    ("opnsense.dhcp.static_mapping", "update"): "update_dhcp_static_mapping",
    ("opnsense.dhcp.static_mapping", "delete"): "delete_dhcp_static_mapping",
    ("opnsense.dhcp.apply", "create"): "apply_dhcp_changes",
    # KEA DHCPv4 subnets (OPNsense 24.7+ replacement backend).
    # The OPNsense client uses ``set_kea_dhcpv4_subnet`` for update
    # (set verb on the controller side) and ``del_kea_dhcpv4_subnet``
    # for delete — map both into the same feature key so the UI is
    # consistent with the rest of the gateway pattern.
    ("opnsense.dhcp.kea_subnet", "create"): "add_kea_dhcpv4_subnet",
    ("opnsense.dhcp.kea_subnet", "update"): "set_kea_dhcpv4_subnet",
    ("opnsense.dhcp.kea_subnet", "delete"): "del_kea_dhcpv4_subnet",
    ("opnsense.dhcp.kea_apply", "create"): "apply_kea_changes",
}


class GatewayOpnsenseDhcpService(GatewayServiceBase):
    """Live reads + staged writes for OPNsense DHCP config."""

    SUPPORTED_CONTROLLER_TYPE = "opnsense"
    # A change the applier has no entry for is refused when staged, not left pending
    # for an apply that can only fail (lab sweep 2026-12-10).
    STAGED_WRITES = _APPLY

    # ── Live reads ───────────────────────────────────────────────────

    async def list_leases(self, controller_id: UUID, organization_id: UUID) -> dict[str, Any]:
        """OPNsense's own lease search: ISC's, or on a box without ISC DHCP (a
        stock 26.x) Dnsmasq's and Kea's rows, each with ``dhcp_server``."""
        ctrl = await self._resolve_controller_or_gateway(controller_id, organization_id)
        client = await self._get_client(ctrl)
        # close the httpx pool deterministically.
        try:
            leases = await client.get_dhcp_leases_any()
        finally:
            await client.close()
        return {
            "controller_id": controller_id,
            "items": search_rows(leases),
            "fetched_at": datetime.now(UTC),
        }

    async def list_static_mappings(
        self, controller_id: UUID, organization_id: UUID
    ) -> dict[str, Any]:
        """ISC's static maps, or on a stock 26.x the Dnsmasq hosts with a hardware
        address or client id and the Kea reservations, each with ``dhcp_server``."""
        ctrl = await self._resolve_controller_or_gateway(controller_id, organization_id)
        client = await self._get_client(ctrl)
        try:
            mappings = await client.get_dhcp_static_mappings_any()
        finally:
            await client.close()
        return {
            "controller_id": controller_id,
            "items": search_rows(mappings),
            "fetched_at": datetime.now(UTC),
        }

    # ── Apply path ───────────────────────────────────────────────────

    def build_applier(self, change: Any) -> Any:
        """Return an awaitable that pushes ``change`` to the controller.

        Every call passes ``force=True`` to the OPNsense client so it
        satisfies the client-layer read-only check — that gate is
        the bottom-of-stack safety; this applier is the top of the
        sanctioned write path.
        """

        async def _apply(c: Any) -> Any:
            ctrl = await self._resolve_controller_or_gateway(c.controller_id, c.organization_id)
            client = await self._get_client(ctrl)
            try:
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
                            f"OPNsense adapter has no method {method_name!r}; "
                            "missing implementation"
                        ),
                    )

                # Dispatch by feature/operation. Each call gets force=True
                # so the read-only gate lets the write through — the
                # operator already passed force=true at the apply
                # endpoint, which is the high-level dual-gate.
                if c.feature in (
                    "opnsense.dhcp.static_mapping",
                    "opnsense.dhcp.kea_subnet",
                ):
                    if c.operation == "create":
                        return await method(payload, force=True)
                    if c.operation == "update":
                        if not target_id:
                            raise HTTPException(
                                400,
                                detail=(f"update on {c.feature} requires target_id"),
                            )
                        # Defense-in-depth: re-validate at apply time
                        # so a manually-inserted DB row can't bypass.
                        validate_id(str(target_id), label="target_id")
                        return await method(target_id, payload, force=True)
                    if c.operation == "delete":
                        if not target_id:
                            raise HTTPException(
                                400,
                                detail=(f"delete on {c.feature} requires target_id"),
                            )
                        validate_id(str(target_id), label="target_id")
                        return await method(target_id, force=True)
                if c.feature in (
                    "opnsense.dhcp.apply",
                    "opnsense.dhcp.kea_apply",
                ):
                    # No payload, no target — just commit.
                    return await method(force=True)
                raise HTTPException(400, detail=f"unhandled feature={c.feature!r}")
            except NotInEffectError as exc:
                # No DHCP server would use the map: nothing was written, say why.
                raise HTTPException(409, detail=reply_text(str(exc))) from exc
            except StaticMapFieldError as exc:
                raise HTTPException(400, detail=reply_text(str(exc))) from exc
            except StaticMapNotFoundError as exc:
                raise HTTPException(404, detail=reply_text(str(exc))) from exc
            finally:
                # close the httpx pool deterministically.
                await client.close()

        return _apply
