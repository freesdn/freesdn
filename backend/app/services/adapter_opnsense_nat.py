# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Gateway OPNsense NAT service
========================================

Read-and-stage for OPNsense source NAT (outbound NAT) and destination
NAT (port forward) rules. Mirrors the shape of
``adapter_opnsense_firewall.py`` so the same Pending Changes UX works
for NAT. The contract:

- Reads run live against the controller.
- Writes are STAGED in ``core.adapter_pending_changes`` (the table is
  vendor-agnostic despite the historical name).
- Apply uses the existing dispatcher in ``gateway_vpn.apply_change``
  and the dual-gate (``ADAPTER_READ_ONLY=false`` AND ``force=true``).

Supported features::

    opnsense.nat.source_rule           create | update | delete
    opnsense.nat.source_apply          create  (commit staged source NAT)
    opnsense.nat.port_forward          create | update | delete
    opnsense.nat.port_forward_apply    create  (commit staged port forwards)

The applier passes ``force=True`` to the OPNsense client so the write
actually reaches the controller — every write outside the applier is
refused at the client layer by the ``ADAPTER_READ_ONLY`` gate.

A NAT load is the same ``filter reload`` as a rule load and can cut FreeSDN
off the same way: NAT writes note the configuration history entry from before
them and NAT loads go through the firewall service's guard
(``write_with_restore_point`` / ``OpnsenseLoadHistory``), sharing one history
with the rule and alias writes.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from fastapi import HTTPException

from app.adapters.opnsense.client import ConfigRestorePoint, SourceNatModeError
from app.adapters.validation import validate_id
from app.core.url_secrets import reply_text
from app.services.adapter_opnsense_firewall import (
    OpnsenseLoadHistory,
    search_rows,
    write_with_restore_point,
)

# (feature, operation) → bound client method name. The applier
# uses this to dispatch — same pattern Omada/firewall services use.
_APPLY: dict[tuple[str, str], str] = {
    # Source NAT (outbound NAT).
    ("opnsense.nat.source_rule", "create"): "add_source_nat_rule",
    ("opnsense.nat.source_rule", "update"): "update_source_nat_rule",
    ("opnsense.nat.source_rule", "delete"): "delete_source_nat_rule",
    ("opnsense.nat.source_apply", "create"): "apply_source_nat_changes",
    # Destination NAT (port forwards).
    ("opnsense.nat.port_forward", "create"): "add_port_forward_rule",
    ("opnsense.nat.port_forward", "update"): "update_port_forward_rule",
    ("opnsense.nat.port_forward", "delete"): "delete_port_forward_rule",
    ("opnsense.nat.port_forward_apply", "create"): "apply_port_forward_changes",
}

# Fields of OPNsense 26.7's source NAT and port forward (destination NAT) models,
# as the lab box's getRule answers them (cassettes write_source_nat_lifecycle and
# write_port_forward_lifecycle). The API ignores any other name without an error:
# a restriction sent under another name (``source_address``) would be lost and the
# rule would match every source. What the box fills in itself (sort order and
# priority group; a port forward's created, updated and associated rule) is left
# out. To be widened only from the box's model.
_SOURCE_NAT_FIELDS = frozenset(
    {
        "enabled",
        "sequence",
        "interface",
        "ipprotocol",
        "protocol",
        "source_net",
        "source_not",
        "source_port",
        "destination_net",
        "destination_not",
        "destination_port",
        "target",
        "target_port",
        "staticnatport",
        "nonat",
        "nosync",
        "log",
        "description",
        "categories",
        "tag",
        "tagged",
    }
)
_PORT_FORWARD_FIELDS = frozenset(
    {
        "disabled",
        "sequence",
        "interface",
        "ipprotocol",
        "protocol",
        "source",
        "destination",
        "target",
        "local-port",
        "natreflection",
        "nordr",
        "nosync",
        "pass",
        "poolopts",
        "log",
        "descr",
        "category",
        "categories",
        "tag",
        "tagged",
    }
)
# A port forward's ``source`` and ``destination`` are objects of their own.
_PORT_FORWARD_SIDE_FIELDS = frozenset({"address", "network", "not", "port"})
_NAT_FIELDS: dict[str, tuple[str, frozenset[str]]] = {
    "opnsense.nat.source_rule": ("source NAT rules", _SOURCE_NAT_FIELDS),
    "opnsense.nat.port_forward": ("port forwards", _PORT_FORWARD_FIELDS),
}


def refuse_unknown_nat_fields(feature: str, payload: dict[str, Any], *, staged: bool) -> None:
    """A source NAT rule or port forward carries only fields OPNsense's model has."""
    entry = _NAT_FIELDS.get(feature)
    if entry is None:
        return
    what, allowed = entry
    # ``confirmed`` is the staging layer's own flag, taken out before it is stored.
    unknown = sorted(set(payload) - allowed - {"confirmed"})
    if feature == "opnsense.nat.port_forward":
        for side in ("source", "destination"):
            value = payload.get(side)
            if isinstance(value, dict):
                extra = sorted(set(value) - _PORT_FORWARD_SIDE_FIELDS)
                unknown += [f"{side}.{name}" for name in extra]
    if not unknown:
        return
    outcome = "nothing was staged" if staged else "nothing was written"
    raise HTTPException(
        400, detail=f"OPNsense {what} have no field {', '.join(unknown)}; {outcome}"
    )


class GatewayOpnsenseNatService(OpnsenseLoadHistory):
    """Live reads + staged writes for OPNsense NAT config."""

    SUPPORTED_CONTROLLER_TYPE = "opnsense"
    # A change the applier has no entry for is refused when staged, not left pending
    # for an apply that can only fail (lab sweep 2026-12-10).
    STAGED_WRITES = _APPLY

    # ── Live reads ───────────────────────────────────────────────────

    async def list_source_rules(self, controller_id: UUID, organization_id: UUID) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(controller_id, organization_id)
        client = await self._get_client(ctrl)
        try:
            rules = await client.get_nat_rules()
        finally:
            await client.close()  # Item 14
        return {
            "controller_id": controller_id,
            "items": search_rows(rules),
            "fetched_at": datetime.now(UTC),
        }

    async def list_port_forwards(
        self, controller_id: UUID, organization_id: UUID
    ) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(controller_id, organization_id)
        client = await self._get_client(ctrl)
        try:
            rules = await client.get_port_forward_rules()
        finally:
            await client.close()  # Item 14
        return {
            "controller_id": controller_id,
            "items": search_rows(rules),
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
                    "opnsense.nat.source_rule",
                    "opnsense.nat.port_forward",
                ):
                    if c.operation == "create":
                        refuse_unknown_nat_fields(c.feature, payload, staged=False)
                        return await write_with_restore_point(
                            client, lambda: method(payload, force=True)
                        )
                    if c.operation == "update":
                        if not target_id:
                            raise HTTPException(
                                400,
                                detail=(f"update on {c.feature} requires target_id"),
                            )
                        # Defense-in-depth: re-validate at apply time.
                        validate_id(str(target_id), label="target_id")
                        refuse_unknown_nat_fields(c.feature, payload, staged=False)
                        return await write_with_restore_point(
                            client, lambda: method(target_id, payload, force=True)
                        )
                    if c.operation == "delete":
                        if not target_id:
                            raise HTTPException(
                                400,
                                detail=(f"delete on {c.feature} requires target_id"),
                            )
                        validate_id(str(target_id), label="target_id")
                        return await write_with_restore_point(
                            client, lambda: method(target_id, force=True)
                        )
                if c.feature in (
                    "opnsense.nat.source_apply",
                    "opnsense.nat.port_forward_apply",
                ):
                    # No payload, no target: load, with the way back.
                    async def _load(restore_to: ConfigRestorePoint | None) -> Any:
                        return await method(force=True, restore_to=restore_to)

                    return await self._guarded_load(c.controller_id, _load)
                raise HTTPException(400, detail=f"unhandled feature={c.feature!r}")
            except SourceNatModeError as exc:
                # Nothing was written: say why, not only the class name.
                raise HTTPException(409, detail=reply_text(str(exc))) from exc
            finally:
                await client.close()  # Item 14

        return _apply
