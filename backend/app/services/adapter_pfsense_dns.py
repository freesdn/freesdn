# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Gateway pfSense DNS service
=======================================

Read-and-stage for pfSense Unbound DNS host overrides. Mirrors
``adapter_opnsense_dns.py``: live reads, staged writes, shared apply
dispatcher.

- Reads run live against the controller.
- Writes are STAGED in ``core.adapter_pending_changes``.
- Apply uses the shared dispatcher in ``gateway_vpn.apply_change`` and
  the dual-gate (``ADAPTER_READ_ONLY=false`` AND ``force=true``).

Supported features::

    pfsense.dns.override   create | delete   (Unbound host A/AAAA override;
                                             delete: payload {"host": ...,
                                             "domain": ...})
    pfsense.dns.apply      create  (reconfigure Unbound)

REST API v2 ids are list positions that shift, so an override is deleted by
its host and domain, never by a number: see ``adapter_pfsense_keys``. The key
is checked when the delete is staged and again when it is applied.

The applier passes ``force=True`` to the pfSense client so the write
actually reaches the firewall — every write outside the applier is
refused at the client layer by the ``ADAPTER_READ_ONLY`` gate.

The pfSense client method names are ``add_dns_host_override`` /
``delete_dns_host_override`` even though the FreeSDN-side feature key
is the more generic ``pfsense.dns.override`` — the indirection lives in
the ``_APPLY`` map below.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from fastapi import HTTPException

from app.adapters.validation import validate_id
from app.services.adapter_pfsense_keys import host_override_key, host_override_label
from app.services.adapter_pfsense_opened import PfsenseStagedService

# Allowlist of keys accepted on a ``pfsense.dns.override`` create
# payload. Anything outside this set is rejected at the applier so a
# corrupt staging row cannot smuggle arbitrary JSON into the pfSense
# Unbound-host endpoint. Mirrors the OPNsense pattern of validating
# at the bottom of the staging stack rather than trusting upstream.
#
# Widened to cover the full set the pfSense Unbound host_override
# endpoint accepts: ``enable`` toggles the entry, ``apply_immediately``
# triggers an inline reload, and ``mx``/``mxprio`` set MX-record
# fields when the operator wants to override an MX in addition to
# A/AAAA. Without these, legitimate operator payloads were rejected
# at the applier with a confusing 400.
_DNS_OVERRIDE_KEYS: frozenset[str] = frozenset(
    {
        "host",
        "domain",
        "ip",
        "descr",
        "aliases",
        "enable",
        "apply_immediately",
        "mx",
        "mxprio",
    }
)

# (feature, operation) → bound client method name.
_APPLY: dict[tuple[str, str], str] = {
    ("pfsense.dns.override", "create"): "add_dns_host_override",
    ("pfsense.dns.override", "delete"): "delete_dns_host_override",
    ("pfsense.dns.apply", "create"): "apply_dns_changes",
}


class GatewayPfsenseDnsService(PfsenseStagedService):
    """Live reads + staged writes for pfSense Unbound DNS config."""

    SUPPORTED_CONTROLLER_TYPE = "pfsense"
    # A change the applier has no entry for is refused when staged, not left pending
    # for an apply that can only fail (lab sweep 2026-12-10).
    STAGED_WRITES = _APPLY
    NO_TARGET = frozenset({"pfsense.dns.override"})

    # ── Live reads ───────────────────────────────────────────────────

    async def list_overrides(self, controller_id: UUID, organization_id: UUID) -> dict[str, Any]:
        ctrl = await self._resolve_controller_or_gateway(controller_id, organization_id)
        client = await self._get_client(ctrl)
        overrides = await client.get_dns_host_overrides()
        return {
            "controller_id": controller_id,
            "items": overrides,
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
        """A host-override delete is stored as its stable key.

        A delete without host and domain (or with a numeric ``target_id``) is
        refused when it is staged, not when it is applied. The stored payload
        is exactly ``{"host", "domain"}``; ``target_id`` is the FQDN when it
        fits an id.
        """
        payload, target_id = super().prepare_staged_change(
            feature=feature, operation=operation, payload=payload, target_id=target_id
        )
        if feature == "pfsense.dns.override" and operation == "delete":
            host, domain = host_override_key(target_id, payload)
            label = host_override_label(host, domain)
            try:
                label = validate_id(label, label="target_id")
            except HTTPException:
                # A long FQDN does not fit an id; the payload is the key.
                return {"host": host, "domain": domain}, None
            return {"host": host, "domain": domain}, label
        return payload, target_id

    async def staged_object(
        self, client: Any, feature: str, operation: str, target_id: Any, payload: dict[str, Any]
    ) -> dict[str, Any]:
        host, domain = host_override_key(target_id, payload)
        return dict(await client.get_dns_host_override({"host": host, "domain": domain}))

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
            # ``apply`` is a one-shot commit — gate operation here so
            # accidental ``update``/``delete`` surfaces a 400 instead
            # of silently running as create.
            if c.feature == "pfsense.dns.apply" and c.operation != "create":
                raise HTTPException(
                    400,
                    detail=("pfsense.dns.apply only supports operation=create"),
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

            if c.feature == "pfsense.dns.override":
                if c.operation == "create":
                    # Reject any key outside the allowlist — pfSense
                    # Unbound expects exactly these fields, and an
                    # unexpected key in the staging payload is more
                    # likely an injection attempt than a legitimate
                    # vendor extension.
                    if not isinstance(payload, dict):
                        raise HTTPException(
                            400,
                            detail=("pfsense.dns.override create payload must be an object"),
                        )
                    extras = set(payload.keys()) - _DNS_OVERRIDE_KEYS
                    if extras:
                        raise HTTPException(
                            400,
                            detail=(
                                "pfsense.dns.override payload contains "
                                f"unsupported keys: {sorted(extras)!r} "
                                f"(allowed: {sorted(_DNS_OVERRIDE_KEYS)!r})"
                            ),
                        )
                    return await method(payload, force=True)
                if c.operation == "delete":
                    # Re-validated from the stored row. The client resolves
                    # the override's current position from host + domain
                    # right before it deletes.
                    host, domain = host_override_key(target_id, payload)
                    return await method({"host": host, "domain": domain}, force=True)
            if c.feature == "pfsense.dns.apply":
                # No payload, no target — just commit.
                return await method(force=True)
            raise HTTPException(400, detail=f"unhandled feature={c.feature!r}")

        return self.unless_changed(_apply)
