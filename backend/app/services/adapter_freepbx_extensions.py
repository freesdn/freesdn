# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — FreePBX extensions staging service
==============================================

Reads run live against the FreePBX REST API. Writes (extension CRUD)
flow through :class:`AdapterStagingService` and never touch the live
PBX until an operator explicitly applies them.

This service applies the staging pattern to VoIP config: writes
(extension CRUD, trunk CRUD, IVR)
get the same stage→apply gate that VLAN/firewall writes already have,
while operator-realtime actions (originate call, hangup, reboot phone)
stay on the direct-call + event-emit path.

The taxonomy:

    pbx.extension.create     stage_change → apply → adapter.create_extension
    pbx.extension.update     stage_change → apply → adapter.update_extension
    pbx.extension.delete     stage_change → apply → adapter.delete_extension

Reads call the adapter live (``list_extensions``, ``get_extension``)
and DO NOT go through staging — they're idempotent and don't change
device state. The CONTRACT §1 invariants (read live, write staged,
dual-gate apply) inherit from :class:`GatewayServiceBase` via the
``self.staging`` attribute.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select

from app.adapters.base import AdapterResult
from app.adapters.freepbx.rest_client import (
    EXT_SECRET_NOT_SETTABLE,
    EXTENSION_FIELD_NOT_CHANGEABLE,
    EXTENSION_OFF_REFUSED,
    FreePBXRestClient,
)
from app.core.url_secrets import reply_text
from app.services.adapter_freepbx_base import (
    FreePBXServiceBase,
    failed_change,
    told_when_lost,
    waits_for_a_reload,
)
from app.services.adapter_redaction import redact_list, redact_secrets

logger = logging.getLogger(__name__)

# (feature, operation) -> the FreePBX client method the applier calls. The
# operation is the feature's last part (the PBX page and API stage them so).
_APPLY: dict[tuple[str, str], str] = {
    ("pbx.extension.create", "create"): "create_extension",
    ("pbx.extension.update", "update"): "update_extension",
    ("pbx.extension.delete", "delete"): "delete_extension",
}


async def apply_and_keep(
    apply: Callable[..., Awaitable[Any]],
    service: FreePBXExtensionsService,
    change: Any,
    change_id: UUID,
    **how: Any,
) -> Any:
    """``apply`` (``AdapterStagingService.apply_change``) for an extension update, and what
    FreeSDN keeps of it: that the PBX waits for a reload, and the extension's new name and
    caller ID, which the next edit starts from.

    One operation: a stop of FreeSDN cuts off what comes after it, and the change then stayed
    out of use with nothing to show it (E587).
    """
    from app.modules.voip.service import VoIPService

    # Read now: a rollback in there expires the row.
    pbx_id, number, payload = change.controller_id, change.target_id, dict(change.payload or {})
    voip = VoIPService(service.db, organization_id=change.organization_id)
    kept: Awaitable[None] | None = None
    try:
        applied = await apply(change_id, **how)
        if applied.status == "applied":
            kept = voip.keep_applied_extension(pbx_id, str(number), payload)
        return applied
    except HTTPException:
        if service.waits_for_a_reload:
            kept = voip.set_needs_reload(pbx_id, True)
        raise
    finally:
        if kept is not None:
            try:
                await kept
            except Exception:  # noqa: BLE001 - the change is made, and recorded
                logger.warning("What PBX %s has now could not be noted", pbx_id, exc_info=True)


class FreePBXExtensionsService(FreePBXServiceBase):
    """Live reads + staged writes for FreePBX extension CRUD.

    Resolution of the PBX (``voip.pbx``), the controllers-FK auto-pair,
    and adapter construction are inherited from :class:`FreePBXServiceBase`.
    """

    #: Whether the update this service applied is on the PBX and not in use there yet.
    waits_for_a_reload = False

    # A change the applier has no entry for is refused when staged, not left pending
    # for an apply that can only fail (lab sweep 2026-12-10).
    STAGED_WRITES = _APPLY

    # ── Envelope helpers ────────────────────────────────────────────────

    @staticmethod
    def _envelope(
        controller_id: UUID,
        items: list[dict[str, Any]] | dict[str, Any],
    ) -> dict[str, Any]:
        """Wrap a list/detail result in the standard staging envelope."""
        return {
            "controller_id": controller_id,
            "items": items if isinstance(items, list) else [items],
            "fetched_at": datetime.now(UTC),
        }

    @staticmethod
    def _detail_envelope(
        controller_id: UUID,
        item: dict[str, Any],
    ) -> dict[str, Any]:
        return {
            "controller_id": controller_id,
            "item": item,
            "fetched_at": datetime.now(UTC),
        }

    # ── Live reads ──────────────────────────────────────────────────────

    async def list_extensions(self, controller_id: UUID, organization_id: UUID) -> dict[str, Any]:
        """Pull the current extension list from the PBX (live read).

        Bypasses staging entirely — reads are idempotent and don't
        change device state. The PBX REST API is hit directly.
        """
        ctrl = await self._get_controller(controller_id, organization_id)
        async with self._pbx_client(ctrl) as client:
            result = await client.list_extensions()
        if isinstance(result, AdapterResult):
            if not result.success:
                raise HTTPException(
                    502, detail=reply_text(result.error) or "list_extensions failed"
                )
            data = result.data or []
        else:
            data = result
        return self._envelope(
            controller_id,
            redact_list(data) if isinstance(data, list) else redact_secrets(data),
        )

    async def get_extension(
        self,
        controller_id: UUID,
        organization_id: UUID,
        ext_number: str,
    ) -> dict[str, Any]:
        """Read one extension's full config from the PBX."""
        from app.adapters.validation import validate_id

        validate_id(ext_number, label="ext_number")

        ctrl = await self._get_controller(controller_id, organization_id)
        async with self._pbx_client(ctrl) as client:
            data = self._one(await client.get_extension(ext_number), f"extension {ext_number!r}")
        return self._detail_envelope(controller_id, redact_secrets(data))

    # ── Stage writes (always safe — never touches the PBX) ──────────────

    async def stage_change(
        self,
        *,
        feature: str,
        operation: str,
        payload: dict[str, Any],
        controller_id: UUID,
        organization_id: UUID,
        target_id: str | None = None,
        notes: str | None = None,
        actor_id: UUID | None = None,
    ) -> Any:
        """Record an extension-CRUD intent. Never touches the PBX.

        ``feature`` must be one of:
            - ``pbx.extension.create``  (operation=``create``)
            - ``pbx.extension.update``  (operation=``update``, target_id=ext_number)
            - ``pbx.extension.delete``  (operation=``delete``, target_id=ext_number)
        """
        _ALLOWED_FEATURES = {feature for feature, _ in _APPLY}
        if feature not in _ALLOWED_FEATURES:
            raise HTTPException(
                400,
                detail=(
                    f"feature={feature!r} not handled by FreePBX extensions "
                    f"service; expected one of {sorted(_ALLOWED_FEATURES)}"
                ),
            )
        # FreePBX's API cannot set an extension's SIP secret (it makes its own):
        # refused before anything is recorded, not after a review at apply.
        if feature != "pbx.extension.delete" and any(
            isinstance(key, str) and key.lower() == "extpassword" for key in (payload or {})
        ):
            raise HTTPException(400, detail=EXT_SECRET_NOT_SETTABLE)
        self._refuse_switching_off(payload or {})
        if feature == "pbx.extension.update":
            if others := FreePBXRestClient.unchangeable_extension_fields(payload):
                refused = EXTENSION_FIELD_NOT_CHANGEABLE.format(fields=", ".join(others))
                raise HTTPException(400, detail=refused)
            payload = await self._with_cleared_caller_id(
                payload or {}, controller_id, organization_id, target_id
            )

        # ``_stage`` (FreePBXServiceBase) resolves + tenant-checks the PBX,
        # lazily auto-pairs the controllers row for the staging FK, then
        # records the pending change. It never touches the live PBX.
        return await self._stage(
            feature=feature,
            operation=operation,
            payload=payload,
            controller_id=controller_id,
            organization_id=organization_id,
            target_id=target_id,
            notes=notes,
            actor_id=actor_id,
        )

    @staticmethod
    def _refuse_switching_off(payload: dict[str, Any]) -> None:
        """FreePBX has no such switch: the field was left out and the change read applied,
        with the extension still in use. The extension routes refuse it too (E204)."""
        if payload.get("is_active") not in (None, True):
            raise HTTPException(400, detail=EXTENSION_OFF_REFUSED)

    async def _with_cleared_caller_id(
        self,
        payload: dict[str, Any],
        controller_id: UUID,
        organization_id: UUID,
        target_id: str | None,
    ) -> dict[str, Any]:
        """A blank outbound caller ID clears it only where FreeSDN shows one (E439).

        The page's form sends the field with every rename, blank for an extension whose
        caller ID FreeSDN has not read: that blank is left out, or the rename would wipe
        the one on the PBX. A caller ID the operator removed is recorded under FreePBX's
        own name, the only blank its client sends, so a rename staged before this fix
        clears nothing either.
        """
        blank = [k for k, v in payload.items() if str(k).lower() == "outboundcid" and v == ""]
        if not blank:
            return payload
        from app.modules.voip.models import Extension

        pbx = await self._load_pbx(controller_id, organization_id)
        shown = await self.db.scalar(
            select(Extension.settings).where(
                Extension.pbx_id == pbx.id,
                Extension.extension_number == str(target_id),
                Extension.deleted_at.is_(None),
            )
        )
        kept = {k: v for k, v in payload.items() if k not in blank}
        if (shown or {}).get("outboundcid"):
            kept["outboundCid"] = ""
        elif not kept:
            raise HTTPException(
                400,
                detail=(
                    "FreeSDN knows of no outbound caller ID to clear for this extension; "
                    "sync the PBX first. Nothing was staged."
                ),
            )
        return kept

    # ── Apply path (only fires under ADAPTER_READ_ONLY=false + force=true) ─

    def build_applier(self, change: Any) -> Any:
        """Return the awaitable that pushes ``change`` to the live PBX.

        Used only by :meth:`AdapterStagingService.apply_change` after
        the dual-gate check passes. Maps ``(feature, operation)`` to
        the right :class:`FreePBXAdapter` method.
        """

        async def _apply(c: Any) -> Any:
            payload = c.payload or {}
            target_id = c.target_id
            # Also for a change staged before these refusals.
            self._refuse_emergency_settings(payload)
            self._refuse_switching_off(payload)

            ctrl = await self._get_controller(c.controller_id, c.organization_id)
            async with self._pbx_client(ctrl) as client:
                feature = c.feature
                # ``force=True`` is correct here: this closure runs ONLY inside
                # AdapterStagingService.apply_change, which already enforced the
                # env half of the dual-gate (ADAPTER_READ_ONLY → 403 before any
                # applier runs). The adapter's own _check_write_allowed is the
                # defence-in-depth backstop.
                if feature == "pbx.extension.create":
                    ext_number = target_id or payload.get("extension") or payload.get("ext_number")
                    if not ext_number:
                        raise HTTPException(
                            400,
                            detail=("extension create needs target_id or payload.extension"),
                        )
                    result = await client.create_extension(ext_number, payload, force=True)
                elif feature == "pbx.extension.update":
                    if not target_id:
                        raise HTTPException(400, detail="extension update requires target_id")
                    result = await told_when_lost(
                        c.controller_id, client.update_extension(target_id, payload, force=True)
                    )
                    if isinstance(result, AdapterResult):
                        self.waits_for_a_reload = waits_for_a_reload(result)
                elif feature == "pbx.extension.delete":
                    if not target_id:
                        raise HTTPException(400, detail="extension delete requires target_id")
                    result = await client.delete_extension(target_id, force=True)
                else:
                    raise HTTPException(400, detail=f"no applier for feature={feature!r}")

            if isinstance(result, AdapterResult):
                if not result.success:
                    raise failed_change(result)
                return (
                    result.data
                    if result.data is not None
                    else {"ok": True, "message": result.message}
                )
            return result

        return _apply
