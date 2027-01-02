# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — FreePBX staged-write service base
===========================================

Bridges a ``voip.pbx`` row into the controller-centric staged-write
pipeline (:class:`AdapterStagingService`).

Why a bridge is needed
----------------------
The platform's staging pipeline is built around ``core.controllers``:
``GatewayServiceBase._get_controller`` queries that table and the
``adapter_pending_changes`` staging table FKs to ``core.controllers.id``.
A FreePBX PBX, however, lives in its own ``voip.pbx`` table (with
PBX-specific AMI/ARI/OAuth2 credential columns). The firewall module hit
the identical dual-table problem (``firewall.gateway_connections`` vs
``core.controllers``) and solved it with a Controller *facade* plus a
lazy *auto-pair* — this base mirrors that proven pattern for FreePBX.

Design
------
* **Reads / apply** build the live :class:`FreePBXAdapter` straight from
  the PBX row via the shared ``build_freepbx_adapter_from_pbx`` factory
  (so AMI/ARI/OAuth2 creds + the TLS-ack gate are honoured) — they never
  touch ``core.controllers``.
* **Staging** (``_stage``) lazily creates a ``core.controllers`` row with
  the SAME UUID as the PBX so the staging-table FK resolves. This happens
  ONLY when a write is actually staged — a plain read never creates a
  controller row.
* The live write itself is still gated twice: the staging
  ``apply_change`` dual-gate (``ADAPTER_READ_ONLY`` env + per-call
  ``force=True``) runs before any applier, and the adapter's own
  ``_check_write_allowed`` is the defence-in-depth backstop.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator, Awaitable
from typing import Any
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import and_, or_, select
from sqlalchemy.exc import IntegrityError

from app.adapters.apply_context import device_took_a_write
from app.adapters.base import AdapterResult
from app.adapters.exceptions import AdapterOutcomeUnknownError, AdapterPartlyDoneError
from app.adapters.freepbx.exceptions import (
    EXTENSION_NOT_CHANGED,
    EXTENSION_USER_LOST,
    EXTENSION_USER_NOT_READ,
    USER_LOST_MARK,
)
from app.adapters.freepbx.rest_client import EMERGENCY_REFUSED, names_emergency_setting
from app.core.site_access import assert_site_access_for_request
from app.core.tenancy import tenant_filter
from app.core.url_secrets import JudgedText, reply_text
from app.models.core import Controller, Site, User, UserRole
from app.services.adapter_base import GatewayServiceBase

logger = logging.getLogger(__name__)

_FREEPBX_CONTROLLER_TYPE = "freepbx"

#: ``FreePBXRefusedChangeError``'s codes as HTTP answers.
_REFUSED_CHANGE_CODES = {"INVALID_CONFIG": 422, "NOT_FOUND": 404, "CONFLICT": 409}

#: The changes the administrators are told about, each with the notification's title.
_ANNOUNCED = {
    EXTENSION_USER_LOST: "PBX {name} lost an extension",
    EXTENSION_USER_NOT_READ: "PBX {name} may have lost an extension",
}


def _reason(result: AdapterResult) -> str:
    """Why a change failed. What to set by hand comes first and whole; only the PBX's own
    words after it can be hidden (E587)."""
    data = result.data if isinstance(result.data, dict) else {}
    if by_hand := data.get("by_hand"):
        said = reply_text(str(data.get("failure") or ""))
        return JudgedText(f"{by_hand} {said}".strip())
    return reply_text(result.error) or ""


def failed_change(result: AdapterResult) -> HTTPException:
    """The answer for a change that failed, with its reason: its own code for one FreeSDN
    refused before it sent anything (E580, E587), else 502.

    After a write the PBX took, the staging service answers and records a general text
    unless the error itself comes from an unknown outcome: the reason names what to set by
    hand (E587). For an extension that is as it was it says all there is to say.
    """
    took = device_took_a_write()
    code = 502 if took else _REFUSED_CHANGE_CODES.get(result.error_code or "", 502)
    failed = HTTPException(code, detail=_reason(result) or "freepbx rejected the change")
    if took:
        known = result.error_code == EXTENSION_NOT_CHANGED
        cause = AdapterPartlyDoneError if known else AdapterOutcomeUnknownError
        failed.__cause__ = cause(str(failed.detail))
    return failed


def waits_for_a_reload(result: AdapterResult) -> bool:
    """Whether FreePBX may have a change that is not in use on Asterisk yet: also after one
    that failed once the PBX had taken a write (E587). Not when the extension is as it was, and
    not when its user is gone or may be: there is nothing to put in use then."""
    if result.success:
        return True
    return device_took_a_write() and result.error_code not in (EXTENSION_NOT_CHANGED, *_ANNOUNCED)


async def announce_lost_user(pbx_id: UUID, result: AdapterResult) -> None:
    """Tell the administrators when a PBX lost an extension's user, or may have (E587): whoever
    made the change reads it in the answer, and the extension does not work until it is mended.

    In a session of its own, as the caller's holds the change's record.
    """
    title = _ANNOUNCED.get(result.error_code or "")
    if title is None:
        return
    from app.db import async_session_factory
    from app.modules.voip.models import PBX
    from app.services.notification import (
        NotificationCategory,
        NotificationService,
        NotificationSeverity,
    )

    try:
        async with async_session_factory() as db:
            pbx = (
                await db.execute(
                    select(PBX.name, Site.organization_id)
                    .join(Site, PBX.site_id == Site.id)
                    .where(PBX.id == pbx_id)
                )
            ).one()
            admins = await db.scalars(
                select(User.id).where(
                    or_(
                        User.role == UserRole.SUPER_ADMIN.value,
                        and_(
                            User.role == UserRole.ORG_ADMIN.value,
                            tenant_filter(User, pbx),  # of the PBX's organization
                        ),
                    ),
                    User.is_active.is_(True),
                    User.deleted_at.is_(None),
                )
            )
            for user_id in admins.all():
                await NotificationService(db).create_in_app(
                    user_id=user_id,
                    title=title.format(name=pbx.name),
                    body=_reason(result),
                    category=NotificationCategory.SYSTEM,
                    severity=NotificationSeverity.CRITICAL,
                    action_url="/voip",
                    data={"kind": result.error_code, "pbx_id": str(pbx_id)},
                    commit=False,
                )
            await db.commit()
    except Exception:
        # The change's own record says it too, and must still be written.
        logger.exception("Could not announce a lost extension of PBX %s", pbx_id)


async def told_when_lost(pbx_id: UUID, change: Awaitable[Any]) -> Any:
    """The result of an extension's ``change``, the administrators told when the PBX lost its
    user; also when FreeSDN is stopped while the user is gone."""
    try:
        result = await change
    except asyncio.CancelledError as exc:
        if getattr(exc, USER_LOST_MARK, False):
            lost = AdapterResult.fail("FreeSDN was stopped", error_code=EXTENSION_USER_LOST)
            lost.data = {"by_hand": " ".join(getattr(exc, "__notes__", ()))}
            await announce_lost_user(pbx_id, lost)
        raise
    if isinstance(result, AdapterResult):
        await announce_lost_user(pbx_id, result)
    return result


class FreePBXServiceBase(GatewayServiceBase):
    """Shared plumbing for FreePBX live-read + staged-write services."""

    SUPPORTED_CONTROLLER_TYPE = _FREEPBX_CONTROLLER_TYPE

    @staticmethod
    def _one(result: Any, what: str) -> Any:
        """The row a detail read found: 404 only when the PBX has no such row.

        A read that failed (the PBX unreachable, a page that needs the web login) is a
        502 with the adapter's reason, as the list beside it answers; it used to be a
        404 "not found", and a missing extension or trunk answered 200 with no data.
        """
        if isinstance(result, AdapterResult):
            if not result.success:
                code = 404 if result.error_code == "NOT_FOUND" else 502
                raise HTTPException(
                    code, detail=reply_text(result.error) or f"{what} could not be read"
                )
            result = result.data
        if not result:
            raise HTTPException(404, detail=f"{what} not found")
        return result

    # ── PBX resolution (voip.pbx, tenant + site-grant scoped) ───────────

    async def _load_pbx(self, pbx_id: UUID, organization_id: UUID) -> Any:
        """Resolve a ``voip.pbx`` row scoped to the org and the caller's
        per-user site grant. Raises 404 if missing / not owned.

        Cached per-request on ``self._pbx_cache`` so a stage → apply chain
        (and any read in between) only hits the DB once.
        """
        if not hasattr(self, "_pbx_cache"):
            self._pbx_cache: dict[UUID, Any] = {}
        cached = self._pbx_cache.get(pbx_id)
        if cached is not None:
            return cached

        from app.modules.voip.models import PBX

        stmt = (
            select(PBX)
            .join(Site, PBX.site_id == Site.id)
            .where(
                PBX.id == pbx_id,
                PBX.deleted_at.is_(None),
                Site.organization_id == organization_id,
            )
        )
        pbx = (await self.db.execute(stmt)).scalar_one_or_none()
        if pbx is None:
            raise HTTPException(404, detail="PBX not found")
        # Per-user site grant chokepoint: a site-limited caller must hold a
        # grant for the PBX's site (no-op for super_admin / org_admin and in
        # system context). Mirrors GatewayServiceBase._resolve_*.
        assert_site_access_for_request(pbx.site_id, detail="PBX not found")
        self._pbx_cache[pbx_id] = pbx
        return pbx

    @staticmethod
    def _pbx_to_facade(pbx: Any) -> Controller:
        """A transient (never-persisted) Controller carrying the fields a
        FreePBX service reads. The live adapter is built from the PBX row
        itself (see :meth:`_get_client`), so the facade only needs an id +
        controller_type for the base-class type check.
        """
        facade = Controller(
            id=pbx.id,
            site_id=pbx.site_id,
            name=pbx.name,
            controller_type=_FREEPBX_CONTROLLER_TYPE,
            host=pbx.ip_address,
            port=pbx.api_port,
            use_ssl=True,
            verify_ssl=not bool(getattr(pbx, "tls_verify_disabled_acknowledged", False)),
            status="unknown",
            config={},
        )
        facade._is_pbx_facade = True  # type: ignore[attr-defined]
        return facade

    async def _get_controller(self, controller_id: UUID, organization_id: UUID) -> Controller:
        """Override: resolve from ``voip.pbx`` and return a transient
        Controller facade. Does NOT persist anything — reads are free of
        side effects. Persisting the paired controller happens lazily in
        :meth:`_stage`.
        """
        pbx = await self._load_pbx(controller_id, organization_id)
        return self._pbx_to_facade(pbx)

    async def _get_client(self, controller: Controller) -> Any:
        """Override: return the connected :class:`FreePBXAdapter` (NOT the
        inner REST client) built from the PBX row.

        FreePBX exposes its write helpers (create/update/delete extension,
        trunk, …) on the ADAPTER so they run the ``_check_write_allowed``
        gate, so services call ``client.create_extension(...)`` where
        ``client`` is the adapter. It is the caller's to close: ask through
        :meth:`_pbx_client`, which does.
        """
        if controller.controller_type != _FREEPBX_CONTROLLER_TYPE:
            raise HTTPException(
                400,
                detail=(
                    f"this PBX feature requires a {_FREEPBX_CONTROLLER_TYPE!r} "
                    f"controller; got {controller.controller_type!r}"
                ),
            )
        from app.modules.voip.adapter_factory import build_freepbx_adapter_from_pbx

        pbx = self._pbx_cache.get(controller.id) if hasattr(self, "_pbx_cache") else None
        if pbx is None:
            from app.modules.voip.models import PBX

            pbx = await self.db.get(PBX, controller.id)
            if pbx is None:
                raise HTTPException(404, detail="PBX not found")

        # SSRF defence (parity with GatewayServiceBase._get_client): the PBX
        # host is operator-supplied (PBXCreate/PBXUpdate.ip_address has no
        # field_validator), so refuse loopback / link-local / cloud-metadata
        # targets and pin the connection to the resolved IP literal so a DNS
        # rebind cannot re-point it at connect time. The factory reads
        # ``pbx.ip_address`` directly, so we substitute the pinned host for the
        # synchronous build only and restore it immediately (no ``await`` in
        # between → no flush window, the cached row is left untouched).
        addresses = await self.allowed_addresses(pbx.ip_address)
        from app.core.device_slot import pbx_slot_key
        from app.services.device_live_read import take_device_turn

        await take_device_turn(pbx_slot_key(pbx))
        effective_host = await self._pin_controller_host(controller, addresses)
        original_ip = pbx.ip_address
        if effective_host and effective_host != original_ip:
            pbx.ip_address = effective_host
            try:
                adapter = build_freepbx_adapter_from_pbx(pbx)
            finally:
                pbx.ip_address = original_ip
        else:
            adapter = build_freepbx_adapter_from_pbx(pbx)
        adapter.needs_ari = False  # none of these services controls calls
        if not getattr(adapter, "_connected", False):
            try:
                await adapter.connect()
            except Exception:
                raise HTTPException(
                    502,
                    detail="PBX is unreachable — verify host / credentials and try again",
                ) from None
        return adapter

    @contextlib.asynccontextmanager
    async def _pbx_client(self, controller: Controller) -> AsyncIterator[Any]:
        """The connected client of one request, closed when the request is done with it.

        It was handed to the adapter pool to close, which takes five per PBX: from the
        sixth request within five minutes on, nobody closed them, and each kept a manager
        (AMI) session that logs in again for as long as FreeSDN runs (E1496).
        """
        client = await self._get_client(controller)
        try:
            yield client
        finally:
            with contextlib.suppress(Exception):
                await client.disconnect()

    # ── Auto-pair: satisfy the staging-table controllers FK ─────────────

    async def _auto_pair_controller_for_pbx(self, pbx: Any) -> Controller:
        """Lazily create a ``core.controllers`` row whose id == the PBX id
        so ``adapter_pending_changes.controller_id`` (FK → controllers)
        resolves. Idempotent; mirrors the firewall-gateway auto-pair.

        Unlike a gateway's, this row carries no login (the PBX's own row
        does, and every PBX client is built from it), so it is created with
        ``sync_enabled=False``: the controller health check, discovery and
        sync skip it. Polled, it logged in to the PBX with no credentials
        every few minutes, marked the PBX unreachable and raised a
        controller-unreachable event (lab, 2026-12-08; migration 042 fixes
        the rows made before).

        A deleted pair is taken back into use, as a new one would be made: it has the
        PBX's id, so no second one can be, and after an operator deleted it on the
        controllers page every change of the PBX was refused as a race to retry (E539;
        E240 is the same for a gateway). ``pbx`` itself is never a deleted one
        (``_load_pbx``).
        """
        fields: dict[str, Any] = {
            "site_id": pbx.site_id,
            "name": pbx.name,
            "controller_type": _FREEPBX_CONTROLLER_TYPE,
            "host": pbx.ip_address,
            "port": pbx.api_port,
            "use_ssl": True,
            "verify_ssl": not bool(getattr(pbx, "tls_verify_disabled_acknowledged", False)),
            "status": "unknown",
            "sync_enabled": False,
            "config": {"paired_from": "voip.pbx"},
        }
        existing = await self.db.get(Controller, pbx.id)
        if existing is not None:
            if existing.deleted_at is not None:
                for key, value in fields.items():
                    setattr(existing, key, value)
                existing.deleted_at = None
                existing.is_active = True
                existing.last_error = None
                await self.db.flush()
            return existing

        ctrl = Controller(id=pbx.id, **fields)
        self.db.add(ctrl)
        try:
            await self.db.flush()
        except IntegrityError:
            # Concurrent first-stage on the same PBX: the loser re-reads
            # the row the winner persisted and proceeds.
            await self.db.rollback()
            winner = await self.db.get(Controller, pbx.id)
            if winner is not None and winner.deleted_at is None:
                return winner
            raise HTTPException(409, detail="PBX pair-up raced; retry")
        return ctrl

    # ── Stage helper (subclasses validate feature, then call this) ──────

    @staticmethod
    def _refuse_emergency_settings(payload: Any) -> None:
        """FreeSDN never touches emergency calling settings (project rule, E567). Refused
        when staged, and again at apply for a change staged before this refusal."""
        if names_emergency_setting(payload):
            raise HTTPException(422, detail=EMERGENCY_REFUSED)

    def prepare_staged_change(
        self,
        *,
        feature: str,
        operation: str,
        payload: dict[str, Any],
        target_id: str | None,
    ) -> tuple[dict[str, Any], str | None]:
        """Every staged PBX change passes here, whatever its feature."""
        self._refuse_emergency_settings(payload)
        return super().prepare_staged_change(
            feature=feature, operation=operation, payload=payload, target_id=target_id
        )

    async def _stage(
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
        """Record a write intent. NEVER touches the PBX.

        Resolves + tenant-checks the PBX, lazily auto-pairs the controllers
        row for the staging FK, then persists the pending change. The live
        write happens later via ``AdapterStagingService.apply_change`` under
        the dual-gate. A (feature, operation) pair the service's applier has no
        entry for is refused first, before the PBX is looked up.
        """
        payload, target_id = self.prepare_staged_change(
            feature=feature, operation=operation, payload=payload, target_id=target_id
        )
        pbx = await self._load_pbx(controller_id, organization_id)
        await self._auto_pair_controller_for_pbx(pbx)
        return await self.staging.stage_change(
            organization_id=organization_id,
            controller_id=pbx.id,
            feature=feature,
            operation=operation,
            payload=payload,
            target_id=target_id,
            notes=notes,
            actor_id=actor_id,
        )
