# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Controller CRUD Endpoints
=======================================

Full CRUD operations for controllers with:
- Permission-based access control
- Connection testing
- Sync management
"""

import asyncio
import copy
import logging
import time
from collections.abc import Awaitable
from datetime import UTC, datetime
from typing import Annotated, Any
from uuid import UUID

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)

from app.adapters.exceptions import (
    AdapterConnectionError,
    AdapterOutcomeUnknownError,
    CapabilityNotSupportedError,
)
from app.api.v1.endpoints.unifi_deps import UniFiSessionAtTurn
from app.core.url_secrets import exception_text, reply_text

logger = logging.getLogger(__name__)
from sqlalchemy import Select, func, literal, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.adapter_result import controller_unread
from app.core.controller_diagnostics import (
    CONNECTION_FAILED,
    CONNECTION_SUCCEEDED,
    NOTHING_CONTACTED,
    public_controller_error,
    public_controller_history,
)
from app.core.controller_reach import ControllerSaveBusyError, lock_wait_lost
from app.core.crypto import decrypt_credential, encrypt_credential, is_encrypted
from app.core.dependencies import (
    CurrentUser,
    changes_nothing,
    is_unscoped_superuser,
    removes_a_record,
    require_permissions,
    require_unsaved_probe,
)
from app.core.device_address import (
    Address,
    edited_address,
    in_the_vendors_cloud,
    reached_address,
    saved_address,
)
from app.core.device_slot import controller_slot_key
from app.core.login_backoff import login_limit_words_in, operator_login_test
from app.core.redaction import holds_redaction_mark, key_is_sensitive, redact_secrets
from app.core.site_access import (
    assert_can_access_site,
    assert_can_probe_unsaved,
    can_reach_site,
    site_scope_filter,
)
from app.core.tenancy import tenant_filter
from app.db import get_session
from app.models import Controller, ControllerStatus, Device, DeviceStatus, Organization, Site
from app.models.core import CONTROLLER_SECRET_CONFIG_KEYS, ControllerType
from app.models.devices import STATE_NOT_KNOWN
from app.schemas import (
    ControllerCreate,
    ControllerProbe,
    ControllerResponse,
    ControllerUpdate,
    ControllerWithStats,
    PaginatedResponse,
)
from app.schemas.core import _validate_site_mappings
from app.services.adapter_factory import choose_site
from app.services.audit import ResourceType, log_request_change
from app.services.connection_error_hint import connection_error_hint as _build_error_hint
from app.services.controller_records import delete_with_controller
from app.services.device_live_read import SITE_HEADER, take_device_turn
from app.services.device_writes import (
    adapter_kind,
    controller_action,
    limit_page_writes,
    within,
    write_controller_config,
)
from app.services.discovered_hosts import free_hosts_of
from app.services.public_host import (
    CONFIRM_PUBLIC_HOST,
    ask_about_a_public_host,
    look_up,
    tested_address,
)

router = APIRouter()


# =====================================================================
# Shared helpers
# =====================================================================


def _controller_device_filter(controller_id: UUID, current_user: CurrentUser) -> Any:
    """Shared predicate bounding a controller's devices to the caller's grant.

    ``Device.controller_id`` and ``Device.site_id`` are INDEPENDENT
    columns and a controller's ``site_mappings`` let one controller span devices
    in sibling sites of the same org. The controller access gate only validates
    the controller's PRIMARY ``site_id`` — it does NOT bound the device set. So
    every controller device aggregate must additionally scope by the caller's
    per-user site grant. ``site_scope_filter`` is ``true()`` (no-op) for
    super_admin / org_admin / grant-less users and ``Device.site_id IN(grants)``
    for a site-limited caller (never ``in_(None)``), so this is admin-safe.
    """
    from sqlalchemy import and_

    return and_(
        Device.controller_id == controller_id,
        Device.deleted_at.is_(None),
        site_scope_filter(current_user, Device.site_id),
    )


def _decrypt_if_needed(value: str | None) -> str:
    """Return plaintext value for encrypted controller secrets."""
    if not value:
        return ""
    if not is_encrypted(value):
        return value
    try:
        return decrypt_credential(value)
    except ValueError as exc:
        # Previously this silently returned the ciphertext, which then
        # became "the password" — yielding a confusing 401 from the
        # controller. Surface a clear error instead so the operator
        # knows the credential is corrupted (e.g. after a key rotation)
        # and needs to be re-entered.
        raise HTTPException(
            500,
            detail="controller credential could not be decrypted (key rotated?)",
        ) from exc


def _scope_freesdn_sites_list(current_user: CurrentUser, sites: list[Any]) -> list[Any]:
    """Filter a list of org Site rows down to the caller's granted sites.

    the controller site-mapping dropdown ("freesdn_sites")
    returned every site in the org. A site-limited user could thus enumerate
    sibling-site names/ids. No-op for super_admin / org_admin (not
    site-limited); site-limited users see only their granted sites.
    """
    if not getattr(current_user, "is_site_limited", False):
        return sites
    granted = current_user.accessible_site_ids or set()
    return [s for s in sites if s.id in granted]


def _scope_site_mappings(
    current_user: CurrentUser, mappings: dict[str, str] | None
) -> dict[str, str]:
    """Filter controller ``site_mappings`` down to grant-accessible targets.

    ``get_controller_remote_sites`` already grant-checks the parent
    controller and scopes the ``freesdn_sites`` dropdown, but returned the
    saved ``current_mappings`` UNCHANGED. Each mapping value is a FreeSDN site
    UUID — a sibling target site. A site-limited operator could therefore read
    the names/ids of sibling target sites via the READ path even though the
    WRITE path (PUT /site-mappings) already validates them. Drop any mapping
    whose target site is outside the caller's grant. No-op for non-site-limited
    (super_admin / org_admin) callers.
    """
    if not mappings:
        return mappings or {}
    if not getattr(current_user, "is_site_limited", False):
        return mappings
    granted = {str(sid) for sid in (current_user.accessible_site_ids or set())}
    return {k: v for k, v in mappings.items() if str(v) in granted}


def _shown_controller[ReplyT: ControllerResponse](
    reply: type[ReplyT], controller: Controller, current_user: CurrentUser
) -> ReplyT:
    """``controller`` as this person may see it: without the sites it maps to that they have no
    grant for, at the top and in ``config`` (E1427). Read from its attributes: from its
    columns, the connection mode was always "local" and the mappings empty (E1425)."""
    shown = reply.model_validate(controller, from_attributes=True)
    shown.site_mappings = _scope_site_mappings(current_user, shown.site_mappings)
    if isinstance(shown.config.get("site_mappings"), dict):
        shown.config = {
            **shown.config,
            "site_mappings": _scope_site_mappings(current_user, shown.config["site_mappings"]),
        }
    return shown


def _keep_unseen_mappings(
    current_user: CurrentUser, stored: dict[str, str] | None, saved: dict[str, str] | None
) -> dict[str, str]:
    """The mappings to store: what the caller saved, and the stored ones it is not shown.

    ``_scope_site_mappings`` hides the targets a site-limited caller has no grant for, and
    the save replaced the whole map: the hidden ones were erased, and those sites' devices
    went to the controller's own site at the next discovery (E418). A hidden one also
    stays where the caller maps the same upstream site."""
    shown = _scope_site_mappings(current_user, stored)
    hidden = {k: v for k, v in (stored or {}).items() if k not in shown}
    return {**(saved or {}), **hidden}


async def _assert_mapping_targets_accessible(
    session: AsyncSession,
    mappings: dict[str, str] | None,
    org_id: UUID,
    current_user: CurrentUser,
    own_site: UUID | None = None,
) -> None:
    """Validate that every site_mappings TARGET site is in-org AND granted.

    (site-grant)a controller's ``site_mappings`` bind upstream
    controller-side site IDs to FreeSDN site UUIDs. The parent controller's
    own site is grant-checked everywhere, but the *mapped target* sites are
    sibling sites that were only validated against ``organization_id`` (PUT
    /site-mappings) or not validated at all (POST / PATCH). A site-limited
    operator granted only the controller's site could therefore bind upstream
    sites to — and route synced inventory/config into — sibling sites they
    cannot otherwise access.

    Enforces, for each distinct target UUID:
    - it parses as a UUID and exists in ``org_id`` (else 400, mirrors the
      pre-existing PUT validation shape; ``hold_mapping_targets``), and
    - the caller's per-user grant allows it (``assert_can_access_site`` → 404,
      no existence oracle; no-op for super_admin / org_admin / grant-less).
    """
    targets = await hold_mapping_targets(session, mappings, org_id, own_site)

    # Per-user site grant: a site-limited caller may only map into sites they
    # can access. 404 (not 403) keeps the no-existence-oracle convention.
    for site_uuid in targets:
        assert_can_access_site(
            current_user,
            site_uuid,
            detail="FreeSdn site not found",
        )


async def hold_mapping_targets(
    session: AsyncSession,
    mappings: dict[str, str] | None,
    org_id: UUID | None,
    own_site: UUID | None = None,
) -> list[UUID]:
    """The sites ``mappings`` binds to, each checked to be one of ``org_id`` that is not
    deleted (else 400), and held until the save: a site is not deleted while it is being
    mapped to.

    ``own_site``: the site of a controller being added (404 when it is gone). All of them
    are held at once, in the order of their ids, as a change of a user's sites takes them
    (organizations.py), so that no two requests wait for each other. A request that locks
    a controller locks it before the sites."""
    parsed: dict[str, UUID] = {}
    invalid: list[str] = []
    for raw in set((mappings or {}).values()):
        try:
            parsed[raw] = UUID(str(raw))
        except (ValueError, AttributeError, TypeError):
            invalid.append(raw)
    if invalid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid FreeSdn site id(s): {', '.join(invalid)}",
        )
    wanted = [*parsed.values(), *([own_site] if own_site else [])]
    if not wanted:
        return []

    sites_result = await session.execute(
        select(Site.id)
        .where(
            Site.id.in_(wanted),
            Site.organization_id == org_id,
            Site.deleted_at.is_(None),
        )
        .order_by(Site.id)
        .with_for_update(read=True)
    )
    found_ids = set(sites_result.scalars().all())
    if own_site and own_site not in found_ids:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Site not found")
    missing = [raw for raw, sid in parsed.items() if sid not in found_ids]
    if missing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"FreeSdn site(s) not found: {', '.join(missing)}",
        )
    return list(parsed.values())


def _as_uuid(value: Any) -> UUID | None:
    """Best-effort UUID coercion; None for malformed values."""
    try:
        return UUID(str(value))
    except (ValueError, AttributeError, TypeError):
        return None


def _controller_adapter_kwargs(controller: Controller) -> dict[str, Any]:
    """The adapter's connection settings for a saved controller: port and TLS, the
    cloud OAuth fields, the Proxmox API token. One place, so a route cannot leave one
    out: remote-sites built its own without the token, and a token-only Proxmox
    controller answered 502 there."""
    kwargs: dict[str, Any] = {
        "port": controller.port,
        "use_ssl": controller.use_ssl,
        "verify_ssl": controller.verify_ssl,
        "mode": controller.connection_mode,
    }
    if controller.connection_mode == "cloud":
        kwargs.update(
            {
                "client_id": controller.client_id or "",
                "client_secret": _decrypt_if_needed(controller.client_secret),
                "omada_id": controller.omada_id or "",
                "cloud_region": controller.cloud_region or "",
            }
        )

    # Proxmox API token auth
    if controller.type.lower() == "proxmox":
        token_id = (controller.config or {}).get("token_id", "")
        if token_id:
            kwargs["token_id"] = token_id
            kwargs["token_secret"] = _decrypt_if_needed(
                (controller.config or {}).get("token_secret")
            )
        kwargs["realm"] = (controller.config or {}).get("realm", "pam")

    # TrueNAS needs nothing here: its secret, an API key or a login password, is the
    # password, and the adapter tells which it is.
    return kwargs


def _remote_sites_or_raise(remote_sites: Any, controller_type: str) -> Any:
    """A controller's own site list, or the right error. Only Omada lists sites;
    any other adapter answers the base stub's NOT_SUPPORTED result, which these
    routes used to return as ``remote_sites`` with a 200. The 501 says mapping is
    Omada's only: a UniFi console has sites, it is just not mapped (lab 2026-12-15)."""
    if isinstance(remote_sites, list):
        return remote_sites
    if getattr(remote_sites, "success", True) is False:
        if getattr(remote_sites, "error_code", None) in _UNSUPPORTED_ERROR_CODES:
            raise HTTPException(
                status_code=status.HTTP_501_NOT_IMPLEMENTED,
                detail=(
                    "Site mapping covers Omada controllers only; it does not apply to a "
                    f"{controller_type} controller."
                ),
            )
        from app.core.adapter_result import raise_for_adapter_result

        raise_for_adapter_result(remote_sites)
    data = getattr(remote_sites, "data", remote_sites)
    return data if isinstance(data, list) else []


def _refuse_pbx_pair(controller: Controller) -> None:
    """Refuse a live read or test of a PBX's pairing row: it holds no login.

    FreePBX is managed under VoIP; staging a PBX change makes a ``controllers`` row with
    the PBX's id only so the pending change has a controller (``paired_from:
    voip.pbx``), and every PBX client is built from the PBX's own row. These routes
    built an adapter from the pairing row, tried the PBX with an empty login and
    answered 502 "Authentication failed" after the attempt (lab sweep 2026-12-10).
    """
    if controller.is_pbx_pair:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"{controller.name!r} is a PBX: it is managed under VoIP, where its login "
                "is kept. This controller entry only ties its pending changes to it."
            ),
        )


async def _refuse_pair_of_a_live_parent(session: AsyncSession, controller: Controller) -> None:
    """Refuse to delete the controller entry of a gateway or PBX that is still there: every
    staged change of it needs this entry, and it goes when its parent is deleted (E488)."""
    from app.modules.firewall.models import GatewayConnection
    from app.modules.voip.models import PBX

    parents: tuple[tuple[Any, str, str], ...] = (
        (GatewayConnection, "gateway", "under Firewall"),
        (PBX, "PBX", "under VoIP"),
    )
    for parent, kind, place in parents:
        name = await session.scalar(
            select(parent.name).where(parent.id == controller.id, parent.deleted_at.is_(None))
        )
        if name is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"This controller entry belongs to {kind} {name} and goes with it: "
                    f"delete the {kind} {place} instead."
                ),
            )


async def _refuse_while_backups_are_on_it(session: AsyncSession, controller: Controller) -> None:
    """Refuse to delete a TrueNAS that a backup storage location uses (E1879): its backups
    could be neither restored nor deleted any more, and a schedule failed on every run."""
    from app.modules.backup.models import StorageLocation

    if controller.controller_type != "truenas":
        return
    rows = await session.execute(
        select(StorageLocation.name, StorageLocation.config, StorageLocation.organization_id)
        .where(StorageLocation.storage_type == "truenas")
        .order_by(StorageLocation.name)
    )
    owner = controller.site.organization_id if controller.site else None
    for name, config, organization_id in rows:
        try:
            on_it = UUID(str((config or {}).get("controller_id"))) == controller.id
        except ValueError:
            continue
        if on_it and organization_id == owner:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"The backup storage location {name} is on this TrueNAS. Without it the "
                    "backups there can be neither restored nor deleted. Delete the location "
                    "on the Backups page first."
                ),
            )


async def _get_controller_and_adapter(
    controller_id: UUID,
    session: AsyncSession,
    current_user: CurrentUser,
    *,
    at_write_turn: bool = False,
    one_site: bool = False,
) -> Any:
    """Load a controller, check access, and create an adapter for it.

    ``at_write_turn``: a write route's UniFi session is taken when the write's turn
    begins (``UniFiSessionAtTurn``), not here. ``one_site``: the route shows or changes a
    setting that each of an Omada controller's sites has for itself (``choose_site``)."""
    from app.adapters.registry import adapter_registry
    from app.services.adapter_base import GatewayServiceBase

    result = await session.execute(
        select(Controller)
        .options(selectinload(Controller.site))
        .where(Controller.id == controller_id, Controller.deleted_at.is_(None))
    )
    controller = result.scalar_one_or_none()
    if not controller:
        raise HTTPException(status_code=404, detail="Controller not found")

    if not is_unscoped_superuser(current_user):
        if (
            not controller.site
            or controller.site.organization_id != current_user.organization_id
            or not can_reach_site(current_user, controller.site_id)
        ):
            raise HTTPException(status_code=403, detail="Access denied to this controller")

    _refuse_pbx_pair(controller)

    # Belt-and-suspenders SSRF gate: reject controller hosts that
    # target the FreeSDN host's loopback or cloud metadata endpoints
    # (matches the central GatewayServiceBase enforcement).
    await GatewayServiceBase.allowed_addresses(controller.host)

    # UniFi: one shared session per console, taken after the device's turn below
    # (a UniFi OS console limits logins, and a login per route ran into that limit
    # as soon as a page loaded). It has no site to pin.
    unifi = controller.type.lower() == "unifi"
    adapter: Any = None
    if not unifi:
        adapter = adapter_registry.create_adapter(
            adapter_id=controller.type.lower(),
            host=controller.host,
            username=controller.username or "",
            password=_decrypt_if_needed(controller.password),
            **_controller_adapter_kwargs(controller),
        )

    # the Omada adapter defaults its active site to the FIRST
    # discovered upstream site (_ensure_site_id -> sites[0]). For a site-limited
    # caller a controller's site_mappings can expose UPSTREAM sites bound to
    # sibling FreeSDN sites they were NOT granted — even though they legitimately
    # reached the controller via its primary site. Pin the adapter to a single
    # grant-bounded upstream site, or REJECT when it cannot be proven scoped.
    # No-op for super_admin / org_admin / grant-less callers (whole-org access).
    if getattr(current_user, "is_site_limited", False) and hasattr(adapter, "set_active_site"):
        mappings = controller.site_mappings or {}
        granted = current_user.accessible_site_ids or set()
        reachable = [
            omada_sid
            for omada_sid, freesdn_uuid in mappings.items()
            if _as_uuid(freesdn_uuid) in granted
        ]
        if len(reachable) == 1:
            adapter.set_active_site(reachable[0])
        else:
            # exactly-one granted upstream site is the only case we can
            # pin. Zero reachable — including EMPTY site_mappings, where the Omada
            # adapter would otherwise default to the FIRST discovered upstream
            # site that cannot be proven to match this caller's grant — or more
            # than one (ambiguous) means the live aggregate cannot be confined to
            # a single granted site, so refuse it.
            raise HTTPException(
                status_code=403,
                detail=(
                    "This controller's live data cannot be confined to your "
                    "granted site; an operator must map the controller's sites"
                ),
            )
    # A page's live read waits briefly for the controller's turn, or is answered
    # with its last response (app/services/device_live_read.py). The callers
    # connect only after this returns.
    await take_device_turn(controller_slot_key(controller))
    if one_site and not unifi:
        await choose_site(session, adapter, controller)
    if unifi and at_write_turn:
        adapter = UniFiSessionAtTurn(controller)
    elif unifi:
        from app.api.v1.endpoints.unifi_deps import shared_unifi_adapter

        adapter = await shared_unifi_adapter(controller)
    return controller, adapter


def _name_site(response: Response, controller: Controller, adapter: Any) -> None:
    """Say in a header which of an Omada controller's sites a page shows: it is the first
    one when nobody named any (``choose_site``), and then no change is made there."""
    active_site = getattr(adapter, "get_active_site_id", None)
    if controller.type.lower() == "omada" and active_site and (site := active_site()):
        response.headers[SITE_HEADER] = str(site)


# Error codes an adapter uses to signal "this operation isn't supported by
# this vendor" (vs. a genuine communication failure). The BaseAdapter
# ``__getattr__`` stub returns ``AdapterResult.fail(error_code="NOT_SUPPORTED")``
# for any unimplemented ``get_*``/``update_*``/... method, so a missing
# adapter method surfaces here rather than as an AttributeError.
_UNSUPPORTED_ERROR_CODES = frozenset({"NOT_SUPPORTED", "NOT_IMPLEMENTED"})


# FSDN-AUDIT: these direct controller config-write endpoints push live state
# (RADIUS shared secrets, 802.1X, hotspot/captive-portal, site radio, vouchers,
# backups) on a non-staged path, so they don't get the staging service's
# durable AuditLogRecord. Emit a dedicated security-channel audit line on every
# such mutation so the write is attributable. The payload is NEVER logged
# verbatim (shared secrets must not land in logs) — only the actor, controller,
# and the operation name are recorded.
_config_write_audit_log = logging.getLogger("freesdn.security.controller_write")


def _audit_config_write(operation: str, controller_id: UUID, current_user: CurrentUser) -> None:
    """Record an attributable security-audit line for a live config write.

    Deliberately logs no request body / secret material — just who did what to
    which controller — so the trail is safe to retain.
    """
    _config_write_audit_log.warning(
        "CONTROLLER_CONFIG_WRITE op=%s controller=%s actor=%s",
        operation,
        controller_id,
        getattr(getattr(current_user, "user", None), "email", "?"),
    )


def _raise_for_adapter_result(result: Any, controller_type: str) -> None:
    """Raise the right HTTP error for a failed adapter result.

    NOT_SUPPORTED keeps the controller-typed 501 message; every other failure
    delegates to the central error_code->HTTP mapper so callers get finer,
    correct codes (404 not-found, 504 timeout, 429 rate-limit, 403 read-only/
    policy, 400 validation) instead of a flat 502.

    Does nothing when the result indicates success; callers extract the
    value as before.
    """
    if getattr(result, "success", True):
        return
    if getattr(result, "error_code", None) in _UNSUPPORTED_ERROR_CODES:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"Operation not supported by {controller_type} controller",
        )
    from app.core.adapter_result import raise_for_adapter_result

    raise_for_adapter_result(result)


def _refused(result: Any, controller: Controller) -> HTTPException:
    """What a failed result answers in a route that turns every other error into a 502.

    501 for what this type of controller, or its firmware, does not have, in the words of
    :func:`_raise_for_adapter_result` unless the adapter says it better; else 502 with the
    adapter's reason. A missing operation was a 502 with no reason, which a page reads as
    "controller unreachable" (E1702).
    """
    said = getattr(result, "message", None)
    if getattr(result, "error_code", None) in _UNSUPPORTED_ERROR_CODES:
        return HTTPException(
            status.HTTP_501_NOT_IMPLEMENTED,
            detail=reply_text(said) or f"Operation not supported by {controller.type} controller",
        )
    reason = said or getattr(result, "error", None) or "Adapter error"
    return HTTPException(502, detail=reply_text(reason))


def _write_answer(result: Any) -> dict[str, Any]:
    """What a write the controller accepted answers: its data, or a plain success.

    An ``AdapterResult`` (or a list) is not the JSON object these routes promise: the
    reply failed on it, so a write that was made answered 500 and a retry made it a
    second time (E397).
    """
    data = getattr(result, "data", result)
    return data if isinstance(data, dict) and data else {"success": True}


async def _batch_result(
    call: Awaitable[Any], device_macs: list[str], answer: dict[str, Any]
) -> Any:
    """One result for a batch the adapter answers with a result per device.

    Failed when no device took the command, so it is recorded and answered as the
    failure it is; else accepted, with each device's own outcome in ``results`` as the
    device batch of ``/devices/batch`` gives it. A list hid every refusal (E397).

    A device whose answer was lost may have taken it. The result is of unknown outcome
    then and goes on record so, and ``answer``, the reply, still names each device: told
    that none had taken it, whoever tried again restarted it twice.
    """
    from app.adapters.base import (
        NOT_SENT,
        OUTCOME_UNKNOWN,
        UNSETTLED_RESULT_CODES,
        AdapterPartsResult,
        AdapterResult,
    )

    def outcome(item: Any) -> str:
        """As ``/devices/batch`` says it: a failed one may have taken the command only when
        it is "unknown"."""
        if item.success is True:
            return "accepted"
        if item.error_code in UNSETTLED_RESULT_CODES:
            return "unknown"
        # A command that never left has the code of a connection that failed.
        never_left = item.error_code in (NOT_SENT, "CONNECTION_ERROR")
        return "not_attempted" if never_left else "rejected"

    answered = await call
    if not isinstance(answered, list):
        return answered
    results = [
        {
            "device_mac": mac,
            "success": item.success is True,
            "outcome": outcome(item),
            "message": reply_text(item.message or item.error or ""),
        }
        for mac, item in zip(device_macs, answered, strict=True)
    ]
    failed = [item for item in answered if item.success is not True]
    unknown = [
        mac
        for mac, item in zip(device_macs, answered, strict=True)
        if item.success is not True and item.error_code in UNSETTLED_RESULT_CODES
    ]
    if answered and len(failed) == len(answered) and not unknown:
        first = failed[0]
        reason = first.message or first.error or "Adapter error"
        return AdapterResult.fail(
            first.error or reason,
            error_code=first.error_code,
            message=f"No device took the command: {reason}",
        )
    answer |= {"success": not failed, "devices": len(device_macs), "results": results}
    took = f"{len(answered) - len(failed)} of {len(answered)} devices took the command"
    if unknown:
        return AdapterPartsResult(
            success=False,
            data=answer,
            error=f"{took}, and without a clear answer these may have: {', '.join(unknown)}",
            error_code=OUTCOME_UNKNOWN,
        )
    return AdapterResult.ok(answer, message=took)


# ===========================================
# List Controllers
# ===========================================


@router.get("/", response_model=PaginatedResponse[ControllerResponse])
async def list_controllers(
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    site_id: UUID | None = None,
    controller_type: str | None = None,
    status: str | None = None,
    is_active: bool | None = None,
    page: int = Query(1, ge=1),
    per_page: int = Query(25, ge=1, le=100),
) -> Any:
    """
    List controllers with filtering and pagination.

    Filters:
    - site_id: Filter by site
    - controller_type: Filter by type (omada, unifi, etc.)
    - status: Filter by connection status
    - is_active: Filter by active status
    """
    # ── Subqueries for device counts ──────────────────────────────────
    # per-controller device counts must be bounded by the caller's
    # site grant — a controller can carry devices in sibling sites. The filter
    # is true() (no-op) for admins, Device.site_id IN(grants) otherwise.
    _dev_scope = site_scope_filter(current_user, Device.site_id)
    device_total_sq = (
        select(
            Device.controller_id,
            func.count(Device.id).label("device_count"),
            func.count(Device.id)
            .filter(Device.status.in_(STATE_NOT_KNOWN))
            .label("unknown_device_count"),
        )
        .where(Device.deleted_at.is_(None), _dev_scope)
        .group_by(Device.controller_id)
        .subquery()
    )
    device_online_sq = (
        select(
            Device.controller_id,
            func.count(Device.id).label("online_device_count"),
        )
        .where(
            Device.deleted_at.is_(None),
            Device.status == DeviceStatus.ONLINE,
            _dev_scope,
        )
        .group_by(Device.controller_id)
        .subquery()
    )

    # Build base query with device counts
    query = (
        select(
            Controller,
            func.coalesce(device_total_sq.c.device_count, literal(0)).label("device_count"),
            func.coalesce(device_online_sq.c.online_device_count, literal(0)).label(
                "online_device_count"
            ),
            func.coalesce(device_total_sq.c.unknown_device_count, literal(0)).label(
                "unknown_device_count"
            ),
        )
        .outerjoin(device_total_sq, device_total_sq.c.controller_id == Controller.id)
        .outerjoin(device_online_sq, device_online_sq.c.controller_id == Controller.id)
        .where(Controller.deleted_at.is_(None))
    )

    # Apply tenant scoping (org via Site + per-user site grant) in one call.
    # tenant_filter emits `site_id IN (sites in org)` AND the site grant for
    # via-site Controller; equivalent to the prior Site-join + site_scope_filter.
    query = query.where(tenant_filter(Controller, current_user))

    # Apply filters
    if site_id:
        query = query.where(Controller.site_id == site_id)

    if controller_type:
        query = query.where(Controller.controller_type == controller_type)

    if status:
        query = query.where(Controller.status == status)

    if is_active is not None:
        query = query.where(Controller.is_active == is_active)

    # Get total count (from a stripped subquery without device columns)
    count_base = select(Controller.id).where(Controller.deleted_at.is_(None))
    count_base = count_base.where(tenant_filter(Controller, current_user))
    if site_id:
        count_base = count_base.where(Controller.site_id == site_id)
    if controller_type:
        count_base = count_base.where(Controller.controller_type == controller_type)
    if status:
        count_base = count_base.where(Controller.status == status)
    if is_active is not None:
        count_base = count_base.where(Controller.is_active == is_active)
    total = await session.scalar(select(func.count()).select_from(count_base.subquery())) or 0

    # Apply pagination
    query = query.offset((page - 1) * per_page).limit(per_page)
    query = query.order_by(Controller.name)

    rows = (await session.execute(query)).all()

    # Build response items with device counts attached
    items = []
    for controller, dev_count, online_count, unknown_count in rows:
        resp = _shown_controller(ControllerResponse, controller, current_user)
        resp.device_count = dev_count
        resp.online_device_count = online_count
        resp.unknown_device_count = unknown_count
        items.append(resp)

    return PaginatedResponse(
        items=items,
        total=total,
        page=page,
        per_page=per_page,
        pages=(total + per_page - 1) // per_page,
    )


# ===========================================
# Get Single Controller
# ===========================================


@router.get("/{controller_id}", response_model=ControllerWithStats)
async def get_controller(
    controller_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get a single controller by ID with stats."""
    result = await session.execute(
        select(Controller)
        .options(selectinload(Controller.site))
        .where(Controller.id == controller_id, Controller.deleted_at.is_(None))
    )
    controller = result.scalar_one_or_none()

    if not controller:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Controller not found",
        )

    # Check organization access
    if not is_unscoped_superuser(current_user):
        if (
            not controller.site
            or controller.site.organization_id != current_user.organization_id
            or not can_reach_site(current_user, controller.site_id)
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied to this controller",
            )

    # Compute device counts from the devices table (grant-scoped)
    _dev_filter = _controller_device_filter(controller_id, current_user)
    dev_count = await session.scalar(select(func.count(Device.id)).where(_dev_filter)) or 0
    online_count = (
        await session.scalar(
            select(func.count(Device.id)).where(
                _dev_filter,
                Device.status == DeviceStatus.ONLINE,
            )
        )
        or 0
    )
    unknown_count = (
        await session.scalar(
            select(func.count(Device.id)).where(_dev_filter, Device.status.in_(STATE_NOT_KNOWN))
        )
        or 0
    )

    shown = _shown_controller(ControllerWithStats, controller, current_user)
    shown.device_count = dev_count
    shown.online_device_count = online_count
    shown.unknown_device_count = unknown_count
    return shown


async def _record_controller_change(
    session: AsyncSession,
    request: Request | None,
    current_user: CurrentUser,
    controller: Controller,
    organization_id: UUID | None,
    action: str,
    changes: dict[str, Any] | None = None,
) -> None:
    """The audit row of an added, changed or deleted controller: its name and id and the
    names of what changed, never a login."""
    await log_request_change(
        session,
        request,
        actor=current_user,
        action=f"controller.{action}",
        resource_type=ResourceType.CONTROLLER,
        resource=controller,
        organization_id=organization_id,
        site_id=controller.site_id,
        changes=changes,
    )


# ===========================================
# Create Controller
# ===========================================


@router.post("/", response_model=ControllerResponse, status_code=status.HTTP_201_CREATED)
async def create_controller(
    controller_data: ControllerCreate,
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:create"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    background_tasks: BackgroundTasks = None,  # type: ignore[assignment]
    confirm_public_host: bool = Query(
        False,
        description=(
            "Acknowledge that this controller's host is a PUBLIC address and its "
            "stored credentials may be sent there (local-mode controllers)."
        ),
    ),
    request: Request = None,  # type: ignore[assignment]
) -> Any:
    """
    Create a new controller.

    The controller will be created with credentials stored securely.
    Initial connection test is performed automatically.
    """
    # Verify site exists and user has access
    site_result = await session.execute(
        select(Site).where(Site.id == controller_data.site_id, Site.deleted_at.is_(None))
    )
    site = site_result.scalar_one_or_none()

    if not site:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Site not found",
        )

    # Check organization access
    if not is_unscoped_superuser(current_user) and (
        site.organization_id != current_user.organization_id
        or not can_reach_site(current_user, site.id)  # site grant
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied to this site",
        )

    if controller_data.controller_type == ControllerType.GRANDSTREAM:
        raise HTTPException(422, detail=NOTHING_CONTACTED)

    # validate any site_mappings TARGET sites are in-org AND granted to
    # the caller, BEFORE persisting — otherwise a site-limited operator could
    # bind upstream sites to sibling sites they cannot access. Those sites and the
    # controller's own are held until the save: a site being deleted meanwhile would
    # keep the new controller (E488).
    await _assert_mapping_targets_accessible(
        session,
        controller_data.site_mappings,
        site.organization_id,
        current_user,
        own_site=site.id,
    )

    # SSRF protection: validate controller host
    from app.core.security_utils import validate_target_host

    try:
        # A host typed as an address ("https://10.0.0.5:8443") is taken apart (E553).
        address = saved_address(
            controller_data.controller_type,
            controller_data.host,
            controller_data.port,
            controller_data.use_ssl if "use_ssl" in controller_data.model_fields_set else None,
        )
        controller_data = controller_data.model_copy(
            update={k: v for k, v in address._asdict().items() if v is not None}
        )
        addresses = await look_up(controller_data.host)
        validate_target_host(controller_data.host, addresses=addresses)
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=reply_text(f"Invalid controller host: {exception_text(e)}"),
        )

    # One box, one spelling of its address (G10-19): a hostname and its address would
    # be two boxes to the device's turn and the tunnel hold.
    if (controller_data.connection_mode or "").lower() != "cloud":
        from app.services.same_box import refuse_another_spelling

        await refuse_another_spelling(
            session, controller_data.host, org_id=site.organization_id, addresses=addresses
        )

    # F1: a local-mode controller's stored credentials are replayed to its host on
    # every later test/sync/op. Allow a PUBLIC host (e.g. a remote-site controller
    # reachable over the internet) only with an explicit confirmation, and audit it.
    # Private/on-prem and cloud-mode controllers are unaffected (no friction).
    if not in_the_vendors_cloud(controller_data.controller_type, controller_data.connection_mode):
        ask_about_a_public_host(
            "controller",
            addresses,
            purpose=f"{controller_data.name!r} added",
            confirmed=confirm_public_host,
            current_user=current_user,
        )

    # Atomic tier-quota check (SELECT FOR UPDATE on org row, close TOCTOU).
    # Controllers are counted via Site join inside the service.
    from app.services.organization import OrganizationService

    org_svc = OrganizationService(session)
    await org_svc._check_quota(site.organization_id, "controllers")

    # Create controller
    controller = Controller(
        site_id=controller_data.site_id,
        name=controller_data.name,
        description=controller_data.description,
        controller_type=controller_data.controller_type,
        host=controller_data.host,
        port=controller_data.port,
        use_ssl=controller_data.use_ssl,
        verify_ssl=controller_data.verify_ssl,
        config=controller_data.config,
        sync_enabled=controller_data.sync_enabled,
        sync_interval_seconds=controller_data.sync_interval_seconds,
        status=ControllerStatus.UNKNOWN,
    )

    # Store credentials and mode-specific config in JSONB config column
    config = {**controller.config}
    config["connection_mode"] = controller_data.connection_mode or "local"

    # Store site mappings if provided
    if controller_data.site_mappings:
        config["site_mappings"] = controller_data.site_mappings

    if controller_data.connection_mode == "cloud":
        # Cloud mode: OAuth2 credentials
        config["client_id"] = controller_data.client_id
        config["client_secret"] = (
            encrypt_credential(controller_data.client_secret)
            if controller_data.client_secret
            else None
        )
        config["omada_id"] = controller_data.omada_id
        config["cloud_region"] = controller_data.cloud_region
    elif controller_data.controller_type == "proxmox":
        # Proxmox: API token auth OR username/password
        if controller_data.config.get("token_id"):
            config["token_id"] = controller_data.config["token_id"]
            config["token_secret"] = (
                encrypt_credential(controller_data.config["token_secret"])
                if controller_data.config.get("token_secret")
                else None
            )
        if controller_data.username:
            config["username"] = controller_data.username
            config["password"] = (
                encrypt_credential(controller_data.password) if controller_data.password else None
            )
        config["realm"] = controller_data.config.get("realm", "pam")
    else:
        # Local mode: username/password
        config["username"] = controller_data.username
        config["password"] = (
            encrypt_credential(controller_data.password) if controller_data.password else None
        )

    # Whatever else came in ``config`` is stored as it was sent: a login under another name, or
    # a token's secret without its id, would lie there unencrypted (E1426).
    plain = sorted(
        key
        for key, value in controller_data.config.items()
        if value and config.get(key) == value and key != "token_id" and key_is_sensitive(key)
    )
    if plain:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                f"config holds a login that FreeSDN would not use: {', '.join(plain)}. Send "
                "username and password beside config, or for Proxmox token_id with token_secret."
            ),
        )
    controller.config = config

    session.add(controller)
    await _record_controller_change(
        session, request, current_user, controller, site.organization_id, "create"
    )
    await session.commit()
    await session.refresh(controller)

    # Bind delayed work to the ownership scope that authorized creation.
    initial_site_id = controller_data.site_id
    initial_organization_id = site.organization_id

    # Schedule an initial connection test in the background so the create
    # response returns immediately while the controller is being probed.
    async def _initial_connection_test(controller_id: UUID) -> None:
        from app.adapters.registry import adapter_registry
        from app.db import async_session_factory

        def authority_query() -> Select[Controller]:
            return (
                select(Controller)
                .join(Site, Controller.site_id == Site.id)
                .join(Organization, Site.organization_id == Organization.id)
                .where(
                    Controller.id == controller_id,
                    Controller.site_id == initial_site_id,
                    Controller.deleted_at.is_(None),
                    Controller.is_active.is_(True),
                    Site.organization_id == initial_organization_id,
                    Site.deleted_at.is_(None),
                    Site.is_active.is_(True),
                    Organization.deleted_at.is_(None),
                    Organization.is_active.is_(True),
                )
            )

        def connection_snapshot(ctrl: Controller) -> tuple[Any, ...]:
            # Include the revision and outcome so a newer edit or connection
            # check wins even when it leaves connection settings unchanged.
            return (
                ctrl.controller_type,
                ctrl.host,
                ctrl.port,
                ctrl.use_ssl,
                ctrl.verify_ssl,
                copy.deepcopy(ctrl.config or {}),
                ctrl.updated_at,
                ctrl.status,
                ctrl.last_error,
            )

        async with async_session_factory() as bg_session:
            ctrl = (await bg_session.execute(authority_query())).scalar_one_or_none()
            if ctrl is None:
                return
            original = connection_snapshot(ctrl)

        # No database transaction or authority lock spans controller I/O.
        wait = 60.0
        mode = (ctrl.config or {}).get("connection_mode", "local")
        try:
            kwargs: dict[str, Any] = {
                "port": ctrl.port,
                "use_ssl": ctrl.use_ssl,
                "verify_ssl": ctrl.verify_ssl,
                "mode": mode,
            }
            if mode == "cloud":
                kwargs.update(
                    client_id=(ctrl.config or {}).get("client_id", ""),
                    client_secret=_decrypt_if_needed((ctrl.config or {}).get("client_secret")),
                    omada_id=(ctrl.config or {}).get("omada_id", ""),
                    cloud_region=(ctrl.config or {}).get("cloud_region", ""),
                )

            # Proxmox API token auth
            if ctrl.controller_type == "proxmox":
                token_id = (ctrl.config or {}).get("token_id", "")
                if token_id:
                    kwargs["token_id"] = token_id
                    kwargs["token_secret"] = _decrypt_if_needed(
                        (ctrl.config or {}).get("token_secret")
                    )
                kwargs["realm"] = (ctrl.config or {}).get("realm", "pam")

            adapter = adapter_registry.create_adapter(
                adapter_id=ctrl.controller_type.lower(),
                host=ctrl.host,
                username=_decrypt_if_needed((ctrl.config or {}).get("username")),
                password=_decrypt_if_needed((ctrl.config or {}).get("password")),
                **kwargs,
            )
            with operator_login_test():
                async with adapter:
                    test_result = await adapter.test_connection()

            success = bool(getattr(test_result, "success", False))
            outcome_status: ControllerStatus | None = (
                ControllerStatus.CONNECTED if success else ControllerStatus.DISCONNECTED
            )
            outcome_error = (
                None
                if success
                else public_controller_error(getattr(test_result, "error", None))
                or CONNECTION_FAILED
            )
        except Exception as exc:
            # None: no more logins for now, which says nothing about the connection (E1880).
            outcome_status = None if login_limit_words_in(exc) else ControllerStatus.ERROR
            outcome_error = _build_error_hint(exc, mode)
            success = False
            wait = getattr(exc, "retry_after", None) or 60  # what a UniFi console asked for
            logger.warning("Initial connection test failed for controller %s", controller_id)

        async with async_session_factory() as bg_session:
            # Re-read committed authority and hold it through the result commit: the
            # controller as its UPDATE takes it, then its site and organization, which are
            # only read. FOR UPDATE held up every row being added under them.
            current = await bg_session.scalar(
                authority_query().with_for_update(of=Controller, key_share=True)
            )
            if current is None or connection_snapshot(current) != original:
                return
            parents = authority_query().with_for_update(of=(Site, Organization), read=True)
            if await bg_session.scalar(parents) is None:
                return
            if outcome_status is not None:
                current.status = outcome_status
            current.last_error = outcome_error
            await bg_session.commit()

        logger.info(
            "Initial connection test for controller %s: %s",
            controller_id,
            "success" if success else outcome_error,
        )
        # Broker publication remains a separate operation after the DB commit.
        if success or outcome_status is None:
            from app.tasks.discovery import discover_devices_for_controller

            # Where it takes no more logins for now: once that wait is over.
            discover_devices_for_controller.apply_async(
                args=[str(controller_id)],
                countdown=3 if success else int(wait) + 30,
                queue="discovery",
            )

    if background_tasks is not None:
        background_tasks.add_task(_initial_connection_test, controller.id)
    else:
        # Fallback: run inline if BackgroundTasks not injected (e.g. tests).
        # add_done_callback so any uncaught exception in the connect-test
        # task surfaces in logs rather than being silently swallowed
        # (orphan-task hygiene).
        def _on_done(task: asyncio.Task[Any]) -> None:
            if task.cancelled():
                return
            exc = task.exception()
            if exc is not None:
                logger.warning(
                    "Initial connection test orphan task failed",
                )

        _t = asyncio.ensure_future(_initial_connection_test(controller.id))
        _t.add_done_callback(_on_done)

    return _shown_controller(ControllerResponse, controller, current_user)


# ===========================================
# Update Controller
# ===========================================

# Security gate S4: a stored secret goes only to the address it was given for. A site
# admin cannot read a controller's password, token secret or client secret, but could
# point the controller at a server of their own and have the next test or poll send it
# there. A change of host, port or scheme now needs the controller's secret again in
# the same request; any other stored secret is dropped.
_ENDPOINT_FIELDS = ("host", "port", "use_ssl")


def _same_host(new: Any, old: Any) -> bool:
    return str(new or "").strip().rstrip(".").lower() == str(old or "").strip().rstrip(".").lower()


def _endpoint(controller: Controller, updates: dict[str, Any]) -> Address:
    """Where the controller's requests go once ``updates`` are saved. A row stored as
    ``https://10.0.0.5`` and the same box saved again as ``10.0.0.5`` are one address."""
    host, port, use_ssl = (updates.get(f, getattr(controller, f)) for f in _ENDPOINT_FIELDS)
    try:
        return reached_address(controller.controller_type or "", host or "", port, use_ssl)
    except ValueError:  # an address no request can be sent to: compared as it is stored
        return Address(host or "", port, use_ssl)


def _endpoint_changed(controller: Controller, model_updates: dict[str, Any]) -> bool:
    """Whether this update sends the controller's requests anywhere new."""
    new, old = _endpoint(controller, model_updates), _endpoint(controller, {})
    return not _same_host(new.host, old.host) or new[1:] != old[1:]


def _secret_in_use(controller: Controller, config_updates: dict[str, Any]) -> str:
    """The config key of the secret this controller signs in with. Its name (a username,
    a client or token id) is not a secret and may stay as stored."""
    mode = config_updates.get("connection_mode") or controller.connection_mode
    if mode == "cloud":
        return "client_secret"
    # A token_id the request sends is the one the save stores, an empty one included
    # (a switch from the token to a password); only an absent one keeps the stored id.
    if "token_id" in config_updates:
        token_id = config_updates["token_id"]
    else:
        token_id = (controller.config or {}).get("token_id")
    if (controller.controller_type or "").lower() == "proxmox" and token_id:
        return "token_secret"
    return "password"


def _hold_secrets_to_their_address(
    controller: Controller, model_updates: dict[str, Any], config_updates: dict[str, Any]
) -> list[str]:
    """Refuse an update that moves the controller without its secret; return the other
    stored secrets the move drops."""
    if not _endpoint_changed(controller, model_updates):
        return []
    stored = controller.config or {}
    key = _secret_in_use(controller, config_updates)
    if stored.get(key) and not config_updates.get(key):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Changing this controller's address needs its {key} again in the same "
                "request; a stored secret is never sent to a new address."
            ),
        )
    return [s for s in CONTROLLER_SECRET_CONFIG_KEYS if stored.get(s) and not config_updates.get(s)]


@router.patch("/{controller_id}", response_model=ControllerResponse)
async def update_controller(
    controller_id: UUID,
    controller_data: ControllerUpdate,
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:update"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    confirm_public_host: bool = Query(
        False,
        description=(
            "Acknowledge that this controller's host is a PUBLIC address and its "
            "stored credentials may be sent there (local-mode controllers)."
        ),
    ),
    request: Request = None,  # type: ignore[assignment]
) -> Any:
    """Update an existing controller."""
    # The row is locked before anything is decided and stays locked until this save
    # commits: two saves read the same row and wrote their merged ``config`` back, so a
    # save that switched the mode could restore a password another save had just
    # dropped by moving the controller (S4). A save now waits for
    # one in progress and decides on what it saved.
    result = await session.execute(
        select(Controller)
        .options(selectinload(Controller.site))
        .where(Controller.id == controller_id, Controller.deleted_at.is_(None))
        .with_for_update(of=Controller, key_share=True)
        .execution_options(populate_existing=True)
    )
    controller = result.scalar_one_or_none()

    if not controller:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Controller not found",
        )

    # Check organization access
    if not is_unscoped_superuser(current_user):
        if (
            not controller.site
            or controller.site.organization_id != current_user.organization_id
            or not can_reach_site(current_user, controller.site_id)
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied to this controller",
            )

    # Update fields
    update_data = controller_data.model_dump(exclude_unset=True)

    # Separate cloud/config fields from direct model columns.
    # ``username`` and ``password`` live in JSONB ``config`` (local-mode
    # creds); previously they weren't in ``config_keys`` so PATCH
    # silently dropped them and credentials were immutable post-creation.
    config_keys = {
        "connection_mode",
        "client_id",
        "client_secret",
        "omada_id",
        "cloud_region",
        "site_mappings",
        "username",
        "password",
        "token_id",
        "token_secret",
    }
    config_updates = {k: v for k, v in update_data.items() if k in config_keys}
    model_updates = {k: v for k, v in update_data.items() if k not in config_keys}

    # if this PATCH sets site_mappings, validate every TARGET site is
    # in-org AND granted to the caller before it reaches the DB. The parent
    # controller's own site is already grant-checked above; mapped sibling
    # sites were previously merged in unchecked.
    if "site_mappings" in config_updates and controller.site is not None:
        await _assert_mapping_targets_accessible(
            session,
            config_updates["site_mappings"],
            controller.site.organization_id,
            current_user,
        )
    if "site_mappings" in config_updates:
        config_updates["site_mappings"] = _keep_unseen_mappings(
            current_user, controller.site_mappings, config_updates["site_mappings"]
        )

    # SECURITY: validate host against SSRF before updating
    addresses: list[str] | None = None
    if model_updates.keys() & set(_ENDPOINT_FIELDS):
        from app.core.security_utils import validate_target_host

        try:
            # Taken apart like a new controller's; what the request leaves out stays as
            # it is stored unless the address names it.
            address = edited_address(
                controller.controller_type or "",
                Address(controller.host or "", controller.port, controller.use_ssl),
                Address(
                    model_updates.get("host") or "",
                    model_updates.get("port"),
                    model_updates.get("use_ssl"),
                ),
                verified=bool(controller.verify_ssl),
            )
            model_updates.update(
                {k: v for k, v in address._asdict().items() if v is not None and v != ""}
            )
            if model_updates.get("host"):
                addresses = await look_up(model_updates["host"])
                validate_target_host(model_updates["host"], addresses=addresses)
        except ValueError as e:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=reply_text(f"Invalid host: {exception_text(e)}"),
            )

    # F1: pointing a local-mode controller at a PUBLIC address would silently send its
    # STORED credentials there. Require an explicit confirmation + audit it. Only a new
    # host or a change of mode re-points them: the edit form sends the unchanged host on
    # every save, and a rename of a controller on a public address asked for the
    # confirmation again. A save that only switches the mode is checked against the
    # stored host (S4 review, Medium: it skipped the check), and so is the first
    # secret of a controller that had none: a file import saves it without one, unasked.
    _new_mode = config_updates.get("connection_mode") or controller.connection_mode
    _new_host = model_updates.get("host") or controller.host
    _repointed = (
        bool(model_updates.get("host"))
        and not _same_host(model_updates["host"], _endpoint(controller, {}).host)
        and not _same_host(model_updates["host"], controller.host)
    ) or _new_mode != controller.connection_mode
    _stored = controller.config or {}
    _first_secret = any(config_updates.get(k) for k in CONTROLLER_SECRET_CONFIG_KEYS) and not any(
        _stored.get(k) for k in CONTROLLER_SECRET_CONFIG_KEYS
    )
    if addresses is None and (_repointed or _first_secret):
        addresses = await look_up(_new_host)
    if _repointed and (_new_mode or "").lower() != "cloud":
        # One box, one spelling of its address (G10-19).
        from app.services.same_box import refuse_another_spelling

        await refuse_another_spelling(
            session,
            _new_host,
            org_id=controller.site.organization_id if controller.site else None,
            saving=controller.id,
            addresses=addresses,
        )
    if (_repointed or _first_secret) and not in_the_vendors_cloud(
        controller.controller_type, _new_mode
    ):
        ask_about_a_public_host(
            "controller",
            addresses or [],
            purpose=f"{controller.id} changed",
            confirmed=confirm_public_host,
            current_user=current_user,
        )

    dropped = _hold_secrets_to_their_address(controller, model_updates, config_updates)

    # SECURITY: whitelist of safe model fields to prevent mass assignment
    # (blocks overwriting id, deleted_at, site_id, raw config, etc.)
    _SAFE_MODEL_FIELDS = {
        "name",
        "description",
        "host",
        "port",
        "use_ssl",
        "verify_ssl",
        "sync_enabled",
        "sync_interval_seconds",
        "is_active",
    }
    for field, value in model_updates.items():
        if field not in _SAFE_MODEL_FIELDS:
            continue
        setattr(controller, field, value)

    # Merge cloud + local-credential fields into config JSONB.
    # Sensitive values are re-encrypted on each write. Empty-string
    # ``password=""`` is treated as "no change requested" rather than
    # "clear the secret" so a UI form that defaults to "" doesn't wipe
    # the stored credential on every save.
    if config_updates:
        if "client_secret" in config_updates and config_updates["client_secret"]:
            config_updates["client_secret"] = encrypt_credential(config_updates["client_secret"])
        elif "client_secret" in config_updates and not config_updates["client_secret"]:
            config_updates.pop("client_secret")
        if "password" in config_updates and config_updates["password"]:
            config_updates["password"] = encrypt_credential(config_updates["password"])
        elif "password" in config_updates and not config_updates["password"]:
            config_updates.pop("password")
        if "token_secret" in config_updates and config_updates["token_secret"]:
            config_updates["token_secret"] = encrypt_credential(config_updates["token_secret"])
        elif "token_secret" in config_updates and not config_updates["token_secret"]:
            config_updates.pop("token_secret")
    if config_updates or dropped:
        merged = {**(controller.config or {}), **config_updates}
        # Secrets for the old address that this move did not replace (S4).
        for secret in dropped:
            merged[secret] = None
        controller.config = merged

    # What this save changed: a secret left empty was not one of them, a stored secret
    # the move dropped was.
    changed = {f for f in model_updates if f in _SAFE_MODEL_FIELDS} | {*config_updates, *dropped}
    await _record_controller_change(
        session,
        request,
        current_user,
        controller,
        controller.site.organization_id if controller.site else None,
        "update",
        {"changed": sorted(changed)},
    )
    await session.commit()
    await session.refresh(controller)

    # Pool eviction: any cached adapter for this controller may now be
    # pointing at stale host / port / credentials. Mark unhealthy so the
    # cleanup loop swaps in a fresh adapter on the next request. A request that
    # read the settings before this save is refused by the UniFi helper, which asks
    # the database (piece US).
    try:
        from app.adapters.pool import adapter_pool

        adapter_pool.invalidate_controller(str(controller_id))
    except Exception:
        pass

    return _shown_controller(ControllerResponse, controller, current_user)


# ===========================================
# Delete Controller
# ===========================================


@router.delete(
    "/{controller_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(removes_a_record)],
)
async def delete_controller(
    controller_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:delete"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    request: Request = None,  # type: ignore[assignment]
) -> None:
    """
    Soft-delete a controller.

    Associated devices will also be deleted.
    """
    result = await session.execute(
        select(Controller)
        .options(selectinload(Controller.site))
        .where(Controller.id == controller_id, Controller.deleted_at.is_(None))
    )
    controller = result.scalar_one_or_none()

    if not controller:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Controller not found",
        )

    # Check organization access
    if not is_unscoped_superuser(current_user):
        if (
            not controller.site
            or controller.site.organization_id != current_user.organization_id
            or not can_reach_site(current_user, controller.site_id)
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied to this controller",
            )
    await _refuse_pair_of_a_live_parent(session, controller)
    await _refuse_while_backups_are_on_it(session, controller)

    now = datetime.now(UTC)
    organization_id = controller.site.organization_id if controller.site else None
    for again in (True, False):
        try:
            # In a SAVEPOINT: a discovery that stores these devices takes them in another
            # order, and PostgreSQL ends one of the two (a deadlock).
            async with session.begin_nested():
                # Its own row before those of its devices, as the other jobs take them.
                await session.execute(
                    select(Controller.id)
                    .where(Controller.id == controller_id, Controller.deleted_at.is_(None))
                    .with_for_update(key_share=True)
                )
                # Soft-delete associated devices so they don't become orphans
                device_result = await session.execute(
                    select(Device).where(
                        Device.controller_id == controller_id,
                        Device.deleted_at.is_(None),
                    )
                )
                devices = device_result.scalars().all()
                await free_hosts_of(session, *[device.id for device in devices])
                for device in devices:
                    device.deleted_at = now
                # And the VLANs, SSIDs, port profiles and Proxmox nodes read from it
                # (E398, E399).
                await delete_with_controller(session, controller_id, now)

                # Soft delete the controller
                controller.deleted_at = now
            break
        except (DBAPIError, ControllerSaveBusyError) as exc:
            # On the controller's own row it comes as a refused save, with its cause.
            lost = exc if isinstance(exc, DBAPIError) else exc.__cause__
            if not isinstance(lost, DBAPIError) or not lock_wait_lost(lost):
                raise
            if not again:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="A discovery is storing the devices of this controller. "
                    "Nothing was deleted; try again in a minute.",
                ) from exc
            # The end of the SAVEPOINT expired it, and its audit row reads it.
            await session.refresh(controller)
    await _record_controller_change(
        session,
        request,
        current_user,
        controller,
        organization_id,
        "delete",
        {"devices_deleted": len(devices)},
    )
    await session.commit()

    # Pool eviction: mark every shared adapter for this controller as
    # unhealthy so the cleanup loop closes the underlying httpx client.
    # Prevents future requests from hitting a stale cached client that
    # points at a deleted-row's credentials.
    try:
        from app.adapters.pool import adapter_pool

        adapter_pool.invalidate_controller(str(controller_id))
    except Exception:
        pass

    return None


# ===========================================
# Controller Actions
# ===========================================


# Saves what it finds (the controller's status and last error), so a site it reaches needs a write grant, as any
# POST's does: not marked ``changes_nothing`` (S3 follow-up).
@router.post("/{controller_id}/test")
async def test_controller_connection(
    controller_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:update"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> dict[str, Any]:
    """
    Test the connection to a controller.

    Returns connection status and any error messages.
    """
    result = await session.execute(
        select(Controller)
        .options(selectinload(Controller.site))
        .where(Controller.id == controller_id, Controller.deleted_at.is_(None))
    )
    controller = result.scalar_one_or_none()

    if not controller:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Controller not found",
        )

    # Check organization access
    if not is_unscoped_superuser(current_user):
        if (
            not controller.site
            or controller.site.organization_id != current_user.organization_id
            or not can_reach_site(current_user, controller.site_id)
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied to this controller",
            )

    _refuse_pbx_pair(controller)

    from app.adapters.registry import adapter_registry

    kwargs: dict[str, Any] = {
        "port": controller.port,
        "use_ssl": controller.use_ssl,
        "verify_ssl": controller.verify_ssl,
        "mode": controller.connection_mode,
    }
    if controller.connection_mode == "cloud":
        kwargs.update(
            {
                "client_id": controller.client_id or "",
                "client_secret": _decrypt_if_needed(controller.client_secret),
                "omada_id": controller.omada_id or "",
                "cloud_region": controller.cloud_region or "",
            }
        )

    # Proxmox API token auth
    if controller.type.lower() == "proxmox":
        token_id = (controller.config or {}).get("token_id", "")
        if token_id:
            kwargs["token_id"] = token_id
            kwargs["token_secret"] = _decrypt_if_needed(
                (controller.config or {}).get("token_secret")
            )
        kwargs["realm"] = (controller.config or {}).get("realm", "pam")

    try:
        adapter = adapter_registry.create_adapter(
            adapter_id=controller.type.lower(),
            host=controller.host,
            username=controller.username or "",
            password=_decrypt_if_needed(controller.password),
            **kwargs,
        )
        t0 = time.monotonic()
        with operator_login_test():
            async with adapter:
                test_result = await adapter.test_connection()
        latency_ms = round((time.monotonic() - t0) * 1000)

        success = bool(getattr(test_result, "success", False))
        controller.status = ControllerStatus.CONNECTED if success else ControllerStatus.DISCONNECTED
        controller.last_error = (
            None
            if success
            else public_controller_error(getattr(test_result, "error", None)) or CONNECTION_FAILED
        )
        await session.commit()

        # Build details from adapter test result data
        result_data = getattr(test_result, "data", None) or {}
        details = {
            "latency_ms": latency_ms,
            "controller_version": result_data.get("controller_version")
            or result_data.get("version"),
            "controller_name": result_data.get("controller_name") or controller.name,
            "mode": result_data.get("mode") or controller.connection_mode,
        }

        return {
            "success": success,
            "message": CONNECTION_SUCCEEDED if success else CONNECTION_FAILED,
            "controller_id": str(controller_id),
            "status": controller.status,
            "error": None
            if success
            else public_controller_error(getattr(test_result, "error", None)) or CONNECTION_FAILED,
            "details": details,
        }
    except Exception as exc:
        # Provide actionable error hints
        error_hint = _build_error_hint(exc, controller.connection_mode)
        if not login_limit_words_in(exc):
            # Logins it does not take for now say nothing about the connection (E1880).
            controller.status = ControllerStatus.DISCONNECTED
            controller.last_error = reply_text(error_hint)
            await session.commit()

        return {
            "success": False,
            "message": "Connection test failed",
            "controller_id": str(controller_id),
            "status": controller.status,
            "error": reply_text(error_hint),
            "details": {
                "controller_name": controller.name,
                "mode": controller.connection_mode,
            },
        }


@router.post("/{controller_id}/sync")
async def sync_controller(
    controller_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:update"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    background_tasks: BackgroundTasks,
) -> dict[str, Any]:
    """
    Trigger a manual sync for a controller.

    This will fetch all devices and update the database.
    Tries Celery first; falls back to a FastAPI background task.
    """
    result = await session.execute(
        select(Controller)
        .options(selectinload(Controller.site))
        .where(Controller.id == controller_id, Controller.deleted_at.is_(None))
    )
    controller = result.scalar_one_or_none()

    if not controller:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Controller not found",
        )

    # Check organization access
    if not is_unscoped_superuser(current_user):
        if (
            not controller.site
            or controller.site.organization_id != current_user.organization_id
            or not can_reach_site(current_user, controller.site_id)
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied to this controller",
            )

    # "Sync started" was the answer, then the PBX was tried without a login and the entry
    # showed "Discovery failed" (E1422).
    _refuse_pbx_pair(controller)
    if controller.stands_for_phones:
        raise HTTPException(status.HTTP_409_CONFLICT, detail=NOTHING_CONTACTED)

    if not controller.is_active:
        # Its discovery refuses a disabled controller: "Sync started" was not true, and
        # the controller stayed on "syncing" (E416). An error, because the pages show one
        # and never looked at a ``success: false``.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This controller is disabled, so it was not synced. Enable it first.",
        )

    # Update status to syncing; a run that does nothing puts the present one back.
    status_before = str(getattr(controller.status, "value", controller.status) or "")
    controller.status = ControllerStatus.SYNCING
    await session.commit()

    # A module-owned controller type also needs its module's device sync
    # (app.tasks.discovery.MODULE_OWNED_CONTROLLER_MODULES).
    from app.tasks.discovery import MODULE_OWNED_CONTROLLER_MODULES

    owning_module = MODULE_OWNED_CONTROLLER_MODULES.get(
        str(getattr(controller.controller_type, "value", controller.controller_type)),
    )

    # Try Celery first, fall back to in-process background task
    task_id: str | None = None
    try:
        from app.tasks.discovery import discover_devices_for_controller

        result_obj = discover_devices_for_controller.delay(str(controller_id), status_before)
        task_id = result_obj.id
        # Materialize module-owned devices (e.g. Proxmox nodes) on demand.
        if owning_module:
            try:
                from app.tasks.sync import sync_module_incremental

                sync_module_incremental.delay(owning_module)
            except Exception:
                logger.debug("Could not enqueue module sync for %s", owning_module)
    except Exception:
        # Celery unavailable — run inline via FastAPI BackgroundTasks
        from app.tasks.discovery import _discover_devices_for_controller

        async def _run_discovery() -> None:
            await _discover_devices_for_controller(str(controller_id), status_before=status_before)
            if owning_module:
                from app.tasks.sync import _sync_module_incremental

                await _sync_module_incremental(owning_module)

        # Pass the coroutine FUNCTION (not a pre-created coroutine wrapped in
        # ensure_future): Starlette awaits an async background func directly on
        # the event loop after the response. The old
        # `add_task(asyncio.ensure_future, _run_discovery())` ran ensure_future
        # in a worker THREAD with no event loop → RuntimeError, so the fallback
        # discovery silently never ran.
        background_tasks.add_task(_run_discovery)

    return {
        "success": True,
        "message": "Sync started",
        "controller_id": str(controller_id),
        **({"task_id": task_id} if task_id else {}),
    }


# ===========================================
# Controller Stats
# ===========================================


@router.get("/{controller_id}/stats")
async def get_controller_stats(
    controller_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> dict[str, Any]:
    """Get detailed statistics for a controller."""
    result = await session.execute(
        select(Controller)
        .options(selectinload(Controller.site))
        .where(Controller.id == controller_id, Controller.deleted_at.is_(None))
    )
    controller = result.scalar_one_or_none()

    if not controller:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Controller not found",
        )

    # Check organization access
    if not is_unscoped_superuser(current_user):
        if (
            not controller.site
            or controller.site.organization_id != current_user.organization_id
            or not can_reach_site(current_user, controller.site_id)
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied to this controller",
            )

    # Compute real stats from the devices table (grant-scoped)
    _dev_filter = _controller_device_filter(controller_id, current_user)
    dev_count = await session.scalar(select(func.count(Device.id)).where(_dev_filter)) or 0
    online_count = (
        await session.scalar(
            select(func.count(Device.id)).where(
                _dev_filter,
                Device.status == DeviceStatus.ONLINE,
            )
        )
        or 0
    )
    unknown_count = (
        await session.scalar(
            select(func.count(Device.id)).where(_dev_filter, Device.status.in_(STATE_NOT_KNOWN))
        )
        or 0
    )
    return {
        "controller_id": str(controller_id),
        "device_count": dev_count,
        "online_device_count": online_count,
        "unknown_device_count": unknown_count,
        "offline_device_count": dev_count - online_count - unknown_count,
        "last_sync": controller.last_sync.isoformat() if controller.last_sync else None,
        "status": controller.status,
        "uptime_percent": 0.0,
    }


# ===========================================
# Controller Metadata (aggregated device data)
# ===========================================


@router.get("/{controller_id}/capabilities")
async def get_controller_capabilities(
    controller_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> dict[str, Any]:
    """Return the adapter manifest's advertised capabilities.

    Used by the frontend to hide tabs/buttons for features the
    backing adapter doesn't support. The shape is a flat list of
    capability codes plus the per-device-type breakdown so the UI
    can scope (e.g. show "WIDS/WIPS" only when the access_point
    device type advertises ``wifi.wids_wips``).
    """
    from app.adapters.registry import get_adapter_registry

    result = await session.execute(
        select(Controller)
        .options(selectinload(Controller.site))
        .where(Controller.id == controller_id, Controller.deleted_at.is_(None))
    )
    controller = result.scalar_one_or_none()
    if not controller:
        raise HTTPException(status_code=404, detail="Controller not found")
    if not is_unscoped_superuser(current_user) and (
        not controller.site
        or controller.site.organization_id != current_user.organization_id
        or not can_reach_site(current_user, controller.site_id)
    ):
        raise HTTPException(status_code=403, detail="Access denied")

    registry = get_adapter_registry()
    if not registry.has_adapter(controller.controller_type):
        return {
            "controller_id": controller_id,
            "adapter_id": controller.controller_type,
            "capabilities": [],
            "by_device_type": {},
        }
    manifest = registry.get_manifest(controller.controller_type)

    # Flatten all caps into a single set so the UI can do
    # ``capabilities.includes("wifi.wids_wips")`` without descending
    # device types.
    flat: set[str] = set()
    by_device_type: dict[str, list[str]] = {}
    for dtype, dtcap in (manifest.device_types or {}).items():
        codes = [str(c) for c in (dtcap.capabilities or [])]
        by_device_type[dtype] = codes
        flat.update(codes)

    return {
        "controller_id": controller_id,
        "adapter_id": manifest.id,
        "adapter_name": manifest.name,
        "vendor": manifest.vendor,
        "version": manifest.version,
        "supported_versions": list(manifest.supported_versions or []),
        "capabilities": sorted(flat),
        "by_device_type": by_device_type,
        "auth_methods": list(manifest.auth_methods or []),
        "supports_bulk_operations": bool(manifest.supports_bulk_operations),
    }


def _uptime_seconds(*readings: Any) -> int | None:
    """The first of ``readings`` that is a number, in whole seconds. TrueNAS, Omada and
    RouterOS also give their uptime as a text of their own ("15 days, 9:39:29"), and the
    page counts days and hours out of this field (E867)."""
    for value in readings:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return int(value)
    return None


@router.get("/{controller_id}/metadata")
async def get_controller_metadata(
    controller_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> dict[str, Any]:
    """
    Get enriched controller metadata: device breakdown, PoE budget,
    firmware status, controller health, client count, quick device list.
    """
    from app.models.devices import DeviceClient, DeviceType

    result = await session.execute(
        select(Controller)
        .options(selectinload(Controller.site))
        .where(Controller.id == controller_id, Controller.deleted_at.is_(None))
    )
    controller = result.scalar_one_or_none()

    if not controller:
        raise HTTPException(status_code=404, detail="Controller not found")

    if not is_unscoped_superuser(current_user):
        if (
            not controller.site
            or controller.site.organization_id != current_user.organization_id
            or not can_reach_site(current_user, controller.site_id)
        ):
            raise HTTPException(status_code=403, detail="Access denied")

    # Device counts by type (grant-scoped — bounds the whole metadata
    # aggregate, since type_counts / client_count / PoE / firmware / quick-list
    # all derive from this device set).
    devices_result = await session.execute(
        select(Device).where(_controller_device_filter(controller_id, current_user))
    )
    devices = devices_result.scalars().all()

    total = len(devices)
    online = sum(1 for d in devices if d.status == DeviceStatus.ONLINE)
    type_counts: dict[str, int] = {}
    for d in devices:
        dt = d.device_type or "unknown"
        type_counts[dt] = type_counts.get(dt, 0) + 1

    # Client count (via DeviceClient records, fallback to device_metadata)
    device_ids = [d.id for d in devices]
    known, connected = 0, 0
    if device_ids:
        known, connected = (
            await session.execute(
                select(
                    func.count(DeviceClient.id),
                    func.count(DeviceClient.id).filter(DeviceClient.is_online.is_(True)),
                ).where(DeviceClient.device_id.in_(device_ids))
            )
        ).one()
    # Fallback: sum client_count from device_metadata (set by Omada clientNum)
    counts = [(d.device_metadata or {}).get("client_count") for d in devices]
    told = [count for count in counts if count is not None]
    # None: neither says anything of clients. That was "0 clients" (E861).
    client_count = connected or (sum(told) if told or known else None)

    # PoE budget aggregate from device_metadata. A total is one only when each switch with a
    # budget says its part: None otherwise, not 0 W (E861).
    budgets: list[float] = []
    consumed: list[float] = []
    for d in devices:
        meta = d.device_metadata or {}
        budget = meta.get("poe_budget_watts") or meta.get("poeTotalPower")
        if budget:
            budgets.append(float(budget))
            draws = (
                meta.get(k) for k in ("poe_consumed_watts", "poeConsumedPower", "poeConsumption")
            )
            if (draw := next((w for w in draws if w is not None), None)) is not None:
                consumed.append(float(draw))
    poe_budget = round(sum(budgets), 1) if budgets else None
    poe_consumed = round(sum(consumed), 1) if budgets and len(consumed) == len(budgets) else None

    # Firmware status
    fw_up_to_date = 0
    fw_needs_upgrade = 0
    fw_devices = []
    for d in devices:
        meta = d.device_metadata or {}
        fw = meta.get("firmware", {})
        # Adapters that populate device_metadata["firmware"] (Omada, UniFi)
        # take the branch below. Module-synced devices (Proxmox nodes, the
        # TrueNAS appliance) only ever get the Device.firmware_version COLUMN,
        # so without this fallback their Firmware tab reported "no data" for a
        # version FreeSDN had already collected and stored.
        if not fw and d.firmware_version:
            fw = {"current_version": d.firmware_version}
        if fw:
            # None: nobody said whether there is an update. That is neither count: such a
            # device was shown as up to date (E491).
            needs = fw.get("needs_upgrade")
            if needs:
                fw_needs_upgrade += 1
            elif needs is not None:
                fw_up_to_date += 1
            fw_devices.append(
                {
                    "mac": d.mac_address,
                    "name": d.name,
                    "current": fw.get("current_version") or meta.get("firmware_version"),
                    "latest": fw.get("latest_version"),
                    "needs_upgrade": needs,
                }
            )

    # Quick device list (max 50)
    device_list = []
    for d in devices[:50]:
        meta = d.device_metadata or {}
        device_list.append(
            {
                "id": str(d.id),
                "name": d.name,
                "type": d.device_type,
                "status": d.status,
                "mac": d.mac_address,
                "ip": d.ip_address,
                "model": d.model,
                # The column is the source the module sync fills; the metadata
                # blob is the controller-specific one. Prefer whichever exists.
                "firmware_version": meta.get("firmware_version") or d.firmware_version,
                "cpu_usage": meta.get("cpu_usage"),
                "memory_usage": meta.get("memory_usage"),
                "uptime": _uptime_seconds(
                    meta.get("uptime"), d.uptime_seconds, meta.get("uptime_seconds")
                ),
                "poe_budget_watts": meta.get("poe_budget_watts") or meta.get("poeTotalPower"),
                "poe_consumed_watts": meta.get("poe_consumed_watts")
                or meta.get("poeConsumedPower"),
                "radios": meta.get("radios"),
                "clients": meta.get("clients"),
            }
        )

    config = controller.config or {}
    runtime = dict(config.get("runtime_status") or {})
    if "uptime" in runtime and (uptime := _uptime_seconds(runtime.pop("uptime"))) is not None:
        runtime["uptime"] = uptime

    return {
        "controller_id": str(controller_id),
        "controller_name": controller.name,
        "controller_type": controller.controller_type,
        "status": controller.status,
        "runtime_status": runtime,
        "device_counts": {
            "total": total,
            "online": online,
            "offline": total - online,
            "switches": type_counts.get(DeviceType.SWITCH, 0),
            "access_points": type_counts.get(DeviceType.ACCESS_POINT, 0),
            "gateways": type_counts.get(DeviceType.GATEWAY, 0)
            + type_counts.get(DeviceType.ROUTER, 0),
        },
        "client_count": client_count,
        "poe_budget": {
            "total_budget_watts": poe_budget,
            "total_consumed_watts": poe_consumed,
            "total_remaining_watts": None
            if poe_budget is None or poe_consumed is None
            else round(poe_budget - poe_consumed, 1),
            "switches_with_poe": len(budgets),
        },
        "firmware": {
            "total_devices": len(fw_devices),
            "up_to_date": fw_up_to_date,
            "needs_upgrade": fw_needs_upgrade,
            "devices": fw_devices,
        },
        "sync": {
            "last_sync": controller.last_sync.isoformat() if controller.last_sync else None,
            "last_sync_duration_seconds": config.get("last_sync_duration_seconds"),
            "last_error": public_controller_error(controller.last_error),
            "error_history": public_controller_history(config.get("error_history", [])),
        },
        # a site-limited caller must not see the full
        # {upstream_site: sibling_freesdn_uuid} map (it leaks sibling target site
        # UUIDs). Scope it the same way the remote-sites path does.
        "site_mappings": _scope_site_mappings(current_user, config.get("site_mappings", {})),
        "devices": device_list,
    }


# ===========================================
# Remote Sites (live fetch from controller)
# ===========================================


@router.get("/{controller_id}/remote-sites")
async def get_controller_remote_sites(
    controller_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> dict[str, Any]:
    """
    Fetch sites directly from the remote controller.

    Connects to the controller and returns its site list so the user
    can map them to FreeSdn sites.  Also returns any existing mappings.
    """
    result = await session.execute(
        select(Controller)
        .options(selectinload(Controller.site))
        .where(Controller.id == controller_id, Controller.deleted_at.is_(None))
    )
    controller = result.scalar_one_or_none()

    if not controller:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Controller not found",
        )

    # Check organization access
    if not is_unscoped_superuser(current_user):
        if (
            not controller.site
            or controller.site.organization_id != current_user.organization_id
            or not can_reach_site(current_user, controller.site_id)
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied to this controller",
            )

    from app.adapters.registry import adapter_registry
    from app.services.adapter_base import GatewayServiceBase

    _refuse_pbx_pair(controller)

    # The same host gate and connection settings as every other live read of a
    # saved controller (this route used to build its own, without the Proxmox
    # API token).
    await GatewayServiceBase.allowed_addresses(controller.host)
    kwargs = _controller_adapter_kwargs(controller)

    await take_device_turn(controller_slot_key(controller))
    try:
        adapter: Any
        if controller.type.lower() == "unifi":
            # The console's one shared session (see _get_controller_and_adapter).
            from app.api.v1.endpoints.unifi_deps import shared_unifi_adapter

            adapter = await shared_unifi_adapter(controller)
        else:
            adapter = adapter_registry.create_adapter(
                adapter_id=controller.type.lower(),
                host=controller.host,
                username=controller.username or "",
                password=_decrypt_if_needed(controller.password),
                **kwargs,
            )
        async with adapter:
            remote_sites = await adapter.get_sites()
    except Exception as e:
        # Don't leak raw controller-side exception text (httpx/asyncpg/adapter
        # layers embed full controller URLs + auth fragments) into the API
        # response or logs. Keep an actionable hint based on known types.
        logger.error("Controller site discovery failed (controller_id=%s)", controller_id)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=(
                reply_text(
                    f"Failed to fetch sites from controller '{controller.name}'. "
                    f"{_build_error_hint(e, controller.connection_mode)}"
                )
            ),
        )

    remote_sites = _remote_sites_or_raise(remote_sites, controller.type)

    # Get internal FreeSdn sites for the user's org (for binding dropdown)
    if not controller.site:
        raise HTTPException(status_code=400, detail="Controller has no site assigned")
    org_id = controller.site.organization_id
    sites_result = await session.execute(
        select(Site)
        .where(
            Site.organization_id == org_id,
            Site.deleted_at.is_(None),
        )
        .order_by(Site.name)
    )
    # site-limited users only see their granted sites
    scoped = _scope_freesdn_sites_list(current_user, list(sites_result.scalars().all()))
    freesdn_sites = [{"id": str(s.id), "name": s.name} for s in scoped]

    return {
        "controller_id": str(controller_id),
        "remote_sites": remote_sites,
        "freesdn_sites": freesdn_sites,
        # scope existing mappings to the caller's granted target sites
        # so a site-limited operator can't enumerate sibling target sites via
        # the READ path (the WRITE path already validates targets).
        "current_mappings": _scope_site_mappings(current_user, controller.site_mappings),
    }


# ===========================================
# Site Mappings (persist bindings)
# ===========================================


@router.put("/{controller_id}/site-mappings")
async def update_controller_site_mappings(
    controller_id: UUID,
    mappings: dict[str, str],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:update"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> dict[str, Any]:
    """
    Save Omada-site → FreeSdn-site mappings for a controller.

    Body: ``{ "omada_site_id": "freesdn_site_uuid", ... }``
    """
    # Bare ``dict[str, str]`` body bypasses pydantic's per-field caps;
    # reuse the same validator the create/update schemas already apply
    # so 10 000-char keys / 5 000-entry payloads can't reach the DB.
    try:
        mappings = _validate_site_mappings(mappings) or {}
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, detail=reply_text(exc)) from exc

    # Locked until this save commits, as ``update_controller`` does: the mappings are a
    # key of ``config``, written back whole (E396).
    result = await session.execute(
        select(Controller)
        .options(selectinload(Controller.site))
        .where(Controller.id == controller_id, Controller.deleted_at.is_(None))
        .with_for_update(of=Controller, key_share=True)
        .execution_options(populate_existing=True)
    )
    controller = result.scalar_one_or_none()

    if not controller:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Controller not found",
        )

    # Check organization access
    if not is_unscoped_superuser(current_user):
        if (
            not controller.site
            or controller.site.organization_id != current_user.organization_id
            or not can_reach_site(current_user, controller.site_id)
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied to this controller",
            )

    # Validate that all target FreeSdn site UUIDs exist in the same org AND
    # are granted to the caller: the parent controller's own site is
    # grant-checked above, but the mapped TARGET sites are sibling sites that
    # were previously validated only against organization_id — a site-limited
    # operator could bind upstream sites into siblings they cannot access.
    if not controller.site:
        raise HTTPException(status_code=400, detail="Controller has no site assigned")
    org_id = controller.site.organization_id
    await _assert_mapping_targets_accessible(session, mappings, org_id, current_user)

    # Persist in config JSONB
    controller.site_mappings = _keep_unseen_mappings(
        current_user, controller.site_mappings, mappings
    )
    await session.commit()
    await session.refresh(controller)

    return {
        "success": True,
        "controller_id": str(controller_id),
        "site_mappings": _scope_site_mappings(current_user, controller.site_mappings),
    }


# ===========================================
# Probe Remote Sites (pre-creation, no saved controller)
# ===========================================


def _refuse_unknown_type(adapter_id: str) -> None:
    """422 for a type FreeSDN has no adapter for, before anything is looked up: the test
    said "unexpected error" and the site lookup a 502, as if a controller had failed
    (E1711)."""
    from app.adapters.registry import adapter_registry

    if not adapter_registry.has_adapter(adapter_id):
        raise HTTPException(422, detail=f"Unknown controller type: {adapter_id}")


def _probed_host(
    probe_data: ControllerProbe, adapter_id: str, host: str, kwargs: dict[str, Any]
) -> str:
    """The host to test, taken apart as it will be when the controller is saved (E553);
    a port and a scheme it names go into ``kwargs``. Raises ValueError with the reason."""
    sent = probe_data.model_fields_set
    address = saved_address(
        adapter_id,
        host,
        probe_data.port if "port" in sent else None,
        probe_data.use_ssl if "use_ssl" in sent else None,
    )
    if address.port is not None:
        kwargs["port"] = address.port
    if address.use_ssl is not None:
        kwargs["use_ssl"] = address.use_ssl
    return address.host


async def _probed_address(
    adapter_id: str,
    host: str,
    addresses: list[str],
    kwargs: dict[str, Any],
    purpose: str,
    confirm_public_host: bool,
    current_user: CurrentUser,
) -> str:
    """Where the typed login goes before the controller is saved, asked about when it is a
    public address: the dialogs test and the wizard probes first, so the question of the
    save came too late (E778, E789)."""
    if in_the_vendors_cloud(adapter_id, kwargs["mode"]):
        return host
    return await tested_address(
        "controller",
        host,
        confirmed=confirm_public_host,
        purpose=purpose,
        current_user=current_user,
        addresses=addresses,
        verified=bool(kwargs["use_ssl"] and kwargs["verify_ssl"]),
    )


@router.post("/probe-remote-sites")
async def probe_remote_sites(
    probe_data: ControllerProbe,
    current_user: Annotated[CurrentUser, Depends(require_unsaved_probe("controller:create"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    confirm_public_host: Annotated[bool, Query(description=CONFIRM_PUBLIC_HOST)] = False,
) -> dict[str, Any]:
    """
    Probe a controller for its sites before the controller is saved.

    Used during the Add Controller flow so the user can set up
    site mappings *before* committing the controller record.

    Body mirrors ControllerCreate fields needed to connect.
    """
    from app.adapters.maturity import HIDDEN_ADAPTERS
    from app.adapters.registry import adapter_registry

    assert_can_probe_unsaved(current_user)

    adapter_id = (probe_data.controller_type or probe_data.adapter_id or "").lower()
    if not adapter_id:
        raise HTTPException(status_code=400, detail="controller_type or adapter_id required")
    # A hidden adapter (UniFi Protect for 27.01) is refused by its id as well: hiding
    # it from the lists left it reachable by name (project decision 2026-12-19, row 129).
    if adapter_id in HIDDEN_ADAPTERS:
        raise HTTPException(status_code=400, detail=f"Unknown controller type: {adapter_id}")
    _refuse_unknown_type(adapter_id)

    host = probe_data.host
    username = probe_data.username
    password = probe_data.password
    mode = probe_data.connection_mode

    kwargs: dict[str, Any] = {
        "port": probe_data.port,
        "use_ssl": probe_data.use_ssl,
        "verify_ssl": probe_data.verify_ssl,
        "mode": mode,
    }

    if mode == "cloud":
        kwargs["client_id"] = probe_data.client_id or ""
        kwargs["client_secret"] = probe_data.client_secret or ""
        kwargs["omada_id"] = probe_data.omada_id or ""
        kwargs["cloud_region"] = probe_data.cloud_region or ""
        if not host or host == "cloud":
            region = kwargs.get("cloud_region", "use1")
            host = f"{region}-omada-northbound.tplinkcloud.com"

    # Proxmox API token auth
    if adapter_id == "proxmox":
        if getattr(probe_data, "token_id", None):
            kwargs["token_id"] = probe_data.token_id
            kwargs["token_secret"] = getattr(probe_data, "token_secret", "") or ""
        if getattr(probe_data, "realm", None):
            kwargs["realm"] = probe_data.realm

    # SSRF protection: validate host before connecting
    from app.core.security_utils import validate_target_host

    try:
        host = _probed_host(probe_data, adapter_id, host, kwargs)
        addresses = await look_up(host)
        validate_target_host(host, addresses=addresses)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=reply_text(e))
    try:
        host = await _probed_address(
            adapter_id, host, addresses, kwargs, "site lookup", confirm_public_host, current_user
        )
    except AdapterConnectionError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=reply_text(_build_error_hint(exc, mode)),
        ) from None

    try:
        # In a thread: every adapter looks the name it is made for up (E830).
        adapter = await asyncio.to_thread(
            adapter_registry.create_adapter,
            adapter_id=adapter_id,
            host=host,
            username=username,
            password=password,
            **kwargs,
        )
    except Exception:
        logger.error("Controller adapter creation failed")
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Failed to create adapter. Verify that the controller type is supported.",
        )

    try:
        async with adapter:
            remote_sites = await adapter.get_sites()
    except Exception as e:
        logger.error("Controller site probe failed")
        hint = _build_error_hint(e, mode)

        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=reply_text(hint),
        )

    remote_sites = _remote_sites_or_raise(remote_sites, adapter_id)

    # Also return org's FreeSdn sites for binding
    org_id = current_user.organization_id
    sites_result = await session.execute(
        select(Site)
        .where(
            Site.organization_id == org_id,
            Site.deleted_at.is_(None),
        )
        .order_by(Site.name)
    )
    # site-limited users only see their granted sites
    scoped = _scope_freesdn_sites_list(current_user, list(sites_result.scalars().all()))
    freesdn_sites = [{"id": str(s.id), "name": s.name} for s in scoped]

    return {
        "remote_sites": remote_sites,
        "freesdn_sites": freesdn_sites,
    }


# ===========================================
# Test Connection (pre-creation)
# ===========================================


@router.post("/test-connection")
async def test_connection_precreation(
    probe_data: ControllerProbe,
    current_user: Annotated[CurrentUser, Depends(require_unsaved_probe("controller:create"))],
    confirm_public_host: Annotated[bool, Query(description=CONFIRM_PUBLIC_HOST)] = False,
) -> dict[str, Any]:
    """
    Test connectivity to a controller before saving it.

    Used from the Add Controller modal so the user can verify
    credentials and reachability without committing a record.
    Returns detailed results including latency and controller info.
    """
    from app.adapters.maturity import HIDDEN_ADAPTERS
    from app.adapters.registry import adapter_registry

    assert_can_probe_unsaved(current_user)
    adapter_id = (probe_data.controller_type or "").lower()
    if not adapter_id:
        raise HTTPException(status_code=400, detail="controller_type is required")
    # A hidden adapter (UniFi Protect for 27.01) is refused by its id as well: hiding
    # it from the lists left it reachable by name (project decision 2026-12-19, row 129).
    if adapter_id in HIDDEN_ADAPTERS:
        raise HTTPException(status_code=400, detail=f"Unknown controller type: {adapter_id}")
    _refuse_unknown_type(adapter_id)

    host = probe_data.host
    username = probe_data.username
    password = probe_data.password
    mode = probe_data.connection_mode

    kwargs: dict[str, Any] = {
        "port": probe_data.port,
        "use_ssl": probe_data.use_ssl,
        "verify_ssl": probe_data.verify_ssl,
        "mode": mode,
    }

    if mode == "cloud":
        kwargs["client_id"] = probe_data.client_id or ""
        kwargs["client_secret"] = probe_data.client_secret or ""
        kwargs["omada_id"] = probe_data.omada_id or ""
        kwargs["cloud_region"] = probe_data.cloud_region or ""
        if not host or host == "cloud":
            region = kwargs.get("cloud_region", "use1")
            host = f"{region}-omada-northbound.tplinkcloud.com"

    # Proxmox API token auth
    if adapter_id == "proxmox":
        if getattr(probe_data, "token_id", None):
            kwargs["token_id"] = probe_data.token_id
            kwargs["token_secret"] = getattr(probe_data, "token_secret", "") or ""
        if getattr(probe_data, "realm", None):
            kwargs["realm"] = probe_data.realm

    # SSRF protection: validate host before connecting
    from app.core.security_utils import validate_target_host

    try:
        host = _probed_host(probe_data, adapter_id, host, kwargs)
        addresses = await look_up(host)
        validate_target_host(host, addresses=addresses)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=reply_text(e))
    try:
        host = await _probed_address(
            adapter_id,
            host,
            addresses,
            kwargs,
            "connection test",
            confirm_public_host,
            current_user,
        )
    except AdapterConnectionError as exc:
        return {
            "success": False,
            "message": "Connection test failed",
            "error": reply_text(_build_error_hint(exc, mode)),
            "details": {"mode": mode},
        }

    try:
        # In a thread: every adapter looks the name it is made for up (E830).
        adapter = await asyncio.to_thread(
            adapter_registry.create_adapter,
            adapter_id=adapter_id,
            host=host,
            username=username,
            password=password,
            **kwargs,
        )
    except Exception as e:
        logger.error("Controller adapter creation failed")
        return {
            "success": False,
            "message": "Failed to create adapter. Verify that the controller type is supported.",
            "error": reply_text(_build_error_hint(e, mode)),
            "details": {"mode": mode},
        }

    try:
        t0 = time.monotonic()
        with operator_login_test():
            async with adapter:
                test_result = await adapter.test_connection()
        latency_ms = round((time.monotonic() - t0) * 1000)

        success = bool(getattr(test_result, "success", False))
        result_data = getattr(test_result, "data", None) or {}

        details = {
            "latency_ms": latency_ms,
            "controller_version": result_data.get("controller_version")
            or result_data.get("version"),
            "controller_name": result_data.get("controller_name"),
            "mode": result_data.get("mode") or mode,
        }

        return {
            "success": success,
            "message": CONNECTION_SUCCEEDED if success else CONNECTION_FAILED,
            "error": None
            if success
            else public_controller_error(getattr(test_result, "error", None)) or CONNECTION_FAILED,
            "details": details,
        }
    except Exception as exc:
        logger.error("Pre-creation connection test failed")
        error_hint = _build_error_hint(exc, mode)
        return {
            "success": False,
            "message": "Connection test failed",
            "error": reply_text(error_hint),
            "details": {"mode": mode},
        }


# ===========================================
# Hotspot & Captive Portal
# ===========================================


@router.get("/{controller_id}/hotspot")
async def get_hotspot_config(
    controller_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
    response: Response,
) -> dict[str, Any]:
    """Get the hotspot configuration for this controller."""
    controller, adapter = await _get_controller_and_adapter(
        controller_id, session, current_user, one_site=True
    )
    try:
        async with adapter:
            result = await adapter.get_hotspot_config()
        _name_site(response, controller, adapter)
        _raise_for_adapter_result(result, controller.type)
        # As the 802.1X read: a portal's RADIUS or simple password went to every reader (E1431).
        return redact_secrets(getattr(result, "value", result) or {})  # type: ignore[no-any-return]
    except HTTPException:
        raise
    except (AttributeError, NotImplementedError, CapabilityNotSupportedError):
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"Operation not supported by {controller.type} controller",
        )
    except Exception as e:
        logger.error("get_hotspot_config error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


@router.put("/{controller_id}/hotspot")
async def update_hotspot_config(
    controller_id: UUID,
    config: dict[str, Any],
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:update"))],
) -> dict[str, Any]:
    """Update the hotspot configuration."""
    controller, adapter = await _get_controller_and_adapter(
        controller_id, session, current_user, at_write_turn=True, one_site=True
    )
    _refuse_masked_secret(config)
    _audit_config_write("hotspot.update", controller_id, current_user)
    try:
        result = await write_controller_config(
            session,
            controller_id,
            actor_id=current_user.id,
            feature="controller.hotspot",
            operation="update",
            payload=dict(config),
            perform=lambda: within(adapter, lambda: adapter.update_hotspot_config(config)),
        )
        if not getattr(result, "success", True):
            raise _refused(result, controller)
        return _write_answer(result)
    except HTTPException:
        raise
    except Exception as e:
        logger.error("update_hotspot_config error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


@router.get("/{controller_id}/captive-portal")
async def get_captive_portal_config(
    controller_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
    response: Response,
) -> dict[str, Any]:
    """Get the captive portal configuration."""
    controller, adapter = await _get_controller_and_adapter(
        controller_id, session, current_user, one_site=True
    )
    try:
        async with adapter:
            result = await adapter.get_captive_portal_config()
        _name_site(response, controller, adapter)
        _raise_for_adapter_result(result, controller.type)
        # As the 802.1X read: a portal's RADIUS or simple password went to every reader (E1431).
        return redact_secrets(getattr(result, "value", result) or {})  # type: ignore[no-any-return]
    except HTTPException:
        raise
    except (AttributeError, NotImplementedError, CapabilityNotSupportedError):
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"Operation not supported by {controller.type} controller",
        )
    except Exception as e:
        logger.error("get_captive_portal_config error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


@router.put("/{controller_id}/captive-portal")
async def update_captive_portal_config(
    controller_id: UUID,
    config: dict[str, Any],
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:update"))],
) -> dict[str, Any]:
    """Update the captive portal configuration."""
    controller, adapter = await _get_controller_and_adapter(
        controller_id, session, current_user, at_write_turn=True, one_site=True
    )
    _refuse_masked_secret(config)
    _audit_config_write("captive_portal.update", controller_id, current_user)
    try:
        result = await write_controller_config(
            session,
            controller_id,
            actor_id=current_user.id,
            feature="controller.captive_portal",
            operation="update",
            payload=dict(config),
            perform=lambda: within(adapter, lambda: adapter.update_captive_portal_config(config)),
        )
        if not getattr(result, "success", True):
            raise _refused(result, controller)
        return _write_answer(result)
    except HTTPException:
        raise
    except Exception as e:
        logger.error("update_captive_portal_config error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


@router.get("/{controller_id}/hotspot/vouchers")
async def get_vouchers(
    controller_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
    response: Response,
) -> list[dict[str, Any]]:
    """List all hotspot vouchers. A voucher's code is a guest's network login: only a
    caller who may create vouchers there (``controller:update`` and a write grant at the
    controller's site, as the staged write asks) sees it; to anyone else it is ``***``."""
    controller, adapter = await _get_controller_and_adapter(
        controller_id, session, current_user, one_site=True
    )
    try:
        async with adapter:
            result = await adapter.get_vouchers()
        _name_site(response, controller, adapter)
        _raise_for_adapter_result(result, controller.type)
        rows = getattr(result, "value", result) or []
        # The role and the site grant's level: a read grant holder's role may still
        # carry controller:update.
        if current_user.has_permission("controller:update") and current_user.site_level_allows(
            "device:write", getattr(controller, "site_id", None)
        ):
            return rows
        return _voucher_codes_hidden(rows)  # type: ignore[no-any-return]
    except HTTPException:
        raise
    except (AttributeError, NotImplementedError, CapabilityNotSupportedError):
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"Operation not supported by {controller.type} controller",
        )
    except Exception as e:
        logger.error("get_vouchers error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


from pydantic import BaseModel as _BaseModel
from pydantic import Field as _Field


class RadiusServerIn(_BaseModel):
    # A field this model does not name is refused, not dropped: a server sent back with
    # the controller's own secret names (``radiusPassword``, ``sharedSecret``) lost them
    # and wrote an empty secret (Omada alert-monitor, Medium).
    model_config = {"extra": "forbid"}

    ip: str = _Field(..., max_length=255)
    port: int = _Field(1812, ge=1, le=65535)
    secret: str = _Field("", max_length=255)


class RadiusConfigUpdate(_BaseModel):
    model_config = {"extra": "forbid"}

    auth_server: RadiusServerIn | None = None
    auth_server_secondary: RadiusServerIn | None = None
    acct_server: RadiusServerIn | None = None
    acct_server_secondary: RadiusServerIn | None = None
    auth_port: int = _Field(1812, ge=1, le=65535)
    acct_port: int = _Field(1813, ge=1, le=65535)
    interim_interval: int = _Field(600, ge=60, le=86400)
    nas_id: str = _Field("", max_length=255)


class VoucherCreateIn(_BaseModel):
    quantity: int = 1
    duration_hours: int = 24
    speed_limit_down: int | None = None
    speed_limit_up: int | None = None
    data_limit_mb: int | None = None
    note: str | None = None


@router.post("/{controller_id}/hotspot/vouchers", status_code=status.HTTP_201_CREATED)
async def create_vouchers(
    controller_id: UUID,
    data: VoucherCreateIn,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:update"))],
) -> dict[str, Any]:
    """Create hotspot vouchers."""
    controller, adapter = await _get_controller_and_adapter(
        controller_id, session, current_user, at_write_turn=True, one_site=True
    )
    _audit_config_write("hotspot.vouchers.create", controller_id, current_user)
    try:
        result = await write_controller_config(
            session,
            controller_id,
            actor_id=current_user.id,
            feature="controller.hotspot.vouchers",
            operation="create",
            payload=data.model_dump(exclude_none=True),
            perform=lambda: within(
                adapter, lambda: adapter.create_vouchers(data.model_dump(exclude_none=True))
            ),
        )
        if not getattr(result, "success", True):
            raise _refused(result, controller)
        return _write_answer(result)
    except HTTPException:
        raise
    except Exception as e:
        logger.error("create_vouchers error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


@router.delete("/{controller_id}/hotspot/vouchers/{voucher_id}")
async def delete_voucher(
    controller_id: UUID,
    voucher_id: str,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:update"))],
) -> dict[str, Any]:
    """Delete a hotspot voucher."""
    controller, adapter = await _get_controller_and_adapter(
        controller_id, session, current_user, at_write_turn=True, one_site=True
    )
    _audit_config_write("hotspot.vouchers.delete", controller_id, current_user)
    try:
        result = await write_controller_config(
            session,
            controller_id,
            actor_id=current_user.id,
            feature="controller.hotspot.voucher",
            operation="delete",
            payload={"voucher_id": voucher_id},
            perform=lambda: within(adapter, lambda: adapter.delete_voucher(voucher_id)),
        )
        if not getattr(result, "success", True):
            raise _refused(result, controller)
        return {"success": True}
    except HTTPException:
        raise
    except Exception as e:
        logger.error("delete_voucher error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


# ===========================================
# 802.1X / Network Authentication
# ===========================================


def _voucher_codes_hidden(value: Any) -> Any:
    """Voucher rows with each code as ``***``."""
    if isinstance(value, list):
        return [_voucher_codes_hidden(item) for item in value]
    if isinstance(value, dict):
        return {
            k: "***" if k == "code" and v not in (None, "") else _voucher_codes_hidden(v)
            for k, v in value.items()
        }
    return value


def _hidden(value: Any) -> Any:
    """A RADIUS server as a viewer may see it: its shared secret as ``***`` (OM-1)."""
    return redact_secrets(value)


def _refuse_masked_secret(body: Any) -> None:
    """422 for a body that sends back the ``***`` a read showed for a secret: it would
    become the secret itself (a RADIUS server's, a portal's password)."""
    if holds_redaction_mark(body):
        raise HTTPException(
            status_code=422,
            detail="Send the secret itself: *** is how a read shows a stored secret.",
        )


def _dot1x_fields_refused(result: Any) -> str | None:
    """The adapter's refusal of fields its controller's 802.1X does not have, sent
    nothing (Omada 6.3, 0c8da6f57). The message names the fields only."""
    if getattr(result, "error_code", None) != "DOT1X_UNKNOWN_FIELDS":
        return None
    return str(getattr(result, "message", None) or getattr(result, "error", None) or "")


def _require_dot1x(controller: Controller, adapter: Any) -> None:
    """501 for a controller type whose adapter has no 802.1X (only Omada's has).

    The base adapter's 802.1X reads answer an empty configuration and no events, so
    every other type answered 200, the RADIUS read with ports 1812/1813, as if 802.1X
    were only not set up (lab sweep 2026-12-10: MikroTik, OpenWrt, OPNsense, Proxmox).
    """
    from app.adapters.base import BaseAdapter

    kind = adapter_kind(adapter)
    if getattr(kind, "get_dot1x_config", None) is BaseAdapter.get_dot1x_config:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"Operation not supported by {controller.type} controller",
        )


@router.get("/{controller_id}/dot1x")
async def get_dot1x_config(
    controller_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
    response: Response,
) -> dict[str, Any]:
    """Get the 802.1X authentication configuration (RADIUS secrets shown as ``***``:
    a viewer holds ``controller:read``)."""
    controller, adapter = await _get_controller_and_adapter(
        controller_id, session, current_user, one_site=True
    )
    _require_dot1x(controller, adapter)
    try:
        async with adapter:
            result = await adapter.get_dot1x_config()
        _name_site(response, controller, adapter)
        if not getattr(result, "success", True):
            raise _refused(result, controller)
        return redact_secrets(getattr(result, "value", result) or {})  # type: ignore[no-any-return]
    except HTTPException:
        raise
    except NotImplementedError:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"Operation not supported by {controller.type} controller",
        )
    except Exception as e:
        logger.error("get_dot1x_config error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


@router.put("/{controller_id}/dot1x")
async def update_dot1x_config(
    controller_id: UUID,
    config: dict[str, Any],
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:update"))],
) -> dict[str, Any]:
    """Update the 802.1X authentication configuration."""
    controller, adapter = await _get_controller_and_adapter(
        controller_id, session, current_user, at_write_turn=True, one_site=True
    )
    _require_dot1x(controller, adapter)
    _refuse_masked_secret(config)
    _audit_config_write("dot1x.update", controller_id, current_user)
    try:
        result = await write_controller_config(
            session,
            controller_id,
            actor_id=current_user.id,
            feature="controller.dot1x",
            operation="update",
            payload=dict(config) if isinstance(config, dict) else {},
            perform=lambda: within(adapter, lambda: adapter.update_dot1x_config(config)),
        )
        refused = _dot1x_fields_refused(result)
        if refused is not None:
            # The caller named a setting this controller does not have: their input,
            # not a controller fault (was 502).
            raise HTTPException(422, detail=refused)
        if not getattr(result, "success", True):
            raise _refused(result, controller)
        # The controller answers with the settings, secrets included: shown as the read
        # shows them.
        return redact_secrets(_write_answer(result))  # type: ignore[no-any-return]
    except HTTPException:
        raise
    except Exception as e:
        logger.error("update_dot1x_config error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


@router.get("/{controller_id}/dot1x/events")
async def get_dot1x_auth_events(
    controller_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
    limit: int = Query(100, ge=1, le=1000),
) -> list[dict[str, Any]]:
    """Get recent 802.1X authentication events."""
    controller, adapter = await _get_controller_and_adapter(controller_id, session, current_user)
    _require_dot1x(controller, adapter)
    try:
        async with adapter:
            result = await adapter.get_dot1x_auth_events(limit=limit)
        if not getattr(result, "success", True):
            raise _refused(result, controller)
        return getattr(result, "value", result) or []
    except HTTPException:
        raise
    except NotImplementedError:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"Operation not supported by {controller.type} controller",
        )
    except Exception as e:
        logger.error("get_dot1x_auth_events error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


# ===========================================
# RADIUS Server Management
# ===========================================


@router.get("/{controller_id}/dot1x/radius")
async def get_radius_servers(
    controller_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
    response: Response,
) -> dict[str, Any]:
    """Get RADIUS server configuration (primary + secondary servers, ports; the shared
    secrets shown as ``***``: a viewer holds ``controller:read``)."""
    controller, adapter = await _get_controller_and_adapter(
        controller_id, session, current_user, one_site=True
    )
    _require_dot1x(controller, adapter)
    try:
        async with adapter:
            config = await adapter.get_dot1x_config()
        _name_site(response, controller, adapter)
        raw = getattr(config, "value", config) or {}
        full = raw if isinstance(raw, dict) else {}
        # Extract RADIUS-specific fields from the dot1x config
        return {
            "auth_server": _hidden(full.get("authServer") or full.get("primaryServer") or {}),
            "auth_server_secondary": _hidden(
                full.get("authServerSecondary") or full.get("secondaryServer") or {}
            ),
            "acct_server": _hidden(full.get("acctServer") or full.get("accountingServer") or {}),
            "acct_server_secondary": _hidden(full.get("acctServerSecondary") or {}),
            "auth_port": int(full.get("authPort") or 1812),
            "acct_port": int(full.get("acctPort") or 1813),
            "interim_interval": int(full.get("interimInterval") or 600),
            "nas_id": str(full.get("nasId") or full.get("nasIdentifier") or ""),
        }
    except HTTPException:
        raise
    except NotImplementedError:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"Operation not supported by {controller.type} controller",
        )
    except Exception as e:
        logger.error("get_radius_servers error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


@router.put("/{controller_id}/dot1x/radius")
async def update_radius_servers(
    controller_id: UUID,
    config: RadiusConfigUpdate,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:update"))],
) -> dict[str, Any]:
    """Update RADIUS server configuration (primary/secondary auth + accounting servers)."""
    controller, adapter = await _get_controller_and_adapter(
        controller_id, session, current_user, at_write_turn=True, one_site=True
    )
    _require_dot1x(controller, adapter)
    _refuse_masked_secret(config.model_dump())
    # RADIUS shared secrets are pushed live here; record an attributable audit
    # line (without the secret material itself).
    _audit_config_write("dot1x.radius.update", controller_id, current_user)
    try:
        payload = config.model_dump(exclude_none=True)
        result = await write_controller_config(
            session,
            controller_id,
            actor_id=current_user.id,
            feature="controller.dot1x.radius",
            operation="update",
            payload=dict(payload),
            perform=lambda: within(adapter, lambda: adapter.update_dot1x_config(payload)),
        )
        refused = _dot1x_fields_refused(result)
        if refused is not None:
            # FreeSDN's RADIUS fields are not this controller's 802.1X settings (Omada
            # 6.3 keeps servers in RADIUS profiles): nothing was sent, and nothing the
            # caller sends can change that (was 502 "Failed to update").
            raise HTTPException(
                501,
                detail=("FreeSDN cannot set RADIUS servers on this controller yet. " + refused),
            )
        if not getattr(result, "success", True):
            logger.warning("RADIUS config update failed: %s", getattr(result, "message", "unknown"))
            raise HTTPException(502, detail="Failed to update RADIUS configuration")
        return redact_secrets(_write_answer(result))  # type: ignore[no-any-return]
    except HTTPException:
        raise
    except Exception as e:
        logger.error("update_radius_servers error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


@router.get("/{controller_id}/dot1x/stats")
async def get_dot1x_stats(
    controller_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
    limit: int = Query(200, ge=1, le=300),
) -> dict[str, Any]:
    """Get 802.1X authentication statistics summary (success/failure counts, recent events)."""
    controller, adapter = await _get_controller_and_adapter(controller_id, session, current_user)
    _require_dot1x(controller, adapter)
    try:
        async with adapter:
            events = await adapter.get_dot1x_auth_events(limit=limit)
        event_list = getattr(events, "value", events) or []
        # Compute stats from events
        success_count = sum(
            1 for e in event_list if e.get("auth_result") in ("success", "Success", "ACCEPT")
        )
        failure_count = sum(
            1
            for e in event_list
            if e.get("auth_result") in ("failure", "Failure", "REJECT", "reject")
        )
        unique_clients = len({e.get("client_mac") for e in event_list if e.get("client_mac")})
        unique_users = len({e.get("username") for e in event_list if e.get("username")})
        return {
            "total_events": len(event_list),
            "success_count": success_count,
            "failure_count": failure_count,
            "unique_clients": unique_clients,
            "unique_users": unique_users,
            "success_rate": round(success_count / max(len(event_list), 1) * 100, 1),
            "recent_events": event_list[:10],
        }
    except HTTPException:
        raise
    except NotImplementedError:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"Operation not supported by {controller.type} controller",
        )
    except Exception as e:
        logger.error("get_dot1x_stats error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


# ===========================================
# WiFi Radio Settings & Rogue AP Detection
# ===========================================


@router.get("/{controller_id}/wifi/radio-settings")
async def get_site_radio_settings(
    controller_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
    response: Response,
) -> dict[str, Any]:
    """Get site-wide WiFi radio settings (channel plan, TX power, DFS, band steering)."""
    controller, adapter = await _get_controller_and_adapter(
        controller_id, session, current_user, one_site=True
    )
    try:
        async with adapter:
            result = await adapter.get_site_radio_settings()
        _name_site(response, controller, adapter)
        _raise_for_adapter_result(result, controller.type)
        return getattr(result, "value", result) or {}
    except HTTPException:
        raise
    except (AttributeError, NotImplementedError, CapabilityNotSupportedError):
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"Operation not supported by {controller.type} controller",
        )
    except Exception as e:
        logger.error("get_site_radio_settings error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


@router.put("/{controller_id}/wifi/radio-settings")
async def update_site_radio_settings(
    controller_id: UUID,
    config: dict[str, Any],
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:update"))],
) -> dict[str, Any]:
    """Update site-wide WiFi radio settings.

    The adapter applies settings per band (2g/5g/6g). Site-wide toggles such as
    fast-roaming (802.11r/k/v) are not band-specific, so the band defaults to
    ``2g`` when the caller does not specify one. The ``band`` key is consumed
    here and not forwarded as part of the radio config payload.
    """
    controller, adapter = await _get_controller_and_adapter(
        controller_id, session, current_user, at_write_turn=True, one_site=True
    )
    _audit_config_write("wifi.radio_settings.update", controller_id, current_user)
    band = str(config.pop("band", "2g"))
    try:
        result = await write_controller_config(
            session,
            controller_id,
            actor_id=current_user.id,
            feature="controller.radio_settings",
            operation="update",
            payload={"band": band, **config},
            perform=lambda: within(
                adapter, lambda: adapter.update_site_radio_settings(band, config)
            ),
        )
        _raise_for_adapter_result(result, controller.type)
        return _write_answer(result)
    except HTTPException:
        raise
    except (AttributeError, NotImplementedError, CapabilityNotSupportedError):
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"Operation not supported by {controller.type} controller",
        )
    except Exception as e:
        logger.error("update_site_radio_settings error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


@router.get("/{controller_id}/wifi/channel-utilization")
async def get_channel_utilization(
    controller_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
) -> list[dict[str, Any]]:
    """Get WiFi channel utilization data per AP/band."""
    controller, adapter = await _get_controller_and_adapter(controller_id, session, current_user)
    try:
        async with adapter:
            result = await adapter.get_channel_utilization()
        _raise_for_adapter_result(result, controller.type)
        return getattr(result, "value", result) or []
    except HTTPException:
        raise
    except (AttributeError, NotImplementedError, CapabilityNotSupportedError):
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"Operation not supported by {controller.type} controller",
        )
    except Exception as e:
        logger.error("get_channel_utilization error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


@router.get("/{controller_id}/wifi/rogue-aps")
async def get_rogue_aps(
    controller_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
) -> list[dict[str, Any]]:
    """Detect and list rogue access points."""
    controller, adapter = await _get_controller_and_adapter(controller_id, session, current_user)
    try:
        async with adapter:
            result = await adapter.get_rogue_aps()
        _raise_for_adapter_result(result, controller.type)
        return getattr(result, "value", result) or []
    except HTTPException:
        raise
    except (AttributeError, NotImplementedError, CapabilityNotSupportedError):
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"Operation not supported by {controller.type} controller",
        )
    except Exception as e:
        logger.error("get_rogue_aps error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


# ===========================================
# Batch Operations
# ===========================================


class BatchDevicesIn(_BaseModel):
    device_macs: list[str]


# Catastrophic batch ops: separate audit-log channel so SRE can spot
# fleet-wide reboots/firmware pushes immediately. The canonical path
# is the staging service (see ``AdapterStagingService``); these direct
# endpoints are kept for legacy callers and gated to ``site_admin+``.
# TODO(staging-batch): route these through staging.stage_change with
# feature="bulk.device.reboot" / "firmware.upgrade.batch" so the
# catastrophic-feature prefix gate at apply-time is the single
# enforcement point.
_batch_audit_log = logging.getLogger("freesdn.security.batch_op")


@router.post("/{controller_id}/batch/reboot", dependencies=[Depends(limit_page_writes)])
async def batch_reboot(
    controller_id: UUID,
    data: BatchDevicesIn,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:update"))],
    confirm: bool = Query(False, description="Must be true — rebooting a fleet disrupts the site."),
) -> dict[str, Any]:
    """Reboot multiple devices managed by this controller."""
    # FSDN-DW-BULK-REBOOT: a fleet reboot is a site-wide outage; require explicit
    # confirmation (the staged bulk.device.reboot path is catastrophic-classified).
    if not confirm:
        raise HTTPException(
            400, detail="Bulk reboot disrupts the fleet; pass confirm=true to proceed."
        )
    if not current_user.has_min_role("site_admin"):
        raise HTTPException(403, detail="batch reboot requires site_admin role or higher")
    _batch_audit_log.warning(
        "BATCH_REBOOT initiated controller=%s actor=%s devices=%d",
        controller_id,
        getattr(current_user.user, "email", "?"),
        len(data.device_macs),
    )
    controller, adapter = await _get_controller_and_adapter(
        controller_id, session, current_user, at_write_turn=True
    )
    answer: dict[str, Any] = {}
    try:
        result = await controller_action(
            session,
            controller_id,
            actor_id=current_user.id,
            action="batch_reboot",
            parameters={"device_macs": data.device_macs},
            perform=lambda: _batch_result(
                within(adapter, lambda: adapter.batch_reboot(data.device_macs)),
                data.device_macs,
                answer,
            ),
        )
        if answer:
            return answer
        if not getattr(result, "success", True):
            raise _refused(result, controller)
        return _write_answer(result)
    except HTTPException:
        raise
    except Exception as e:
        logger.error("batch_reboot error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


@router.post("/{controller_id}/batch/firmware-upgrade", dependencies=[Depends(limit_page_writes)])
async def batch_firmware_upgrade(
    controller_id: UUID,
    data: BatchDevicesIn,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("firmware:upgrade"))],
    confirm: bool = Query(False, description="Must be true — a bad fleet flash can brick devices."),
) -> dict[str, Any]:
    """Upgrade firmware on multiple devices.

    Gated on the dedicated ``firmware:upgrade`` permission, which an organization
    administrator holds and a site administrator does not, because a bad fleet flash
    can brick devices. This matches the modern firmware paths
    (adapter_omada_firmware / enterprise bulk-op). ``require_permissions`` is
    scope-aware, so a deliberately-narrowed API key without ``firmware:upgrade``
    in its scopes is also refused — closing the legacy ``controller:update`` gap
    where any site_admin (who holds ``controller:*``) could batch-flash.
    """
    # an irreversible fleet flash must require an explicit
    # confirmation, matching the controllers batch/reboot sibling gate.
    if not confirm:
        raise HTTPException(
            status_code=409,
            detail="Batch firmware flash can brick devices. Re-issue with confirm=true.",
        )
    _batch_audit_log.warning(
        "BATCH_FIRMWARE_UPGRADE initiated controller=%s actor=%s devices=%d",
        controller_id,
        getattr(current_user.user, "email", "?"),
        len(data.device_macs),
    )
    controller, adapter = await _get_controller_and_adapter(
        controller_id, session, current_user, at_write_turn=True
    )
    answer: dict[str, Any] = {}
    try:
        result = await write_controller_config(
            session,
            controller_id,
            actor_id=current_user.id,
            feature="controller.firmware_upgrade.batch",
            operation="update",
            payload={"device_macs": data.device_macs},
            perform=lambda: _batch_result(
                within(adapter, lambda: adapter.batch_firmware_upgrade(data.device_macs)),
                data.device_macs,
                answer,
            ),
        )
        if not getattr(result, "success", True):
            raise _refused(result, controller)
        return _write_answer(result)
    except HTTPException:
        raise
    except Exception as e:
        if answer and isinstance(e, AdapterOutcomeUnknownError):
            return answer
        logger.error("batch_firmware_upgrade error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


@router.post("/{controller_id}/batch/firmware-check", dependencies=[Depends(changes_nothing)])
async def batch_firmware_check(
    controller_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
) -> dict[str, Any]:
    """Check for available firmware updates across all devices."""
    controller, adapter = await _get_controller_and_adapter(controller_id, session, current_user)
    try:
        async with adapter:
            result = await adapter.batch_firmware_check()
        if not getattr(result, "success", True):
            raise _refused(result, controller)
        # A row per device: the list itself is not the object this route promises, and
        # the reply failed on it (E397).
        return {"results": result} if isinstance(result, list) else result or {}
    except HTTPException:
        raise
    except Exception as e:
        logger.error("batch_firmware_check error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


# ===========================================
# Firmware Management
# ===========================================


@router.get("/{controller_id}/firmware")
async def get_firmware_list(
    controller_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
) -> list[dict[str, Any]]:
    """Get available firmware versions for devices on this controller."""
    controller, adapter = await _get_controller_and_adapter(controller_id, session, current_user)
    try:
        async with adapter:
            result = await adapter.get_firmware_list()
        _raise_for_adapter_result(result, controller.type)
        return getattr(result, "value", result) or []
    except HTTPException:
        raise
    except (AttributeError, NotImplementedError, CapabilityNotSupportedError):
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"Operation not supported by {controller.type} controller",
        )
    except Exception as e:
        logger.error("get_firmware_list error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


@router.get("/{controller_id}/firmware/overview")
async def get_firmware_overview(
    controller_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
) -> dict[str, Any]:
    """Get firmware overview: device counts per version, update availability."""
    controller, adapter = await _get_controller_and_adapter(controller_id, session, current_user)
    try:
        async with adapter:
            result = await adapter.get_firmware_overview()
        _raise_for_adapter_result(result, controller.type)
        return getattr(result, "value", result) or {}
    except HTTPException:
        raise
    except (AttributeError, NotImplementedError, CapabilityNotSupportedError):
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"Operation not supported by {controller.type} controller",
        )
    except Exception as e:
        logger.error("get_firmware_overview error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


@router.get("/{controller_id}/firmware/history")
async def get_firmware_upgrade_log(
    controller_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
) -> list[dict[str, Any]]:
    """Get firmware upgrade history log."""
    controller, adapter = await _get_controller_and_adapter(controller_id, session, current_user)
    try:
        async with adapter:
            result = await adapter.get_firmware_upgrade_log()
        _raise_for_adapter_result(result, controller.type)
        return getattr(result, "value", result) or []
    except HTTPException:
        raise
    except (AttributeError, NotImplementedError, CapabilityNotSupportedError):
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"Operation not supported by {controller.type} controller",
        )
    except Exception as e:
        logger.error("get_firmware_upgrade_log error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


# ===========================================
# Controller System Operations
# ===========================================


@router.get("/{controller_id}/health")
async def get_controller_health(
    controller_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
) -> dict[str, Any]:
    """Get controller health and status information."""
    controller, adapter = await _get_controller_and_adapter(controller_id, session, current_user)
    try:
        async with adapter:
            result = await adapter.get_controller_status()
        _raise_for_adapter_result(result, controller.type)
        return getattr(result, "value", result) or {}
    except HTTPException:
        raise
    except (AttributeError, NotImplementedError, CapabilityNotSupportedError):
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"Operation not supported by {controller.type} controller",
        )
    except Exception as e:
        logger.error("get_controller_status error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


@router.get("/{controller_id}/logs")
async def get_controller_logs(
    controller_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
    limit: int = Query(100, ge=1, le=1000),
) -> list[dict[str, Any]]:
    """Get controller system logs."""
    controller, adapter = await _get_controller_and_adapter(controller_id, session, current_user)
    try:
        async with adapter:
            result = await adapter.get_controller_logs(limit=limit)
        _raise_for_adapter_result(result, controller.type)
        return getattr(result, "value", result) or []
    except HTTPException:
        raise
    except (AttributeError, NotImplementedError, CapabilityNotSupportedError):
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"Operation not supported by {controller.type} controller",
        )
    except Exception as e:
        logger.error("get_controller_logs error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


@router.post("/{controller_id}/backup")
async def create_controller_backup(
    controller_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:update"))],
) -> dict[str, Any]:
    """Trigger a controller configuration backup."""
    controller, adapter = await _get_controller_and_adapter(
        controller_id, session, current_user, at_write_turn=True
    )
    _audit_config_write("backup.create", controller_id, current_user)
    try:
        result = await controller_action(
            session,
            controller_id,
            actor_id=current_user.id,
            action="create_controller_backup",
            parameters={},
            perform=lambda: within(adapter, lambda: adapter.create_controller_backup()),
        )
        if not getattr(result, "success", True):
            raise _refused(result, controller)
        return _write_answer(result)
    except HTTPException:
        raise
    except Exception as e:
        logger.error("create_controller_backup error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


@router.get("/{controller_id}/topology")
async def get_controller_topology(
    controller_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
) -> dict[str, Any]:
    """Get network topology data from the controller."""
    controller, adapter = await _get_controller_and_adapter(controller_id, session, current_user)
    try:
        async with adapter:
            result = await adapter.get_topology_data()
        _raise_for_adapter_result(result, controller.type)
        topology = getattr(result, "value", result) or {}
        # ``not_read`` is for the sync, which keeps those devices' links.
        return {key: value for key, value in topology.items() if key != "not_read"}
    except HTTPException:
        raise
    except (AttributeError, NotImplementedError, CapabilityNotSupportedError):
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=f"Operation not supported by {controller.type} controller",
        )
    except Exception as e:
        logger.error("get_topology_data error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


# ===========================================
# Storage (TrueNAS) — live read-only inventory
# ===========================================


def _vdev_shape(vdev: dict[str, Any]) -> tuple[int, str, int]:
    """How many disks a vdev can lose, its type and its width. A disk that is being
    replaced, or that a spare stands in for, is still one disk of the pool."""
    vtype = str(vdev.get("type") or "").upper()
    if vtype in ("", "DISK", "STRIPE", "REPLACING", "SPARE"):
        return 0, "STRIPE", 1
    width = len(vdev.get("children") or []) or 1
    if vtype == "MIRROR":
        return width - 1, vtype, width
    # RAIDZ1 to 3; a type without a number (an unknown layout) counts as losing one.
    return int(vtype[-1]) if vtype[-1].isdigit() else 1, vtype, width


def _pool_redundancy(topology: dict[str, Any]) -> dict[str, Any]:
    """Derive a human redundancy summary from a pool's data vdevs.

    Reports the data vdev type (RAIDZ1/2/3, MIRROR, STRIPE), how many
    data vdevs there are, and the vdev's width. ZFS fault tolerance is
    per-vdev and the pool is lost with any one of them, so the type is
    that of the weakest: a single disk added to a RAIDZ2 pool still read
    as RAIDZ2 (E906). A special or dedup vdev counts among them, since what
    it holds is nowhere else; a log or a cache can be lost.
    """
    topology = topology or {}
    data = topology.get("data") or []
    if not data:
        return {"type": "UNKNOWN", "vdevs": 0, "width": 0}
    needed = [*data, *(topology.get("special") or []), *(topology.get("dedup") or [])]
    _, vtype, width = min(map(_vdev_shape, needed), key=lambda shape: shape[0])
    return {"type": vtype, "vdevs": len(data), "width": width}


def _scrub_summary(scan: dict[str, Any]) -> dict[str, Any] | None:
    """Flatten a pool ``scan`` object into a scrub summary."""
    if not scan:
        return None
    end = scan.get("end_time")
    end_ms = end.get("$date") if isinstance(end, dict) else end
    return {
        "function": scan.get("function"),
        "state": scan.get("state"),
        "errors": reply_text(scan.get("errors")),
        "percentage": scan.get("percentage"),
        "finished_at_ms": int(end_ms) if isinstance(end_ms, (int, float)) else None,
    }


def _vdev_disks(vdev: dict[str, Any]) -> list[dict[str, Any]]:
    """The disks of a vdev, those inside a nested one (``replacing``, ``spare``) too:
    the disk being replaced and the one taking its place had no state (E906)."""
    children = vdev.get("children") or []
    return [disk for child in children for disk in _vdev_disks(child)] if children else [vdev]


def _disk_topology_map(pools: list[Any]) -> dict[str, dict[str, Any]]:
    """Map device-name → {pool, vdev, vdev_type, status, errors} from the
    pools' vdev trees, so the disk inventory can show membership + ZFS
    error counters that ``disk.query`` alone doesn't carry."""
    out: dict[str, dict[str, Any]] = {}
    for p in pools:
        topo = getattr(p, "topology", None) or {}
        for grp in ("data", "special", "dedup", "log", "cache", "spare"):
            for vd in topo.get(grp) or []:
                vdtype = str(vd.get("type") or "").upper()
                for leaf in _vdev_disks(vd):
                    dname = leaf.get("disk")
                    if not dname:
                        continue
                    if grp == "spare" and out.get(str(dname), {}).get("vdev", grp) != grp:
                        # A spare in use is listed twice; where it stands in, its state
                        # and error counts are the disk's own.
                        continue
                    stats = leaf.get("stats") or {}
                    out[str(dname)] = {
                        "pool": p.name,
                        "vdev": grp,
                        "vdev_type": vdtype or "DISK",
                        "status": leaf.get("status"),
                        "read_errors": stats.get("read_errors"),
                        "write_errors": stats.get("write_errors"),
                        "checksum_errors": stats.get("checksum_errors"),
                    }
    return out


def _snapshot_made(snapshot: Any) -> float:
    """When a snapshot was made, in epoch seconds; before all others when the appliance
    gave no time (or one that is not a date)."""
    try:
        made = datetime.fromisoformat(snapshot.created_at or "")
    except ValueError:
        return float("-inf")
    return (made if made.tzinfo else made.replace(tzinfo=UTC)).timestamp()


@router.get("/{controller_id}/storage")
async def get_controller_storage(
    controller_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
) -> dict[str, Any]:
    """Live read-only storage inventory for a TrueNAS appliance.

    Aggregates system identity, ZFS pool health + capacity, physical
    disks, and datasets into a single response so the Storage page can
    render the appliance in one round-trip (each adapter connect is a
    full WS handshake + auth, so we fetch everything under one session).

    Read-only: no writes are issued. Auth/connection failures from the
    appliance surface as 502 with the adapter's message (e.g. a revoked
    API key) so the operator can act, rather than masking it.
    """
    from app.adapters.exceptions import (
        AdapterAuthenticationError,
        AdapterConnectionError,
    )
    from app.modules.storage.health import (
        CRITICAL_ALERT_LEVELS,
        is_critical_alert,
        pool_space,
        pool_state,
        with_alerts_read,
    )

    controller, adapter = await _get_controller_and_adapter(controller_id, session, current_user)

    if controller.type.lower() != "truenas":
        raise HTTPException(
            status_code=400,
            detail=f"Storage inventory is only available for TrueNAS controllers (got '{controller.type}')",
        )

    try:
        async with adapter:
            info = await adapter.get_system_info_model()
            pools = await adapter.get_pools()
            disks = await adapter.get_disks()
            datasets = await adapter.get_datasets()
            snapshots = await adapter.get_snapshots()
            alerts = await adapter.get_alerts()
            disk_temps = await adapter.get_disk_temperatures()
            unused_disks = await adapter.get_unused_disks()
            services = await adapter.get_services()
            data_protection = await adapter.get_data_protection()
    except AdapterAuthenticationError as exc:
        # Upstream (TrueNAS) rejected us — NOT the FreeSDN session. 502 so
        # the FE doesn't log the user out; detail carries the actionable hint.
        raise HTTPException(
            502, detail=reply_text(f"TrueNAS did not accept the login. {exception_text(exc)}")
        )
    except AdapterConnectionError as exc:
        raise HTTPException(502, detail=reply_text(f"TrueNAS unreachable: {exception_text(exc)}"))
    except HTTPException:
        raise
    except Exception as e:
        logger.error("get_controller_storage error: %s", e, exc_info=True)
        raise controller_unread(e, "Storage controller communication error") from e

    # Pool-health rollup, in the words the storage monitor uses too (health.py).
    # A critical active alert also drives the appliance to error so the
    # hot-disk case (pool still ONLINE) doesn't read as "healthy".
    states = {pool_state(p.status, p.healthy) for p in pools}
    alert_levels = {str(a.get("level") or "").upper() for a in alerts or []}
    if "error" in states or alert_levels & (CRITICAL_ALERT_LEVELS - {"ERROR"}):
        worst = "error"
    elif "warning" in states or alert_levels & {"WARNING", "ERROR"}:
        worst = "warning"
    else:
        worst = "ok"
    worst, worst_reason = with_alerts_read(worst, alerts)

    disk_map = _disk_topology_map(pools)
    space = {p.name: pool_space(p, datasets) for p in pools}

    # What the appliance did not give (the REST fallback has none of these, or the read
    # failed): it was answered as no alerts, stopped services and no tasks (E265).
    unread = [
        part
        for part, answer in (
            ("alerts", alerts),
            ("disk_temperatures", disk_temps),
            ("unused_disks", unused_disks),
            ("services", services),
            *data_protection.items(),
        )
        if answer is None
    ]

    return {
        "controller_id": str(controller.id),
        "name": controller.name,
        "host": controller.host,
        "transport": getattr(adapter, "_transport", None),
        "system": {
            "version": info.version,
            "hostname": info.hostname,
            "product": info.system_product,
            "serial": info.system_serial,
            "physmem": info.physmem,
            "uptime_seconds": info.uptime_seconds,
            "timezone": info.timezone,
        },
        "health": {
            "status": worst,
            "status_reason": worst_reason,
            "pool_count": len(pools),
            "alert_count": None if alerts is None else len(alerts),
            "critical_alert_count": (
                None if alerts is None else sum(1 for a in alerts if is_critical_alert(a))
            ),
        },
        "unread": unread,
        "alerts": alerts or [],
        "services": services or [],
        "data_protection": data_protection,
        "pools": [
            {
                "name": p.name,
                "status": p.status,
                "healthy": p.healthy,
                "size": size,
                "allocated": used,
                "free": free,
                "fragmentation": p.usage.fragmentation,
                "usage_percent": round(used / size * 100, 1) if size else 0.0,
                "is_decrypted": p.is_decrypted,
                "redundancy": _pool_redundancy(p.topology),
                "scrub": _scrub_summary(p.scan),
            }
            for p in pools
            for size, used, free in (space[p.name],)
        ],
        "disks": [
            {
                "name": d.name,
                "type": d.type,
                "model": d.model,
                "serial": d.serial,
                "size": d.size,
                # Resolve pool membership + ZFS status/errors from topology
                # (disk.query reports pool=None), and temperature from the
                # SMART feed.
                "pool": (disk_map.get(d.name, {}).get("pool")) or d.pool,
                "vdev_type": disk_map.get(d.name, {}).get("vdev_type"),
                "zfs_status": disk_map.get(d.name, {}).get("status"),
                "read_errors": disk_map.get(d.name, {}).get("read_errors"),
                "write_errors": disk_map.get(d.name, {}).get("write_errors"),
                "checksum_errors": disk_map.get(d.name, {}).get("checksum_errors"),
                "temperature_c": (disk_temps or {}).get(d.name),
                "transfermode": d.transfermode,
                # In no imported pool (``disk.details``): the boot disks are not,
                # though no listed pool names them (``pool.query`` leaves out
                # boot-pool). A new pool takes an unused disk without an
                # ``exported_pool`` (creating one would destroy that pool).
                # None: the appliance could not say.
                "unused": (d.name in unused_disks) if unused_disks is not None else None,
                "exported_pool": (unused_disks or {}).get(d.name, {}).get("exported_pool"),
            }
            for d in disks
        ],
        "datasets": [
            {
                "id": d.id,
                "name": d.name,
                "pool": d.pool,
                "type": d.type,
                "mountpoint": d.mountpoint,
                "encrypted": d.encrypted,
                "locked": d.locked,
                "used_bytes": d.usage.used_bytes,
                "available_bytes": d.usage.available_bytes,
                "quota_bytes": d.usage.quota_bytes,
            }
            for d in datasets
        ],
        "snapshot_count": len(snapshots),
        # The list itself, not just the count, so the Storage page can offer a
        # per-snapshot delete (a staged, dual-gated write). Capped to keep the
        # inventory response bounded on a box with thousands of snapshots; the
        # count above is the true total. The newest ones: the first 500 in the
        # appliance's own order could leave a new snapshot out (E514).
        "snapshots": [
            {
                "id": snap.id,
                "name": snap.name or snap.snapshot_name,
                "dataset": snap.dataset,
                "created_at": snap.created_at,
                "used_bytes": int(snap.properties.get("used", {}).get("parsed", 0) or 0)
                if isinstance(snap.properties.get("used"), dict)
                else 0,
            }
            for snap in sorted(snapshots, key=_snapshot_made, reverse=True)[:500]
        ],
    }
