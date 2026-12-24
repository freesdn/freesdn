# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
Gateway Orchestration — Distribution API
==========================================

Endpoints for triggering, monitoring, and rolling back
VLAN distributions across gateway devices.
"""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import CurrentUser, PermissionDeniedError, require_permissions
from app.core.site_access import assert_can_access_site
from app.core.url_secrets import reply_text
from app.db import get_session
from app.modules.gateway.models import DistributionStatus
from app.modules.gateway.schemas import (
    DistributionDetailResponse,
    DistributionListResponse,
    DistributionResponse,
    DistributionTriggerRequest,
)
from app.modules.gateway.services.canonical_service import CanonicalService, VLANNotFoundError
from app.modules.gateway.services.distribution_service import (
    DistributionError,
    DistributionLockError,
    DistributionService,
    DistributionUnconfirmedError,
)
from app.modules.gateway.services.role_map_service import RoleMapService
from app.services.adapter_staging import AdapterStagingService

router = APIRouter(prefix="/distribution", tags=["Gateway Distribution"])

RETRY_NOT_A_DISTRIBUTION = "Only a distribution or a rollback can be retried. Nothing was written"
RETRY_NOT_FAILED = "Only a failed distribution can be retried. Nothing was written"

Confirmed = Annotated[
    bool,
    Query(
        description="The answer to the 409 of type confirmation_required: a step may cut "
        "FreeSDN off from a router (MikroTik) and is made all the same."
    ),
]


def ask_to_confirm(exc: DistributionUnconfirmedError) -> HTTPException:
    from app.core.url_secrets import JudgedText
    from app.services.adapter_preflight_common import confirmation_required

    return confirmation_required(
        JudgedText(
            f"{reply_text(exc)}. Nothing was written; send it again with confirmed=true to proceed"
        ),
        confirm_with="confirmed",
    )


def _org_id(user) -> UUID:
    oid = getattr(user, "organization_id", None)
    if not oid:
        raise HTTPException(400, detail="Organization context required")
    return oid


async def refuse_distribution(current_user: CurrentUser, db: AsyncSession, stays: str) -> None:
    """For a route with a permission of its own that starts a distribution on the way:
    refuse it, before anything is stored, to who may not start one, and in read-only mode.
    There the distribution is refused later, when the route has stored its part as done.
    ``stays`` says what is as it was."""
    if not current_user.has_permission("gateway.distribute"):
        raise PermissionDeniedError("gateway.distribute")
    if await AdapterStagingService(db).read_only_now():
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            f"Read-only mode is on: nothing was sent and {stays}.",
        )


def _svc(session: Annotated[AsyncSession, Depends(get_session)]) -> DistributionService:
    return DistributionService(session)


def _canon(session: Annotated[AsyncSession, Depends(get_session)]) -> CanonicalService:
    return CanonicalService(session)


def _roles(session: Annotated[AsyncSession, Depends(get_session)]) -> RoleMapService:
    return RoleMapService(session)


# ── GET  /gateway/distribution ──────────────────────────────────────────


@router.get("", response_model=DistributionListResponse)
async def list_distributions(
    current_user: Annotated[CurrentUser, Depends(require_permissions("gateway.view"))],
    svc: Annotated[DistributionService, Depends(_svc)],
    site_id: UUID | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    """List distribution records, optionally filtered."""
    org_id = _org_id(current_user)
    if site_id:
        assert_can_access_site(current_user, site_id)
    # Per-user site grant is enforced inside
    # ``list_distributions`` via the request-scoped ``current_user_var``
    # (site_scope_filter folded into the SQL), so a site-limited caller never
    # receives sibling-site rows and ``total`` is correct for pagination.
    items, total = await svc.list_distributions(
        org_id,
        site_id=site_id,
        status=None,
        limit=limit,
        offset=offset,
    )
    return DistributionListResponse(
        items=[DistributionResponse.model_validate(r) for r in items],
        total=total,
        limit=limit,
        offset=offset,
    )


# ── GET  /gateway/distribution/{record_id} ──────────────────────────────


@router.get("/{record_id}", response_model=DistributionDetailResponse)
async def get_distribution(
    record_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("gateway.view"))],
    svc: Annotated[DistributionService, Depends(_svc)],
):
    """Get a single distribution record with step details.

    Returns DistributionDetailResponse, which is what the docstring has always
    promised. It used to declare ``DistributionResponse`` -- the LIST shape --
    which has no ``step_results``, ``plan`` or ``rollback_plan``, so FastAPI
    stripped every one of them from the response.

    ``DistributionDetailResponse`` was therefore referenced by nothing at all,
    and the Distribution Log's per-row expander in the UI reads
    ``dist.step_results``: always undefined, so the panel rendered empty on
    every distribution, successful or failed. Which tier failed, on which
    device, with what error -- the entire point of the log -- was unreachable.

    The list endpoint keeps the slim shape deliberately: step_results is a
    JSONB blob per row and does not belong in a paginated log.
    """
    org_id = _org_id(current_user)
    record = await svc.get_distribution(record_id, org_id=org_id)
    if record is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Distribution not found")
    assert_can_access_site(current_user, record.site_id, detail="Distribution not found")
    return DistributionDetailResponse.model_validate(record)


# ── POST  /gateway/distribution/trigger ─────────────────────────────────


@router.post("/trigger", response_model=DistributionResponse, status_code=status.HTTP_201_CREATED)
async def trigger_distribution(
    body: DistributionTriggerRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("gateway.distribute"))],
    svc: Annotated[DistributionService, Depends(_svc)],
    canon: Annotated[CanonicalService, Depends(_canon)],
    roles: Annotated[RoleMapService, Depends(_roles)],
    confirmed: Confirmed = False,
):
    """Trigger a new VLAN distribution for a site."""
    org_id = _org_id(current_user)
    assert_can_access_site(current_user, body.site_id)
    try:
        vlan = await canon.get_vlan(body.vlan_id, org_id=org_id)
    except VLANNotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "VLAN not found")
    role_map = await roles.get_role_map(body.site_id, org_id=org_id)
    if role_map is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No role map for this site")
    try:
        record = await svc.distribute_vlan(
            vlan=vlan,
            role_map=role_map,
            triggered_by=current_user.id,
            confirmed=confirmed,
        )
        return DistributionResponse.model_validate(record)
    except DistributionUnconfirmedError as exc:
        raise ask_to_confirm(exc)
    except DistributionLockError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, reply_text(exc))
    except DistributionError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, reply_text(exc))


# ── POST  /gateway/distribution/{record_id}/retry ───────────────────────


@router.post("/{record_id}/retry", response_model=DistributionResponse)
async def retry_distribution(
    record_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("gateway.distribute"))],
    svc: Annotated[DistributionService, Depends(_svc)],
    canon: Annotated[CanonicalService, Depends(_canon)],
    roles: Annotated[RoleMapService, Depends(_roles)],
    confirmed: Confirmed = False,
):
    """Retry a failed distribution from the last failed step."""
    org_id = _org_id(current_user)
    record = await svc.get_distribution(record_id, org_id=org_id)
    if record is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Distribution not found")
    assert_can_access_site(current_user, record.site_id, detail="Distribution not found")
    if record.action == "delete":
        # A failed rollback is retried as a removal of what is still left.
        try:
            undo = await svc.retry_removal(
                record, triggered_by=current_user.id, confirmed=confirmed
            )
        except DistributionUnconfirmedError as exc:
            raise ask_to_confirm(exc)
        except DistributionLockError as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, reply_text(exc))
        except DistributionError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, reply_text(exc))
        return DistributionResponse.model_validate(undo)
    if record.action != "create":
        raise HTTPException(status.HTTP_400_BAD_REQUEST, RETRY_NOT_A_DISTRIBUTION)
    if record.status != DistributionStatus.FAILED:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, RETRY_NOT_FAILED)
    try:
        vlan = await canon.get_vlan(record.resource_id, org_id=org_id)
    except VLANNotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "VLAN no longer exists")
    role_map = await roles.get_role_map(record.site_id, org_id=org_id)
    if role_map is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No role map for this site")
    try:
        new_record = await svc.distribute_vlan(
            vlan=vlan,
            role_map=role_map,
            triggered_by=current_user.id,
            retries=record,
            confirmed=confirmed,
        )
        return DistributionResponse.model_validate(new_record)
    except DistributionUnconfirmedError as exc:
        raise ask_to_confirm(exc)
    except (DistributionLockError, DistributionError) as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, reply_text(exc))


# ── POST  /gateway/distribution/{record_id}/rollback ────────────────────


@router.post("/{record_id}/rollback", response_model=DistributionResponse)
async def rollback_distribution(
    record_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("gateway.distribute"))],
    svc: Annotated[DistributionService, Depends(_svc)],
    confirmed: Confirmed = False,
):
    """Undo a VLAN distribution: remove what its own steps created, nothing else.

    Paused in 26.12.0 (the old rollback removed the VLAN by its number and name);
    since 27.01 the undo is built from the distribution's step results and runs as
    a new removal record, which this answers with (``DistributionService.
    rollback_distribution``). Its step results say what was removed and what was
    left in place, and why.
    """
    org_id = _org_id(current_user)
    record = await svc.get_distribution(record_id, org_id=org_id)
    if record is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Distribution not found")
    assert_can_access_site(current_user, record.site_id, detail="Distribution not found")
    try:
        undo = await svc.rollback_distribution(
            record, triggered_by=current_user.id, confirmed=confirmed
        )
    except DistributionUnconfirmedError as exc:
        raise ask_to_confirm(exc)
    except DistributionLockError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, reply_text(exc))
    except DistributionError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, reply_text(exc))
    return DistributionResponse.model_validate(undo)
