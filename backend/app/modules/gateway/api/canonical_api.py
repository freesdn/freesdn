# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
Gateway Orchestration — Canonical Resource API
================================================

CRUD endpoints for canonical VLANs, DHCP scopes/reservations,
DNS records, and address groups.
"""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import CurrentUser, get_current_active_user, require_permissions
from app.core.query import MAX_PAGE
from app.core.url_secrets import JudgedText, reply_text
from app.db import get_session
from app.modules.gateway.schemas import (
    CanonicalVLANCreate,
    CanonicalVLANDetailResponse,
    CanonicalVLANListResponse,
    CanonicalVLANResponse,
    CanonicalVLANUpdate,
    DHCPReservationCreate,
    DHCPReservationResponse,
    DHCPScopeCreate,
    DHCPScopeResponse,
    DNSRecordCreate,
    DNSRecordResponse,
    DNSRecordUpdate,
)
from app.modules.gateway.services.canonical_service import (
    CanonicalService,
    CanonicalValueError,
    DHCPReservationConflictError,
    DHCPReservationNotFoundError,
    DNSRecordConflictError,
    DNSRecordNotFoundError,
    SiteNotInOrgError,
    VLANConflictError,
    VLANNotFoundError,
    VLANTemplateNotFoundError,
)
from app.modules.gateway.services.distribution_service import DistributionService
from app.services.adapter_preflight_common import confirmation_required

router = APIRouter(tags=["Gateway Canonical Resources"])


def _org_id(user) -> UUID:
    oid = getattr(user, "organization_id", None)
    if not oid:
        raise HTTPException(400, detail="Organization context required")
    return oid


def _assert_can_access_site(user, site_id) -> None:
    """a site-limited user must not push canonical config to a site
    outside their UserSiteAccess grant. No-op for org/super admins and users
    with no grants (CurrentUser.is_site_limited handles that)."""
    from app.core.site_access import assert_can_access_site as _held_to_the_request

    # A site the caller sees and whose grant does not reach the request's need (a push
    # through a grant that only reads) is a 403 (S3).
    _held_to_the_request(user, site_id, detail="Site not found")


def _svc(
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(get_current_active_user)],
) -> CanonicalService:
    # thread the authenticated caller so the service can
    # apply the per-user site grant to list queries and to
    # object read / create-by-reference paths. No-op for super/org admins.
    return CanonicalService(session, current_user=current_user)


# =====================================================================
# Canonical VLANs
# =====================================================================


@router.get("/vlans", response_model=CanonicalVLANListResponse)
async def list_vlans(
    current_user: Annotated[CurrentUser, Depends(require_permissions("gateway.view"))],
    svc: Annotated[CanonicalService, Depends(_svc)],
    site_id: UUID | None = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    """List canonical VLANs, optionally filtered by site or org."""
    org_id = _org_id(current_user)
    _assert_can_access_site(current_user, site_id)  # validate explicit param
    items, total = await svc.list_vlans(
        org_id,
        site_id=site_id,
        limit=limit,
        offset=offset,
    )
    return CanonicalVLANListResponse(
        items=[CanonicalVLANResponse.model_validate(v) for v in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/vlans/{vlan_id}", response_model=CanonicalVLANDetailResponse)
async def get_vlan(
    vlan_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("gateway.view"))],
    svc: Annotated[CanonicalService, Depends(_svc)],
):
    """Get a VLAN with its DHCP scopes, DNS records, and address groups."""
    org_id = _org_id(current_user)
    try:
        vlan = await svc.get_vlan(vlan_id, org_id=org_id)
    except VLANNotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "VLAN not found")
    return vlan


@router.post("/vlans", response_model=CanonicalVLANResponse, status_code=status.HTTP_201_CREATED)
async def create_vlan(
    body: CanonicalVLANCreate,
    current_user: Annotated[CurrentUser, Depends(require_permissions("gateway.manage_vlans"))],
    svc: Annotated[CanonicalService, Depends(_svc)],
):
    """Create a new canonical VLAN definition."""
    org_id = _org_id(current_user)
    _assert_can_access_site(current_user, getattr(body, "site_id", None))
    try:
        vlan = await svc.create_vlan(org_id, **body.model_dump(exclude_unset=True))
        return CanonicalVLANResponse.model_validate(vlan)
    except VLANConflictError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, reply_text(exc))
    except CanonicalValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, reply_text(exc))
    except SiteNotInOrgError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Site not found")
    except VLANTemplateNotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Template not found") from None


@router.patch("/vlans/{vlan_id}", response_model=CanonicalVLANResponse)
async def update_vlan(
    vlan_id: UUID,
    body: CanonicalVLANUpdate,
    current_user: Annotated[CurrentUser, Depends(require_permissions("gateway.manage_vlans"))],
    svc: Annotated[CanonicalService, Depends(_svc)],
):
    """Update an existing canonical VLAN."""
    org_id = _org_id(current_user)
    try:
        existing = await svc.get_vlan(vlan_id, org_id=org_id)
        _assert_can_access_site(current_user, existing.site_id)
        vlan = await svc.update_vlan(vlan_id, org_id=org_id, **body.model_dump(exclude_unset=True))
        return CanonicalVLANResponse.model_validate(vlan)
    except VLANNotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "VLAN not found")
    except CanonicalValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, reply_text(exc))


@router.delete("/vlans/{vlan_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_vlan(
    vlan_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("gateway.manage_vlans"))],
    svc: Annotated[CanonicalService, Depends(_svc)],
    confirmed: Annotated[
        bool,
        Query(
            description="The answer to the 409 of type confirmation_required: the VLAN was "
            "distributed, and is deleted in FreeSDN alone."
        ),
    ] = False,
):
    """Delete a canonical VLAN in FreeSDN. It is removed from no device: that is what the
    rollback of its distribution does."""
    org_id = _org_id(current_user)
    try:
        existing = await svc.get_vlan(vlan_id, org_id=org_id)
        _assert_can_access_site(current_user, existing.site_id)
        if not confirmed and (names := await DistributionService(svc.db).distributed_to(existing)):
            # It was deleted without a word, and stayed on them (E1241).
            raise confirmation_required(
                JudgedText(
                    f"This VLAN was distributed to {reply_text(', '.join(names))}, and deleting "
                    "it here removes nothing there. To remove it there too, roll back its "
                    "distribution first. Nothing was deleted; send it again with "
                    "confirmed=true to delete it in FreeSDN alone"
                ),
                confirm_with="confirmed",
            )
        await svc.delete_vlan(vlan_id, org_id=org_id)
    except VLANNotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "VLAN not found")


# =====================================================================
# DHCP Scopes & Reservations
# =====================================================================


@router.get("/dhcp/scopes", response_model=list[DHCPScopeResponse])
async def list_dhcp_scopes(
    current_user: Annotated[CurrentUser, Depends(require_permissions("gateway.view"))],
    svc: Annotated[CanonicalService, Depends(_svc)],
    site_id: UUID | None = None,
    limit: int = Query(500, ge=1, le=2000),
    offset: int = Query(0, ge=0, le=MAX_PAGE),
):
    """List the DHCP scopes of the VLANs, optionally filtered by site, newest first. As many
    rows as ``limit``: there may be more, from ``offset`` + ``limit`` on."""
    org_id = _org_id(current_user)
    _assert_can_access_site(current_user, site_id)  # validate explicit param
    scopes, _total = await svc.list_dhcp_scopes(org_id, site_id=site_id, limit=limit, offset=offset)
    return [DHCPScopeResponse.model_validate(s) for s in scopes]


@router.post(
    "/dhcp/scopes",
    response_model=DHCPScopeResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_dhcp_scope(
    body: DHCPScopeCreate,
    current_user: Annotated[CurrentUser, Depends(require_permissions("gateway.manage_dhcp"))],
    svc: Annotated[CanonicalService, Depends(_svc)],
):
    """Create a DHCP scope for a canonical VLAN."""
    org_id = _org_id(current_user)
    try:
        scope = await svc.create_dhcp_scope(org_id, **body.model_dump(exclude_unset=True))
    except VLANNotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "VLAN not found") from None
    except CanonicalValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, reply_text(exc)) from None
    return DHCPScopeResponse.model_validate(scope)


@router.post(
    "/dhcp/reservations",
    response_model=DHCPReservationResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_dhcp_reservation(
    body: DHCPReservationCreate,
    current_user: Annotated[CurrentUser, Depends(require_permissions("gateway.manage_dhcp"))],
    svc: Annotated[CanonicalService, Depends(_svc)],
):
    """Note a static DHCP reservation for a VLAN. FreeSDN only keeps it: it is not sent to a
    gateway, and a distribution of the VLAN leaves it out. To make one on the gateway, use the
    gateway's own DHCP static mappings."""
    org_id = _org_id(current_user)
    try:
        reservation = await svc.create_dhcp_reservation(
            org_id, **body.model_dump(exclude_unset=True)
        )
    except VLANNotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "VLAN not found")
    except DHCPReservationConflictError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, reply_text(exc)) from None
    except CanonicalValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, reply_text(exc)) from None
    return DHCPReservationResponse.model_validate(reservation)


@router.delete(
    "/dhcp/reservations/{reservation_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_dhcp_reservation(
    reservation_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("gateway.manage_dhcp"))],
    svc: Annotated[CanonicalService, Depends(_svc)],
):
    """Delete a DHCP reservation from FreeSDN. It was sent to no gateway."""
    org_id = _org_id(current_user)
    try:
        await svc.delete_dhcp_reservation(reservation_id, org_id=org_id)
    except DHCPReservationNotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "DHCP reservation not found") from None


# =====================================================================
# DNS Records
# =====================================================================


@router.get("/dns/records", response_model=list[DNSRecordResponse])
async def list_dns_records(
    current_user: Annotated[CurrentUser, Depends(require_permissions("gateway.view"))],
    svc: Annotated[CanonicalService, Depends(_svc)],
    site_id: UUID | None = None,
    limit: int = Query(500, ge=1, le=2000),
    offset: int = Query(0, ge=0, le=MAX_PAGE),
):
    """List the DNS records FreeSDN keeps, optionally filtered by site, by name. As many rows
    as ``limit``: there may be more, from ``offset`` + ``limit`` on."""
    org_id = _org_id(current_user)
    _assert_can_access_site(current_user, site_id)  # validate explicit param
    records, _total = await svc.list_dns_records(
        org_id, site_id=site_id, limit=limit, offset=offset
    )
    return [DNSRecordResponse.model_validate(r) for r in records]


@router.post(
    "/dns/records",
    response_model=DNSRecordResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_dns_record(
    body: DNSRecordCreate,
    current_user: Annotated[CurrentUser, Depends(require_permissions("gateway.manage_dns"))],
    svc: Annotated[CanonicalService, Depends(_svc)],
):
    """Note a DNS record for a site. FreeSDN only keeps it: it is not sent to a gateway. The
    drift check says when the site's brain has no such name. To make one on the gateway, use
    the gateway's own DNS overrides."""
    org_id = _org_id(current_user)
    _assert_can_access_site(current_user, getattr(body, "site_id", None))
    try:
        record = await svc.create_dns_record(org_id, **body.model_dump(exclude_unset=True))
    except SiteNotInOrgError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Site not found")
    except CanonicalValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, reply_text(exc)) from None
    except DNSRecordConflictError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, reply_text(exc)) from None
    return DNSRecordResponse.model_validate(record)


@router.patch("/dns/records/{record_id}", response_model=DNSRecordResponse)
async def update_dns_record(
    record_id: UUID,
    body: DNSRecordUpdate,
    current_user: Annotated[CurrentUser, Depends(require_permissions("gateway.manage_dns"))],
    svc: Annotated[CanonicalService, Depends(_svc)],
):
    """Change a DNS record FreeSDN keeps. Nothing is sent to a gateway."""
    org_id = _org_id(current_user)
    try:
        record = await svc.update_dns_record(
            record_id, org_id=org_id, **body.model_dump(exclude_unset=True)
        )
        return DNSRecordResponse.model_validate(record)
    except DNSRecordNotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "DNS record not found")
    except CanonicalValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, reply_text(exc)) from None
    except DNSRecordConflictError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, reply_text(exc)) from None


@router.delete("/dns/records/{record_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_dns_record(
    record_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("gateway.manage_dns"))],
    svc: Annotated[CanonicalService, Depends(_svc)],
):
    """Delete a DNS record from FreeSDN. It was sent to no gateway."""
    org_id = _org_id(current_user)
    try:
        await svc.delete_dns_record(record_id, org_id=org_id)
    except DNSRecordNotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "DNS record not found") from None
