# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Organization Endpoints
====================================

Organization management endpoints including dashboard, user site access.
"""

from datetime import UTC
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select, true
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import get_current_active_user
from app.core.dependencies import is_unscoped_org_admin, is_unscoped_superuser
from app.core.organization_access import (
    close_retired_organization_sockets,
    organization_holds_last_super_admin,
    sign_out_organization_members,
)
from app.core.required_fields import refuse_null
from app.core.site_access import site_scope_filter
from app.core.user_lifecycle import lock_user_lifecycle
from app.db import get_session
from app.models import Controller, Device, Organization, Site, User, UserSiteAccess
from app.models.devices import STATE_NOT_KNOWN
from app.schemas import (
    OrganizationCreate,
    OrganizationDashboard,
    OrganizationResponse,
    OrganizationUpdate,
    OrganizationWithStats,
    PaginatedResponse,
    SiteResponse,
    SiteWithStats,
    UserSiteAccessBulk,
    UserSiteAccessCreate,
    UserSiteAccessResponse,
)
from app.services.audit import ResourceType, log_request_change

router = APIRouter()


def require_super_admin(current_user: User) -> User:
    """Require an UNSCOPED super admin (platform write).

    this gates org create/delete — platform-global tenant mutations.
    A deliberately-narrowed (scoped) super_admin API key must never create or
    delete tenants, so a scoped credential is rejected even though its role is
    super_admin (mirrors the security.py block/unblock write gate).
    """
    if not is_unscoped_superuser(current_user):  # rejects all scoped keys
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Super admin privileges required",
        )
    return current_user


async def _record_organization_change(
    session: AsyncSession,
    request: Request | None,
    actor: User,
    org: Organization,
    action: str,
    changes: dict[str, Any] | None = None,
) -> None:
    """Record who made, changed or deleted an organization: nothing did (E1006)."""
    await log_request_change(
        session,
        request,
        actor=actor,
        action=f"organization.{action}",
        resource_type=ResourceType.ORGANIZATION,
        resource=org,
        organization_id=org.id,
        changes=changes,
    )


@router.get("/", response_model=PaginatedResponse)
async def list_organizations(
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=200),
) -> Any:
    """
    List organizations with pagination.

    - Super admins see all organizations
    - Other users see only their organization
    """
    query = select(Organization).where(Organization.deleted_at.is_(None))

    # Non-super admins only see their organization. a SCOPED super_admin
    # key (without 'audit:read') is treated as org-scoped here too — it must not
    # enumerate every tenant beyond its declared scope.
    if not is_unscoped_superuser(current_user):
        if current_user.organization_id:
            query = query.where(Organization.id == current_user.organization_id)
        else:
            return PaginatedResponse.create(items=[], total=0, page=page, per_page=per_page)

    # Get total count
    count_query = select(func.count()).select_from(query.subquery())
    total = await session.scalar(count_query) or 0

    # Get paginated results
    offset = (page - 1) * per_page
    result = await session.execute(query.order_by(Organization.name).offset(offset).limit(per_page))
    orgs = result.scalars().all()

    # Per-org stats for the page (site_count / user_count) — the list table
    # surfaces these, and the FE reads them top-level. Grouped to avoid an
    # N+1 of per-row scalar counts.
    from app.models import Site

    org_ids = [o.id for o in orgs]
    site_counts: dict[Any, int] = {}
    user_counts: dict[Any, int] = {}
    if org_ids:
        site_rows = await session.execute(
            select(Site.organization_id, func.count())
            .where(
                Site.organization_id.in_(org_ids),
                Site.deleted_at.is_(None),
                # (R14): a site-limited member viewing their own org
                # must see only granted sites in the rollup count (no-op for
                # super/org-admin).
                site_scope_filter(current_user, Site.id),
            )
            .group_by(Site.organization_id)
        )
        site_counts = dict(site_rows.all())
        user_rows = await session.execute(
            select(User.organization_id, func.count())
            .where(User.organization_id.in_(org_ids), User.deleted_at.is_(None))
            .group_by(User.organization_id)
        )
        user_counts = dict(user_rows.all())

    return PaginatedResponse.create(
        items=[
            OrganizationWithStats(
                **OrganizationResponse.model_validate(o).model_dump(),
                site_count=site_counts.get(o.id, 0),
                user_count=user_counts.get(o.id, 0),
            )
            for o in orgs
        ],
        total=total,
        page=page,
        per_page=per_page,
    )


@router.post("/", response_model=OrganizationResponse, status_code=status.HTTP_201_CREATED)
async def create_organization(
    org_data: OrganizationCreate,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
    request: Request = None,  # type: ignore[assignment]
) -> Any:
    """Create a new organization (super admin only)."""
    require_super_admin(current_user)

    # Check slug uniqueness among LIVE orgs only — the unique index is partial
    # (deleted_at IS NULL), so a slug freed by a soft-deleted org is reusable.
    result = await session.execute(
        select(Organization).where(
            Organization.slug == org_data.slug, Organization.deleted_at.is_(None)
        )
    )
    if result.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Organization slug already exists",
        )

    org = Organization(
        name=org_data.name,
        slug=org_data.slug,
        description=org_data.description,
        contact_email=org_data.contact_email,
        contact_phone=org_data.contact_phone,
        settings=org_data.settings,
        created_by=current_user.id,
    )

    session.add(org)
    # Defense-in-depth on the SELECT-then-INSERT race: two concurrent
    # super_admin POSTs with the same slug would both pass the
    # uniqueness check above; only one wins the DB unique constraint.
    # Previously the loser bubbled IntegrityError → 500.
    try:
        await session.flush()
    except IntegrityError as exc:
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Organization slug already exists",
        ) from exc
    await session.refresh(org)
    await _record_organization_change(session, request, current_user, org, "create")

    return org


@router.get("/{org_id}", response_model=OrganizationWithStats)
async def get_organization(
    org_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    """Get organization by ID with statistics."""
    # Check access. a SCOPED super_admin key (without 'audit:read') is
    # treated as org-scoped — it may only read its own organization, not an
    # arbitrary tenant by id.
    if not is_unscoped_superuser(current_user) and current_user.organization_id != org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied",
        )

    result = await session.execute(
        select(Organization).where(
            Organization.id == org_id,
            Organization.deleted_at.is_(None),
        )
    )
    org = result.scalar_one_or_none()

    if not org:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Organization not found",
        )

    # Get statistics
    from app.models import Site

    # (R14): fold the per-user site grant into the site-derived
    # counts so a site-limited org member only sees granted sites (same class as
    # the /dashboard fix). site_scope_filter is a no-op for super/org-admin and
    # fail-closed for a grant-less site-limited caller. user_count is org-level.
    site_count = (
        await session.scalar(
            select(func.count()).where(
                Site.organization_id == org_id,
                Site.deleted_at.is_(None),
                site_scope_filter(current_user, Site.id),
            )
        )
        or 0
    )

    user_count = (
        await session.scalar(
            select(func.count()).where(
                User.organization_id == org_id,
                User.deleted_at.is_(None),
            )
        )
        or 0
    )

    return OrganizationWithStats(
        **OrganizationResponse.model_validate(org).model_dump(),
        site_count=site_count,
        user_count=user_count,
        device_count=await session.scalar(
            select(func.count())
            .select_from(Device)
            .join(Site, Device.site_id == Site.id)
            .where(
                Site.organization_id == org_id,
                Device.deleted_at.is_(None),
                Site.deleted_at.is_(None),
                site_scope_filter(current_user, Site.id),
            )
        )
        or 0,
    )


# Written by setup, never by a settings edit (the setup wizard's
# double-finalization guard reads setup_completed).
_SERVER_OWNED_SETTINGS = frozenset({"setup_completed", "setup_completed_at"})


def _merged_settings(
    current: dict[str, Any] | None, incoming: dict[str, Any], *, may_set_tier: bool
) -> dict[str, Any]:
    """A settings PATCH merges into the organization's settings.

    A key sent as null is removed (JSON merge patch). The whole object used to
    be replaced, so every edit from the Organizations page, which sends only
    the fields it shows, dropped setup_completed and, for a super admin, the
    tier. ``tier`` drives the quotas (_check_quota reads settings["tier"]): only
    a super admin may change it, so a tier=unlimited PATCH cannot defeat them.
    Server-owned keys are never taken from the request.
    """
    merged = dict(current or {})
    for key, value in incoming.items():
        if key in _SERVER_OWNED_SETTINGS or (key == "tier" and not may_set_tier):
            continue
        if value is None:
            merged.pop(key, None)
        else:
            merged[key] = value
    return merged


@router.patch("/{org_id}", response_model=OrganizationResponse)
async def update_organization(
    org_id: UUID,
    org_data: OrganizationUpdate,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
    request: Request = None,  # type: ignore[assignment]
) -> Any:
    """Update organization."""
    # Check access — super_admin OR (org_admin AND org matches).
    # Original line relied on Python operator precedence
    # (``and`` binds tighter than ``or``) which gave the right
    # answer but was hard to read. Parens make the intent explicit.
    # a SCOPED super_admin key is not treated as platform-super here —
    # it must fall to the own-org check (no cross-tenant org-settings mutation).
    is_super = is_unscoped_superuser(current_user)
    # CONV-002: use the SCOPE-AWARE helper, not raw role== — a deliberately
    # narrowed scoped key owned by an org_admin must NOT update org settings via
    # its owner's role (is_unscoped_org_admin returns False for any scoped key).
    is_own_org_admin = (
        is_unscoped_org_admin(current_user) and current_user.organization_id == org_id
    )
    if not (is_super or is_own_org_admin):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied",
        )

    result = await session.execute(
        select(Organization).where(
            Organization.id == org_id,
            Organization.deleted_at.is_(None),
        )
    )
    org = result.scalar_one_or_none()

    if not org:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Organization not found",
        )

    # Update fields — block sensitive/system fields
    _BLOCKED_ORG_FIELDS = {
        "id",
        "slug",
        "created_at",
        "deleted_at",
        "created_by",
    }
    update_data = org_data.model_dump(exclude_unset=True)

    # Switching an organization off signs out every member (see
    # app.core.organization_access), so it is a platform decision like delete.
    # An org admin who did it would lock the whole organization out, themselves
    # included, with no way back. The settings form always sends the current
    # value, so only an actual change is refused.
    switching = False
    if "is_active" in update_data and update_data["is_active"] != org.is_active:
        if update_data["is_active"] is None:
            update_data.pop("is_active")
        elif not is_super:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only a super admin can deactivate or reactivate an organization",
            )
        else:
            switching = True

    # Settings merge into what the organization has (see _merged_settings).
    if "settings" in update_data:
        if isinstance(update_data["settings"], dict):
            update_data["settings"] = _merged_settings(
                org.settings, update_data["settings"], may_set_tier=is_super
            )
        else:
            update_data.pop("settings")
    refuse_null(update_data, Organization)

    changed = []
    for field, value in update_data.items():
        if field in _BLOCKED_ORG_FIELDS:
            continue
        if getattr(org, field) != value:
            changed.append(field)
        setattr(org, field, value)

    org.updated_by = current_user.id
    if switching:
        # Deactivating takes effect at once: the auth paths already refuse
        # members of an inactive organization, and the bump keeps their old
        # tokens dead if it is reactivated later. Reactivating revokes again:
        # an organization retired by a release that did not sign members out
        # still has live tokens from before, which must not come back.
        await sign_out_organization_members(session, org.id, readmitted=org.is_active)
    # After the members' rows are locked: whoever holds one of them may wait for the audit
    # chain. Names only, and for the switch which way it went.
    changes: dict[str, Any] = {"changed": sorted(changed)}
    if switching:
        changes["is_active"] = org.is_active
    await _record_organization_change(session, request, current_user, org, "update", changes)
    if switching:
        # Committed before the sockets close, so their reconnect is refused.
        await session.commit()
        await close_retired_organization_sockets(org.id)
    await session.flush()
    await session.refresh(org)

    return org


@router.delete("/{org_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_organization(
    org_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
    request: Request = None,  # type: ignore[assignment]
) -> None:
    """Soft delete organization (super admin only).

    Signs out every member at once. Super admins are not signed out (they
    manage every organization), and the organization holding the last active
    super admin cannot be deleted.
    """
    require_super_admin(current_user)

    # Serialize with user disable/demote/delete, which count super admins under
    # the same lock: the last-super-admin check below must not race them.
    await lock_user_lifecycle(session)
    result = await session.execute(
        select(Organization)
        .where(
            Organization.id == org_id,
            Organization.deleted_at.is_(None),
        )
        # Not against rows that only refer to it: a member's sign-in holds the audit chain,
        # which the record below waits for, while its security event does that (E1006).
        .with_for_update(key_share=True)
    )
    org = result.scalar_one_or_none()

    if not org:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Organization not found",
        )

    if await organization_holds_last_super_admin(session, org.id):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Cannot delete the organization that holds the last active super admin "
                "account. The appliance would be left with no super admin outside a "
                "deleted organization."
            ),
        )

    # Soft delete
    from datetime import datetime

    org.deleted_at = datetime.now(UTC)
    # Background jobs that select organizations by is_active alone (sync,
    # discovery, notifications) must stop for a deleted one too, as
    # OrganizationService.delete_organization already did.
    org.is_active = False
    org.updated_by = current_user.id
    await sign_out_organization_members(session, org.id)
    await _record_organization_change(session, request, current_user, org, "delete")
    await session.commit()
    await close_retired_organization_sockets(org.id)


# ===========================================
# Organization Dashboard
# ===========================================


@router.get("/{org_id}/dashboard", response_model=OrganizationDashboard)
async def get_organization_dashboard(
    org_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    """
    Rich organisation dashboard with aggregated statistics and recent sites.

    Returns counts for sites, users, controllers, devices (total + online)
    plus the 5 most recently updated sites with their own stats.
    """
    # Access check. a SCOPED super_admin key (without 'audit:read') is
    # treated as org-scoped — it may only read its own org dashboard.
    if not is_unscoped_superuser(current_user) and current_user.organization_id != org_id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="Access denied")

    # Load org
    org = (
        await session.execute(
            select(Organization).where(
                Organization.id == org_id,
                Organization.deleted_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if not org:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Organization not found")

    # Aggregate counts ── single round-trip via scalar subqueries.
    # (R14): a site-limited org member must not see org-wide
    # rollups across sibling sites. AND the per-user site grant into every
    # site-derived counter (site_scope_filter is a no-op for super/org-admin
    # and fail-closed for a site-limited caller with no grants). user_count is
    # org-level (no site dimension), so it stays org-scoped.
    _site_grant = site_scope_filter(current_user, Site.id)
    site_count = (
        await session.scalar(
            select(func.count()).where(
                Site.organization_id == org_id,
                Site.deleted_at.is_(None),
                _site_grant,
            )
        )
        or 0
    )

    user_count = (
        await session.scalar(
            select(func.count()).where(User.organization_id == org_id, User.deleted_at.is_(None))
        )
        or 0
    )

    controller_count = (
        await session.scalar(
            select(func.count())
            .select_from(Controller)
            .join(Site, Controller.site_id == Site.id)
            .where(
                Site.organization_id == org_id,
                Controller.deleted_at.is_(None),
                Controller.no_pbx_pair(),
                Site.deleted_at.is_(None),
                site_scope_filter(current_user, Site.id),
            )
        )
        or 0
    )

    device_count = (
        await session.scalar(
            select(func.count())
            .select_from(Device)
            .join(Site, Device.site_id == Site.id)
            .where(
                Site.organization_id == org_id,
                Device.deleted_at.is_(None),
                Site.deleted_at.is_(None),
                site_scope_filter(current_user, Site.id),
            )
        )
        or 0
    )

    online_device_count, unknown_device_count = (
        await session.execute(
            select(
                func.count().filter(Device.status == "online"),
                func.count().filter(Device.status.in_(STATE_NOT_KNOWN)),
            )
            .select_from(Device)
            .join(Site, Device.site_id == Site.id)
            .where(
                Site.organization_id == org_id,
                Device.deleted_at.is_(None),
                Site.deleted_at.is_(None),
                site_scope_filter(current_user, Site.id),
            )
        )
    ).one()

    # Recent 5 sites with per-site stats
    ctrl_sub = (
        select(func.count())
        .where(
            Controller.site_id == Site.id,
            Controller.deleted_at.is_(None),
            Controller.no_pbx_pair(),
        )
        .correlate(Site)
        .scalar_subquery()
        .label("controller_count")
    )
    dev_sub = (
        select(func.count())
        .where(Device.site_id == Site.id, Device.deleted_at.is_(None))
        .correlate(Site)
        .scalar_subquery()
        .label("device_count")
    )
    online_sub = (
        select(func.count())
        .where(Device.site_id == Site.id, Device.deleted_at.is_(None), Device.status == "online")
        .correlate(Site)
        .scalar_subquery()
        .label("online_device_count")
    )
    unknown_sub = (
        select(func.count())
        .where(
            Device.site_id == Site.id,
            Device.deleted_at.is_(None),
            Device.status.in_(STATE_NOT_KNOWN),
        )
        .correlate(Site)
        .scalar_subquery()
        .label("unknown_device_count")
    )
    recent_rows = (
        await session.execute(
            select(Site, ctrl_sub, dev_sub, online_sub, unknown_sub)
            .where(
                Site.organization_id == org_id,
                Site.deleted_at.is_(None),
                site_scope_filter(current_user, Site.id),
            )
            .order_by(Site.updated_at.desc().nullslast())
            .limit(5)
        )
    ).all()

    recent_sites = [
        SiteWithStats(
            **SiteResponse.model_validate(s).model_dump(),
            controller_count=c or 0,
            device_count=d or 0,
            online_device_count=o or 0,
            unknown_device_count=u or 0,
        )
        for s, c, d, o, u in recent_rows
    ]

    return OrganizationDashboard(
        **OrganizationResponse.model_validate(org).model_dump(),
        site_count=site_count,
        user_count=user_count,
        controller_count=controller_count,
        device_count=device_count,
        online_device_count=online_device_count,
        unknown_device_count=unknown_device_count,
        recent_sites=recent_sites,
    )


# ===========================================
# User ↔ Site Access Management
# ===========================================


async def _locked_site_access_parents(
    session: AsyncSession,
    request: Request,
    current_user: Any,
    org_id: UUID,
    user_id: UUID,
    site_ids: list[UUID],
    *,
    missing_status: int,
    deleted_too: bool = False,
) -> User:
    """Serialize built-in grant changes and refresh ownership after real waits.

    Reuse the qualified lifecycle/target/credential guard rather than calling
    API-key authentication, which would commit usage and release these locks.
    A second check covers the later Site waits as well. Core user-profile and
    account restoration join the same lifecycle boundary before resource locks.
    Returns the target user, locked. ``deleted_too`` accepts deleted sites.
    """
    from app.api.v1.endpoints.users import _locked_mutation_target

    target = await _locked_mutation_target(session, request, current_user, user_id)
    if target.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="User not found in this organization")
    sites = (
        (
            await session.execute(
                select(Site)
                .where(
                    Site.id.in_(site_ids),
                    true() if deleted_too else Site.deleted_at.is_(None),
                )
                .order_by(Site.id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
        if site_ids
        else []
    )
    # Refresh actual actor/key/JWT state after all parent-row lock waits. The
    # target and sites remain locked through the caller's commit or rollback.
    target = await _locked_mutation_target(session, request, current_user, user_id)
    if len(sites) != len(site_ids) or any(site.organization_id != org_id for site in sites):
        raise HTTPException(
            missing_status, detail="One or more sites not found in this organization"
        )
    return target


# A user without a grant is not limited to any site, so taking the last one opens all of
# them. Whoever takes a site away means the opposite, so that has to be asked for.
_WOULD_OPEN_EVERY_SITE = (
    "Certain sites are chosen for this user, who without any of them could use every site. "
    "Choose the sites the user may use, or confirm all sites (all_sites=true)"
)


async def _would_open_every_site(
    session: AsyncSession, user: User, *, taking: UUID | None = None
) -> bool:
    """Whether taking this grant, or without one all of them, ends the user's limit.

    A grant on a deleted site counts: it limits the user, although it opens nothing. So
    does one of an administrator, whom it limits again as soon as the role is taken away.
    """
    grants = select(UserSiteAccess.id).where(UserSiteAccess.user_id == user.id)
    if taking is None:
        return (await session.execute(grants.limit(1))).first() is not None
    others = grants.where(UserSiteAccess.id != taking)
    return (await session.execute(others.limit(1))).first() is None


async def _record_site_access(
    session: AsyncSession,
    request: Request,
    current_user: Any,
    org_id: UUID,
    user_id: UUID,
    *,
    old: dict[UUID, str | None],
    new: dict[UUID, str | None],
) -> None:
    """The audit row of a change of a user's sites: site ids with their access levels."""
    await log_request_change(
        session,
        request,
        actor=current_user,
        action="user.site_access",
        resource_type=ResourceType.USER,
        resource=await session.get_one(User, user_id),
        organization_id=org_id,
        changes={
            "sites": {
                "old": {str(site): level for site, level in old.items()},
                "new": {str(site): level for site, level in new.items()},
            }
        },
    )


@router.get(
    "/{org_id}/site-access",
    response_model=list[UserSiteAccessResponse],
)
async def list_site_access(
    org_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
    user_id: UUID | None = None,
    site_id: UUID | None = None,
    include_deleted: bool = Query(
        False, description="Also list entries on deleted sites, with site_deleted true."
    ),
) -> Any:
    """List site-access grants for an organisation, optionally filtered.

    A user with no entry can use every site. One whose only sites were deleted can use
    none, and has an empty list too: ``include_deleted=true`` tells them apart.
    """
    # a SCOPED super_admin key is org-confined here — it must not
    # read/mutate an arbitrary tenant's user<->site authorization matrix.
    if not is_unscoped_superuser(current_user) and current_user.organization_id != org_id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="Access denied")
    # the user↔site grant matrix is an internal authorization
    # map (helps target privileged users / sensitive sites) — restrict reads to
    # admins, matching the mutating sibling routes.
    if not is_unscoped_org_admin(current_user):
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="Admin privileges required")

    # A deleted site keeps its grants, but it is no choice any more: the dialog sent it
    # back with the next save, which was refused for a site that does not exist.
    query = (
        select(UserSiteAccess, Site.deleted_at.isnot(None))
        .join(User, UserSiteAccess.user_id == User.id)
        .join(Site, UserSiteAccess.site_id == Site.id)
        .where(User.organization_id == org_id, User.deleted_at.is_(None))
    )
    if not include_deleted:
        query = query.where(Site.deleted_at.is_(None))
    if user_id:
        query = query.where(UserSiteAccess.user_id == user_id)
    if site_id:
        query = query.where(UserSiteAccess.site_id == site_id)

    # Defensive hard ceiling: this endpoint returns a bare list
    # with no pagination, bounded only by tenant size. Cap the materialized set
    # so a very large org can't blow up memory / the response; order for a
    # stable result. (Full pagination would change the FE contract.)
    query = query.order_by(UserSiteAccess.created_at).limit(2000)

    rows = (await session.execute(query)).tuples().all()
    return [
        UserSiteAccessResponse.model_validate(grant).model_copy(update={"site_deleted": deleted})
        for grant, deleted in rows
    ]


@router.post(
    "/{org_id}/site-access",
    response_model=UserSiteAccessResponse,
    status_code=status.HTTP_201_CREATED,
)
async def grant_site_access(
    org_id: UUID,
    request: Request,
    payload: UserSiteAccessCreate,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    """Grant a user access to a specific site."""
    if not is_unscoped_org_admin(current_user):
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="Admin privileges required")
    # An org_admin may only manage access within their OWN org — the
    # role check alone let them target any org_id in the path.
    if not is_unscoped_superuser(current_user) and current_user.organization_id != org_id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="Cannot manage another organization")

    await _locked_site_access_parents(
        session,
        request,
        current_user,
        org_id,
        payload.user_id,
        [payload.site_id],
        missing_status=status.HTTP_404_NOT_FOUND,
    )

    # Check duplicate
    existing = (
        await session.execute(
            select(UserSiteAccess).where(
                UserSiteAccess.user_id == payload.user_id,
                UserSiteAccess.site_id == payload.site_id,
            )
        )
    ).scalar_one_or_none()
    if existing:
        raise HTTPException(status.HTTP_409_CONFLICT, detail="Access already granted")

    grant = UserSiteAccess(
        user_id=payload.user_id,
        site_id=payload.site_id,
        access_level=payload.access_level,
        created_by=current_user.id,
    )
    session.add(grant)
    # Defense-in-depth on the SELECT-then-INSERT race above: two concurrent
    # grants for the same (user_id, site_id) both pass the duplicate check, but
    # only one wins the unique index (ix_user_site_access_user_site). The loser
    # previously bubbled IntegrityError → 500; map it to 409 like the duplicate
    # check (mirrors create_organization / create_user / create_site).
    try:
        await session.flush()
    except IntegrityError as exc:
        await session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, detail="Access already granted") from exc
    await _record_site_access(
        session,
        request,
        current_user,
        org_id,
        payload.user_id,
        old={},
        new={grant.site_id: grant.access_level},
    )
    await session.refresh(grant)
    return grant


@router.put(
    "/{org_id}/site-access/bulk",
    response_model=list[UserSiteAccessResponse],
)
async def bulk_set_site_access(
    org_id: UUID,
    request: Request,
    payload: UserSiteAccessBulk,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    """Replace all site-access grants for a user with the given site list.

    A request that names no access level changes which sites, not how: a site that stays
    keeps its level. One that names a level, null included, sets it for every site.

    A user without a grant can use every site. So an empty list for a user who has one is
    refused with 409; ``all_sites: true`` with an empty list removes the limit on purpose.
    A grant on a deleted site counts too: a user who can reach no site would get all of
    them by saving what the list shows. It goes with the first save that names a site.
    """
    if not is_unscoped_org_admin(current_user):
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="Admin privileges required")
    if not is_unscoped_superuser(current_user) and current_user.organization_id != org_id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="Cannot manage another organization")

    user = await _locked_site_access_parents(
        session,
        request,
        current_user,
        org_id,
        payload.user_id,
        payload.site_ids,
        missing_status=status.HTTP_400_BAD_REQUEST,
    )

    if (
        not payload.site_ids
        and not payload.all_sites
        and await _would_open_every_site(session, user)
    ):
        raise HTTPException(status.HTTP_409_CONFLICT, detail=_WOULD_OPEN_EVERY_SITE)
    # Delete every existing grant for this user, those on deleted sites too
    existing = (
        (
            await session.execute(
                select(UserSiteAccess).where(UserSiteAccess.user_id == payload.user_id)
            )
        )
        .scalars()
        .all()
    )
    # Read before the rows go: without this, saving the sites of a user with read access
    # gave them the full access of their role.
    kept_levels = {row.site_id: row.access_level for row in existing}
    names_level = "access_level" in payload.model_fields_set
    for row in existing:
        await session.delete(row)

    # Complete removals inside the same transaction before inserting retained
    # pairs. SQLAlchemy otherwise inserts before deletes and the unique
    # (user, site) index rejects an ordinary overlapping replacement.
    await session.flush()

    # Create new grants
    grants = []
    for sid in payload.site_ids:
        g = UserSiteAccess(
            user_id=payload.user_id,
            site_id=sid,
            access_level=payload.access_level if names_level else kept_levels.get(sid),
            created_by=current_user.id,
        )
        session.add(g)
        grants.append(g)

    await session.flush()
    # Deleting old grants can wait on their rows, after the initial parent
    # checks. Refuse stale credentials and roll the whole replacement back.
    await _locked_site_access_parents(
        session,
        request,
        current_user,
        org_id,
        payload.user_id,
        payload.site_ids,
        missing_status=status.HTTP_400_BAD_REQUEST,
    )
    await _record_site_access(
        session,
        request,
        current_user,
        org_id,
        payload.user_id,
        old=kept_levels,
        new={g.site_id: g.access_level for g in grants},
    )
    for g in grants:
        await session.refresh(g)

    return [UserSiteAccessResponse.model_validate(g) for g in grants]


@router.delete("/{org_id}/site-access/{access_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_site_access(
    org_id: UUID,
    access_id: UUID,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
    all_sites: bool = Query(
        False, description="Remove the user's last grant too, which opens every site to them."
    ),
) -> None:
    """Revoke a specific site-access grant.

    The last one is refused with 409 unless ``all_sites=true``: a user without a grant can
    use every site.
    """
    if not is_unscoped_org_admin(current_user):
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="Admin privileges required")
    if not is_unscoped_superuser(current_user) and current_user.organization_id != org_id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="Cannot manage another organization")

    grant = (
        await session.execute(select(UserSiteAccess).where(UserSiteAccess.id == access_id))
    ).scalar_one_or_none()
    if not grant:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Access grant not found")

    parents = (grant.user_id, grant.site_id)
    await _locked_site_access_parents(
        session,
        request,
        current_user,
        org_id,
        parents[0],
        [parents[1]],
        missing_status=status.HTTP_404_NOT_FOUND,
        deleted_too=True,
    )
    grant = (
        await session.execute(
            select(UserSiteAccess)
            .where(UserSiteAccess.id == access_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if grant is None or (grant.user_id, grant.site_id) != parents:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, detail="Access grant changed; refresh before retrying"
        )

    # The grant itself may have waited after both parent locks and their
    # authority checks. Revalidate again before deleting under those locks.
    user = await _locked_site_access_parents(
        session,
        request,
        current_user,
        org_id,
        parents[0],
        [parents[1]],
        missing_status=status.HTTP_404_NOT_FOUND,
        deleted_too=True,
    )
    if not all_sites and await _would_open_every_site(session, user, taking=grant.id):
        raise HTTPException(status.HTTP_409_CONFLICT, detail=_WOULD_OPEN_EVERY_SITE)

    await session.delete(grant)
    await _record_site_access(
        session,
        request,
        current_user,
        org_id,
        parents[0],
        old={grant.site_id: grant.access_level},
        new={},
    )
