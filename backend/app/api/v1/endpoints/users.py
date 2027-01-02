# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - User Endpoints
============================

User management endpoints (admin only).
"""

import logging
from datetime import UTC, datetime
from typing import Annotated, Any, cast
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, Field, ValidationError, model_validator
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import get_current_active_user
from app.core.dependencies import (
    DEFAULT_ROLE_PERMISSIONS,
    ROLE_HIERARCHY,
    CurrentUser,
    _load_user_permissions,
    _permission_granted_by,
    is_unscoped_org_admin,
    is_unscoped_superuser,
    validate_role_assignment,
)
from app.core.organization_access import NO_SIGN_IN_LOCK
from app.core.security import get_password_hash
from app.core.tenancy import tenant_filter
from app.core.user_lifecycle import lock_user_lifecycle
from app.db import get_session
from app.models import Organization, User, UserRole, UserSession
from app.models.api_keys import APIKey, verify_api_key
from app.schemas import (
    PaginatedResponse,
    UserCreate,
    UserResponse,
    UserUpdate,
)
from app.schemas.core import APP_LANGUAGES, UserBase
from app.services.backup_contributors.account_security_codec import NO_PASSWORD_HASH

# Roles that hold admin authority over an org (i.e. losing the last
# one would orphan the org's user management surface).
_ADMIN_ROLES = (UserRole.ORG_ADMIN, UserRole.SUPER_ADMIN)

logger = logging.getLogger(__name__)


async def _audit_user_change(
    *,
    session: AsyncSession,
    request: Request,
    action: str,
    actor: User | CurrentUser,
    target: User,
    changes: dict[str, Any] | None = None,
    strict: bool = False,
) -> None:
    """Audit-log an admin account-management change; best-effort unless ``strict``.

    Routes through ``AuditService.log`` so account create / update / delete
    events join the SAME tamper-evident hash-chain as every other audit_logs
    row, and runs on the request session so the audit row commits (and rolls
    back) atomically with the change. Admin user mutations previously wrote no
    audit trail at all, so the Security Audit page never saw account changes.
    ``strict`` raises when the row cannot be written, so the change rolls back.
    """
    try:
        from app.services.audit import AuditService

        await AuditService(session).log(
            strict=strict,
            action=action,
            resource_type="user",
            resource_id=target.id,
            resource_name=getattr(target, "email", None),
            actor_id=actor.id,
            actor_email=getattr(actor, "email", None),
            organization_id=getattr(target, "organization_id", None),
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
            request_path=request.url.path,
            request_method=request.method,
            changes=changes or None,
        )
    except Exception:
        if strict:
            raise
        logger.debug("user-change audit write skipped", exc_info=True)


async def _count_active_admins(
    session: AsyncSession, organization_id: Any, exclude_user_id: UUID
) -> int:
    """Number of other ACTIVE admins in the org (excluding ``exclude_user_id``).

    Shared between DELETE, PATCH ``is_active=false``, and PATCH role-
    demote so all three paths apply the same last-admin guarantee.
    """
    result = await session.execute(
        select(func.count(User.id)).where(
            User.organization_id == organization_id,
            User.role.in_(_ADMIN_ROLES),
            User.id != exclude_user_id,
            User.deleted_at.is_(None),
            User.is_active.is_(True),
        )
    )
    return result.scalar() or 0


async def _count_active_super_admins(session: AsyncSession, exclude_user_id: UUID) -> int:
    """Platform-wide count of OTHER active, non-deleted ``super_admin`` users.

    Unlike :func:`_count_active_admins`, this is deliberately NOT org-scoped. A
    ``super_admin`` may have ``organization_id=NULL`` (the orphaned platform-admin
    state the first-run setup flow can leave behind), and the org-scoped guards
    short-circuit on a NULL org — which would let the sole super_admin be deleted
    or demoted and silently re-open the unauthenticated ``/setup/admin`` endpoint
    (full platform takeover). This count is independent of ``organization_id`` so
    the last super_admin can never be removed, demoted, or disabled.
    """
    result = await session.execute(
        select(func.count(User.id)).where(
            User.role == UserRole.SUPER_ADMIN,
            User.id != exclude_user_id,
            User.deleted_at.is_(None),
            User.is_active.is_(True),
        )
    )
    return result.scalar() or 0


async def _assert_not_last_super_admin(session: AsyncSession, user: User, action: str) -> None:
    """Block removing/demoting/disabling the final platform super_admin.

    No-op for non-super_admin users. For a super_admin, refuses the operation
    when it would drop the platform-wide active super_admin count to zero —
    independent of ``organization_id``, so an org-NULL sole super_admin can't be
    removed and silently re-open the unauthenticated first-run setup endpoint.
    """
    if user.role != UserRole.SUPER_ADMIN:
        return
    if await _count_active_super_admins(session, exclude_user_id=user.id) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Cannot {action} the last super admin of the platform",
        )


router = APIRouter()


def require_admin(current_user: User) -> User:
    """Check if user has admin privileges."""
    if not is_unscoped_org_admin(current_user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required",
        )
    return current_user


def require_user_write[T: (User, CurrentUser)](current_user: T, permission: str) -> T:
    """Admin gate for user-management WRITES that also honors a scoped
    credential's permission ceiling.

    SECURITY (scope-ceiling): the raw :func:`require_admin` role check ignores the
    API-key scope ceiling — a scoped key (e.g. minted ``network:read`` only) by a
    super_admin / org_admin still passed via its raw role and could create / update
    / delete users, escaping the deliberately-narrowed credential.

    Per the canonical pattern documented on ``is_unscoped_org_admin`` we gate as
    ``has_permission(perm) OR is_unscoped_org_admin``:

      * An UNSCOPED super_admin / org_admin keeps the EXACT role-based access they
        had under ``require_admin`` (no regression — org_admin need not carry the
        fine-grained ``user:*`` permission in the catalog; e.g. delete stays open
        to an unscoped org_admin even though ``user:delete`` is not in its list).
      * A SCOPED principal must explicitly hold *permission*, so a narrowed key can
        no longer mint / modify / delete users via its raw role.

    Non-admin principals (and scoped keys lacking the permission) get the same
    403 ``require_admin`` always produced.
    """
    permission_check = getattr(current_user, "has_permission", None)
    has_perm = (
        permission_check is not None and bool(permission_check) and permission_check(permission)
    )
    if has_perm or is_unscoped_org_admin(current_user):
        return current_user
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Admin privileges required",
    )


def _role_str(role: Any) -> str:
    """Coerce a role value (UserRole enum / str / None) to its string name."""
    if role is None:
        return ""
    if hasattr(role, "value"):
        return str(role.value)
    return str(role)


async def _end_listed_sessions(session: AsyncSession, user_id: Any) -> list[UserSession]:
    """Mark the account's sessions still listed as active revoked, as its bumped
    ``token_version`` already made them; the rows ended."""
    now = datetime.now(UTC)
    sessions = list(
        (
            await session.execute(
                select(UserSession).where(
                    UserSession.user_id == user_id, UserSession.revoked_at.is_(None)
                )
            )
        )
        .scalars()
        .all()
    )
    for row in sessions:
        row.revoked_at = now
        row.is_revoked = True
    return sessions


def _assert_may_change_account(current_user: CurrentUser, target: User) -> None:
    """Refuse a change to another user's account unless the caller's role is above the
    target's current one (gate S2).

    The role hierarchy was checked only when the role itself changed, so an
    organization administrator could change a peer's or a super administrator's email
    (and then have a reset link sent to it), disable them or delete them. Every change
    to another account (any field, a delete) now needs a caller of a higher role. An
    unscoped super administrator may change anyone's, as for an MFA reset (project
    decision D1); the last-super-administrator guard still keeps one. A caller's own
    account is left to the guards against self-lockout.
    """
    if target.id == current_user.id or is_unscoped_superuser(current_user):
        return
    caller_level = ROLE_HIERARCHY.get(_role_str(current_user.role), 0)
    target_level = ROLE_HIERARCHY.get(_role_str(target.role))
    if caller_level == 0 or target_level is None or target_level >= caller_level:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You can change only accounts whose role is below yours",
        )


@router.get("/", response_model=PaginatedResponse)
async def list_users(
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=200),
) -> Any:
    """
    List users with pagination.

    - Super admins see all users
    - Org admins see users in their organization
    """
    require_admin(current_user)

    # Build query based on user role
    query = select(User).where(User.deleted_at.is_(None))

    # Canonical tenant scoping (app.core.tenancy): org filter + per-user site grant
    # in one place. Behavior-identical to the prior hand-rolled
    # is_unscoped_superuser / organization_id idiom for every principal.
    query = query.where(tenant_filter(User, current_user))

    # Get total count
    count_query = select(func.count()).select_from(query.subquery())
    total = await session.scalar(count_query) or 0

    # Get paginated results
    offset = (page - 1) * per_page
    result = await session.execute(
        query.order_by(User.created_at.desc()).offset(offset).limit(per_page)
    )
    users = result.scalars().all()

    return PaginatedResponse.create(
        items=[UserResponse.model_validate(u) for u in users],
        total=total,
        page=page,
        per_page=per_page,
    )


def _within_the_key(current_user: Any, role: str) -> None:
    """A scoped API key gives an account no more authority than the key holds.

    Whoever holds the key may hold the account's password as well, and would raise
    their own authority with the account's role (S14). An unscoped key holds its
    owner's authority, and the role checks before this one already bound that.
    A key makes no account at all: see ``create_user``."""
    if not getattr(current_user, "is_scoped", False):
        return
    held = DEFAULT_ROLE_PERMISSIONS.get(role, DEFAULT_ROLE_PERMISSIONS["viewer"])
    # As the key's own checks read it: a scoped key's "*" covers nothing beyond itself
    # (``CurrentUser.has_permission``).
    if any(not current_user.has_permission(permission) for permission in held):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "This API key holds less than that role; give the role in a signed-in "
                "session or with a key that holds all of it"
            ),
        )


@router.post("/", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def create_user(
    request: Request,
    user_data: UserCreate,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(get_current_active_user)],
) -> Any:
    """
    Create a new user. This needs a signed-in session: an API key cannot create one.

    - Super admins can create users in any organization
    - Org admins can only create users in their organization
    """
    require_user_write(current_user, "user:create")
    # The caller sets the new account's password and so may sign in as it. Through an
    # API key that made a login which outlives the key, its expiry and its revocation,
    # as another key would (E504). An email changes only in a session for that reason.
    if current_user.is_scoped or current_user.token_claims.get("auth_method") == "api_key":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Sign in to create a user; an API key cannot create one",
        )

    from app.api.v1.endpoints.auth import refuse_another_address_as_username

    refuse_another_address_as_username(user_data.username, user_data.email)

    # Check email + username uniqueness among LIVE users only — the unique index
    # is partial (deleted_at IS NULL), so an identifier freed by a soft-deleted
    # user is reusable.
    #
    # CROSS-field on purpose. Login accepts either in one field
    # (``or_(email == x, username == x)``), so a username equal to someone
    # else's email makes that identifier ambiguous, and the person who loses is
    # the email's owner -- who cannot see or fix the record causing it. The DB's
    # separate per-column unique indexes cannot express this. Username was not
    # pre-checked here at all, so that half relied entirely on an index that
    # never had a chance of catching the collision.
    #
    # An email is compared without case, as sign-in compares it.
    for value in (user_data.email, user_data.username):
        if not value:
            continue
        clash = await session.execute(
            select(User.id).where(
                or_(func.lower(User.email) == value.lower(), User.username == value),
                User.deleted_at.is_(None),
            )
        )
        if clash.first() is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Email already registered",
            )

    # SECURITY: enforce strict role hierarchy — a caller can only
    # assign roles STRICTLY LOWER than their own. This prevents an org_admin
    # from minting an 'admin' (which holds organization:* cross-org perms)
    # and escaping tenant isolation.
    caller_role = _role_str(current_user.role)
    target_role = _role_str(user_data.role)
    validate_role_assignment(caller_role, target_role)

    # Non-super-admins can only create users inside their own organization.
    if not is_unscoped_superuser(current_user):
        if user_data.organization_id != current_user.organization_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cannot create users in a different organization",
            )

    # Every role below super_admin is confined to its organization. Without one
    # the account sees nothing (tenant_filter answers false() for a no-org
    # principal) and the seat quota below is skipped. An unscoped super admin
    # who left the Users page's organization empty created exactly that
    # (lab, 2026-12-10). Only a platform super_admin may have none.
    if user_data.organization_id is None and target_role != "super_admin":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Choose an organization for this user; only a super admin may have none",
        )

    # super_admin can assign to any org, but the org must EXIST.
    # Previously a stale/typo'd UUID either FK-violated to a 500
    # or (if FK was SET NULL) was silently persisted.
    if user_data.organization_id is not None:
        org_check = await session.execute(
            select(Organization.id).where(
                Organization.id == user_data.organization_id,
            )
        )
        if org_check.scalar_one_or_none() is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Organization not found",
            )

        # M2: enforce per-tier seat caps on the real user-provisioning
        # path. Sites/controllers/devices already gate on _check_quota; this
        # endpoint did not, so an org_admin could mint users past their tier's
        # max_users/max_admins. _check_quota takes a SELECT ... FOR UPDATE on
        # the org row (TOCTOU-safe) and raises HTTPException(403) on overflow.
        # It runs in the same transaction as the flush below, so the lock is
        # held until commit.
        from app.services.organization import OrganizationService

        is_admin = target_role in ("org_admin", "super_admin")
        await OrganizationService(session)._check_quota(
            user_data.organization_id,
            "admins" if is_admin else "users",
        )

    user = User(
        email=user_data.email.lower(),
        username=user_data.username,
        full_name=user_data.full_name,
        hashed_password=get_password_hash(user_data.password),
        role=user_data.role,
        organization_id=user_data.organization_id,
        created_by=current_user.id,
    )

    session.add(user)
    # Defense-in-depth on the SELECT-then-INSERT race: two concurrent
    # POSTs with the same email both pass the uniqueness check, both
    # call flush(); one wins, the other previously bubbled an
    # IntegrityError → 500. Translate to a clean 409.
    try:
        await session.flush()
    except IntegrityError as exc:
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email or username already registered",
        ) from exc
    await session.refresh(user)

    await _audit_user_change(
        session=session,
        request=request,
        action="user.create",
        actor=current_user,
        target=user,
        changes={"role": _role_str(user.role)},
    )
    return user


@router.get("/{user_id}", response_model=UserResponse)
async def get_user(
    user_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    """Get user by ID."""
    require_admin(current_user)

    result = await session.execute(
        select(User).where(User.id == user_id, User.deleted_at.is_(None))
    )
    user = result.scalar_one_or_none()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    # Check access
    if not is_unscoped_superuser(current_user):  # scope-aware
        if user.organization_id != current_user.organization_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied",
            )

    return user


async def _assert_may_join(
    session: AsyncSession, current_user: CurrentUser, user: User, organization_id: Any, role: str
) -> None:
    """Refuse to give ``user`` the organization unless it has none and there is a seat.

    With several organizations a registered account has none, and only a super
    administrator sees it; nothing could give it one, so it stayed of no use (E960).
    Moving an account from one organization to another is not this, nor is confining a
    super administrator to one: what they may do for the whole installation needs an
    account without an organization, and it could not be taken away again.
    """
    if not is_unscoped_superuser(current_user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only a super administrator can give an account its organization",
        )
    if "super_admin" in (_role_str(user.role), role):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A super administrator works for every organization and joins none",
        )
    if user.organization_id is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This account already belongs to an organization, which cannot be changed",
        )
    found = await session.scalar(
        select(Organization.id).where(
            Organization.id == organization_id,
            Organization.deleted_at.is_(None),
            Organization.is_active.is_(True),
        )
    )
    if found is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Organization not found or not active",
        )
    from app.services.organization import OrganizationService

    await OrganizationService(session)._check_quota(
        organization_id, "admins" if role == "org_admin" else "users"
    )


async def _locked_mutation_target(
    session: AsyncSession,
    request: Request,
    current_user: CurrentUser,
    user_id: UUID,
) -> User:
    """Revalidate the initiating principal after both lifecycle and target waits.

    Do not re-run committing API-key authentication or add an actor/key row lock
    after the target lock: both would change the critical section's lock order.
    This is a fresh authority check, not serialization of every later revocation.

    The lock is not against rows that only refer to the account. The change's record waits
    for the audit chain, and a sign-in of this account has that while its security event
    waits here: one of the two failed.
    """
    original = (
        current_user.user.token_version,
        current_user.role,
        current_user.organization_id,
        current_user.user.hashed_password,
    )
    original_permissions = set(current_user.permissions)
    original_scoped = current_user.is_scoped
    await lock_user_lifecycle(session)
    target = (
        await session.execute(
            select(User)
            .where(User.id == user_id, User.deleted_at.is_(None))
            .with_for_update(key_share=True)
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if target is None:
        raise HTTPException(status_code=404, detail="User not found")

    # Scalar columns bypass an identity-cached actor loaded before the waits.
    actor = (
        await session.execute(
            select(
                User.token_version,
                User.role,
                User.organization_id,
                User.hashed_password,
                User.is_active,
                User.deleted_at,
            ).where(User.id == current_user.id)
        )
    ).one_or_none()
    if (
        actor is None
        or not actor.is_active
        or actor.deleted_at is not None
        or original
        != (actor.token_version, actor.role, actor.organization_id, actor.hashed_password)
    ):
        raise HTTPException(
            status_code=401, detail="Authentication changed; retry with current credentials"
        )
    claims = current_user.token_claims
    if claims.get("auth_method") == "api_key":
        try:
            key_id = UUID(claims["key_id"])
        except (ValueError, TypeError, KeyError):
            raise HTTPException(status_code=401, detail="Invalid API key authentication") from None
        key = (
            await session.execute(
                select(APIKey.is_active, APIKey.expires_at, APIKey.key_hash, APIKey.scopes).where(
                    APIKey.id == key_id, APIKey.user_id == current_user.id
                )
            )
        ).one_or_none()
        if (
            key is None
            or not key.is_active
            or (key.expires_at is not None and key.expires_at <= datetime.now(UTC))
            or not verify_api_key(request.headers.get("x-api-key", ""), key.key_hash)
        ):
            raise HTTPException(status_code=401, detail="API key was revoked or expired")
        role_permissions = await _load_user_permissions(current_user.user)
        permissions = (
            {scope for scope in key.scopes if _permission_granted_by(scope, role_permissions)}
            if key.scopes
            else set(role_permissions)
        )
        # Retain both the permission ceiling and scoped-key tenant confinement.
        # Even an equivalent user:* permission cannot retain unscoped authority.
        if bool(key.scopes) != original_scoped or permissions != original_permissions:
            raise HTTPException(
                status_code=401, detail="API key authority changed; retry with current credentials"
            )
    else:
        from app.core.session_revocation import is_session_revoked_for_access_jti
        from app.core.token_blacklist import is_token_blacklisted

        if claims.get("tv", 0) != actor.token_version:
            raise HTTPException(status_code=401, detail="Session was revoked")
        expiry = claims.get("exp")
        if type(expiry) not in (int, float) or cast(float, expiry) <= datetime.now(UTC).timestamp():
            raise HTTPException(status_code=401, detail="Session expired")
        jti = claims.get("jti")
        if jti and (
            await is_token_blacklisted(str(jti))
            or await is_session_revoked_for_access_jti(session, str(jti))
        ):
            raise HTTPException(status_code=401, detail="Session was revoked")
    return target


def check_what_is_typed(user: User, update_data: dict[str, Any]) -> None:
    """422, as from the request's own check, for a new email or username that no account
    could be made with, and for a language the interface does not have (E1687). The stored
    one may be sent along, whatever it is (E1082)."""
    refused: list[Any] = []
    for name in ("email", "username"):
        if update_data.get(name) in (None, getattr(user, name)):
            continue
        typed = UserBase.model_construct()
        try:
            UserBase.__pydantic_validator__.validate_assignment(typed, name, update_data[name])
        except ValidationError as exc:
            refused += [{**error, "loc": ("body", *error["loc"])} for error in exc.errors()]
        else:
            update_data[name] = getattr(typed, name)
    language = update_data.get("language")
    if language not in (None, user.language) and language.split("-")[0] not in APP_LANGUAGES:
        message = f"The interface has these languages: {', '.join(APP_LANGUAGES)}"
        refused.append(
            {"type": "value_error", "loc": ("body", "language"), "msg": message, "input": language}
        )
    if refused:
        raise RequestValidationError(refused)


@router.patch("/{user_id}", response_model=UserResponse)
async def update_user(
    request: Request,
    user_id: UUID,
    user_data: UserUpdate,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(get_current_active_user)],
) -> Any:
    """Update user."""
    # Scope-aware admin gate: an unscoped super_admin / org_admin keeps its
    # existing role-based access; a scoped key must explicitly hold user:update.
    require_user_write(current_user, "user:update")

    user = await _locked_mutation_target(session, request, current_user, user_id)

    caller_role = _role_str(current_user.role)

    # Check access. scope-aware — a SCOPED super_admin key is org-confined
    # here (no cross-tenant user read/mutate), even though its role is super_admin.
    if not is_unscoped_superuser(current_user):
        if user.organization_id != current_user.organization_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied",
            )
    _assert_may_change_account(current_user, user)

    # SECURITY: if the caller is attempting to change the target's
    # role, enforce strict role hierarchy — both on the CURRENT role of the
    # target (can't modify equals/superiors) AND the NEW role being assigned
    # (can't elevate anyone to caller-level or above).
    #
    # Only a role that differs is a change: the edit dialog sends the role along with
    # every save, so an administrator could not correct their own name.
    current_target_role = _role_str(user.role)
    role_changed = user_data.role is not None and _role_str(user_data.role) != current_target_role
    if role_changed:
        new_target_role = _role_str(user_data.role)
        validate_role_assignment(caller_role, current_target_role)
        validate_role_assignment(caller_role, new_target_role)
        _within_the_key(current_user, new_target_role)

    update_data = user_data.model_dump(exclude_unset=True)
    check_what_is_typed(user, update_data)
    joins = (
        "organization_id" in update_data and update_data["organization_id"] != user.organization_id
    )
    if joins:
        await _assert_may_join(
            session,
            current_user,
            user,
            update_data["organization_id"],
            _role_str(user_data.role) if role_changed else current_target_role,
        )
    active_changed = "is_active" in update_data and update_data["is_active"] != user.is_active
    if update_data.get("email") is not None and update_data["email"] != user.email:
        # New addresses are stored in lower case; one already on record stays as it is.
        update_data["email"] = update_data["email"].lower()

    # SECURITY: prevent self-lockout — disabling yourself via PATCH used
    # to return 200 and immediately invalidate your own session on the
    # next request. Match the "Cannot delete yourself" guard on DELETE.
    if user_id == current_user.id and update_data.get("is_active") is False:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot disable yourself",
        )
    # A configuration restore creates accounts with the hash "!": no password. Nobody
    # can sign in to one, a reset link is refused, and once active it makes every full
    # vault fail (E342).
    if (
        update_data.get("is_active") is True
        and not user.is_active
        and user.hashed_password == NO_PASSWORD_HASH
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This account came from a configuration restore and has no password, so "
            "nobody can sign in to it. Delete it and create the user again.",
        )
    # Whoever knows an account's password signs in with it once it is active: switched on
    # through an API key, that is a login beyond the key's scopes and its end (E504).
    if (
        update_data.get("is_active") is True
        and not user.is_active
        and (current_user.is_scoped or current_user.token_claims.get("auth_method") == "api_key")
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Switching an account on needs a signed-in session, not an API key",
        )
    # An email is where a reset link goes: changed through an API key (scoped to
    # ``user:update`` or not), a reset mailed to the new address sets a password and
    # turns the key into that account, its owner's or
    # another's, a peer super administrator's too. An email changes in a
    # signed-in session, as an MFA reset is made in one.
    if (
        update_data.get("email") is not None
        and update_data["email"] != user.email
        and (current_user.is_scoped or current_user.token_claims.get("auth_method") == "api_key")
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Changing an email needs a signed-in session, not an API key",
        )

    # SECURITY: last-admin guard on PATCH. The DELETE path already
    # blocks deleting the last active admin; without the same guard on
    # PATCH a single API call could orphan the org via either
    # ``is_active=false`` or a role demote out of the admin set.
    demote_out_of_admin = (
        user_data.role is not None
        and user.role in _ADMIN_ROLES
        and user_data.role not in _ADMIN_ROLES
    )
    disable_admin = (
        update_data.get("is_active") is False and user.role in _ADMIN_ROLES and user.is_active
    )
    # Global last-super_admin invariant, independent of organization_id: a
    # super_admin with organization_id=NULL slips past the org-scoped guard
    # below, and removing the final one re-opens the unauthenticated
    # /setup/admin endpoint (platform takeover).
    if demote_out_of_admin or disable_admin:
        await _assert_not_last_super_admin(session, user, "disable or demote")
    if (demote_out_of_admin or disable_admin) and user.organization_id:
        remaining = await _count_active_admins(
            session,
            user.organization_id,
            exclude_user_id=user.id,
        )
        if remaining == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot disable or demote the last admin of this organization",
            )

    # SECURITY: re-check email / username uniqueness when changing. The
    # DB unique constraint would reject the write anyway but raise
    # IntegrityError → 500. A clean SELECT-then-409 gives operators a
    # readable error and frees the DB session for the next request.
    # The check is deliberately CROSS-field: a new username must not collide
    # with another user's EMAIL either, and vice versa. Login accepts both in
    # one field (``or_(email == x, username == x)``), so a username equal to
    # someone else's email makes that identifier ambiguous -- and the person who
    # loses is the email's owner, who cannot see or fix the record causing it.
    # The DB's separate per-column unique indexes cannot express this, which is
    # why the same-field-only version passed every constraint.
    new_username = update_data.get("username")
    new_email = update_data.get("email") or user.email
    if new_username is not None and new_username != user.username:
        from app.api.v1.endpoints.auth import refuse_another_address_as_username

        refuse_another_address_as_username(new_username, new_email)
    elif user.username.lower() == user.email.lower() != new_email.lower():
        # The old address would stay taken, for whoever gets it next (E1015). Said rather
        # than moved along: the username is what this person signs in with.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="The username of this account is its old email address. Change the "
            "username together with the email.",
        )
    for unique_field in ("email", "username"):
        new_value = update_data.get(unique_field)
        if new_value is not None and new_value != getattr(user, unique_field):
            dup = await session.execute(
                select(User.id).where(
                    or_(func.lower(User.email) == new_value.lower(), User.username == new_value),
                    User.id != user.id,
                    User.deleted_at.is_(None),
                )
            )
            if dup.first() is not None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"{unique_field.title()} already registered",
                )

    # Update fields — allowlist to prevent privilege escalation.
    # ``role`` is only allowed through after the validate_role_assignment
    # hierarchy checks above have passed. ``timezone`` was previously
    # in the allowlist but ``UserUpdate`` doesn't declare it — dead
    # entry, dropped.
    _ALLOWED_UPDATE_FIELDS = {
        "full_name",
        "username",
        "email",
        "is_active",
        "language",
        "role",
    }
    email_changed = update_data.get("email") is not None and update_data["email"] != user.email
    for field, value in update_data.items():
        if field not in _ALLOWED_UPDATE_FIELDS:
            continue  # Silently ignore non-allowed fields
        setattr(user, field, value)
    if joins:
        user.organization_id = update_data["organization_id"]

    # SECURITY: bump token_version on security-sensitive mutations so
    # the target user's existing JWTs are rejected by the central auth
    # dep. Previously a disabled / demoted user kept elevated session
    # auth until natural expiry. An email change is a credential change
    # (gate S2): the address is where a reset link goes, and a link sent to
    # the old one carries the old version, so it no longer resets anything.
    # Only a value that changed counts: the edit dialog sends role and state with every
    # save, and correcting a name signed the user out everywhere.
    # An organization given is one too: the account's tokens name the one it had.
    if active_changed or role_changed or email_changed or joins:
        user.token_version = (getattr(user, "token_version", 0) or 0) + 1
        # The session list too, as the MFA reset does: by the version alone the old
        # sessions stopped working and were still listed as active.
        await _end_listed_sessions(session, user.id)
    if active_changed and user.is_active:
        for column, value in NO_SIGN_IN_LOCK.items():
            setattr(user, column, value)

    user.updated_by = current_user.id
    try:
        await session.flush()
    except IntegrityError as exc:
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email or username already registered",
        ) from exc
    await session.refresh(user)

    changes = {
        k: (v.value if hasattr(v, "value") else v)
        for k, v in update_data.items()
        if k in _ALLOWED_UPDATE_FIELDS
    }
    if joins:
        changes["organization_id"] = str(user.organization_id)
    await _audit_user_change(
        session=session,
        request=request,
        action="user.update",
        actor=current_user,
        target=user,
        changes=changes,
    )
    return user


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_user(
    request: Request,
    user_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(get_current_active_user)],
) -> None:
    """Soft delete user."""
    # Scope-aware admin gate: an unscoped super_admin / org_admin keeps its
    # existing role-based access (org_admin delete stays open even though
    # user:delete isn't in its catalog); a scoped key must explicitly hold it.
    require_user_write(current_user, "user:delete")

    if user_id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot delete yourself",
        )

    user = await _locked_mutation_target(session, request, current_user, user_id)

    # Check access
    if not is_unscoped_superuser(current_user):  # scope-aware
        if user.organization_id != current_user.organization_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied",
            )
    _assert_may_change_account(current_user, user)

    # Global last-super_admin invariant (independent of organization_id): an
    # org-NULL sole super_admin must not be soft-deleted, or the unauthenticated
    # /setup/admin endpoint re-opens. See _assert_not_last_super_admin.
    await _assert_not_last_super_admin(session, user, "delete")

    # SECURITY: prevent deleting the last org_admin (would orphan the org).
    # Same helper now backs the PATCH last-admin guard.
    if user.role in _ADMIN_ROLES and user.organization_id:
        remaining = await _count_active_admins(
            session,
            user.organization_id,
            exclude_user_id=user.id,
        )
        if remaining == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot delete the last admin of this organization",
            )

    # Soft delete + bump token_version so any in-flight JWT the deleted
    # user holds is rejected on the next request.
    user.deleted_at = datetime.now(UTC)
    user.token_version = (getattr(user, "token_version", 0) or 0) + 1
    user.updated_by = current_user.id
    await _audit_user_change(
        session=session,
        request=request,
        action="user.delete",
        actor=current_user,
        target=user,
    )
    await session.commit()


# Who may reset another user's MFA (D1, 2026-12-11): an organization administrator
# for its own users with a lower role, a super admin for anyone.
_MFA_RESET_ROLES = frozenset({"super_admin", "admin", "org_admin"})


class UserMfaResetRequest(BaseModel):
    """What confirms an MFA reset: the administrator's own password, or in ``code`` a
    current TOTP or an unused recovery code of an administrator who has no password (it
    signs in through SSO)."""

    password: str | None = Field(None, min_length=1, max_length=1024)
    code: str | None = Field(None, min_length=6, max_length=10)

    @model_validator(mode="after")
    def _one_of_them(self) -> "UserMfaResetRequest":
        if self.password is None and self.code is None:
            raise ValueError("password is required, or code for an account without one")
        return self


async def _record_mfa_reset_event(
    session: AsyncSession,
    request: Request,
    *,
    actor_id: UUID,
    target_id: UUID,
    target_email: str | None,
    organization_id: UUID | None,
    proof: str,
    success: bool,
) -> None:
    """A security event for the reset or an attempt refused because of its ``proof``, the
    administrator's password or a code.

    The reset's own event is written with the reset: if it cannot be, the reset rolls
    back. A refused attempt's event is best-effort, in its own savepoint.
    """
    from app.services.audit import SecurityEventType
    from app.services.security_audit import PersistentSecurityAuditService

    try:
        async with session.begin_nested():
            await PersistentSecurityAuditService.create_security_event(
                session,
                event_type=SecurityEventType.MFA_DISABLED.value,
                category="authentication",
                severity="high" if success else "medium",
                user_id=target_id,
                user_email=target_email,
                ip_address=request.client.host if request.client else None,
                user_agent=request.headers.get("user-agent"),
                success=success,
                outcome="success" if success else "failure",
                risk_score=60 if success else 40,
                details={
                    "reset_by_administrator": str(actor_id),
                    "confirmed_with": proof if success else None,
                    "reason": None if success else f"the administrator's {proof} was wrong",
                },
                source="users",
                organization_id=organization_id,
            )
    except Exception:
        if success:
            raise
        logger.debug("MFA reset security event skipped", exc_info=True)


@router.post("/{user_id}/mfa/reset", response_model=UserResponse)
async def reset_user_mfa(
    request: Request,
    user_id: UUID,
    body: UserMfaResetRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(get_current_active_user)],
) -> Any:
    """Turn off another user's MFA, for a user who lost their authenticator.

    An organization administrator may reset its own users with a lower role, a super
    admin anyone, nobody themself. It needs a signed-in session (not an API key) and
    the administrator's own password (or a code of their own MFA, for one who signs in
    through SSO), ends the user's sessions, and is audited and recorded as a security
    event. The user can turn MFA on again after signing in.
    """
    from app.api.v1.endpoints.auth import (
        _confirm_mfa_change,
        _get_security_mutation_user,
        _has_local_password,
        check_auth_rate_limit,
        oauth2_scheme,
    )

    require_user_write(current_user, "user:update")
    caller_role = _role_str(current_user.role)
    if (
        caller_role not in _MFA_RESET_ROLES
        or current_user.is_scoped
        or current_user.token_claims.get("auth_method") == "api_key"
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Resetting MFA needs a signed-in administrator",
        )
    if user_id == current_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Change your own MFA in your security settings",
        )
    # The password check below must not become a way to guess it.
    await check_auth_rate_limit(
        request.client.host if request.client else "unknown",
        path=request.url.path,
        fail_closed=True,
    )

    def refuse_unless_theirs(target: User | None) -> User:
        if target is None:
            raise HTTPException(status_code=404, detail="User not found")
        if not is_unscoped_superuser(current_user):
            # An administrator with no organization administers nobody's account.
            if (
                current_user.organization_id is None
                or target.organization_id != current_user.organization_id
            ):
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied")
            validate_role_assignment(caller_role, _role_str(target.role))
        return target

    # Before anything is confirmed: whom a wrong password or code is recorded for.
    target = refuse_unless_theirs(
        await session.scalar(select(User).where(User.id == user_id, User.deleted_at.is_(None)))
    )

    async def record_event(proof: str, *, success: bool) -> None:
        await _record_mfa_reset_event(
            session,
            request,
            actor_id=current_user.id,
            target_id=target.id,
            target_email=target.email,
            organization_id=target.organization_id,
            proof=proof,
            success=success,
        )

    async def refused(method: str) -> None:
        await record_event("password" if method == "password" else "code", success=False)
        await session.commit()

    # Confirmed and saved first, also when the reset is refused below. A code is used up on
    # the administrator's own row, and too many wrong ones end the sessions of it; it must
    # not be locked after the user's (``_locked_mutation_target``, which then checks the
    # session once more).
    administrator = await _get_security_mutation_user(
        request, current_user.user, session, await oauth2_scheme(request)
    )
    by_password = _has_local_password(administrator)
    if not by_password and not administrator.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Your account has no password here. Turn on MFA for it first, then "
            "confirm this with a code from your authenticator app.",
        )
    await _confirm_mfa_change(
        administrator,
        request=request,
        session=session,
        password=body.password,
        code=body.code,
        wrong_password=HTTPException(status.HTTP_400_BAD_REQUEST, "Incorrect password"),
        record=refused,
    )
    await session.commit()

    user = refuse_unless_theirs(
        await _locked_mutation_target(session, request, current_user, user_id)
    )
    if not user.mfa_enabled and not user.mfa_pending_secret:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="MFA is not set up for this user"
        )
    if type(user.token_version) is not int or not 0 <= user.token_version < 2**31 - 1:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Account revocation counter cannot be advanced safely",
        )

    user.mfa_enabled = False
    user.mfa_secret = None
    user.mfa_backup_codes = None
    user.mfa_pending_secret = None
    user.mfa_pending_backup_codes = None
    user.mfa_last_totp_step = None
    # End every session: the old tokens by their version, the session list by its rows.
    user.token_version += 1
    user.updated_by = current_user.id
    sessions = await _end_listed_sessions(session, user.id)

    proof = "password" if by_password else "code"
    await _audit_user_change(
        session=session,
        request=request,
        action="user.mfa_reset",
        actor=current_user,
        target=user,
        changes={
            "mfa_enabled": False,
            "sessions_ended": len(sessions),
            "confirmed_with": proof,
        },
        strict=True,
    )
    await record_event(proof, success=True)
    await session.commit()
    await session.refresh(user)
    return user
