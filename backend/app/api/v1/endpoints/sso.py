# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - SSO API Endpoints
=================================

Endpoints for SSO provider management and OIDC/SAML/LDAP auth flows.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any, cast
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import CurrentUser, require_roles
from app.core.dependencies import ROLE_HIERARCHY, is_unscoped_superuser
from app.core.organization_access import WRONG_LOGIN
from app.core.url_secrets import reply_text
from app.core.user_lifecycle import lock_user_lifecycle
from app.db import get_session
from app.models.api_keys import APIKey, verify_api_key
from app.models.core import Organization, User, UserRole
from app.models.sso import SSOProtocol, SSOProvider, SSOSession
from app.schemas.sso import (
    LDAPAuthRequest,
    SSOAuthorizeRequest,
    SSOAuthorizeResponse,
    SSOCallbackRequest,
    SSOCallbackResponse,
    SSOProviderCreate,
    SSOProviderExtras,
    SSOProviderPublic,
    SSOProviderResponse,
    SSOProviderUpdate,
    SSOTestConnectionResponse,
)
from app.services.audit import log_request_change
from app.services.sso import (
    PRESENTATION_COLUMNS,
    UNREADABLE_CA,
    SSOAccountRefusedError,
    SSOAuthError,
    SSOCallbackError,
    SSOClientRefusedError,
    SSOConfigError,
    SSODirectoryRefusedError,
    SSONotSupportedError,
    SSOProviderInUseError,
    SSOService,
    SSOSlugTakenError,
    SSOUnavailableError,
    readable_ca,
)

logger = logging.getLogger(__name__)

router = APIRouter()


def _org_id(user: User | CurrentUser) -> Any:
    """Extract the organisation ID from the authenticated user's token."""
    oid = getattr(user, "organization_id", None)
    if not oid:
        raise HTTPException(400, detail="Organization context required")
    return oid


async def _record_sign_in(request: Request, result: SSOCallbackResponse, *, method: str) -> None:
    """Record an SSO sign-in as a password one is, in the audit log and as a security event.

    Nothing did, so an administrator who signs in by SSO had never signed in as far as the
    rule for automatic address blocks could tell. With local MFA the second step records it.
    """
    from app.api.v1.endpoints.auth import _audit_auth_event

    if result.user is not None:
        await _audit_auth_event(
            action="login",
            request=request,
            user=result.user,  # type: ignore[arg-type]  # id, email and organization
            method=method,
        )


@asynccontextmanager
async def _refusals_recorded(
    request: Request,
    *,
    method: str,
    provider: str | None = None,
    state: str | None = None,
    name: str | None = None,
) -> AsyncGenerator[None]:
    """Record an SSO or LDAP sign-in that is refused in here as a wrong password is.

    Nothing did, so guesses at a directory password were on no page and never blocked an
    address. The name is what was typed; a refused answer of an identity provider names
    nobody who can be trusted, so the provider stands there. Never the password, and never
    the provider's answer. A directory or provider that is down has refused nobody: its
    outage must not add up to a blocked address. Nor has one that refuses FreeSDN's own
    client: that goes to the audit log, where an administrator finds what is wrong.
    """
    try:
        yield
    except SSOUnavailableError as exc:
        if isinstance(exc, SSOClientRefusedError):
            await _record_client_refused(request, exc, method=method)
        raise
    except (SSOAuthError, SSOCallbackError) as exc:
        reason = f"{method}_refused"
        if isinstance(exc, SSOAccountRefusedError):
            # An identity provider vouched for the person: no guess, so it counts for nobody
            # (ACCOUNT_REFUSED). A directory password was typed here, and that counts whatever
            # the cause: a block that comes for wrong ones only tells which one was right.
            reason = reply_text(f"{method}_{exc.why}" if method == "ldap" else exc.why)
        elif isinstance(exc, SSODirectoryRefusedError):
            reason = reply_text(f"{method}_{exc.answer}")
        await _record_refusal(
            request, method, provider=provider, state=state, name=name, reason=reason
        )
        raise


async def _record_client_refused(
    request: Request, refusal: SSOClientRefusedError, *, method: str
) -> None:
    """An audit log row of the provider's organization, best effort."""
    from app.api.v1.endpoints.auth import _client_ip
    from app.db.session import audit_session_factory
    from app.services.audit import AuditService

    try:
        async with audit_session_factory() as s:
            await AuditService(s).log(
                action="sso.client_refused",
                resource_type="sso_provider",
                resource_id=refusal.provider_id,
                resource_name=refusal.provider_name,
                organization_id=refusal.organization_id,
                actor_type="system",
                actor_name="sso",
                ip_address=_client_ip(request),
                request_path=request.url.path,
                status="failure",
                error_message=f"{refusal}. The identity provider refuses FreeSDN's own client. "
                "Check the client ID and the client secret.",
                tags=["auth", method],
            )
            await s.commit()
    except Exception as exc:
        logger.warning("Refused SSO client not recorded (%s)", type(exc).__name__)


async def _record_refusal(
    request: Request,
    method: str,
    *,
    provider: str | None,
    state: str | None,
    name: str | None,
    reason: str,
) -> None:
    from app.api.v1.endpoints.auth import _audit_failed_login

    if state is not None:
        try:
            from app.db.session import audit_session_factory

            async with audit_session_factory() as s:
                provider = await s.scalar(
                    select(SSOProvider.slug)
                    .join(SSOSession, SSOSession.provider_id == SSOProvider.id)
                    .where(SSOSession.state == state)
                    # A sign-in is also refused because its provider was just deleted.
                    .execution_options(include_deleted=True)
                )
        except Exception:
            logger.debug("provider of a refused sign-in not found", exc_info=True)
    await _audit_failed_login(
        identifier=name or f"{method}:{provider or 'unknown'}",
        request=request,
        reason=reason,
        context={"method": method, "provider": provider},
    )


def _require_saml_certificate(protocol: Any, saml_certificate: str | None) -> None:
    """
    Reject SAML provider create/update that lacks a signing
    certificate. Unsigned SAML assertions are forgeable (attacker could
    claim NameID=super_admin@target.com), so the field is mandatory.
    """
    if protocol != SSOProtocol.SAML:
        return
    if not saml_certificate or not str(saml_certificate).strip():
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            detail=(
                "saml_certificate is required for SAML providers. "
                "Unsigned SAML assertions are not accepted."
            ),
        )


def _require_readable_ca(pem: str | None) -> None:
    if pem and not readable_ca(pem):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, detail=UNREADABLE_CA)


# Role hierarchy from most-privileged (index 0) to least. Used to bound a
# provider's JIT ``default_role`` and ``role_mapping`` to roles below the
# configuring admin's own (S8; an admin may not mint a peer, as for accounts).
_ROLE_TIER: dict[str, int] = {
    UserRole.SUPER_ADMIN.value: 0,
    UserRole.ORG_ADMIN.value: 1,
    UserRole.SITE_ADMIN.value: 2,
    UserRole.OPERATOR.value: 3,
    UserRole.VIEWER.value: 4,
}


def _validate_default_role(default_role: Any, current_user: User | CurrentUser) -> None:
    """
    Bound the SSO provider's JIT ``default_role`` so an admin cannot
    configure a provider that auto-provisions accounts above the admin's own
    privilege tier.

    Without this gate ``default_role`` is a free-string field, so an org_admin
    could set ``default_role="super_admin"``; ``_map_role()`` then returns that
    value verbatim when no role_mapping group matches, and JIT provisioning
    mints a real super_admin user — a privilege escalation that bypasses the
    deliberate "never auto-grant super_admin via SSO" filter already applied to
    the group-claim path in ``SSOService._map_role``.

    ``None`` means "unchanged" (PATCH) or "use the schema default" and is
    allowed; an empty/whitespace value is treated as unset.
    """
    if default_role is None:
        return
    role_str = str(default_role).strip()
    if not role_str:
        return
    if role_str not in _ROLE_TIER:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid default_role: {role_str!r}",
        )
    # super_admin is never a valid JIT default_role, mirroring the group-claim
    # filter in SSOService._map_role ("Never auto-grant super_admin via SSO").
    if role_str == UserRole.SUPER_ADMIN.value:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            detail="default_role=super_admin is not permitted for SSO providers.",
        )
    caller_role = str(getattr(current_user, "role", "") or "")
    caller_tier = _ROLE_TIER.get(caller_role)
    # An admin may only set a default_role below their own tier: provisioning a
    # peer would mint an account the admin could not create directly (S8, as
    # validate_role_assignment for accounts). If the caller's role is
    # unrecognised, fall back to the most-restrictive tier.
    if caller_tier is None:
        caller_tier = max(_ROLE_TIER.values())
    if _ROLE_TIER[role_str] <= caller_tier:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            detail="default_role must be below your own role.",
        )


def _validate_role_mapping(role_mapping: Any, current_user: User | CurrentUser) -> None:
    """
    (symmetry)cap the provider's group->role ``role_mapping`` the same
    way ``default_role`` is capped. ``_map_role`` already refuses to grant
    super_admin from a group claim, but it does NOT tier-check the other roles,
    and ``_validate_default_role`` only guards ``default_role`` — so without this
    an admin could map an IdP group to a role ABOVE their own tier (a privilege
    escalation the moment provider management is ever delegated below org_admin).
    Reject super_admin targets and any target above the caller's tier.

    ``None`` (PATCH-unchanged) is allowed.
    """
    if not role_mapping:
        return
    if not isinstance(role_mapping, dict):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            detail="role_mapping must be an object of {role: [groups]}.",
        )
    caller_role = str(getattr(current_user, "role", "") or "")
    caller_tier = _ROLE_TIER.get(caller_role)
    if caller_tier is None:
        caller_tier = max(_ROLE_TIER.values())
    for target_role in role_mapping:
        role_str = str(target_role).strip()
        if not role_str:
            continue
        if role_str not in _ROLE_TIER:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid role in role_mapping: {role_str!r}",
            )
        if role_str == UserRole.SUPER_ADMIN.value:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                detail="role_mapping may not grant super_admin via SSO.",
            )
        if _ROLE_TIER[role_str] <= caller_tier:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                detail=f"role_mapping grants '{role_str}', which is not below your own role.",
            )


def _refuse_an_api_key(current_user: Any, what: str) -> None:
    """Who runs the identity provider signs in as whoever it names. Set up through an API
    key, that is a login which outlives the key, its expiry and its revocation, as an
    account or another key made with it would be (E504)."""
    claims = getattr(current_user, "token_claims", None) or {}
    if getattr(current_user, "is_scoped", False) or claims.get("auth_method") == "api_key":
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, detail=f"Sign in to {what}; an API key cannot do it"
        )


def _role_name(role: Any) -> str:
    return str(getattr(role, "value", role) or "")


async def _assert_may_change_trust(
    db: AsyncSession, provider_id: UUID, body: SSOProviderUpdate, current_user: Any
) -> None:
    """Refuse a change to what an SSO provider trusts unless the caller's role is above
    that of every account bound to it (S8).

    A sign-in through a provider is matched to its account by the provider and the
    identity's subject, and keeps that account's role. An organization administrator
    who changed the issuer, discovery URL, client, certificate or directory of a
    provider a super administrator or a peer signs in with could answer as that
    subject from an identity provider they run, and sign in as them. As for a change
    to another account (gate S2), a change beyond the provider's presentation needs a
    caller above every other account bound to it; an unscoped super administrator
    always may. An account whose role is unknown counts as the highest.
    """
    changed = set(body.model_dump(exclude_unset=True)) - PRESENTATION_COLUMNS
    if not changed or is_unscoped_superuser(current_user):
        return
    caller_level = ROLE_HIERARCHY.get(_role_name(getattr(current_user, "role", None)), 0)
    roles = (
        (
            await db.execute(
                select(User.role).where(
                    User.sso_provider_id == provider_id,
                    User.id != current_user.id,
                    User.deleted_at.is_(None),
                )
            )
        )
        .scalars()
        .all()
    )
    if caller_level and all(ROLE_HIERARCHY.get(_role_name(r), 1000) < caller_level for r in roles):
        return
    raise HTTPException(
        status.HTTP_403_FORBIDDEN,
        detail=(
            "Only a super administrator can change how this provider signs accounts in: "
            "an account at or above your role signs in with it"
        ),
    )


# Gate S4 for SSO: a stored secret goes only to the address it was given for. The
# client secret goes to the issuer's token endpoint and the bind password to the
# directory; a SAML signing key is the service's own and is never sent.
_SECRET_ADDRESSES: dict[str, tuple[str, ...]] = {
    "oidc_client_secret": ("oidc_issuer", "oidc_discovery_url"),
    "ldap_bind_password": ("ldap_url", "ldap_use_tls"),
}


def _address_key(value: Any) -> str:
    """An address as compared for a move: the scheme and host without case, the rest
    as written. The whole URL was lowercased, so an issuer under ``/Realm`` took a
    discovery URL under ``/realm``, which can be another resource, as its own (12-18
    review, Medium). A host's trailing dot is kept: with a DNS search suffix,
    ``directory`` and ``directory.`` can be two directories (Medium)."""
    text = str(value if value is not None else "").strip().rstrip("/")
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        return text
    if not parts.scheme or not parts.netloc:
        # A bare directory host (``dir.example.test:389``, which sign-in gives its
        # scheme): its case is not the address (12-18 recheck, Low).
        return text if "/" in text else text.lower()
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    login = parts.netloc.rpartition("@")[0]
    where = f"{login}@{host}" if login else host
    if port is not None:
        where = f"{where}:{port}"
    # Only a slash that ends the whole address is let go (above): one before a query
    # is the path's own (/discovery/?tenant=A is not /discovery?tenant=A; 12-18 recheck).
    rest = parts.path
    rest += f"?{parts.query}" if parts.query else ""
    rest += f"#{parts.fragment}" if parts.fragment else ""
    return f"{parts.scheme.lower()}://{where}{rest}"


def _same_address(new: Any, old: Any) -> bool:
    return _address_key(new) == _address_key(old)


def _stored_address(existing: Any, field: str) -> list[Any]:
    """What a provider's ``field`` names now: the stored value and, for a discovery URL
    left empty, the one its issuer implies (the one sign-in and the test use). Sending
    that derived URL back was refused as a move (12-17 evening logic review, Medium)."""
    stored = getattr(existing, field, None)
    issuer = getattr(existing, "oidc_issuer", None)
    if field == "oidc_discovery_url" and not stored and issuer:
        return [stored, f"{str(issuer).rstrip('/')}/.well-known/openid-configuration"]
    return [stored]


def _hold_secrets_to_their_address(existing: Any, body: SSOProviderUpdate) -> None:
    """Refuse a change of where a provider sends its stored secret unless the same
    request brings the secret again.

    An administrator who cannot read the client secret or the bind password could
    point the issuer or the directory at a server of their own, and the next sign-in
    or test would send the secret there. The edit form sends the unchanged issuer and
    directory on every save; those are not a move."""
    sent = body.model_dump(exclude_unset=True)
    for secret, addresses in _SECRET_ADDRESSES.items():
        moved = [
            field
            for field in addresses
            if field in sent
            and not any(_same_address(sent[field], old) for old in _stored_address(existing, field))
        ]
        if moved and getattr(existing, secret, None) and not sent.get(secret):
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                detail=(
                    f"Changing this provider's {', '.join(moved)} needs its {secret} "
                    "again in the same request; a stored secret is never sent to a new "
                    "address."
                ),
            )


# =============================================================================
# Public endpoints (login page – no auth required)
# =============================================================================


@router.get(
    "/providers/public",
    response_model=list[SSOProviderPublic],
    summary="List active SSO providers for login page",
)
async def list_public_providers(
    organization_slug: str | None = Query(None),
    db: AsyncSession = Depends(get_session),
) -> list[SSOProviderPublic]:
    """Return minimal SSO provider info for rendering login-page buttons.

    Without ``organization_slug`` this answers for the installation's only
    organization, the appliance's normal shape: the login page sends no slug (it
    cannot know the organization before sign-in), so requiring one left every
    configured provider off the login page and SSO unusable from the UI. With more
    than one active organization a slug is still required, so an anonymous caller
    cannot list another tenant's providers.
    """
    svc = SSOService(db)
    organization_id = None
    if not organization_slug:
        sole = (
            (
                await db.execute(
                    select(Organization.id)
                    .where(Organization.deleted_at.is_(None), Organization.is_active.is_(True))
                    .limit(2)
                )
            )
            .scalars()
            .all()
        )
        if len(sole) != 1:
            return []
        organization_id = sole[0]
    else:
        org_result = await db.execute(
            select(Organization.id).where(
                Organization.slug == organization_slug,
                Organization.deleted_at.is_(None),
                Organization.is_active.is_(True),
            )
        )
        organization_id = org_result.scalar_one_or_none()
        if organization_id is None:
            return []

    providers = await svc.list_providers(
        organization_id=organization_id,
        active_only=True,
    )
    return [SSOProviderPublic.model_validate(p) for p in providers]


# =============================================================================
# OIDC Flow
# =============================================================================


@router.post(
    "/oidc/authorize",
    response_model=SSOAuthorizeResponse,
    summary="Initiate OIDC login",
)
async def oidc_authorize(
    body: SSOAuthorizeRequest,
    db: AsyncSession = Depends(get_session),
) -> SSOAuthorizeResponse:
    """Start an OIDC authorization-code flow. Returns the redirect URL."""
    svc = SSOService(db)
    provider = await svc.get_provider_by_slug(body.provider_slug)
    if not provider or provider.protocol != SSOProtocol.OIDC:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "OIDC provider not found")
    if provider.status.value != "active":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "SSO provider is not active")

    try:
        result = await svc.oidc_authorize(provider, redirect_uri=body.redirect_uri)
        await db.commit()
        return result
    except SSOUnavailableError as e:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, reply_text(e))
    except SSOConfigError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, reply_text(e))


@router.post(
    "/oidc/callback",
    response_model=SSOCallbackResponse,
    summary="OIDC callback",
)
async def oidc_callback(
    body: SSOCallbackRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_session),
) -> SSOCallbackResponse:
    """Exchange the OIDC authorization code for FreeSDN tokens."""
    from app.api.v1.endpoints.auth import refuse_blocked_address

    await refuse_blocked_address(db, request)
    if not body.code:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Missing authorization code")

    svc = SSOService(db)
    try:
        async with _refusals_recorded(request, method="oidc", state=body.state):
            result = await svc.oidc_callback(state=body.state, code=body.code)
        await db.commit()
        # if local MFA is required, do NOT set auth cookies —
        # the client must complete the TOTP challenge via /auth/login/mfa.
        if result.require_mfa:
            return result
        await _record_sign_in(request, result, method="oidc")
        # Set httpOnly cookies for browser clients
        from app.core.cookies import set_auth_cookies

        if result.access_token and result.refresh_token:
            set_auth_cookies(response, result.access_token, result.refresh_token)
            # cookies are the browser auth channel — do NOT also
            # echo the raw bearer/refresh tokens in the JSON body (observable by
            # page JS / logging / extensions, defeating httpOnly). Browser
            # clients check `authenticated`.
            result.access_token = None
            result.refresh_token = None
            # signal success without echoing raw tokens.
            # Browser clients check `authenticated` instead of `access_token`.
            result.authenticated = True
        return result
    except SSOCallbackError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, reply_text(e))
    except SSOAuthError as e:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, reply_text(e))
    except SSOConfigError as e:
        logger.error("SSO configuration error: %s", e, exc_info=True)
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "SSO configuration error")


# =============================================================================
# SAML Flow
# =============================================================================


@router.post(
    "/saml/login",
    response_model=SSOAuthorizeResponse,
    summary="Initiate SAML login",
)
async def saml_login(
    body: SSOAuthorizeRequest,
    db: AsyncSession = Depends(get_session),
) -> SSOAuthorizeResponse:
    """Start a SAML auth flow. Returns the IdP redirect URL."""
    svc = SSOService(db)
    provider = await svc.get_provider_by_slug(body.provider_slug)
    if not provider or provider.protocol != SSOProtocol.SAML:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "SAML provider not found")
    if provider.status.value != "active":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "SSO provider is not active")

    try:
        result = await svc.saml_login(provider, redirect_uri=body.redirect_uri)
        await db.commit()
        return result
    except SSOConfigError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, reply_text(e))


@router.post(
    "/saml/callback",
    response_model=SSOCallbackResponse,
    summary="SAML ACS callback",
)
async def saml_callback(
    body: SSOCallbackRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_session),
) -> SSOCallbackResponse:
    """Process a SAML Response and issue FreeSDN tokens."""
    from app.api.v1.endpoints.auth import refuse_blocked_address

    await refuse_blocked_address(db, request)
    if not body.saml_response:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Missing SAML response")

    svc = SSOService(db)
    try:
        async with _refusals_recorded(request, method="saml", state=body.state):
            result = await svc.saml_callback(state=body.state, saml_response_b64=body.saml_response)
        await db.commit()
        # if local MFA is required, do NOT set auth cookies —
        # the client must complete the TOTP challenge via /auth/login/mfa.
        if result.require_mfa:
            return result
        await _record_sign_in(request, result, method="saml")
        # Set httpOnly cookies for browser clients
        from app.core.cookies import set_auth_cookies

        if result.access_token and result.refresh_token:
            set_auth_cookies(response, result.access_token, result.refresh_token)
            # cookies are the browser auth channel — do NOT also
            # echo the raw bearer/refresh tokens in the JSON body (observable by
            # page JS / logging / extensions, defeating httpOnly). Browser
            # clients check `authenticated`.
            result.access_token = None
            result.refresh_token = None
            # signal success without echoing raw tokens.
            result.authenticated = True
        return result
    except SSONotSupportedError as e:
        # SAML acceptance path is disabled until a reference-
        # validating verifier replaces the XSW-vulnerable validate_sign()+re-parse.
        raise HTTPException(status.HTTP_501_NOT_IMPLEMENTED, reply_text(e))
    except SSOCallbackError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, reply_text(e))
    except SSOAuthError as e:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, reply_text(e))


# =============================================================================
# LDAP Flow
# =============================================================================


@router.post(
    "/ldap/authenticate",
    response_model=SSOCallbackResponse,
    summary="Authenticate via LDAP",
)
async def ldap_authenticate(
    body: LDAPAuthRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_session),
) -> SSOCallbackResponse:
    """Authenticate with username/password against an LDAP directory."""
    # A directory password is as easy to guess here as a local one at /auth/login, so
    # the same two limits apply: five attempts a
    # minute per address, refused while the counter store is down, and twenty failed
    # attempts in five minutes per submitted name, answered with the wrong-password 401
    # so the limit says nothing about the account.
    from app.api.v1.endpoints.auth import (
        check_auth_rate_limit,
        check_auth_user_rate_limit,
        record_auth_user_failure,
        refuse_blocked_address,
        reset_auth_user_rate_limit,
    )

    await check_auth_rate_limit(
        request.client.host if request.client else "unknown",
        path=request.url.path,
        fail_closed=True,
    )
    await refuse_blocked_address(db, request)
    # Its own bucket: directory failures never count against a local account's name.
    name_key = f"ldap:{body.username}"
    if await check_auth_user_rate_limit(name_key):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, WRONG_LOGIN)

    svc = SSOService(db)
    provider = await svc.get_provider_by_slug(body.provider_slug)
    if not provider or provider.protocol != SSOProtocol.LDAP:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "LDAP provider not found")
    if provider.status.value != "active":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "SSO provider is not active")

    try:
        async with _refusals_recorded(
            request, method="ldap", provider=body.provider_slug, name=body.username
        ):
            result = await svc.ldap_authenticate(provider, body.username, body.password)
        await db.commit()
        await reset_auth_user_rate_limit(name_key)
        # if local MFA is required, do NOT set auth cookies —
        # the client must complete the TOTP challenge via /auth/login/mfa.
        if result.require_mfa:
            return result
        await _record_sign_in(request, result, method="ldap")
        # Set httpOnly cookies for browser clients
        from app.core.cookies import set_auth_cookies

        if result.access_token and result.refresh_token:
            set_auth_cookies(response, result.access_token, result.refresh_token)
            # cookies are the browser auth channel — do NOT also
            # echo the raw bearer/refresh tokens in the JSON body (observable by
            # page JS / logging / extensions, defeating httpOnly). Browser
            # clients check `authenticated`.
            result.access_token = None
            result.refresh_token = None
            # signal success without echoing raw tokens.
            result.authenticated = True
        return result
    except SSOAuthError as e:
        # Every refusal, also one after the right password: the limit must not tell it.
        if not isinstance(e, SSOUnavailableError):
            await record_auth_user_failure(name_key)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, reply_text(e))
    except SSOConfigError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, reply_text(e))


# =============================================================================
# Provider Management (admin-only)
# =============================================================================


@router.get(
    "/providers",
    response_model=list[SSOProviderResponse],
    summary="List SSO providers",
)
async def list_providers(
    protocol: str | None = Query(None),
    db: AsyncSession = Depends(get_session),
    current_user: User = Depends(require_roles([UserRole.SUPER_ADMIN, UserRole.ORG_ADMIN])),
) -> list[SSOProviderResponse]:
    """List all SSO providers (admin only)."""
    org_id = _org_id(current_user)
    svc = SSOService(db)
    proto = SSOProtocol(protocol) if protocol else None
    providers = await svc.list_providers(organization_id=org_id, protocol=proto)
    return [SSOProviderResponse.model_validate(p) for p in providers]


@router.get(
    "/providers/{provider_id}",
    response_model=SSOProviderResponse,
    summary="Get SSO provider details",
)
async def get_provider(
    provider_id: UUID,
    db: AsyncSession = Depends(get_session),
    current_user: User = Depends(require_roles([UserRole.SUPER_ADMIN, UserRole.ORG_ADMIN])),
) -> SSOProviderResponse:
    """Get details of a specific SSO provider."""
    org_id = _org_id(current_user)
    svc = SSOService(db)
    provider = await svc.get_provider(provider_id)
    if not provider or provider.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "SSO provider not found")
    return SSOProviderResponse.model_validate(provider)


async def _record_provider_change(
    db: AsyncSession,
    request: Request | None,
    actor: Any,
    provider: SSOProvider,
    action: str,
    changes: dict[str, Any] | None = None,
) -> None:
    """Record who made, changed or deleted a provider, which decides who may sign in:
    nothing did (E955). The fields that changed by name only, a secret among them."""
    await log_request_change(
        db,
        request,
        actor=actor,
        action=f"sso_provider.{action}",
        resource_type="sso_provider",
        resource=provider,
        organization_id=provider.organization_id,
        changes=changes,
    )


@router.post(
    "/providers",
    response_model=SSOProviderResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create SSO provider",
)
async def create_provider(
    body: SSOProviderCreate,
    db: AsyncSession = Depends(get_session),
    current_user: User = Depends(require_roles([UserRole.SUPER_ADMIN, UserRole.ORG_ADMIN])),
    request: Request = None,  # type: ignore[assignment]
) -> SSOProviderResponse:
    """Create a new SSO provider configuration. This needs a signed-in session."""
    _refuse_an_api_key(current_user, "set up a sign-in provider")
    org_id = _org_id(current_user)
    body.organization_id = org_id
    _require_saml_certificate(
        getattr(body, "protocol", None),
        getattr(body, "saml_certificate", None),
    )
    _validate_default_role(getattr(body, "default_role", None), current_user)
    _validate_role_mapping(getattr(body, "role_mapping", None), current_user)
    _require_readable_ca(getattr(body, "ldap_tls_ca_cert", None))
    svc = SSOService(db)
    try:
        provider = await svc.create_provider(body, created_by=current_user.id)
    except SSOSlugTakenError as e:
        raise HTTPException(status.HTTP_409_CONFLICT, reply_text(e)) from None
    await _record_provider_change(
        db, request, current_user, provider, "create", {"protocol": str(provider.protocol)}
    )
    await db.commit()
    return SSOProviderResponse.model_validate(provider)


async def _locked_provider_mutation(
    db: AsyncSession,
    request: Request,
    current_user: CurrentUser,
    provider_id: UUID,
) -> SSOProvider:
    """Check current ownership and authority after lifecycle/provider waits.

    Lifecycle precedes resource rows, matching core recovery. Scalar actor/key
    reads avoid cached authentication state without reversing the row-lock
    order or invoking API-key authentication that commits usage. This rechecks
    queued requests; it does not serialize every subsequent credential writer.
    """
    actor_id = current_user.id
    org_id = _org_id(current_user)
    original = (
        current_user.user.token_version,
        current_user.role,
        org_id,
        current_user.user.hashed_password,
    )
    await lock_user_lifecycle(db)
    provider = (
        await db.execute(
            select(SSOProvider)
            .where(SSOProvider.id == provider_id, SSOProvider.deleted_at.is_(None))
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if provider is None or provider.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "SSO provider not found")
    actor = (
        await db.execute(
            select(
                User.token_version,
                User.role,
                User.organization_id,
                User.hashed_password,
                User.is_active,
                User.deleted_at,
            ).where(User.id == actor_id)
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
            status.HTTP_401_UNAUTHORIZED, "Authentication changed; retry with current credentials"
        )
    if current_user.is_scoped or actor.role not in (UserRole.SUPER_ADMIN, UserRole.ORG_ADMIN):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Insufficient permissions")
    claims = current_user.token_claims
    if claims.get("auth_method") == "api_key":
        try:
            key_id = UUID(claims["key_id"])
        except (ValueError, TypeError, KeyError):
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED, "Invalid API key authentication"
            ) from None
        key = (
            await db.execute(
                select(APIKey.is_active, APIKey.expires_at, APIKey.key_hash, APIKey.scopes).where(
                    APIKey.id == key_id, APIKey.user_id == actor_id
                )
            )
        ).one_or_none()
        if (
            key is None
            or not key.is_active
            or (key.expires_at is not None and key.expires_at <= datetime.now(UTC))
            or not verify_api_key(request.headers.get("x-api-key", ""), key.key_hash)
        ):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "API key was revoked or expired")
        # Provider management is a role-only gate: even newly broad scopes
        # cannot substitute for the initiating unscoped credential.
        if key.scopes:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN, "Scoped API keys cannot satisfy role-based gates"
            )
    else:
        from app.core.session_revocation import is_session_revoked_for_access_jti
        from app.core.token_blacklist import is_token_blacklisted

        if claims.get("tv", 0) != actor.token_version:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session was revoked")
        jti = claims.get("jti")
        if jti and (
            await is_token_blacklisted(str(jti))
            or await is_session_revoked_for_access_jti(db, str(jti))
        ):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session was revoked")
        expiry = claims.get("exp")
        if type(expiry) not in (int, float) or cast(float, expiry) <= datetime.now(UTC).timestamp():
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session expired")
    return provider


def _keep_what_is_not_shown(existing: SSOProvider, body: SSOProviderUpdate) -> None:
    """``extra_settings`` is replaced as a whole, and a reply holds only the part that has a
    field on the page: whoever sends that back would remove the rest unseen (E1359)."""
    if body.extra_settings is None or not isinstance(existing.extra_settings, dict):
        return
    unseen = {
        key: value
        for key, value in existing.extra_settings.items()
        if key not in SSOProviderExtras.model_fields
    }
    body.extra_settings = {**unseen, **body.extra_settings}


@router.patch(
    "/providers/{provider_id}",
    response_model=SSOProviderResponse,
    summary="Update SSO provider",
)
async def update_provider(
    request: Request,
    provider_id: UUID,
    body: SSOProviderUpdate,
    db: AsyncSession = Depends(get_session),
    current_user: CurrentUser = Depends(require_roles([UserRole.SUPER_ADMIN, UserRole.ORG_ADMIN])),
) -> SSOProviderResponse:
    """Update an existing SSO provider. An API key may change how it is shown, no more."""
    if set(body.model_dump(exclude_unset=True)) - PRESENTATION_COLUMNS:
        _refuse_an_api_key(current_user, "change how a provider signs accounts in")
    svc = SSOService(db)
    existing = await _locked_provider_mutation(db, request, current_user, provider_id)
    _keep_what_is_not_shown(existing, body)
    await _assert_may_change_trust(db, existing.id, body, current_user)
    _hold_secrets_to_their_address(existing, body)
    # enforce signing-certificate requirement at update time.
    # Protocol may come from the patch body or remain unchanged on existing.
    effective_protocol = getattr(body, "protocol", None) or existing.protocol
    # If the patch provides saml_certificate use that, else fall back to
    # whatever is already persisted on the provider row.
    patched_cert = getattr(body, "saml_certificate", None)
    effective_cert = patched_cert if patched_cert is not None else existing.saml_certificate
    _require_saml_certificate(effective_protocol, effective_cert)
    # a PATCH that changes default_role must stay within the caller's
    # tier (None = unchanged, skipped inside the helper).
    _validate_default_role(getattr(body, "default_role", None), current_user)
    _validate_role_mapping(getattr(body, "role_mapping", None), current_user)
    _require_readable_ca(getattr(body, "ldap_tls_ca_cert", None))
    # A secret that is sent differs from the stored one, which is encrypted.
    changed = sorted(
        field
        for field, value in body.model_dump(exclude_unset=True).items()
        if getattr(existing, field, None) != value
    )
    provider = await svc.update_provider(provider_id, body, updated_by=current_user.id)
    if not provider:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "SSO provider not found")
    # UPDATE expires server-generated updated_at. Materialize it explicitly
    # and validate the response before committing any provider changes.
    await db.refresh(provider)
    response = SSOProviderResponse.model_validate(provider)
    await _record_provider_change(
        db, request, current_user, provider, "update", {"changed": changed}
    )
    await db.commit()
    return response


@router.delete(
    "/providers/{provider_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_model=None,
    summary="Delete SSO provider",
)
async def delete_provider(
    request: Request,
    provider_id: UUID,
    db: AsyncSession = Depends(get_session),
    current_user: CurrentUser = Depends(require_roles([UserRole.SUPER_ADMIN, UserRole.ORG_ADMIN])),
) -> None:
    """Soft-delete an SSO provider."""
    svc = SSOService(db)
    provider = await _locked_provider_mutation(db, request, current_user, provider_id)
    try:
        deleted = await svc.delete_provider(provider_id)
    except SSOProviderInUseError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, reply_text(exc)) from exc
    if not deleted:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "SSO provider not found")
    await _record_provider_change(db, request, current_user, provider, "delete")
    await db.commit()


@router.post(
    "/providers/{provider_id}/test",
    response_model=SSOTestConnectionResponse,
    summary="Test SSO provider connectivity",
)
async def test_provider_connection(
    provider_id: UUID,
    db: AsyncSession = Depends(get_session),
    current_user: User = Depends(require_roles([UserRole.SUPER_ADMIN, UserRole.ORG_ADMIN])),
) -> SSOTestConnectionResponse:
    """Test connectivity to the identity provider."""
    org_id = _org_id(current_user)
    svc = SSOService(db)
    provider = await svc.get_provider(provider_id)
    if not provider or provider.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "SSO provider not found")
    return await svc.test_connection(provider)
