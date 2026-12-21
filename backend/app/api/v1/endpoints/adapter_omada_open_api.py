# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Omada Open API auth endpoints
=======================================================

Wraps the OAuth2 client-credentials flow against the controller's
``/openapi/v1/...`` surface. The Open API is documented and stable
across controller upgrades, unlike the v2 web API the rest of the
adapter uses today. We expose it here so adapters can migrate
individual methods over progressively.

Tokens are NEVER persisted — every call performs the OAuth handshake
fresh. That keeps secrets out of our DB at the cost of a roundtrip;
real production deployments should store the resulting access token
in Redis with a short TTL.

URL layout::

    POST  /api/v1/gateway-openapi/{controller_id}/token
    POST  /api/v1/gateway-openapi/{controller_id}/refresh
    POST  /api/v1/gateway-openapi/{controller_id}/introspect
    GET   /api/v1/gateway-openapi/{controller_id}/sites
"""

from __future__ import annotations

from typing import Annotated, Any
from uuid import UUID

import jwt
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from jwt.exceptions import PyJWTError
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.dependencies import CurrentUser, changes_nothing, require_permissions
from app.db.session import get_session
from app.services.adapter_base import GatewayServiceBase

router = APIRouter(prefix="/gateway-openapi", tags=["gateway-openapi"])


class TokenRequest(BaseModel):
    client_id: str = Field(min_length=1, max_length=256)
    client_secret: str = Field(min_length=1, max_length=512)


class RefreshRequest(BaseModel):
    client_id: str
    client_secret: str
    refresh_token: str


class IntrospectRequest(BaseModel):
    access_token: str


class _OpenApiService(GatewayServiceBase):
    # The Open API is Omada-only; a client of another vendor has no
    # open_api_* methods and used to surface as a 500.
    SUPPORTED_CONTROLLER_TYPE = "omada"

    """Thin service wrapping the four bootstrap calls on the client."""


@router.post("/{controller_id}/token")
async def open_api_token(
    controller_id: UUID,
    body: TokenRequest,
    user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    svc = _OpenApiService(session)
    ctrl = await svc._get_controller(controller_id, user.organization_id)
    client = await svc._get_client(ctrl)
    return await client.open_api_get_token(
        client_id=body.client_id, client_secret=body.client_secret
    )


@router.post("/{controller_id}/refresh")
async def open_api_refresh(
    controller_id: UUID,
    body: RefreshRequest,
    user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    svc = _OpenApiService(session)
    ctrl = await svc._get_controller(controller_id, user.organization_id)
    client = await svc._get_client(ctrl)
    return await client.open_api_refresh_token(
        client_id=body.client_id,
        client_secret=body.client_secret,
        refresh_token=body.refresh_token,
    )


@router.post("/{controller_id}/introspect", dependencies=[Depends(changes_nothing)])
async def open_api_introspect(
    controller_id: UUID,
    body: IntrospectRequest,
    user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    svc = _OpenApiService(session)
    ctrl = await svc._get_controller(controller_id, user.organization_id)
    client = await svc._get_client(ctrl)
    return await client.open_api_introspect(access_token=body.access_token)


_TOKEN_IN_ADDRESS = (
    "The Omada access token is not taken in the address, where access logs keep it. "
    "Send it in the X-Omada-Access-Token header."
)
_TOKEN_IN_AUTHORIZATION = (
    "The Authorization header carries the Omada access token only for a caller signed in "
    "with an API key (X-API-Key), and never a token FreeSDN signed. Send it in the "
    "X-Omada-Access-Token header."
)


def _signed_by_freesdn(value: str) -> bool:
    """A token FreeSDN signed, of any type, expired or revoked too: FreeSDN's own
    sign-in, which never goes to a controller."""
    try:
        jwt.decode(
            value,
            settings.jwt_signing_key,
            algorithms=[settings.ALGORITHM],
            options={
                "verify_exp": False,
                "verify_nbf": False,
                "verify_iat": False,
                "verify_aud": False,
                "verify_iss": False,
            },
        )
    except PyJWTError:
        return False
    return True


@router.get("/{controller_id}/sites")
async def open_api_sites(
    controller_id: UUID,
    request: Request,
    user: Annotated[CurrentUser, Depends(require_permissions("controller:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    omada_token: Annotated[
        str | None,
        Header(
            alias="X-Omada-Access-Token",
            description="The Omada Open API access token from the /token call.",
            max_length=4096,
        ),
    ] = None,
    authorization: Annotated[
        str | None,
        Header(
            alias="Authorization",
            description=(
                "Only for callers signed in with an API key (X-API-Key): the Omada "
                "token as 'Bearer <token>'. A signed-in session's own Bearer token "
                "travels here, so use X-Omada-Access-Token."
            ),
        ),
    ] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=500)] = 100,
) -> Any:
    # The token used to be accepted as an `access_token` query parameter: nginx's
    # access log and the request trace kept it, and the Authorization header the
    # parameter pointed to carries FreeSDN's own sign-in for a session or JWT caller,
    # so the parameter was the only way that worked (security review 2026-12-12). A
    # token in the address is refused; it never reaches the controller.
    if "access_token" in request.query_params:
        raise HTTPException(status_code=400, detail=_TOKEN_IN_ADDRESS)
    token = (omada_token or "").strip()
    if not token and authorization:
        scheme, _, header_token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not header_token.strip():
            raise HTTPException(
                status_code=401,
                detail="Authorization header must be of the form 'Bearer <token>'.",
            )
        token = header_token.strip()
        # A session or JWT caller's Authorization header is FreeSDN's own sign-in, and it
        # went to the controller as the Omada token whenever X-Omada-Access-Token was left
        # out (security review 2026-12-17). Only an API-key caller's header is taken, and
        # never a token FreeSDN signed.
        if not request.headers.get("X-API-Key") or _signed_by_freesdn(token):
            raise HTTPException(status_code=400, detail=_TOKEN_IN_AUTHORIZATION)
    if not token:
        raise HTTPException(
            status_code=401,
            detail="Missing access token. Send it in the X-Omada-Access-Token header.",
        )

    svc = _OpenApiService(session)
    ctrl = await svc._get_controller(controller_id, user.organization_id)
    client = await svc._get_client(ctrl)
    # Only the Omada client speaks the Open API; any other vendor's client
    # reached this call and raised AttributeError as a 500.
    method = svc._client_method(ctrl, client, "open_api_get_sites")
    return await method(access_token=token, page=page, page_size=page_size)
