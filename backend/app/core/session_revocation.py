# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Shared per-device session-revocation check (AUTH-001).

Lives in ``app.core`` rather than the auth endpoint module so that BOTH the
auth router's local dependency AND the shared ``get_current_user_optional``
dependency can enforce per-device session revocation without creating an
``app.api -> app.core`` import cycle.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession


async def is_session_revoked_for_access_jti(session: AsyncSession, access_jti: str) -> bool:
    """Return True if the ``UserSession`` bound to this access-jti is revoked.

    Missing rows are treated as NOT-revoked (legacy compat — only sessions
    created after the ``access_jti`` migration are tracked). A targeted
    ``DELETE /auth/sessions/{id}`` flips ``revoked_at``/``is_revoked`` WITHOUT
    bumping ``token_version`` or blacklisting the JTI, so this row check is the
    only thing that makes a single-device revocation take effect on the shared
    REST path before the access token naturally expires (default 60 min).
    """
    from app.models import UserSession

    res = await session.execute(
        select(UserSession.revoked_at, UserSession.is_revoked).where(
            UserSession.access_jti == access_jti
        )
    )
    row = res.first()
    if row is None:
        return False
    revoked_at, is_revoked = row
    return revoked_at is not None or bool(is_revoked)


def session_jti_of(claims: Mapping[str, Any] | None) -> str | None:
    """The access-jti of the sign-in a token belongs to, for the revocation check.

    A full access token is its session's own token. A stream token (scope "stream",
    60 seconds, minted by the camera stream-token route) has a jti no session row
    knows, so it carries the minting token's jti as ``sjti``; without it, signing that
    session out never reached the media the stream token opened.
    """
    if not claims:
        return None
    jti = claims.get("sjti") if claims.get("scope") == "stream" else claims.get("jti")
    return str(jti) if jti else None
