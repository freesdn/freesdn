# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Signing a device out closes its live connection, also after a token refresh (E284).

The connection keeps the token id it was opened with. A refresh writes the new token's
id over it on the sign-in's row, so the periodic check found no row, and took that for
"not revoked": the signed-out device went on receiving events until it closed the page.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import delete, select

from app.api.v1.endpoints import websocket as ws
from app.models.core import UserSession
from tests.account_helpers import SameSession, account, organization


@pytest.fixture
async def connection(db_session, monkeypatch: pytest.MonkeyPatch) -> Any:
    """A signed-in user's connection, checked once at connect, and the sign-in's row."""
    monkeypatch.setattr("app.db.async_session_factory", SameSession(db_session))
    user = await account(db_session, await organization(db_session))
    now = datetime.now(UTC)
    row = UserSession(
        user_id=user.id,
        access_jti=uuid4().hex,
        refresh_jti=uuid4().hex,
        created_at=now,
        expires_at=now + timedelta(days=1),
    )
    other = UserSession(
        user_id=user.id, access_jti=uuid4().hex, created_at=now, expires_at=row.expires_at
    )
    db_session.add_all([row, other])
    await db_session.flush()
    info = ws.ConnectionInfo(
        websocket=None,
        user_id=str(user.id),
        organization_id=str(user.organization_id),
        token_version=1,
        access_jti=row.access_jti,
    )
    assert await ws._revalidate_ws_session(info)
    # The browser refreshes its token; the connection stays open.
    row.access_jti = uuid4().hex
    await db_session.flush()
    assert await ws._revalidate_ws_session(info), "a refresh does not close the connection"
    return info, row, other


async def test_a_signed_out_device_loses_its_connection(db_session, connection) -> None:
    info, row, _other = connection
    row.revoked_at = datetime.now(UTC)
    await db_session.flush()
    assert not await ws._revalidate_ws_session(info)


async def test_a_sign_in_whose_row_is_gone_has_ended(db_session, connection) -> None:
    info, row, _other = connection
    await db_session.execute(delete(UserSession).where(UserSession.id == row.id))
    assert not await ws._revalidate_ws_session(info)


async def test_signing_out_another_device_leaves_this_one(db_session, connection) -> None:
    info, _row, other = connection
    other.revoked_at = datetime.now(UTC)
    await db_session.flush()
    assert await ws._revalidate_ws_session(info)


async def test_a_token_without_a_listed_session_stays_connected(db_session, connection) -> None:
    """A sign-in no row was ever written for cannot be signed out by itself: as before."""
    info, _row, _other = connection
    info.session_id, info.access_jti = None, uuid4().hex
    assert (
        await db_session.scalar(
            select(UserSession.id).where(UserSession.access_jti == info.access_jti)
        )
        is None
    )
    assert await ws._revalidate_ws_session(info)
