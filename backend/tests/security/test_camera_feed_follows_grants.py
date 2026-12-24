# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An open live picture ends once its viewer may no longer watch the camera (E1126).

A running feed asked the database again only whether the viewer was still signed in. The
sites and the camera grants were asked when the picture opened, so a right taken back left
it running until the browser tab was closed.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints import websocket as realtime
from app.models.core import Organization, Site, User, UserSiteAccess
from app.modules.cameras import api as cameras_api
from app.modules.cameras.models import Camera, CameraAccessGrant


@pytest.fixture
async def viewing(db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """An operator with a grant at the camera's site and one on the camera itself."""

    @contextlib.asynccontextmanager
    async def _factory() -> AsyncIterator[AsyncSession]:
        yield db_session

    monkeypatch.setattr("app.db.async_session_factory", _factory)
    tag = uuid4().hex[:12]
    org = Organization(id=uuid4(), name="Feed", slug=f"feed-{tag}")
    db_session.add(org)
    await db_session.flush()
    sites = [
        Site(id=uuid4(), organization_id=org.id, name=name, slug=f"{name}-{tag}")
        for name in ("here", "elsewhere")
    ]
    user = User(
        id=uuid4(),
        email=f"feed-{tag}@example.com",
        username=f"feed-{tag}",
        hashed_password="not-used",
        role="operator",
        is_active=True,
        is_verified=True,
        organization_id=org.id,
    )
    db_session.add_all([*sites, user])
    await db_session.flush()
    camera = Camera(
        id=uuid4(),
        organization_id=org.id,
        site_id=sites[0].id,
        name="Door",
        ip_address="192.0.2.31",
        channel_id=1,
    )
    db_session.add(camera)
    await db_session.flush()
    at_site = UserSiteAccess(user_id=user.id, site_id=sites[0].id, access_level="read")
    on_camera = CameraAccessGrant(
        organization_id=org.id,
        user_id=user.id,
        camera_id=camera.id,
        access_level="viewer",
        can_live=True,
    )
    db_session.add_all([at_site, on_camera])
    await db_session.flush()
    return SimpleNamespace(
        db=db_session,
        org=org,
        user=user,
        camera=camera,
        at_site=at_site,
        on_camera=on_camera,
        elsewhere=sites[1],
    )


async def _take_back(viewing: SimpleNamespace, what: str) -> None:
    if what == "camera grant":
        viewing.on_camera.can_live = False
    else:
        viewing.at_site.site_id = viewing.elsewhere.id
    await viewing.db.flush()
    viewing.db.expire(viewing.user, ["site_access"])


@pytest.mark.parametrize("what", ["camera grant", "site grant"])
async def test_a_feed_over_http_ends_when_a_right_is_taken_back(
    viewing: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    """The check that the MJPEG and the MP4 feed make between two chunks."""
    monkeypatch.setattr(realtime, "_WS_REVALIDATION_INTERVAL_SECONDS", 0)
    goes_on = cameras_api._session_recheck(viewing.user, viewing.camera.id, "MJPEG")
    assert await goes_on()
    assert await goes_on(), "nothing changed"

    await _take_back(viewing, what)

    assert not await goes_on()


@pytest.mark.parametrize("what", ["camera grant", "site grant"])
async def test_the_low_latency_feed_ends_when_a_right_is_taken_back(
    viewing: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    class _Upstream:
        async def recv(self) -> bytes:
            await _take_back(viewing, what)
            await realtime.handle_ws_control(
                {"kind": "user_access_changed", "user_id": str(viewing.user.id)}
            )
            await asyncio.Event().wait()
            return b""

    @contextlib.asynccontextmanager
    async def _connect(*_args: Any, **_kwargs: Any) -> AsyncIterator[_Upstream]:
        yield _Upstream()

    monkeypatch.setattr("websockets.connect", _connect)
    monkeypatch.setattr(cameras_api._nvr_limiter, "acquire", AsyncMock(return_value=True))
    monkeypatch.setattr(cameras_api._nvr_limiter, "release", AsyncMock())
    monkeypatch.setattr(cameras_api, "_ensure_go2rtc_stream", AsyncMock())
    monkeypatch.setattr(
        cameras_api,
        "_resolve_credentials",
        AsyncMock(return_value=("192.0.2.31", 554, "viewer", "synthetic")),
    )
    browser = MagicMock(
        cookies={"freesdn_access": "cookie-token"},
        close=AsyncMock(),
        accept=AsyncMock(),
        receive=AsyncMock(side_effect=asyncio.Event().wait),
    )
    signed_in = {
        "user_id": str(viewing.user.id),
        "organization_id": str(viewing.org.id),
        "role": "operator",
        "token_version": viewing.user.token_version or 0,
        "access_jti": None,
    }
    request_session = SimpleNamespace(execute=viewing.db.execute, close=AsyncMock())

    with (
        patch.object(realtime, "_validate_ws_origin", AsyncMock(return_value=True)),
        patch.object(realtime, "authenticate_websocket", AsyncMock(return_value=signed_in)),
    ):
        await asyncio.wait_for(
            cameras_api.live_mse_ws(
                browser,
                viewing.camera.id,
                request_session,  # type: ignore[arg-type]
                token=None,
                quality="main",
            ),
            timeout=5,
        )

    browser.accept.assert_awaited()
    browser.close.assert_awaited()


async def test_a_changed_camera_grant_has_the_open_feeds_ask_at_once(
    viewing: SimpleNamespace,
) -> None:
    """Not only at the next check, up to five minutes later."""
    from app.core.access_changes import _CHANGED

    viewing.db.sync_session.info.pop(_CHANGED, None)
    grant = (
        await viewing.db.execute(
            select(CameraAccessGrant).where(CameraAccessGrant.id == viewing.on_camera.id)
        )
    ).scalar_one()
    grant.can_live = False
    await viewing.db.flush()

    assert viewing.db.sync_session.info.get(_CHANGED) == {str(viewing.user.id)}
