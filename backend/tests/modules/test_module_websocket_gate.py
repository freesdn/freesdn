# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A module's WebSocket passes the module's on/off check, and only then opens (E1207).

The check on every module router asks who is calling, and that question was written for a
Request. FastAPI runs the check for the router's WebSockets too and has no Request to give
there, so the low-latency live picture of a camera (``/cameras/{id}/live/mse``) ended with
an error before its handler began, and the page fell back to MJPEG each time. The tests of
the handler call it directly, so they never met the check.

Here the router is mounted as the product mounts it and the socket is opened through ASGI.
Real PostgreSQL and a real token; go2rtc is a double.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.middleware import setup_exception_handlers
from app.core.security import create_access_token
from app.db import get_session
from app.models.core import Site
from app.modules.cameras import api
from app.modules.cameras.models import Camera
from app.modules.cameras.module import CamerasModule
from app.modules.loader import ModuleLoader
from app.modules.models import OrganizationModule
from tests.account_helpers import SameSession, account, organization


class _Go2rtc:
    """Sends one piece of video, then nothing more."""

    def __init__(self) -> None:
        self.left = [b"moof"]

    async def recv(self) -> bytes:
        if not self.left:
            await asyncio.Event().wait()
        return self.left.pop()

    async def send(self, _message: Any) -> None:
        return None


@pytest.fixture
async def wall(db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch) -> Any:
    """A signed-in viewer, a camera, and the cameras module mounted by the loader."""
    org = await organization(db_session)
    site = Site(name="Yard", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    camera = Camera(
        organization_id=org.id, site_id=site.id, name="Gate", ip_address="192.0.2.9", channel_id=1
    )
    db_session.add(camera)
    user = await account(db_session, org, "org_admin")

    async def same_session() -> AsyncIterator[AsyncSession]:
        yield db_session

    @contextlib.asynccontextmanager
    async def go2rtc(*_args: Any, **_kwargs: Any) -> AsyncIterator[_Go2rtc]:
        yield _Go2rtc()

    monkeypatch.setattr(db_session, "close", AsyncMock())  # the test reads on with it
    monkeypatch.setattr("app.db.async_session_factory", SameSession(db_session))
    monkeypatch.setattr("websockets.connect", go2rtc)
    monkeypatch.setattr(
        api, "_resolve_credentials", AsyncMock(return_value=("192.0.2.9", 554, "viewer", "x"))
    )
    monkeypatch.setattr(api, "_ensure_go2rtc_stream", AsyncMock())
    app = FastAPI()
    setup_exception_handlers(app)
    module = CamerasModule()
    loader = ModuleLoader(registry=SimpleNamespace(modules={module.id: module}))  # type: ignore[arg-type]
    monkeypatch.setattr(loader, "subscribe_event_handlers", lambda: [])
    loader.register_routes(app)
    app.dependency_overrides[get_session] = same_session
    token = create_access_token(
        subject=str(user.id),
        token_version=user.token_version,
        extra_claims={"org_id": str(org.id), "role": "org_admin"},
    )
    return SimpleNamespace(app=app, db=db_session, org=org, camera=camera, token=token)


async def _open(wall: Any) -> list[dict[str, Any]]:
    """What the browser gets when it opens the camera's live socket, as far as the first
    piece of video or the refusal."""
    got: list[dict[str, Any]] = []
    over = asyncio.Event()
    asked = [{"type": "websocket.connect"}]

    async def receive() -> dict[str, Any]:
        if asked:
            return asked.pop()
        await over.wait()
        return {"type": "websocket.disconnect", "code": 1000}

    async def send(message: dict[str, Any]) -> None:
        got.append(message)
        if message["type"] != "websocket.accept":
            over.set()

    path = f"/api/v1/cameras/{wall.camera.id}/live/mse"
    scope = {
        "type": "websocket",
        "asgi": {"version": "3.0", "spec_version": "2.4"},
        "http_version": "1.1",
        "scheme": "ws",
        "path": path,
        "raw_path": path.encode(),
        "root_path": "",
        "query_string": b"quality=main",
        "headers": [
            (b"host", b"freesdn.test"),
            (b"origin", b"http://freesdn.test"),
            (b"cookie", f"freesdn_access={wall.token}".encode()),
        ],
        "client": ("192.0.2.77", 40000),
        "server": ("freesdn.test", 80),
        "subprotocols": [],
        "state": {},
        "extensions": {"websocket.http.response": {}},
    }
    await asyncio.wait_for(wall.app(scope, receive, send), 20)
    return got


async def test_the_live_socket_of_a_camera_opens(wall: Any) -> None:
    """Fails on the old check: TypeError, no request, before the handler."""
    got = await _open(wall)

    assert [m["type"] for m in got[:2]] == ["websocket.accept", "websocket.send"]
    assert got[1]["bytes"] == b"moof"


async def test_the_live_socket_of_a_disabled_module_stays_closed(wall: Any) -> None:
    wall.db.add(
        OrganizationModule(organization_id=wall.org.id, module_id="cameras", is_enabled=False)
    )
    await wall.db.flush()

    got = await _open(wall)

    assert got[0]["type"] == "websocket.http.response.start"
    assert got[0]["status"] == 403
    api._ensure_go2rtc_stream.assert_not_awaited()  # type: ignore[attr-defined]


async def test_the_live_socket_asks_for_a_sign_in(wall: Any) -> None:
    wall.token = "not-a-token"

    got = await _open(wall)

    assert [m["type"] for m in got] == ["websocket.close"]
    assert got[0]["code"] == 1008
