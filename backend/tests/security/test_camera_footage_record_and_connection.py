# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Footage leaves with its record saved, and an open picture holds no database connection.

E1201: a clip or a sealed hold was sent while its audit record waited to be saved. The
record's lock on the audit chain was held until the last byte was out: every other audited
action waited, and after some minutes the record was lost with its transaction.
E1202: one that could not be recorded was handed out, or deleted, all the same.
E1203: a live picture kept its request's database connection for as long as it was open.

Real PostgreSQL; the recorder and go2rtc are replaced, nothing is contacted.
"""

from __future__ import annotations

import contextlib
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints import websocket as realtime
from app.core.config import settings
from app.core.crypto import encrypt_credential
from app.core.dependencies import CurrentUser
from app.models.core import Site
from app.models.security_audit import AuditLogRecord
from app.modules.cameras import api
from app.modules.cameras.models import Camera, EvidenceArchive
from app.modules.cameras.schemas import VideoExportRequest
from app.modules.cameras.service import CameraService
from app.services.audit import AuditService
from tests.account_helpers import account, organization

START = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)


@pytest.fixture
async def held(db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Any:
    """A camera with a sealed hold, and the administrator who asks for its footage."""
    monkeypatch.setattr(settings, "EVIDENCE_DIR", str(tmp_path))
    org = await organization(db_session)
    site = Site(name="Yard", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    camera = Camera(
        organization_id=org.id,
        site_id=site.id,
        name="Gate",
        ip_address="10.1.2.9",
        port=554,
        channel_id=1,
        vendor="Hikvision",
        device_type="hikvision",
        username="viewer",
        password_encrypted=encrypt_credential("not-a-secret"),
    )
    db_session.add(camera)
    await db_session.flush()
    clip = tmp_path / "sealed.mp4"
    clip.write_bytes(b"sealed clip")
    hold = EvidenceArchive(
        organization_id=org.id,
        camera_id=camera.id,
        camera_name="Gate",
        start_time=START,
        end_time=START + timedelta(minutes=1),
        status="ready",
        file_path=str(clip),
        file_size=11,
        sha256="0" * 64,
    )
    db_session.add(hold)
    user = await account(db_session, org, "org_admin")
    await db_session.commit()

    async def chunks(**_window: Any) -> AsyncIterator[bytes]:
        yield b"clip"

    adapter = SimpleNamespace(disconnect=AsyncMock(), stream_clip_watermarked=chunks)
    monkeypatch.setattr(api, "_get_adapter_for_camera", AsyncMock(return_value=(adapter, 1)))
    return SimpleNamespace(
        db=db_session,
        camera=camera,
        hold=hold,
        clip=clip,
        adapter=adapter,
        user=CurrentUser(user, permissions=[], token_claims={"tv": user.token_version}),
    )


def _export(held: Any) -> Awaitable[Any]:
    body = VideoExportRequest(start_time=START, end_time=START + timedelta(seconds=30))
    service = CameraService(held.db)
    return api.export_video_clip(held.camera.id, body, held.user, service, held.db)


SENT: dict[str, Callable[[Any], Awaitable[Any]]] = {
    "video_export": _export,
    "evidence_bundle": lambda h: api.download_evidence_bundle(h.user, h.db, str(h.hold.id)),
    "evidence_download": lambda h: api.download_evidence(h.hold.id, h.user, h.db),
}
ASKED = SENT | {"evidence_delete": lambda h: api.delete_evidence(h.hold.id, h.user, h.db)}


async def _recorded(held: Any) -> list[str]:
    rows = await held.db.scalars(
        select(AuditLogRecord).where(AuditLogRecord.actor_id == str(held.user.id))
    )
    return [row.extra_metadata["action"] for row in rows]


@pytest.mark.parametrize("what", SENT)
async def test_footage_is_recorded_before_its_first_byte(held: Any, what: str) -> None:
    """E1201. Fails on the old routes: the transaction with the record, and with it the
    lock every audited action waits for, was open until the last byte."""
    reply = await SENT[what](held)

    assert reply.status_code == 200
    assert not held.db.in_transaction()
    await held.db.rollback()  # a request that ends badly, or takes too long
    assert await _recorded(held) == [what]


@pytest.mark.parametrize("what", ASKED)
async def test_footage_that_cannot_be_recorded_stays(
    held: Any, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    """E1202. Fails on the old routes: handed out, or gone, with nothing to show for it."""
    monkeypatch.setattr(
        AuditService, "persist_record", AsyncMock(side_effect=RuntimeError("not writable"))
    )
    hold_id = held.hold.id  # read now: the refusal's rollback forgets what was loaded
    holds = select(EvidenceArchive.id).where(EvidenceArchive.camera_id == held.camera.id)

    with pytest.raises(HTTPException) as refused:
        await ASKED[what](held)

    assert refused.value.status_code == 503
    assert "audit log unavailable" in refused.value.detail
    assert held.clip.read_bytes() == b"sealed clip"
    assert list(held.clip.parent.iterdir()) == [held.clip]
    assert list(await held.db.scalars(holds)) == [hold_id]
    if what == "video_export":
        held.adapter.disconnect.assert_awaited_once()


async def test_a_deleted_hold_is_recorded_and_gone(held: Any) -> None:
    """E1202: as before when the record can be saved."""
    reply = await ASKED["evidence_delete"](held)

    assert reply["status"] == "ok"
    assert not held.clip.exists()
    assert await _recorded(held) == ["evidence_delete"]


@pytest.fixture
def live(held: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    """The camera's live feeds: the viewer is asked for again at every chunk, in a session
    of its own, and ``held.open`` notes at each whether the request's is still in use."""
    held.open = []
    held.asked_again = 0

    @contextlib.asynccontextmanager
    async def own_session() -> AsyncIterator[AsyncSession]:
        held.asked_again += 1
        async with AsyncSession(
            bind=held.db.bind, join_transaction_mode="create_savepoint"
        ) as session:
            yield session

    async def signed_in(*_args: Any, **_kwargs: Any) -> CurrentUser:
        await held.db.execute(select(Camera.id))
        return held.user

    async def frame(_key: str) -> bytes:
        held.open.append(held.db.in_transaction())
        return b"jpeg"

    async def mp4() -> AsyncIterator[bytes]:
        while True:
            held.open.append(held.db.in_transaction())
            yield b"\x00" * 65536

    real_client = httpx.AsyncClient
    go2rtc = httpx.MockTransport(lambda _request: httpx.Response(200, content=mp4()))
    monkeypatch.setattr(
        httpx, "AsyncClient", lambda **kw: real_client(**kw | {"transport": go2rtc})
    )
    monkeypatch.setattr("app.db.async_session_factory", own_session)
    monkeypatch.setattr(realtime, "_WS_REVALIDATION_INTERVAL_SECONDS", 0)
    monkeypatch.setattr(api, "_authenticate_media_request", signed_in)
    monkeypatch.setattr(api, "_ensure_go2rtc_stream", AsyncMock())
    monkeypatch.setattr(
        api, "_pin_url_to_resolved_ip", MagicMock(side_effect=ValueError("no native MJPEG here"))
    )
    monkeypatch.setattr(
        api,
        "_snapshot_cache",
        SimpleNamespace(
            subscribe=AsyncMock(return_value="k"),
            unsubscribe=AsyncMock(),
            get_frame=lambda _key: None,
            wait_frame=frame,
        ),
    )
    monkeypatch.setattr(api._nvr_limiter, "acquire", AsyncMock(return_value=True))
    monkeypatch.setattr(api._nvr_limiter, "release", AsyncMock())
    return held


@pytest.mark.parametrize("route", [api.stream_mjpeg, api.live_stream_mp4])
async def test_an_open_picture_holds_no_database_connection(live: Any, route: Any) -> None:
    """E1203. Fails on the old feeds: the session that let the viewer in stayed in use."""
    request = SimpleNamespace(cookies={}, headers={}, is_disconnected=AsyncMock(return_value=False))
    more = {"max_fps": 0} if route is api.stream_mjpeg else {}

    reply = await route(
        live.camera.id, request, CameraService(live.db), live.db, quality="sub", token=None, **more
    )
    feed = reply.body_iterator
    for _ in range(7):
        await anext(feed)
    await feed.aclose()

    assert len(live.open) >= 2
    assert not any(live.open)
    assert live.asked_again >= 2, "the viewer is still asked for while the picture is open"


async def test_an_open_mse_relay_holds_no_database_connection(
    live: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1203. Fails on the old relay, which is open for as long as the browser's socket."""

    class Upstream:
        async def recv(self) -> bytes:
            live.open.append(live.db.in_transaction())
            if len(live.open) > 2:
                raise ConnectionError("the end of this feed")
            return b"segment"

    @contextlib.asynccontextmanager
    async def connect(*_args: Any, **_kwargs: Any) -> AsyncIterator[Upstream]:
        yield Upstream()

    async def idle() -> None:
        await realtime.asyncio.Event().wait()

    monkeypatch.setattr("websockets.connect", connect)
    monkeypatch.setattr(realtime, "_WS_REVALIDATION_INTERVAL_SECONDS", 60)
    monkeypatch.setattr(realtime, "_validate_ws_origin", AsyncMock(return_value=True))
    claims = {
        "user_id": str(live.user.id),
        "organization_id": str(live.user.organization_id),
        "role": "org_admin",
        "token_version": live.user.token_claims["tv"],
        "access_jti": None,
    }
    monkeypatch.setattr(realtime, "authenticate_websocket", AsyncMock(return_value=claims))
    socket = MagicMock(cookies={"freesdn_access": "cookie-token"})
    socket.receive = AsyncMock(side_effect=idle)
    for name in ("accept", "close", "send_bytes"):
        setattr(socket, name, AsyncMock())

    await api.live_mse_ws(socket, live.camera.id, live.db, token=None, quality="main")

    socket.accept.assert_awaited_once()
    assert socket.send_bytes.await_count == 2
    assert live.open == [False, False, False]
