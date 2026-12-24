# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Footage leaves with its record saved, and an open picture holds no database connection.

E1201: a clip or a sealed hold was sent while its audit record waited to be saved. The
record's lock on the audit chain was held until the last byte was out: every other audited
action waited, and after some minutes the record was lost with its transaction.
E1202: one that could not be recorded was handed out, or deleted, all the same.
E1203: a live picture kept its request's database connection for as long as it was open.
E1218: so did one picture, for as long as its camera took to answer, or not to.
E1219: opening a live picture asked for a second connection while it had the first.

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
from app.modules.ai.governance import governance
from app.modules.cameras import api
from app.modules.cameras.models import Camera, EvidenceArchive
from app.modules.cameras.schemas import VideoExportRequest
from app.modules.cameras.service import (
    CameraService,
    RecordingService,
    StreamService,
    TranscodeService,
)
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


async def test_a_hold_whose_file_cannot_be_removed_is_kept(
    held: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1216. Fails on the old route: "deleted", with the footage still in the evidence
    folder and no hold left that shows it or can delete it."""
    monkeypatch.setattr("os.remove", MagicMock(side_effect=OSError(30, "Read-only file system")))

    with pytest.raises(HTTPException) as refused:
        await ASKED["evidence_delete"](held)

    assert refused.value.status_code == 503
    assert "Read-only file system" in refused.value.detail
    assert "the hold was kept" in refused.value.detail
    await held.db.rollback()  # as the request ends
    assert await held.db.scalar(select(EvidenceArchive.status)) == "ready"
    rows = await held.db.scalars(
        select(AuditLogRecord.status)
        .where(AuditLogRecord.actor_id == str(held.user.id))
        .order_by(AuditLogRecord.timestamp)
    )
    assert list(rows) == ["success", "failure"]

    monkeypatch.undo()
    assert (await ASKED["evidence_delete"](held))["status"] == "ok"
    assert not held.clip.exists()


async def test_a_hold_whose_file_is_gone_can_be_deleted(held: Any) -> None:
    held.clip.unlink()

    assert (await ASKED["evidence_delete"](held))["status"] == "ok"
    assert await held.db.scalar(select(EvidenceArchive.id)) is None


@pytest.fixture
def live(held: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    """The camera's live feeds: the viewer is asked for again at every chunk, in a session
    of its own, and ``held.open`` notes at each whether the request's is still in use."""
    held.open = []
    held.asked_again = 0
    held.beside = []  # whether the request's connection is in use as another is asked for

    @contextlib.asynccontextmanager
    async def own_session() -> AsyncIterator[AsyncSession]:
        held.asked_again += 1
        held.beside.append(held.db.in_transaction())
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


async def _relay(live: Any, monkeypatch: pytest.MonkeyPatch, role: str) -> Any:
    """A browser's socket, through which the live picture went until its feed ended."""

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
        "role": role,
        "token_version": live.user.token_claims["tv"],
        "access_jti": None,
    }
    monkeypatch.setattr(realtime, "authenticate_websocket", AsyncMock(return_value=claims))
    socket = MagicMock(cookies={"freesdn_access": "cookie-token"})
    socket.receive = AsyncMock(side_effect=idle)
    for name in ("accept", "close", "send_bytes"):
        setattr(socket, name, AsyncMock())

    await api.live_mse_ws(socket, live.camera.id, live.db, token=None, quality="main")
    return socket


async def test_an_open_mse_relay_holds_no_database_connection(
    live: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1203. Fails on the old relay, which is open for as long as the browser's socket."""
    socket = await _relay(live, monkeypatch, "org_admin")

    socket.accept.assert_awaited_once()
    assert socket.send_bytes.await_count == 2
    assert live.open == [False, False, False]


@pytest.mark.parametrize(("role", "asked"), [("org_admin", 1), ("operator", 2)])
async def test_opening_a_live_picture_takes_one_connection_at_a_time(
    live: Any, monkeypatch: pytest.MonkeyPatch, role: str, asked: int
) -> None:
    """E1219. Fails on the old relay: the viewer's sign-in, and an operator's sites, were
    asked for on a second connection while the request had its own. As many pictures at once
    as there are connections each waited for one more, and after 30 s all were refused."""
    socket = await _relay(live, monkeypatch, role)

    socket.accept.assert_awaited_once()
    assert live.beside == [False] * asked


def _asked(held: Any, answer: Any) -> Any:
    """A camera's answer, which notes whether the request still has a connection then."""

    async def asked(*_args: Any, **_kwargs: Any) -> Any:
        held.open.append(held.db.in_transaction())
        return answer

    return asked


async def _snapshot(held: Any) -> Any:
    request = SimpleNamespace(cookies={}, headers={})
    return await api.get_snapshot(held.camera.id, request, StreamService(held.db), held.db, None)


async def _playback_frame(held: Any) -> Any:
    request = SimpleNamespace(cookies={}, headers={})
    service = RecordingService(held.db)
    return await api.get_playback_frame(held.camera.id, request, service, held.db, START, None)


async def _hls(held: Any) -> Any:
    body = api.HLSSessionStartRequest(quality="source")
    return await api.start_hls_stream(
        held.camera.id, body, held.user, CameraService(held.db), held.db
    )


async def _codec(held: Any) -> Any:
    return await api.get_codec_info(held.camera.id, held.user, CameraService(held.db), held.db)


async def _scene(held: Any) -> Any:
    return await api.analyze_scene(held.camera.id, held.user, CameraService(held.db), held.db)


@pytest.mark.parametrize("ask", [_snapshot, _playback_frame, _hls, _codec, _scene])
async def test_a_camera_is_waited_for_without_a_database_connection(
    held: Any, monkeypatch: pytest.MonkeyPatch, ask: Callable[[Any], Awaitable[Any]]
) -> None:
    """E1218. Fails on the old routes: each kept its connection while the camera, the
    recorder or the model answered, so 20 tiles of cameras that did not answer took every
    connection of a small installation, and no page loaded."""
    held.open = []
    adapter = SimpleNamespace(
        connect=_asked(held, True),
        get_snapshot=_asked(held, b"jpeg"),
        get_playback_frame=_asked(held, b"jpeg"),
        disconnect=AsyncMock(),
    )
    monkeypatch.setattr(StreamService, "_create_camera_adapter", lambda *_a, **_kw: adapter)
    monkeypatch.setattr(api, "_authenticate_media_request", AsyncMock(return_value=held.user))
    monkeypatch.setattr(api, "_ensure_go2rtc_stream", _asked(held, None))
    monkeypatch.setattr(TranscodeService, "detect_codec", _asked(held, {"codec": "h264"}))
    monkeypatch.setattr(api, "_LIVE_CODEC_CACHE", {})
    started = {"session_id": "s", "playlist_url": "/p", "codec": "h264"}
    monkeypatch.setattr(api, "_shared_hls_request", _asked(held, started))
    monkeypatch.setenv("LLM_GLOBALLY_ENABLED", "true")
    monkeypatch.setenv("AI_VISION_URL", "http://192.0.2.80/v1")
    monkeypatch.setattr(governance, "get_org_policy", AsyncMock(return_value="cloud_approved"))
    monkeypatch.setattr(governance, "check_org_policy", lambda _policy: None)
    labels = httpx.Response(
        200,
        json={"choices": [{"message": {"content": "yard, night"}}]},
        request=httpx.Request("POST", "http://192.0.2.80/v1"),
    )
    monkeypatch.setattr("app.core.security_utils.safe_http_request", _asked(held, labels))

    assert await ask(held) is not None

    assert len(held.open) >= 2
    assert not any(held.open)
