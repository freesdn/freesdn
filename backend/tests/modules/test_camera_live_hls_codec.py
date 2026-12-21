# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Live HLS says which codec it serves (device-free).

Live HLS started every session with the default source codec ``h264``: lab camera .21
(H.265) answered ``codec: h264`` while its segments carried H.265 (MPEG-TS stream type
0x24, 2026-12-09), and the default "source" quality copies the camera's codec as is.
The start now probes go2rtc's copy of the stream, as codec detection and recorded
playback do, hands the codec to the session and reports it.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from app.core.config import settings
from app.core.dependencies import CurrentUser, _load_user_permissions
from app.models.core import User
from app.modules.cameras import api
from app.modules.cameras import service as camera_service


async def _admin() -> CurrentUser:
    user = User(
        id=uuid4(),
        email="a@example.com",
        organization_id=uuid4(),
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(user=user, permissions=await _load_user_permissions(user), scoped=False)


@pytest.fixture
def media(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    seen = SimpleNamespace(hls=[], probe=[], answer={"codec": "hevc"}, login="synthetic")

    async def _register(name: str, rtsp_url: str) -> None:
        return None

    async def _hls(operation: str, **params: Any) -> dict[str, Any]:
        seen.hls.append(params)
        return {
            "session_id": "s",
            "playlist_url": "/p",
            "codec": params.get("source_codec", "h264"),
        }

    async def _probe(self: Any, rtsp_url: str) -> dict[str, Any]:
        seen.probe.append(rtsp_url)
        if isinstance(seen.answer, Exception):
            raise seen.answer
        return dict(seen.answer)

    async def _login_url(*_a: Any) -> str:
        return f"rtsp://admin:{seen.login}@10.1.2.9:554/Streaming/Channels/101"

    monkeypatch.setattr(api, "_LIVE_CODEC_CACHE", {}, raising=False)
    monkeypatch.setattr(api, "_enforce_camera_access", AsyncMock())
    monkeypatch.setattr(api, "_ensure_go2rtc_stream", _register)
    monkeypatch.setattr(api, "_shared_hls_request", _hls)
    monkeypatch.setattr(camera_service.TranscodeService, "detect_codec", _probe)
    monkeypatch.setattr(
        api, "_resolve_credentials", AsyncMock(return_value=("10.1.2.9", 80, "admin", "x"))
    )
    monkeypatch.setattr(api, "_main_stream_with_login", _login_url)
    return seen


async def _start(camera_id: Any, quality: str = "source") -> Any:
    camera = SimpleNamespace(
        id=camera_id, site_id=None, channel_id=1, nvr_id=None, ip_address="10.1.2.9"
    )
    return await api.start_hls_stream(
        camera_id,
        api.HLSSessionStartRequest(quality=quality),
        await _admin(),
        SimpleNamespace(get_camera=AsyncMock(return_value=camera)),
        MagicMock(),
    )


async def test_an_hevc_camera_is_reported_and_started_as_h265(media) -> None:
    camera_id = uuid4()
    reply = await _start(camera_id)
    assert reply.codec == "h265"
    (params,) = media.hls
    assert params["source_codec"] == "h265"
    # probed on go2rtc's copy, never with the login on ffprobe's command line
    assert media.probe == [f"rtsp://go2rtc:{settings.GO2RTC_RTSP_PORT}/freesdn_hls_{camera_id.hex}"]


async def test_an_h264_camera_says_h264(media) -> None:
    media.answer = {"codec": "h264"}
    assert (await _start(uuid4())).codec == "h264"


async def test_a_viewer_joining_does_not_probe_again_but_a_new_login_does(media) -> None:
    camera_id = uuid4()
    await _start(camera_id)
    await _start(camera_id, quality="low")
    assert len(media.probe) == 1
    media.login = "rotated"
    await _start(camera_id)
    assert len(media.probe) == 2


@pytest.mark.parametrize("answer", [{"codec": "unknown"}, {"error": "x"}, RuntimeError("boom")])
async def test_an_unreadable_stream_is_unknown_and_asked_again(media, answer) -> None:
    media.answer = answer
    camera_id = uuid4()
    assert (await _start(camera_id)).codec == "unknown"
    assert media.hls[0].get("source_codec") == "unknown"
    await _start(camera_id)
    assert len(media.probe) == 2, "an unknown answer is not remembered"
