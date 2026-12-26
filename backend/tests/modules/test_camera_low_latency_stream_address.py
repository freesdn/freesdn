# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The low-latency live view opens the camera's own stream (E180).

MSE and fragmented MP4 opened ``rtsp://<host>:554/Streaming/Channels/<channel>`` for every
camera. That is Hikvision's path: another vendor's camera, or one with its RTSP on another
port, failed on both each time before the page fell back to MJPEG. They open the stored
stream now, as HLS does, with the stored login only on the stored host.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from urllib.parse import urlsplit
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.hikvision.adapter import HikvisionAdapter
from app.modules.cameras import api, service

HOST = "192.168.50.20"


def _camera(**fields: Any) -> Any:
    return SimpleNamespace(
        **{
            "id": uuid4(),
            "organization_id": uuid4(),
            "site_id": uuid4(),
            "deleted_at": None,
            "nvr_id": None,
            "channel_id": 1,
            "ip_address": HOST,
            "vendor": "Acme",
            "device_type": "onvif",
            "rtsp_main_stream": None,
            "rtsp_sub_stream": None,
            **fields,
        }
    )


async def _opened(monkeypatch: pytest.MonkeyPatch, camera: Any, quality: str) -> str:
    """The address go2rtc is told to open for the fragmented MP4 view."""
    opened: list[str] = []
    session = AsyncMock()

    async def register(_name: str, url: str) -> None:
        session.close.assert_awaited_once()  # its connection is back before the picture opens
        opened.append(url)
        raise RuntimeError("far enough")

    user = SimpleNamespace(id=uuid4(), organization_id=camera.organization_id)
    monkeypatch.setattr(api, "_authenticate_media_request", AsyncMock(return_value=user))
    monkeypatch.setattr(api, "_enforce_camera_access", AsyncMock())
    monkeypatch.setattr(
        api, "_resolve_credentials", AsyncMock(return_value=(HOST, 80, "viewer", "p@ss"))
    )
    monkeypatch.setattr(api, "_ensure_go2rtc_stream", register)
    with pytest.raises(HTTPException):
        await api.live_stream_mp4(
            camera.id,
            MagicMock(cookies={}),
            SimpleNamespace(get_camera=AsyncMock(return_value=camera)),
            session,
            quality=quality,
            token=None,
        )
    (url,) = opened
    return url


LOGIN = "rtsp://viewer:p%40ss@"


@pytest.mark.parametrize(
    ("fields", "quality", "expected"),
    [
        (
            {"rtsp_main_stream": f"rtsp://{HOST}:8554/live/main"},
            "main",
            f"{LOGIN}{HOST}:8554/live/main",
        ),
        (
            {
                "rtsp_main_stream": f"rtsp://{HOST}:8554/live/main",
                "rtsp_sub_stream": f"rtsp://{HOST}:8554/live/sub",
            },
            "sub",
            f"{LOGIN}{HOST}:8554/live/sub",
        ),
        # No sub stream on record: the main one, not a path of another vendor.
        (
            {"rtsp_main_stream": f"rtsp://{HOST}:8554/live/main"},
            "sub",
            f"{LOGIN}{HOST}:8554/live/main",
        ),
        (
            {
                "vendor": "Hikvision",
                "device_type": "hikvision",
                "rtsp_main_stream": f"rtsp://{HOST}:10554/Streaming/Channels/101",
            },
            "main",
            f"{LOGIN}{HOST}:10554/Streaming/Channels/101",
        ),
    ],
    ids=["other-vendor", "its-sub-stream", "no-sub-stream", "hikvision-other-port"],
)
async def test_the_stored_stream_is_opened(
    monkeypatch: pytest.MonkeyPatch, fields: dict[str, Any], quality: str, expected: str
) -> None:
    """Fails on the old view: port 554 and Hikvision's path for each."""
    assert await _opened(monkeypatch, _camera(**fields), quality) == expected


@pytest.mark.parametrize(("quality", "stream"), [("main", 301), ("sub", 302)])
@pytest.mark.parametrize("stored", [None, "rtsp://192.168.50.99:554/Streaming/Channels/301"])
async def test_a_hikvision_channel_without_a_usable_address_is_asked_by_its_number(
    monkeypatch: pytest.MonkeyPatch, stored: str | None, quality: str, stream: int
) -> None:
    """As before: also for the cameras of an NVR that was moved before their addresses
    moved with it, which played here and must not stop doing so."""
    camera = _camera(
        vendor="Hikvision",
        device_type="hikvision",
        channel_id=3,
        rtsp_main_stream=stored,
        rtsp_sub_stream=stored and stored.replace("301", "302"),
    )

    url = await _opened(monkeypatch, camera, quality)

    assert url == f"{LOGIN}{HOST}:554/Streaming/Channels/{stream}"


@pytest.mark.parametrize(
    ("fields", "port"),
    [
        # Alone: its own port is its RTSP port, and its web port is known apart from it.
        ({"port": 10554, "web_port": 80}, 10554),
        ({"port": 10554}, 10554),
        ({"port": 554, "web_port": 8000}, 554),
        # Imported before 27.01: this is the port it was imported on, of its web page.
        ({"port": 80}, 554),
        ({"port": 8000, "web_port": None}, 554),
        # The other stream's address names it.
        ({"port": 554, "rtsp_sub_stream": f"rtsp://{HOST}:10554/Streaming/Channels/102"}, 10554),
        # That one is of another device, and of a stream that is no RTSP.
        ({"port": 554, "rtsp_sub_stream": "rtsp://192.168.50.99:10554/x"}, 554),
        ({"port": 554, "rtsp_sub_stream": f"http://{HOST}:8081/x"}, 554),
    ],
)
async def test_an_address_freesdn_makes_up_has_the_known_port(
    monkeypatch: pytest.MonkeyPatch, fields: dict[str, Any], port: int
) -> None:
    """E1528: port 554 for every camera, so one with another RTSP port did not play."""
    camera = _camera(vendor="Hikvision", device_type="hikvision", **fields)

    url = await _opened(monkeypatch, camera, "main")

    assert url == f"{LOGIN}{HOST}:{port}/Streaming/Channels/101"


@pytest.mark.parametrize(("known", "port"), [(None, 554), (10554, 10554)])
async def test_recorded_footage_is_asked_of_the_known_port(
    monkeypatch: pytest.MonkeyPatch, known: int | None, port: int
) -> None:
    """E1528: the same for the recorder's tracks. ``port`` of a recorder's camera says
    nothing, and is 554 for each of them."""
    opened: list[str] = []

    class _Recorder(HikvisionAdapter):
        async def connect(self) -> bool:
            return True

        async def disconnect(self) -> None:
            return None

        async def get_playback_rtsp_url(self, *_a: Any, **_k: Any) -> str:
            opened.append(self.get_playback_url_internal(channel=1))
            raise RuntimeError("far enough")

    adapter = _Recorder(host=HOST, username="viewer", password="pw", port=8000)
    recorder = SimpleNamespace(id=uuid4(), ip_address=HOST, device_type="hikvision", port=8000)
    stored = known and f"rtsp://{HOST}:{known}/Streaming/Channels/101"
    camera = _camera(vendor="Hikvision", nvr_id=recorder.id, port=554, rtsp_main_stream=stored)
    monkeypatch.setattr(api, "_enforce_camera_access", AsyncMock())
    monkeypatch.setattr(api, "_camera_nvr", AsyncMock(return_value=recorder))
    monkeypatch.setattr(
        api, "_resolve_credentials", AsyncMock(return_value=(HOST, 8000, "viewer", "pw"))
    )
    monkeypatch.setattr(service.StreamService, "_create_camera_adapter", lambda **_k: adapter)
    body = api.PlaybackHLSStartRequest(start_time=datetime.now(UTC), duration_s=600)
    user = SimpleNamespace(id=uuid4(), organization_id=camera.organization_id, is_superuser=False)
    monkeypatch.setattr(api, "org_scope_or_platform", lambda _user: camera.organization_id)

    with pytest.raises(HTTPException):
        await api.start_playback_hls_stream(
            camera.id,
            body,
            user,  # type: ignore[arg-type]
            SimpleNamespace(get_camera=AsyncMock(return_value=camera)),
            AsyncMock(),
        )

    assert [urlsplit(url).port for url in opened] == [port]


async def test_the_masked_login_of_an_old_import_is_not_sent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E161: cameras imported before the fix are stored with "***:***" as the login."""
    camera = _camera(rtsp_main_stream=f"rtsp://***:***@{HOST}:554/onvif/profile/Profile_1")

    url = await _opened(monkeypatch, camera, "main")

    assert url == f"{LOGIN}{HOST}:554/onvif/profile/Profile_1"


async def test_the_login_is_not_sent_to_another_host(monkeypatch: pytest.MonkeyPatch) -> None:
    """Another vendor's stream on another host opens as stored, without the login."""
    camera = _camera(rtsp_main_stream="rtsp://192.168.50.99:554/live")
    monkeypatch.setattr(api, "_stored_stream_as_stored", AsyncMock(side_effect=lambda url: url))

    assert await _opened(monkeypatch, camera, "main") == "rtsp://192.168.50.99:554/live"
