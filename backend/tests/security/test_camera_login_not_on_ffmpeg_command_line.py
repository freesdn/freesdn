# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A camera's login is not on FFmpeg's or ffprobe's command line.

FFmpeg takes an RTSP login only in the URL it is given, so live HLS and codec
detection put the camera's (or its NVR's) login on the command line, where any
account on the Docker host can read it in /proc/<pid>/cmdline while the stream runs
(review on 26.12.0; decided 2026-12-05: fix in 27.01 through go2rtc). Now the
URL with the login goes to go2rtc, which keeps it in memory, and FFmpeg and ffprobe
read go2rtc's own RTSP copy of the stream on the compose network.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.recorder_clock import RecorderClock
from app.core.config import settings
from app.core.dependencies import CurrentUser, _load_user_permissions
from app.models.core import User
from app.modules.cameras import api
from app.modules.cameras import service as camera_service

SECRET = "nvr-s3cret"
LOGIN_URL = f"rtsp://admin:{SECRET}@10.1.2.9:554/Streaming/Channels/101"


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
    seen = SimpleNamespace(go2rtc=[], hls=[], probe=[], go2rtc_up=True)

    async def _register(name: str, rtsp_url: str) -> None:
        if not seen.go2rtc_up:
            raise RuntimeError("go2rtc did not take the stream (HTTP 404)")
        seen.go2rtc.append((name, rtsp_url))

    async def _hls(operation: str, **params: Any) -> dict[str, Any]:
        seen.hls.append(params)
        return {"session_id": "s", "playlist_url": "/p"}

    async def _probe(self: Any, rtsp_url: str) -> dict[str, Any]:
        seen.probe.append(rtsp_url)
        return {"codec": "h265", "needs_transcode": True}

    monkeypatch.setattr(api, "_enforce_camera_access", AsyncMock())
    monkeypatch.setattr(api, "take_device_turn", AsyncMock())
    monkeypatch.setattr(api, "_ensure_go2rtc_stream", _register)
    monkeypatch.setattr(api, "_shared_hls_request", _hls)
    monkeypatch.setattr(camera_service.TranscodeService, "detect_codec", _probe)
    monkeypatch.setattr(
        api, "_resolve_credentials", AsyncMock(return_value=("10.1.2.9", 80, "admin", SECRET))
    )
    monkeypatch.setattr(api, "_main_stream_with_login", AsyncMock(return_value=LOGIN_URL))
    return seen


def _service(camera_id: Any) -> SimpleNamespace:
    camera = SimpleNamespace(
        id=camera_id, site_id=None, channel_id=1, nvr_id=None, ip_address="10.1.2.9"
    )
    return SimpleNamespace(get_camera=AsyncMock(return_value=camera))


async def test_live_hls_reads_go2rtc_and_go2rtc_gets_the_login(media) -> None:
    camera_id = uuid4()
    await api.start_hls_stream(
        camera_id,
        api.HLSSessionStartRequest(quality="source"),
        await _admin(),
        _service(camera_id),
        AsyncMock(),
    )
    name = f"freesdn_hls_{camera_id.hex}"
    assert media.go2rtc == [(name, LOGIN_URL)]
    (params,) = media.hls
    assert params["rtsp_url"] == f"rtsp://go2rtc:{settings.GO2RTC_RTSP_PORT}/{name}"
    assert SECRET not in repr(params)
    # a changed login still starts a new session: the key follows the login URL
    assert params["session_key"] == camera_service.camera_media_identity("live", LOGIN_URL)


async def test_codec_detection_reads_go2rtc(media) -> None:
    camera_id = uuid4()
    info = await api.get_codec_info(camera_id, await _admin(), _service(camera_id), AsyncMock())
    assert info.codec == "h265"
    assert media.probe == [f"rtsp://go2rtc:{settings.GO2RTC_RTSP_PORT}/freesdn_hls_{camera_id.hex}"]


async def test_without_go2rtc_live_hls_says_what_is_missing(media) -> None:
    media.go2rtc_up = False
    camera_id = uuid4()
    with pytest.raises(HTTPException) as caught:
        await api.start_hls_stream(
            camera_id,
            api.HLSSessionStartRequest(quality="source"),
            await _admin(),
            _service(camera_id),
            AsyncMock(),
        )
    assert caught.value.status_code == 503
    assert "cameras" in caught.value.detail and SECRET not in caught.value.detail
    assert media.hls == []  # FFmpeg was never asked to open the camera itself


async def test_without_go2rtc_codec_detection_says_unknown(media) -> None:
    media.go2rtc_up = False
    camera_id = uuid4()
    info = await api.get_codec_info(camera_id, await _admin(), _service(camera_id), AsyncMock())
    assert info.codec == "unknown" and media.probe == []


async def test_the_restream_address_follows_the_go2rtc_setting(monkeypatch) -> None:
    monkeypatch.setattr(api, "_ensure_go2rtc_stream", AsyncMock())
    monkeypatch.setattr(settings, "GO2RTC_URL", "http://media-relay:1984/")
    monkeypatch.setattr(settings, "GO2RTC_RTSP_PORT", 18554)
    assert await api._restream("freesdn_hls_x", LOGIN_URL) == (
        "rtsp://media-relay:18554/freesdn_hls_x"
    )


# --- recorded playback: the probe and the HLS session read go2rtc too ------------------

RECORDED_URL = (
    f"rtsp://admin:{SECRET}@10.1.2.9:554/Streaming/tracks/101"
    "?starttime=20260101T000000Z&endtime=20260101T001000Z"
)


@pytest.fixture
def recorded(monkeypatch: pytest.MonkeyPatch, tmp_path) -> SimpleNamespace:
    import asyncio
    import sys

    from app.modules.cameras import restream

    seen = SimpleNamespace(
        go2rtc=[], removed=[], probe=[], ffmpeg=[], go2rtc_up=True, once=[], hold=None
    )
    cls = camera_service.HLSStreamService
    monkeypatch.setattr(cls, "_sessions", {})
    monkeypatch.setattr(cls, "_lock", asyncio.Lock())
    monkeypatch.setattr(cls, "HLS_DIR", str(tmp_path / "hls"))
    real_args = cls._build_ffmpeg_args

    def build(*args: Any, **kwargs: Any) -> list[str]:
        seen.ffmpeg.append(real_args(*args, **kwargs))
        return [sys.executable, "-c", "import time;time.sleep(180)"]

    monkeypatch.setattr(cls, "_build_ffmpeg_args", staticmethod(build))
    seen.streams = cls()

    async def register(name: str, rtsp_url: str, **_kwargs: Any) -> None:
        if not seen.go2rtc_up:
            raise RuntimeError("go2rtc did not take the stream (HTTP 404)")
        seen.go2rtc.append((name, rtsp_url))

    async def remove(name: str) -> None:
        seen.removed.append(name)

    async def once(name: str, **_kwargs: Any) -> bool:
        seen.once.append(name)
        if seen.hold is not None:
            await seen.hold.wait()  # go2rtc not connected yet
        return True

    async def probe(self: Any, rtsp_url: str) -> dict[str, Any]:
        seen.probe.append(rtsp_url)
        return {"playable": True, "codec": "h264", "width": 64, "height": 48}

    async def owner(operation: str, **params: Any) -> Any:
        assert operation == "start"
        return await seen.streams.start_session(**params)

    adapter = SimpleNamespace(
        connect=AsyncMock(),
        disconnect=AsyncMock(),
        get_playback_rtsp_url=AsyncMock(return_value=RECORDED_URL),
    )
    monkeypatch.setattr(restream, "register", register)
    monkeypatch.setattr(restream, "remove", remove)
    monkeypatch.setattr(restream, "read_once", once)
    monkeypatch.setattr(camera_service.TranscodeService, "probe_recorded_stream", probe)
    monkeypatch.setattr(api, "_RECORDED_PROBE_CACHE", {})
    monkeypatch.setattr(api, "_enforce_camera_access", AsyncMock())
    monkeypatch.setattr(api, "_shared_hls_request", owner)
    monkeypatch.setattr(
        api, "_resolve_credentials", AsyncMock(return_value=("10.1.2.9", 80, "admin", SECRET))
    )
    monkeypatch.setattr(
        camera_service.StreamService, "_create_camera_adapter", lambda **_kwargs: adapter
    )
    return seen


async def _play(camera_id: Any, user: CurrentUser | None = None) -> Any:
    from datetime import UTC, datetime

    camera = SimpleNamespace(id=camera_id, channel_id=1, vendor="hikvision")
    service = SimpleNamespace(get_camera=AsyncMock(return_value=camera))
    body = api.PlaybackHLSStartRequest(start_time=datetime(2026, 1, 1, tzinfo=UTC), duration_s=600)
    return await api.start_playback_hls_stream(
        camera_id, body, user or await _admin(), service, MagicMock()
    )


async def test_recorded_playback_reads_go2rtc_and_go2rtc_gets_the_login(recorded) -> None:
    started = await _play(uuid4())
    relay = f"rtsp://go2rtc:{settings.GO2RTC_RTSP_PORT}"
    (probe_name, probe_url), (session_name, session_url) = recorded.go2rtc
    assert probe_name.startswith("freesdn_probe_") and probe_url == RECORDED_URL
    assert session_name == f"freesdn_rec_{started.session_id}" and session_url == RECORDED_URL
    # ffprobe read the throwaway stream, which is gone before FFmpeg starts
    assert recorded.probe == [f"{relay}/{probe_name}"]
    assert recorded.removed == [probe_name]
    (args,) = recorded.ffmpeg
    assert args[args.index("-i") + 1] == f"{relay}/{session_name}"
    assert SECRET not in repr(args) and SECRET not in repr(recorded.probe)
    # the session's stream, and the login go2rtc held for it, end with the session
    await recorded.streams.stop_session(started.session_id)
    assert recorded.removed == [probe_name, session_name]
    assert not recorded.streams._sessions


async def test_recorded_playback_stops_after_its_window(recorded) -> None:
    # go2rtc replays a finished window from its start; FFmpeg ends after the window
    # (tests/modules/test_recorded_playback_window.py).
    started = await _play(uuid4())
    (args,) = recorded.ffmpeg
    assert args[args.index("-t") + 1] == "600"  # _play asks for 600 s
    await recorded.streams.stop_session(started.session_id)


async def test_a_recorded_session_reads_its_window_once(recorded) -> None:
    import asyncio

    # tests/security/test_go2rtc_reads_a_recorded_window_once.py
    recorded.hold = asyncio.Event()
    started = await _play(uuid4())
    await asyncio.sleep(0)
    name = f"freesdn_rec_{started.session_id}"
    assert recorded.once == [name]  # the probe's throwaway stream is not held
    task = recorded.streams._sessions[started.session_id]["read_once"]
    assert not task.done()
    await recorded.streams.stop_session(started.session_id)
    assert task.cancelled() and name in recorded.removed


async def test_a_joined_recorded_session_keeps_its_stream_until_the_last_viewer(recorded) -> None:
    camera_id, viewer = uuid4(), await _admin()
    first = await _play(camera_id, viewer)
    second = await _play(camera_id, viewer)
    assert second.session_id == first.session_id and len(recorded.ffmpeg) == 1
    name = f"freesdn_rec_{first.session_id}"
    await recorded.streams.stop_session(first.session_id)
    assert name not in recorded.removed
    await recorded.streams.stop_session(first.session_id)
    assert name in recorded.removed


async def test_without_go2rtc_recorded_playback_says_what_is_missing(recorded) -> None:
    recorded.go2rtc_up = False
    with pytest.raises(HTTPException) as caught:
        await _play(uuid4())
    assert caught.value.status_code == 503
    assert "cameras" in caught.value.detail and SECRET not in caught.value.detail
    assert recorded.probe == [] and recorded.ffmpeg == []


async def test_the_hls_owner_without_go2rtc_starts_nothing(recorded) -> None:
    from app.modules.cameras import coordinator, restream

    recorded.go2rtc_up = False
    result = await recorded.streams.start_session(
        uuid4(), "low", RECORDED_URL, "h264", uuid4(), "w", True, restream=True
    )
    assert result == {"error": restream.UNAVAILABLE}
    assert recorded.ffmpeg == [] and not recorded.streams._sessions
    # the coordinator passes exactly this refusal on (the API answers 503 with it)
    coordinator._validate_result("start", {}, result)
    with pytest.raises(ValueError):
        coordinator._validate_result("start", {}, {"error": "anything else"})


async def test_the_hls_owner_takes_restream_only_as_a_flag(recorded) -> None:
    from app.modules.cameras import coordinator

    owner = SimpleNamespace(closing=False, service=recorded.streams)
    params = {
        "camera_id": str(uuid4()),
        "quality": "low",
        "rtsp_url": RECORDED_URL,
        "is_recorded": True,
        "restream": "yes",
    }
    with pytest.raises(ValueError):
        await coordinator._dispatch(owner, "start", params)
    assert recorded.go2rtc == [] and recorded.ffmpeg == []
    params["restream"] = True
    started = await coordinator._dispatch(owner, "start", params)
    assert recorded.go2rtc == [(f"freesdn_rec_{started['session_id']}", RECORDED_URL)]
    await recorded.streams.stop_session(started["session_id"])


# --- Hikvision recorded-frame grab ----------------------------------------------------


@pytest.fixture
def frame_grab(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    from app.adapters.hikvision import adapter as hik
    from app.modules.cameras import restream

    seen = SimpleNamespace(go2rtc=[], removed=[], ffmpeg=[], go2rtc_up=True)

    async def register(name: str, rtsp_url: str, **_kwargs: Any) -> None:
        if not seen.go2rtc_up:
            raise RuntimeError("go2rtc did not take the stream (HTTP 404)")
        seen.go2rtc.append((name, rtsp_url))

    async def remove(name: str) -> None:
        seen.removed.append(name)

    class _Proc:
        returncode = 0

        async def communicate(self) -> tuple[bytes, bytes]:
            return b"\xff\xd8\xff\xe0frame", b""

    async def spawn(*args: Any, **_kwargs: Any) -> _Proc:
        seen.ffmpeg.append(list(args))
        assert seen.go2rtc and seen.removed == []  # go2rtc holds the stream while FFmpeg runs
        return _Proc()

    monkeypatch.setattr(restream, "register", register)
    monkeypatch.setattr(restream, "remove", remove)
    monkeypatch.setattr(hik.asyncio, "create_subprocess_exec", spawn)
    seen.adapter = hik.HikvisionAdapter(host="10.1.2.9", username="admin", password=SECRET)
    monkeypatch.setattr(seen.adapter, "recorder_clock", AsyncMock(return_value=RecorderClock()))
    return seen


async def test_the_recorded_frame_grab_reads_go2rtc(frame_grab) -> None:
    frame = await frame_grab.adapter.get_playback_frame(
        channel=1, playback_time="2026-01-01T00:00:00Z"
    )
    assert frame.startswith(b"\xff\xd8\xff")
    ((name, url),) = frame_grab.go2rtc
    assert name.startswith("freesdn_hik_") and SECRET in url and "/Streaming/tracks/" in url
    (args,) = frame_grab.ffmpeg
    assert args[args.index("-i") + 1] == f"rtsp://go2rtc:{settings.GO2RTC_RTSP_PORT}/{name}"
    assert SECRET not in repr(args)
    assert frame_grab.removed == [name]  # with the login go2rtc held for it


async def test_without_go2rtc_the_frame_grab_starts_no_ffmpeg(frame_grab) -> None:
    from app.adapters.exceptions import AdapterError
    from app.modules.cameras import restream

    frame_grab.go2rtc_up = False
    with pytest.raises(AdapterError) as caught:
        await frame_grab.adapter.get_playback_frame(channel=1, playback_time="2026-01-01T00:00:00Z")
    assert restream.UNAVAILABLE in str(caught.value) and SECRET not in str(caught.value)
    assert frame_grab.ffmpeg == []


# --- Hikvision watermarked export -----------------------------------------------------


@pytest.fixture
def export(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    import asyncio

    from app.adapters.hikvision import adapter as hik
    from app.modules.cameras import restream

    seen = SimpleNamespace(
        go2rtc=[], removed=[], once=[], ffmpeg=[], killed=0, go2rtc_up=True, ends=True
    )

    async def register(name: str, rtsp_url: str, **_kwargs: Any) -> None:
        if not seen.go2rtc_up:
            raise RuntimeError("go2rtc did not take the stream (HTTP 404)")
        seen.go2rtc.append((name, rtsp_url))

    async def remove(name: str) -> None:
        seen.removed.append(name)

    def read_once(name: str, **_kwargs: Any) -> Any:
        seen.once.append(name)  # the call, even if the export ends before the task runs
        return asyncio.Event().wait()  # held until the export ends and cancels it

    class _Proc:
        returncode = 0

        def __init__(self) -> None:
            self.stdout = asyncio.StreamReader()
            self.stdout.feed_data(b"\x00\x00\x00\x18ftypisom")
            if seen.ends:
                self.stdout.feed_eof()

        def kill(self) -> None:
            seen.killed += 1
            self.stdout.feed_eof()

        async def wait(self) -> int:
            return 0

    async def spawn(*args: Any, **_kwargs: Any) -> _Proc:
        seen.ffmpeg.append(list(args))
        assert seen.go2rtc and seen.removed == []  # go2rtc holds the stream while FFmpeg runs
        return _Proc()

    monkeypatch.setattr(restream, "register", register)
    monkeypatch.setattr(restream, "remove", remove)
    monkeypatch.setattr(restream, "read_once", read_once)
    monkeypatch.setattr(hik.asyncio, "create_subprocess_exec", spawn)
    seen.adapter = hik.HikvisionAdapter(host="10.1.2.9", username="admin", password=SECRET)
    monkeypatch.setattr(seen.adapter, "recorder_clock", AsyncMock(return_value=RecorderClock()))
    return seen


async def _export(adapter: Any, start: str, end: str) -> bytes:
    return b"".join(
        [c async for c in adapter.stream_clip_watermarked(1, start, end, "exported by operator")]
    )


async def test_the_watermarked_export_reads_its_window_once_through_go2rtc(export) -> None:
    clip = await _export(export.adapter, "2026-01-01T00:00:00Z", "2026-01-01T00:01:00Z")
    assert clip.startswith(b"\x00\x00\x00\x18ftyp")
    ((name, url),) = export.go2rtc
    assert name.startswith("freesdn_hik_") and SECRET in url and "/Streaming/tracks/101" in url
    (args,) = export.ffmpeg
    assert args[args.index("-i") + 1] == f"rtsp://go2rtc:{settings.GO2RTC_RTSP_PORT}/{name}"
    assert SECRET not in repr(args)
    # go2rtc would start a finished window again: the export reads it once
    assert export.once == [name]
    assert export.removed == [name]  # with the login go2rtc held for it


async def test_an_export_that_does_not_end_stops_with_an_error(export, monkeypatch) -> None:
    from app.adapters.exceptions import AdapterError
    from app.adapters.hikvision import adapter as hik

    export.ends = False  # FFmpeg keeps its output open: go2rtc started the window again
    monkeypatch.setattr(hik, "EXPORT_WAIT_EXTRA_S", 0.2)
    with pytest.raises(AdapterError, match="did not end with its window"):
        await _export(export.adapter, "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z")
    assert export.killed == 1
    assert len(export.removed) == 1


async def test_an_export_over_a_changed_clock_has_the_time_for_all_it_asks_for(
    export, monkeypatch
) -> None:
    """E1746: the limit came from the window, and the recorder was asked for more."""
    import asyncio

    from app.adapters.hikvision import adapter as hik
    from app.adapters.recorder_clock import DaylightRule

    zone = "CST+5:00:00DST01:00:00,M3.2.0/02:00:00,M11.1.0/02:00:00"
    clock = RecorderClock(utc_offset="-05:00", error_s=0.0, daylight=DaylightRule.read(zone))
    monkeypatch.setattr(export.adapter, "recorder_clock", AsyncMock(return_value=clock))
    limits: list[float] = []
    wait_for = asyncio.wait_for

    async def watched(awaitable: Any, timeout: float) -> Any:
        limits.append(timeout)
        return await wait_for(awaitable, timeout)

    monkeypatch.setattr(hik.asyncio, "wait_for", watched)
    await _export(export.adapter, "2026-11-01T05:50:00Z", "2026-11-01T06:10:00Z")
    assert max(limits) == 2 * 2 * 3600 + hik.EXPORT_WAIT_EXTRA_S


async def test_without_go2rtc_the_export_starts_no_ffmpeg(export) -> None:
    from app.adapters.exceptions import AdapterError
    from app.modules.cameras import restream

    export.go2rtc_up = False
    with pytest.raises(AdapterError) as caught:
        await _export(export.adapter, "2026-01-01T00:00:00Z", "2026-01-01T00:01:00Z")
    assert restream.UNAVAILABLE in str(caught.value) and SECRET not in str(caught.value)
    assert export.ffmpeg == [] and export.once == []
