# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A recorded window allows for the recorder's clock, and says so.

Measured on the office NVR (27.01, read-only): it labels its footage with its own clock,
plays any window that starts before that clock's now (even one ending after it) and
refuses one that starts after it (RTSP 400 or 404). Its clock ran 809 s slow, set by
hand: asking for 10:00 returned 10:13:29, the last 13 minutes of real time could not
be asked for at all, and FreeSDN only said the recorded stream failed to open.

Project decision (2026-12-07): measure the clock when a window is asked for, move the
window by its error, and never silently (the player, the timeline, the frame headers,
the export's headers and audit row and a legal hold say how); a clock that cannot be
read moves nothing and says so. A window the recorder has no footage for yet is still
refused with what its clock reads.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters import recorder_clock as rc
from app.adapters.exceptions import AdapterError, FootageNotYetRecordedError
from app.adapters.hikvision import adapter as hik
from app.adapters.recorder_clock import RecorderClock

SECRET = "nvr-s3cret"
EST = timezone(timedelta(hours=-5))
SLOW = -809.4  # the office NVR, seconds


def _time_xml(local: datetime, mode: str = "manual") -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Time xmlns="http://www.hikvision.com/ver20/XMLSchema" version="2.0">'
        f"<timeMode>{mode}</timeMode><localTime>{local.isoformat(timespec='seconds')}"
        "</localTime><timeZone>EST5EDT</timeZone></Time>"
    )


def _clock(error_s: float | None) -> RecorderClock:
    measured = datetime.now(UTC) if error_s is not None else None
    return RecorderClock(utc_offset="-05:00", error_s=error_s, measured_at=measured)


def _adapter(error_s: float | None, monkeypatch: pytest.MonkeyPatch) -> hik.HikvisionAdapter:
    """An adapter whose clock read finds the recorder ``error_s`` off (None: unread)."""
    adapter = hik.HikvisionAdapter(host="10.1.2.9", username="admin", password=SECRET)
    monkeypatch.setattr(adapter, "recorder_clock", AsyncMock(return_value=_clock(error_s)))
    return adapter


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _label(real: datetime, shift_s: int) -> str:
    """The recorder's local wall clock (EST, with Hikvision's literal Z) for a real instant."""
    return (real + timedelta(seconds=shift_s)).astimezone(EST).strftime("%Y%m%dT%H%M%SZ")


def _start_of(url: str) -> str:
    return parse_qs(urlsplit(url).query)["starttime"][0]


# --- the measurement ------------------------------------------------------------------------


def test_the_error_is_the_device_clock_minus_the_server_clock() -> None:
    server = datetime(2026, 12, 7, 9, 0, 0, tzinfo=UTC)
    slow = (server - timedelta(seconds=809)).astimezone(EST).isoformat()

    def error(text: str) -> float | None:
        shown, _rule = rc.read_device_time(text, "", server)
        return None if shown is None else (shown - server).total_seconds()

    assert error(slow) == -809
    assert error("2026-12-07T09:00:05Z") == 5
    # without an offset the device's instant is unknown
    assert error("2026-12-07T04:00:00") is None
    assert error("not a time") is None


def test_the_shift_is_the_rounded_error_and_noise_moves_nothing() -> None:
    assert _clock(SLOW).shift_s == -809
    assert _clock(75.6).shift_s == 76
    assert _clock(-1.9).shift_s == 0  # the read's own resolution
    assert _clock(None).shift_s == 0
    real = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
    assert _clock(SLOW).to_recorder(real) == datetime(2026, 12, 7, 9, 46, 31, tzinfo=UTC)
    assert _clock(SLOW).to_real(_clock(SLOW).to_recorder(real)) == real


def test_the_details_name_both_windows_the_offset_and_when_measured() -> None:
    measured = datetime(2026, 12, 7, 10, 5, 3, tzinfo=UTC)
    clock = RecorderClock(utc_offset="-05:00", error_s=SLOW, measured_at=measured)
    start = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
    details = clock.details(start, start + timedelta(seconds=30))
    assert details == {
        "requested_window": "2026-12-07T10:00:00Z/2026-12-07T10:00:30Z",
        "recorder_clock_window": "2026-12-07T09:46:31Z/2026-12-07T09:47:01Z",
        "recorder_clock_offset_s": -809,
        "recorder_clock_shift_s": -809,
        "recorder_clock_measured_at": "2026-12-07T10:05:03Z",
        "recorder_clock_note": (
            "The recorder's clock was 809 s behind FreeSDN's, so the window was moved to "
            "the recorder's clock."
        ),
    }
    unread = RecorderClock().details(start, start)
    assert unread["recorder_clock_offset_s"] is None
    assert unread["recorder_clock_measured_at"] is None
    assert unread["recorder_clock_window"] == unread["requested_window"]
    assert unread["recorder_clock_note"] == (
        "The recorder's clock could not be read, so the window was not moved."
    )
    headers = rc.clock_headers("X-C", None, 0, None)
    assert headers == {
        "X-C-Offset": "not measured",
        "X-C-Shift": "0",
        "X-C-Measured-At": "not measured",
    }


async def test_the_clock_is_read_when_asked_and_reused_for_a_while(monkeypatch) -> None:
    adapter = hik.HikvisionAdapter(host="10.1.2.9", username="admin", password=SECRET)
    local = (datetime.now(UTC) - timedelta(seconds=809)).astimezone(EST)
    request = AsyncMock(return_value=SimpleNamespace(status_code=200, text=_time_xml(local)))
    monkeypatch.setattr(adapter, "_request", request)
    clock = await adapter.recorder_clock()
    assert clock.utc_offset == "-05:00"
    assert clock.error_s is not None and -812 < clock.error_s < -806
    assert clock.measured_at is not None
    assert abs((datetime.now(UTC) - clock.measured_at).total_seconds()) < 5
    # the windows of one request move by the same reading
    assert await adapter.recorder_clock() is clock
    assert request.await_count == 1
    # an old reading is taken again
    later = hik._monotonic() + rc.MAX_AGE_S + 1
    monkeypatch.setattr(hik, "_monotonic", lambda: later)
    await adapter.recorder_clock()
    assert request.await_count == 2


async def test_an_unreadable_clock_is_not_measured(monkeypatch) -> None:
    adapter = hik.HikvisionAdapter(host="10.1.2.9", username="admin", password=SECRET)
    monkeypatch.setattr(adapter, "_request", AsyncMock(side_effect=OSError("unreachable")))
    clock = await adapter.recorder_clock()
    assert (clock.utc_offset, clock.error_s, clock.measured_at) == ("+00:00", None, None)


async def test_the_nvr_time_info_reports_the_clock_offset() -> None:
    adapter = hik.HikvisionAdapter(host="10.1.2.9", username="admin", password=SECRET)
    local = (datetime.now(UTC) - timedelta(seconds=809)).astimezone(EST)
    reply = SimpleNamespace(status_code=200, text=_time_xml(local))
    adapter._client = SimpleNamespace(get=AsyncMock(return_value=reply))  # type: ignore[assignment]
    adapter._connected = True
    info = await adapter.get_time_info()
    assert info["time_mode"] == "manual"
    assert -811 <= info["clock_offset_s"] <= -807


# --- every recorded window moves by it ------------------------------------------------------


def _capture_url(adapter: hik.HikvisionAdapter, monkeypatch, *, stop: bool) -> list[str]:
    """Record the recorded-track URLs built; with ``stop`` raise after (the frame grab
    would go on to go2rtc)."""
    built: list[str] = []
    real = adapter.get_playback_url_internal

    def capture(**kwargs: Any) -> str:
        url = real(**kwargs)
        built.append(url)
        if stop:
            raise RuntimeError("stop before go2rtc")
        return url

    monkeypatch.setattr(adapter, "get_playback_url_internal", capture)
    return built


@pytest.mark.parametrize("how", ["hls", "frame", "export"])
@pytest.mark.parametrize(("error_s", "shift_s"), [(SLOW, -809), (-1.0, 0), (None, 0)])
async def test_recorded_windows_move_by_the_measured_error(
    monkeypatch, how, error_s, shift_s
) -> None:
    adapter = _adapter(error_s, monkeypatch)
    built = _capture_url(adapter, monkeypatch, stop=how == "frame")
    # a minute ago: after the slow recorder's own now, so before this it was refused
    real = (datetime.now(UTC) - timedelta(seconds=60)).replace(microsecond=0)
    if how == "hls":
        await adapter.get_playback_rtsp_url(channel=1, start_time=_iso(real))
    elif how == "frame":
        with pytest.raises(RuntimeError, match="stop before go2rtc"):
            await adapter.get_playback_frame(channel=1, playback_time=_iso(real))
    else:
        await adapter._recorded_rtsp_for_range(1, _iso(real), _iso(real + timedelta(seconds=30)))
    (url,) = built
    assert _start_of(url) == _label(real, shift_s)
    if how == "export":
        end = parse_qs(urlsplit(url).query)["endtime"][0]
        assert end == _label(real + timedelta(seconds=30), shift_s)


@pytest.mark.parametrize("how", ["hls", "frame", "export"])
async def test_a_window_that_has_not_happened_yet_is_refused(monkeypatch, how) -> None:
    adapter = _adapter(SLOW, monkeypatch)
    spawn = AsyncMock()
    monkeypatch.setattr(hik.asyncio, "create_subprocess_exec", spawn)
    soon = datetime.now(UTC) + timedelta(seconds=60)
    with pytest.raises(FootageNotYetRecordedError) as caught:
        if how == "hls":
            await adapter.get_playback_rtsp_url(channel=1, start_time=_iso(soon))
        elif how == "frame":
            await adapter.get_playback_frame(channel=1, playback_time=_iso(soon))
        else:
            await adapter._recorded_rtsp_for_range(
                1, _iso(soon), _iso(soon + timedelta(seconds=60))
            )
    text = str(caught.value)
    assert f"no footage from {soon:%Y-%m-%d %H:%M:%S} UTC yet: it is " in text
    assert "809 s behind FreeSDN's (allowed for); set the recorder's time (NTP)" in text
    assert SECRET not in text
    spawn.assert_not_called()


def test_an_unmoved_clock_says_what_it_reads() -> None:
    now = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
    text = hik._not_yet_recorded(now + timedelta(seconds=30), now, _clock(-1.0))
    assert text == (
        "The recorder has no footage from 2026-12-07 10:00:30 UTC yet: its clock reads "
        "2026-12-07 09:59:59 UTC."
    )


async def test_an_unread_clock_refuses_nothing(monkeypatch) -> None:
    adapter = _adapter(None, monkeypatch)
    soon = datetime.now(UTC) + timedelta(seconds=30)
    assert "starttime=" in await adapter.get_playback_rtsp_url(channel=1, start_time=_iso(soon))


async def test_ensure_recorded_returns_the_window_details(monkeypatch) -> None:
    adapter = _adapter(SLOW, monkeypatch)
    adapter._connected, adapter._client = True, MagicMock()  # type: ignore[assignment]
    real = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
    details = await adapter.ensure_recorded(_iso(real), _iso(real + timedelta(seconds=30)))
    assert details["requested_window"] == "2026-12-07T10:00:00Z/2026-12-07T10:00:30Z"
    assert details["recorder_clock_window"] == "2026-12-07T09:46:31Z/2026-12-07T09:47:01Z"
    assert details["recorder_clock_shift_s"] == -809


def _search_reply(label_start: str, label_end: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?><CMSearchResult><matchList><searchMatchItem>'
        "<sourceID>1</sourceID><trackID>101</trackID><timeSpan>"
        f"<startTime>{label_start}</startTime><endTime>{label_end}</endTime></timeSpan>"
        "<mediaSegmentDescriptor><contentType>video</contentType><codecType>H.265</codecType>"
        "<playbackURI>rtsp://x/Streaming/tracks/101</playbackURI></mediaSegmentDescriptor>"
        "</searchMatchItem></matchList></CMSearchResult>"
    )


async def test_the_recording_search_asks_and_answers_in_real_time(monkeypatch) -> None:
    adapter = _adapter(SLOW, monkeypatch)
    # the recorder reports its own local wall clock with a literal Z
    reply = _search_reply("2026-12-07T04:46:31Z", "2026-12-07T04:56:31Z")
    post = AsyncMock(return_value=SimpleNamespace(status_code=200, text=reply))
    adapter._client = SimpleNamespace(post=post)  # type: ignore[assignment]
    adapter._connected = True
    recs = await adapter.search_recordings(
        channel=1, start_time="2026-12-07T10:00:00Z", end_time="2026-12-07T11:00:00Z"
    )
    body = post.await_args.kwargs["content"]
    assert "<startTime>2026-12-07T04:46:31-05:00</startTime>" in body
    assert "<endTime>2026-12-07T05:46:31-05:00</endTime>" in body
    (rec,) = recs
    assert (rec["start_time"], rec["end_time"]) == ("2026-12-07T10:00:00Z", "2026-12-07T10:10:00Z")


async def test_the_plain_export_asks_for_the_moved_window(monkeypatch) -> None:
    adapter = _adapter(SLOW, monkeypatch)
    adapter._connected, adapter._client = True, MagicMock()  # type: ignore[assignment]
    sent: list[str] = []

    class _Reply:
        status_code = 404

        async def __aenter__(self) -> _Reply:
            return self

        async def __aexit__(self, *_exc: object) -> bool:
            return False

    class _Client:
        def stream(self, _method: str, _url: str, *, content: str, headers: Any) -> _Reply:
            sent.append(content)
            return _Reply()

        async def aclose(self) -> None:
            return None

    monkeypatch.setattr(hik, "build_async_client", lambda **_kwargs: _Client())
    clip = adapter.stream_video_clip(
        "rtsp://0.0.0.0/Streaming/tracks/101", "2026-12-07T10:00:00Z", "2026-12-07T10:00:30Z"
    )
    with pytest.raises(AdapterError, match="HTTP 404"):
        await anext(clip)
    (body,) = sent
    assert "<startTime>2026-12-07T04:46:31-05:00</startTime>" in body
    assert "<endTime>2026-12-07T04:47:01-05:00</endTime>" in body


# --- the API says it -----------------------------------------------------------------------


async def _admin() -> Any:
    from app.core.dependencies import CurrentUser, _load_user_permissions
    from app.models.core import User

    user = User(
        id=uuid4(),
        email="a@example.com",
        organization_id=uuid4(),
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(user=user, permissions=await _load_user_permissions(user), scoped=False)


def _recorded_api(monkeypatch, adapter: Any) -> Any:
    from app.modules.cameras import api
    from app.modules.cameras import service as camera_service

    monkeypatch.setattr(api, "_enforce_camera_access", AsyncMock())
    monkeypatch.setattr(api, "_camera_turn", AsyncMock())
    monkeypatch.setattr(
        api, "_resolve_credentials", AsyncMock(return_value=("10.1.2.9", 80, "admin", SECRET))
    )
    monkeypatch.setattr(
        camera_service.StreamService, "_create_camera_adapter", lambda **_kwargs: adapter
    )
    return api


async def test_recorded_playback_answers_409_with_the_clock(monkeypatch) -> None:
    refused = FootageNotYetRecordedError("The recorder has no footage from x UTC yet: ...")
    adapter = SimpleNamespace(
        connect=AsyncMock(),
        disconnect=AsyncMock(),
        get_playback_rtsp_url=AsyncMock(side_effect=refused),
    )
    api = _recorded_api(monkeypatch, adapter)
    camera = SimpleNamespace(id=uuid4(), channel_id=1, vendor="hikvision")
    service = SimpleNamespace(get_camera=AsyncMock(return_value=camera))
    body = api.PlaybackHLSStartRequest(start_time=datetime.now(UTC), duration_s=600)
    with pytest.raises(HTTPException) as caught:
        await api.start_playback_hls_stream(camera.id, body, await _admin(), service, MagicMock())
    assert caught.value.status_code == 409
    assert caught.value.detail == str(refused)
    adapter.disconnect.assert_awaited()


async def test_the_player_is_told_how_its_window_moved(monkeypatch) -> None:
    adapter = SimpleNamespace(
        connect=AsyncMock(),
        disconnect=AsyncMock(),
        get_playback_rtsp_url=AsyncMock(return_value="rtsp://recorded"),
        recorder_clock=AsyncMock(return_value=_clock(SLOW)),
    )
    api = _recorded_api(monkeypatch, adapter)
    monkeypatch.setattr(api, "_RECORDED_PROBE_CACHE", {})
    monkeypatch.setattr(api, "_restream", AsyncMock(return_value="rtsp://go2rtc/probe"))
    monkeypatch.setattr(
        api, "_probe_recorded_stream", AsyncMock(return_value={"playable": True, "codec": "h264"})
    )
    monkeypatch.setattr(api.restream, "remove", AsyncMock())
    started = {"session_id": "s1", "playlist_url": "/hls/s1.m3u8", "codec": "h264_copy"}
    monkeypatch.setattr(api, "_shared_hls_request", AsyncMock(return_value=started))
    camera = SimpleNamespace(id=uuid4(), channel_id=1, vendor="hikvision")
    service = SimpleNamespace(get_camera=AsyncMock(return_value=camera))
    body = api.PlaybackHLSStartRequest(start_time=datetime.now(UTC), duration_s=600)
    response = await api.start_playback_hls_stream(
        camera.id, body, await _admin(), service, MagicMock()
    )
    clock = response.recorder_clock
    assert (clock.offset_s, clock.shift_s) == (-809, -809)
    assert clock.measured_at and "809 s behind" in clock.note


async def test_the_timeline_is_in_real_time_and_says_so(monkeypatch) -> None:
    segment = {"start_time": "2026-12-07T10:00:00Z", "end_time": "2026-12-07T10:10:00Z"}
    adapter = SimpleNamespace(
        connect=AsyncMock(),
        disconnect=AsyncMock(),
        search_recordings=AsyncMock(return_value=[segment]),
        recorder_clock=AsyncMock(return_value=_clock(None)),
    )
    api = _recorded_api(monkeypatch, adapter)
    camera = SimpleNamespace(id=uuid4(), channel_id=1, vendor="hikvision")
    service = SimpleNamespace(get_camera=AsyncMock(return_value=camera))
    start = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
    response = await api.get_camera_timeline(
        camera.id, await _admin(), service, MagicMock(), start, start + timedelta(hours=1)
    )
    assert [s.start for s in response.segments] == ["2026-12-07T10:00:00Z"]
    clock = response.recorder_clock
    assert (clock.offset_s, clock.shift_s, clock.measured_at) == (None, 0, None)
    assert "could not be read" in clock.note


async def test_a_recorded_frame_says_how_its_time_moved(monkeypatch) -> None:
    from app.modules.cameras import api

    monkeypatch.setattr(
        api,
        "_authenticate_media_request",
        AsyncMock(return_value=SimpleNamespace(organization_id=uuid4())),
    )
    monkeypatch.setattr(api, "_enforce_camera_access", AsyncMock())
    measured = datetime(2026, 12, 7, 10, 5, 3, tzinfo=UTC)
    clock = RecorderClock(utc_offset="-05:00", error_s=SLOW, measured_at=measured)
    service = SimpleNamespace(get_playback_frame=AsyncMock(return_value=(b"\xff\xd8jpeg", clock)))
    response = await api.get_playback_frame(
        uuid4(), MagicMock(), service, MagicMock(), datetime(2026, 12, 7, 10, 0, tzinfo=UTC), None
    )
    assert response.body == b"\xff\xd8jpeg"
    assert response.headers["X-Recorder-Clock-Offset"] == "-809"
    assert response.headers["X-Recorder-Clock-Shift"] == "-809"
    assert response.headers["X-Recorder-Clock-Measured-At"] == "2026-12-07T10:05:03Z"


async def test_an_export_is_refused_before_its_response_starts(monkeypatch) -> None:
    from app.modules.cameras import api
    from app.modules.cameras.schemas import VideoExportRequest

    refused = FootageNotYetRecordedError("The recorder has no footage from x UTC yet: ...")
    adapter = SimpleNamespace(
        disconnect=AsyncMock(),
        ensure_recorded=AsyncMock(side_effect=refused),
        stream_clip_watermarked=MagicMock(),
    )
    camera = SimpleNamespace(id=uuid4(), channel_id=1, name="Door")
    monkeypatch.setattr(api, "_enforce_camera_access", AsyncMock())
    monkeypatch.setattr(api, "_get_adapter_for_camera", AsyncMock(return_value=(adapter, 1)))
    record = AsyncMock()
    monkeypatch.setattr(api, "record_before_handing_out", record)
    user = SimpleNamespace(
        id=uuid4(), email="a@example.com", organization_id=uuid4(), has_min_role=lambda _r: True
    )
    service = SimpleNamespace(get_camera=AsyncMock(return_value=camera))
    start = (datetime.now(UTC) + timedelta(seconds=60)).replace(microsecond=0)
    body = VideoExportRequest(start_time=start, end_time=start + timedelta(seconds=30))
    with pytest.raises(HTTPException) as caught:
        await api.export_video_clip(camera.id, body, user, service, MagicMock())
    assert caught.value.status_code == 409 and caught.value.detail == str(refused)
    adapter.ensure_recorded.assert_awaited_once_with(
        _iso(start), _iso(start + timedelta(seconds=30))
    )
    adapter.stream_clip_watermarked.assert_not_called()
    record.assert_not_called()  # nothing exported, nothing logged as exported
    adapter.disconnect.assert_awaited()
