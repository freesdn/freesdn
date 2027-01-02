# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A video export reads the window that was asked for, whatever offset its times carry.

The export wrote its times with ``strftime("...Z")`` without converting them, so
10:00 at +02:00 became 10:00 UTC: the clip, its custody headers and its audit row named
footage two hours away from the request (found while adding the recorder clock check,
27.01). The adapter, the headers and the audit row now get the requested instant in UTC.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import anyio
import pytest
from fastapi import HTTPException
from starlette.requests import ClientDisconnect

from app.adapters.exceptions import AdapterConnectionError
from app.adapters.recorder_clock import RecorderClock
from app.modules.cameras import api
from app.modules.cameras.schemas import VideoExportRequest


async def _clip(**_window: object):
    yield b"mp4"


@pytest.mark.parametrize(
    ("start", "expected"),
    [
        (datetime(2026, 12, 7, 10, 0, tzinfo=timezone(timedelta(hours=2))), "2026-12-07T08:00:00Z"),
        (datetime(2026, 12, 7, 10, 0), "2026-12-07T10:00:00Z"),  # naive is UTC, as before
    ],
    ids=["offset", "naive"],
)
async def test_the_export_window_is_the_requested_instant_in_utc(
    monkeypatch, start, expected
) -> None:
    adapter = SimpleNamespace(
        disconnect=AsyncMock(), ensure_recorded=AsyncMock(), stream_clip_watermarked=_clip
    )
    camera = SimpleNamespace(id=uuid4(), channel_id=1, name="Door")
    record = AsyncMock()
    monkeypatch.setattr(api, "_enforce_camera_access", AsyncMock())
    monkeypatch.setattr(api, "_get_adapter_for_camera", AsyncMock(return_value=(adapter, 1)))
    monkeypatch.setattr(api, "record_before_handing_out", record)
    user = SimpleNamespace(
        id=uuid4(), email="a@example.com", organization_id=uuid4(), has_min_role=lambda _r: True
    )
    service = SimpleNamespace(get_camera=AsyncMock(return_value=camera))
    body = VideoExportRequest(start_time=start, end_time=start + timedelta(seconds=30))

    response = await api.export_video_clip(camera.id, body, user, service, MagicMock())

    end = expected.replace("00:00Z", "00:30Z")
    adapter.ensure_recorded.assert_awaited_once_with(expected, end)
    assert response.headers["X-Export-Range"] == f"{expected}/{end}"
    logged = record.await_args.kwargs["extra_metadata"]
    assert (logged["start"], logged["end"]) == (expected, end)
    day, clock = expected[:10].replace("-", ""), expected[11:19].replace(":", "")
    assert f"clip_{camera.id}_{day}_{clock}Z_wm.mp4" in response.headers["Content-Disposition"]


async def test_the_export_says_how_its_window_allowed_for_the_recorder_clock(monkeypatch) -> None:
    """Project decision 2026-12-07: the export's details name the requested window, the
    window on the recorder's clock, the offset and when it was measured."""
    start = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
    end = start + timedelta(seconds=30)
    measured = datetime(2026, 12, 7, 10, 5, 3, tzinfo=UTC)
    clock = RecorderClock(utc_offset="-05:00", error_s=-809.4, measured_at=measured)
    overlays: list[str] = []

    async def stream(**kwargs: object):
        overlays.append(str(kwargs["overlay_text"]))
        yield b"mp4"

    adapter = SimpleNamespace(
        disconnect=AsyncMock(),
        ensure_recorded=AsyncMock(return_value=clock.details(start, end)),
        stream_clip_watermarked=stream,
    )
    camera = SimpleNamespace(id=uuid4(), channel_id=1, name="Door")
    record = AsyncMock()
    monkeypatch.setattr(api, "_enforce_camera_access", AsyncMock())
    monkeypatch.setattr(api, "_get_adapter_for_camera", AsyncMock(return_value=(adapter, 1)))
    monkeypatch.setattr(api, "record_before_handing_out", record)
    user = SimpleNamespace(
        id=uuid4(), email="a@example.com", organization_id=uuid4(), has_min_role=lambda _r: True
    )
    service = SimpleNamespace(get_camera=AsyncMock(return_value=camera))
    body = VideoExportRequest(start_time=start, end_time=end)

    response = await api.export_video_clip(camera.id, body, user, service, MagicMock())

    headers = response.headers
    assert headers["X-Export-Range"] == "2026-12-07T10:00:00Z/2026-12-07T10:00:30Z"
    assert headers["X-Export-Recorder-Range"] == "2026-12-07T09:46:31Z/2026-12-07T09:47:01Z"
    assert headers["X-Export-Recorder-Clock-Offset"] == "-809"
    assert headers["X-Export-Recorder-Clock-Shift"] == "-809"
    assert headers["X-Export-Recorder-Clock-Measured-At"] == "2026-12-07T10:05:03Z"
    logged = record.await_args.kwargs["extra_metadata"]["recorder_clock"]
    assert logged == clock.details(start, end)
    assert headers["X-Export-Recorder-Clock-Note"] == logged["recorder_clock_note"]  # E1747
    assert [c async for c in response.body_iterator] == [b"mp4"]
    assert overlays[0].endswith("recorder clock -809 s")


async def test_an_adapter_without_a_clock_read_says_it_was_not_measured(monkeypatch) -> None:
    start = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
    adapter = SimpleNamespace(disconnect=AsyncMock(), stream_clip_watermarked=_clip)
    camera = SimpleNamespace(id=uuid4(), channel_id=1, name="Door")
    record = AsyncMock()
    monkeypatch.setattr(api, "_enforce_camera_access", AsyncMock())
    monkeypatch.setattr(api, "_get_adapter_for_camera", AsyncMock(return_value=(adapter, 1)))
    monkeypatch.setattr(api, "record_before_handing_out", record)
    user = SimpleNamespace(
        id=uuid4(), email="a@example.com", organization_id=uuid4(), has_min_role=lambda _r: True
    )
    service = SimpleNamespace(get_camera=AsyncMock(return_value=camera))
    body = VideoExportRequest(start_time=start, end_time=start + timedelta(seconds=30))

    response = await api.export_video_clip(camera.id, body, user, service, MagicMock())

    assert response.headers["X-Export-Recorder-Clock-Offset"] == "not measured"
    assert response.headers["X-Export-Recorder-Clock-Shift"] == "0"
    assert response.headers["X-Export-Recorder-Range"] == response.headers["X-Export-Range"]
    logged = record.await_args.kwargs["extra_metadata"]["recorder_clock"]
    assert "could not be read" in logged["recorder_clock_note"]


async def test_an_export_whose_recorder_stops_answering_closes_the_connection(monkeypatch) -> None:
    """E717: the clip's response closes the connection, and there was none yet: a recorder
    that failed while its clock was read kept the connection open."""
    start = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
    adapter = SimpleNamespace(
        disconnect=AsyncMock(),
        ensure_recorded=AsyncMock(side_effect=AdapterConnectionError("gone")),
    )
    camera = SimpleNamespace(id=uuid4(), channel_id=1, name="Door")
    monkeypatch.setattr(api, "_enforce_camera_access", AsyncMock())
    monkeypatch.setattr(api, "_get_adapter_for_camera", AsyncMock(return_value=(adapter, 1)))
    user = SimpleNamespace(
        id=uuid4(), email="a@example.com", organization_id=uuid4(), has_min_role=lambda _r: True
    )
    service = SimpleNamespace(get_camera=AsyncMock(return_value=camera))
    body = VideoExportRequest(start_time=start, end_time=start + timedelta(seconds=30))

    with pytest.raises(AdapterConnectionError, match="gone"):
        await api.export_video_clip(camera.id, body, user, service, MagicMock())

    adapter.disconnect.assert_awaited_once()


def _an_export(monkeypatch, *, audit: Any = None) -> tuple[SimpleNamespace, Any]:
    """What an export did (``closed``, ``sent``) and the call that starts it."""
    seen = SimpleNamespace(closed=0, sent=[])

    async def disconnect() -> None:
        await anyio.sleep(0)  # a close takes a moment, in which it can be stopped
        seen.closed += 1

    async def clip(**_kwargs: object):
        for chunk in (b"one", b"two"):
            assert not seen.closed, "closed while the clip was still read"
            yield chunk

    adapter = SimpleNamespace(
        disconnect=disconnect, stream_clip_watermarked=clip, stream_video_clip=clip
    )
    camera = SimpleNamespace(id=uuid4(), channel_id=1, name="Door")
    record = AsyncMock(side_effect=audit)
    monkeypatch.setattr(api, "_enforce_camera_access", AsyncMock())
    monkeypatch.setattr(api, "_get_adapter_for_camera", AsyncMock(return_value=(adapter, 1)))
    monkeypatch.setattr(api, "record_before_handing_out", record)
    user = SimpleNamespace(
        id=uuid4(), email="a@example.com", organization_id=uuid4(), has_min_role=lambda _r: True
    )
    service = SimpleNamespace(get_camera=AsyncMock(return_value=camera))
    start = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)

    async def export(watermark: bool = True) -> Any:
        body = VideoExportRequest(
            start_time=start, end_time=start + timedelta(seconds=30), watermark=watermark
        )
        return await api.export_video_clip(camera.id, body, user, service, MagicMock())

    return seen, export


def _request(spec_version: str) -> dict[str, Any]:
    return {"type": "http", "asgi": {"version": "3.0", "spec_version": spec_version}}


@pytest.mark.parametrize(
    "error",
    [HTTPException(503, detail="audit log unavailable"), asyncio.CancelledError()],
    ids=["refused", "request stopped"],
)
async def test_an_export_that_cannot_be_recorded_closes_the_connection(monkeypatch, error) -> None:
    """E717: the audit write failed after the recorder was connected, and nothing closed
    the connection."""
    seen, export = _an_export(monkeypatch, audit=error)
    with pytest.raises(type(error)):
        await export()
    assert seen.closed == 1


@pytest.mark.parametrize("how", ["seen to leave", "send fails", "request stopped"])
async def test_a_client_gone_before_the_clip_starts_closes_the_connection(monkeypatch, how) -> None:
    """E717: the stream closed the connection in its own ``finally``, which does not run
    for a stream that never started."""
    seen, export = _an_export(monkeypatch)
    response = await export()

    async def left() -> dict[str, Any]:
        return {"type": "http.disconnect"}

    if how == "seen to leave":

        async def wait(_message: object) -> None:
            await anyio.sleep_forever()

        await response(_request("2.3"), left, wait)
    elif how == "send fails":
        with pytest.raises(ClientDisconnect):
            await response(_request("2.4"), left, AsyncMock(side_effect=OSError("gone")))
    else:
        with anyio.CancelScope() as request:

            async def stop(_message: object) -> None:
                request.cancel()
                await anyio.sleep(0)

            await response(_request("2.4"), left, stop)
        assert request.cancelled_caught
    assert seen.closed == 1


@pytest.mark.parametrize("watermark", [True, False])
async def test_a_whole_clip_is_sent_before_the_connection_closes(monkeypatch, watermark) -> None:
    seen, export = _an_export(monkeypatch)
    response = await export(watermark)

    async def send(message: dict[str, Any]) -> None:
        seen.sent.append(message.get("body", b""))

    await response(_request("2.4"), AsyncMock(), send)
    assert b"".join(seen.sent) == b"onetwo"
    assert seen.closed == 1
