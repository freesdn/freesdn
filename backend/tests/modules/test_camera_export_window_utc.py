# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A video export reads the window that was asked for, whatever offset its times carry.

The export wrote its times with ``strftime("...Z")`` without converting them, so
10:00 at +02:00 became 10:00 UTC: the clip, its custody headers and its audit row named
footage two hours away from the request (found while adding the recorder clock check,
27.01). The adapter, the headers and the audit row now get the requested instant in UTC.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from app.adapters.recorder_clock import RecorderClock
from app.modules.cameras import api
from app.modules.cameras.schemas import VideoExportRequest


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
    adapter = SimpleNamespace(disconnect=AsyncMock(), ensure_recorded=AsyncMock())
    camera = SimpleNamespace(id=uuid4(), channel_id=1, name="Door")
    audit = SimpleNamespace(log=AsyncMock())
    monkeypatch.setattr(api, "_enforce_camera_access", AsyncMock())
    monkeypatch.setattr(api, "_get_adapter_for_camera", AsyncMock(return_value=(adapter, 1)))
    monkeypatch.setattr(api, "AuditService", lambda **_kwargs: audit)
    user = SimpleNamespace(
        id=uuid4(), email="a@example.com", organization_id=uuid4(), has_min_role=lambda _r: True
    )
    service = SimpleNamespace(get_camera=AsyncMock(return_value=camera))
    body = VideoExportRequest(start_time=start, end_time=start + timedelta(seconds=30))

    response = await api.export_video_clip(camera.id, body, user, service, MagicMock())

    end = expected.replace("00:00Z", "00:30Z")
    adapter.ensure_recorded.assert_awaited_once_with(expected, end)
    assert response.headers["X-Export-Range"] == f"{expected}/{end}"
    logged = audit.log.await_args.kwargs["extra_metadata"]
    assert (logged["start"], logged["end"]) == (expected, end)
    day, clock = expected[:10].replace("-", ""), expected[11:19].replace(":", "")
    assert f"clip_{camera.id}_{day}_{clock}_wm.mp4" in response.headers["Content-Disposition"]


async def test_the_export_says_how_its_window_allowed_for_the_recorder_clock(monkeypatch) -> None:
    """Owner decision 2026-12-07: the export's details name the requested window, the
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
    audit = SimpleNamespace(log=AsyncMock())
    monkeypatch.setattr(api, "_enforce_camera_access", AsyncMock())
    monkeypatch.setattr(api, "_get_adapter_for_camera", AsyncMock(return_value=(adapter, 1)))
    monkeypatch.setattr(api, "AuditService", lambda **_kwargs: audit)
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
    logged = audit.log.await_args.kwargs["extra_metadata"]["recorder_clock"]
    assert logged == clock.details(start, end)
    assert [c async for c in response.body_iterator] == [b"mp4"]
    assert overlays[0].endswith("recorder clock -809 s")


async def test_an_adapter_without_a_clock_read_says_it_was_not_measured(monkeypatch) -> None:
    start = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
    adapter = SimpleNamespace(disconnect=AsyncMock())
    camera = SimpleNamespace(id=uuid4(), channel_id=1, name="Door")
    audit = SimpleNamespace(log=AsyncMock())
    monkeypatch.setattr(api, "_enforce_camera_access", AsyncMock())
    monkeypatch.setattr(api, "_get_adapter_for_camera", AsyncMock(return_value=(adapter, 1)))
    monkeypatch.setattr(api, "AuditService", lambda **_kwargs: audit)
    user = SimpleNamespace(
        id=uuid4(), email="a@example.com", organization_id=uuid4(), has_min_role=lambda _r: True
    )
    service = SimpleNamespace(get_camera=AsyncMock(return_value=camera))
    body = VideoExportRequest(start_time=start, end_time=start + timedelta(seconds=30))

    response = await api.export_video_clip(camera.id, body, user, service, MagicMock())

    assert response.headers["X-Export-Recorder-Clock-Offset"] == "not measured"
    assert response.headers["X-Export-Recorder-Clock-Shift"] == "0"
    assert response.headers["X-Export-Recorder-Range"] == response.headers["X-Export-Range"]
    logged = audit.log.await_args.kwargs["extra_metadata"]["recorder_clock"]
    assert "could not be read" in logged["recorder_clock_note"]
