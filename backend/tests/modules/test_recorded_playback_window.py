# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A recorded window plays once: FFmpeg stops after the window's length.

go2rtc serves a finished recorded window again from its start (measured on the office
NVR for 27.01: the window ends, about 5 s pass, a new producer starts at 0), so FFmpeg
never saw an end, the playlist never closed and the same footage played on and on.
The window's ``duration_s`` now travels API -> HLS owner -> ``-t`` on FFmpeg's output.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.modules.cameras import coordinator
from app.modules.cameras.service import HLSStreamService

SOURCE = "rtsp://go2rtc:8554/freesdn_rec_window"


def _args(recorded: bool, duration_s: int | None) -> list[str]:
    return HLSStreamService._build_ffmpeg_args(
        SOURCE, "hls/w", "h264", "low", recorded, duration_s=duration_s
    )


def test_a_recorded_window_ends_after_its_length() -> None:
    args = _args(True, 600)
    at = args.index("-t")
    assert args[at + 1] == "600"
    # an output option (after the input), so it bounds what FFmpeg writes
    assert args.index("-i") < at < args.index("-hls_segment_filename")
    assert args[args.index("-hls_playlist_type") + 1] == "event"


@pytest.mark.parametrize(("recorded", "duration_s"), [(True, None), (False, 600), (False, None)])
def test_live_and_unbounded_sessions_have_no_end(recorded: bool, duration_s: int | None) -> None:
    assert "-t" not in _args(recorded, duration_s)


def _owner(result: dict[str, Any]) -> SimpleNamespace:
    service = SimpleNamespace(
        _QUALITY_PRESETS=HLSStreamService._QUALITY_PRESETS,
        start_session=AsyncMock(return_value=result),
    )
    return SimpleNamespace(closing=False, service=service)


def _params(**extra: Any) -> dict[str, Any]:
    return {
        "camera_id": str(uuid4()),
        "quality": "low",
        "rtsp_url": "rtsp://nvr.invalid/Streaming/tracks/101",
        "is_recorded": True,
        "restream": True,
        **extra,
    }


@pytest.mark.parametrize("duration_s", [10, 600, 3600])
async def test_the_hls_owner_passes_the_window_on(duration_s: int) -> None:
    owner = _owner({"session_id": "s"})
    await coordinator._dispatch(owner, "start", _params(duration_s=duration_s))
    assert owner.service.start_session.await_args.kwargs["duration_s"] == duration_s


async def test_without_a_window_the_hls_owner_passes_none() -> None:
    owner = _owner({"session_id": "s"})
    await coordinator._dispatch(owner, "start", _params())
    assert owner.service.start_session.await_args.kwargs["duration_s"] is None


@pytest.mark.parametrize("duration_s", [9, 3601, -1, "600", 600.0, True])
async def test_the_hls_owner_refuses_a_bad_window(duration_s: Any) -> None:
    owner = _owner({"session_id": "s"})
    with pytest.raises(ValueError):
        await coordinator._dispatch(owner, "start", _params(duration_s=duration_s))
    owner.service.start_session.assert_not_awaited()
