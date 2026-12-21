# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A recorded window read through go2rtc is read once: no replay, no restart.

go2rtc (1.9.15 and 1.10.0) dials a source again whenever it ends, with the URL the
stream holds. On the office NVR (27.01, read-only) a finished recorded window therefore
started over from its beginning, without end, and a dropped connection would restart a
window mid-read.
Once go2rtc has connected, FreeSDN PATCHes the stream's source (go2rtc applies a PATCH
to the running producer; a PUT builds a new stream) to an address where nothing listens.
Measured on the office NVR with this code: the window played once, the media time never
went back, and FFmpeg ended on its socket timeout with exit status 0.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx
import pytest

from app.modules.cameras import restream
from app.modules.cameras.service import RECORDED_INPUT_TIMEOUT_US, HLSStreamService

LOGIN_URL = "rtsp://viewer:S3cret-pass@192.0.2.10:554/Streaming/tracks/101?starttime=x"


def _go2rtc(monkeypatch: pytest.MonkeyPatch, states: list[tuple[int, Any]], patch: int = 200):
    """go2rtc answering each GET with the next (status, body), and the PATCH with ``patch``."""
    seen: list[tuple[str, dict[str, str]]] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, dict(request.url.params)))
        if request.method == "PATCH":
            return httpx.Response(patch)
        status, body = states.pop(0) if len(states) > 1 else states[0]
        return httpx.Response(status, json=body)

    real = httpx.AsyncClient

    def client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = httpx.MockTransport(answer)
        return real(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", client)
    return seen


# Before go2rtc connects it reports the producer as its URL, login included.
_WAITING = (200, {"producers": [{"url": LOGIN_URL}], "consumers": []})
_CONNECTED = (200, {"producers": [{"id": 4, "receivers": [{"bytes": 1}]}], "consumers": [{}]})


async def test_once_connected_the_source_points_nowhere(monkeypatch, caplog) -> None:
    seen = _go2rtc(monkeypatch, [_WAITING, _WAITING, _CONNECTED])
    with caplog.at_level(logging.DEBUG):
        assert await restream.read_once("freesdn_rec_x", poll=0) is True
    gets = [p for m, p in seen if m == "GET"]
    patches = [p for m, p in seen if m == "PATCH"]
    assert gets == [{"src": "freesdn_rec_x"}] * 3
    assert patches == [{"name": "freesdn_rec_x", "src": restream.ENDED_SOURCE}]
    assert "S3cret" not in caplog.text and "viewer" not in caplog.text


async def test_the_ended_source_is_local_and_names_no_stream() -> None:
    # go2rtc reads an rtsp:// source whose path names a stream as an alias of it
    assert restream.ENDED_SOURCE.startswith("rtsp://127.0.0.1:9/")
    assert not restream.ENDED_SOURCE.rsplit("/", 1)[1].startswith("freesdn_")


@pytest.mark.parametrize(
    ("states", "patch"),
    [
        ([(404, {})], 200),  # the stream is gone
        ([_WAITING], 200),  # go2rtc never connects
        ([_CONNECTED], 400),  # go2rtc refuses the change
        ([(200, "not a stream")], 200),
    ],
    ids=["gone", "never-connects", "refused", "odd-answer"],
)
async def test_no_switch_is_reported_without_the_login(monkeypatch, caplog, states, patch) -> None:
    _go2rtc(monkeypatch, states, patch=patch)
    with caplog.at_level(logging.DEBUG):
        assert await restream.read_once("freesdn_rec_y", poll=0, wait=0) is False
    assert "S3cret" not in caplog.text and "viewer" not in caplog.text


async def test_go2rtc_unreachable_is_reported_without_the_url(monkeypatch, caplog) -> None:
    def broken(*_args: Any, **_kwargs: Any) -> httpx.AsyncClient:
        raise httpx.ConnectError(f"cannot reach {LOGIN_URL}")

    monkeypatch.setattr(httpx, "AsyncClient", broken)
    with caplog.at_level(logging.DEBUG):
        assert await restream.read_once("freesdn_rec_z", poll=0) is False
    assert "S3cret" not in caplog.text and "ConnectError" in caplog.text


def test_a_recorded_input_ends_when_its_source_goes_quiet() -> None:
    args = HLSStreamService._build_ffmpeg_args("rtsp://go2rtc:8554/r", "hls/r", "h264", "low", True)
    at = args.index("-timeout")
    assert args[at + 1] == str(RECORDED_INPUT_TIMEOUT_US)
    assert at < args.index("-i")  # an input option
    live = HLSStreamService._build_ffmpeg_args("rtsp://go2rtc:8554/l", "hls/l", "h264", "low")
    assert "-timeout" not in live
