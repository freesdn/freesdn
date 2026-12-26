# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""go2rtc keeps no camera login on disk or on its config API.

FreeSDN registers each camera in go2rtc through its API, with the camera's (or its
NVR's) RTSP login in the source URL. Found 2026-12-06 with the shipped image: go2rtc
1.9.15 saved every such stream into /config/go2rtc.yaml (the ``go2rtc_config``
volume) and served the file, login included, on ``/api/config`` to anything on the
compose network. The image now starts go2rtc with its configuration inline, so it
has no file to write (a registered stream stays in memory, the PUT answers 400 and
``/api/config`` 410), and each start removes the file an older FreeSDN left.
"""

from __future__ import annotations

import json
import re
import shlex
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.modules.cameras import api as cameras_api

DOCKERFILE = Path(__file__).resolve().parents[3] / "docker" / "Dockerfile.go2rtc"


def _final_lines() -> list[str]:
    lines = DOCKERFILE.read_text(encoding="utf-8").splitlines()
    start = max(i for i, line in enumerate(lines) if line.startswith("FROM "))
    return lines[start:]


def test_go2rtc_starts_without_a_config_file() -> None:
    final = _final_lines()
    cmd = json.loads(next(line for line in final if line.startswith("CMD "))[4:])
    assert cmd[:2] == ["sh", "-c"]
    script = cmd[2]
    assert "rm -f /config/go2rtc.yaml;" in script
    assert script.endswith('exec go2rtc -config "$FREESDN_GO2RTC_CONFIG"')
    assert "/config/go2rtc.yaml" not in script.split(";", 1)[1]

    env = next(line for line in final if line.startswith("ENV FREESDN_GO2RTC_CONFIG="))
    config = json.loads(shlex.split(env[len("ENV FREESDN_GO2RTC_CONFIG=") :])[0])
    assert config["api"]["listen"] == ":1984"
    assert config["rtsp"]["listen"] == ":8554"
    assert "streams" not in config
    # Without it go2rtc asks the public STUN servers built into it as soon as a client wants
    # WebRTC, which no page does (E1244).
    assert config["webrtc"]["ice_servers"] == []
    assert not re.search(r"-config\s+/", DOCKERFILE.read_text(encoding="utf-8"))


def _go2rtc(monkeypatch: pytest.MonkeyPatch, put: int, get: int) -> list[tuple[str, str]]:
    seen: list[tuple[str, str]] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path))
        return httpx.Response(put if request.method == "PUT" else get)

    real = httpx.AsyncClient

    def client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = httpx.MockTransport(answer)
        return real(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", client)
    return seen


async def test_a_stream_go2rtc_could_not_save_is_checked_and_taken(monkeypatch) -> None:
    seen = _go2rtc(monkeypatch, put=400, get=200)
    await cameras_api._ensure_go2rtc_stream("freesdn_cam_x", "rtsp://u:p@192.0.2.9:554/x")
    assert seen == [("PUT", "/api/streams"), ("GET", "/api/streams")]


async def test_a_stream_go2rtc_does_not_have_raises(monkeypatch) -> None:
    _go2rtc(monkeypatch, put=400, get=404)
    with pytest.raises(RuntimeError, match="did not take the stream") as caught:
        await cameras_api._ensure_go2rtc_stream("freesdn_cam_x", "rtsp://u:secret@192.0.2.9/x")
    assert "secret" not in str(caught.value)


async def test_a_saved_stream_needs_no_check(monkeypatch) -> None:
    seen = _go2rtc(monkeypatch, put=200, get=500)
    await cameras_api._ensure_go2rtc_stream("freesdn_cam_x", "rtsp://u:p@192.0.2.9:554/x")
    assert seen == [("PUT", "/api/streams")]


def _go2rtc_delete(monkeypatch, delete: int, get: int) -> list[tuple[str, str]]:
    seen: list[tuple[str, str]] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path))
        return httpx.Response(delete if request.method == "DELETE" else get)

    real = httpx.AsyncClient

    def client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = httpx.MockTransport(answer)
        return real(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", client)
    return seen


async def test_a_removed_stream_is_checked_when_go2rtc_cannot_save(monkeypatch, caplog) -> None:
    from app.modules.cameras import restream

    caplog.set_level("WARNING", logger="app.modules.cameras.restream")
    seen = _go2rtc_delete(monkeypatch, delete=400, get=404)
    await restream.remove("freesdn_rec_x")
    assert seen == [("DELETE", "/api/streams"), ("GET", "/api/streams")]
    assert "kept stream" not in caplog.text


async def test_a_stream_go2rtc_kept_is_logged_and_removal_never_raises(monkeypatch, caplog) -> None:
    from app.modules.cameras import restream

    caplog.set_level("WARNING", logger="app.modules.cameras.restream")
    _go2rtc_delete(monkeypatch, delete=400, get=200)
    await restream.remove("freesdn_rec_x")
    assert "go2rtc kept stream freesdn_rec_x" in caplog.text

    def broken(*_args: Any, **_kwargs: Any) -> Any:
        raise httpx.ConnectError("rtsp://u:secret@192.0.2.9/x")

    monkeypatch.setattr(httpx, "AsyncClient", broken)
    await restream.remove("freesdn_rec_y")  # does not raise
    assert "secret" not in caplog.text
