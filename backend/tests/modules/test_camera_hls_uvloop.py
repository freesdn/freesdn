# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Live HLS starts on the API's own event loop (uvloop).

On the lab cameras (fsdn-lab, 2026-12-09) every live HLS start answered 503 "HLS service
temporarily unavailable", while snapshot, the go2rtc MP4 view and codec detection worked
on both. The session owner runs in an API worker, where uvicorn uses uvloop; the FFmpeg
launch passed ``umask=0o077`` to ``create_subprocess_exec``, which uvloop 0.23 refuses
("unexpected kwargs: umask", a ValueError), and the HLS coordinator answers any
ValueError as an invalid request. The child now sets its own umask (``owned_child``).

The children here are harmless local Python programs: no FFmpeg, RTSP or devices.
"""

from __future__ import annotations

import ast
import asyncio
import subprocess
import sys
from pathlib import Path
from uuid import uuid4

import pytest

from app.core.owned_child import owned_child_command

APP = Path(__file__).resolve().parents[2] / "app"
# What uvloop 0.23 refuses on a subprocess call (each tried on the API image).
UVLOOP_REFUSES = {"umask", "user", "group", "extra_groups", "process_group", "pipesize"}
SPAWNERS = {"create_subprocess_exec", "create_subprocess_shell", "subprocess_exec"}


def test_a_live_hls_session_starts_on_uvloop(tmp_path, monkeypatch) -> None:
    uvloop = pytest.importorskip("uvloop")
    from app.modules.cameras.service import HLSStreamService

    monkeypatch.setattr(HLSStreamService, "HLS_DIR", str(tmp_path / "hls"))
    monkeypatch.setattr(HLSStreamService, "_sessions", {})
    monkeypatch.setattr(HLSStreamService, "_lock", asyncio.Lock())

    def media_child(self, source, output_dir, *args, **kwargs) -> list[str]:
        program = (
            "import pathlib, time; "
            f"pathlib.Path({output_dir!r}, 'stream.m3u8').write_text('#EXTM3U'); "
            "time.sleep(60)"
        )
        return [sys.executable, "-c", program]

    monkeypatch.setattr(HLSStreamService, "_build_ffmpeg_args", media_child)

    async def scenario() -> tuple[dict, int]:
        service = HLSStreamService()
        started = await service.start_session(
            uuid4(), "source", "rtsp://127.0.0.1:8554/freesdn_hls_test"
        )
        assert "error" not in started, started
        playlist = tmp_path / "hls" / started["session_id"] / "stream.m3u8"
        try:
            for _ in range(100):
                if playlist.is_file():
                    break
                await asyncio.sleep(0.05)
            mode = playlist.stat().st_mode & 0o777
        finally:
            await service.stop_session(started["session_id"])
        return started, mode

    started, mode = uvloop.run(scenario())
    assert started["viewers"] == 1, started
    assert mode == 0o600, oct(mode)  # what the child writes stays private


def test_the_owned_child_runs_with_a_private_umask() -> None:
    command = owned_child_command([sys.executable, "-c", "import os; print(oct(os.umask(0)))"])
    out = subprocess.run(command, capture_output=True, text=True, timeout=30, check=True)
    assert out.stdout.strip() == "0o77", (out.stdout, out.stderr[-200:])


def test_no_subprocess_call_passes_an_option_uvloop_refuses() -> None:
    found = []
    for path in sorted(APP.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            if name in SPAWNERS:
                bad = sorted(k.arg for k in node.keywords if k.arg in UVLOOP_REFUSES)
                if bad:
                    found.append(f"{path.relative_to(APP.parent)}:{node.lineno} {bad}")
    assert found == [], found
