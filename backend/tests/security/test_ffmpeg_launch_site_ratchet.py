# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Every place the backend starts FFmpeg or ffprobe is a reviewed one.

FFmpeg takes an RTSP login only in the URL on its command line, where any account
on the host can read it in /proc/<pid>/cmdline while it runs. Each site below reads
go2rtc's login-free copy of the stream or a file already written; a new site has to
show the same before it joins the list.
"""

from __future__ import annotations

import ast
from pathlib import Path

APP = Path(__file__).resolve().parents[2] / "app"

# (file, function, program) -> what it reads, and the test that proves it.
REVIEWED = {
    ("adapters/hikvision/adapter.py", "HikvisionAdapter.get_playback_frame", "ffmpeg"): (
        "go2rtc's copy (_through_go2rtc); test_the_recorded_frame_grab_reads_go2rtc"
    ),
    ("adapters/hikvision/adapter.py", "HikvisionAdapter.stream_clip_watermarked", "ffmpeg"): (
        "go2rtc's copy, read once; test_the_watermarked_export_reads_its_window_once_through_go2rtc"
    ),
    ("modules/cameras/service.py", "HLSStreamService._build_ffmpeg_args", "ffmpeg"): (
        "go2rtc's copy (live HLS and recorded playback); "
        "test_live_hls_reads_go2rtc_and_go2rtc_gets_the_login, "
        "test_recorded_playback_reads_go2rtc_and_go2rtc_gets_the_login"
    ),
    ("modules/cameras/service.py", "TranscodeService._probe_document", "ffprobe"): (
        "go2rtc's copy (codec detection, recorded probe); test_codec_detection_reads_go2rtc"
    ),
    ("tasks/cameras.py", "_clip_frame_times", "ffprobe"): "a clip file already written",
}


def _launch_sites() -> set[tuple[str, str, str]]:
    found: set[tuple[str, str, str]] = set()
    for path in sorted(APP.rglob("*.py")):
        rel = path.relative_to(APP).as_posix()

        def visit(node: ast.AST, names: tuple[str, ...], rel: str = rel) -> None:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names = (*names, node.name)
            if isinstance(node, ast.Constant) and node.value in ("ffmpeg", "ffprobe"):
                found.add((rel, ".".join(names), node.value))
            for child in ast.iter_child_nodes(node):
                visit(child, names)

        visit(ast.parse(path.read_text(encoding="utf-8")), ())
    return found


def test_every_ffmpeg_and_ffprobe_site_is_reviewed() -> None:
    sites = _launch_sites()
    new = sorted(sites - REVIEWED.keys())
    assert not new, (
        f"FFmpeg or ffprobe named in a new place: {new}. Read the stream through go2rtc "
        "(app/modules/cameras/restream.py), never a URL with a login, add a test, then "
        "add the site to REVIEWED."
    )
    gone = sorted(REVIEWED.keys() - sites)
    assert not gone, f"Reviewed sites that no longer exist, remove them: {gone}"
