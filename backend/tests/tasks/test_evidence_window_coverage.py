# SPDX-License-Identifier: AGPL-3.0-only
"""A watermarked legal hold is sealed only when its clip covers the window.

Found in review of 26.11.2: FFmpeg ends a watermarked export with status 0
when the recorder stops sending part-way (a dropped connection), so the hold
worker hashed and sealed a partial clip as the whole requested window. The
recorder here is a double that streams a real 6-second clip
(fixtures/media/clip-6s.mp4); the coverage check runs the installed ffprobe.
Real PostgreSQL.
"""

from __future__ import annotations

import os
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest

from app.adapters.recorder_clock import RecorderClock
from app.core.config import settings
from app.core.crypto import encrypt_credential
from app.models.core import Organization, Site
from app.modules.cameras.models import NVR, Camera, EvidenceArchive
from app.tasks import cameras as cam_tasks

CLIP = Path(__file__).resolve().parents[1] / "fixtures" / "media" / "clip-6s.mp4"

pytestmark = pytest.mark.skipif(shutil.which("ffprobe") is None, reason="ffprobe not installed")


class _Recorder:
    clock = RecorderClock()  # what the recorder's clock read finds
    overlays: list[str] = []

    def __init__(self, host: str, **_kw: object) -> None:
        pass

    async def connect(self) -> bool:
        return True

    async def disconnect(self) -> None:
        return None

    async def ensure_recorded(self, start: str, end: str | None = None) -> dict:
        def at(iso: str) -> datetime:
            return datetime.fromisoformat(iso.replace("Z", "+00:00"))

        return self.clock.details(at(start), at(end or start))

    async def stream_clip_watermarked(self, **kw: object):
        _Recorder.overlays.append(str(kw.get("overlay_text")))
        data = CLIP.read_bytes()
        for i in range(0, len(data), 16384):
            yield data[i : i + 16384]


@pytest.fixture
def evidence(monkeypatch, db_session, tmp_path):
    monkeypatch.setattr("app.adapters.hikvision.adapter.HikvisionAdapter", _Recorder)
    monkeypatch.setattr(_Recorder, "clock", RecorderClock())
    monkeypatch.setattr(_Recorder, "overlays", [])

    class _Ctx:
        async def __aenter__(self):
            return db_session

        async def __aexit__(self, *exc):
            return False

    async def _private(_nvr):
        return "10.0.0.5", None

    monkeypatch.setattr(cam_tasks, "AsyncSessionLocal", lambda: _Ctx())
    monkeypatch.setattr(cam_tasks, "_pinned_nvr_host", _private)
    monkeypatch.setattr(settings, "EVIDENCE_DIR", str(tmp_path))
    return tmp_path


async def _hold(db_session, seconds: int) -> EvidenceArchive:
    suffix = uuid4().hex[:8]
    org = Organization(name="Evidence Org", slug=f"evid-{suffix}")
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=f"evid-site-{suffix}", organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    nvr = NVR(
        organization_id=org.id,
        site_id=site.id,
        name="nvr",
        ip_address="10.0.0.5",
        username="admin",
        password_encrypted=encrypt_credential("stored-secret"),
    )
    db_session.add(nvr)
    await db_session.flush()
    cam = Camera(
        organization_id=org.id,
        site_id=site.id,
        nvr_id=nvr.id,
        name="lobby",
        ip_address="10.0.0.9",
        channel_id=1,
    )
    db_session.add(cam)
    await db_session.flush()
    end = datetime.now(UTC)
    arch = EvidenceArchive(
        organization_id=org.id,
        camera_id=cam.id,
        start_time=end - timedelta(seconds=seconds),
        end_time=end,
        watermarked=True,
        status="pending",
    )
    db_session.add(arch)
    await db_session.flush()
    return arch


async def test_a_clip_covering_the_window_is_sealed(db_session, evidence):
    arch = await _hold(db_session, seconds=6)
    result = await cam_tasks._archive_evidence(arch.id)
    await db_session.refresh(arch)
    assert result["status"] == "ready", arch.error
    assert arch.sha256 and arch.file_path and os.path.isfile(arch.file_path)
    # an unread clock: the hold says so, and the window was not moved
    assert arch.recorder_clock["recorder_clock_offset_s"] is None
    assert arch.recorder_clock["recorder_clock_shift_s"] == 0
    assert "could not be read" in arch.recorder_clock["recorder_clock_note"]


async def test_the_hold_keeps_how_its_window_allowed_for_the_recorder_clock(
    db_session, evidence, monkeypatch
):
    """Project decision 2026-12-07: a window moved for the recorder's clock is never moved
    silently. The office NVR ran 809 s slow."""
    measured = datetime.now(UTC) - timedelta(seconds=5)
    monkeypatch.setattr(
        _Recorder, "clock", RecorderClock(utc_offset="-05:00", error_s=-809.4, measured_at=measured)
    )
    arch = await _hold(db_session, seconds=6)
    result = await cam_tasks._archive_evidence(arch.id)
    await db_session.refresh(arch)
    assert result["status"] == "ready", arch.error
    held = arch.recorder_clock
    start, end = held["requested_window"].split("/")
    moved_start, moved_end = held["recorder_clock_window"].split("/")
    assert (start, end) == (
        arch.start_time.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        arch.end_time.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )

    def at(iso: str) -> datetime:
        return datetime.fromisoformat(iso.replace("Z", "+00:00"))

    assert (at(start) - at(moved_start)).total_seconds() == 809
    assert (at(end) - at(moved_end)).total_seconds() == 809
    assert held["recorder_clock_offset_s"] == -809
    assert held["recorder_clock_shift_s"] == -809
    assert held["recorder_clock_measured_at"] == measured.strftime("%Y-%m-%dT%H:%M:%SZ")
    assert "809 s behind" in held["recorder_clock_note"]
    assert _Recorder.overlays and _Recorder.overlays[0].endswith("recorder clock -809 s")


async def test_a_clip_that_stops_early_is_not_sealed(db_session, evidence):
    """Fails on 26.11.2's candidate fix: 6 s of a 60 s window was sealed."""
    arch = await _hold(db_session, seconds=60)
    result = await cam_tasks._archive_evidence(arch.id)
    await db_session.refresh(arch)
    assert result["status"] == "failed"
    assert "6 s of video for the requested 60 s window" in (arch.error or "")
    assert arch.sha256 is None
    assert list(evidence.iterdir()) == []


async def test_a_short_hold_is_not_sealed_from_a_shorter_clip(db_session, evidence):
    """Fails on the first 26.11.3 candidate: its 10 s minimum tolerance let a
    15 s hold seal this 6 s clip."""
    arch = await _hold(db_session, seconds=15)
    result = await cam_tasks._archive_evidence(arch.id)
    await db_session.refresh(arch)
    assert result["status"] == "failed"
    assert "6 s of video for the requested 15 s window" in (arch.error or "")
    assert arch.sha256 is None


def test_a_gap_between_frames_is_not_counted_as_video():
    """A clip whose timestamps jump across a hole in the recording spans the
    window but does not cover it."""
    frames = [i / 25 for i in range(25 * 5)]  # 5 s of video at 25 fps
    frames += [50 + i / 25 for i in range(25 * 5)]  # 45 s hole, then 5 s more
    assert frames[-1] - frames[0] > 54
    assert cam_tasks._covered_seconds(frames) < 10


def test_the_allowed_shortfall_scales_with_the_window():
    assert cam_tasks._allowed_shortfall(2) == 1  # never more than half the window
    assert cam_tasks._allowed_shortfall(10) == 2
    assert cam_tasks._allowed_shortfall(60) == 6
    assert cam_tasks._allowed_shortfall(3600) == 10


@pytest.mark.parametrize(
    ("device_type", "vendor", "asked"),
    [
        ("onvif", None, True),
        ("onvif", "ONVIF", True),  # what the import stores when no maker is known
        ("onvif", "Dahua", False),
        ("onvif", "Hikvision", True),
        ("onvif", "ANNKE", True),  # Hikvision's under another name (E1270)
        ("hikvision", None, True),
        ("hikvision", "Acme", True),
    ],
)
async def test_a_hold_asks_no_recorder_that_is_not_hikvision(
    db_session, evidence, device_type, vendor, asked
) -> None:
    """E1198. Fails on the old export: Hikvision's requests went to an ONVIF recorder with
    its login. One that names no vendor, or may be a Hikvision under another name, is
    still tried."""
    arch = await _hold(db_session, seconds=6)
    camera = await db_session.get(Camera, arch.camera_id)
    nvr = await db_session.get(NVR, camera.nvr_id)
    nvr.device_type, nvr.vendor = device_type, vendor
    await db_session.flush()

    await cam_tasks._archive_evidence(arch.id)

    await db_session.refresh(arch)
    assert len(_Recorder.overlays) == asked
    assert (arch.status, arch.error) == (
        ("ready", None) if asked else ("failed", "This recorder does not offer footage exports")
    )
