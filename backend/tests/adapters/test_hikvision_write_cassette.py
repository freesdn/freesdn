# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Hikvision camera writes, replayed from recordings of the two REAL lab cameras.

``old`` is the DS-2CD2183G0-I (firmware V5.6.821, 10.250.20.21) and ``new`` the
DS-2CD2787G3T-LIZSY (V5.8.40, 10.250.20.22). Each scenario is a lifecycle as a staged
camera write runs it (the adapter's write with ``force=True`` inside ``apply_window``):
read, write, read back on the camera, put the value back, read back again. Replay checks
every request body against the one the camera accepted (tests/fixtures_harness), so a
change to what FreeSDN sends fails here: the brightness write the newer camera refused
with 500 deviceError, or the motion write that sent the camera's document back
unchanged (both fixed in 3083c5d58), would have.

* ``image_brightness``: the brightness level, through the camera's Color document.
* ``motion_sensitivity``: motion detection's sensitivity (inside MotionDetectionLayout).
* ``privacy_masks``, ``line_crossing``, ``intrusion``: each switched and switched back,
  with the camera's own regions and rules.
* ``ntp_interval``: the NTP sync interval changed and put back. Both cameras sync from
  lab-edge (10.250.20.1): the older one since its NTP write through FreeSDN (2026-12-09
  03:33 UTC), the newer one since the same write with the owner's go (16:59 UTC).
* ``zoom`` (new camera only, the one with a motorized lens): continuous zoom in, stop, the
  lens position read on the camera, zoom out until it is back at the wide end.
* ``reboot``: last; the camera is away for about a minute after it.

RECORD ONLY AGAINST THE LAB CAMERAS. Besides FREESDN_RECORD_FIXTURES=1 and
FREESDN_CASSETTE_DIR (off-repo) it needs FREESDN_RECORD_HOST (the camera),
FREESDN_RECORD_USERNAME / FREESDN_RECORD_PASSWORD (its login), FREESDN_RECORD_WRITES set
to the same host and FREESDN_RECORD_CAMERA (``old`` or ``new``: which recordings these
are). Absent cassettes skip (public CI).
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from app.adapters.apply_context import apply_window
from app.adapters.base import AdapterResult
from app.adapters.hikvision.adapter import HikvisionAdapter, _findtext
from tests.adapters._cassette_adapter import require_lab_write_target
from tests.fixtures_harness import recording_enabled, use_cassette

Scenario = Callable[[HikvisionAdapter], Awaitable[None]]
CAMERAS = ("old", "new")


def _other(level: Any) -> int:
    assert isinstance(level, int), f"the camera reports no level: {level!r}"
    return 40 if level != 40 else 60


async def image_brightness(cam: HikvisionAdapter) -> None:
    level = (await cam.get_image_settings(channel=1))["brightness"]
    changed = await cam.set_image_settings({"brightness": _other(level)}, channel=1, force=True)
    assert changed["success"] is True, changed
    assert (await cam.get_image_settings(channel=1))["brightness"] == _other(level)
    back = await cam.set_image_settings({"brightness": level}, channel=1, force=True)
    assert back["success"] is True, back
    assert (await cam.get_image_settings(channel=1))["brightness"] == level


async def motion_sensitivity(cam: HikvisionAdapter) -> None:
    before = await cam.get_motion_detection(channel=1)
    level = before["sensitivity_level"]
    for target in (_other(level), level):
        done = await cam.set_motion_detection(
            {"enabled": before["enabled"], "sensitivity_level": target}, channel=1, force=True
        )
        assert done["success"] is True, done
        assert (await cam.get_motion_detection(channel=1))["sensitivity_level"] == target
    assert await cam.get_motion_detection(channel=1) == before


def _switch(read: str, write: str, keep: str) -> Scenario:
    async def scenario(cam: HikvisionAdapter) -> None:
        before = await getattr(cam, read)(channel=1)
        assert "error" not in before, before
        for enabled in (not before["enabled"], before["enabled"]):
            config = {"enabled": enabled, keep: before.get(keep) or []}
            done = await getattr(cam, write)(config, channel=1, force=True)
            assert done["success"] is True, done
            assert (await getattr(cam, read)(channel=1))["enabled"] is enabled
        assert await getattr(cam, read)(channel=1) == before

    return scenario


async def ntp_interval(cam: HikvisionAdapter) -> None:
    shown = ("time_mode", "server", "interval_minutes")
    before = await cam.get_ntp_settings()
    assert before["time_mode"] == "NTP", "both lab cameras' clocks are on NTP (2026-12-09)"
    for minutes in (720 if before["interval_minutes"] != 720 else 1440, before["interval_minutes"]):
        done = await cam.set_ntp_settings(
            {"server": before["server"], "interval_minutes": minutes, "time_mode": "NTP"},
            force=True,
        )
        assert done["success"] is True, done
        assert (await cam.get_ntp_settings())["interval_minutes"] == minutes
    after = await cam.get_ntp_settings()
    assert {k: after[k] for k in shown} == {k: before[k] for k in shown}


async def _lens(cam: HikvisionAdapter) -> int:
    status = await cam._isapi_document("/ISAPI/PTZCtrl/channels/1/status")
    return int(_findtext(status, "AbsoluteHigh/absoluteZoom"))


async def _zoom(cam: HikvisionAdapter, action: str, seconds: float, speed: int) -> None:
    moved = await cam.ptz_control(device_id="", action=action, speed=speed, force=True)
    assert moved.success, moved
    if recording_enabled():  # the lens moves until it is told to stop
        await asyncio.sleep(seconds)
    stopped = await cam.ptz_control(device_id="", action="stop", speed=speed, force=True)
    assert stopped.success, stopped
    if recording_enabled():  # it settles and refocuses
        await asyncio.sleep(3)


async def zoom(cam: HikvisionAdapter) -> None:
    wide = await _lens(cam)
    await _zoom(cam, "zoom_in", 1.5, 30)
    assert await _lens(cam) > wide
    await _zoom(cam, "zoom_out", 3.0, 60)
    assert await _lens(cam) == wide


async def reboot(cam: HikvisionAdapter) -> None:
    done = await cam.reboot_device(device_id="", force=True)  # as the camera route calls it
    assert isinstance(done, AdapterResult) and done.success, done


SCENARIOS: list[tuple[str, Scenario, tuple[str, ...]]] = [
    ("image_brightness", image_brightness, CAMERAS),
    ("motion_sensitivity", motion_sensitivity, CAMERAS),
    ("privacy_masks", _switch("get_privacy_masks", "set_privacy_masks", "regions"), CAMERAS),
    ("line_crossing", _switch("get_line_crossing", "set_line_crossing", "rules"), CAMERAS),
    ("intrusion", _switch("get_intrusion_detection", "set_intrusion_detection", "rules"), CAMERAS),
    ("ntp_interval", ntp_interval, ("old", "new")),
    ("zoom", zoom, ("new",)),
    ("reboot", reboot, CAMERAS),  # last: the camera is away for about a minute after it
]
# Live device actions: an apply window does not open them while read-only mode is on
# (S6, owner 2026-12-12), so their replay models read-write mode instead.
LIVE = {"zoom"}
CASES = [
    pytest.param(name, scenario, camera, id=f"{name}-{camera}")
    for name, scenario, cameras in SCENARIOS
    for camera in cameras
]


def _adapter() -> HikvisionAdapter:
    recording = recording_enabled()
    return HikvisionAdapter(
        # TEST-NET-1 (RFC 5737) in replay, so construction passes the SSRF guard.
        host=os.environ["FREESDN_RECORD_HOST"] if recording else "192.0.2.10",
        username=os.environ.get("FREESDN_RECORD_USERNAME", "") if recording else "replay",
        password=os.environ.get("FREESDN_RECORD_PASSWORD", "") if recording else "replay",
        port=80,
    )


@pytest.mark.parametrize(("name", "scenario", "camera"), CASES)
async def test_write_lifecycle_replays(
    name: str, scenario: Scenario, camera: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    require_lab_write_target()
    if name in LIVE:
        import app.adapters.hikvision.adapter as hikvision_adapter

        monkeypatch.setattr(hikvision_adapter, "_is_adapter_read_only", lambda: False)
    if recording_enabled() and os.environ.get("FREESDN_RECORD_CAMERA") != camera:
        pytest.skip(f"recording the {os.environ.get('FREESDN_RECORD_CAMERA')!r} camera")
    with use_cassette(f"hikvision/write_{name}_{camera}", verify_ssl=False):
        cam = _adapter()
        await cam.connect()
        try:
            with apply_window():
                await scenario(cam)
        finally:
            await cam.disconnect()
