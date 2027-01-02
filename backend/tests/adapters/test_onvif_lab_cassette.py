# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The ONVIF adapter against the two REAL lab cameras, replayed from recordings.

``old`` is the DS-2CD2183G0-I (V5.6.821, 10.250.20.21) and ``new`` the
DS-2CD2787G3T-LIZSY (V5.8.40, 10.250.20.22), both through their ONVIF service (Media1,
the owner's ONVIF user). The SOAP goes through onvif-zeep's requests session, which the
harness records and replays (WS-Security headers are never stored). Scenarios:

* ``reads``: connect, then every read a camera page uses: device status and system
  info, time, network, the main and sub stream addresses (the camera's own, found
  broken in 73351548e), image levels, channels and codec capabilities, OSD overlays
  (73351548e), presets, where its recording services are and event state. Not the
  snapshot: a recording would store a picture of the room the camera looks at.
* ``recordings`` (2026-12-22): the recordings the camera names and their search, through
  its Recording and Search services (E533, E633). The camera has no storage: it names one
  recording that begins and ends now, which the search leaves out.
* ``motion``: motion detection through the rule engine (the cell motion rule and its
  module's sensitivity; it read "not supported" on every ONVIF camera before).
* ``motion_sensitivity``: motion detection's sensitivity changed through the cell motion
  module and put back, each read back over ONVIF (no ONVIF motion write existed before).
* ``image_brightness``: brightness changed and put back, each read back over ONVIF
  (the write never reached a camera before be6a005fd).
* ``reboot``: last; the camera is away for 30 s (old) to 2 min (new).

Since 2026-12-18 every Media1 connect reads the video sources: profiles that all name one
source do not show a single camera (an NVR with one camera on channel 2 numbers an empty
channel 1 first, and an adapter that skipped the read moved the camera for it). The
``old`` camera's recordings were made again with that read; ``new`` left the lab on
2026-12-17 (it is office gear again), so its recordings, which have no such read at
connect, are kept but no longer replayed.

RECORD ONLY AGAINST THE LAB CAMERAS: FREESDN_RECORD_FIXTURES=1, FREESDN_CASSETTE_DIR
(off-repo), FREESDN_RECORD_HOST, FREESDN_RECORD_USERNAME / FREESDN_RECORD_PASSWORD (the
ONVIF login), FREESDN_RECORD_CAMERA (``old`` or ``new``) and, for the writes,
FREESDN_RECORD_WRITES set to the same host. Absent cassettes skip (public CI).
"""

from __future__ import annotations

import os
from collections.abc import Awaitable, Callable
from urllib.parse import urlsplit

import pytest

from app.adapters.apply_context import apply_window
from app.adapters.onvif.adapter import ONVIFAdapter
from tests.adapters._cassette_adapter import require_lab_write_target
from tests.fixtures_harness import recording_enabled, use_cassette

Scenario = Callable[[ONVIFAdapter, str], Awaitable[None]]
MODELS = {"old": "DS-2CD2183G0-I", "new": "DS-2CD2787G3T-LIZSY"}


async def reads(cam: ONVIFAdapter, camera: str) -> None:
    status = await cam.get_device_status("")
    assert (status["status"], status["manufacturer"], status["model"]) == (
        "online",
        "HIKVISION",
        MODELS[camera],
    )
    system = await cam.get_full_system_info()
    assert system["capabilities"]["media_profiles"] == 3
    assert system["capabilities"]["has_ptz"] is (camera == "new")  # the motorized lens
    assert cam.offers_ptz is (camera == "new")
    time_info = await cam.get_time_info()
    assert time_info["time_mode"] in ("NTP", "Manual") and time_info["device_time_utc"]
    assert len(await cam.get_network_interfaces()) == 1
    for stream, path in (("main", "/Streaming/Channels/101"), ("sub", "/Streaming/Channels/102")):
        url = urlsplit(await cam.get_stream_url(stream=stream))
        assert (url.scheme, url.port, url.path, url.username) == ("rtsp", 554, path, None)
    image = await cam.get_image_settings()
    levels = ("brightness", "contrast", "saturation", "sharpness")
    assert all(isinstance(image[k], int) and 0 <= image[k] <= 100 for k in levels), image
    channels = await cam.get_channels()
    assert len(channels) == 1 and channels[0]["resolution_width"] == 3840
    assert (await cam.get_channel_capabilities())["video_resolution_height"] == 2160
    osd = await cam.get_osd_settings()
    assert [o["text_type"] for o in osd["osds"]] == ["DateAndTime", "Plain"], osd
    assert await cam.get_presets() == []
    # Its recording and search services are found where it names them (E533). What they
    # answer is not in this recording: the adapter never asked them when it was made.
    paths = {urlsplit(address).path for address in cam._cam.xaddrs.values()}
    assert {"/onvif/Recording", "/onvif/SearchRecording"} <= paths, paths
    assert "events" in await cam.get_event_state()


async def recordings(cam: ONVIFAdapter, camera: str) -> None:
    (track,) = await cam.get_recording_tracks()
    assert track["recording_token"] == "OnvifRecordingToken_1", track
    assert [t["track_type"] for t in track["tracks"]] == ["Video", "Audio", "Metadata"], track
    assert await cam.search_recordings() == []


async def motion(cam: ONVIFAdapter, camera: str) -> None:
    got = await cam.get_motion_detection()
    assert (got["enabled"], got["rule_type"]) == (True, "tt:CellMotionDetector"), got
    # both cameras' own level (ISAPI reads 60 too); the rule's own settings
    assert (got["sensitivity_level"], got["param_MinCount"]) == (60, "5"), got


async def motion_sensitivity(cam: ONVIFAdapter, camera: str) -> None:
    level = (await cam.get_motion_detection())["sensitivity_level"]
    for target in (40 if level != 40 else 60, level):
        done = await cam.set_motion_detection(
            {"enabled": True, "sensitivity_level": target}, force=True
        )
        assert done == {"success": True, "sensitivity_level": target}, done
        got = await cam.get_motion_detection()
        assert (got["enabled"], got["sensitivity_level"]) == (True, target), got


async def image_brightness(cam: ONVIFAdapter, camera: str) -> None:
    level = (await cam.get_image_settings())["brightness"]
    for target in (40 if level != 40 else 60, level):
        done = await cam.set_image_settings({"brightness": target}, force=True)
        assert done == {"success": True}, done
        assert (await cam.get_image_settings())["brightness"] == target


async def reboot(cam: ONVIFAdapter, camera: str) -> None:
    done = await cam.reboot_device(force=True)
    assert done.success and "Rebooting" in done.data["message"], done


SCENARIOS: list[tuple[str, Scenario, bool]] = [
    ("reads", reads, False),
    ("recordings", recordings, False),
    ("motion", motion, False),
    ("motion_sensitivity", motion_sensitivity, True),
    ("image_brightness", image_brightness, True),
    ("reboot", reboot, True),  # last: the camera is away for up to 2 minutes after it
]
#: Why a camera's recordings no longer replay (see the module docstring).
RETIRED = {
    "new": "camera .22 left the lab on 2026-12-17; its recordings predate the source "
    "read every connect makes, and cannot be made again",
}
CASES = [
    pytest.param(
        name,
        scenario,
        writes,
        camera,
        id=f"{name}-{camera}",
        marks=[pytest.mark.skip(reason=RETIRED[camera])] if camera in RETIRED else [],
    )
    for name, scenario, writes in SCENARIOS
    for camera in ("old", "new")
]


def _adapter() -> ONVIFAdapter:
    recording = recording_enabled()
    return ONVIFAdapter(
        # TEST-NET-1 (RFC 5737) in replay; the camera's own XAddrs answer from the recording.
        host=os.environ["FREESDN_RECORD_HOST"] if recording else "192.0.2.30",
        username=os.environ.get("FREESDN_RECORD_USERNAME", "") if recording else "replay",
        password=os.environ.get("FREESDN_RECORD_PASSWORD", "") if recording else "replay",
        port=80,
    )


@pytest.mark.parametrize(("name", "scenario", "writes", "camera"), CASES)
async def test_onvif_on_the_lab_cameras_replays(
    name: str, scenario: Scenario, writes: bool, camera: str
) -> None:
    if writes:
        require_lab_write_target()
    if recording_enabled() and os.environ.get("FREESDN_RECORD_CAMERA") != camera:
        pytest.skip(f"recording the {os.environ.get('FREESDN_RECORD_CAMERA')!r} camera")
    with use_cassette(f"onvif/lab_{name}_{camera}"):
        cam = _adapter()
        await cam.connect()
        try:
            with apply_window():
                await scenario(cam, camera)
        finally:
            await cam.disconnect()
