# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An NVR's recording tracks say what the device says, and nothing it does not.

The office NVR recorded for 27.01 (48 tracks, 16 channels x 3 streams) reports
``Enable=false`` on every track while it records; the recording switch is the
``enableSchedule`` in the track's custom extension. The codec is in the track's own
description, and there is no ``LoopEnable``. The adapter read ``Enabled`` (absent, so
always on), the extension's name as the codec, and ``LoopEnable`` defaulting to off.
"""

from __future__ import annotations

from typing import Any

from app.adapters.hikvision.adapter import HikvisionAdapter

_EXTENSION = """<CustomExtensionList><CustomExtension>
<CustomExtensionName>www.hikvision.com/RaCM/trackExt/ver10</CustomExtensionName>
<enableSchedule>{schedule}</enableSchedule><SaveAudio>true</SaveAudio>
<PreRecordTimeSeconds>30</PreRecordTimeSeconds>
</CustomExtension></CustomExtensionList>"""

_TRACK = """<Track><id>{id}</id><Channel>{id}</Channel><Enable>false</Enable>
<Description>
trackType=standard,contentType=video,codecType={codec},resolution={res},framerate=20.0 fps</Description>
<DefaultRecordingMode>CMR</DefaultRecordingMode>
<SrcDescriptor><SrcUrl>rtsp://192.0.2.10/Streaming/channels/{id}</SrcUrl><SrcLogin></SrcLogin></SrcDescriptor>
<TrackSchedule><ScheduleBlockList><ScheduleBlock><ScheduleAction><id>1</id>
<Description>nothing</Description><Actions><Record>true</Record></Actions>
</ScheduleAction></ScheduleBlock></ScheduleBlockList></TrackSchedule>
{extension}</Track>"""

_OFFICE_NVR_SHAPE = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<TrackList version="2.0" xmlns="http://www.isapi.org/ver20/XMLSchema">'
    + _TRACK.format(
        id="101", codec="H.264-BP", res="2560x1440", extension=_EXTENSION.format(schedule="true")
    )
    + _TRACK.format(
        id="203", codec="MJPEG", res="0x0", extension=_EXTENSION.format(schedule="false")
    )
    + _TRACK.format(id="302", codec="H.264-BP", res="3840x2160", extension="")
    + "</TrackList>"
)


class _Resp:
    def __init__(self, text: str) -> None:
        self.text = text
        self.status_code = 200


class _Client:
    async def get(self, url: str, timeout: Any = None) -> _Resp:
        assert url.endswith("/ISAPI/ContentMgmt/record/tracks")
        return _Resp(_OFFICE_NVR_SHAPE)


async def _tracks() -> list[dict[str, Any]]:
    adapter = HikvisionAdapter(host="192.0.2.1", username="viewer", password="x", port=80)
    adapter._connected = True
    adapter._client = _Client()  # type: ignore[assignment]
    return await adapter.get_recording_tracks()


async def test_the_schedule_switch_is_the_recording_state() -> None:
    main, third, no_extension = await _tracks()
    assert main["enabled"] is True  # Enable=false, enableSchedule=true: it records
    assert third["enabled"] is False
    assert no_extension["enabled"] is False  # no extension: the track's own Enable


async def test_codec_resolution_and_stream_come_from_the_device() -> None:
    main, third, sub = await _tracks()
    assert main["codec"] == "H.264-BP" and main["resolution"] == "2560x1440"
    assert main["stream"] == "main" and third["stream"] == "third" and sub["stream"] == "sub"
    assert third["codec"] == "MJPEG" and third["resolution"] is None  # 0x0 is no figure
    assert main["track_type"] == "standard" and main["recording_mode"] == "CMR"
    assert main["channel"] == 101 and main["id"] == "101"
    assert main["description"].startswith("trackType=standard,")


async def test_a_flag_the_device_does_not_report_is_unknown() -> None:
    for track in await _tracks():
        assert track["loop_enable"] is None  # no LoopEnable on this NVR, not "no"
        assert track["codec"] != "www.hikvision.com/RaCM/trackExt/ver10"
