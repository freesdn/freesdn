# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Which PTZ controls a Hikvision camera offers (device-free).

The answers are the lab cameras' own (2026-12-09, element structure kept, read-only):
.22, a DS-2CD2787G3T-LIZSY bullet with a motorized lens, describes a zoom space AND a
pan/tilt space it cannot use, and answers its presets list with 403 ``notSupport``;
.21, a fixed-lens DS-2CD2183G0-I, answers the PTZ capabilities with 403 ``notSupport``.
FreeSDN refused zoom on .22 (no ``has_ptz``) and nothing could tell zoom from pan.
"""

from __future__ import annotations

import httpx
import pytest

from app.adapters.hikvision.adapter import HikvisionAdapter

NS = 'xmlns="http://www.hikvision.com/ver20/XMLSchema" version="2.0"'
LAB_22_CAPABILITIES = f"""<?xml version="1.0" encoding="UTF-8"?>
<PTZChanelCap {NS}>
<ContinuousPanTiltSpace><XRange><Min>-100</Min><Max>100</Max></XRange>
<YRange><Min>-100</Min><Max>100</Max></YRange></ContinuousPanTiltSpace>
<ContinuousZoomSpace><ZRange><Min>-100</Min><Max>100</Max></ZRange></ContinuousZoomSpace>
<maxPresetNum>0</maxPresetNum><maxPatrolNum>0</maxPatrolNum><maxPatternNum>0</maxPatternNum>
<controlProtocol opt="HIKVISION,PELCO-P,PELCO-D">PELCO-D</controlProtocol>
<PresetNameCap><presetNameSupport>false</presetNameSupport></PresetNameCap>
</PTZChanelCap>"""
PRESETS = f"""<?xml version="1.0" encoding="UTF-8"?>
<PTZPresetList {NS}><PTZPreset><id>1</id><presetName>gate</presetName></PTZPreset>
</PTZPresetList>"""


def _refusal(reason: str, status: int = 403) -> httpx.Response:
    body = (
        f'<?xml version="1.0" encoding="UTF-8"?><ResponseStatus {NS}>'
        "<requestURL></requestURL><statusCode>4</statusCode>"
        f"<statusString>Invalid Operation</statusString><subStatusCode>{reason}</subStatusCode>"
        "</ResponseStatus>"
    )
    return httpx.Response(status, text=body, headers={"content-type": "application/xml"})


def _camera(routes: dict[str, httpx.Response]) -> tuple[HikvisionAdapter, list[str]]:
    asked: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.path)
        return routes.get(request.url.path, _refusal("RequestUrlNotFound", 404))

    cam = HikvisionAdapter(host="10.0.0.9", username="synthetic", password="synthetic", port=80)
    cam._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    cam._connected = True
    return cam, asked


CAPS = "/ISAPI/PTZCtrl/channels/1/capabilities"
LIST = "/ISAPI/PTZCtrl/channels/1/presets"


async def test_a_motorized_lens_on_a_fixed_camera_is_zoom_only() -> None:
    cam, asked = _camera(
        {CAPS: httpx.Response(200, text=LAB_22_CAPABILITIES), LIST: _refusal("notSupport")}
    )
    assert await cam.get_ptz_controls("DS-2CD2787G3T-LIZSY") == {
        "pan_tilt": False,
        "zoom": True,
        "presets": False,
    }
    assert asked == [CAPS, LIST]


async def test_a_ptz_dome_pans_tilts_zooms_and_keeps_presets() -> None:
    cam, _ = _camera(
        {
            CAPS: httpx.Response(200, text=LAB_22_CAPABILITIES),
            LIST: httpx.Response(200, text=PRESETS),
        }
    )
    assert await cam.get_ptz_controls("DS-2DE4425IW-DE") == {
        "pan_tilt": True,
        "zoom": True,
        "presets": True,
    }


async def test_an_unknown_model_is_taken_at_its_word() -> None:
    cam, _ = _camera({CAPS: httpx.Response(200, text=LAB_22_CAPABILITIES)})
    controls = await cam.get_ptz_controls(None)
    assert controls is not None and controls["pan_tilt"] is True


async def test_a_camera_without_ptz_offers_none_and_is_asked_once() -> None:
    cam, asked = _camera({CAPS: _refusal("notSupport")})  # lab .21
    assert await cam.get_ptz_controls("DS-2CD2183G0-I") == {
        "pan_tilt": False,
        "zoom": False,
        "presets": False,
    }
    assert asked == [CAPS]


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(401, text="Unauthorized"),
        httpx.Response(500, text="<html>error</html>"),
        httpx.Response(200, text="not xml"),
    ],
)
async def test_an_unreadable_answer_is_not_a_finding(answer: httpx.Response) -> None:
    cam, _ = _camera({CAPS: answer})
    assert await cam.get_ptz_controls("DS-2CD2787G3T-LIZSY") is None


def test_the_reply_reads_ptz_controls_from_the_rows_settings() -> None:
    from datetime import UTC, datetime
    from uuid import uuid4

    from app.modules.cameras.schemas import CameraResponse

    row = {
        "id": uuid4(),
        "name": "lab-cam-new",
        "camera_type": "ip_camera",
        "ip_address": "10.0.0.22",
        "port": 554,
        "has_ptz": False,
        "has_audio": False,
        "status": "online",
        "site_id": uuid4(),
        "created_at": datetime.now(UTC),
    }
    zoom_only = {"pan_tilt": False, "zoom": True, "presets": False}
    read = CameraResponse.model_validate({**row, "settings": {"ptz_controls": zoom_only}})
    assert read.ptz_controls is not None and read.ptz_controls.model_dump() == zoom_only
    assert CameraResponse.model_validate({**row, "settings": {}}).ptz_controls is None
    broken = {"ptz_controls": {"zoom": "sometimes"}}
    assert CameraResponse.model_validate({**row, "settings": broken}).ptz_controls is None
