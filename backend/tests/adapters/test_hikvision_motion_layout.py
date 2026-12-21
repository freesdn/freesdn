# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Motion detection's sensitivity and grid where the lab cameras keep them.

Both 27.01 lab cameras (DS-2CD2183G0-I V5.6.821 and DS-2CD2787G3T V5.8.40, 2026-12-09)
keep ``sensitivityLevel`` inside ``MotionDetectionLayout`` and the grid one level further
down, under ``layout``. FreeSDN looked for both at the top: it read a made-up 50 and no
grid, and a sensitivity write found no element, sent the camera's document back unchanged
and reported the camera's 200 as done (the camera kept 60). The fake camera below answers
like ISAPI; no live device is contacted.
"""

from __future__ import annotations

import re
from unittest.mock import patch

import httpx

from app.adapters.hikvision.adapter import HikvisionAdapter

NS = 'xmlns="http://www.hikvision.com/ver20/XMLSchema"'
MOTION = "/ISAPI/System/Video/inputs/channels/1/motionDetection"
OK = (
    f'<ResponseStatus version="2.0" {NS}><statusCode>1</statusCode>'
    "<statusString>OK</statusString></ResponseStatus>"
)


def _lab_document(level: int = 60, grid: str = "fffffc", *, with_level: bool = True) -> str:
    """The lab cameras' shape (grid cut short)."""
    sensitivity = f"<sensitivityLevel>{level}</sensitivityLevel>" if with_level else ""
    return (
        f'<MotionDetection version="2.0" {NS}><enabled>true</enabled>'
        "<enableHighlight>true</enableHighlight><samplingInterval>2</samplingInterval>"
        "<regionType>grid</regionType><Grid><rowGranularity>15</rowGranularity>"
        "<columnGranularity>22</columnGranularity></Grid>"
        f'<MotionDetectionLayout version="2.0" {NS}>{sensitivity}'
        f"<layout><gridMap>{grid}</gridMap></layout></MotionDetectionLayout>"
        "</MotionDetection>"
    )


class _Camera:
    def __init__(self, document: str) -> None:
        self.document = document
        self.puts: list[str] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        assert request.url.path == MOTION
        if request.method == "GET":
            return httpx.Response(200, text=self.document)
        self.puts.append(request.content.decode())
        self.document = self.puts[-1]
        return httpx.Response(200, text=OK)


def _adapter(camera: _Camera) -> HikvisionAdapter:
    adapter = HikvisionAdapter(host="10.250.20.21", username="admin", password="x", port=80)
    adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(camera.handler))
    adapter._connected = True
    return adapter


writes = patch("app.adapters.hikvision.adapter._is_adapter_read_only", lambda: False)


async def test_the_read_finds_the_level_and_grid_inside_the_layout() -> None:
    got = await _adapter(_Camera(_lab_document())).get_motion_detection(channel=1)
    assert got == {"enabled": True, "sensitivity_level": 60, "grid_map": "fffffc"}


@writes
async def test_a_sensitivity_write_lands_in_the_layout() -> None:
    camera = _Camera(_lab_document())
    adapter = _adapter(camera)
    result = await adapter.set_motion_detection(
        {"enabled": True, "sensitivity_level": 40}, channel=1, force=True
    )
    assert result["success"] is True
    levels = re.findall(r"<sensitivityLevel>(\d+)</sensitivityLevel>", camera.puts[0])
    assert levels == ["40"], "one level, the camera's own"
    assert (await adapter.get_motion_detection(channel=1))["sensitivity_level"] == 40


@writes
async def test_a_grid_write_lands_under_layout() -> None:
    camera = _Camera(_lab_document())
    result = await _adapter(camera).set_motion_detection(
        {"enabled": True, "grid_map": "000003"}, channel=1, force=True
    )
    assert result["success"] is True
    assert "<layout><gridMap>000003</gridMap></layout>" in camera.puts[0].replace(" ", "")


@writes
async def test_a_level_the_camera_does_not_report_is_refused_before_any_write() -> None:
    camera = _Camera(_lab_document(with_level=False))
    result = await _adapter(camera).set_motion_detection(
        {"enabled": True, "sensitivity_level": 40}, channel=1, force=True
    )
    assert result["success"] is False and result["unsupported"] == "sensitivity_level"
    assert camera.puts == []


async def test_a_level_the_camera_does_not_report_reads_as_none() -> None:
    got = await _adapter(_Camera(_lab_document(with_level=False))).get_motion_detection(channel=1)
    assert got["sensitivity_level"] is None and got["grid_map"] == "fffffc"


@writes
async def test_a_save_without_a_level_keeps_the_camera_s_level() -> None:
    """The route's request defaulted the level to 50: a save that did not send it set
    the camera to 50. Left out (or null) it is unchanged now."""
    from app.modules.cameras.schemas import MotionDetectionUpdateRequest

    body = MotionDetectionUpdateRequest(enabled=False)
    assert body.sensitivity_level is None
    camera = _Camera(_lab_document(level=60))
    adapter = _adapter(camera)
    result = await adapter.set_motion_detection(body.model_dump(), channel=1, force=True)
    assert result["success"] is True
    got = await adapter.get_motion_detection(channel=1)
    assert (got["enabled"], got["sensitivity_level"]) == (False, 60)
