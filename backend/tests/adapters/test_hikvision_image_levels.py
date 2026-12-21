# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A Hikvision image level is written where the camera keeps it, or refused before any write.

Found on the 27.01 lab cameras (2026-12-09): both keep only brightness, contrast and
saturation in their image channel's ``Color``, and sharpness in its own ``Sharpness``
document (``/ISAPI/Image/channels/1/sharpness``). FreeSDN put ``sharpnessLevel`` and
``hueLevel`` in ``Color``; the camera answered 200 and kept its sharpness, so FreeSDN
reported a change that never happened. The fake camera below answers like ISAPI; no live
device is contacted.
"""

from __future__ import annotations

import re
from unittest.mock import patch

import httpx
import pytest

from app.adapters.hikvision.adapter import HikvisionAdapter

NS = 'xmlns="http://www.hikvision.com/ver20/XMLSchema"'
IMAGE, SHARPNESS = "/ISAPI/Image/channels/1", "/ISAPI/Image/channels/1/sharpness"
COLOR = "/ISAPI/Image/channels/1/color"
WDR = "/ISAPI/Image/channels/1/WDR"
OK = (
    f'<ResponseStatus version="2.0" {NS}><statusCode>1</statusCode>'
    "<statusString>OK</statusString></ResponseStatus>"
)
LAB_COLOR = "<brightnessLevel>50</brightnessLevel><contrastLevel>50</contrastLevel>" + (
    "<saturationLevel>50</saturationLevel>"
)
OLD_COLOR = LAB_COLOR + "<hueLevel>50</hueLevel><sharpnessLevel>50</sharpnessLevel>"
DEVICE_ERROR = (
    f'<ResponseStatus version="2.0" {NS}><statusCode>3</statusCode>'
    "<statusString>Device Error</statusString><subStatusCode>deviceError</subStatusCode>"
    "</ResponseStatus>"
)
REFUSED = (
    f'<ResponseStatus version="2.0" {NS}><statusCode>6</statusCode>'
    "<statusString>Invalid Content</statusString><subStatusCode>badParameters</subStatusCode>"
    "</ResponseStatus>"
)


class _Camera:
    """An image channel; ``color`` is what its Color holds, ``sharpness`` whether it has
    the separate Sharpness document (the lab cameras) and ``wdr`` its WDR document."""

    def __init__(
        self,
        color: str = LAB_COLOR,
        *,
        sharpness: bool = True,
        wdr: str = "<mode>close</mode>",
        color_doc: bool = True,
        refuses_partial: bool = False,
        refuses_color: bool = False,
    ) -> None:
        self.color, self.sharpness, self.wdr = color, 50, wdr
        self.has_sharpness = sharpness
        # Both lab cameras serve their Color as a document of its own; the newer one
        # (V5.8.40) answers a partial ImageChannel with 500 deviceError.
        self.color_doc, self.refuses_partial = color_doc, refuses_partial
        self.refuses_color = refuses_color
        self.puts: list[str] = []

    def _set_levels(self, body: str) -> None:
        # A real camera ignores a Color level it does not have; it keeps the rest.
        for tag, value in re.findall(r"<(\w+Level)>(\d+)</\1>", body):
            if f"<{tag}>" in self.color:
                self.color = re.sub(rf"<{tag}>\d+</{tag}>", f"<{tag}>{value}</{tag}>", self.color)

    def _image(self) -> str:
        level = f"<SharpnessLevel>{self.sharpness}</SharpnessLevel>"
        extra = f"<Sharpness>{level}</Sharpness>" if self.has_sharpness else ""
        return (
            f'<ImageChannel version="2.0" {NS}><id>1</id><WDR>{self.wdr}</WDR>'
            f"<Color>{self.color}</Color>{extra}</ImageChannel>"
        )

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "GET":
            docs = {
                IMAGE: self._image(),
                SHARPNESS: f'<Sharpness version="2.0" {NS}><SharpnessLevel>{self.sharpness}'
                "</SharpnessLevel></Sharpness>",
                WDR: f'<WDR version="2.0" {NS}>{self.wdr}</WDR>',
                COLOR: f'<Color version="2.0" {NS}>{self.color}</Color>',
            }
            if (path == SHARPNESS and not self.has_sharpness) or (
                path == COLOR and not self.color_doc
            ):
                return httpx.Response(404)
            return httpx.Response(200, text=docs[path])
        body = request.content.decode()
        self.puts.append(path)
        if path == SHARPNESS:
            level = re.search(r"<SharpnessLevel>(\d+)</SharpnessLevel>", body)
            assert level is not None
            self.sharpness = int(level.group(1))
        elif path == IMAGE:
            if self.refuses_partial:
                return httpx.Response(500, text=DEVICE_ERROR)
            self._set_levels(body)
        elif path == COLOR:
            if self.refuses_color:
                return httpx.Response(200, text=REFUSED)
            assert body.count("Level>") >= 6, "the camera's whole Color document comes back"
            self._set_levels(body)
        elif path == WDR:
            inner = re.search(r"<WDR[^>]*>(.*)</WDR>", body, re.S)
            assert inner is not None
            self.wdr = inner.group(1)
        return httpx.Response(200, text=OK)


def _adapter(camera: _Camera) -> HikvisionAdapter:
    adapter = HikvisionAdapter(host="10.250.20.21", username="admin", password="x", port=80)
    adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(camera.handler))
    adapter._connected = True
    return adapter


writes = patch("app.adapters.hikvision.adapter._is_adapter_read_only", lambda: False)


@writes
async def test_sharpness_lands_in_the_camera_s_sharpness_document() -> None:
    camera = _Camera()
    adapter = _adapter(camera)
    result = await adapter.set_image_settings({"sharpness": 40}, channel=1, force=True)
    assert result["success"] is True
    assert camera.puts == [SHARPNESS]  # nothing sent into Color
    assert camera.sharpness == 40
    assert (await adapter.get_image_settings(channel=1))["sharpness"] == 40


@writes
async def test_colour_and_sharpness_each_go_where_the_camera_keeps_them() -> None:
    camera = _Camera()
    result = await _adapter(camera).set_image_settings(
        {"brightness": 60, "sharpness": 30}, channel=1, force=True
    )
    assert result["success"] is True
    assert camera.puts == [COLOR, SHARPNESS]
    assert "<brightnessLevel>60</brightnessLevel>" in camera.color and camera.sharpness == 30


@writes
async def test_a_camera_that_keeps_sharpness_and_hue_in_color_gets_them_there() -> None:
    camera = _Camera(OLD_COLOR, sharpness=False)
    result = await _adapter(camera).set_image_settings(
        {"sharpness": 20, "hue": 70}, channel=1, force=True
    )
    assert result["success"] is True and camera.puts == [COLOR]
    assert "<sharpnessLevel>20</sharpnessLevel>" in camera.color
    assert "<hueLevel>70</hueLevel>" in camera.color


@writes
@pytest.mark.parametrize(
    "settings",
    [
        {"hue": 50},
        {"brightness": 60, "hue": 50},  # refused whole: brightness is not sent either
        {"hue": 50, "wdr_mode": "auto"},
    ],
)
async def test_a_level_the_camera_does_not_have_is_refused_before_any_write(
    settings: dict[str, object],
) -> None:
    camera = _Camera()
    result = await _adapter(camera).set_image_settings(settings, channel=1, force=True)
    assert result["success"] is False and result["unsupported"] == "hue"
    assert "hue" in result["error"] and camera.puts == []


@writes
async def test_sharpness_on_a_camera_with_neither_place_is_refused() -> None:
    camera = _Camera(sharpness=False)
    result = await _adapter(camera).set_image_settings({"sharpness": 40}, channel=1, force=True)
    assert result["success"] is False and result["unsupported"] == "sharpness"
    assert camera.puts == []


@writes
async def test_wdr_auto_on_an_on_off_camera_sends_no_level_first() -> None:
    camera = _Camera(wdr="<enabled>true</enabled>")
    result = await _adapter(camera).set_image_settings(
        {"brightness": 60, "sharpness": 40, "wdr_mode": "auto"}, channel=1, force=True
    )
    assert result["success"] is False and result["unsupported"] == "wdr_mode"
    assert camera.puts == [] and camera.sharpness == 50


@writes
async def test_the_staged_rollback_puts_sharpness_back_and_skips_hue() -> None:
    camera = _Camera()
    adapter = _adapter(camera)
    before = await adapter.get_image_settings(channel=1)
    assert before["sharpness"] == 50 and before["hue"] is None
    await adapter.set_image_settings({"sharpness": 40, "wdr_mode": "auto"}, channel=1, force=True)
    assert (camera.sharpness, camera.wdr) == (40, "<mode>auto</mode>")
    result = await adapter.set_image_settings(before, channel=1, force=True)  # the rollback
    assert result["success"] is True
    assert (camera.sharpness, camera.wdr) == (50, "<mode>close</mode>")


@writes
async def test_the_newer_camera_takes_levels_in_its_color_document() -> None:
    """The lab DS-2CD2787G3T (V5.8.40) answers a partial ImageChannel with 500
    deviceError: every brightness change through FreeSDN failed, and so did its rollback
    (2026-12-09). Its own Color document, sent back with the new level, is taken."""
    camera = _Camera(refuses_partial=True)
    adapter = _adapter(camera)
    result = await adapter.set_image_settings({"brightness": 40}, channel=1, force=True)
    assert result["success"] is True, result
    assert camera.puts == [COLOR]
    assert (await adapter.get_image_settings(channel=1))["brightness"] == 40


@writes
async def test_a_camera_without_a_color_document_gets_the_partial_image_channel() -> None:
    camera = _Camera(color_doc=False)
    result = await _adapter(camera).set_image_settings({"brightness": 40}, channel=1, force=True)
    assert result["success"] is True and camera.puts == [IMAGE]
    assert "<brightnessLevel>40</brightnessLevel>" in camera.color


@writes
async def test_the_camera_s_refusal_of_its_color_document_is_its_reason() -> None:
    camera = _Camera(refuses_color=True)
    result = await _adapter(camera).set_image_settings({"brightness": 40}, channel=1, force=True)
    assert result["success"] is False and "color" in result["error"]
    assert "<brightnessLevel>50</brightnessLevel>" in camera.color
