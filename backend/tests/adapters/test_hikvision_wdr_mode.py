# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A Hikvision camera's WDR mode: open, close or auto, read and written.

Found on the 27.01 lab cameras (2026-12-09): the DS-2CD2787G3T runs WDR in ``auto``, and
the image read could only say ``wdr_enabled`` true or false, so it showed "unknown".
FreeSDN also had no way to change WDR at all: the image write sent the colour levels
only. The fake camera below answers like ISAPI; no live device is contacted.
"""

from __future__ import annotations

import re
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from pydantic import ValidationError

from app.adapters.hikvision.adapter import HikvisionAdapter, _findtext, _parse_xml
from app.modules.cameras.api import ImageSettingsRequest

NS = 'xmlns="http://www.hikvision.com/ver20/XMLSchema"'
IMAGE_PATH, WDR_PATH = "/ISAPI/Image/channels/1", "/ISAPI/Image/channels/1/WDR"
COLOR_PATH = "/ISAPI/Image/channels/1/color"
COLOR_DOC = (
    f'<Color version="2.0" {NS}><brightnessLevel>50</brightnessLevel>'
    "<contrastLevel>50</contrastLevel><saturationLevel>50</saturationLevel></Color>"
)
OK = (
    f'<ResponseStatus version="2.0" {NS}><statusCode>1</statusCode>'
    "<statusString>OK</statusString></ResponseStatus>"
)
REFUSED = (
    f'<ResponseStatus version="2.0" {NS}><statusCode>6</statusCode>'
    "<statusString>Invalid Content</statusString><subStatusCode>badParameters</subStatusCode>"
    "</ResponseStatus>"
)


def _wdr(inner: str) -> str:
    return f'<?xml version="1.0" encoding="UTF-8"?>\n<WDR version="2.0" {NS}>{inner}</WDR>'


def _image(wdr_inner: str) -> str:
    return (
        f'<ImageChannel version="2.0" {NS}><id>1</id><WDR>{wdr_inner}</WDR>'
        "<Color><brightnessLevel>50</brightnessLevel><contrastLevel>50</contrastLevel>"
        "<saturationLevel>50</saturationLevel></Color></ImageChannel>"
    )


AUTO = "<mode>auto</mode><WDRLevel>50</WDRLevel>"  # the lab DS-2CD2787G3T
CLOSE = "<mode>close</mode><WDRLevel>50</WDRLevel>"  # the lab DS-2CD2183G0-I
ENABLED_ONLY = "<enabled>true</enabled><WDRLevel>50</WDRLevel>"  # older firmware shape


class _Camera:
    def __init__(self, wdr_inner: str, *, refuse: bool = False) -> None:
        self.docs = {
            IMAGE_PATH: _image(wdr_inner),
            WDR_PATH: _wdr(wdr_inner),
            COLOR_PATH: COLOR_DOC,  # both lab cameras serve their Color on its own
        }
        self.refuse = refuse
        self.puts: list[tuple[str, str]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "GET":
            return httpx.Response(200, text=self.docs[path])
        body = request.content.decode()
        self.puts.append((path, body))
        if self.refuse:
            return httpx.Response(200, text=REFUSED)
        if path == WDR_PATH:  # the camera's image document follows its WDR document
            inner = re.search(r"<WDR[^>]*>(.*)</WDR>", body, re.S)
            assert inner is not None
            self.docs[IMAGE_PATH] = _image(inner.group(1))
        self.docs[path] = body
        return httpx.Response(200, text=OK)


def _adapter(camera: _Camera) -> HikvisionAdapter:
    adapter = HikvisionAdapter(host="10.250.20.22", username="admin", password="x", port=80)
    adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(camera.handler))
    adapter._connected = True
    return adapter


def _wdr_text(camera: _Camera, tag: str) -> Any:
    root = _parse_xml(camera.docs[WDR_PATH])
    assert root is not None
    return _findtext(root, tag)


@pytest.mark.parametrize(
    ("inner", "mode", "enabled"),
    [(AUTO, "auto", None), (CLOSE, "close", False), (ENABLED_ONLY, "open", True)],
)
async def test_the_read_says_which_mode(inner: str, mode: str, enabled: bool | None) -> None:
    read = await _adapter(_Camera(inner)).get_image_settings(channel=1)
    assert (read["wdr_mode"], read["wdr_enabled"]) == (mode, enabled)


@patch("app.adapters.hikvision.adapter._is_adapter_read_only", lambda: False)
async def test_setting_auto_changes_only_the_mode() -> None:
    camera = _Camera(CLOSE)
    result = await _adapter(camera).set_image_settings({"wdr_mode": "auto"}, channel=1, force=True)
    assert result["success"] is True
    assert [path for path, _ in camera.puts] == [WDR_PATH]  # no colour levels sent
    assert (_wdr_text(camera, "mode"), _wdr_text(camera, "WDRLevel")) == ("auto", "50")
    assert all("ns0:" not in body for _, body in camera.puts)


@patch("app.adapters.hikvision.adapter._is_adapter_read_only", lambda: False)
async def test_the_captured_settings_put_the_mode_back() -> None:
    camera = _Camera(AUTO)
    adapter = _adapter(camera)
    before = await adapter.get_image_settings(channel=1)
    await adapter.set_image_settings({"wdr_mode": "close"}, channel=1, force=True)
    assert _wdr_text(camera, "mode") == "close"
    await adapter.set_image_settings(before, channel=1, force=True)  # the staged rollback
    assert _wdr_text(camera, "mode") == "auto"
    assert (await adapter.get_image_settings(channel=1))["wdr_mode"] == "auto"


@patch("app.adapters.hikvision.adapter._is_adapter_read_only", lambda: False)
async def test_a_camera_with_only_enabled_gets_on_and_off_but_never_auto() -> None:
    camera = _Camera(ENABLED_ONLY)
    adapter = _adapter(camera)
    assert (await adapter.set_image_settings({"wdr_mode": "close"}, channel=1, force=True))[
        "success"
    ]
    assert _wdr_text(camera, "enabled") == "false"
    camera.puts.clear()
    result = await adapter.set_image_settings({"wdr_mode": "auto"}, channel=1, force=True)
    assert result["success"] is False and "automatic" in result["error"]
    assert camera.puts == []


@patch("app.adapters.hikvision.adapter._is_adapter_read_only", lambda: False)
async def test_a_refusal_sent_with_http_200_fails_the_write() -> None:
    camera = _Camera(CLOSE, refuse=True)
    result = await _adapter(camera).set_image_settings({"wdr_mode": "auto"}, channel=1, force=True)
    assert result["success"] is False


@patch("app.adapters.hikvision.adapter._is_adapter_read_only", lambda: False)
async def test_a_mode_that_is_not_isapi_s_never_reaches_the_camera() -> None:
    camera = _Camera(CLOSE)
    with pytest.raises(ValueError):
        await _adapter(camera).set_image_settings({"wdr_mode": "on"}, channel=1, force=True)
    assert camera.puts == []


def test_the_api_takes_only_the_three_modes() -> None:
    assert ImageSettingsRequest(wdr_mode="auto").wdr_mode == "auto"
    with pytest.raises(ValidationError):
        ImageSettingsRequest(wdr_mode="on")  # type: ignore[arg-type]
