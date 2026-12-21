# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The ONVIF image write as real cameras take it (both lab cameras, 2026-12-09).

``set_image_settings`` built its request with ``create_type("ImagingSettings20")``.
That is a type of ONVIF's schema namespace, not of the imaging service's, so zeep raised
LookupError before anything was sent: the write never reached any camera and always
answered "Failed to update image settings". The fake imaging service below refuses the
same way zeep does; the request goes as plain data now, with only the levels asked for
(both lab cameras: 50 -> 40 -> 50, read back over ONVIF).
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from app.adapters.apply_context import apply_window
from app.adapters.onvif.adapter import ONVIFAdapter


class _Imaging:
    def __init__(self) -> None:
        self.sent: list[Any] = []

    def create_type(self, name: str) -> SimpleNamespace:
        if name != "SetImagingSettings":
            raise LookupError(
                f"No element {name!r} in namespace http://www.onvif.org/ver20/imaging/wsdl"
            )
        return SimpleNamespace()

    def SetImagingSettings(self, params: Any) -> None:  # noqa: N802 - ONVIF's name
        self.sent.append(params)


def _adapter(imaging: _Imaging) -> ONVIFAdapter:
    adapter = ONVIFAdapter(host="192.0.2.30", username="replay", password="replay", port=80)
    adapter._connected = True
    adapter._cam = SimpleNamespace()
    adapter._imaging_service = imaging
    adapter._profiles = [
        SimpleNamespace(
            token="Profile_1",
            VideoSourceConfiguration=SimpleNamespace(
                token="VideoSourceToken", SourceToken="VideoSource_1"
            ),
        )
    ]
    return adapter


async def test_a_brightness_change_reaches_the_camera() -> None:
    imaging = _Imaging()
    with apply_window():
        result = await _adapter(imaging).set_image_settings({"brightness": 40}, force=True)
    assert result == {"success": True}
    assert imaging.sent == [
        {"VideoSourceToken": "VideoSource_1", "ImagingSettings": {"Brightness": 40.0}}
    ]


async def test_only_the_levels_asked_for_are_sent() -> None:
    imaging = _Imaging()
    with apply_window():
        await _adapter(imaging).set_image_settings(
            {"contrast": 55, "saturation": 120, "sharpness": None, "hue": 3}, force=True
        )
    assert imaging.sent[0]["ImagingSettings"] == {"Contrast": 55.0, "ColorSaturation": 100.0}


@pytest.mark.parametrize("settings", [{}, {"brightness": None}, {"hue": 10}])
async def test_nothing_to_change_sends_nothing(settings: dict[str, Any]) -> None:
    imaging = _Imaging()
    with apply_window():
        result = await _adapter(imaging).set_image_settings(settings, force=True)
    assert result["success"] is False and imaging.sent == []
