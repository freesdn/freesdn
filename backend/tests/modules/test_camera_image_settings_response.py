"""What a real camera's image settings and stored resolution look like in the API.

The image route's response model declared five levels and two ints nothing filled,
so FastAPI dropped the WDR, noise reduction, day/night, exposure and backlight
values; CameraResponse had no resolution although the codec sync stores it. Both
only ever showed in the demo (UI review, 2026-12-08). Behind that, the Hikvision
adapter never read those values (a nested path never matched, so each read as its
default), invented 50 for a missing level, and a one-slider write reset the others.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.hikvision.adapter import HikvisionAdapter
from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS, CurrentUser
from app.models.core import User
from app.modules.cameras import api
from app.modules.cameras.schemas import CameraResponse, ImageSettingsResponse

NS = 'xmlns="http://www.hikvision.com/ver20/XMLSchema"'

# The element names this adapter was written for.
ADAPTER_NAMES = f"""<?xml version="1.0" encoding="UTF-8"?>
<ImageChannel {NS}>
  <id>1</id>
  <WDR><enabled>true</enabled><WDRLevel>70</WDRLevel></WDR>
  <BacklightCompensation>
    <BacklightCompensationMode>center</BacklightCompensationMode></BacklightCompensation>
  <Exposure><ExposureType>manual</ExposureType></Exposure>
  <IrcutFilter><IrcutFilterType>night</IrcutFilterType></IrcutFilter>
  <noiseReduce><noiseReduceMode>general</noiseReduceMode>
    <NormalNoiseReduceLevel>40</NormalNoiseReduceLevel></noiseReduce>
  <Color><brightnessLevel>55</brightnessLevel><contrastLevel>45</contrastLevel>
    <saturationLevel>60</saturationLevel><sharpnessLevel>35</sharpnessLevel>
    <hueLevel>50</hueLevel></Color>
</ImageChannel>
"""

# ISAPI's own names for the same settings.
ISAPI_NAMES = f"""<?xml version="1.0" encoding="UTF-8"?>
<ImageChannel {NS}>
  <id>1</id>
  <WDR><mode>open</mode><WDRLevel>70</WDRLevel></WDR>
  <BLC><enabled>true</enabled><BLCMode>center</BLCMode></BLC>
  <NoiseReduce><mode>general</mode><GeneralMode><generalLevel>40</generalLevel></GeneralMode>
  </NoiseReduce>
  <Exposure><ExposureType>manual</ExposureType></Exposure>
  <Sharpness><SharpnessLevel>35</SharpnessLevel></Sharpness>
  <Color><brightnessLevel>55</brightnessLevel><contrastLevel>45</contrastLevel>
    <saturationLevel>60</saturationLevel><hueLevel>50</hueLevel></Color>
  <IrcutFilter><IrcutFilterType>night</IrcutFilterType></IrcutFilter>
</ImageChannel>
"""

EXPECTED = {
    "brightness": 55,
    "contrast": 45,
    "saturation": 60,
    "sharpness": 35,
    "hue": 50,
    "wdr_enabled": True,
    "wdr_level": 70,
    "wdr_mode": "open",
    "noise_reduce_mode": "general",
    "noise_reduce_level": 40,
    "ir_cut_filter_type": "night",
    "exposure_mode": "manual",
    "backlight_mode": "center",
}


class _Http:
    def __init__(self, status: int, text: str) -> None:
        self.status, self.text = status, text
        self.puts: list[str] = []

    async def get(self, *_a: Any, **_k: Any) -> Any:
        return SimpleNamespace(status_code=self.status, text=self.text)

    async def put(self, _url: str, *, content: str, **_k: Any) -> Any:
        self.puts.append(content)
        return SimpleNamespace(
            status_code=200,
            text=f"<ResponseStatus {NS}><statusCode>1</statusCode>"
            "<statusString>OK</statusString></ResponseStatus>",
        )


def _adapter(status: int = 200, text: str = ADAPTER_NAMES) -> HikvisionAdapter:
    adapter = HikvisionAdapter(host="192.0.2.10", username="viewer", password="x")
    adapter._connected = True
    adapter._client = _Http(status, text)  # type: ignore[assignment]
    return adapter


@pytest.mark.parametrize("xml", [ADAPTER_NAMES, ISAPI_NAMES], ids=["adapter", "isapi"])
async def test_every_image_setting_the_camera_reports_reaches_the_response(xml: str) -> None:
    read = await _adapter(text=xml).get_image_settings(channel=1)
    assert read == EXPECTED
    served = ImageSettingsResponse.model_validate(read).model_dump()
    assert served == EXPECTED, "the response model drops a setting"


async def test_a_setting_the_camera_does_not_report_is_none_not_a_default() -> None:
    only = f"<ImageChannel {NS}><Color><brightnessLevel>55</brightnessLevel></Color></ImageChannel>"
    read = await _adapter(text=only).get_image_settings(channel=1)
    assert read["brightness"] == 55
    assert {k for k, v in read.items() if v is None} == set(EXPECTED) - {"brightness"}
    off = (
        f"<ImageChannel {NS}><BLC><enabled>false</enabled></BLC>"
        "<WDR><mode>close</mode></WDR></ImageChannel>"
    )
    read = await _adapter(text=off).get_image_settings(channel=1)
    assert read["backlight_mode"] == "close" and read["wdr_enabled"] is False


async def test_a_write_changes_only_the_levels_it_names(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.adapters.hikvision.adapter._is_adapter_read_only", lambda: False)
    adapter = _adapter()
    http = adapter._client
    out = await adapter.set_image_settings({"brightness": 70, "hue": None}, channel=1, force=True)
    assert out.get("success") is True
    (sent,) = http.puts  # type: ignore[attr-defined]
    assert "<brightnessLevel>70</brightnessLevel>" in sent
    for other in ("contrastLevel", "saturationLevel", "sharpnessLevel", "hueLevel"):
        assert other not in sent, f"{other} was sent although not asked for"
    # A rollback from a capture with nothing it can write sends nothing.
    out = await adapter.set_image_settings({"hue": None}, channel=1, force=True)
    assert out.get("success") is True and len(http.puts) == 1  # type: ignore[attr-defined]


async def _read_through_the_route(
    monkeypatch: pytest.MonkeyPatch, camera: Any, status: int, text: str
) -> Any:
    org = camera.organization_id

    class _Service:
        async def get_camera(self, *_a: Any, **_k: Any) -> Any:
            return camera

    async def credentials(*_a: Any, **_k: Any) -> tuple[str, int, str, str]:
        return "192.0.2.10", 80, "viewer", "x"

    async def nothing(*_a: Any, **_k: Any) -> None:
        return None

    fake = _adapter(status, text)
    monkeypatch.setattr(fake, "connect", nothing)
    monkeypatch.setattr(fake, "disconnect", nothing)
    monkeypatch.setattr("app.adapters.hikvision.adapter.HikvisionAdapter", lambda **_k: fake)
    monkeypatch.setattr(api, "_resolve_credentials", credentials)
    monkeypatch.setattr(api, "_camera_turn", nothing)
    user = User(
        id=uuid4(),
        email="admin@example.com",
        username="admin",
        organization_id=org,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    principal = CurrentUser(user=user, permissions=list(DEFAULT_ROLE_PERMISSIONS["org_admin"]))
    return await api.get_image_settings(camera.id, principal, _Service(), None)  # type: ignore[arg-type]


def _camera(**kind: Any) -> Any:
    return SimpleNamespace(
        id=uuid4(), organization_id=uuid4(), site_id=uuid4(), channel_id=1, **kind
    )


@pytest.mark.parametrize("status,text", [(403, ""), (200, "not xml")])
async def test_an_unreadable_camera_is_a_502_not_empty_settings(
    monkeypatch: pytest.MonkeyPatch, status: int, text: str
) -> None:
    camera = _camera(device_type="hikvision")
    with pytest.raises(HTTPException) as err:
        await _read_through_the_route(monkeypatch, camera, status, text)
    assert err.value.status_code == 502


async def test_a_camera_added_by_vendor_reaches_its_image_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The add dialog stores ``vendor`` and no ``device_type``: the lab camera added on
    2026-12-09 had ``device_type`` None and ``vendor`` "hikvision", and its image page
    answered 400 "only supported for Hikvision devices" (every other ISAPI route takes
    the vendor too)."""
    camera = _camera(device_type=None, vendor="hikvision")
    got = await _read_through_the_route(monkeypatch, camera, 200, ADAPTER_NAMES)
    assert got["brightness"] == 55


async def test_a_camera_of_another_vendor_is_still_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    camera = _camera(device_type=None, vendor="axis")
    with pytest.raises(HTTPException) as err:
        await _read_through_the_route(monkeypatch, camera, 200, ADAPTER_NAMES)
    assert err.value.status_code == 400


def test_the_camera_response_carries_the_stored_resolution() -> None:
    row = SimpleNamespace(
        id=uuid4(),
        name="gate",
        camera_type="ip",
        ip_address="192.0.2.10",
        port=80,
        has_ptz=False,
        has_audio=False,
        status="online",
        site_id=uuid4(),
        resolution_width=2560,
        resolution_height=1440,
    )
    served = CameraResponse.model_validate(row, from_attributes=True).model_dump()
    assert (served["resolution_width"], served["resolution_height"]) == (2560, 1440)
    unsynced = SimpleNamespace(**{**vars(row), "resolution_width": None, "resolution_height": None})
    served = CameraResponse.model_validate(unsynced, from_attributes=True).model_dump()
    assert served["resolution_width"] is None and served["resolution_height"] is None
