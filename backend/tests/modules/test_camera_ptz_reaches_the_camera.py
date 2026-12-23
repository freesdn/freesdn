# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A PTZ command and a saved preset go to the same device, channel and port.

E162: a preset of a camera on an NVR was saved at the camera's stored address, without its
channel and on port 80. An adapter without a channel takes channel 1, so another camera's
position was stored under that number, and recalling the preset (which did go to the right
channel) moved to an old position or none.
E163: a standalone camera's PTZ commands and presets went to port 80 whatever web port it
has.

What reaches ``get_adapter`` and the adapter call is asserted; no device is contacted.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

import app.adapters as adapters_pkg
import app.core.runtime_flags as runtime_flags
import app.services.device_writes as device_writes
from app.core.device_slot import host_slot_key
from app.modules.cameras import service as camera_service
from app.modules.cameras.models import NVR, Camera
from app.modules.cameras.service import CameraError, PTZService


class _Reached:
    """The device a command arrived at, and what it was asked."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, camera: Any, nvr: Any = None) -> None:
        self.at: dict[str, Any] = {}
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.slots: list[str] = []
        self.closed = 0
        calls = self.calls

        class Adapter:
            async def ptz_control(
                self,
                device_id: str,
                action: str,
                speed: int = 50,
                channel: int | None = None,
                *,
                force: bool = False,
            ) -> Any:
                calls.append(("move", {"channel": channel, "force": force}))
                return SimpleNamespace(success=True, data={}, error=None)

            async def goto_preset(
                self,
                device_id: str,
                preset: int,
                channel: int | None = None,
                *,
                force: bool = False,
            ) -> Any:
                calls.append(("goto", {"preset": preset, "channel": channel, "force": force}))
                return SimpleNamespace(success=True, data={}, error=None)

            async def set_preset(
                self,
                device_id: str,
                preset: int,
                name: str = "",
                channel: int | None = None,
                *,
                force: bool = False,
            ) -> Any:
                calls.append(("save", {"preset": preset, "channel": channel, "force": force}))
                return SimpleNamespace(success=True, data={}, error=None)

            async def disconnect(_adapter) -> None:  # noqa: N805
                self.closed += 1

        async def get_adapter(**kwargs: Any) -> Any:
            self.at.update(kwargs)
            return Adapter()

        async def execute(statement: Any, *_a: Any, **_k: Any) -> Any:
            entity = statement.column_descriptions[0]["entity"]
            row = nvr if entity is NVR else camera
            return MagicMock(scalar_one_or_none=lambda: row)

        async def write(_db: Any, *, perform: Any, slot_key: str, **_kw: Any) -> Any:
            self.slots.append(slot_key)
            return await perform()

        monkeypatch.setattr(runtime_flags, "is_adapter_read_only", lambda: False)
        monkeypatch.setattr(adapters_pkg, "get_adapter", get_adapter)
        monkeypatch.setattr(device_writes, "write_through_staging", write)
        monkeypatch.setattr(
            camera_service, "_checked_camera_address", AsyncMock(side_effect=lambda host: host)
        )
        session: Any = SimpleNamespace(
            execute=execute, commit=AsyncMock(), refresh=AsyncMock()
        )
        self.service = PTZService(session)

    async def save(self, camera: Any, preset: int = 4) -> None:
        await self.service.set_preset(camera.id, preset, "gate")


def _nvr() -> Any:
    return SimpleNamespace(
        id=uuid4(), ip_address="192.0.2.9", port=8080, username="nvr", password_encrypted=None
    )


def _camera(**fields: Any) -> Camera:
    return Camera(
        **{
            "id": uuid4(),
            "organization_id": uuid4(),
            "site_id": uuid4(),
            "name": "gate",
            "nvr_id": None,
            "channel_id": 1,
            "has_ptz": True,
            "device_type": "hikvision",
            "ip_address": "192.0.2.50",
            "port": 554,
            "web_port": None,
            "username": "viewer",
            "password_encrypted": None,
            "settings": {},
            **fields,
        }
    )


async def test_a_preset_is_saved_on_the_channel_it_is_recalled_from(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E162. Fails on the old save: the camera's own address, no port and no channel."""
    nvr = _nvr()
    camera = _camera(nvr_id=nvr.id, channel_id=3)
    device = _Reached(monkeypatch, camera, nvr)

    await device.save(camera)
    saved_at = dict(device.at)
    await device.service.control_ptz(camera.id, "preset", preset=4)

    assert (saved_at["host"], saved_at["port"], saved_at["username"]) == ("192.0.2.9", 8080, "nvr")
    assert device.at == saved_at  # recalled from the same device
    assert device.calls == [
        ("save", {"preset": 4, "channel": 3, "force": True}),
        ("goto", {"preset": 4, "channel": 3, "force": True}),
    ]
    # It waits for the NVR's turn, as a poll of the NVR does, not for the camera's.
    assert device.slots == [host_slot_key("192.0.2.9", fallback="unused")]
    assert device.closed == 2


async def test_a_preset_of_a_camera_without_its_channel_is_not_saved_on_channel_1(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E162. Fails on the old save, which stored it on channel 1, another camera's."""
    nvr = _nvr()
    camera = _camera(nvr_id=nvr.id, channel_id=None)
    device = _Reached(monkeypatch, camera, nvr)

    with pytest.raises(CameraError, match="without a recorded channel"):
        await device.save(camera)
    assert device.calls == [] and device.at == {}


@pytest.mark.parametrize("vendor", ["hikvision", "onvif"])
@pytest.mark.parametrize("command", ["move", "save"])
async def test_a_standalone_camera_is_reached_on_its_web_port(
    monkeypatch: pytest.MonkeyPatch, vendor: str, command: str
) -> None:
    """E163. Fails on the old calls: no port was passed, so the adapter took port 80."""
    camera = _camera(device_type=vendor, web_port=8000)
    device = _Reached(monkeypatch, camera)

    if command == "move":
        await device.service.control_ptz(camera.id, "left")
    else:
        await device.save(camera)

    assert (device.at["host"], device.at["port"]) == ("192.0.2.50", 8000)
    ((called, how),) = device.calls
    assert called == command and how["channel"] is None


async def test_a_camera_with_only_the_rtsp_port_on_record_keeps_the_adapters_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The stored ``port`` is the RTSP port: 554 is no web port to send PTZ to."""
    camera = _camera(device_type="onvif")
    device = _Reached(monkeypatch, camera)

    await device.service.control_ptz(camera.id, "left")

    assert device.at.get("port") != 554
