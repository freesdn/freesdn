# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""GET /devices/{id}/firmware and /metrics on real devices (fsdn-lab, 2026-12-10).

The firmware read passed the device's MAC to every adapter, but only Omada's
per-device read takes one: the single-box adapters (OPNsense, pfSense, OpenWrt,
MikroTik) read their own box, so the call was a TypeError answered "Controller
error" (502). An adapter without the read answers with the base adapter's
NOT_SUPPORTED stub, an AdapterResult, which the routes' dict return type made a
500 (the Proxmox nodes). Not supported is a 501.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.base import AdapterResult
from app.api.v1.endpoints import devices as ep

MAC = "AA:BB:CC:00:00:01"


class _Box:
    """A single-box adapter: its firmware read takes no device id."""

    def __init__(self) -> None:
        self.calls: list[tuple[Any, ...]] = []

    async def __aenter__(self) -> _Box:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    async def get_firmware_info(self) -> AdapterResult:
        self.calls.append(())
        return AdapterResult.ok(data={"current_version": "26.7", "latest_version": "26.7.2"})


class _Omada(_Box):
    async def get_firmware_info(self, device_mac: str) -> dict[str, Any]:  # type: ignore[override]
        self.calls.append((device_mac,))
        return {"current_version": "1.2.0", "upgrade_available": False}


class _WithoutReads(_Box):
    async def get_firmware_info(self, *args: Any) -> AdapterResult:  # type: ignore[override]
        return AdapterResult.fail(
            "does not support 'get_firmware_info'", error_code="NOT_SUPPORTED"
        )

    async def get_device_metrics(self, *args: Any) -> AdapterResult:
        return AdapterResult.fail(
            "does not support 'get_device_metrics'", error_code="NOT_SUPPORTED"
        )


def _device(monkeypatch: pytest.MonkeyPatch, controller_type: str, adapter: Any) -> None:
    device = SimpleNamespace(
        controller=SimpleNamespace(controller_type=controller_type),
        mac_address=MAC,
        serial_number=None,
        name="pve1",
    )
    monkeypatch.setattr(ep, "_load_device", AsyncMock(return_value=device))
    monkeypatch.setattr(ep, "_get_adapter_for_device", AsyncMock(return_value=adapter))


async def _firmware() -> dict[str, Any]:
    return await ep.get_device_firmware_info(uuid4(), current_user=None, session=None)


async def test_a_single_box_reads_its_own_firmware(monkeypatch: pytest.MonkeyPatch) -> None:
    for controller_type in ("opnsense", "pfsense", "openwrt", "mikrotik"):
        box = _Box()
        _device(monkeypatch, controller_type, box)
        assert await _firmware() == {"current_version": "26.7", "latest_version": "26.7.2"}
        assert box.calls == [()]


async def test_omada_still_reads_a_device_by_its_mac(monkeypatch: pytest.MonkeyPatch) -> None:
    omada = _Omada()
    _device(monkeypatch, "omada", omada)
    assert await _firmware() == {"current_version": "1.2.0", "upgrade_available": False}
    assert omada.calls == [(MAC,)]


async def test_an_adapter_without_the_read_answers_not_supported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _device(monkeypatch, "proxmox", _WithoutReads())
    with pytest.raises(HTTPException) as exc:
        await _firmware()
    assert exc.value.status_code == 501

    _device(monkeypatch, "opnsense", _WithoutReads())
    with pytest.raises(HTTPException) as exc:
        await ep.get_device_metrics(uuid4(), current_user=None, session=None)
    assert exc.value.status_code == 501


async def test_a_module_device_points_to_its_page() -> None:
    """A gateway's device row has no controller: its live reads are on the gateway page.

    The lab's four gateways answered "Device has no controller" (2026-12-10), which read
    as a broken device.
    """
    gateway = SimpleNamespace(controller=None, external_id=f"gateway:{uuid4()}")
    with pytest.raises(HTTPException) as exc:
        await ep._get_adapter_for_device(gateway)
    assert exc.value.status_code == 400
    assert exc.value.detail.startswith("This device is managed on its gateway page")

    orphan = SimpleNamespace(controller=None, external_id="AA:BB:CC:00:00:02")
    with pytest.raises(HTTPException) as exc:
        await ep._get_adapter_for_device(orphan)
    assert exc.value.detail == "Device has no controller"
