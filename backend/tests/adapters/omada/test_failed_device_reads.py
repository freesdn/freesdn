# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A read of a device or of the controller that failed says so (E1446).

Six reads of the Omada adapter answered an error with nothing: the firmware overview was
one of a controller without devices, a device's firmware was unknown, and zero-touch said
"the controller offers no version" when nobody had answered.
"""

from __future__ import annotations

import logging
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.omada.adapter import OmadaAdapter
from app.adapters.omada.exceptions import OmadaConnectionError, OmadaUnsupportedEndpointError
from app.api.v1.endpoints import access_points, controllers
from app.services import controller_sync

MAC = "AA-BB-CC-DD-EE-01"
#: The adapter's read, what it is asked with, and the client's read under it.
READS: dict[str, tuple[tuple[str, ...], str]] = {
    "get_ports": ((MAC,), "get_switch_ports"),
    "get_switch_detail": ((MAC,), "get_switch"),
    "get_gateway_detail": ((MAC,), "get_gateway"),
    "get_firewall_rules": ((), "get_firewall_rules"),
    "get_firmware_info": ((MAC,), "get_firmware_info"),
    "get_controller_status": ((), "get_controller_status"),
    "get_system_info": ((), "get_system_info"),
}


def _omada(**answers: Any) -> OmadaAdapter:
    adapter = OmadaAdapter(host="omada.invalid", username="u", password="p", site_id="site-1")
    adapter._ensure_site_id = AsyncMock(return_value="site-1")  # type: ignore[method-assign]
    adapter._find_device_site = AsyncMock(  # type: ignore[method-assign]
        return_value=("site-1", {"mac": MAC, "type": "ap", "firmwareVersion": "1.0"})
    )
    for read, answer in answers.items():
        side = "side_effect" if isinstance(answer, Exception) else "return_value"
        setattr(adapter._client, read, AsyncMock(**{side: answer}))
    return adapter


@pytest.mark.parametrize("read", READS)
async def test_a_failed_read_raises(read: str) -> None:
    asked, client_read = READS[read]
    adapter = _omada(**{client_read: OmadaConnectionError("no answer")})
    with pytest.raises(OmadaConnectionError):
        await getattr(adapter, read)(*asked)


async def test_the_firmware_overview_of_devices_that_were_not_read_is_no_empty_one() -> None:
    adapter = _omada()
    adapter.discover_devices = AsyncMock(  # type: ignore[method-assign]
        side_effect=OmadaConnectionError("no answer")
    )
    with pytest.raises(OmadaConnectionError):
        await adapter.get_firmware_overview()


async def test_one_device_without_firmware_details_stays_in_the_overview() -> None:
    adapter = _omada(get_firmware_info=OmadaUnsupportedEndpointError("Unsupported request path."))
    adapter.discover_devices = AsyncMock(  # type: ignore[method-assign]
        return_value=[
            SimpleNamespace(
                mac_address=MAC,
                name="ap",
                device_type="access_point",
                model="EAP",
                firmware_version="1.0",
                raw_data={},
            )
        ]
    )
    overview = await adapter.get_firmware_overview()
    assert (overview["total_devices"], overview["up_to_date"]) == (1, 1)


class _Open:
    """The adapter as the routes use it, without a sign-in."""

    def __init__(self, inner: OmadaAdapter) -> None:
        self._inner = inner

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    async def __aenter__(self) -> _Open:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        return None


@pytest.mark.parametrize("route", ["get_controller_health", "get_firmware_overview"])
async def test_the_controllers_routes_say_that_nobody_answered(
    monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    adapter = _omada(get_controller_status=OmadaConnectionError("no answer"))
    adapter.discover_devices = AsyncMock(  # type: ignore[method-assign]
        side_effect=OmadaConnectionError("no answer")
    )

    async def _resolve(*_a: Any, **_k: Any) -> Any:
        return SimpleNamespace(type="omada"), _Open(adapter)

    monkeypatch.setattr(controllers, "_get_controller_and_adapter", _resolve)
    with pytest.raises(HTTPException) as failed:
        await getattr(controllers, route)(
            uuid4(), session=AsyncMock(), current_user=SimpleNamespace()
        )
    assert failed.value.status_code == 502


async def test_an_access_points_firmware_that_is_not_served_is_not_a_fault(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter = _omada(get_firmware_info=OmadaUnsupportedEndpointError("Unsupported request path."))

    async def _ap(*_a: Any, **_k: Any) -> Any:
        return SimpleNamespace(mac_address=MAC)

    async def _adapter(*_a: Any, **_k: Any) -> Any:
        return _Open(adapter)

    monkeypatch.setattr(access_points, "_get_ap", _ap)
    monkeypatch.setattr(access_points, "_get_adapter_for_device", _adapter)
    # The app's own handler answers this 501 (``capability_not_supported``).
    with pytest.raises(OmadaUnsupportedEndpointError):
        await access_points.get_ap_firmware_info(
            str(uuid4()), session=AsyncMock(), _user=SimpleNamespace()
        )


@pytest.mark.parametrize("failed", ["get_controller_status", "get_system_info"])
async def test_one_failed_read_does_not_take_the_others_answer(
    caplog: pytest.LogCaptureFixture, failed: str
) -> None:
    answers: dict[str, Any] = {
        "get_controller_status": {"cpuUtil": 11},
        "get_system_info": {"controllerVer": "6.3.0"},
        failed: OmadaConnectionError("no answer"),
    }
    stored = SimpleNamespace(scalar_one_or_none=lambda: {"mode": "local"})
    session = SimpleNamespace(execute=AsyncMock(return_value=stored), flush=AsyncMock())
    controller = SimpleNamespace(id=uuid4(), config={})
    caplog.set_level(logging.WARNING)

    done = await controller_sync._sync_controller_metadata(session, _omada(**answers), controller)

    assert done["synced"] is True
    runtime = controller.config["runtime_status"]
    assert ("cpu_util" in runtime) is (failed == "get_system_info")
    assert ("version" in runtime) is (failed == "get_controller_status")
    assert controller.config["mode"] == "local"
    assert "not read" in caplog.text
