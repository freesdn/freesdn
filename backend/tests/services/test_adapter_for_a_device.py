# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The adapter made for one device works in that device's site and by its own id.

E234: the PoE, access point and switch pages, device adoption and the device actions each
built the adapter by hand, and left out the site a UniFi controller is configured for:
they read and changed the site "default".
E246: an Omada controller with several sites was worked on in its first site only.
E238: the device actions sent FreeSDN's own row id where the controller expects a MAC.
E235: an adoption was verified by a device that its controller called offline.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from app.adapters.base import AdapterResult
from app.adapters.pool import adapter_pool
from app.adapters.unifi import UniFiAdapter
from app.api.v1.endpoints import unifi_deps
from app.core import controller_reach, runtime_flags
from app.models.core import Controller
from app.models.devices import Device
from app.services import adapter_factory, device_live_read
from app.services.device_control import ActionRequest, ActionType, DeviceControlService
from app.services.ztp import AdoptionOrchestrator


def _device(kind: str, config: dict[str, Any], **fields: Any) -> Device:
    ctrl = Controller(
        id=uuid4(),
        name="c",
        controller_type=kind,
        host="192.0.2.1",
        port=443,
        site_id=uuid4(),
        config={"username": "u", "password": "p", **config},
    )
    device = Device(
        id=uuid4(),
        name="d",
        device_type="switch",
        site_id=ctrl.site_id,
        controller_id=ctrl.id,
        mac_address="AA:BB:CC:00:00:01",
        **fields,
    )
    device.controller = ctrl
    return device


async def _page(module: str, device: Device) -> Any:
    from importlib import import_module

    endpoints = import_module(f"app.api.v1.endpoints.{module}")
    return await endpoints._get_adapter_for_device(device)


async def _bulk(_name: str, device: Device) -> Any:
    from app.tasks.bulk_operations import _adapter_for_device

    return _adapter_for_device(device)


async def _adoption(_name: str, device: Device) -> Any:
    orchestrator = AdoptionOrchestrator()
    orchestrator._cached_controller = device.controller  # type: ignore[attr-defined]
    return await orchestrator._get_adapter(device, MagicMock())


async def _action(_name: str, device: Device) -> Any:
    service = DeviceControlService(MagicMock())
    service.get_controller = AsyncMock(return_value=device.controller)  # type: ignore[method-assign]
    return await service.get_adapter_for_device(device)


CALLERS = [
    pytest.param(_page, "poe", id="PoE page"),
    pytest.param(_page, "access_points", id="access point page"),
    pytest.param(_page, "switches", id="switch page"),
    pytest.param(_page, "devices", id="device page"),
    pytest.param(_bulk, "", id="bulk operation"),
    pytest.param(_adoption, "", id="adoption"),
    pytest.param(_action, "", id="device action"),
]


@pytest.fixture(autouse=True)
def _no_turn(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(device_live_read, "take_device_turn", AsyncMock())


@pytest.mark.parametrize(("build", "name"), CALLERS)
async def test_a_unifi_adapter_works_in_the_configured_site(
    monkeypatch: pytest.MonkeyPatch, build: Any, name: str
) -> None:
    """E234: every write went to the site "default"."""
    device = _device("unifi", {"site": "branch"})
    adapter = await build(name, device)
    if build is not _page:
        assert adapter._default_site == "branch"
        return

    # A page takes the console's shared session, once its turn begins (E1535).
    async def logged_in(session: UniFiAdapter) -> None:
        session._connected = True

    monkeypatch.setattr(UniFiAdapter, "connect", logged_in)
    monkeypatch.setattr(UniFiAdapter, "disconnect", AsyncMock())
    monkeypatch.setattr(unifi_deps, "_refuse_older_settings", AsyncMock())
    async with adapter as session:
        assert session._default_site == adapter._default_site == "branch"
    adapter_pool.retire(str(device.controller_id), session)


@pytest.mark.parametrize(("build", "name"), CALLERS)
async def test_an_omada_adapter_works_in_the_devices_site(build: Any, name: str) -> None:
    """E246: a device on the second site was looked for, and its SSIDs and ports were
    read and written, in the first."""
    device = _device("omada", {}, device_metadata={"_omada_site_id": "o2"})
    adapter = await build(name, device)
    assert adapter.get_active_site_id() == "o2"


async def test_a_device_without_a_known_site_leaves_the_choice_to_the_adapter() -> None:
    """E246: a device from before the tag, or a controller-wide call."""
    device = _device("omada", {})
    assert (await _bulk("", device)).get_active_site_id() is None
    built = adapter_factory.build_adapter_for_controller(device.controller)
    assert built.get_active_site_id() is None  # type: ignore[attr-defined]


async def test_a_poe_schedule_works_in_the_devices_site(monkeypatch: pytest.MonkeyPatch) -> None:
    """E234 and E246: the scheduled PoE change was the same hand-made copy."""
    from app.tasks.poe import _apply_schedule_to_device

    class _Built(Exception):
        pass

    seen: list[Any] = []

    def _build(*args: Any) -> Any:
        seen.extend(args)
        raise _Built

    monkeypatch.setattr(adapter_factory, "build_adapter_for_controller", _build)
    device = _device("omada", {}, device_metadata={"_omada_site_id": "o2"})

    with pytest.raises(_Built):
        await _apply_schedule_to_device(
            None, SimpleNamespace(port_numbers=[1]), device, poe_enabled=False
        )

    assert seen == [device.controller, device]


@pytest.mark.parametrize("external_id", [None, f"network:{uuid4()}"])
@pytest.mark.parametrize(
    ("action", "method", "parameters"),
    [
        (ActionType.REBOOT, "reboot_device", {}),
        (ActionType.LOCATE, "locate_device", {"duration": 30}),
        (ActionType.POE_CYCLE, "cycle_poe_port", {"port": 3, "duration": 5}),
    ],
)
async def test_a_device_action_names_the_device_as_its_controller_does(
    monkeypatch: pytest.MonkeyPatch,
    external_id: str | None,
    action: ActionType,
    method: str,
    parameters: dict[str, Any],
) -> None:
    """E238: the controller was asked to reboot, blink or power-cycle an id it does not
    know, so none of the three ever worked."""
    # The read-only switch is not this test's: a locate asks it first.
    monkeypatch.setattr(controller_reach, "hold_switch_for_live_action", AsyncMock())
    monkeypatch.setattr(runtime_flags, "refresh_adapter_read_only", AsyncMock())
    device = _device("omada", {}, external_id=external_id)
    adapter = MagicMock()
    adapter.manifest.id = "omada"
    setattr(adapter, method, AsyncMock(return_value=AdapterResult.ok()))
    service = DeviceControlService(MagicMock())

    async def _audited(*_args: Any, perform: Any, **_kwargs: Any) -> Any:
        return await perform()

    service._audited_device_action = _audited  # type: ignore[method-assign]

    await service._execute_action_with_adapter(
        adapter, device, ActionRequest(device.id, action, parameters)
    )

    assert getattr(adapter, method).await_args.args[0] == "AA:BB:CC:00:00:01"


@pytest.mark.parametrize(
    ("status", "verified"),
    [
        ({"status": "online"}, True),
        ({"status": "offline"}, False),
        ({"status": "unknown"}, False),
        ({"status": "pending"}, False),
        ({}, False),
        (None, False),
        (AdapterResult.ok({"uptime": 5}), True),
        (AdapterResult.fail("no answer"), False),
    ],
)
async def test_an_adoption_is_verified_by_an_online_device(status: Any, verified: bool) -> None:
    """E235: any answer counted, and every adapter answers something."""

    class _Adapter:
        async def __aenter__(self) -> Any:
            return self

        async def __aexit__(self, *_exc: object) -> bool:
            return False

        async def get_device_status(self, _mac: str) -> Any:
            return status

    orchestrator = AdoptionOrchestrator()
    orchestrator._get_adapter = AsyncMock(return_value=_Adapter())  # type: ignore[method-assign]

    answer = await orchestrator._step_verify(_device("omada", {}), None, MagicMock())

    assert answer["success"] is verified
