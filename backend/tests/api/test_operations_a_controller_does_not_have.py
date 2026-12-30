# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a controller of this type does not have is answered as "not supported".

The routes that turn an adapter's error into a 502 did it as well for an operation the
adapter does not have, most of them with no reason: a page reads that as "controller
unreachable" (E1702). A controller type FreeSDN does not know was an "unexpected error" in
the connection test and a 502 in the site lookup (E1711).

The endpoint functions are called with the lookups replaced and a real base adapter that
implements nothing; nothing is contacted.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from app.adapters.base import AdapterResult, BaseAdapter
from app.api.v1.endpoints import access_points, controllers, devices
from app.schemas.core import ControllerProbe
from tests.api.test_direct_writes_are_staged import mode, world  # noqa: F401


class _Bare(BaseAdapter):
    """An adapter with none of the operations asked for here."""

    def __init__(self) -> None:
        pass

    async def __aenter__(self) -> _Bare:
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False


_Bare.__abstractmethods__ = frozenset()

Call = Callable[[Any, Any], Awaitable[Any]]
CONTROLLER_CALLS: dict[str, Call] = {
    "captive portal": lambda w, s: controllers.update_captive_portal_config(
        w.ctrl.id, {"enabled": True}, session=s, current_user=w.user
    ),
    "hotspot": lambda w, s: controllers.update_hotspot_config(
        w.ctrl.id, {"enabled": True}, session=s, current_user=w.user
    ),
    "new vouchers": lambda w, s: controllers.create_vouchers(
        w.ctrl.id, controllers.VoucherCreateIn(quantity=1), session=s, current_user=w.user
    ),
    "voucher delete": lambda w, s: controllers.delete_voucher(
        w.ctrl.id, "v-1", session=s, current_user=w.user
    ),
    "backup": lambda w, s: controllers.create_controller_backup(
        w.ctrl.id, session=s, current_user=w.user
    ),
    "firmware check": lambda w, s: controllers.batch_firmware_check(
        w.ctrl.id, session=s, current_user=w.user
    ),
    "batch reboot": lambda w, s: controllers.batch_reboot(
        w.ctrl.id,
        controllers.BatchDevicesIn(device_macs=["aa:bb:cc:00:00:01"]),
        session=s,
        current_user=w.user,
        confirm=True,
    ),
    "batch firmware": lambda w, s: controllers.batch_firmware_upgrade(
        w.ctrl.id,
        controllers.BatchDevicesIn(device_macs=["aa:bb:cc:00:00:01"]),
        session=s,
        current_user=w.user,
        confirm=True,
    ),
}
DEVICE_CALLS: dict[str, Call] = {
    "led": lambda w, s: devices.set_device_led(
        w.device.id, devices.LEDSettingIn(setting=1), current_user=w.user, session=s
    ),
    "forget": lambda w, s: devices.forget_device(
        w.device.id, current_user=w.user, session=s, confirm=True
    ),
    "mesh": lambda w, s: access_points.update_ap_mesh(
        str(w.device.id), access_points.MeshUpdateIn(enabled=True), session=s, _user=w.user
    ),
    "location": lambda w, s: access_points.update_ap_location(
        str(w.device.id),
        access_points.LocationUpdateIn(latitude=1.0, longitude=2.0),
        session=s,
        _user=w.user,
    ),
}


def _use(monkeypatch: pytest.MonkeyPatch, w: Any, adapter: Any) -> None:
    found = AsyncMock(return_value=(w.ctrl, adapter))
    monkeypatch.setattr(controllers, "_get_controller_and_adapter", found)
    monkeypatch.setattr(devices, "_load_device", AsyncMock(return_value=w.device))
    monkeypatch.setattr(access_points, "_get_ap", AsyncMock(return_value=w.device))
    for module in (devices, access_points):
        monkeypatch.setattr(module, "_get_adapter_for_device", AsyncMock(return_value=adapter))
    w.user.has_min_role = lambda _role: True


@pytest.mark.parametrize("name", [*CONTROLLER_CALLS, *DEVICE_CALLS])
async def test_an_operation_the_controller_does_not_have_is_not_supported(
    db_session,
    world,  # noqa: F811
    mode,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    name: str,
) -> None:
    """E1702: a 502, for the most part without a reason."""
    _use(monkeypatch, world, _Bare())

    with pytest.raises(HTTPException) as refused:
        await {**CONTROLLER_CALLS, **DEVICE_CALLS}[name](world, db_session)

    assert refused.value.status_code == 501, refused.value.detail
    assert "support" in str(refused.value.detail)


@pytest.mark.parametrize("name", CONTROLLER_CALLS)
async def test_what_the_controller_refuses_stays_a_502_with_its_reason(
    db_session,
    world,  # noqa: F811
    mode,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    name: str,
) -> None:
    class _Refusing(_Bare):
        def __getattribute__(self, attribute: str) -> Any:
            if attribute.startswith(("update_", "create_", "delete_", "batch_")):
                return AsyncMock(return_value=AdapterResult.fail("the portal is locked"))
            return super().__getattribute__(attribute)

    _use(monkeypatch, world, _Refusing())

    with pytest.raises(HTTPException) as refused:
        await CONTROLLER_CALLS[name](world, db_session)

    assert (refused.value.status_code, refused.value.detail) == (502, "the portal is locked")


async def test_a_controller_type_that_does_not_exist_is_a_wrong_input(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1711: an "unexpected error" in the connection test, a 502 in the site lookup."""
    monkeypatch.setattr(controllers, "assert_can_probe_unsaved", lambda _user: None)
    probe = ControllerProbe(
        host="192.0.2.30", username="u", password="p", controller_type="No-Such-Box"
    )
    user = SimpleNamespace(organization_id=None)

    for call in (
        lambda: controllers.probe_remote_sites(probe, user, AsyncMock()),
        lambda: controllers.test_connection_precreation(probe, user),
    ):
        with pytest.raises(HTTPException) as refused:
            await call()
        assert refused.value.status_code == 422
        assert refused.value.detail == "Unknown controller type: no-such-box"
