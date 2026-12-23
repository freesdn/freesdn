# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What is saved while a camera, switch or access point is contacted stays (E396).

These writes keep a value in the row's JSON column once the device took it. They wrote
back the whole column as it was read before the device was contacted, so a setting saved
meanwhile, or a sync's result, was gone. Real PostgreSQL, committed rows; the device is a
fake that saves from another session while it is asked.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import delete, event, select, update

from app.api.v1.endpoints import access_points, switches
from app.core.crypto import encrypt_credential
from app.core.dependencies import CurrentUser
from app.db.session import CelerySessionLocal
from app.models.core import User
from app.models.devices import Device
from app.modules.cameras import api as cameras_api
from app.modules.cameras import service as cameras
from app.modules.cameras.models import Camera
from tests.tasks.test_discovery_tenant_device_authority import inventory, seed_device

__all__ = ["inventory"]

MEANWHILE = {"saved_meanwhile": True}


@pytest_asyncio.fixture
async def camera(inventory):
    camera_id = uuid4()
    async with CelerySessionLocal() as db:
        db.add(
            Camera(
                id=camera_id,
                site_id=inventory.site,
                organization_id=inventory.org,
                name="Yard",
                ip_address="192.0.2.30",
                username="viewer",
                password_encrypted=encrypt_credential("test-only"),
                device_type="hikvision",
                has_ptz=True,
                settings={},
            )
        )
        await db.commit()
    yield SimpleNamespace(id=camera_id, org=inventory.org)
    async with CelerySessionLocal() as db:
        await db.execute(delete(Camera).where(Camera.id == camera_id))
        await db.commit()


def _admin(org: Any) -> CurrentUser:
    user = User(id=uuid4(), email="a@example.com", organization_id=org, role="super_admin")
    return CurrentUser(user=user, permissions=["*"])


def _saves_settings(camera: Any, answer: Any) -> Any:
    """A device call during which somebody saves the camera's settings."""

    async def _call(*_a: Any, **_k: Any) -> Any:
        async with CelerySessionLocal() as db:
            await db.execute(
                update(Camera).where(Camera.id == camera.id).values(settings=MEANWHILE)
            )
            await db.commit()
        return answer

    return _call


async def _settings(camera: Any) -> dict[str, Any]:
    async with CelerySessionLocal() as db:
        return await db.scalar(select(Camera.settings).where(Camera.id == camera.id))


async def _save_a_preset(camera: Any, monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr("app.adapters.get_adapter", AsyncMock())
    monkeypatch.setattr(cameras, "_checked_camera_address", AsyncMock(return_value="192.0.2.30"))
    monkeypatch.setattr(
        "app.services.device_writes.write_through_staging",
        _saves_settings(camera, SimpleNamespace(success=True)),
    )
    async with CelerySessionLocal() as db:
        await cameras.PTZService(db).set_preset(camera.id, 1, "Gate", organization_id=camera.org)
    return "ptz_presets"


async def _set_a_threshold(camera: Any, monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(
        cameras.StreamService, "_create_camera_adapter", staticmethod(lambda **_k: AsyncMock())
    )
    monkeypatch.setattr(
        "app.services.device_writes.write_through_staging",
        _saves_settings(camera, SimpleNamespace(success=True)),
    )
    async with CelerySessionLocal() as db:
        await cameras.ThermalService(db).set_threshold_alert(camera.id, 10, 60, camera.org)
    return "thermal_threshold"


async def _set_a_threshold_by_route(camera: Any, monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(
        cameras_api, "_get_adapter_for_camera", AsyncMock(return_value=(AsyncMock(), 1))
    )
    monkeypatch.setattr(
        cameras_api,
        "write_through_staging",
        _saves_settings(camera, SimpleNamespace(success=True)),
    )
    async with CelerySessionLocal() as db:
        await cameras_api.set_thermal_threshold(
            camera.id,
            cameras_api.ThermalThresholdRequest(min_temp=10, max_temp=60, alert_enabled=True),
            current_user=_admin(camera.org),
            service=cameras.CameraService(db),
            session=db,
        )
    return "thermal_threshold"


@contextmanager
def _locks() -> Iterator[list[str]]:
    """How the statements that read a camera or a device lock its row."""
    engine, seen = CelerySessionLocal.kw["bind"].sync_engine, []
    rows = tuple(f"FROM {model.__table__.fullname} " for model in (Camera, Device))

    def _note(_conn: Any, _cursor: Any, statement: str, *_a: Any) -> None:
        lock = statement.rpartition(" FOR ")[2]
        if lock.endswith("UPDATE") and any(row in statement for row in rows):
            seen.append(lock)

    event.listen(engine, "before_cursor_execute", _note)
    try:
        yield seen
    finally:
        event.remove(engine, "before_cursor_execute", _note)


def _open_ai_gate() -> Any:
    gate = AsyncMock()
    gate.check_global_kill_switch = gate.check_org_policy = lambda *_a: None
    return gate


async def _label_a_scene(camera: Any, monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr("app.modules.ai.governance.governance", _open_ai_gate())
    monkeypatch.setenv("AI_VISION_URL", "https://vision.example.net/v1")
    monkeypatch.setattr(cameras.StreamService, "get_snapshot", AsyncMock(return_value=b"jpeg"))
    answer = SimpleNamespace(
        raise_for_status=lambda: None,
        json=lambda: {"choices": [{"message": {"content": "yard, night"}}]},
    )
    monkeypatch.setattr(
        "app.core.security_utils.safe_http_request", _saves_settings(camera, answer)
    )
    async with CelerySessionLocal() as db:
        await cameras.SceneLabelingService(db).analyze_scene(camera.id, camera.org)
    return "scene_labels"


@pytest.mark.parametrize(
    "write", [_save_a_preset, _set_a_threshold, _set_a_threshold_by_route, _label_a_scene]
)
async def test_camera_settings_saved_meanwhile_are_kept(camera, monkeypatch, write) -> None:
    """E396: a preset, a threshold and the scene labels each undid the other settings."""
    with _locks() as locks:
        key = await write(camera, monkeypatch)
    # FOR UPDATE also waits for every insert of a row that refers to this one.
    assert set(locks) == {"NO KEY UPDATE"}
    stored = await _settings(camera)
    assert stored.get("saved_meanwhile") is True
    assert stored.get(key), stored


async def _place_an_access_point(session: Any, device: str, user: Any, call: Any) -> None:
    async def _write(*_a: Any, **_k: Any) -> Any:
        await call()
        return SimpleNamespace(success=True)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(access_points, "_get_adapter_for_device", AsyncMock())
        patch.setattr(access_points, "write_device_config", _write)
        await access_points.update_ap_location(
            device,
            access_points.LocationUpdateIn(latitude=52.0, longitude=13.0),
            session=session,
            _user=user,
        )


async def _refresh_a_switch(session: Any, device: str, user: Any, call: Any) -> None:
    class _Adapter:
        async def __aenter__(self) -> _Adapter:
            return self

        async def __aexit__(self, *_a: Any) -> bool:
            return False

        async def get_switch_detail(self, _mac: str) -> dict[str, Any]:
            await call()
            return {"cpu_usage": 7}

        async def get_clients(self) -> list[Any]:
            return []

        async def get_switch_mac_table(self, _mac: str) -> list[Any]:
            return []

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(switches, "_get_adapter_for_device", AsyncMock(return_value=_Adapter()))
        await switches.refresh_switch(device, session=session, _user=user)
        await session.commit()


@pytest.mark.parametrize(
    ("write", "device_type", "key"),
    [
        (_place_an_access_point, "access_point", "location"),
        (_refresh_a_switch, "switch", "cpu_usage"),
    ],
)
async def test_device_details_synced_meanwhile_are_kept(inventory, write, device_type, key) -> None:
    """E396: placing an access point and refreshing a switch undid what a sync had stored
    in ``device_metadata`` while the controller was asked."""
    f = inventory
    await seed_device(f, f.controller, f.site)

    async def _store(**values: Any) -> None:
        async with CelerySessionLocal() as db:
            await db.execute(update(Device).where(Device.id == f.device).values(**values))
            await db.commit()

    async def _a_sync() -> None:
        await _store(device_metadata=MEANWHILE)

    await _store(device_type=device_type)
    async with CelerySessionLocal() as session:
        with _locks() as locks:
            await write(session, str(f.device), _admin(f.org), _a_sync)
    assert set(locks) == {"NO KEY UPDATE"}
    async with CelerySessionLocal() as db:
        stored = await db.scalar(select(Device.device_metadata).where(Device.id == f.device))
    assert stored.get("saved_meanwhile") is True
    assert key in stored
