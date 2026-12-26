# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A camera's stored login goes to its own address, and to who holds it (E1317, E1318).

A recorder whose address changed without its password was refused (E168), a camera was not:
its next poll sent the stored login to the new address. And the connection a request had
signed in with was handed to the next one of the same address and user name, whatever its
password, for half a minute.
"""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app.core.crypto import decrypt_credential
from app.models.security_audit import AuditLogRecord
from app.modules.cameras import api
from app.modules.cameras.models import Camera
from app.modules.cameras.schemas import CameraUpdateRequest
from app.modules.cameras.service import CameraLoginWouldMove, CameraService
from tests.security.test_camera_grant_limits_writes import fleet as fleet


@pytest.fixture
async def alone(fleet: Any) -> Camera:
    row = Camera(
        organization_id=fleet.org.id,
        site_id=fleet.nvr.site_id,
        name="door",
        ip_address="192.0.2.30",
        port=554,
        username="viewer",
        password_encrypted="sealed",
        vendor="hikvision",
        device_type="hikvision",
    )
    fleet.db.add(row)
    await fleet.db.commit()
    return row


@pytest.mark.parametrize("change", [{"ip_address": "192.0.2.99"}, {"port": 8554}], ids=str)
async def test_the_stored_login_is_not_sent_to_another_address(
    fleet: Any, alone: Camera, change: dict[str, Any]
) -> None:
    service = CameraService(fleet.db)
    with pytest.raises(CameraLoginWouldMove, match="needs its password again"):
        await service.update_camera(alone.id, change)
    await fleet.db.refresh(alone)
    assert (alone.ip_address, alone.port) == ("192.0.2.30", 554)

    await service.update_camera(alone.id, {**change, "password_encrypted": "new"})
    assert {key: getattr(alone, key) for key in change} == change


@pytest.mark.parametrize(
    "change",
    [
        {"name": "gate"},
        {"ip_address": "192.0.2.30", "port": 554, "name": "gate"},
        {"web_port": 8080},
    ],
    ids=["name", "same address", "another port of the same device"],
)
async def test_other_changes_need_no_password(
    fleet: Any, alone: Camera, change: dict[str, Any]
) -> None:
    await CameraService(fleet.db).update_camera(alone.id, change)
    assert {key: getattr(alone, key) for key in change} == change


async def test_a_camera_without_a_login_of_its_own_moves_freely(fleet: Any, alone: Camera) -> None:
    alone.password_encrypted = None
    await fleet.db.commit()
    await CameraService(fleet.db).update_camera(alone.id, {"ip_address": "192.0.2.99"})
    assert alone.ip_address == "192.0.2.99"


async def test_the_route_answers_with_the_reason(fleet: Any, alone: Camera) -> None:
    with pytest.raises(HTTPException) as refused:
        await api.update_camera(
            alone.id,
            CameraUpdateRequest(ip_address="192.0.2.99"),
            await fleet.user("org_admin"),
            CameraService(fleet.db),
        )
    assert refused.value.status_code == 409
    assert "never sent to a new address" in str(refused.value.detail)


async def test_the_route_takes_the_password_it_asks_for(fleet: Any, alone: Camera) -> None:
    """E1444: the request had no such field, so the same refusal came back."""
    typed = f"typed-{uuid4().hex}"
    user = await fleet.user("org_admin")
    for change, stored in (
        ({"ip_address": "192.0.2.99", "username": "admin", "password": typed}, typed),
        ({"name": "gate", "password": ""}, typed),
    ):
        await api.update_camera(
            alone.id, CameraUpdateRequest(**change), user, CameraService(fleet.db)
        )
        await fleet.db.refresh(alone)
        assert decrypt_credential(alone.password_encrypted) == stored
    assert (alone.ip_address, alone.username, alone.name) == ("192.0.2.99", "admin", "gate")

    written = (await fleet.db.execute(select(AuditLogRecord))).scalars().all()
    assert written
    for entry in written:
        assert typed not in str(entry.changes)
        assert "password_encrypted" not in str(entry.changes)


async def test_a_connection_is_shared_only_with_the_login_it_was_made_with(monkeypatch) -> None:
    from app.adapters.hikvision import adapter as hikvision

    made: list[str] = []

    class _Adapter:
        def __init__(self, *, password: str, **_address: Any) -> None:
            self.password = password

        async def connect(self) -> None:
            made.append(self.password)

    monkeypatch.setattr(hikvision, "HikvisionAdapter", _Adapter)
    monkeypatch.setattr(api, "_hikvision_adapter_cache", api._HikvisionAdapterCache())
    login = f"right-{uuid4().hex}"

    async def ask(password: str) -> str:
        async with api.get_or_create_hikvision_adapter("192.0.2.30", 80, "viewer", password) as got:
            return got.password

    assert [await ask(p) for p in (login, login, "wrong", "", login)] == [
        login,
        login,
        "wrong",
        "",
        login,
    ]
    assert made == [login, "wrong", ""]
    assert login not in repr(api._hikvision_adapter_cache._cache.keys())
