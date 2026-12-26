# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An NVR sync keeps what the operator set and what the health poll keeps (R12).

The sync wrote "online" over the recorder whatever its status, and online or offline over
each camera: a recorder or a camera put in maintenance came out of it at the next sync,
and a recording camera read as merely online. The health poll keeps both. The sync also
wrote what it had read before the recorder answered, so a maintenance set meanwhile was
overwritten; its write now reads the rows again, locked, as the health poll does.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

from app.core.crypto import encrypt_credential
from app.modules.cameras.models import NVR, Camera
from app.modules.cameras.service import NVRDiscoveryService


class _Result:
    def __init__(self, value: Any = None, rows: list[Any] | None = None) -> None:
        self.value, self.rows = value, rows or []

    def scalar_one_or_none(self) -> Any:
        return self.value

    def scalars(self) -> Any:
        return SimpleNamespace(all=lambda: list(self.rows))

    def tuples(self) -> Any:
        return self.scalars()


class _Db:
    """The sync's session: the NVR for an NVR read, the cameras for a camera read.
    ``on_lock`` runs when the NVR is read FOR UPDATE: a change committed meanwhile, which
    the locked read (populate_existing) brings into the loaded row."""

    def __init__(
        self, nvr: Any, cameras: list[Any], on_lock: Callable[[], None] | None = None
    ) -> None:
        self.nvr, self.cameras, self.on_lock = nvr, cameras, on_lock
        self.locked: list[str] = []
        self.added: list[Any] = []
        self.committed = False

    async def execute(self, statement: Any) -> _Result:
        entity = statement.column_descriptions[0]["entity"]
        if statement._for_update_arg is not None:
            self.locked.append(entity.__name__)
            if entity is NVR and self.on_lock is not None:
                self.on_lock()
        if entity is NVR:
            return _Result(self.nvr)
        assert entity is Camera
        if len(statement.column_descriptions) > 1:
            return _Result()  # no camera was deleted on a new channel
        return _Result(rows=self.cameras)

    async def flush(self) -> None:
        pass

    def add(self, obj: Any) -> None:
        self.added.append(obj)

    async def commit(self) -> None:
        self.committed = True


def _nvr(status: str) -> Any:
    old = datetime.now(UTC) - timedelta(hours=1)
    return SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        site_id=uuid4(),
        name="nvr-r12",
        ip_address="192.0.2.40",
        port=80,
        username="admin",
        password_encrypted=encrypt_credential("pw"),
        vendor="Hikvision",
        device_type="hikvision",
        status=status,
        last_seen=old,
        last_synced_at=old,
        channel_count=0,
        storage_total_gb=None,
        storage_used_gb=None,
    )


def _camera(channel: int, status: str) -> Any:
    ids = {"id": uuid4(), "organization_id": uuid4(), "site_id": uuid4()}
    return SimpleNamespace(channel_id=channel, name=f"cam-{channel}", status=status, **ids)


async def _sync(monkeypatch: Any, db: _Db, channels: dict[int, bool]) -> None:
    import app.modules.cameras.host_guard as host_guard

    async def discover(*_a: Any, **_k: Any) -> dict[str, Any]:
        return {
            "channels": [
                {"channel_id": ch, "name": f"cam-{ch}", "online": online}
                for ch, online in channels.items()
            ],
            "storage": {},
        }

    monkeypatch.setattr(host_guard, "check_stored_camera_host", lambda host: host)
    service = NVRDiscoveryService(db)  # type: ignore[arg-type]
    service.discover_channels = discover  # type: ignore[method-assign]
    await service.sync_nvr(db.nvr.id)
    assert db.committed


async def test_a_sync_keeps_maintenance_and_recording(monkeypatch) -> None:
    """Fails on the old sync: the recorder went online, cameras 1 and 5 left maintenance
    and camera 2 lost recording."""
    nvr = _nvr("maintenance")
    cameras = [
        _camera(1, "maintenance"),  # reported online
        _camera(2, "recording"),  # reported online
        _camera(3, "offline"),  # reported online
        _camera(4, "online"),  # reported offline
        _camera(5, "maintenance"),  # gone from the recorder
        _camera(6, "online"),  # gone from the recorder
    ]
    db = _Db(nvr, cameras)

    await _sync(monkeypatch, db, {1: True, 2: True, 3: True, 4: False})

    assert nvr.status == "maintenance"
    assert datetime.now(UTC) - nvr.last_seen < timedelta(minutes=1)
    assert [c.status for c in cameras] == [
        "maintenance",
        "recording",
        "online",
        "offline",
        "maintenance",
        "offline",
    ]


async def test_a_sync_still_brings_a_recorder_back_online(monkeypatch) -> None:
    nvr = _nvr("offline")
    db = _Db(nvr, [_camera(1, "error")])

    await _sync(monkeypatch, db, {1: True})

    assert nvr.status == "online"
    assert db.cameras[0].status == "online"


async def test_maintenance_set_while_the_recorder_answered_is_kept(monkeypatch) -> None:
    """Fails on the old sync: it wrote online over the status it had read before the
    recorder answered, and it read nothing again before its write."""
    nvr = _nvr("online")
    camera = _camera(1, "online")

    def operator_sets_maintenance() -> None:
        nvr.status = "maintenance"
        camera.status = "maintenance"

    db = _Db(nvr, [camera], on_lock=operator_sets_maintenance)

    await _sync(monkeypatch, db, {1: True})

    assert db.locked == ["NVR", "Camera"]
    assert nvr.status == "maintenance"
    assert camera.status == "maintenance"
