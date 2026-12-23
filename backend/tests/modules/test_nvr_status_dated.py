# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An NVR whose recorder is not read stays offline; it does not flap (R3).

The stale sweep marks a device offline when it was not seen for 30 minutes, and NVRs are
swept. A recorder's ``last_seen`` is set by a successful health poll; a poll that fails
leaves the recorder's status as it was, and a sync of the NVR did not set it at all. So
an NVR the poll could not read (or one only a sync reads) kept ``online`` in its row, the
sweep marked its device offline and the next module import put online back, every cycle,
each one announced as a status change. The NVR source now dates its status by
``last_seen`` (as B27 did for Proxmox nodes), and a sync sets ``last_seen``.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

from sqlalchemy import select, update

from app.core.crypto import encrypt_credential
from app.models.core import Organization, Site
from app.models.devices import Device
from app.modules.cameras.models import NVR
from app.modules.cameras.module import CamerasModule
from app.modules.cameras.service import NVRDiscoveryService
from app.services.device_sync import DeviceSyncService


def test_the_nvr_source_dates_its_status() -> None:
    [source] = CamerasModule().get_device_sources()
    assert source.model is NVR
    assert source.status_dated_by_last_seen


async def test_a_sync_of_the_nvr_sets_when_it_was_seen(monkeypatch) -> None:
    """Fails on the old sync: last_seen kept the day-old reading."""
    import app.modules.cameras.host_guard as host_guard

    day_ago = datetime.now(UTC) - timedelta(days=1)
    nvr = SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        name="nvr",
        ip_address="192.0.2.30",
        port=80,
        username="admin",
        password_encrypted=encrypt_credential("pw"),
        vendor="Hikvision",
        device_type="hikvision",
        status="online",
        last_seen=day_ago,
        last_synced_at=day_ago,
        channel_count=0,
    )

    class _Result:
        def __init__(self, value: Any) -> None:
            self.value = value

        def scalar_one_or_none(self) -> Any:
            return self.value

        def scalars(self) -> Any:
            return SimpleNamespace(all=lambda: [])

    class _Db:
        committed = False

        async def execute(self, _q: Any) -> _Result:
            return _Result(nvr)

        async def commit(self) -> None:
            _Db.committed = True

    async def discover(*_a: Any, **_k: Any) -> dict[str, Any]:
        return {"channels": [], "storage": {}}

    monkeypatch.setattr(host_guard, "check_stored_camera_host", lambda host: host)
    service = NVRDiscoveryService(_Db())  # type: ignore[arg-type]
    service.discover_channels = discover  # type: ignore[method-assign]

    await service.sync_nvr(nvr.id)

    assert _Db.committed
    assert datetime.now(UTC) - nvr.last_seen < timedelta(minutes=1)
    assert nvr.last_synced_at == nvr.last_seen


# ---------------------------------------------------------------------------
# Database: the import and the stale sweep on an NVR row
# ---------------------------------------------------------------------------


async def _world(db_session: Any) -> Any:
    org = Organization(name="R3", slug="r3-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="R3", slug="r3-" + uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    nvr = NVR(
        organization_id=org.id,
        site_id=site.id,
        name="nvr-r3",
        ip_address="192.0.2.31",
        status="online",
        # A recorder the health poll reads (ISAPI with a stored login): one no task
        # reads is imported as unknown instead (R13).
        username="admin",
        password_encrypted=encrypt_credential("pw"),
        # The health poll has not read it for two hours (it does not answer).
        last_seen=datetime.now(UTC) - timedelta(hours=2),
    )
    db_session.add(nvr)
    await db_session.flush()
    return SimpleNamespace(org=org, site=site, nvr=nvr)


async def _import(db_session: Any, world: Any) -> None:
    [source] = CamerasModule().get_device_sources()
    await DeviceSyncService._sync_source_batch(
        db_session, source, {world.site.id}, world.site.id, {world.site.id: world.org.id}
    )
    await db_session.flush()


async def _status(db_session: Any, world: Any) -> str:
    return (
        await db_session.execute(
            select(Device.status).where(Device.external_id == f"nvr:{world.nvr.id}")
        )
    ).scalar_one()


async def test_an_import_does_not_put_back_online_an_nvr_the_sweep_marked_offline(
    db_session: Any,
) -> None:
    """Fails on the old source: each import put online back."""
    world = await _world(db_session)
    await _import(db_session, world)
    # The stale sweep: not seen for two hours.
    await db_session.execute(
        update(Device).where(Device.external_id == f"nvr:{world.nvr.id}").values(status="offline")
    )

    for _ in range(3):
        await _import(db_session, world)
        assert await _status(db_session, world) == "offline"

    # The recorder answers again: the health poll sets last_seen, the import follows.
    world.nvr.last_seen = datetime.now(UTC)
    await db_session.flush()
    await _import(db_session, world)
    assert await _status(db_session, world) == "online"
