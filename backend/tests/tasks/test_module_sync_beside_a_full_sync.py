# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The sync of one module and a full device sync do not wait for each other (E1786).

After its own device rows the sync of one module ran the full sync too, inside the
firmware check: it asked for the sync lock with those rows in hand, while a full sync
had the lock and waited for the rows. PostgreSQL ended one of the two, seconds after the
first controllers of a new installation. Real connections; the rows are removed after.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.session import create_test_engine
from app.models.core import Organization, Site
from app.models.devices import Device
from app.models.sync_lock import DeviceSyncLock
from app.modules.firewall.models import GatewayConnection
from app.modules.firewall.module import FirewallModule
from app.modules.registry import module_registry
from app.services import device_sync
from app.tasks import sync as sync_tasks


@pytest.fixture
async def two(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Any]:
    """An organization with two gateways, the one with the higher ID stored first."""
    engine = create_test_engine()
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    org, site, tag = uuid4(), uuid4(), uuid4().hex
    first, second = sorted([uuid4(), uuid4()])
    async with factory() as seed:
        seed.add(Organization(id=org, name="Two syncs", slug=tag))
        await seed.flush()
        seed.add(Site(id=site, organization_id=org, name="Main", slug=tag))
        await seed.flush()
        for number, gateway in enumerate((second, first), start=10):
            seed.add(
                GatewayConnection(
                    id=gateway,
                    org_id=org,
                    site_id=site,
                    name=f"Gateway {number}",
                    vendor="opnsense",
                    host=f"192.0.2.{number}",
                )
            )
            await seed.flush()
        await seed.commit()
    monkeypatch.setattr(sync_tasks, "AsyncSessionLocal", factory)
    monkeypatch.setattr(sync_tasks, "_ensure_modules_loaded", AsyncMock())
    monkeypatch.setattr(module_registry, "_modules", {"firewall": FirewallModule()})
    names = [f"gateway:{first}", f"gateway:{second}"]
    try:
        yield SimpleNamespace(factory=factory, names=names)
    finally:
        async with factory() as clean:
            await clean.execute(delete(Device).where(Device.external_id.in_(names)))
            await clean.execute(delete(GatewayConnection).where(GatewayConnection.org_id == org))
            await clean.execute(delete(Site).where(Site.id == site))
            await clean.execute(delete(Organization).where(Organization.id == org))
            await clean.commit()
        await engine.dispose()


async def test_one_module_is_synced_while_a_full_sync_has_the_lock(two, monkeypatch) -> None:
    written: list[str] = []
    upsert = device_sync._upsert_device

    async def noted(session: AsyncSession, values: dict[str, Any], **more: Any) -> UUID | None:
        written.append(values["external_id"])
        return await upsert(session, values, **more)

    monkeypatch.setattr(device_sync, "_upsert_device", noted)
    now = datetime.now(UTC)
    async with two.factory() as full:
        full.add(
            DeviceSyncLock(
                lock_key="device_sync",
                locked_by="worker-full",
                locked_at=now,
                expires_at=now + timedelta(minutes=5),
            )
        )
        await full.flush()
        async with asyncio.timeout(20):
            done = await sync_tasks._sync_module_incremental("firewall")
        await full.rollback()
    assert done["success"] is True
    # Every sync writes the rows in the order of their IDs.
    assert [name for name in written if name in two.names] == two.names


async def test_a_full_sync_runs_once_not_again_for_the_firmware_check(two, monkeypatch) -> None:
    sync_all = AsyncMock(return_value={"total": 0})
    monkeypatch.setattr(device_sync.DeviceSyncService, "sync_all", sync_all)
    done = await sync_tasks._sync_module_devices()
    assert done["success"] is True
    assert sync_all.await_count == 1
