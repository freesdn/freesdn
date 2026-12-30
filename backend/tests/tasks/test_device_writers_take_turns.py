# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Three jobs write the same device rows without ending each other (E1788).

The import of a module wrote its rows in the order of its own table, the status pass in
that of the device IDs and the stale sweep in that of the disk. Each keeps what it wrote
until its commit, so two of them could wait for each other, and PostgreSQL ended one:
an import, a status pass or a sweep was lost until its next run. Real connections; the
import stops after its first row until the other job is at a row of its own.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.session import create_test_engine
from app.models.core import Controller, Organization, Site
from app.models.devices import Device
from app.modules.hypervisor.models import ProxmoxNode
from app.modules.hypervisor.module import HypervisorModule
from app.modules.registry import module_registry
from app.services import device_sync
from app.tasks import sync as sync_tasks


@pytest.fixture
async def cluster(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Any]:
    """Two nodes of one Proxmox cluster, imported before. The device of the node with the
    lower ID has the higher ID, and is behind the other one on the disk."""
    engine = create_test_engine()
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    org, site, controller, tag = uuid4(), uuid4(), uuid4(), uuid4().hex
    nodes, devices = sorted([uuid4(), uuid4()]), sorted([uuid4(), uuid4()], reverse=True)
    old = datetime.now(UTC) - timedelta(hours=2)
    async with factory() as seed:
        seed.add(Organization(id=org, name="Three jobs", slug=tag))
        await seed.flush()
        seed.add(Site(id=site, organization_id=org, name="Main", slug=tag))
        await seed.flush()
        seed.add(
            Controller(
                id=controller,
                site_id=site,
                name="Cluster",
                controller_type="proxmox",
                host="192.0.2.8",
                port=8006,
            )
        )
        await seed.flush()
        for number in (1, 0):
            seed.add(
                ProxmoxNode(
                    id=nodes[number],
                    controller_id=controller,
                    site_id=site,
                    node_name=f"pve{number}",
                    status="online",
                    last_seen=old,
                )
            )
            seed.add(
                Device(
                    id=devices[number],
                    site_id=site,
                    controller_id=controller,
                    external_id=f"pve:{nodes[number]}",
                    name=f"pve{number}",
                    device_type="hypervisor",
                    manufacturer="Proxmox",
                    status="online",
                    last_seen=old,
                )
            )
            await seed.flush()
        await seed.commit()
    monkeypatch.setattr(sync_tasks, "AsyncSessionLocal", factory)
    monkeypatch.setattr(sync_tasks, "_ensure_modules_loaded", AsyncMock())
    monkeypatch.setattr(sync_tasks, "publish_device_event", AsyncMock())
    monkeypatch.setattr(HypervisorModule, "pre_device_sync", AsyncMock())
    monkeypatch.setattr(module_registry, "_modules", {"hypervisor": HypervisorModule()})
    try:
        yield SimpleNamespace(factory=factory, devices=devices)
    finally:
        async with factory() as clean:
            await clean.execute(delete(Device).where(Device.id.in_(devices)))
            await clean.execute(delete(ProxmoxNode).where(ProxmoxNode.id.in_(nodes)))
            await clean.execute(delete(Controller).where(Controller.id == controller))
            await clean.execute(delete(Site).where(Site.id == site))
            await clean.execute(delete(Organization).where(Organization.id == org))
            await clean.commit()
        await engine.dispose()


async def _import_beside(
    cluster: Any, monkeypatch: pytest.MonkeyPatch, job: Callable[[], Awaitable[Any]]
) -> tuple[dict[str, Any], Any]:
    """What the import and ``job`` answered. The job starts when the import has written
    its first row; the import goes on when the job waits for a row, or is done."""
    upsert = device_sync._upsert_device
    beside: list[asyncio.Task[Any]] = []

    async def first_then_wait(session: AsyncSession, values: Any, **more: Any) -> UUID | None:
        written = await upsert(session, values, **more)
        if not beside:
            beside.append(asyncio.ensure_future(job()))
            async with cluster.factory() as look:
                waits = text(
                    "SELECT count(*) FROM pg_stat_activity "
                    "WHERE datname = current_database() AND wait_event_type = 'Lock'"
                )
                while not beside[0].done() and not await look.scalar(waits):
                    await asyncio.sleep(0.02)
        return written

    monkeypatch.setattr(device_sync, "_upsert_device", first_then_wait)
    async with asyncio.timeout(30):
        imported = await sync_tasks._sync_module_incremental("hypervisor")
        return imported, (await asyncio.gather(*beside, return_exceptions=True))[0]


async def _statuses(cluster: Any) -> list[str]:
    async with cluster.factory() as session:
        found = await session.execute(
            select(Device.id, Device.status).where(Device.id.in_(cluster.devices))
        )
        by_id = dict(found.tuples().all())
    return [str(by_id[device]) for device in cluster.devices]


async def test_an_import_and_a_status_pass(cluster, monkeypatch) -> None:
    answers = {device: {"status": "online"} for device in cluster.devices}
    imported, saved = await _import_beside(
        cluster, monkeypatch, lambda: sync_tasks._write_device_statuses(answers)
    )
    assert imported["success"] is True, imported
    assert isinstance(saved, list), saved
    assert [row["success"] for row in saved] == [True, True]
    assert await _statuses(cluster) == ["online", "online"]


async def test_an_import_and_the_stale_sweep(cluster, monkeypatch) -> None:
    imported, swept = await _import_beside(
        cluster, monkeypatch, sync_tasks._mark_stale_devices_offline
    )
    assert imported["success"] is True, imported
    assert isinstance(swept, dict) and swept["success"] is True, swept
    # What it left to the import, the import or the next run settles.
    await sync_tasks._mark_stale_devices_offline()
    assert "online" not in await _statuses(cluster)
