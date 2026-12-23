# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a deep sync locks, and what a lost lock costs it.

Its last step merges the controller's state into the row as it is stored. The lock it took
for that also waited for everybody who inserts a device of the controller, who hold the row
for their foreign key, so the two could wait for each other; and the one that PostgreSQL
ended then lost the whole sync. Real PostgreSQL with committed rows.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import delete, select, text

from app.db.session import CelerySessionLocal
from app.models.core import Controller
from app.models.devices import Device
from app.modules.network.models import Network
from app.services import controller_sync
from tests.tasks.test_discovery_tenant_device_authority import inventory

__all__ = ["inventory"]


class _Adapter:
    async def get_vlans(self):
        return [{"vlanId": 10, "name": "IoT", "id": "net-10"}]

    async def get_controller_status(self):
        return {"cpuUtil": 5}


@pytest_asyncio.fixture
async def world(inventory):
    yield inventory
    async with CelerySessionLocal() as db:
        await db.execute(delete(Network).where(Network.controller_id == inventory.controller))
        await db.commit()


def _device(world) -> Device:
    return Device(
        id=uuid4(),
        controller_id=world.controller,
        site_id=world.site,
        name="New device",
        device_type="switch",
    )


async def _never_waits(db) -> None:
    await db.execute(text("SET LOCAL lock_timeout = '1500ms'"))


@pytest.mark.parametrize("first", ["the sync", "the insert"])
async def test_the_state_is_stored_while_a_device_is_inserted(world, first) -> None:
    async with CelerySessionLocal() as sync, CelerySessionLocal() as other:
        controller = await sync.get(Controller, world.controller)
        await _never_waits(sync)
        await _never_waits(other)

        async def store() -> None:
            await controller_sync._sync_controller_metadata(sync, _Adapter(), controller)

        async def insert() -> None:
            other.add(_device(world))
            await other.flush()

        # Neither has committed when the second begins.
        for step in (store, insert) if first == "the sync" else (insert, store):
            await step()
        await sync.commit()
        await other.commit()
    async with CelerySessionLocal() as db:
        stored = await db.get(Controller, world.controller)
        assert stored.config["runtime_status"] == {"cpu_util": 5}
        made = await db.scalars(select(Device.name).where(Device.controller_id == stored.id))
        assert made.all() == ["New device"]


async def test_a_state_that_cannot_be_stored_costs_only_itself(world, monkeypatch) -> None:
    async def _ended_by_the_database(session, *_args):
        await session.execute(text("SELECT 1 / 0"))

    monkeypatch.setattr(controller_sync, "_sync_controller_metadata", _ended_by_the_database)
    async with CelerySessionLocal() as db:
        controller = await db.get(Controller, world.controller)
        summary = await controller_sync.deep_sync_controller(db, _Adapter(), controller, world.site)
    assert summary["controller_meta"] == {"error": True}
    async with CelerySessionLocal() as db:
        kept = await db.scalars(
            select(Network.name).where(Network.controller_id == world.controller)
        )
        assert kept.all() == ["IoT"]
