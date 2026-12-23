# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A scan, the deletion of a controller and the adoption of several hosts lock their hosts in
one order (real transactions).

Each locked them as they came. Two that share two hosts then waited for each other, and the
database ended one: the deletion or the adoption failed, or the scan lost a host.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints.discovery import BulkAdoptRequest, bulk_adopt_devices
from app.core.dependencies import CurrentUser
from app.db.session import create_test_engine
from app.models.core import Organization, Site, User
from app.models.devices import Device, DiscoveredHost
from app.services.discovered_hosts import free_hosts_of, upsert_batch

FIRST, LAST = "192.0.2.20", "192.0.2.10"  # By their ids; by their addresses the other way


async def _scan(session: AsyncSession, site: Site, _devices: list[UUID]) -> None:
    await upsert_batch(
        session,
        site_id=site.id,
        organization_id=site.organization_id,
        discovered_by_agent_id=None,
        hosts=[{"ip_address": LAST}, {"ip_address": FIRST}],
    )


async def _delete(session: AsyncSession, _site: Site, devices: list[UUID]) -> None:
    await free_hosts_of(session, *devices)


async def _adopt(session: AsyncSession, site: Site, _devices: list[UUID]) -> None:
    user = User(id=uuid4(), organization_id=site.organization_id, role="org_admin")
    hosts = [{"ip_address": ip, "name": ip, "site_id": site.id} for ip in (LAST, FIRST)]
    request = BulkAdoptRequest(devices=hosts)
    await bulk_adopt_devices(request, CurrentUser(user=user, permissions=["*"]), session)


@pytest.mark.parametrize("action", [_scan, _delete, _adopt])
async def test_the_host_with_the_lowest_id_is_locked_first(
    action: Callable[[AsyncSession, Site, list[UUID]], Awaitable[None]],
) -> None:
    engine = create_test_engine()
    name = "order-" + uuid4().hex
    first, last = sorted((uuid4(), uuid4()))
    org_id = task = None
    try:
        async with AsyncSession(engine, expire_on_commit=False) as setup:
            org = Organization(name=name, slug=uuid4().hex)
            setup.add(org)
            await setup.flush()
            org_id = org.id
            site = Site(name="Lab", slug=uuid4().hex, organization_id=org_id)
            setup.add(site)
            await setup.flush()
            devices = []
            # The last one is stored first: the table has them the other way round.
            for host_id, ip in ((last, LAST), (first, FIRST)):
                device = Device(name=ip, site_id=site.id, ip_address=ip, device_type="other")
                setup.add(device)
                await setup.flush()
                devices.append(device.id)
                row: dict[str, Any] = {"id": host_id, "ip_address": ip, "site_id": site.id}
                if action is not _adopt:
                    row |= {"is_adopted": True, "adopted_device_id": device.id}
                setup.add(DiscoveredHost(**row, organization_id=org_id))
                await setup.flush()
            await setup.commit()

        async with AsyncSession(engine) as other, AsyncSession(engine) as probe:
            locked = select(DiscoveredHost.id).with_for_update()
            await other.execute(locked.where(DiscoveredHost.id == first))

            async def acting() -> None:
                async with AsyncSession(engine) as session:
                    await session.execute(
                        text("SELECT set_config('application_name', :name, true)"), {"name": name}
                    )
                    await action(session, site, devices)
                    await session.commit()

            task = asyncio.create_task(acting())
            waits = text(
                "SELECT count(*) FROM pg_stat_activity"
                " WHERE application_name = :name AND wait_event_type = 'Lock'"
            )
            async with asyncio.timeout(10), engine.connect() as observer:
                while not await observer.scalar(waits, {"name": name}):
                    assert not task.done(), "it did not wait for the first host"
                    await observer.rollback()
                    await asyncio.sleep(0.01)

            # While it waits for the first host it has not taken the last one.
            free = locked.with_for_update(skip_locked=True).where(DiscoveredHost.id == last)
            assert await probe.scalar(free) == last
            await probe.rollback()
            await other.rollback()
            await asyncio.wait_for(task, 10)
    finally:
        if task is not None and not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        if org_id is not None:
            async with AsyncSession(engine) as cleanup:
                sites = select(Site.id).where(Site.organization_id == org_id)
                for model in (DiscoveredHost, Device):
                    await cleanup.execute(delete(model).where(model.site_id.in_(sites)))
                await cleanup.execute(delete(Site).where(Site.organization_id == org_id))
                await cleanup.execute(delete(Organization).where(Organization.id == org_id))
                await cleanup.commit()
        await engine.dispose()
