# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A scan that arrives while the user adopts the host sees the device (real transactions).

The scan waits for the host's row. PostgreSQL then reads that row again, but not the ones
joined to it: the device was missing, so the host counted as one whose device is gone.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import create_test_engine
from app.models.core import Organization, Site
from app.models.devices import Device, DeviceStatus, DiscoveredHost
from app.services.discovered_hosts import upsert_discovered_host


async def test_a_scan_that_waited_for_an_adoption_reaches_the_device() -> None:
    engine = create_test_engine()
    name = "scan-" + uuid4().hex
    org_id = scan = None
    try:
        async with AsyncSession(engine, expire_on_commit=False) as adopting:
            org = Organization(name=name, slug=uuid4().hex)
            adopting.add(org)
            await adopting.flush()
            org_id = org.id
            site = Site(name="Lab", slug=uuid4().hex, organization_id=org_id)
            adopting.add(site)
            await adopting.flush()
            seen = {
                "site_id": site.id,
                "organization_id": org_id,
                "ip_address": "192.0.2.10",
                "mac_address": "02:00:00:00:00:10",
            }
            host = await upsert_discovered_host(adopting, **seen)
            await adopting.commit()

            # The adoption, up to its commit.
            await adopting.refresh(host, with_for_update=True)
            device = Device(
                name="cam",
                site_id=site.id,
                ip_address="192.0.2.10",
                device_type="camera",
                status=DeviceStatus.ADOPTING,
                is_adopted=True,
            )
            adopting.add(device)
            await adopting.flush()
            host.is_adopted, host.adopted_device_id = True, device.id
            host.adopted_at = datetime.now(UTC)
            await adopting.flush()

            async def scanning() -> None:
                async with AsyncSession(engine) as session:
                    await session.execute(
                        text("SELECT set_config('application_name', :name, true)"), {"name": name}
                    )
                    await upsert_discovered_host(session, **seen)
                    await session.commit()

            scan = asyncio.create_task(scanning())
            waits = text(
                "SELECT count(*) FROM pg_stat_activity"
                " WHERE application_name = :name AND wait_event_type = 'Lock'"
            )
            async with asyncio.timeout(10), engine.connect() as observer:
                while not await observer.scalar(waits, {"name": name}):
                    assert not scan.done(), "the scan did not wait for the adoption"
                    await observer.rollback()
                    await asyncio.sleep(0.01)
            await adopting.commit()
            await asyncio.wait_for(scan, 10)

        async with AsyncSession(engine) as after:
            (row,) = (
                await after.scalars(select(DiscoveredHost).where(DiscoveredHost.site_id == site.id))
            ).all()
            assert (row.is_adopted, row.adopted_device_id) == (True, device.id)
            stored = await after.get(Device, device.id)
            assert stored is not None
            assert stored.status == DeviceStatus.ONLINE, "the scan did not reach the device"
    finally:
        if scan is not None and not scan.done():
            scan.cancel()
            await asyncio.gather(scan, return_exceptions=True)
        if org_id is not None:
            async with AsyncSession(engine) as cleanup:
                sites = select(Site.id).where(Site.organization_id == org_id)
                for model in (DiscoveredHost, Device):
                    await cleanup.execute(delete(model).where(model.site_id.in_(sites)))
                await cleanup.execute(delete(Site).where(Site.organization_id == org_id))
                await cleanup.execute(delete(Organization).where(Organization.id == org_id))
                await cleanup.commit()
        await engine.dispose()
