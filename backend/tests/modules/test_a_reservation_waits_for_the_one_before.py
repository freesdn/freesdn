# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E1749: two reservations of one address, sent at the same moment, were both kept.

The check read what is stored, and the other request had not stored its row yet. Two real
transactions, nothing mocked.
"""

from __future__ import annotations

import asyncio
from uuid import uuid4

import pytest
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import create_test_engine
from app.models.core import Organization, Site
from app.modules.gateway.models import CanonicalDHCPReservation, CanonicalVLAN
from app.modules.gateway.services.canonical_service import (
    CanonicalService,
    DHCPReservationConflictError,
)


async def test_the_second_request_waits_and_is_refused() -> None:
    engine = create_test_engine()
    org = Organization(name="Reservations", slug=uuid4().hex)
    second = None
    try:
        async with AsyncSession(engine, expire_on_commit=False) as seed:
            seed.add(org)
            await seed.flush()
            site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
            seed.add(site)
            await seed.flush()
            vlan = CanonicalVLAN(
                organization_id=org.id,
                site_id=site.id,
                vlan_id=40,
                name="iot",
                subnet="192.0.2.0/24",
                gateway_ip="192.0.2.1",
                dhcp_enabled=False,
                purpose="iot",
            )
            seed.add(vlan)
            await seed.commit()

        async def reserve(db: AsyncSession, mac: str) -> None:
            await CanonicalService(db).create_dhcp_reservation(
                org.id, vlan_id=vlan.id, ip_address="192.0.2.9", mac_address=mac
            )

        async with AsyncSession(engine) as one, AsyncSession(engine) as two:
            await reserve(one, "02:00:00:00:00:01")  # not committed yet
            second = asyncio.create_task(reserve(two, "02:00:00:00:00:02"))
            done, _ = await asyncio.wait({second}, timeout=1.5)
            assert not done, "the second request did not wait for the first"
            await one.commit()
            with pytest.raises(DHCPReservationConflictError, match="02:00:00:00:00:01 already"):
                await asyncio.wait_for(second, timeout=20)
            await two.rollback()
        async with AsyncSession(engine) as db:
            kept = select(func.count()).where(CanonicalDHCPReservation.vlan_id == vlan.id)
            assert await db.scalar(kept) == 1
    finally:
        if second is not None and not second.done():
            second.cancel()
            await asyncio.gather(second, return_exceptions=True)
        async with AsyncSession(engine) as db:
            for model in (CanonicalDHCPReservation, CanonicalVLAN, Site):
                await db.execute(delete(model).where(model.organization_id == org.id))
            await db.execute(delete(Organization).where(Organization.id == org.id))
            await db.commit()
        await engine.dispose()
