# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E619: the host of a deleted device can be adopted again.

Deleting a device left its discovered host marked as adopted. The page that lists the hosts to
adopt leaves those out, so the machine was gone from it for good, however often it was seen.
"""

from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints import controllers, devices, discovery
from app.core.dependencies import CurrentUser
from app.models.core import Controller, Organization, Site, User
from app.models.devices import Device, DiscoveredHost
from app.services.discovered_hosts import upsert_batch


@pytest_asyncio.fixture
async def place(db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("app.services.organization.OrganizationService._check_quota", AsyncMock())
    org = Organization(name=f"free-{uuid4()}", slug=f"free-{uuid4().hex[:8]}")
    db_session.add(org)
    await db_session.flush()
    site = Site(organization_id=org.id, name="Lab", slug=f"lab-{uuid4().hex[:6]}")
    name = uuid4().hex[:8]
    user = User(
        email=f"{name}@example.invalid",
        username=name,
        organization_id=org.id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    db_session.add_all([site, user])
    await db_session.flush()
    return site, CurrentUser(user=user, permissions=["*"])


async def _seen(session: AsyncSession, site: Site, last: int = 21) -> None:
    host = {"ip_address": f"192.0.2.{last}", "mac_address": f"02:00:00:00:00:{last}"}
    await upsert_batch(
        session,
        site_id=site.id,
        organization_id=site.organization_id,
        discovered_by_agent_id=None,
        hosts=[host],
    )
    await session.commit()


async def _adopt(session: AsyncSession, place, last: int = 21) -> UUID:
    site, user = place
    request = discovery.AdoptDeviceRequest(
        ip_address=f"192.0.2.{last}",
        mac_address=f"02:00:00:00:00:{last}",
        name=f"cam {last}",
        site_id=site.id,
    )
    await discovery.adopt_device(request, user, session)
    device = await session.scalar(
        select(Device.id).where(
            Device.site_id == site.id, Device.name == f"cam {last}", Device.alive()
        )
    )
    assert device is not None
    return device


async def _to_adopt(session: AsyncSession, place) -> list[str]:
    """What the page of hosts to adopt shows."""
    site, user = place
    hosts = await discovery.list_discovered_hosts(
        session, user, site_id=site.id, show_adopted=False, show_ignored=False, limit=50, offset=0
    )
    return sorted(host["ip_address"] for host in hosts)


async def test_a_deleted_device_can_be_adopted_again(db_session: AsyncSession, place) -> None:
    site, user = place
    await _seen(db_session, site)
    first = await _adopt(db_session, place)
    assert await _to_adopt(db_session, place) == []

    await devices.delete_device(first, user, db_session)
    await db_session.commit()

    assert await _to_adopt(db_session, place) == ["192.0.2.21"]
    second = await _adopt(db_session, place)
    assert second != first
    assert await _to_adopt(db_session, place) == []


async def test_a_device_nobody_ever_saw_leaves_no_host(db_session: AsyncSession, place) -> None:
    """Only the user named that address: there is nothing to adopt."""
    _site, user = place
    device = await _adopt(db_session, place)

    await devices.delete_device(device, user, db_session)
    await db_session.commit()

    assert await _to_adopt(db_session, place) == []


async def test_a_deleted_controller_frees_the_hosts_of_its_own_devices(
    db_session: AsyncSession, place
) -> None:
    site, user = place
    controller = Controller(
        site_id=site.id, name="c", controller_type="omada", host="192.0.2.1", port=443
    )
    db_session.add(controller)
    await db_session.commit()
    for last in (21, 22):
        await _seen(db_session, site, last)
    managed = await db_session.get(Device, await _adopt(db_session, place, 21))
    await _adopt(db_session, place, 22)
    managed.controller_id = controller.id
    await db_session.commit()

    await controllers.delete_controller(controller.id, user, db_session)

    assert await _to_adopt(db_session, place) == ["192.0.2.21"]


async def test_the_hosts_of_a_deleted_site_stay_as_they_are(
    db_session: AsyncSession, place
) -> None:
    site, user = place
    await _seen(db_session, site)
    device = await _adopt(db_session, place)
    site.deleted_at = datetime.now(UTC)
    await db_session.commit()

    await devices.delete_device(device, user, db_session)
    await db_session.commit()

    host = await db_session.scalar(select(DiscoveredHost).where(DiscoveredHost.site_id == site.id))
    await db_session.refresh(host)
    assert (host.is_adopted, host.adopted_device_id) == (True, device)


async def test_a_host_an_earlier_version_left_behind_comes_back_when_it_is_seen(
    db_session: AsyncSession, place
) -> None:
    site, _user = place
    await _seen(db_session, site)
    device = await db_session.get(Device, await _adopt(db_session, place))
    device.deleted_at = datetime.now(UTC)
    await db_session.commit()
    assert await _to_adopt(db_session, place) == []

    await _seen(db_session, site)

    assert await _to_adopt(db_session, place) == ["192.0.2.21"]
