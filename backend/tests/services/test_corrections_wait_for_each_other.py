# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Two requests that change a device's address, or delete the device, one after the other
(real transactions). Each of them read what the other one was changing: two devices got one
address, and a device that was being deleted got a new address or a host.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.api.v1.endpoints.devices import delete_device, update_device
from app.api.v1.endpoints.discovery import AdoptDeviceRequest, adopt_device
from app.core.dependencies import CurrentUser
from app.db.session import create_test_engine
from app.models.core import Organization, Site, User
from app.models.devices import Device, DiscoveredHost
from app.schemas.devices import DeviceUpdate

FREE, MAC = "192.0.2.77", "02:00:00:00:00:C1"


class _Lab:
    """A site with a camera and a printer that no scan has found: they have no hosts."""

    def __init__(self, engine: AsyncEngine, user: User, site_id: UUID, ids: list[UUID]) -> None:
        self.engine, self.site_id = engine, site_id
        self.user = CurrentUser(user=user, permissions=["*"])
        self.camera, self.printer = ids

    async def at_once(self, *requests: Callable[[AsyncSession], Awaitable[Any]]) -> list[Any]:
        """The first request has done everything but its save when the second one begins.
        Returns what each of them answers."""
        name = "correction-" + uuid4().hex
        about_to_save, save = asyncio.Event(), asyncio.Event()

        async def first() -> Any:
            async with AsyncSession(self.engine, expire_on_commit=False) as session:
                commit = session.commit

                async def later() -> None:
                    await session.flush()
                    about_to_save.set()
                    await save.wait()
                    await commit()

                session.commit = later  # type: ignore[method-assign]
                answer = await requests[0](session)
                await session.commit()
                return answer

        async def second() -> Any:
            async with AsyncSession(self.engine, expire_on_commit=False) as session:
                named = text("SELECT set_config('application_name', :name, true)")
                await session.execute(named, {"name": name})
                answer = await requests[1](session)
                await session.commit()
                return answer

        waits = text(
            "SELECT count(*) FROM pg_stat_activity"
            " WHERE application_name = :name AND wait_event_type = 'Lock'"
        )
        tasks = [asyncio.create_task(first())]
        try:
            async with asyncio.timeout(20), self.engine.connect() as observer:
                await about_to_save.wait()
                tasks.append(asyncio.create_task(second()))
                while not tasks[1].done() and not await observer.scalar(waits, {"name": name}):
                    await observer.rollback()
                    await asyncio.sleep(0.01)
                save.set()
                return await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    def corrects(self, device_id: UUID) -> Callable[[AsyncSession], Awaitable[Any]]:
        change = DeviceUpdate(ip_address=FREE)
        return lambda session: update_device(device_id, change, self.user, session)

    def deletes(self, device_id: UUID) -> Callable[[AsyncSession], Awaitable[Any]]:
        return lambda session: delete_device(device_id, self.user, session)

    def adopts(self, **more: Any) -> Callable[[AsyncSession], Awaitable[Any]]:
        request = AdoptDeviceRequest(ip_address=FREE, name="New", site_id=self.site_id, **more)
        return lambda session: adopt_device(request, self.user, session)

    async def at_the_address(self) -> list[str]:
        async with AsyncSession(self.engine) as session:
            query = select(Device.name).where(
                Device.site_id == self.site_id, Device.ip_address == FREE, Device.alive()
            )
            return list(await session.scalars(query))

    async def hosts(self) -> list[tuple[str, bool, UUID | None]]:
        async with AsyncSession(self.engine) as session:
            hosts = await session.scalars(
                select(DiscoveredHost).where(
                    DiscoveredHost.site_id == self.site_id, DiscoveredHost.alive()
                )
            )
            return [(host.ip_address, host.is_adopted, host.adopted_device_id) for host in hosts]


@pytest_asyncio.fixture
async def lab(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[_Lab]:
    # Its entries cannot be removed after the test.
    monkeypatch.setattr("app.services.audit.AuditService.log", AsyncMock())
    engine = create_test_engine()
    name = uuid4().hex
    async with AsyncSession(engine, expire_on_commit=False) as session:
        org = Organization(name=name, slug=name)
        session.add(org)
        await session.flush()
        site = Site(name="Lab", slug=name, organization_id=org.id)
        session.add(site)
        await session.flush()
        ids = []
        for n, what in enumerate(("Camera", "Printer")):
            ip = f"192.0.2.1{n}"
            device = Device(name=what, site_id=site.id, ip_address=ip, device_type="other")
            session.add(device)
            await session.flush()
            ids.append(device.id)
        await session.commit()
    try:
        user = User(id=uuid4(), organization_id=org.id, role="org_admin")
        yield _Lab(engine, user, site.id, ids)
    finally:
        async with AsyncSession(engine) as cleanup:
            for model in (DiscoveredHost, Device):
                await cleanup.execute(delete(model).where(model.site_id == site.id))
            await cleanup.execute(delete(Site).where(Site.id == site.id))
            await cleanup.execute(delete(Organization).where(Organization.id == org.id))
            await cleanup.commit()
        await engine.dispose()


def _status(answer: Any) -> int | None:
    if isinstance(answer, HTTPException):
        return answer.status_code
    assert not isinstance(answer, BaseException), repr(answer)
    return None


async def test_two_corrections_do_not_give_two_devices_one_address(lab: _Lab) -> None:
    done, refused = await lab.at_once(lab.corrects(lab.camera), lab.corrects(lab.printer))

    assert (_status(done), _status(refused)) == (None, 409)
    assert "Camera" in refused.detail
    assert await lab.at_the_address() == ["Camera"]


@pytest.mark.parametrize("adoption_first", [True, False])
async def test_an_adoption_and_a_correction_do_not_either(lab: _Lab, adoption_first: bool) -> None:
    requests = [lab.adopts(), lab.corrects(lab.printer)]

    answers = await lab.at_once(*(requests if adoption_first else requests[::-1]))

    assert [_status(answer) for answer in answers] == [None, 409]
    assert await lab.at_the_address() == ["New" if adoption_first else "Printer"]


async def test_a_device_that_is_being_deleted_gets_no_address(lab: _Lab) -> None:
    answers = await lab.at_once(lab.deletes(lab.camera), lab.corrects(lab.camera))

    assert [_status(answer) for answer in answers] == [None, 404]
    assert await lab.hosts() == []


async def test_a_deletion_finds_the_host_that_a_correction_made(lab: _Lab) -> None:
    answers = await lab.at_once(lab.corrects(lab.camera), lab.deletes(lab.camera))

    assert [_status(answer) for answer in answers] == [None, None]
    assert await lab.at_the_address() == []
    assert await lab.hosts() == [], "the host of a device that is gone stayed adopted"


async def test_a_host_does_not_become_a_device_that_is_being_deleted(lab: _Lab) -> None:
    async with AsyncSession(lab.engine) as session:
        org_id = lab.user.organization_id
        found = DiscoveredHost(
            site_id=lab.site_id, organization_id=org_id, ip_address=FREE, mac_address=MAC
        )
        session.add(found)
        await session.commit()

    confirms = lab.adopts(mac_address=MAC, device_id=lab.camera)
    answers = await lab.at_once(lab.deletes(lab.camera), confirms)

    assert [_status(answer) for answer in answers] == [None, 404]
    assert await lab.hosts() == [(FREE, False, None)]
