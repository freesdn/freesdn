# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The network module's sync, statistics and restart say and ask what the others do.

A sync of a site that does not exist was "started" (E1708), the statistics counted four
device types only, so a network of firewalls had 9 devices and none of any type (E1709), and
a restart here asked for no confirmation where ``/devices/{id}/reboot`` does (E1710).

Real PostgreSQL through the ``db_session`` savepoint fixture; requests go through the real
endpoints. Nothing is contacted.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, get_password_hash
from app.db.session import get_session
from app.models.core import Organization, Site, User
from app.models.devices import Device
from app.modules.network import api
from app.tasks import sync as sync_tasks


@pytest.fixture
async def world(db_session: AsyncSession) -> AsyncIterator[Any]:
    orgs = [Organization(id=uuid4(), name=name, slug=uuid4().hex) for name in ("mine", "other")]
    db_session.add_all(orgs)
    await db_session.flush()
    mine, other = (
        Site(id=uuid4(), organization_id=org.id, name="s", slug=uuid4().hex) for org in orgs
    )
    db_session.add_all([mine, other])
    admin = User(
        id=uuid4(),
        email=f"ns-{uuid4().hex[:8]}@example.com",
        username=f"ns-{uuid4().hex[:8]}",
        hashed_password=get_password_hash("Net-Stats-Passw0rd!"),
        role="org_admin",
        is_active=True,
        is_verified=True,
        organization_id=orgs[0].id,
    )
    db_session.add(admin)
    await db_session.commit()

    async def _session() -> AsyncIterator[AsyncSession]:
        yield db_session

    # The application mounts the module's routes when it starts.
    app = FastAPI()
    app.include_router(api.router, prefix="/network")
    app.dependency_overrides[get_session] = _session
    token = create_access_token(str(admin.id), token_version=admin.token_version)

    async def _ask(method: str, path: str) -> Response:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            return await client.request(
                method, f"/network{path}", headers={"Authorization": f"Bearer {token}"}
            )

    yield SimpleNamespace(db=db_session, site=mine, foreign=other, ask=_ask)


async def _devices(world: Any, *kinds: str) -> list[Device]:
    rows = [
        Device(name=f"{kind} {n}", device_type=kind, site_id=world.site.id, status="online")
        for n, kind in enumerate(kinds)
    ]
    world.db.add_all(rows)
    await world.db.commit()
    return rows


async def test_a_sync_of_a_site_that_does_not_exist_is_not_started(
    world: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1708: 202 "started", with nothing to sync."""
    queued = MagicMock(return_value=SimpleNamespace(id="task-1"))
    monkeypatch.setattr(sync_tasks.sync_all_device_statuses, "delay", queued)

    for site_id in (uuid4(), world.foreign.id):
        answer = await world.ask("POST", f"/sync/all?site_id={site_id}")
        assert answer.status_code == 404, answer.text
    queued.assert_not_called()

    started = await world.ask("POST", f"/sync/all?site_id={world.site.id}")
    everywhere = await world.ask("POST", "/sync/all")
    assert (started.status_code, everywhere.status_code) == (202, 202), started.text
    assert [call.kwargs["site_id"] for call in queued.call_args_list] == [
        str(world.site.id),
        None,
    ]


async def test_the_device_statistics_count_every_type(world: Any) -> None:
    """E1709: the types add up to the total."""
    await _devices(world, "firewall", "firewall", "switch", "camera")

    alone = (await world.ask("GET", "/devices/stats/summary")).json()
    summary = (await world.ask("GET", "/stats/summary")).json()["devices"]

    for stats in (alone, summary):
        assert (stats["total_devices"], stats["online_devices"]) == (4, 4)
        assert stats["by_type"] == {
            "switch": 1,
            "router": 0,
            "access_point": 0,
            "gateway": 0,
            "firewall": 2,
            "camera": 1,
        }


async def test_a_restart_asks_for_a_confirmation(
    world: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1710."""
    (device,) = await _devices(world, "switch")
    done = AsyncMock(return_value=SimpleNamespace(success=True, message="Reboot initiated"))
    control = SimpleNamespace(reboot_device=done)
    monkeypatch.setattr(api, "DeviceControlService", lambda _db: control)

    asked = await world.ask("POST", f"/devices/{device.id}/reboot")

    assert asked.status_code == 400, asked.text
    assert "confirm=true" in asked.text
    done.assert_not_awaited()
    sent = await world.ask("POST", f"/devices/{device.id}/reboot?confirm=true")
    assert sent.status_code == 202, sent.text
    done.assert_awaited_once()
