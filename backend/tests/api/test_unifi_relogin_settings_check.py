# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A pooled UniFi session does not log in again with settings saved over (US-4).

The pooled-session helper refuses a request whose settings are not the saved ones,
before it takes a session and after any login. A request past those checks whose
session then expired (a 401) logged in again by itself, and after a save made in
between it sent the old account to the old address. The re-login now asks the
database first. These run against committed rows: the check reads in a session of its
own, as it must (the client outlives the request that set it).
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import delete, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

import app.db.session as db_module
from app.adapters.pool import SettingsChangedError, adapter_pool
from app.adapters.unifi.client import UniFiClient
from app.api.v1.endpoints.unifi_deps import shared_unifi_adapter
from app.core.controller_reach import ControllerSaveBusyError
from app.core.crypto import encrypt_credential
from app.db.models import Controller
from app.db.session import create_test_engine
from app.models.core import Organization, Site

HOST = "192.0.2.72"


@pytest_asyncio.fixture
async def world(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[SimpleNamespace]:
    engine = create_test_engine()
    monkeypatch.setattr(
        db_module, "AsyncSessionLocal", async_sessionmaker(engine, expire_on_commit=False)
    )
    monkeypatch.setattr(db_module, "hold_engine", engine)  # the re-login's hold
    ctrl_id = None
    org_id = None
    try:
        async with AsyncSession(engine, expire_on_commit=False) as seed:
            org = Organization(name="relogin check", slug=uuid4().hex)
            seed.add(org)
            await seed.flush()
            site = Site(name="relogin check", slug=uuid4().hex, organization_id=org.id)
            seed.add(site)
            await seed.flush()
            ctrl = Controller(
                name="unifi console",
                site_id=site.id,
                controller_type="unifi",
                host=HOST,
                port=11443,
                config={"username": "admin", "password": encrypt_credential("synthetic")},
            )
            seed.add(ctrl)
            await seed.commit()
            ctrl_id, org_id = ctrl.id, org.id
        yield SimpleNamespace(engine=engine, ctrl_id=ctrl_id)
    finally:
        if ctrl_id is not None:
            await adapter_pool.close_controller_connections(str(ctrl_id))
            async with AsyncSession(engine) as cleanup:
                await cleanup.execute(delete(Controller).where(Controller.id == ctrl_id))
                await cleanup.execute(delete(Site).where(Site.organization_id == org_id))
                await cleanup.execute(delete(Organization).where(Organization.id == org_id))
                await cleanup.commit()
        await engine.dispose()


@pytest.fixture
def logins(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    seen: list[str] = []

    async def _login(self: UniFiClient) -> bool:
        # What a 200 from /api/auth/login leaves behind (_attempt_login).
        seen.append(self.host)
        self.is_unifi_os = True
        self._authenticated = True
        self._auth_generation += 1
        return True

    monkeypatch.setattr(UniFiClient, "_do_login", _login)
    return seen


def _answer(status: int, body: dict) -> httpx.Response:
    return httpx.Response(status, json=body, request=httpx.Request("GET", f"https://{HOST}/x"))


async def _session_then_401(world: SimpleNamespace) -> UniFiClient:
    """The request's shared session, whose next call meets an expired session."""
    async with AsyncSession(world.engine, expire_on_commit=False) as request_session:
        ctrl = await request_session.get(Controller, world.ctrl_id)
        assert ctrl is not None
        adapter = await shared_unifi_adapter(ctrl)
    client: UniFiClient = adapter._api
    client._client.request = AsyncMock(  # type: ignore[method-assign]
        side_effect=[
            _answer(401, {"meta": {"rc": "error"}}),
            _answer(200, {"meta": {"rc": "ok"}, "data": [{"x": 1}]}),
        ]
    )
    return client


async def _commit(world: SimpleNamespace, **values: object) -> None:
    async with AsyncSession(world.engine) as other_request:
        await other_request.execute(
            update(Controller).where(Controller.id == world.ctrl_id).values(**values)
        )
        await other_request.commit()


async def test_a_relogin_after_a_save_sends_nothing(world, logins) -> None:
    client = await _session_then_401(world)
    assert logins == [HOST]
    await _commit(world, host="192.0.2.99")  # another request saves a new address

    with pytest.raises(SettingsChangedError):
        await client.get("/stat/device")
    assert logins == [HOST]  # the old account never went to the old address again


async def test_a_relogin_after_an_account_change_sends_nothing(world, logins) -> None:
    client = await _session_then_401(world)
    await _commit(world, config={"username": "other", "password": encrypt_credential("synthetic")})

    with pytest.raises(SettingsChangedError):
        await client.get("/stat/device")
    assert logins == [HOST]


async def test_a_relogin_for_a_deleted_controller_sends_nothing(world, logins) -> None:
    client = await _session_then_401(world)
    await _commit(world, deleted_at=datetime.now(UTC))

    with pytest.raises(SettingsChangedError):
        await client.get("/stat/device")
    assert logins == [HOST]


async def test_a_relogin_with_the_saved_settings_logs_in_and_reads(world, logins) -> None:
    client = await _session_then_401(world)
    await _commit(world, name="renamed only")  # not a setting the session holds

    assert await client.get("/stat/device") == {"meta": {"rc": "ok"}, "data": [{"x": 1}]}
    assert logins == [HOST, HOST]


async def test_a_save_during_a_relogin_waits_until_it_is_over(
    world, logins, monkeypatch: pytest.MonkeyPatch
) -> None:
    """a save committed between the re-login's check and its login had
    the old account sent to the old address all the same. The controller is held
    from the check to the end of the login: a save made meanwhile is refused (it is
    made again once the login is over), as during a write's send."""
    client = await _session_then_401(world)
    fake_login = UniFiClient._do_login
    saves: list[str] = []

    async def _login_while_another_request_saves(self: UniFiClient) -> bool:
        try:
            async with AsyncSession(world.engine, expire_on_commit=False) as other_request:
                ctrl = await other_request.get(Controller, world.ctrl_id)
                assert ctrl is not None
                ctrl.host = "192.0.2.99"
                await other_request.commit()
            saves.append("saved")
        except ControllerSaveBusyError:
            saves.append("refused")
        return await fake_login(self)

    monkeypatch.setattr(UniFiClient, "_do_login", _login_while_another_request_saves)

    await client.get("/stat/device")

    assert saves == ["refused"]  # the login went out under the settings it checked
    await _commit(world, host="192.0.2.99")  # once it is over, the save is made
