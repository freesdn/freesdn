# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""S4 for gateways: a gateway's stored secret goes only to the address it was given for.

Verified 2026-12-15 (while fixing the the review of gate 10 piece 10): ``PATCH
/firewall/gateways/{id}`` (``firewall.manage_rules``) kept the stored API key, API
secret or password when the host or port changed, and the next test or poll sent it to
the new address, so whoever may edit a gateway could have its secret sent to a server
they run (the controllers' S4). A move now needs the secret the gateway signs in with
again in the same request (409 otherwise, nothing changes), and any other stored secret
is dropped.

And US-2 for gateways (the same review, High 2): a gateway write or action is sent to
the address stored when it is sent, and a save of how the gateway is reached waits
for the send (refused with 503 while it lasts).
"""

from __future__ import annotations

import asyncio
import contextvars
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

import app.core.runtime_flags as rf
from app.core.config import settings
from app.core.controller_reach import ControllerSaveBusyError, begin_operation, operation_var
from app.core.crypto import decrypt_dict
from app.db.session import create_test_engine
from app.models.core import Controller, Organization, Site
from app.models.staging import AdapterPendingChange
from app.modules.firewall.gateway_service import GatewayService
from app.modules.firewall.models import GatewayConnection

LOGINS = {
    "opnsense": {"api_key": "key-a", "api_secret": "secret-a"},
    "pfsense": {"api_key": "key-a"},
    "mikrotik": {"username": "admin", "password": "secret-a"},
    "openwrt": {"username": "root", "password": "secret-a"},
}
NEW_SECRET = {
    "opnsense": {"api_secret": "secret-b"},
    "pfsense": {"api_key": "key-b"},
    "mikrotik": {"password": "secret-b"},
    "openwrt": {"password": "secret-b"},
}
NEEDED = {
    "opnsense": "api_secret",
    "pfsense": "api_key",
    "mikrotik": "password",
    "openwrt": "password",
}


@pytest_asyncio.fixture
async def org(db_session: AsyncSession) -> Organization:
    row = Organization(name="Gateway move", slug="gateway-move-" + uuid4().hex)
    db_session.add(row)
    await db_session.flush()
    return row


async def _gateway(db: AsyncSession, org_id: Any, vendor: str, **extra: Any) -> GatewayConnection:
    return await GatewayService(db).create_gateway(
        org_id,
        name="gw",
        vendor=vendor,
        host="192.168.77.10",
        port=443,
        sync_enabled=False,
        **{**LOGINS[vendor], **extra},
    )


def _creds(gw: GatewayConnection) -> dict[str, Any]:
    return decrypt_dict(gw.credentials or {})


@pytest.mark.parametrize("vendor", list(LOGINS))
@pytest.mark.parametrize("move", [{"host": "192.168.77.99"}, {"port": 8443}], ids=["host", "port"])
async def test_a_move_without_the_secret_is_refused_and_changes_nothing(
    db_session, org, vendor, move
) -> None:
    gw = await _gateway(db_session, org.id, vendor)
    before = _creds(gw)

    with pytest.raises(HTTPException) as refused:
        await GatewayService(db_session).update_gateway(gw.id, org.id, **move)

    assert refused.value.status_code == 409
    assert NEEDED[vendor] in refused.value.detail
    await db_session.refresh(gw)
    assert (gw.host, gw.port) == ("192.168.77.10", 443) and _creds(gw) == before


@pytest.mark.parametrize("vendor", list(LOGINS))
async def test_a_move_with_its_secret_goes_through(db_session, org, vendor) -> None:
    gw = await _gateway(db_session, org.id, vendor)

    await GatewayService(db_session).update_gateway(
        gw.id, org.id, host="192.168.77.99", **NEW_SECRET[vendor]
    )

    await db_session.refresh(gw)
    assert gw.host == "192.168.77.99"
    creds = _creds(gw)
    for key, value in NEW_SECRET[vendor].items():
        assert creds[key] == value


async def test_an_opnsense_move_keeps_its_api_key() -> None:
    """The API key names the secret, like a username: only the secret must come again."""
    from app.modules.firewall.gateway_credentials import held_to_their_address

    current = {"api_key": "key-a", "api_secret": "secret-a"}
    merged = {"api_key": "key-a", "api_secret": "secret-b"}

    kept = held_to_their_address("opnsense", current, merged, {"api_secret": "secret-b"})

    assert kept == merged


async def test_a_pfsense_move_drops_a_secret_it_does_not_replace() -> None:
    from app.modules.firewall.gateway_credentials import held_to_their_address

    current = {"api_key": "key-a", "api_secret": "legacy"}

    kept = held_to_their_address(
        "pfsense", current, {"api_key": "key-b", "api_secret": "legacy"}, {"api_key": "key-b"}
    )

    assert kept == {"api_key": "key-b", "api_secret": ""}


async def test_a_pfsense_move_may_switch_to_a_local_user(db_session, org) -> None:
    gw = await _gateway(db_session, org.id, "pfsense")

    await GatewayService(db_session).update_gateway(
        gw.id, org.id, host="192.168.77.99", username="admin", password="secret-b"
    )

    await db_session.refresh(gw)
    assert _creds(gw) == {"username": "admin", "password": "secret-b"}


async def test_the_same_address_in_another_spelling_is_no_move(db_session, org) -> None:
    gw = await _gateway(db_session, org.id, "opnsense")

    await GatewayService(db_session).update_gateway(
        gw.id, org.id, name="renamed", host=" 192.168.77.10. ", port=443
    )

    await db_session.refresh(gw)
    assert gw.name == "renamed" and _creds(gw)["api_secret"] == "secret-a"


async def test_a_gateway_without_a_stored_secret_moves_freely(db_session, org) -> None:
    gw = await GatewayService(db_session).create_gateway(
        org.id, name="gw", vendor="opnsense", host="192.168.77.10", sync_enabled=False
    )

    await GatewayService(db_session).update_gateway(gw.id, org.id, host="192.168.77.99")

    await db_session.refresh(gw)
    assert gw.host == "192.168.77.99"


# US-2 for gateways: committed rows and separate connections, as in production.


@pytest.fixture(autouse=True)
def _writable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    monkeypatch.setattr(settings, "DEVICE_WRITE_SLOT_WAIT_SECONDS", 5)


@pytest_asyncio.fixture
async def world() -> AsyncIterator[SimpleNamespace]:
    engine = create_test_engine()
    org_id: Any = None
    try:
        async with AsyncSession(engine, expire_on_commit=False) as seed:
            org = Organization(name="gateway reach", slug=uuid4().hex)
            seed.add(org)
            await seed.flush()
            org_id = org.id
            site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
            seed.add(site)
            await seed.flush()
            gw = await _gateway(seed, org.id, "opnsense", site_id=site.id)
            await seed.commit()
            yield SimpleNamespace(engine=engine, org_id=org.id, gw_id=gw.id)
    finally:
        if org_id is not None:
            async with AsyncSession(engine) as cleanup:
                await cleanup.execute(
                    delete(AdapterPendingChange).where(
                        AdapterPendingChange.organization_id == org_id
                    )
                )
                gws = select(GatewayConnection.id).where(GatewayConnection.org_id == org_id)
                await cleanup.execute(delete(Controller).where(Controller.id.in_(gws)))
                await cleanup.execute(
                    delete(GatewayConnection).where(GatewayConnection.org_id == org_id)
                )
                await cleanup.execute(delete(Site).where(Site.organization_id == org_id))
                await cleanup.execute(delete(Organization).where(Organization.id == org_id))
                await cleanup.commit()
        await engine.dispose()


def _elsewhere(work: Any) -> asyncio.Task[Any]:
    return asyncio.create_task(work, context=contextvars.Context())


async def _move(world: SimpleNamespace, host: str) -> None:
    async with AsyncSession(world.engine, expire_on_commit=False) as s:
        await GatewayService(s).update_gateway(
            world.gw_id, world.org_id, host=host, api_secret="secret-b"
        )
        await s.commit()


@pytest.fixture
def device(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """No real gateway: the adapter is a stand-in; what it was built for is recorded."""
    built: list[str] = []

    @asynccontextmanager
    async def _connected(_self: Any, gw: GatewayConnection) -> AsyncIterator[Any]:
        built.append(gw.host)
        yield SimpleNamespace()

    monkeypatch.setattr(GatewayService, "_connected", _connected)
    return built


async def _write(world: SimpleNamespace, perform: Any) -> Any:
    token = begin_operation()
    try:
        async with AsyncSession(world.engine, expire_on_commit=False) as w:
            result = await GatewayService(w)._gateway_write(
                world.gw_id,
                world.org_id,
                feature="aliases",
                operation="update",
                payload={"name": "a"},
                perform=perform,
            )
            await w.commit()
            return result
    finally:
        operation_var.reset(token)


async def test_a_save_while_a_write_is_sent_to_the_gateway_is_refused(world, device) -> None:
    refused: list[BaseException] = []

    async def _perform(_gw: Any, _adapter: Any) -> dict[str, Any]:
        try:
            await asyncio.wait_for(_elsewhere(_move(world, "192.168.77.99")), 3)
        except ControllerSaveBusyError as exc:
            refused.append(exc)
        return {"success": True}

    await _write(world, _perform)

    assert len(refused) == 1 and refused[0].status_code == 503
    await _move(world, "192.168.77.99")  # after the send it goes ahead


async def _move_site(world: SimpleNamespace, site_id: Any) -> None:
    async with AsyncSession(world.engine, expire_on_commit=False) as s:
        await GatewayService(s).update_gateway(world.gw_id, world.org_id, site_id=site_id)
        await s.commit()


async def test_a_site_move_while_a_write_is_sent_to_the_gateway_is_refused(world, device) -> None:
    """A write was checked against the gateway's site; a move to another site took no
    lock, so it could commit while the write was still being sent (tracked Medium,
    evening round of 2026-12-15)."""
    async with AsyncSession(world.engine, expire_on_commit=False) as s:
        other = Site(name="t", slug=uuid4().hex, organization_id=world.org_id)
        s.add(other)
        await s.commit()
    refused: list[BaseException] = []

    async def _perform(_gw: Any, _adapter: Any) -> dict[str, Any]:
        try:
            await asyncio.wait_for(_elsewhere(_move_site(world, other.id)), 3)
        except ControllerSaveBusyError as exc:
            refused.append(exc)
        return {"success": True}

    await _write(world, _perform)

    assert len(refused) == 1 and refused[0].status_code == 503
    async with AsyncSession(world.engine) as s:
        kept = await s.get(GatewayConnection, world.gw_id)
        assert kept is not None and kept.site_id != other.id
    await _move_site(world, other.id)  # after the send it goes ahead


async def _delete(world: SimpleNamespace) -> None:
    async with AsyncSession(world.engine, expire_on_commit=False) as s:
        await GatewayService(s).delete_gateway(world.gw_id, world.org_id)
        await s.commit()


async def test_a_delete_while_a_write_is_sent_to_the_gateway_is_refused(world, device) -> None:
    """The delete took no lock, so it committed while a write it had already let through
    was still being sent (a paired controller row locked it only when there was one)."""
    refused: list[BaseException] = []

    async def _perform(_gw: Any, _adapter: Any) -> dict[str, Any]:
        try:
            await asyncio.wait_for(_elsewhere(_delete(world)), 3)
        except ControllerSaveBusyError as exc:
            refused.append(exc)
        return {"success": True}

    await _write(world, _perform)

    assert len(refused) == 1 and refused[0].status_code == 503
    async with AsyncSession(world.engine) as s:
        kept = await s.get(GatewayConnection, world.gw_id)
        assert kept is not None and kept.deleted_at is None
    await _delete(world)  # after the send it goes ahead


async def test_a_write_whose_gateway_moved_before_its_turn_is_not_sent(
    world, device, monkeypatch
) -> None:
    """The request read the gateway, then a save moved it before the send. It once went
    to the address read first (US-2), then to the new one under the old box's turn,
    which kept nothing else on the new box out: refused."""
    from app.core import controller_reach

    real = controller_reach.hold_for_write
    moved: list[str] = []

    async def _after_a_move(controller_id: Any, *args: Any, **kwargs: Any) -> Any:
        if controller_id == world.gw_id and not moved:
            await _elsewhere(_move(world, "192.168.77.99"))
            moved.append("192.168.77.99")
        return await real(controller_id, *args, **kwargs)

    monkeypatch.setattr(controller_reach, "hold_for_write", _after_a_move)

    async def _perform(gw: Any, _adapter: Any) -> dict[str, Any]:
        return {"success": True, "host": gw.host}

    with pytest.raises(HTTPException) as refused:
        await _write(world, _perform)

    assert refused.value.status_code == 409
    assert moved == ["192.168.77.99"]
    assert device == [], "neither the old address nor the new one is written"


async def test_a_write_whose_gateway_port_changed_before_its_turn_is_not_sent(
    world, device, monkeypatch
) -> None:
    """the turn key holds the host only, so a port changed on the
    same host while the write waited (another box behind it) passed as no move."""
    from app.core import controller_reach

    real = controller_reach.hold_for_write
    moved: list[int] = []

    async def _port_moved(controller_id: Any, *args: Any, **kwargs: Any) -> Any:
        if controller_id == world.gw_id and not moved:

            async def _save() -> None:
                async with AsyncSession(world.engine, expire_on_commit=False) as s:
                    await GatewayService(s).update_gateway(
                        world.gw_id, world.org_id, port=8443, api_secret="secret-b"
                    )
                    await s.commit()

            await _elsewhere(_save())
            moved.append(8443)
        return await real(controller_id, *args, **kwargs)

    monkeypatch.setattr(controller_reach, "hold_for_write", _port_moved)

    async def _perform(gw: Any, _adapter: Any) -> dict[str, Any]:
        return {"success": True, "port": gw.port}

    with pytest.raises(HTTPException) as refused:
        await _write(world, _perform)

    assert refused.value.status_code == 409
    assert moved == [8443]
    assert device == [], "neither the old port nor the new one is written"
