# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A gateway's sync interval is saved and shown as it applies (E569).

The scheduled sync keeps a floor of 1800 seconds. An interval of 30 was accepted, saved and
shown while the gateway was synced every 1800.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints.system import router as system_router
from app.core.config import settings
from app.core.dependencies import CurrentUser, get_current_active_user
from app.db import get_session
from app.models.core import Organization, User
from app.modules.firewall.gateway_api import router
from app.modules.firewall.models import GatewayConnection


@pytest.fixture(autouse=True)
def floors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "GATEWAY_SYNC_MIN_INTERVAL_SECONDS", 1800)
    monkeypatch.setattr(settings, "CONTROLLER_SYNC_MIN_INTERVAL_SECONDS", 900)
    monkeypatch.setattr("app.services.device_sync.trigger_device_registry_sync", lambda *_: None)


@pytest.fixture
async def org(db_session: AsyncSession) -> Organization:
    org = Organization(name="Interval", slug="interval-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    return org


def _app(db: AsyncSession, org: Organization, role: str, permissions: list[str]) -> FastAPI:
    app = FastAPI()
    app.include_router(router)
    app.include_router(system_router, prefix="/system")
    user = User(
        id=uuid4(),
        email="interval@example.com",
        hashed_password="x",
        role=role,
        is_active=True,
        organization_id=org.id,
    )
    app.dependency_overrides[get_current_active_user] = lambda: CurrentUser(user, permissions)

    async def session() -> AsyncIterator[AsyncSession]:
        yield db

    app.dependency_overrides[get_session] = session
    return app


def _client(app: FastAPI) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


def _admin(db: AsyncSession, org: Organization) -> AsyncClient:
    return _client(_app(db, org, "org_admin", ["firewall.view", "firewall.manage_rules"]))


async def _create(client: AsyncClient, **fields: Any) -> dict[str, Any]:
    reply = await client.post(
        "/gateways",
        json={
            "name": "gw",
            "vendor": "opnsense",
            "host": "192.168.77.77",
            "api_key": "k",
            "api_secret": "s",
            **fields,
        },
    )
    assert reply.status_code == 201, reply.text
    created: dict[str, Any] = reply.json()
    return created


@pytest.mark.parametrize(
    ("asked", "applies"),
    [({"sync_interval_seconds": 30}, 1800), ({}, 1800), ({"sync_interval_seconds": 7200}, 7200)],
)
async def test_an_interval_is_saved_as_it_applies(
    db_session: AsyncSession, org: Organization, asked: dict[str, int], applies: int
) -> None:
    """E569: raised to the floor, not refused: the page sends the old default of 300."""
    async with _admin(db_session, org) as client:
        created = await _create(client, **asked)

    row = await db_session.get(GatewayConnection, UUID(created["id"]))
    assert row is not None
    assert (row.sync_interval_seconds, created["sync_interval_seconds"]) == (applies, applies)


async def test_an_edit_is_raised_too_and_one_without_an_interval_keeps_it(
    db_session: AsyncSession, org: Organization
) -> None:
    async with _admin(db_session, org) as client:
        created = await _create(client, sync_interval_seconds=7200)
        path = f"/gateways/{created['id']}"

        renamed = await client.patch(path, json={"name": "other"})
        assert renamed.json()["sync_interval_seconds"] == 7200

        shorter = await client.patch(path, json={"sync_interval_seconds": 60})
        assert shorter.json()["sync_interval_seconds"] == 1800

    row = await db_session.get(GatewayConnection, UUID(created["id"]))
    assert row is not None
    assert row.sync_interval_seconds == 1800


async def test_a_gateway_saved_before_is_shown_as_it_is_synced(
    db_session: AsyncSession, org: Organization
) -> None:
    """E569: the row keeps its 300 and stays readable."""
    async with _admin(db_session, org) as client:
        created = await _create(client)
        row = await db_session.get(GatewayConnection, UUID(created["id"]))
        assert row is not None
        row.sync_interval_seconds = 300
        await db_session.flush()

        one = await client.get(f"/gateways/{created['id']}")
        listed = await client.get("/gateways")

    assert one.json()["sync_interval_seconds"] == 1800
    assert [g["sync_interval_seconds"] for g in listed.json()["items"]] == [1800]


@pytest.mark.parametrize("seconds", [29, 86401])
async def test_an_interval_out_of_range_is_still_refused(
    db_session: AsyncSession, org: Organization, seconds: int
) -> None:
    async with _admin(db_session, org) as client:
        reply = await client.patch(f"/gateways/{uuid4()}", json={"sync_interval_seconds": seconds})
    assert reply.status_code == 422


async def test_the_floors_in_force_can_be_read(db_session: AsyncSession, org: Organization) -> None:
    """E569: also by a user who may not read the settings, who can still add a controller."""
    async with _client(_app(db_session, org, "viewer", [])) as client:
        reply = await client.get("/system/sync-intervals")

    assert reply.status_code == 200, reply.text
    assert reply.json() == {"controller_min_seconds": 900, "gateway_min_seconds": 1800}


async def test_the_floors_are_not_for_a_visitor() -> None:
    app = FastAPI()
    app.include_router(system_router, prefix="/system")
    async with _client(app) as client:
        reply = await client.get("/system/sync-intervals")
    assert reply.status_code in (401, 403)


@pytest.mark.parametrize("name", ["firewall", "gateway"])
def test_the_modules_offer_no_interval_of_their_own(name: str) -> None:
    """E585: "sync interval (minutes)" was in both modules' settings, and nothing read it.
    The interval is each gateway's own, with the floor above."""
    from app.modules.firewall.module import FirewallModule
    from app.modules.gateway.module import GatewayModule

    manifest = {"firewall": FirewallModule, "gateway": GatewayModule}[name]().manifest

    assert "sync_interval_minutes" not in str(manifest.settings_schema)
    assert "sync_interval_minutes" not in manifest.default_settings
