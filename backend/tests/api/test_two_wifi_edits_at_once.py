# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1064, review: two edits of one WiFi network at the same moment.

What the controller has not taken yet is noted in the record for the next save. Both edits
read the note before either wrote it, so the later one wrote its own over the other's, and
that edit never reached the controller. Real connections and committed rows; they are
removed after.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.v1.endpoints import network
from app.core.dependencies import CurrentUser
from app.db.session import create_test_engine
from app.models.core import Organization, Site, User
from app.modules.network.models import WifiNetwork


@pytest.fixture
async def saved() -> AsyncIterator[Any]:
    engine = create_test_engine()
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    org, site, wifi, tag = uuid4(), uuid4(), uuid4(), uuid4().hex
    async with factory() as seed:
        seed.add(Organization(id=org, name="WiFi race", slug=tag))
        await seed.flush()
        seed.add(Site(id=site, organization_id=org, name="Branch", slug=tag))
        await seed.flush()
        seed.add(WifiNetwork(id=wifi, site_id=site, ssid="net", security="open", wifi_metadata={}))
        await seed.commit()
    try:
        yield SimpleNamespace(factory=factory, org=org, wifi=wifi)
    finally:
        async with factory() as clean:
            await clean.execute(delete(WifiNetwork).where(WifiNetwork.id == wifi))
            await clean.execute(delete(Site).where(Site.id == site))
            await clean.execute(delete(Organization).where(Organization.id == org))
            await clean.commit()
        await engine.dispose()


async def test_two_edits_at_once_are_both_noted_as_unsent(
    saved: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    account = User(id=uuid4(), organization_id=saved.org, role="org_admin", is_active=True)
    user = CurrentUser(user=account, permissions=["*"], scoped=False)

    async def save(**fields: Any) -> None:
        async with saved.factory() as db:
            edit = network.WifiNetworkUpdate(**fields)
            await network.update_wifi(str(saved.wifi), edit, session=db, _user=user)

    async def not_taken(*_args: Any, **_kw: Any) -> dict[str, Any]:
        return {"controller_synced": False, "controller_warning": "the controller is down"}

    others: list[asyncio.Task[None]] = []

    async def the_other_edit_comes(*_args: Any) -> bool:
        """Between the first edit's read of the record and its save."""
        if not others:
            others.append(asyncio.create_task(save(hidden=True)))
            await asyncio.wait(others, timeout=2)
        return True

    monkeypatch.setattr(network, "_push_wifi_to_controller", not_taken)
    monkeypatch.setattr(network, "_wifi_goes_to_a_controller", the_other_edit_comes)

    async with asyncio.timeout(30):
        await save(ssid="renamed")
        await others[0]

    async with saved.factory() as db:
        wifi = await db.get_one(WifiNetwork, saved.wifi)
    assert (wifi.ssid, wifi.hidden) == ("renamed", True)
    assert wifi.wifi_metadata == {network._WIFI_UNSENT: ["hidden", "ssid"]}
