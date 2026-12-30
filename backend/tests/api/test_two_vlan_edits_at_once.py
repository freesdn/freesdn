# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Two renames of one VLAN at the same moment (review of 2026-12-29).

The first one is saved and waits for its turn at the controller. The second one is saved, goes
there at once and is done. Then the first one's turn came, and it sent the name it had saved:
the controller had the older name, and FreeSDN showed the newer one as sent. Real connections
and committed rows; they are removed after.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.adapters.base import AdapterResult
from app.api.v1.endpoints import network
from app.core.dependencies import CurrentUser
from app.db.session import create_test_engine
from app.models.core import Controller, Organization, Site, User
from app.modules.network.models import Network
from app.services import vlan_records


class _Controller:
    """Takes a VLAN's name."""

    def __init__(self) -> None:
        self.name = "old"

    async def __aenter__(self) -> _Controller:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    async def update_vlan(self, vlan_id: str, changes: dict[str, Any]) -> AdapterResult:
        self.name = changes["name"]
        return AdapterResult.ok({"id": vlan_id})


async def test_the_last_name_saved_is_the_one_the_controller_has(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine = create_test_engine()
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    org, site, ctrl, vlan, tag = uuid4(), uuid4(), uuid4(), uuid4(), uuid4().hex
    rows: list[Any] = [
        Organization(id=org, name="VLAN race", slug=tag),
        Site(id=site, organization_id=org, name="Branch", slug=tag),
        Controller(
            id=ctrl, name="c", site_id=site, controller_type="omada", host="192.0.2.41", port=443
        ),
        Network(
            id=vlan, controller_id=ctrl, site_id=site, external_id="net-30", name="old", vlan_id=30
        ),
    ]
    async with factory() as seed:
        for row in rows:
            seed.add(row)
            await seed.flush()
        await seed.commit()

    there = _Controller()
    waiting, turn = asyncio.Event(), asyncio.Event()

    async def staged(_db: Any, **kwargs: Any) -> Any:
        if kwargs["payload"]["name"] == "first":
            waiting.set()
            await turn.wait()
        return await kwargs["perform"]()

    monkeypatch.setattr(network, "write_through_staging", staged)
    monkeypatch.setattr(network, "enter_record_site", AsyncMock())
    monkeypatch.setattr(network, "_get_adapter_for_controller", AsyncMock(return_value=there))
    account = User(id=uuid4(), organization_id=org, role="org_admin", is_active=True)
    user = CurrentUser(user=account, permissions=["*"], scoped=False)

    async def rename(name: str) -> SimpleNamespace:
        async with factory() as db:
            edit = network.VlanUpdate(name=name)
            out = await network.update_vlan(str(vlan), edit, session=db, _user=user)
            return SimpleNamespace(name=out.name, synced=out.controller_synced)

    try:
        async with asyncio.timeout(30):
            first = asyncio.create_task(rename("first"))
            await waiting.wait()
            assert await rename("second") == SimpleNamespace(name="second", synced=True)
            turn.set()
            assert await first == SimpleNamespace(name="second", synced=True)
        async with factory() as db:
            record = await db.get_one(Network, vlan)
        assert (there.name, record.name) == ("second", "second")
        assert vlan_records.NAME_WAITS not in (record.network_metadata or {})
    finally:
        async with factory() as clean:
            for model, key in ((Network, vlan), (Controller, ctrl), (Site, site)):
                await clean.execute(delete(model).where(model.id == key))
            await clean.execute(delete(Organization).where(Organization.id == org))
            await clean.commit()
        await engine.dispose()
