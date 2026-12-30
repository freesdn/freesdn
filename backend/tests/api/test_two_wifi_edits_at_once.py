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
import time
from collections.abc import AsyncIterator
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import delete, update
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


@pytest.mark.parametrize("last_on_the_controller", [10, 20])
@pytest.mark.parametrize("first_to_finish", [10, 20])
async def test_the_edit_the_controller_took_last_stays(
    saved: Any, monkeypatch: pytest.MonkeyPatch, last_on_the_controller: int, first_to_finish: int
) -> None:
    """E1557: VLAN 10 is saved, then VLAN 20, before either is answered. Whichever edit ended
    last wrote its own VLAN into the record, also when the controller had the other one."""
    account = User(id=uuid4(), organization_id=saved.org, role="org_admin", is_active=True)
    user = CurrentUser(user=account, permissions=["*"], scoped=False)
    sent = {10: asyncio.Event(), 20: asyncio.Event()}
    answered = {10: asyncio.Event(), 20: asyncio.Event()}

    async def save(vlan: int) -> None:
        async with saved.factory() as db:
            edit = network.WifiNetworkUpdate(vlan_id=vlan)
            await network.update_wifi(str(saved.wifi), edit, session=db, _user=user)

    async def push(_session: Any, wifi: WifiNetwork, **_kw: Any) -> dict[str, Any]:
        vlan = wifi.vlan_id
        sent[vlan].set()
        await answered[vlan].wait()
        return {
            "controller_synced": True,
            "controller_warning": None,
            "taken_at": 2.0 if vlan == last_on_the_controller else 1.0,
        }

    async def goes(*_args: Any) -> bool:
        return True

    monkeypatch.setattr(network, "_push_wifi_to_controller", push)
    monkeypatch.setattr(network, "_wifi_goes_to_a_controller", goes)

    async with asyncio.timeout(30):
        edits = {}
        for vlan in (10, 20):
            edits[vlan] = asyncio.create_task(save(vlan))
            await sent[vlan].wait()
        for vlan in (first_to_finish, 30 - first_to_finish):
            answered[vlan].set()
            await edits[vlan]

    async with saved.factory() as db:
        wifi = await db.get_one(WifiNetwork, saved.wifi)
    assert wifi.vlan_id == last_on_the_controller
    assert network._WIFI_UNSENT not in wifi.wifi_metadata


#: A time from before the clock was set back an hour.
AHEAD = time.time() + 3600


@pytest.mark.parametrize(
    ("noted", "taken", "steps", "vlan", "unsent", "in_force"),
    [
        (None, {10: 2.0, 20: 1.0, 30: 3.0}, "s10 s20 a20 s30 a30 a10", 30, None, None),
        (None, {10: 1.0, 20: 2.0, 30: None}, "s10 s20 a20 s30 a30 a10", 30, ["vlan_id"], "20"),
        (AHEAD, {10: 2.0, 20: 1.0}, "s10 s20 a10 a20", 10, None, None),
        (None, {10: AHEAD, 20: 1.0}, "s10 s20 a20 a10", 20, None, None),
    ],
    ids=["three-taken", "the-last-one-refused", "clock-set-back", "clock-set-back-between"],
)
async def test_a_late_finisher_changes_nothing_that_is_newer(
    saved: Any,
    monkeypatch: pytest.MonkeyPatch,
    noted: float | None,
    taken: dict[int, float | None],
    steps: str,
    vlan: int,
    unsent: list[str] | None,
    in_force: str | None,
) -> None:
    """E1583: each edit is saved (s) and answered by the controller (a), which took it at that
    time, or refused it. The record had another VLAN than the controller, as synced: a third
    edit left no time, one from before the clock was set back counted as the newest, and the
    end of an old edit took the note of a newer, refused one away."""
    account = User(id=uuid4(), organization_id=saved.org, role="org_admin", is_active=True)
    user = CurrentUser(user=account, permissions=["*"], scoped=False)
    sent = {number: asyncio.Event() for number in taken}
    answered = {number: asyncio.Event() for number in taken}
    if noted is not None:
        async with saved.factory() as db:
            note = {network._WIFI_TAKEN: {"vlan_id": noted}}
            await db.execute(
                update(WifiNetwork).where(WifiNetwork.id == saved.wifi).values(wifi_metadata=note)
            )
            await db.commit()

    async def save(number: int) -> None:
        async with saved.factory() as db:
            edit = network.WifiNetworkUpdate(vlan_id=number)
            await network.update_wifi(str(saved.wifi), edit, session=db, _user=user)

    async def push(_session: Any, wifi: WifiNetwork, **_kw: Any) -> dict[str, Any]:
        number = wifi.vlan_id
        sent[number].set()
        await answered[number].wait()
        if taken[number] is None:
            return {"controller_synced": False, "controller_warning": "refused"}
        return {
            "controller_synced": True,
            "controller_warning": None,
            "taken_at": taken[number],
        }

    async def goes(*_args: Any) -> bool:
        return True

    monkeypatch.setattr(network, "_push_wifi_to_controller", push)
    monkeypatch.setattr(network, "_wifi_goes_to_a_controller", goes)

    edits = {}
    async with asyncio.timeout(30):
        for step in steps.split():
            number = int(step[1:])
            if step[0] == "s":
                edits[number] = asyncio.create_task(save(number))
                await sent[number].wait()
            else:
                answered[number].set()
                await edits[number]

    async with saved.factory() as db:
        wifi = await db.get_one(WifiNetwork, saved.wifi)
    assert wifi.vlan_id == vlan
    assert wifi.wifi_metadata.get(network._WIFI_UNSENT) == unsent
    assert network._wifi_to_out(wifi).vlan_in_force == in_force
    assert set(wifi.wifi_metadata[network._WIFI_TAKEN]) == {"vlan_id"}
