# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Deleting a controller takes the records read from it along (E398, E399), a
site-limited save keeps the site mappings it cannot see (E418), and the device page
counts the clients (E419). Real PostgreSQL; the routes are called directly.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import select, text, update

from app.api.v1.endpoints import controllers, devices, network, switches
from app.core import controller_reach
from app.core.dependencies import CurrentUser
from app.models.core import Controller, Organization, Site, User
from app.models.devices import Device, DeviceClient
from app.modules.backup.models import StorageLocation
from app.modules.hypervisor.models import ProxmoxNode
from app.modules.hypervisor.module import HypervisorModule
from app.modules.network.models import Network, PortProfile, WifiNetwork
from app.modules.network.service import (
    DuplicateError,
    VlanNotFoundError,
    VlanService,
    WifiNetworkNotFoundError,
    WifiNetworkService,
)
from app.schemas import ControllerUpdate


def _user(org_id, *, role="super_admin", grants=()) -> CurrentUser:
    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        organization_id=org_id,
        role=role,
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(user=user, permissions=["*"], accessible_site_ids=set(grants))


@pytest_asyncio.fixture
async def world(db_session):
    org = Organization(name="controller records", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site, other = (Site(name=n, slug=uuid4().hex, organization_id=org.id) for n in ("a", "b"))
    db_session.add_all([site, other])
    await db_session.flush()
    gone, kept = (
        Controller(name=n, site_id=site.id, controller_type=t, host="127.0.0.1", port=1, config={})
        for n, t in (("gone", "proxmox"), ("kept", "omada"))
    )
    db_session.add_all([gone, kept])
    await db_session.flush()
    for ctrl in (gone, kept):
        db_session.add_all(
            [
                Network(controller_id=ctrl.id, site_id=site.id, name=ctrl.name, vlan_id=10),
                WifiNetwork(controller_id=ctrl.id, site_id=site.id, ssid=ctrl.name),
                PortProfile(controller_id=ctrl.id, site_id=site.id, name=ctrl.name),
                ProxmoxNode(controller_id=ctrl.id, site_id=site.id, node_name=ctrl.name),
            ]
        )
    await db_session.commit()
    return SimpleNamespace(
        org=org, site=site, other=other, gone=gone, kept=kept, user=_user(org.id)
    )


async def test_a_device_nobody_said_a_word_about_is_not_up_to_date(db_session, world) -> None:
    """E491: a Proxmox node has a version and no word on updates."""
    w = world
    for name, known in [
        ("node", None),
        ("current", {"current_version": "1", "needs_upgrade": False}),
        ("behind", {"current_version": "1", "needs_upgrade": True}),
    ]:
        db_session.add(
            Device(
                name=name,
                site_id=w.site.id,
                controller_id=w.kept.id,
                device_type="switch",
                firmware_version="1",
                device_metadata={"firmware": known} if known else {},
            )
        )
    await db_session.commit()
    meta = await controllers.get_controller_metadata(w.kept.id, w.user, db_session)
    firmware = meta["firmware"]
    assert (firmware["total_devices"], firmware["up_to_date"], firmware["needs_upgrade"]) == (
        3,
        1,
        1,
    )
    shown = {d["name"]: d["needs_upgrade"] for d in firmware["devices"]}
    assert shown == {"node": None, "current": False, "behind": True}


async def test_an_uptime_is_a_number_of_seconds(db_session, world) -> None:
    """E867: TrueNAS and Omada also give theirs as a text, and the controller's page counts
    days and hours out of it."""
    w = world
    for name, seconds, known in [
        ("nas", None, {"uptime": "15 days, 9:39:29.418413", "uptime_seconds": 1330769.418}),
        ("switch", 7200, {"uptime": "0days 2h 0m 0s"}),
        ("node", None, {"uptime": 60}),
        ("silent", None, {}),
    ]:
        db_session.add(
            Device(
                name=name,
                site_id=w.site.id,
                controller_id=w.kept.id,
                device_type="switch",
                uptime_seconds=seconds,
                device_metadata=known,
            )
        )
    w.kept.config = {"runtime_status": {"uptime": "1w2d3h4m5s", "cpu_util": 5}}
    w.gone.config = {"runtime_status": {"uptime": 300}}
    await db_session.commit()

    meta = await controllers.get_controller_metadata(w.kept.id, w.user, db_session)
    assert {d["name"]: d["uptime"] for d in meta["devices"]} == {
        "nas": 1330769,
        "switch": 7200,
        "node": 60,
        "silent": None,
    }
    assert meta["runtime_status"] == {"cpu_util": 5}
    meta = await controllers.get_controller_metadata(w.gone.id, w.user, db_session)
    assert meta["runtime_status"] == {"uptime": 300}


async def _metadata(db_session, w, *metadata: dict) -> dict:
    for n, known in enumerate(metadata):
        db_session.add(
            Device(
                name=f"d{n}",
                site_id=w.site.id,
                controller_id=w.kept.id,
                device_type="switch",
                device_metadata=known,
            )
        )
    await db_session.commit()
    return await controllers.get_controller_metadata(w.kept.id, w.user, db_session)


@pytest.mark.parametrize(
    ("switches", "poe"),
    [
        ([{}], (None, None, None, 0)),
        ([{"poe_budget_watts": 240}], (240.0, None, None, 1)),
        ([{"poe_budget_watts": 240, "poe_consumed_watts": 0}], (240.0, 0.0, 240.0, 1)),
        (
            [{"poe_budget_watts": 240, "poe_consumed_watts": 40}, {"poe_budget_watts": 60}],
            (300.0, None, None, 2),
        ),
    ],
    ids=["no budget", "budget alone", "nothing draws", "one of two"],
)
async def test_poe_that_no_switch_told_is_not_zero_watts(db_session, world, switches, poe) -> None:
    """E861: a budget of 0 W, and all of it left, for switches that said nothing of it."""
    told = (await _metadata(db_session, world, *switches))["poe_budget"]

    names = ("total_budget_watts", "total_consumed_watts", "total_remaining_watts")
    assert (*(told[name] for name in names), told["switches_with_poe"]) == poe


async def test_clients_that_nothing_counts_are_not_none(db_session, world) -> None:
    """E861: a controller whose clients FreeSDN does not read had "0 clients"."""
    w = world
    assert (await _metadata(db_session, w, {}))["client_count"] is None
    assert (await _metadata(db_session, w, {"client_count": 0}))["client_count"] == 0
    assert (await _metadata(db_session, w, {"client_count": 3}))["client_count"] == 3


async def test_clients_that_are_all_away_are_no_clients(db_session, world) -> None:
    """E861, kept as it was: they were read, and none is connected."""
    w = world
    await _metadata(db_session, w, {})
    device = (await db_session.execute(select(Device).where(Device.name == "d0"))).scalar_one()
    db_session.add(
        DeviceClient(device_id=device.id, mac_address="02:00:00:00:00:44", is_online=False)
    )
    assert (await _metadata(db_session, w))["client_count"] == 0


async def _live(db_session, model) -> list:
    rows = await db_session.execute(select(model.controller_id).where(model.deleted_at.is_(None)))
    return list(rows.scalars())


@pytest.mark.parametrize("model", [Network, WifiNetwork, PortProfile, ProxmoxNode])
async def test_the_records_of_a_deleted_controller_go(db_session, world, model) -> None:
    """E398, E399: a soft delete fires no foreign key, so they all stayed."""
    w = world
    await controllers.delete_controller(w.gone.id, w.user, db_session)
    live = await _live(db_session, model)
    assert w.gone.id not in live
    assert w.kept.id in live


@pytest.mark.parametrize("deadlocks", [1, 2])
async def test_a_deadlock_with_a_discovery_is_no_failed_request(
    db_session, world, monkeypatch, deadlocks
) -> None:
    """The run stores the devices in another order, and PostgreSQL ends one of the two: the
    delete answered 500. It is tried once more, then refused with nothing deleted."""
    w = world
    device = Device(
        name="d", site_id=w.site.id, controller_id=w.gone.id, device_type="switch", status="online"
    )
    db_session.add(device)
    await db_session.commit()
    gone, device_id, real, tried = w.gone.id, device.id, controllers.delete_with_controller, []

    async def _records(session, *args) -> None:
        await session.flush()
        tried.append(1)
        if len(tried) <= deadlocks:
            await session.execute(
                text("DO $$ BEGIN RAISE EXCEPTION 'ended' USING ERRCODE = '40P01'; END $$")
            )
        await real(session, *args)

    monkeypatch.setattr(controllers, "delete_with_controller", _records)
    if deadlocks == 1:
        await controllers.delete_controller(gone, w.user, db_session)
    else:
        with pytest.raises(HTTPException) as refused:
            await controllers.delete_controller(gone, w.user, db_session)
        assert refused.value.status_code == 409
    assert len(tried) == 2
    kept = deadlocks == 2
    for column, key in ((Controller, gone), (Device, device_id)):
        deleted_at = await db_session.scalar(select(column.deleted_at).where(column.id == key))
        assert (deleted_at is None) is kept
    assert (gone in await _live(db_session, Network)) is kept


@pytest.mark.parametrize("deadlocks", [1, 2])
async def test_a_deadlock_on_the_controllers_own_row_is_tried_again_too(
    db_session, world, monkeypatch, deadlocks
) -> None:
    """It comes as a refused save of the settings, so the delete answered 503 "its settings
    were not saved" at the first one."""
    w = world
    gone, real, tried = w.gone.id, controller_reach.lock_for_save, []

    def _lock(connection, controller_id) -> None:
        tried.append(1)
        if len(tried) <= deadlocks:
            connection.execute(
                text("DO $$ BEGIN RAISE EXCEPTION 'ended' USING ERRCODE = '40P01'; END $$")
            )
        real(connection, controller_id)

    monkeypatch.setattr(controller_reach, "lock_for_save", _lock)
    if deadlocks == 1:
        await controllers.delete_controller(gone, w.user, db_session)
    else:
        with pytest.raises(HTTPException) as refused:
            await controllers.delete_controller(gone, w.user, db_session)
        assert refused.value.status_code == 409
        assert "Nothing was deleted" in refused.value.detail
    assert len(tried) == 2
    kept = deadlocks == 2
    deleted_at = await db_session.scalar(select(Controller.deleted_at).where(Controller.id == gone))
    assert (deleted_at is None) is kept
    assert (gone in await _live(db_session, Network)) is kept


async def test_a_write_being_sent_still_refuses_the_delete(db_session, world, monkeypatch) -> None:
    """That one is no lost wait: it is not tried again, and says what it is."""
    w = world
    tried = []

    def _busy(_connection, _controller_id) -> None:
        tried.append(1)
        raise controller_reach.ControllerSaveBusyError("A change is being sent")

    monkeypatch.setattr(controller_reach, "lock_for_save", _busy)
    with pytest.raises(HTTPException) as refused:
        await controllers.delete_controller(w.gone.id, w.user, db_session)
    assert (refused.value.status_code, len(tried)) == (503, 1)


async def _shown(db_session, w) -> dict[str, list[str]]:
    vlans = await network.list_vlans(
        site_id=None, skip=0, limit=100, session=db_session, _user=w.user
    )
    wifi = await network.list_wifi(
        site_id=None, enabled=None, skip=0, limit=100, session=db_session, _user=w.user
    )
    profiles = await switches.list_profiles(site_id=None, session=db_session, _user=w.user)
    rows = profiles if isinstance(profiles, list) else profiles["items"]
    named = {
        "vlans": vlans["items"] if isinstance(vlans, dict) else vlans.items,
        "wifi": wifi["items"] if isinstance(wifi, dict) else wifi.items,
        "profiles": rows,
    }

    def _name(row) -> str:
        get = row.get if isinstance(row, dict) else lambda k: getattr(row, k, None)
        return get("name") or get("ssid")

    return {k: sorted(_name(r) for r in v) for k, v in named.items()}


async def test_records_orphaned_before_the_fix_are_not_listed(db_session, world) -> None:
    """E399: an install that deleted a controller before 27.01 still has its rows."""
    w = world
    w.gone.deleted_at = datetime.now(UTC)
    await db_session.commit()
    assert await _shown(db_session, w) == {k: ["kept"] for k in ("vlans", "wifi", "profiles")}


async def test_nor_are_they_opened_or_in_the_way_of_a_new_one(db_session, world) -> None:
    """The module's own service read them still, so a VLAN or WiFi network of the deleted
    controller opened by its id, and its name could not be used again."""
    w = world
    vlans, wifi = VlanService(db_session), WifiNetworkService(db_session)
    of = {
        (model, owner.name): await db_session.scalar(
            select(model.id).where(model.controller_id == owner.id)
        )
        for model in (Network, WifiNetwork)
        for owner in (w.gone, w.kept)
    }
    await db_session.execute(
        update(Network).where(Network.id == of[Network, "gone"]).values(vlan_id=20)
    )
    w.gone.deleted_at = datetime.now(UTC)
    await db_session.commit()

    assert [v.name for v in (await vlans.list(w.org.id))[0]] == ["kept"]
    assert [n.ssid for n in (await wifi.list(w.org.id))[0]] == ["kept"]
    assert (await vlans.get(of[Network, "kept"], w.org.id)).name == "kept"
    assert (await wifi.get(of[WifiNetwork, "kept"], w.org.id)).ssid == "kept"
    with pytest.raises(VlanNotFoundError):
        await vlans.get(of[Network, "gone"], w.org.id)
    with pytest.raises(WifiNetworkNotFoundError):
        await wifi.get(of[WifiNetwork, "gone"], w.org.id)

    await vlans.create(w.org.id, vlan_id=20, name="new", site_id=w.site.id)
    await wifi.create(w.org.id, ssid="gone", site_id=w.site.id)
    with pytest.raises(DuplicateError):
        await vlans.create(w.org.id, vlan_id=10, name="again", site_id=w.site.id)
    with pytest.raises(DuplicateError):
        await wifi.create(w.org.id, ssid="kept", site_id=w.site.id)


async def test_an_orphaned_node_makes_no_device(db_session, world) -> None:
    """E398: the module's device sync read the deleted controller's nodes and brought
    its devices back, every 15 minutes."""
    w = world
    w.gone.deleted_at = datetime.now(UTC)
    w.kept.deleted_at = datetime.now(UTC)  # no live Proxmox to contact either way
    back = Device(
        name="pve1",
        site_id=w.site.id,
        controller_id=w.gone.id,
        device_type="hypervisor",
        external_id="pve:node1",
        status="online",
    )
    db_session.add(back)
    await db_session.commit()
    await HypervisorModule().pre_device_sync(db_session)
    await db_session.commit()
    assert await _live(db_session, ProxmoxNode) == []
    await db_session.refresh(back)
    assert back.deleted_at is not None


# ── E418 ─────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("route", ["put", "patch"])
async def test_a_site_limited_save_keeps_the_mappings_it_cannot_see(
    db_session, world, route
) -> None:
    w = world
    stored = {"up-1": str(w.site.id), "up-2": str(w.other.id)}
    w.kept.config = {"site_mappings": stored}
    await db_session.commit()
    limited = _user(w.org.id, role="site_admin", grants=[w.site.id])
    mine = {"up-3": str(w.site.id)}
    if route == "put":
        answer = await controllers.update_controller_site_mappings(
            w.kept.id, mine, limited, db_session
        )
        # And the ones kept are not shown to it.
        assert answer["site_mappings"] == mine
    else:
        await controllers.update_controller(
            w.kept.id, ControllerUpdate(site_mappings=mine), limited, db_session
        )
    await db_session.refresh(w.kept)
    assert w.kept.site_mappings == {"up-2": str(w.other.id), **mine}


async def test_an_administrator_still_replaces_the_whole_map(db_session, world) -> None:
    w = world
    w.kept.config = {"site_mappings": {"up-1": str(w.site.id), "up-2": str(w.other.id)}}
    await db_session.commit()
    mine = {"up-3": str(w.site.id)}
    await controllers.update_controller_site_mappings(w.kept.id, mine, w.user, db_session)
    await db_session.refresh(w.kept)
    assert w.kept.site_mappings == mine


# ── E419 ─────────────────────────────────────────────────────────────────────


async def test_the_device_page_counts_the_clients(db_session, world) -> None:
    """E419: it answered 0 clients and no details, while the list had both."""
    w = world
    device = Device(
        name="sw",
        site_id=w.site.id,
        controller_id=w.kept.id,
        device_type="switch",
        status="online",
        device_metadata={"poe_budget": 60},
        capabilities={"poe": True},
    )
    db_session.add(device)
    await db_session.flush()
    for i, online in enumerate((True, True, False)):
        db_session.add(
            DeviceClient(device_id=device.id, mac_address=f"AA:00:00:00:00:0{i}", is_online=online)
        )
    await db_session.commit()
    page = await devices.get_device(device.id, w.user, db_session)
    assert page.client_count == 2
    assert page.metadata == {"poe_budget": 60}
    assert page.capabilities == {"poe": True}


async def test_a_truenas_with_backups_on_it_stays(db_session, world) -> None:
    """E1879: it went without a word, and its backups could be neither restored nor deleted."""
    w = world
    nas = Controller(
        name="nas",
        site_id=w.site.id,
        controller_type="truenas",
        host="127.0.0.1",
        port=1,
        config={},
    )
    db_session.add(nas)
    await db_session.flush()
    place, *_others = places = [
        StorageLocation(
            name=name,
            organization_id=w.org.id,
            storage_type="truenas",
            config={"controller_id": of, "dataset_path": "tank/backups"},
        )
        for name, of in (
            ("cellar", str(nas.id).upper()),
            ("another", str(uuid4())),
            ("broken", "no id"),
        )
    ]
    db_session.add_all(places)
    await db_session.commit()
    nas_id, place_id = nas.id, place.id

    with pytest.raises(HTTPException) as refused:
        await controllers.delete_controller(nas_id, w.user, db_session)
    assert refused.value.status_code == 409
    assert "cellar" in refused.value.detail
    await db_session.rollback()
    assert (await db_session.get(Controller, nas_id)).deleted_at is None

    await db_session.delete(await db_session.get(StorageLocation, place_id))
    await db_session.commit()
    await controllers.delete_controller(nas_id, w.user, db_session)
    assert (await db_session.get(Controller, nas_id)).deleted_at is not None
