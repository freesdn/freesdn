# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Real committed inventory must not be reassigned across tenant boundaries."""

import asyncio
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import DBAPIError

from app.adapters.base import DiscoveredDevice
from app.core.config import settings
from app.db.session import CelerySessionLocal
from app.models.core import Controller, Organization, Site
from app.models.devices import Device
from app.services.box_row import why_not_the_box
from app.services.discovery import DiscoveryService
from app.services.organization import TIER_QUOTAS, OrganizationTier
from app.tasks import discovery


@pytest_asyncio.fixture
async def inventory(monkeypatch):
    org, other, site, sibling, foreign, controller, peer, external, device = [
        uuid4() for _ in range(9)
    ]
    mac = "AA:BB:" + ":".join(f"{x:02X}" for x in uuid4().bytes[:4])
    async with CelerySessionLocal() as db:
        db.add_all(
            [Organization(id=i, name="Owned inventory fixture", slug=i.hex) for i in [org, other]]
        )
        await db.flush()
        db.add_all(
            [
                Site(id=i, name="Owned site", slug=i.hex, organization_id=o)
                for i, o in [(site, org), (sibling, org), (foreign, other)]
            ]
        )
        await db.flush()
        db.add_all(
            [
                Controller(
                    id=i,
                    name="Owned controller",
                    controller_type="omada",
                    host="127.0.0.1",
                    port=1,
                    site_id=s,
                    is_active=True,
                    sync_enabled=True,
                    config={},
                )
                for i, s in [(controller, site), (peer, sibling), (external, foreign)]
            ]
        )
        await db.commit()
    discovered = DiscoveredDevice(
        mac_address=mac,
        ip_address="192.0.2.10",
        name="Observed own device",
        vendor="Owned fixture",
        model="fixture",
        firmware_version="1",
        device_type="access_point",
        status="online",
        raw_data={},
    )
    state = SimpleNamespace(
        org=org,
        other=other,
        site=site,
        sibling=sibling,
        foreign=foreign,
        controller=controller,
        peer=peer,
        external=external,
        device=device,
        mac=mac,
        devices=[discovered],
        adapter_calls=0,
    )

    class Adapter:
        async def __aenter__(self):
            state.adapter_calls += 1
            return self

        async def __aexit__(self, *_args):
            return False

        async def discover_devices(self):
            if getattr(state, "before_return", None) is not None:
                await state.before_return()
            return state.devices

    monkeypatch.setattr(
        discovery, "build_adapter_for_controller", lambda *_args, **_kwargs: Adapter()
    )
    state.events = AsyncMock()
    monkeypatch.setattr(discovery, "publish_device_event", state.events)
    monkeypatch.setattr(discovery, "publish_controller_event", AsyncMock())
    monkeypatch.setattr(discovery, "deep_sync_controller", AsyncMock(return_value={}))
    from app.services.ztp import ZTPEngine

    monkeypatch.setattr(ZTPEngine, "evaluate_device", AsyncMock(return_value=None))
    try:
        yield state
    finally:
        async with CelerySessionLocal() as db:
            await db.execute(delete(Device).where(Device.site_id.in_([site, sibling, foreign])))
            await db.execute(
                delete(Controller).where(Controller.id.in_([controller, peer, external]))
            )
            await db.execute(delete(Site).where(Site.id.in_([site, sibling, foreign])))
            await db.execute(delete(Organization).where(Organization.id.in_([org, other])))
            await db.commit()


async def seed_device(fixture, owner_controller, owner_site):
    async with CelerySessionLocal() as writer:
        writer.add(
            Device(
                id=fixture.device,
                controller_id=owner_controller,
                site_id=owner_site,
                name="Keep original name",
                ip_address="192.0.2.20",
                mac_address=fixture.mac,
                device_type="access_point",
                model="Original model",
                status="offline",
                device_metadata={"owned": "preserve-original"},
            )
        )
        await writer.commit()


def another(fixture):
    """A second device of the controller, with nothing wrong with it."""
    first = fixture.devices[0]
    mac = "AA:BC:" + ":".join(f"{x:02X}" for x in uuid4().bytes[:4])
    return replace(
        first,
        mac_address=mac,
        ip_address="192.0.2.11",
        name="Second device",
        vendor="Owned fixture",
        model="fixture",
        firmware_version="1",
        serial_number=None,
    )


async def names_of(controller_id):
    async with CelerySessionLocal() as observer:
        rows = await observer.scalars(
            select(Device.name).where(Device.controller_id == controller_id).order_by(Device.name)
        )
        return rows.all()


async def snapshot(fixture):
    async with CelerySessionLocal() as observer:
        row = await observer.get(Device, fixture.device)
        return (
            row.controller_id,
            row.site_id,
            row.name,
            row.ip_address,
            row.model,
            row.status,
            row.device_metadata,
            row.created_at,
            row.updated_at,
            row.last_seen,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["preload", "concurrent-insert"])
async def test_foreign_mac_never_reassigns_or_updates_existing_inventory(
    inventory, monkeypatch, path
):
    f = inventory
    if path == "preload":
        await seed_device(f, f.external, f.foreign)
    else:
        inserted = False
        first_look = "SELECT devices.devices.mac_address"

        @asynccontextmanager
        async def isolated_session():
            nonlocal inserted
            async with CelerySessionLocal() as db:
                execute = db.execute

                async def observed_execute(statement, *args, **kwargs):
                    nonlocal inserted
                    result = await execute(statement, *args, **kwargs)
                    if not inserted and str(statement).startswith(first_look):
                        inserted = True
                        # Commit after the real preload SELECT, before its caller INSERT.
                        await seed_device(f, f.external, f.foreign)
                        f.original = await snapshot(f)
                    return result

                monkeypatch.setattr(db, "execute", observed_execute)
                yield db

        monkeypatch.setattr(discovery, "AsyncSessionLocal", isolated_session)
    if path == "preload":
        f.original = await snapshot(f)
    # The refused one is left out alone: with it went every other device of the controller.
    f.devices.append(another(f))
    result = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert await snapshot(f) == f.original
    assert result["success"] is True
    assert await names_of(f.controller) == ["Second device"]
    told = [call.kwargs["data"]["name"] for call in f.events.await_args_list]
    assert told == ["Second device"]


@pytest.mark.asyncio
@pytest.mark.parametrize("stored", [False, True], ids=["new", "known"])
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("name", "n" * 256),
        ("model", "m" * 101),
        ("vendor", "v" * 101),
        ("firmware_version", "1" * 51),
        ("serial_number", "s" * 101),
        ("ip_address", "1" * 46),
        ("name", "nul\x00"),
        ("mac_address", "AA:BB:CC:DD:EE:FF:00:11"),
        ("mac_address", "AA:BB:CC\x00"),
    ],
)
async def test_a_device_that_cannot_be_stored_does_not_stop_the_others(
    inventory, field, value, stored
):
    f = inventory
    if stored:
        await seed_device(f, f.controller, f.site)
    f.devices[0] = replace(f.devices[0], **{field: value})
    f.devices.append(another(f))
    result = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert result["success"] is True
    kept = ["Keep original name"] if stored else []
    assert await names_of(f.controller) == [*kept, "Second device"]


@pytest.mark.asyncio
@pytest.mark.parametrize("stored", [True, False])
async def test_what_a_device_says_of_itself_is_stored_without_a_nul(inventory, stored):
    """No JSON column holds one: the whole batch failed at every run."""
    f = inventory
    if stored:
        await seed_device(f, f.controller, f.site)
    f.devices[0].raw_data = {"note": "a\x00b", "ports": [{"n\x00": "c\x00"}], "fw": 2}
    result = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert result["success"] is True
    async with CelerySessionLocal() as db:
        held = await db.scalar(select(Device.device_metadata).where(Device.mac_address == f.mac))
    kept = {"owned": "preserve-original"} if stored else {}
    assert held == {**kept, "note": "ab", "ports": [{"n": "c"}], "fw": 2}


@pytest.mark.asyncio
async def test_a_mac_with_blanks_around_it_is_stored_without_them(inventory):
    f = inventory
    f.devices[0] = replace(f.devices[0], mac_address=f"  {f.mac}  ")
    await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert await names_of(f.controller) == ["Observed own device"]


@pytest.mark.asyncio
async def test_what_a_known_device_says_of_itself_is_stored_again(inventory):
    """The stored dictionary was changed in place and assigned to itself, which is no
    change: what the first run stored stayed for good."""
    f = inventory
    for firmware in (1, 2):
        f.devices[0].raw_data = {"fw": firmware}
        await discovery._discover_devices_for_controller_impl(str(f.controller))
    async with CelerySessionLocal() as db:
        held = await db.scalar(select(Device.device_metadata).where(Device.mac_address == f.mac))
    assert held == {"fw": 2}


async def test_the_controllers_location_replaces_the_stored_one(inventory):
    """The access point's page sends a location to the controller and then stores it, so the
    controller knows it. Kept over the controller's answer, the first one stored stayed for
    good, also when it was changed there. One the controller does not name stays."""
    f = inventory
    first, moved = ({"latitude": n, "longitude": 4.3} for n in (52.1, 53.2))
    for raw, shown in (
        ({"fw": 1, "location": first}, first),
        ({"fw": 2, "location": moved}, moved),
        ({"fw": 3}, moved),
    ):
        f.devices[0].raw_data = raw
        await discovery._discover_devices_for_controller_impl(str(f.controller))
        async with CelerySessionLocal() as db:
            held = await db.scalar(
                select(Device.device_metadata).where(Device.mac_address == f.mac)
            )
        assert held == {"fw": raw["fw"], "location": shown}


@pytest.mark.parametrize(
    "nothing", [None, "", {}, {"latitude": None, "longitude": None}, {"address": ""}]
)
async def test_an_empty_location_from_a_controller_says_nothing(inventory, nothing):
    """It replaced the stored one, so the access point's page lost what was set there."""
    f = inventory
    place = {"latitude": 0, "longitude": 0}
    for raw, stored in (
        ({"fw": 1, "location": nothing}, {"fw": 1}),
        ({"fw": 2, "location": place}, {"fw": 2, "location": place}),
        ({"fw": 3, "location": nothing}, {"fw": 3, "location": place}),
    ):
        f.devices[0].raw_data = raw
        await discovery._discover_devices_for_controller_impl(str(f.controller))
        async with CelerySessionLocal() as db:
            held = await db.scalar(
                select(Device.device_metadata).where(Device.mac_address == f.mac)
            )
        assert held == stored


@pytest.mark.asyncio
@pytest.mark.parametrize(("shown", "after"), [("AP-1", "AP-2"), ("Lobby", "Lobby")])
async def test_a_device_is_named_by_what_the_run_before_read(inventory, shown, after):
    """R17: a row made before 27.01 records no name of its controller, so the one in its raw
    data says whether it was renamed here. What this run read goes in after that."""
    f = inventory
    await seed_device(f, f.controller, f.site)
    async with CelerySessionLocal() as db:
        await db.execute(
            update(Device)
            .where(Device.id == f.device)
            .values(name=shown, device_metadata={"name": "AP-1"})
        )
        await db.commit()
    f.devices[0] = replace(f.devices[0], name="AP-2", raw_data={"name": "AP-2"})
    await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert await names_of(f.controller) == [after]


@pytest.mark.asyncio
@pytest.mark.parametrize("stored", [True, False], ids=["known", "new"])
async def test_a_refusal_nobody_foresaw_leaves_out_one_device(inventory, monkeypatch, stored):
    """One statement the table refused undid the whole run. What was stored of the same
    address before stays, and so does the rest."""
    f = inventory
    monkeypatch.setattr(discovery, "_field_that_does_not_fit", lambda _device: None)
    if stored:
        await seed_device(f, f.controller, f.site)
    good = replace(f.devices[0], ip_address="192.0.2.12")
    refused = replace(good, model="x" * 101, ip_address="192.0.2.13")
    f.devices[:] = [good, refused, another(f)]
    result = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert result["success"] is True
    async with CelerySessionLocal() as db:
        row = await db.scalar(select(Device).where(Device.mac_address == f.mac))
    assert (row.model, row.ip_address) == ("fixture", "192.0.2.12")
    assert len(await names_of(f.controller)) == 2


def test_the_longest_texts_are_the_tables():
    columns = {**{name: name for name in discovery._LONGEST}, "vendor": "manufacturer"}
    held = {field: Device.__table__.c[name].type.length for field, name in columns.items()}
    assert held == discovery._LONGEST


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["preload", "macless"])
@pytest.mark.parametrize("assigned", [True, False])
@pytest.mark.parametrize("gone", ["deleted", "disabled"])
async def test_a_device_at_a_site_that_is_gone_comes_back(inventory, gone, assigned, path):
    """One that provisioning moved to a site deleted since was not found, so its MAC
    address refused the new row, and the controller's whole discovery failed for good."""
    f = inventory
    await seed_device(f, f.controller, f.sibling)
    if path == "macless":
        f.devices[0] = replace(f.devices[0], mac_address="", ip_address="192.0.2.20")
    async with CelerySessionLocal() as db:
        data = {"source_name": "x", **({"site_assigned": True} if assigned else {})}
        values = {"discovery_data": data}
        if path == "macless":
            values["mac_address"] = None
        await db.execute(update(Device).where(Device.id == f.device).values(**values))
        away = {"deleted_at": datetime.now(UTC)} if gone == "deleted" else {"is_active": False}
        await db.execute(update(Site).where(Site.id == f.sibling).values(**away))
        await db.commit()
    f.devices.append(another(f))
    result = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert result["success"] is True
    assert (result["devices_updated"], result["devices_created"]) == (1, 1)
    async with CelerySessionLocal() as db:
        row = await db.get(Device, f.device)
    assert row.site_id == f.site
    assert "site_assigned" not in row.discovery_data


async def devices_of(controller_id):
    async with CelerySessionLocal() as observer:
        rows = await observer.scalars(
            select(Device).where(Device.controller_id == controller_id).order_by(Device.created_at)
        )
        return rows.all()


async def _is_a(f, kind):
    async with CelerySessionLocal() as db:
        await db.execute(
            update(Controller).where(Controller.id == f.controller).values(controller_type=kind)
        )
        await db.commit()


@pytest.mark.parametrize("kind", ["opnsense", "pfsense", "mikrotik", "openwrt", "truenas"])
async def test_a_controller_that_is_its_own_device_keeps_it_under_a_new_address(inventory, kind):
    """E1233: these list one device, themselves, without a MAC. With another address, or a
    TrueNAS with another name, that was a new device, and the known one went offline."""
    f = inventory
    await _is_a(f, kind)
    address = None if kind == "truenas" else "192.0.2.10"
    f.devices[0] = replace(f.devices[0], mac_address="", ip_address=address, name="edge")
    await discovery._discover_devices_for_controller_impl(str(f.controller))
    [known] = await devices_of(f.controller)

    moved = {"name": "nas-2"} if kind == "truenas" else {"ip_address": "192.0.2.99"}
    f.devices[0] = replace(f.devices[0], **moved)
    result = await discovery._discover_devices_for_controller_impl(str(f.controller))

    assert (result["devices_updated"], result["devices_created"]) == (1, 0)
    [row] = await devices_of(f.controller)
    assert row.id == known.id
    assert {field: getattr(row, field) for field in moved} == moved


@pytest.mark.parametrize("serial", [None, "S-1578"], ids=["without a serial", "by its serial"])
async def test_of_two_copies_of_a_box_the_same_one_stands_for_it(inventory, serial):
    """E1578: copies made while a box without a MAC could not be recognised. A run took one or
    the other, and a reboot was recorded on the newer one, whether that was kept up to date
    or not. The one a run took stays the box, for the next run and for a reboot."""
    f = inventory
    await _is_a(f, "truenas")
    now = datetime.now(UTC)
    copies = {uuid4(): (9, now), uuid4(): (2, now - timedelta(days=1))}
    by_hand = uuid4()
    async with CelerySessionLocal() as db:
        for device, (days, seen) in {**copies, by_hand: (1, now)}.items():
            db.add(
                Device(
                    id=device,
                    name="old name",
                    device_type="nas",
                    site_id=f.site,
                    controller_id=f.controller,
                    status="online",
                    serial_number=None if device == by_hand else serial,
                    last_seen=seen,
                    created_at=now - timedelta(days=days),
                    discovery_data={} if device == by_hand else {"source_name": "old name"},
                )
            )
        await db.commit()

    async def run(name):
        """The box answers as ``name``; which copies carry that name then."""
        f.devices[0] = replace(
            f.devices[0], mac_address="", ip_address=None, name=name, serial_number=serial
        )
        result = await discovery._discover_devices_for_controller_impl(str(f.controller))
        assert (result["devices_updated"], result["devices_created"]) == (1, 0)
        return [row.id for row in await devices_of(f.controller) if row.name == name]

    [box] = await run("nas")
    [copy] = set(copies) - {box}
    async with CelerySessionLocal() as db:
        # Its status check refreshes every row under the controller.
        later = datetime.now(UTC) + timedelta(hours=1)
        await db.execute(update(Device).where(Device.id == copy).values(last_seen=later))
        await db.commit()
    assert await run("nas-2") == [box]

    rows = {row.id: row for row in await devices_of(f.controller)}
    assert [r for r in rows if "unlisted_by" in (rows[r].discovery_data or {})] == [copy]
    async with CelerySessionLocal() as db:
        assert await why_not_the_box(db, rows[box], actor_id=None) is None
        assert "one device only" in await why_not_the_box(db, rows[copy], actor_id=None)


@pytest.mark.parametrize("why", ["made by a person", "several devices listed"])
async def test_only_the_row_of_the_box_is_taken_for_it(inventory, why):
    """E1233, the other side: a row somebody made under the controller is not the box's, and
    a controller that lists several devices without a MAC is none of them."""
    f = inventory
    await _is_a(f, "opnsense" if why == "made by a person" else "freepbx")
    await seed_device(f, f.controller, f.site)
    async with CelerySessionLocal() as db:
        named = {} if why == "made by a person" else {"source_name": "Keep original name"}
        await db.execute(
            update(Device)
            .where(Device.id == f.device)
            .values(mac_address=None, discovery_data=named)
        )
        await db.commit()
    f.devices[0] = replace(f.devices[0], mac_address="", ip_address="192.0.2.99")

    result = await discovery._discover_devices_for_controller_impl(str(f.controller))

    assert (result["devices_updated"], result["devices_created"]) == (0, 1)
    kept, _found = await devices_of(f.controller)
    assert (kept.id, kept.ip_address) == (f.device, "192.0.2.20")


@pytest.fixture
def two_devices_at_most(monkeypatch):
    monkeypatch.setattr(settings, "ENFORCE_ORG_QUOTAS", True)
    free = replace(TIER_QUOTAS[OrganizationTier.FREE], max_devices=2)
    monkeypatch.setitem(TIER_QUOTAS, OrganizationTier.FREE, free)


async def test_a_sync_adds_no_more_devices_than_the_quota_allows(
    inventory, two_devices_at_most, monkeypatch
):
    """E1248: a controller's devices were all added, however many the organization may have.
    The known ones are kept up to date as before, and the answer says what is missing."""
    f = inventory
    monkeypatch.setattr(
        discovery,
        "_discover_devices_for_controller",
        discovery._discover_devices_for_controller_impl,
    )
    f.devices += [another(f), another(f)]
    first = await DiscoveryService(None).discover_controller(f.controller)
    assert (first["total"], first["new"], first["unchanged"]) == (3, 2, 0)
    [why] = first["errors"]
    assert "1 new device" in why and "quota" in why

    f.devices[:] = [replace(found, model="newer") for found in f.devices]
    again = await DiscoveryService(None).discover_controller(f.controller)
    assert (again["new"], again["updated"]) == (0, 2)
    assert [row.model for row in await devices_of(f.controller)] == ["newer", "newer"]


async def test_two_syncs_at_once_keep_the_quota_together(inventory, two_devices_at_most):
    """E1248: both hold the organization while they store; neither waits for the other for
    good, and together they add what one may."""
    f = inventory
    f.devices += [another(f), another(f)]
    async with CelerySessionLocal() as db:  # another box: one box is read by one run at a time
        await db.execute(
            update(Controller).where(Controller.id == f.peer).values(host="192.0.2.77")
        )
        await db.commit()
    f.before_return = asyncio.Barrier(2).wait
    async with asyncio.timeout(60):
        results = await asyncio.gather(
            *(
                discovery._discover_devices_for_controller_impl(str(one))
                for one in (f.controller, f.peer)
            )
        )
    assert [result["success"] for result in results] == [True, True]
    assert sum(result["devices_created"] for result in results) == 2
    assert len(await devices_of(f.controller)) + len(await devices_of(f.peer)) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("mapping", ["foreign", "missing"])
async def test_invalid_target_site_mapping_never_materializes_device(inventory, mapping):
    f = inventory
    target = f.foreign if mapping == "foreign" else uuid4()
    async with CelerySessionLocal() as writer:
        await writer.execute(
            update(Controller)
            .where(Controller.id == f.controller)
            .values(config={"site_mappings": {"external-site": str(target)}})
        )
        await writer.commit()
    f.devices[0].raw_data = {"_omada_site_id": "external-site"}
    result = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert result["success"] is False and result["error"] == "discovery_device_scope_conflict"
    async with CelerySessionLocal() as observer:
        assert (
            await observer.execute(select(Device.id).where(Device.mac_address == f.mac))
        ).scalars().all() == []
    f.events.assert_not_awaited()


@pytest.mark.parametrize("state", ["deleted", "disabled"])
async def test_a_mapped_site_that_is_closed_leaves_out_its_devices_only(inventory, state):
    """E1234: one switched-off site ended the discovery of all the controller's others."""
    f = inventory
    closed = {"deleted_at": datetime.now(UTC)} if state == "deleted" else {"is_active": False}
    async with CelerySessionLocal() as writer:
        await writer.execute(
            update(Controller)
            .where(Controller.id == f.controller)
            .values(config={"site_mappings": {"external-site": str(f.sibling)}})
        )
        await writer.execute(update(Site).where(Site.id == f.sibling).values(**closed))
        await writer.commit()
    f.devices[0].raw_data = {"_omada_site_id": "external-site"}
    f.devices.append(replace(another(f), raw_data={}))
    result = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert result["success"] is True
    [row] = await devices_of(f.controller)
    assert (row.name, row.site_id) == ("Second device", f.site)


@pytest.mark.parametrize("address", ["192.0.2.10", "192.0.2.99"], ids=["same", "moved"])
async def test_a_box_somebody_is_changing_gets_no_second_device(inventory, address):
    """E1234: a row without a MAC that was locked was passed over and made again; no index
    refuses the second one."""
    f = inventory
    await _is_a(f, "opnsense")
    f.devices[0] = replace(f.devices[0], mac_address="", name="edge")
    await discovery._discover_devices_for_controller_impl(str(f.controller))
    [known] = await devices_of(f.controller)
    f.devices[0] = replace(f.devices[0], ip_address=address, model="new model")

    async with CelerySessionLocal() as somebody:
        await somebody.execute(select(Device.id).where(Device.id == known.id).with_for_update())
        result = await discovery._discover_devices_for_controller_impl(str(f.controller))
        await somebody.rollback()
    assert (result["success"], result["devices_created"]) == (True, 0)
    assert [row.id for row in await devices_of(f.controller)] == [known.id]

    await discovery._discover_devices_for_controller_impl(str(f.controller))
    [row] = await devices_of(f.controller)
    assert (row.id, row.model, row.ip_address) == (known.id, "new model", address)


@pytest.mark.asyncio
@pytest.mark.parametrize("state", ["deleted", "disabled"])
async def test_unavailable_controller_site_refuses_adapter_access(inventory, state):
    f = inventory
    async with CelerySessionLocal() as writer:
        await writer.execute(
            update(Site)
            .where(Site.id == f.site)
            .values(
                **(
                    {"deleted_at": datetime.now(UTC)}
                    if state == "deleted"
                    else {"is_active": False}
                )
            )
        )
        await writer.commit()
    result = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert result["success"] is False and f.adapter_calls == 0
    f.events.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mode", ["new", "same-controller", "same-tenant-peer-controller", "same-tenant-site-mapping"]
)
async def test_legitimate_inventory_discovery_keeps_existing_contract(inventory, mode):
    f = inventory
    if mode in ["same-controller", "same-tenant-peer-controller"]:
        await seed_device(
            f,
            f.controller if mode == "same-controller" else f.peer,
            f.site if mode == "same-controller" else f.sibling,
        )
    if mode == "same-tenant-site-mapping":
        async with CelerySessionLocal() as writer:
            await writer.execute(
                update(Controller)
                .where(Controller.id == f.controller)
                .values(config={"site_mappings": {"external-site": str(f.sibling)}})
            )
            await writer.commit()
        f.devices[0].raw_data = {"_omada_site_id": "external-site"}
    result = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert result["success"] is True
    async with CelerySessionLocal() as observer:
        row = (
            await observer.execute(select(Device).where(Device.mac_address == f.mac))
        ).scalar_one()
        assert row.controller_id == f.controller and row.name == "Observed own device"
        assert row.site_id == (f.sibling if mode == "same-tenant-site-mapping" else f.site)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "outcomes",
    [
        ("ok", "ok"),
        ("ok", "refused"),
        ("ok", "exception"),
        ("refused", "refused"),
        ("exception", "exception"),
        ("refused", "exception"),
    ],
)
async def test_aggregate_does_not_report_all_success_after_controller_refusal_or_exception(
    inventory, monkeypatch, outcomes
):
    f = inventory
    selected = {str(f.controller): outcomes[0], str(f.peer): outcomes[1]}

    async def result(controller_id):
        mode = selected[controller_id]
        if mode == "exception":
            raise RuntimeError("synthetic-controller-error")
        return {
            "success": mode == "ok",
            "devices_discovered": 7 if mode == "ok" else 0,
            "devices_created": 1 if mode == "ok" else 0,
            "controller_id": controller_id,
            "error": None if mode == "ok" else "discovery_device_scope_conflict",
        }

    monkeypatch.setattr(discovery, "_discover_devices_for_controller", result)
    observed = await discovery._discover_all_devices(str(f.org))
    successful = outcomes.count("ok")
    assert observed["success"] is (successful == 2)
    assert observed["controllers_processed"] == 2
    assert observed["controllers_successful"] == successful
    assert observed["controllers_failed"] == 2 - successful
    assert observed["total_devices_discovered"] == 7 * successful


@pytest.mark.asyncio
async def test_empty_enabled_controller_set_is_an_explicit_no_work_success():
    result = await discovery._discover_all_devices(str(uuid4()))
    assert result["success"] is True and result["controllers_processed"] == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [
        "controller-moved",
        "controller-disabled",
        "controller-deleted",
        "site-moved",
        "site-disabled",
        "org-disabled",
        "org-deleted",
    ],
)
async def test_committed_authority_change_during_adapter_io_refuses_captured_inventory(
    inventory, change
):
    f = inventory
    model, identity, values = {
        "controller-moved": (Controller, f.controller, {"site_id": f.foreign}),
        "controller-disabled": (Controller, f.controller, {"is_active": False}),
        "controller-deleted": (Controller, f.controller, {"deleted_at": datetime.now(UTC)}),
        "site-moved": (Site, f.site, {"organization_id": f.other}),
        "site-disabled": (Site, f.site, {"is_active": False}),
        "org-disabled": (Organization, f.org, {"is_active": False}),
        "org-deleted": (Organization, f.org, {"deleted_at": datetime.now(UTC)}),
    }[change]

    async def committed_change():
        async with CelerySessionLocal() as writer:
            await writer.execute(update(model).where(model.id == identity).values(**values))
            await writer.commit()

    f.before_return = committed_change
    result = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert result["success"] is False and result["error"] == "discovery_device_scope_conflict"
    assert f.adapter_calls == 1
    async with CelerySessionLocal() as observer:
        assert (
            await observer.execute(select(Device.id).where(Device.mac_address == f.mac))
        ).scalars().all() == []
    f.events.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("authority", ["controller", "site", "organization"])
async def test_authority_rows_cannot_change_during_inventory_transaction(
    inventory, monkeypatch, authority
):
    f = inventory
    model, identity, values = {
        "controller": (Controller, f.controller, {"site_id": f.foreign}),
        "site": (Site, f.site, {"organization_id": f.other}),
        "organization": (Organization, f.org, {"is_active": False}),
    }[authority]
    attempts = []

    async def check_independent_write(*_args, **_kwargs):
        async with CelerySessionLocal() as writer:
            await writer.execute(text("SET LOCAL lock_timeout = '100ms'"))
            try:
                await writer.execute(update(model).where(model.id == identity).values(**values))
                await writer.commit()
            except DBAPIError as error:
                attempts.append(getattr(error.orig, "sqlstate", None) == "55P03")
                await writer.rollback()
            else:
                attempts.append(False)

    monkeypatch.setattr(discovery, "_note_unlisted", check_independent_write)
    result = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert result["success"] is True
    assert attempts == [True]
    async with CelerySessionLocal() as observer:
        row = (
            await observer.execute(select(Device).where(Device.mac_address == f.mac))
        ).scalar_one()
        assert row.controller_id == f.controller and row.site_id == f.site
