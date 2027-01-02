# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Jobs that write the same rows do not end each other (E1788, E1791, E1792, E1797, E1800).

The import of a module wrote its rows in the order of its own table, the status pass in
that of the device IDs and the stale sweep in that of the disk. Each keeps what it wrote
until its commit, so two of them could wait for each other, and PostgreSQL ended one:
an import, a status pass or a sweep was lost until its next run. A module with two kinds
of devices took them kind by kind, a restore in the order of its archive and the report of
a scan in that of the addresses; the sync of a controller took its row after its devices.
Real connections; the first job stops after its first row until the other waits for one.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest
from sqlalchemy import delete, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.session import create_test_engine
from app.models.core import Controller, Organization, Site
from app.models.devices import Device, DiscoveredHost
from app.modules.hypervisor.models import ProxmoxNode
from app.modules.hypervisor.module import HypervisorModule
from app.modules.registry import module_registry
from app.modules.voip import tasks as voip_tasks
from app.modules.voip.models import Phone
from app.services import controller_sync, device_sync, discovered_hosts
from app.services.backup import BackupService
from app.services.backup_import import plan_config_import
from app.services.import_export import DataImportExportService
from app.tasks import hypervisor as hypervisor_tasks
from app.tasks import storage as storage_tasks
from app.tasks import sync as sync_tasks


@pytest.fixture
async def cluster(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Any]:
    """Two nodes of one Proxmox cluster, imported before. The device of the node with the
    lower ID has the higher ID, and is behind the other one on the disk."""
    engine = create_test_engine()
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    org, site, controller, tag = uuid4(), uuid4(), uuid4(), uuid4().hex
    nodes, devices = sorted([uuid4(), uuid4()]), sorted([uuid4(), uuid4()], reverse=True)
    old = datetime.now(UTC) - timedelta(hours=2)
    async with factory() as seed:
        seed.add(Organization(id=org, name="Three jobs", slug=tag))
        await seed.flush()
        seed.add(Site(id=site, organization_id=org, name="Main", slug=tag))
        await seed.flush()
        seed.add(
            Controller(
                id=controller,
                site_id=site,
                name="Cluster",
                controller_type="proxmox",
                host="192.0.2.8",
                port=8006,
            )
        )
        await seed.flush()
        for number in (1, 0):
            seed.add(
                ProxmoxNode(
                    id=nodes[number],
                    controller_id=controller,
                    site_id=site,
                    node_name=f"pve{number}",
                    status="online",
                    last_seen=old,
                )
            )
            seed.add(
                Device(
                    id=devices[number],
                    site_id=site,
                    controller_id=controller,
                    external_id=f"pve:{nodes[number]}",
                    name=f"pve{number}",
                    device_type="hypervisor",
                    manufacturer="Proxmox",
                    status="online",
                    last_seen=old,
                )
            )
            await seed.flush()
        await seed.commit()
    monkeypatch.setattr(sync_tasks, "AsyncSessionLocal", factory)
    monkeypatch.setattr(sync_tasks, "_ensure_modules_loaded", AsyncMock())
    monkeypatch.setattr(sync_tasks, "publish_device_event", AsyncMock())
    monkeypatch.setattr(HypervisorModule, "pre_device_sync", AsyncMock())
    monkeypatch.setattr(module_registry, "_modules", {"hypervisor": HypervisorModule()})
    try:
        yield SimpleNamespace(
            factory=factory, devices=devices, nodes=nodes, controller=controller, site=site, org=org
        )
    finally:
        async with factory() as clean:
            await clean.execute(delete(Device).where(Device.controller_id == controller))
            await clean.execute(delete(ProxmoxNode).where(ProxmoxNode.id.in_(nodes)))
            sites = select(Site.id).where(Site.organization_id == org)
            await clean.execute(delete(DiscoveredHost).where(DiscoveredHost.site_id.in_(sites)))
            await clean.execute(delete(Phone).where(Phone.site_id.in_(sites)))
            await clean.execute(delete(Device).where(Device.site_id.in_(sites)))
            await clean.execute(delete(Controller).where(Controller.site_id.in_(sites)))
            await clean.execute(delete(Site).where(Site.organization_id == org))
            await clean.execute(delete(Organization).where(Organization.id == org))
            await clean.commit()
        await engine.dispose()


async def _until_it_waits(cluster: Any, job: asyncio.Task[Any]) -> None:
    async with cluster.factory() as look:
        waits = text(
            "SELECT count(*) FROM pg_stat_activity "
            "WHERE datname = current_database() AND wait_event_type = 'Lock'"
        )
        while not job.done() and not await look.scalar(waits):
            # PostgreSQL keeps the list of its connections for the whole transaction.
            await look.rollback()
            await asyncio.sleep(0.02)


async def _import_beside(
    cluster: Any, monkeypatch: pytest.MonkeyPatch, job: Callable[[], Awaitable[Any]]
) -> tuple[dict[str, Any], Any]:
    """What the import and ``job`` answered. The job starts when the import has written
    its first row; the import goes on when the job waits for a row, or is done."""
    upsert = device_sync._upsert_device
    beside: list[asyncio.Task[Any]] = []

    async def first_then_wait(session: AsyncSession, values: Any, **more: Any) -> UUID | None:
        written = await upsert(session, values, **more)
        if not beside:
            beside.append(asyncio.ensure_future(job()))
            await _until_it_waits(cluster, beside[0])
        return written

    monkeypatch.setattr(device_sync, "_upsert_device", first_then_wait)
    async with asyncio.timeout(30):
        imported = await sync_tasks._sync_module_incremental("hypervisor")
        return imported, (await asyncio.gather(*beside, return_exceptions=True))[0]


async def _statuses(cluster: Any) -> list[str]:
    async with cluster.factory() as session:
        found = await session.execute(
            select(Device.id, Device.status).where(Device.id.in_(cluster.devices))
        )
        by_id = dict(found.tuples().all())
    return [str(by_id[device]) for device in cluster.devices]


async def test_an_import_and_a_status_pass(cluster, monkeypatch) -> None:
    answers = {device: {"status": "online"} for device in cluster.devices}
    imported, saved = await _import_beside(
        cluster, monkeypatch, lambda: sync_tasks._write_device_statuses(answers)
    )
    assert imported["success"] is True, imported
    assert isinstance(saved, list), saved
    assert [row["success"] for row in saved] == [True, True]
    assert await _statuses(cluster) == ["online", "online"]


async def test_an_import_and_the_stale_sweep(cluster, monkeypatch) -> None:
    imported, swept = await _import_beside(
        cluster, monkeypatch, sync_tasks._mark_stale_devices_offline
    )
    assert imported["success"] is True, imported
    assert isinstance(swept, dict) and swept["success"] is True, swept
    # What it left to the import, the import or the next run settles.
    await sync_tasks._mark_stale_devices_offline()
    assert "online" not in await _statuses(cluster)


async def _two_kinds(cluster: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """The module has two kinds of devices, and the first kind has the higher ID."""
    [source] = HypervisorModule().get_device_sources()
    kinds = [replace(source, external_id_prefix=name) for name in ("kind1", "kind2")]
    monkeypatch.setattr(HypervisorModule, "get_device_sources", lambda _: kinds)
    async with cluster.factory() as session:
        for number, kind in enumerate(kinds):
            await session.execute(
                update(Device)
                .where(Device.id == cluster.devices[number])
                .values(external_id=f"{kind.external_id_prefix}:{cluster.nodes[number]}")
            )
        await session.commit()


async def test_an_import_of_two_kinds_and_a_status_pass(cluster, monkeypatch) -> None:
    await _two_kinds(cluster, monkeypatch)
    answers = {device: {"status": "online"} for device in cluster.devices}
    imported, saved = await _import_beside(
        cluster, monkeypatch, lambda: sync_tasks._write_device_statuses(answers)
    )
    assert imported["success"] is True, imported
    assert isinstance(saved, list), saved
    assert await _statuses(cluster) == ["online", "online"]


def _archive(cluster: Any) -> dict[str, Any]:
    """Its devices in another order than that of their IDs."""
    site, controller = str(cluster.site), str(cluster.controller)
    return {
        "sites": [{"id": site, "organization_id": str(cluster.org), "name": "Restored"}],
        "devices": [
            {"id": str(device), "site_id": site, "controller_id": controller, "name": "Restored"}
            for device in cluster.devices
        ],
    }


async def _restore(cluster: Any, how: str, stop: Callable[[Any], Awaitable[None]]) -> None:
    async with cluster.factory() as session:
        run = session.execute

        async def stopping(statement: Any, *args: Any, **more: Any) -> Any:
            answer = await run(statement, *args, **more)
            if "FOR " in str(statement) and "devices.devices" in str(statement):
                await stop(answer)
            return answer

        session.execute = stopping
        if how == "restore":
            service = BackupService(session)
            service.org_id = cluster.org
            await service._restore_data(
                _archive(cluster),
                dry_run=False,
                overwrite_existing=True,
                restore_devices=True,
                restore_users=False,
            )
        else:
            await plan_config_import(
                session,
                _archive(cluster),
                cluster.org,
                overwrite_existing=True,
                dry_run=False,
                controller_secret_fields=(),
            )
            for device in cluster.devices:
                (await session.get(Device, device)).name = "Restored"
        await session.commit()


async def _names(cluster: Any) -> list[str]:
    async with cluster.factory() as session:
        found = await session.scalars(select(Device).where(Device.id.in_(cluster.devices)))
        return [device.name for device in found]


@pytest.mark.parametrize("how", ["restore", "file"])
async def test_a_restore_and_a_status_pass(cluster, how) -> None:
    answers = {device: {"status": "offline"} for device in cluster.devices}
    beside: list[asyncio.Task[Any]] = []

    async def stop(_: Any) -> None:
        if not beside:
            beside.append(asyncio.ensure_future(sync_tasks._write_device_statuses(answers)))
            await _until_it_waits(cluster, beside[0])

    async with asyncio.timeout(30):
        await _restore(cluster, how, stop)
        saved = await beside[0]
    assert [row["success"] for row in saved] == [True, True]
    assert await _names(cluster) == ["Restored", "Restored"]
    assert await _statuses(cluster) == ["offline", "offline"]


@pytest.mark.parametrize("how", ["restore", "file"])
async def test_a_restore_and_an_import_that_adds_a_device(cluster, monkeypatch, how) -> None:
    """The new device needs its site and its controller, which the restore has taken."""
    async with cluster.factory() as session:
        await session.execute(delete(Device).where(Device.id == cluster.devices[1]))
        await session.commit()
    added, cluster.devices[:] = cluster.devices[1], cluster.devices[:1]
    stop = AsyncMock()
    imported, restored = await _import_beside(
        cluster, monkeypatch, lambda: _restore(cluster, how, stop)
    )
    assert imported["success"] is True, imported
    assert restored is None, restored
    assert stop.await_count, added
    assert await _names(cluster) == ["Restored"]
    async with cluster.factory() as session:
        here = await session.scalars(
            select(Device.name).where(Device.controller_id == cluster.controller)
        )
        assert len(list(here)) == 2


@pytest.mark.parametrize("how", ["restore", "file"])
async def test_a_restore_that_waits_holds_nothing_a_discovery_needs(cluster, how) -> None:
    """A discovery takes its controller, then the sites, then the devices."""
    async with cluster.factory() as discovery:
        await discovery.execute(
            select(Controller.id)
            .where(Controller.id == cluster.controller)
            .with_for_update(read=True)
        )
        restored = asyncio.ensure_future(_restore(cluster, how, AsyncMock()))
        async with asyncio.timeout(30):
            await _until_it_waits(cluster, restored)
            assert not restored.done()
            for model, ids in ((Site, [cluster.site]), (Device, cluster.devices)):
                await discovery.execute(
                    select(model.id).where(model.id.in_(ids)).with_for_update(nowait=True)
                )
            await discovery.commit()
            await restored
    assert await _names(cluster) == ["Restored", "Restored"]


@pytest.mark.parametrize("how", ["restore", "file"])
async def test_a_restore_and_the_report_of_a_scan(cluster, monkeypatch, how) -> None:
    """The scan reads its hosts in the order of the addresses, not of their devices' IDs."""
    now = datetime.now(UTC)
    async with cluster.factory() as session:
        for number, device in enumerate(cluster.devices, start=1):
            await session.execute(
                update(Device).where(Device.id == device).values(controller_id=None)
            )
            session.add(
                DiscoveredHost(
                    site_id=cluster.site,
                    organization_id=cluster.org,
                    ip_address=f"192.0.2.{number}",
                    first_seen=now,
                    last_seen=now,
                    is_adopted=True,
                    adopted_device_id=device,
                )
            )
        await session.commit()
    take, beside = discovered_hosts._lock_device, []

    async def first_then_wait(session: AsyncSession, device: Device) -> None:
        await take(session, device)
        if not beside:
            beside.append(asyncio.ensure_future(_restore(cluster, how, AsyncMock())))
            await _until_it_waits(cluster, beside[0])

    monkeypatch.setattr(discovered_hosts, "_lock_device", first_then_wait)
    async with asyncio.timeout(30), cluster.factory() as session:
        summary = await discovered_hosts.upsert_batch(
            session,
            site_id=cluster.site,
            organization_id=cluster.org,
            discovered_by_agent_id=None,
            hosts=[{"ip_address": "192.0.2.1"}, {"ip_address": "192.0.2.2"}],
        )
        await session.commit()
        await beside[0]
    assert (summary["updated"], summary["skipped"]) == (2, 0), summary
    assert await _names(cluster) == ["Restored", "Restored"]


@pytest.mark.parametrize("how", ["restore", "file"])
async def test_a_restore_and_the_sync_of_a_controller(cluster, monkeypatch, how) -> None:
    """It writes the devices, and the version of the controller after them."""
    beside: list[asyncio.Task[Any]] = []

    async def details(session: AsyncSession, _: Any, controller: Controller, __: Any) -> Any:
        await session.execute(
            update(Device).where(Device.controller_id == controller.id).values(cpu_usage_percent=7)
        )
        beside.append(asyncio.ensure_future(_restore(cluster, how, AsyncMock())))
        await _until_it_waits(cluster, beside[0])
        return {}

    monkeypatch.setattr(controller_sync, "_sync_device_details", details)
    adapter = SimpleNamespace(get_system_info=AsyncMock(return_value={"version": "9.1"}))
    parts = ("ports", "networks", "wifi", "profiles", "lags", "topology", "clients")
    async with asyncio.timeout(30), cluster.factory() as session:
        controller = await session.get(Controller, cluster.controller)
        summary = await controller_sync._write_deep_sync(
            session, adapter, controller, cluster.site, **{f"sync_{part}": False for part in parts}
        )
        await beside[0]
    assert summary["controller_meta"].get("synced") is True, summary
    assert await _names(cluster) == ["Restored", "Restored"]
    async with cluster.factory() as session:
        stored = await session.get(Controller, cluster.controller)
        assert stored.config["runtime_status"] == {"version": "9.1"}


@pytest.mark.parametrize("how", ["restore", "file"])
async def test_a_restore_of_devices_that_have_another_controller_here(cluster, how) -> None:
    """The archive names neither that controller nor the other site it is mapped to. Both
    are taken in the order of a discovery, which holds one of them when the restore comes."""
    other, second = uuid4(), uuid4()
    async with cluster.factory() as session:
        session.add(Site(id=second, organization_id=cluster.org, name="Second", slug=uuid4().hex))
        await session.flush()
        session.add(
            Controller(
                id=other,
                site_id=second,
                name="Its controller now",
                controller_type="proxmox",
                host="192.0.2.9",
                port=8006,
                site_mappings={"one": str(cluster.site)},
            )
        )
        await session.flush()
        await session.execute(
            update(Device).where(Device.id.in_(cluster.devices)).values(controller_id=other)
        )
        await session.commit()
    async with cluster.factory() as discovery:
        await discovery.execute(
            select(Controller.id).where(Controller.id == other).with_for_update(read=True)
        )
        restored = asyncio.ensure_future(_restore(cluster, how, AsyncMock()))
        async with asyncio.timeout(30):
            await _until_it_waits(cluster, restored)
            assert not restored.done()
            sites = select(Site.id).where(Site.id.in_([second, cluster.site]))
            await discovery.execute(sites.order_by(Site.id).with_for_update(nowait=True))
            await discovery.commit()
            await restored
    assert await _names(cluster) == ["Restored", "Restored"]


async def test_a_phone_that_waits_for_its_device_is_not_held(cluster) -> None:
    """A restore holds the devices, and asks for the phones after them (E1799)."""
    phone = uuid4()
    async with cluster.factory() as session:
        session.add(Phone(id=phone, site_id=cluster.site, name="Desk", status="offline"))
        await session.flush()
        await session.execute(
            update(Device)
            .where(Device.id == cluster.devices[0])
            .values(external_id=f"voip_phone:{phone}", status="offline")
        )
        await session.commit()

    async def refused() -> None:
        async with cluster.factory() as session:
            await voip_tasks._phone_refused_login(session, await session.get(Phone, phone))

    async with asyncio.timeout(30), cluster.factory() as restore:
        its_device = select(Device.id).where(Device.id == cluster.devices[0])
        await restore.execute(its_device.with_for_update(key_share=True))
        poll = asyncio.ensure_future(refused())
        await _until_it_waits(cluster, poll)
        assert not poll.done()
        held = select(Phone.status).where(Phone.id == phone).with_for_update(nowait=True)
        assert await restore.scalar(held) == "online"
        await restore.commit()
        await poll
    assert (await _statuses(cluster))[0] == "online"


async def test_a_module_that_names_no_sources_is_left_out_alone(cluster, monkeypatch) -> None:
    """The import of all others goes on, and the failure counts for that module (E1798)."""
    broken = SimpleNamespace(
        id="broken", pre_device_sync=AsyncMock(), get_device_sources=lambda: [None]
    )
    modules = {"broken": broken, "hypervisor": HypervisorModule()}
    monkeypatch.setattr(module_registry, "_modules", modules)
    monkeypatch.setattr(device_sync, "_failure_counts", {})
    monkeypatch.setattr(device_sync, "_cooldown_until", {})
    async with cluster.factory() as session:
        done = await device_sync.DeviceSyncService.sync_all(session)
        await session.commit()
    assert list(done["errors"]) == ["broken"], done
    assert device_sync._failure_counts == {"broken": 1}
    assert await _statuses(cluster) != ["offline", "offline"]


async def _adopted(cluster: Any, *, mac: str | None = None) -> None:
    """Both devices as hosts of the site that a scan found at 192.0.2.1 and .2."""
    now = datetime.now(UTC)
    async with cluster.factory() as session:
        for number, device in enumerate(cluster.devices, start=1):
            session.add(
                DiscoveredHost(
                    site_id=cluster.site,
                    organization_id=cluster.org,
                    ip_address=f"192.0.2.{number}",
                    mac_address=f"{mac}{number}" if mac else None,
                    first_seen=now,
                    last_seen=now,
                    is_adopted=True,
                    adopted_device_id=device,
                )
            )
        await session.commit()


async def _report(cluster: Any) -> dict[str, Any]:
    async with cluster.factory() as session:
        summary = await discovered_hosts.upsert_batch(
            session,
            site_id=cluster.site,
            organization_id=cluster.org,
            discovered_by_agent_id=None,
            hosts=[{"ip_address": "192.0.2.1"}, {"ip_address": "192.0.2.2"}],
        )
        await session.commit()
        return summary


async def test_the_report_of_a_scan_does_not_wait_for_a_slow_controller(cluster) -> None:
    """An adoption holds its device while the controller answers. The report does not write
    a device that has a controller."""
    await _adopted(cluster, mac="02:00:5e:00:53:0")
    async with cluster.factory() as adoption:
        its_device = select(Device.id).where(Device.id == cluster.devices[0])
        await adoption.execute(its_device.with_for_update())
        async with asyncio.timeout(10):
            summary = await _report(cluster)
        await adoption.rollback()
    assert (summary["updated"], summary["skipped"]) == (2, 0), summary


async def test_a_report_that_may_adopt_takes_its_site_first(cluster) -> None:
    """A restore holds the site, and asks for the devices of the report after it."""
    await _adopted(cluster)
    async with cluster.factory() as session:
        settings = {"auto_adopt_known_vendors": True}
        await session.execute(
            update(Site)
            .where(Site.id == cluster.site)
            .values(settings=settings, subnets=[{"cidr": "192.0.2.0/24"}])
        )
        await session.commit()
    async with asyncio.timeout(30), cluster.factory() as restore:
        its_site = select(Site.id).where(Site.id == cluster.site)
        await restore.execute(its_site.with_for_update(key_share=True))
        report = asyncio.ensure_future(_report(cluster))
        await _until_it_waits(cluster, report)
        assert not report.done()
        held = select(Device.id).where(Device.id.in_(cluster.devices))
        await restore.execute(held.with_for_update(nowait=True))
        await restore.commit()
        assert (await report)["updated"] == 2


async def test_the_rollback_of_an_import_takes_the_controllers_first(cluster) -> None:
    """The sync of a controller holds it, and a VLAN it adds needs the site."""
    models = {"sites": Site, "controllers": Controller, "devices": Device}
    created = {
        "sites": [cluster.site],
        "controllers": [cluster.controller],
        "devices": list(cluster.devices),
    }

    async def rollback() -> list[str]:
        async with cluster.factory() as session:
            return await DataImportExportService._held_by_others(session, models, created)

    async with asyncio.timeout(30), cluster.factory() as sync:
        own_row = select(Controller.id).where(Controller.id == cluster.controller)
        await sync.execute(own_row.with_for_update(key_share=True))
        job = asyncio.ensure_future(rollback())
        await _until_it_waits(cluster, job)
        assert not job.done()
        its_site = select(Site.id).where(Site.id == cluster.site)
        await sync.execute(its_site.with_for_update(key_share=True, read=True, nowait=True))
        await sync.commit()
        await job


@pytest.mark.parametrize("kind", ["hypervisor", "storage"])
async def test_a_health_poll_takes_its_controllers_by_id(cluster, monkeypatch, kind) -> None:
    """The one with the higher ID is first on the disk."""
    tasks = {"hypervisor": hypervisor_tasks, "storage": storage_tasks}[kind]
    maker = {"hypervisor": "proxmox", "storage": "truenas"}[kind]
    low, high = sorted([uuid4(), uuid4()])
    async with cluster.factory() as session:
        for controller in (high, low):
            session.add(
                Controller(
                    id=controller,
                    site_id=cluster.site,
                    name=f"{kind} {controller}",
                    controller_type=maker,
                    host="192.0.2.7",
                    port=8006,
                )
            )
            await session.flush()
        await session.commit()
    monkeypatch.setattr(
        "app.services.adapter_proxmox_vm.build_proxmox_adapter",
        AsyncMock(side_effect=OSError("not there")),
    )
    monkeypatch.setattr(
        "app.modules.storage.providers.read_controller_storage", AsyncMock(return_value=None)
    )
    monkeypatch.setattr("app.core.events.get_event_bus", lambda: AsyncMock())
    monkeypatch.setattr(tasks, "CelerySessionLocal", cluster.factory)
    async with asyncio.timeout(60), cluster.factory() as restore:
        rows = select(Controller.id).where(Controller.id == low)
        await restore.execute(rows.with_for_update(key_share=True))
        poll = asyncio.ensure_future(getattr(tasks, f"_poll_{kind}_health")())
        await _until_it_waits(cluster, poll)
        assert not poll.done()
        rows = select(Controller.id).where(Controller.id == high)
        await restore.execute(rows.with_for_update(key_share=True, nowait=True))
        await restore.commit()
        assert (await poll)["polled"] >= 2


async def test_the_sync_of_a_controller_reads_its_devices_anew(cluster) -> None:
    """They were loaded before the controller was asked, and written back as they were."""
    async with cluster.factory() as session:
        controller = await session.get(Controller, cluster.controller)
        for device in await session.scalars(select(Device).where(Device.site_id == cluster.site)):
            device.mac_address = f"02:00:5e:00:53:{device.name[-1]}0"
        await session.commit()
        async with cluster.factory() as page:
            await page.execute(
                update(Device)
                .where(Device.id == cluster.devices[0])
                .values(device_metadata={"rack": "R4"})
            )
            await page.commit()
        devices = await controller_sync._mac_index(session, controller)
        assert devices["02:00:5E:00:53:00"].device_metadata == {"rack": "R4"}


async def test_one_module_may_give_its_sources_one_by_one(cluster, monkeypatch) -> None:
    sources = HypervisorModule().get_device_sources()
    monkeypatch.setattr(HypervisorModule, "get_device_sources", lambda _self: iter(sources))
    async with cluster.factory() as session:
        done = await device_sync.DeviceSyncService.sync_module(session, "hypervisor")
        await session.commit()
    assert done["success"] is True, done
    assert done["total"] == 2, done
