# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A site is not deleted while something is being added to it, nor the other way (E488).

The delete counted what was saved, and an addition looked for a site that was not deleted
yet: at the same moment both went through, and the new controller or device was left in a
deleted site. Real connections and committed rows; they are removed after.
Recorders, cameras, PBXs and phones take no other way (review of 381594cea).
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Awaitable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import settings
from app.core.private_files import write_private
from app.core.security import create_access_token
from app.db.session import create_test_engine, get_session
from app.db.session import engine as shared_engine
from app.main import app
from app.models.core import Controller, Organization, Site, User
from app.models.devices import Device
from app.models.import_export import ImportJob, JobStatus
from app.modules.cameras.models import NVR, Camera
from app.modules.cameras.service import CameraService, NVRDiscoveryService, NVRService
from app.modules.firewall.models import GatewayConnection
from app.modules.firewall.module import FirewallModule
from app.modules.voip.models import PBX, Phone
from app.modules.voip.service import VoIPService
from app.plugins.sdk import DeviceSDK
from app.services.brain_vpn import BrainVPNService
from app.services.device_migration import DeviceMigrationService
from app.services.device_sync import DeviceSyncService
from app.services.discovered_hosts import _maybe_auto_adopt_for_site
from app.services.import_export import DataImportExportService
from app.services.organization import OrganizationService
from app.services.site_contents import hold_live_site
from tests.account_helpers import client_from, fresh_address


@pytest.fixture
async def race(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Any]:
    engine = create_test_engine()
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    org, site, main, user, tag = uuid4(), uuid4(), uuid4(), uuid4(), uuid4().hex
    async with factory() as seed:
        seed.add(Organization(id=org, name="Site race", slug=tag))
        await seed.flush()
        adopts = {"auto_adopt_known_vendors": True}
        seed.add(Site(id=site, organization_id=org, name="Branch", slug=tag, settings=adopts))
        seed.add(Site(id=main, organization_id=org, name="Main", slug=uuid4().hex))
        seed.add(
            User(
                id=user,
                organization_id=org,
                email=f"{tag}@example.com",
                username=tag,
                hashed_password="!",
                role="org_admin",
                is_active=True,
                is_verified=True,
                token_version=1,
            )
        )
        await seed.commit()

    async def session() -> Any:
        async with factory() as db:
            yield db
            await db.commit()

    monkeypatch.setitem(app.dependency_overrides, get_session, session)
    token = create_access_token(str(user), token_version=1, expires_delta=timedelta(minutes=5))
    client = client_from(fresh_address())
    client.headers["Authorization"] = f"Bearer {token}"
    try:
        yield SimpleNamespace(factory=factory, client=client, org=org, site=site, main=main)
    finally:
        await client.aclose()
        async with factory() as clean:
            sites = (await clean.scalars(select(Site.id).where(Site.organization_id == org))).all()
            for model in (Device, Controller, Phone, PBX, Camera, NVR):
                await clean.execute(delete(model).where(model.site_id.in_(sites)))
            await clean.execute(delete(Site).where(Site.id.in_(sites)))
            await clean.execute(delete(GatewayConnection).where(GatewayConnection.org_id == org))
            await clean.execute(delete(User).where(User.organization_id == org))
            await clean.execute(delete(Organization).where(Organization.id == org))
            await clean.commit()
        await engine.dispose()
        # The first connection test of a new controller runs after the answer, on the app's
        # own engine: its connection belongs to this test's event loop.
        await shared_engine.dispose()


async def _meets(
    race: Any, holder: AsyncSession, request: Awaitable[Any], *, free: UUID | None = None
) -> Any:
    """The answer to a request sent while ``holder`` is not saved yet: it waits for it, and
    does not hold the site ``free`` meanwhile, which ``holder`` may need next."""
    pid = await holder.scalar(text("SELECT pg_backend_pid()"))
    sent = asyncio.ensure_future(request)
    async with race.factory() as watch, asyncio.timeout(20):
        while not sent.done() and not await watch.scalar(
            text("SELECT count(*) FROM pg_stat_activity WHERE :pid = ANY(pg_blocking_pids(pid))"),
            {"pid": pid},
        ):
            await watch.rollback()
            await asyncio.sleep(0.05)
        next_one = select(Site.id).where(Site.id == free).with_for_update(skip_locked=True)
        got = await holder.scalar(next_one)
        await holder.commit()
        answer = await sent
    assert got == free, "the request held that site while it waited"
    return answer


async def test_a_delete_waits_for_a_controller_being_added(race) -> None:
    async with race.factory() as adding:
        adding.add(
            Controller(
                id=uuid4(),
                site_id=race.site,
                name="New",
                controller_type="omada",
                host="10.77.0.5",
                port=8043,
                config={},
            )
        )
        await adding.flush()
        answer = await _meets(race, adding, race.client.delete(f"/api/v1/sites/{race.site}"))
    assert answer.status_code == 409, answer.text
    assert "1 controller (New)" in answer.text


@pytest.mark.parametrize("added", ["controller", "device", "devices"])
async def test_nothing_is_added_to_a_site_being_deleted(race, added: str) -> None:
    device = {"name": "New", "ip_address": "10.77.0.6", "device_type": "switch"}
    device |= {"site_id": str(race.site), "driver_id": "generic"}
    url, body = {
        "controller": (
            "/api/v1/controllers/",
            {
                "site_id": str(race.site),
                "name": "New",
                "controller_type": "omada",
                "host": "10.77.0.5",
                "port": 8043,
                "username": "admin",
                "password": "owned-password",
            },
        ),
        "device": ("/api/v1/discovery/adopt", device),
        "devices": ("/api/v1/discovery/adopt/bulk", {"devices": [device]}),
    }[added]
    async with race.factory() as deleting:
        site = await deleting.scalar(select(Site).where(Site.id == race.site).with_for_update())
        site.deleted_at = datetime.now(UTC)
        await deleting.flush()
        answer = await _meets(race, deleting, race.client.post(url, json=body))
    if added == "devices":
        assert answer.json()["succeeded"] == 0, answer.text
    else:
        assert answer.status_code == 404, answer.text
    assert "Site not found" in answer.text
    async with race.factory() as db:
        for model in (Controller, Device):
            assert await db.scalar(select(model.id).where(model.site_id == race.site)) is None


class _Camera:
    """The device answered; nothing is contacted."""

    def get_rtsp_url(self, **_kwargs: Any) -> str:
        return "rtsp://10.77.0.7:554/1"

    async def disconnect(self) -> None:
        return None


def _addition(kind: str, race: Any, db: AsyncSession, phone: Phone) -> Awaitable[Any]:
    row = {"site_id": race.site, "name": "New", "ip_address": "10.77.0.7"}
    owned = {**row, "organization_id": race.org}
    device = {"site_id": race.site, "organization_id": race.org, "host": "10.77.0.7", "port": 80}
    device |= {"username": "admin", "password": "owned-password"}
    host = {"ip_address": "10.77.0.7", "mac_address": "02:00:00:00:00:07"}
    host |= {"recommended_driver": "omada", "vendor_confidence": 95}
    voip = VoIPService(db, organization_id=race.org)
    return {
        "camera": lambda: CameraService(db).create_camera(owned),
        "recorder": lambda: NVRService(db).create_nvr(owned),
        "imported recorder": lambda: NVRDiscoveryService(db).import_nvr(**device),
        "imported camera": lambda: NVRDiscoveryService(db).import_standalone_camera(**device),
        "phone": lambda: voip.create_phone(row),
        "found phone": lambda: voip.upsert_discovered_phone(race.site, "10.77.0.7", None, None),
        "moved phone": lambda: DeviceMigrationService(db, race.org).migrate_phone(
            phone.id, race.site
        ),
        "PBX": lambda: voip.create_pbx({**row, "pbx_type": "freepbx"}),
        "adopted host": lambda: _maybe_auto_adopt_for_site(
            db, site_id=race.site, organization_id=race.org, hosts=[host]
        ),
    }[kind]()


@pytest.mark.parametrize(
    "kind",
    [
        "camera",
        "recorder",
        "imported recorder",
        "imported camera",
        "phone",
        "found phone",
        "moved phone",
        "PBX",
        "adopted host",
    ],
)
async def test_nothing_of_a_module_is_added_to_a_site_being_deleted(
    race, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """The site was looked up, or not at all, and held by nobody at the insert."""

    async def channels(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {"nvr": {"serial_number": "S1"}, "channels": [{"channel_id": 1}], "storage": {}}

    async def tested(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {"success": True, "device_type": "ip_camera", "serial_number": "S2"}

    async def connected(*_args: Any, **_kwargs: Any) -> _Camera:
        return _Camera()

    monkeypatch.setattr(NVRDiscoveryService, "discover_channels", channels)
    monkeypatch.setattr(NVRDiscoveryService, "test_connection", tested)
    monkeypatch.setattr(NVRDiscoveryService, "_connect_autodetect", connected)
    phone = Phone(id=uuid4(), site_id=race.main, name="Desk", ip_address="10.77.0.8")
    async with race.factory() as seed:
        seed.add(phone)
        await seed.commit()

    async with race.factory() as deleting, race.factory() as adding:
        site = await deleting.scalar(select(Site).where(Site.id == race.site).with_for_update())
        site.deleted_at = datetime.now(UTC)
        await deleting.flush()
        with pytest.raises(HTTPException, match="Site not found") as refused:
            await _meets(race, deleting, _addition(kind, race, adding, phone))
        assert refused.value.status_code == 404
    async with race.factory() as db:
        for model in (Device, Phone, PBX, Camera, NVR):
            assert await db.scalar(select(model.id).where(model.site_id == race.site)) is None


@pytest.mark.parametrize("method", ["POST", "PATCH", "PUT"])
async def test_a_site_being_deleted_is_not_mapped_to(race, method: str) -> None:
    """A controller of another site brings its devices into it (review of a6b115aa0)."""
    row = Controller(
        id=uuid4(),
        site_id=race.main,
        name="Central",
        controller_type="omada",
        host="10.77.0.5",
        port=8043,
        config={},
    )
    async with race.factory() as seed:
        seed.add(row)
        await seed.commit()
    mappings = {"remote-1": str(race.site)}
    new = {"site_id": str(race.main), "name": "New", "controller_type": "omada"}
    new |= {"host": "10.77.0.6", "port": 8043, "username": "admin", "password": "owned-password"}
    url, body = {
        "POST": ("/api/v1/controllers/", {**new, "site_mappings": mappings}),
        "PATCH": (f"/api/v1/controllers/{row.id}", {"site_mappings": mappings}),
        "PUT": (f"/api/v1/controllers/{row.id}/site-mappings", mappings),
    }[method]
    async with race.factory() as deleting:
        site = await deleting.scalar(select(Site).where(Site.id == race.site).with_for_update())
        site.deleted_at = datetime.now(UTC)
        await deleting.flush()
        answer = await _meets(race, deleting, race.client.request(method, url, json=body))
    assert answer.status_code == 400 and "not found" in answer.text, answer.text


async def test_an_import_leaves_nothing_in_a_site_being_deleted(race) -> None:
    """The site is imported as a new one, with everything in it, as after the delete
    (reviews of a6b115aa0 and dcb91e0ef)."""
    there = {"site_id": str(race.site), "name": "New"}
    entities = {
        "sites": [{"id": str(race.site), "name": "Branch"}],
        "controllers": [{**there, "controller_type": "omada", "host": "10.77.0.5", "port": 8043}],
        "devices": [{**there, "device_type": "switch"}],
    }
    async with race.factory() as deleting, race.factory() as adding:
        site = await deleting.scalar(select(Site).where(Site.id == race.site).with_for_update())
        site.deleted_at = datetime.now(UTC)
        await deleting.flush()
        result = await _meets(
            race,
            deleting,
            DataImportExportService._import_freesdn(
                adding, {"entities": entities}, "skip", race.org
            ),
        )
        await adding.commit()
    assert (result["imported"], result["failed"]) == (3, 0), result
    async with race.factory() as db:
        [new] = await db.scalars(
            select(Site.id).where(Site.id.in_(result["rollback_data"]["sites"]))
        )
        for model in (Controller, Device):
            assert (await db.scalars(select(model.site_id))).all().count(race.site) == 0
            assert await db.scalar(select(model.name).where(model.site_id == new)) == "New"


@pytest.mark.parametrize("kind", ["controller", "devices", "import"])
async def test_a_request_for_two_sites_holds_them_in_the_order_of_their_ids(
    race, kind: str
) -> None:
    """A change of a user's sites holds them in that order too; in another one, the two
    waited for each other until the database ended one (review of dcb91e0ef)."""
    low, high = sorted((race.site, race.main))
    devices = [
        {
            "name": "New",
            "ip_address": f"10.77.0.{number}",
            "device_type": "switch",
            "site_id": str(site),
            "driver_id": "generic",
        }
        for number, site in ((6, high), (7, low))
    ]
    controller = {
        "site_id": str(high),
        "site_mappings": {"remote-1": str(low)},
        "name": "New",
        "controller_type": "omada",
        "host": "10.77.0.5",
        "port": 8043,
        "username": "admin",
        "password": "owned-password",
    }
    entities = {
        "sites": [{"id": str(site), "name": "Here"} for site in (high, low)],
        "devices": devices,
    }
    async with race.factory() as holder, race.factory() as adding:
        await holder.execute(select(Site.id).where(Site.id == low).with_for_update())
        request: Awaitable[Any]
        if kind == "controller":
            request = race.client.post("/api/v1/controllers/", json=controller)
        elif kind == "devices":
            request = race.client.post("/api/v1/discovery/adopt/bulk", json={"devices": devices})
        else:
            request = DataImportExportService._import_freesdn(
                adding, {"entities": entities}, "skip", race.org
            )
        answer = await _meets(race, holder, request, free=high)
        await adding.commit()
    if kind == "controller":
        assert answer.status_code == 201, answer.text
    elif kind == "devices":
        assert answer.json()["succeeded"] == 2, answer.text
    else:
        assert (answer["imported"], answer["skipped"]) == (2, 2), answer


@pytest.mark.parametrize("method", ["PATCH", "PUT"])
async def test_a_mapping_waits_for_its_controller_before_it_holds_a_site(race, method: str) -> None:
    """The controller, then the sites, in every request (review of dcb91e0ef)."""
    row = Controller(
        id=uuid4(),
        site_id=race.main,
        name="Central",
        controller_type="omada",
        host="10.77.0.5",
        port=8043,
        config={},
    )
    async with race.factory() as seed:
        seed.add(row)
        await seed.commit()
    mappings = {"remote-1": str(race.site)}
    url, body = {
        "PATCH": (f"/api/v1/controllers/{row.id}", {"site_mappings": mappings}),
        "PUT": (f"/api/v1/controllers/{row.id}/site-mappings", mappings),
    }[method]
    async with race.factory() as saving:
        await saving.execute(select(Controller.id).where(Controller.id == row.id).with_for_update())
        request = race.client.request(method, url, json=body)
        answer = await _meets(race, saving, request, free=race.site)
    assert answer.status_code == 200, answer.text


async def test_an_import_that_loses_its_wait_says_try_again(race, tmp_path: Path) -> None:
    """Whether the database ends the wait for a site at a timeout or to break a deadlock,
    the job fails with a reason, and nothing is imported (review of dcb91e0ef)."""
    entities = {
        "sites": [{"id": str(race.site), "name": "Branch"}],
        "devices": [{"site_id": str(race.site), "name": "New", "device_type": "switch"}],
    }
    path = tmp_path / "export.json"
    write_private(path, json.dumps({"entities": entities}).encode())
    async with race.factory() as holder, race.factory() as adding:
        await holder.execute(select(Site.id).where(Site.id == race.site).with_for_update())
        job = ImportJob(organization_id=race.org, source_format="freesdn", file_path=str(path))
        adding.add(job)
        await adding.flush()
        await adding.execute(text("SET LOCAL lock_timeout = '200ms'"))
        with pytest.raises(RuntimeError, match="Try again"):
            await DataImportExportService.run_import(adding, job.id)
        assert job.status == JobStatus.FAILED
        assert "nothing was imported" in (job.error_message or "")
        assert await adding.scalar(select(Device.id).where(Device.site_id == race.site)) is None


async def test_a_module_s_device_gets_no_site_being_deleted(race) -> None:
    """A gateway without a site has its device in the organization's first one: the next
    sync takes the next site (review of 7f1e26290)."""
    gateway = GatewayConnection(
        id=uuid4(), org_id=race.org, name="Edge", vendor="opnsense", host="10.77.0.9", port=443
    )
    async with race.factory() as seed:
        seed.add(gateway)
        await seed.commit()
    [source] = [
        s for s in FirewallModule().get_device_sources() if s.external_id_prefix == "gateway"
    ]

    def sync(db: AsyncSession, *sites: UUID) -> Awaitable[Any]:
        owners = dict.fromkeys(sites, race.org)
        return DeviceSyncService._sync_source_batch(db, source, set(sites), sites[0], owners)

    async def stored() -> Any:
        async with race.factory() as db:
            key = Device.external_id == f"gateway:{gateway.id}"
            return await db.scalar(select(Device.site_id).where(key))

    async with race.factory() as deleting, race.factory() as adding:
        site = await deleting.scalar(select(Site).where(Site.id == race.site).with_for_update())
        site.deleted_at = datetime.now(UTC)
        await deleting.flush()
        await _meets(race, deleting, sync(adding, race.site, race.main))
        await adding.commit()
    assert await stored() is None
    async with race.factory() as adding:
        await sync(adding, race.main)
        await adding.commit()
    assert await stored() == race.main


async def test_a_plugin_s_device_is_refused_in_a_site_being_deleted(race) -> None:
    """(review of 7f1e26290)"""
    async with race.factory() as deleting, race.factory() as adding:
        site = await deleting.scalar(select(Site).where(Site.id == race.site).with_for_update())
        site.deleted_at = datetime.now(UTC)
        await deleting.flush()
        devices = DeviceSDK("race-probe", ["devices.read", "devices.register"], race.org, adding)
        new = {"external_id": "plugin.race-probe:1", "name": "New", "device_type": "switch"}
        with pytest.raises(PermissionError, match="site_id does not belong"):
            await _meets(race, deleting, devices.register_device({**new, "site_id": race.site}))
    async with race.factory() as db:
        assert await db.scalar(select(Device.id).where(Device.site_id == race.site)) is None


@pytest.mark.parametrize("meanwhile", ["changed", "deleted"])
@pytest.mark.parametrize("flow", ["import", "subnets"])
async def test_a_site_is_free_while_its_firewall_is_asked(
    race, monkeypatch: pytest.MonkeyPatch, flow: str, meanwhile: str
) -> None:
    """The VPN import and the subnet sync held the site while they read from the firewall:
    whoever changed the site then waited for that, and gave up after five seconds. What is
    changed meanwhile counts."""
    brain = Controller(
        id=uuid4(),
        site_id=race.site,
        name="Edge",
        controller_type="opnsense",
        host="10.77.0.9",
        port=443,
        config={},
    )
    by_hand = {"cidr": "192.0.2.0/24", "name": "By hand"}
    async with race.factory() as seed:
        seed.add(brain)
        await seed.commit()

    def answers(data: Any) -> Any:
        async def answer() -> Any:
            async with race.factory() as other:
                await other.execute(text("SET LOCAL lock_timeout = '1s'"))
                site = await other.get(Site, race.site)
                if meanwhile == "deleted":
                    site.deleted_at = datetime.now(UTC)
                else:
                    site.subnets = [by_hand]
                await other.commit()
            return SimpleNamespace(success=True, data=data, error=None)

        return answer

    async def closed() -> None:
        return None

    async def connect(_controller: Any) -> Any:
        server = {"uuid": "wg-1", "name": "wg0", "listen_port": 51820, "public_key": "synthetic"}
        lan = {"name": "LAN", "device": "vtnet1", "enabled": True, "is_wan": False}
        wan = {"name": "WAN", "device": "vtnet0", "enabled": True, "is_wan": True}
        lan |= {"ipv4_address": "10.251.1.1", "ipv4_subnet": "24"}
        wan |= {"ipv4_address": "10.250.0.11", "ipv4_subnet": "24"}
        return SimpleNamespace(
            get_wireguard_servers=answers({"servers": [server]}),
            get_interfaces=answers([lan, wan]),
            disconnect=closed,
        )

    monkeypatch.setattr("app.services.brain_vpn._get_adapter_for_controller", connect)
    async with race.factory() as db:
        service = BrainVPNService(db)
        # As the request has it already: what is written goes by the site of now.
        seen = await db.get(Site, race.site)
        flows = {
            "import": lambda: service.import_from_brain(brain.id, race.org, "wireguard", "wg-1"),
            "subnets": lambda: service.sync_subnets_from_brain(brain.id, race.org),
        }
        if meanwhile == "deleted":
            with pytest.raises(ValueError, match="Site not found"):
                await flows[flow]()
        else:
            await flows[flow]()
            found = ["10.251.1.0/24"] if flow == "subnets" else []
            assert [one["cidr"] for one in seen.subnets] == ["192.0.2.0/24", *found]
        await db.rollback()


@pytest.mark.parametrize("kind", ["grant", "quota", "vpn"])
async def test_what_only_reads_a_site_does_not_wait_for_what_is_added_to_it(
    race, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """A change of a user's sites, the count for a quota and a VPN import asked for the
    site or the organization alone. They waited for a running import, and held up every
    insert while they went on (review of 7f1e26290)."""
    member = uuid4()
    async with race.factory() as seed:
        seed.add(
            User(
                id=member,
                organization_id=race.org,
                email=f"{member.hex}@example.com",
                username=member.hex,
                hashed_password="!",
                role="viewer",
                is_active=True,
                is_verified=True,
            )
        )
        await seed.commit()
    monkeypatch.setattr(settings, "ENFORCE_ORG_QUOTAS", True)
    async with race.factory() as adding, race.factory() as other:
        adding.add(Site(organization_id=race.org, name="New", slug=uuid4().hex))
        adding.add(Device(name="New", device_type="switch", site_id=race.site))
        await adding.flush()
        async with asyncio.timeout(10):
            if kind == "grant":
                await hold_live_site(adding, race.site)
                granted = await race.client.post(
                    f"/api/v1/organizations/{race.org}/site-access",
                    json={"user_id": str(member), "site_id": str(race.site)},
                )
                assert granted.status_code == 201, granted.text
            elif kind == "quota":
                await OrganizationService(other)._check_quota(race.org, "devices")
            else:
                await BrainVPNService(other).import_openvpn_config(
                    race.site, race.org, "client\ndev tun\nproto udp\nremote 198.51.100.10 1194\n"
                )
        await other.rollback()
        await adding.rollback()
