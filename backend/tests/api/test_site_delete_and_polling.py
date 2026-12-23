# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A deleted site leaves nothing behind that is still polled (E488).

Deleting a site only marked the site: its controllers and devices stayed, on no page, and
every poller went on signing in to them with the stored logins.

What the refusal names: ``test_what_keeps_a_site.py``.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from types import ModuleType, SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest

from app.models.core import Controller, ControllerStatus, Site
from app.models.devices import Device, DeviceStatus
from app.modules.backup.models import DeviceConfigBackupTarget
from app.modules.cameras.models import NVR, Camera
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.models import SiteRoleMap
from app.modules.gateway.services.drift_service import DriftService
from app.modules.gateway.tasks import drift_tasks, sync_tasks
from app.modules.hypervisor.module import HypervisorModule
from app.modules.voip.tasks import _sites_with_voip_disabled
from app.services.device_config_backup import DeviceConfigBackupService
from app.tasks import (
    cameras,
    firewall_monitor,
    hypervisor,
    metrics,
    omada_monitor,
    poe,
    storage,
    sync,
)
from tests.account_helpers import account, organization, signed_in, use_session


async def _site(db_session, org: Any, name: str, *, deleted: bool = False) -> Site:
    site = Site(
        id=uuid4(),
        organization_id=org.id,
        name=name,
        slug=uuid4().hex,
        deleted_at=datetime.now(UTC) if deleted else None,
    )
    db_session.add(site)
    await db_session.flush()
    return site


def _controller(site: Site, controller_type: str = "omada") -> Controller:
    return Controller(
        id=uuid4(),
        site_id=site.id,
        name="Lab",
        controller_type=controller_type,
        host="10.77.0.5",
        port=443,
        status=ControllerStatus.CONNECTED,
        is_active=True,
        sync_enabled=True,
        config={},
    )


def _device(site: Site, controller: Controller | None = None) -> Device:
    return Device(
        id=uuid4(),
        site_id=site.id,
        controller_id=controller.id if controller else None,
        name="Switch",
        device_type="switch",
        status=DeviceStatus.ONLINE,
    )


async def test_a_site_in_use_is_not_deleted(db_session, monkeypatch: pytest.MonkeyPatch) -> None:
    use_session(db_session, monkeypatch)
    org = await organization(db_session)
    admin = await account(db_session, org, "org_admin")
    site = await _site(db_session, org, "Branch")
    controller = _controller(site)
    db_session.add(controller)
    await db_session.flush()
    devices = [_device(site, controller), _device(site)]
    db_session.add_all(devices)
    await db_session.flush()
    url = f"/api/v1/sites/{site.id}"

    async with signed_in(admin) as client:
        both = await client.delete(url)
        assert both.status_code == 409, both.text
        assert (
            "This site still has 1 controller (Lab) and 2 devices (Switch, Switch). "
            "Delete them first." in both.text
        )
        assert site.deleted_at is None

        controller.deleted_at = devices[0].deleted_at = datetime.now(UTC)
        await db_session.flush()
        one = await client.delete(url)
        assert one.status_code == 409 and "still has 1 device (Switch)." in one.text

        devices[1].deleted_at = datetime.now(UTC)
        await db_session.flush()
        empty = await client.delete(url)
    assert empty.status_code == 204, empty.text
    assert site.deleted_at is not None


class _Asked(BaseException):
    """Ends a poller at its first query. Not an Exception: no poller may swallow it."""


class _FirstQuery:
    """A session that keeps the poller's first query after ``answers``, the one that
    chooses the boxes."""

    def __init__(self, *answers: Any) -> None:
        self.answers = list(answers)
        self.statement: Any = None

    def __call__(self) -> _FirstQuery:
        return self

    async def __aenter__(self) -> _FirstQuery:
        return self

    async def __aexit__(self, *_exc: object) -> bool:
        return False

    async def execute(self, statement: Any, *_args: Any, **_kwargs: Any) -> Any:
        if self.answers:
            return self.answers.pop(0)
        self.statement = statement
        raise _Asked


async def _metrics() -> None:
    await asyncio.to_thread(metrics.collect_all_device_metrics.run)


POLLERS: dict[str, tuple[ModuleType, Any]] = {
    "health": (sync, lambda _s: sync._check_controller_health()),
    "status": (sync, lambda _s: sync._sync_all_device_statuses()),
    "proxmox": (hypervisor, lambda _s: hypervisor._poll_hypervisor_health()),
    "truenas": (storage, lambda _s: storage._poll_storage_health()),
    "omada": (omada_monitor, lambda _s: omada_monitor._poll_omada_health()),
    "gateway": (firewall_monitor, lambda _s: firewall_monitor._poll_firewall_health()),
    "metrics": (metrics, lambda _s: _metrics()),
    # Signed in to their boxes still after the first fix.
    "gateway sync": (sync_tasks, lambda _s: sync_tasks._sync_all_brain_gateways()),
    "gateway drift": (drift_tasks, lambda _s: drift_tasks._check_all_sites()),
    "recorder": (cameras, lambda s: cameras._polled_nvr_ids(s, NVR)),
    "camera": (cameras, lambda s: cameras._polled_standalone_camera_ids(s, Camera)),
    "camera scenes": (cameras, lambda _s: cameras._label_camera_scenes()),
    "gateway backup": (cameras, lambda s: DeviceConfigBackupService(s).claim_due()),
    # The nodes of deleted controllers, and their devices, are updated before this query.
    "proxmox nodes": (hypervisor, lambda s: HypervisorModule().pre_device_sync(s)),
}


def _polled_row(poller: str, org: Any, site: Site) -> Any:
    """A row the poller would choose."""
    if poller in {"gateway", "gateway sync"}:
        return GatewayConnection(
            id=uuid4(),
            org_id=org.id,
            site_id=site.id,
            name=f"Edge {site.name}",
            vendor="opnsense",
            host="10.77.0.5",
            port=443,
            credentials={},
            settings={},
            sync_enabled=True,
        )
    if poller == "gateway drift":
        return SiteRoleMap(id=uuid4(), organization_id=org.id, site_id=site.id)
    if poller == "gateway backup":
        return DeviceConfigBackupTarget(
            id=uuid4(),
            organization_id=org.id,
            site_id=site.id,
            source_kind="gateway",
            source_id=uuid4(),
            vendor="opnsense",
            display_name="Edge",
            next_due_at=datetime.now(UTC) - timedelta(days=30),
        )
    if poller in {"recorder", "camera", "camera scenes"}:
        return (NVR if poller == "recorder" else Camera)(
            id=uuid4(),
            organization_id=org.id,
            site_id=site.id,
            name="Yard",
            ip_address="10.77.0.6",
            device_type="hikvision",
            username="admin",
            password_encrypted="sealed",
        )
    vendor = {"proxmox nodes": "proxmox"}.get(poller, poller)
    return _controller(site, vendor if vendor in {"proxmox", "truenas"} else "omada")


@pytest.mark.parametrize("poller", list(POLLERS))
async def test_a_poller_leaves_out_what_a_deleted_site_left_behind(
    db_session, monkeypatch: pytest.MonkeyPatch, poller: str
) -> None:
    """Rows of sites deleted before the refusal are still there."""
    org = await organization(db_session)
    asked: dict[str, UUID] = {}
    for name in ("live", "deleted"):
        site = await _site(db_session, org, name, deleted=name == "deleted")
        row = _polled_row(poller, org, site)
        db_session.add(row)
        await db_session.flush()
        if poller in {"status", "metrics"}:
            row = _device(site, row)
            db_session.add(row)
            await db_session.flush()
        asked[name] = site.id if poller == "gateway drift" else row.id

    module, poll = POLLERS[poller]
    first = _FirstQuery(*([None, None] if poller == "proxmox nodes" else []))
    for name in ("AsyncSessionLocal", "CelerySessionLocal"):
        if hasattr(module, name):
            monkeypatch.setattr(module, name, first)
    monkeypatch.setattr("app.db.session.CelerySessionLocal", first)
    monkeypatch.setattr("app.core.celery_app.acquire_solo_lock", lambda *_a, **_k: "held")
    monkeypatch.setattr("app.core.celery_app.release_solo_lock", lambda *_a, **_k: None)

    async def nothing_obsolete(_self: Any) -> int:
        return 0

    monkeypatch.setattr(DriftService, "close_obsolete_events", nothing_obsolete)
    with pytest.raises(_Asked):
        await poll(first)

    chosen = {getattr(row, "id", row) for row in await db_session.scalars(first.statement)}
    assert asked["live"] in chosen
    assert asked["deleted"] not in chosen


async def test_a_power_schedule_leaves_the_switches_of_a_deleted_site(
    db_session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """This one writes: it switched the ports of a switch on no page off and on."""
    org = await organization(db_session)
    switched: dict[str, list[Any]] = {}
    for name in ("live", "deleted"):
        site = await _site(db_session, org, name, deleted=name == "deleted")
        switch = _device(site)
        db_session.add(switch)
        await db_session.flush()
        schedule = SimpleNamespace(
            id=uuid4(),
            name="Night",
            organization_id=org.id,
            timezone="UTC",
            days_of_week=[],
            power_off_time="22:00",
            power_on_time="06:00",
            enabled=True,
            deleted_at=None,
            last_action=None,
            last_action_at=None,
            updated_at=datetime.now(UTC),
            device_id=switch.id,
            device_group_id=None,
            port_numbers=[1],
        )
        due = SimpleNamespace(scalars=lambda s=schedule: SimpleNamespace(all=lambda: [s]))
        none = SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: []))
        # The schedules due, those whose last pass was killed, then all that want their
        # ports off, then the devices.
        asked = _FirstQuery(due, none, due)
        monkeypatch.setattr(poe, "AsyncSessionLocal", asked)
        # In read-only mode it looks at no switch at all.
        monkeypatch.setattr("app.core.runtime_flags.is_adapter_read_only", lambda: False)
        with pytest.raises(_Asked):
            await asyncio.to_thread(poe.evaluate_poe_schedules.run)
        switched[name] = [row.id for row in await db_session.scalars(asked.statement)]
        assert switched[name] == ([switch.id] if name == "live" else [])


async def test_the_phones_of_a_deleted_site_are_not_polled(db_session) -> None:
    org = await organization(db_session)
    sites = [
        await _site(db_session, org, name, deleted=name == "deleted")
        for name in ("live", "deleted")
    ]
    phones = [SimpleNamespace(site_id=site.id) for site in sites]
    assert await _sites_with_voip_disabled(db_session, phones) == {sites[1].id}
