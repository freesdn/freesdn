# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A deleted device leaves the health dashboard (lab, 2026-12-10).

The five-minute health pass picked devices by lifecycle state only, so a deleted
lab-openwrt kept its health row, was scored 0 every five minutes, and every health
read counted it: the organization average, the site, the device list, top issues,
modules, WAN and ranking, SLA policies and the daily snapshots. The pass now drops
the health rows of deleted devices, and no task scores or reconciles one. Real
PostgreSQL.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.api.v1.endpoints.enterprise import get_org_health
from app.core.dependencies import CurrentUser
from app.models.core import Controller, Organization, Site, User
from app.models.devices import Device
from app.models.enterprise import DeviceConfig, DeviceHealth
from app.tasks import reconciliation


async def _lab(db, monkeypatch):
    org = Organization(name="Deleted health", slug="deleted-health-" + uuid4().hex)
    db.add(org)
    await db.flush()
    site = Site(organization_id=org.id, name="Main", slug="main")
    db.add(site)
    await db.flush()
    devices = {}
    for name, score, deleted in (("live", 100, False), ("gone", 0, True)):
        dev = Device(
            site=site,
            name=name,
            device_type="firewall",
            status="online",
            lifecycle_state="managed",
        )
        db.add(dev)
        await db.flush()
        db.add(
            DeviceHealth(
                device_id=dev.id,
                site_id=site.id,
                organization_id=org.id,
                health_score=score,
                health_status="healthy" if score else "critical",
            )
        )
        if deleted:
            dev.deleted_at = datetime.now(UTC)
        devices[name] = dev
    await db.flush()

    @asynccontextmanager
    async def session():
        yield db

    monkeypatch.setattr(reconciliation, "AsyncSessionLocal", session)
    sent: dict[str, list[str]] = {"health": [], "reconcile": []}
    monkeypatch.setattr(
        reconciliation.recompute_device_health,
        "apply_async",
        lambda args, **_: sent["health"].append(args[0]),
    )
    monkeypatch.setattr(
        reconciliation.reconcile_device,
        "apply_async",
        lambda args, **_: sent["reconcile"].append(args[0]),
    )
    user = CurrentUser(
        User(id=uuid4(), organization_id=org.id, role="org_admin"), permissions=["device:read"]
    )
    return devices, sent, user


async def test_the_health_pass_drops_a_deleted_device(db_session, monkeypatch):
    devices, sent, user = await _lab(db_session, monkeypatch)
    live, gone = str(devices["live"].id), str(devices["gone"].id)

    before = await get_org_health(None, db_session, user)
    assert before.avg_health_score == 50.0

    result = await reconciliation._recompute_all_health()

    assert result["removed"] >= 1
    assert live in sent["health"] and gone not in sent["health"]
    rows = (
        await db_session.execute(
            select(DeviceHealth.device_id).where(
                DeviceHealth.device_id.in_([devices["live"].id, devices["gone"].id])
            )
        )
    ).all()
    assert [r[0] for r in rows] == [devices["live"].id]
    after = await get_org_health(None, db_session, user)
    assert after.avg_health_score == 100.0


async def test_no_task_scores_or_reconciles_a_deleted_device(db_session, monkeypatch):
    devices, sent, _ = await _lab(db_session, monkeypatch)
    live, gone = str(devices["live"].id), str(devices["gone"].id)

    await reconciliation._reconcile_all_devices()
    assert live in sent["reconcile"] and gone not in sent["reconcile"]

    assert (await reconciliation._recompute_device_health(gone))["success"] is False
    assert (await reconciliation._reconcile_device(gone))["success"] is False


async def _site(db):
    org = Organization(name="Health", slug="health-" + uuid4().hex)
    db.add(org)
    await db.flush()
    site = Site(organization_id=org.id, name="Main", slug="main-" + uuid4().hex)
    db.add(site)
    await db.flush()
    ctrl = Controller(
        name="c", controller_type="omada", host="192.0.2.1", port=8043, site_id=site.id
    )
    db.add(ctrl)
    await db.flush()
    return org, site, ctrl


@pytest.fixture
async def pass_(db_session, monkeypatch):
    """One health pass as the worker makes it: the fan-out and every task it sends."""

    @asynccontextmanager
    async def session():
        yield db_session

    sent: list[str] = []
    monkeypatch.setattr(reconciliation, "AsyncSessionLocal", session)
    monkeypatch.setattr(
        reconciliation.recompute_device_health,
        "apply_async",
        lambda args, **_: sent.append(args[0]),
    )

    async def _run():
        sent.clear()
        result = await reconciliation._recompute_all_health()
        for device_id in sent:
            assert (await reconciliation._recompute_device_health(device_id))["success"] is True
        return result

    return _run


async def _health(db, site) -> dict[str, tuple[int | None, str]]:
    rows = await db.execute(
        select(Device.name, DeviceHealth)
        .join(DeviceHealth, DeviceHealth.device_id == Device.id)
        .where(Device.site_id == site.id)
        .execution_options(populate_existing=True)
    )
    return {name: (h.measured_score, h.health_status) for name, h in rows.all()}


async def test_a_controllers_devices_have_a_health(db_session, pass_):
    """E584: a device its controller reported keeps the lifecycle state "discovered", so
    none of a site's switches had a health value. One without a reading has none and does
    not pull the site down."""
    org, site, ctrl = await _site(db_session)
    for name, status in (("up", "online"), ("down", "offline"), ("unread", "unknown")):
        db_session.add(
            Device(site=site, name=name, device_type="switch", status=status, controller_id=ctrl.id)
        )
    db_session.add(Device(site=site, name="only seen", device_type="switch", status="online"))
    await db_session.flush()

    await pass_()

    assert await _health(db_session, site) == {
        "up": (100, "healthy"),
        "down": (0, "critical"),
        "unread": (None, "unknown"),
    }
    user = CurrentUser(
        User(id=uuid4(), organization_id=org.id, role="org_admin"), permissions=["device:read"]
    )
    assert (await get_org_health(None, db_session, user)).avg_health_score == 50.0


@pytest.mark.parametrize(
    "change",
    [
        {"lifecycle_state": "decommissioned"},
        {"lifecycle_state": "ignored"},
        {"is_managed": False},
        {"is_active": False},
        {"status": "maintenance"},
        {"controller_id": None},
    ],
    ids=lambda c: next(iter(c)) + "=" + str(next(iter(c.values()))),
)
async def test_a_device_that_is_no_longer_managed_has_no_health(db_session, pass_, change):
    """E598: only a deleted device lost its row. Any other kept its last score, 0 as a
    rule, in the averages, the top issues, the SLA and the daily snapshots."""
    org, site, ctrl = await _site(db_session)
    devices = [
        Device(site=site, name=name, device_type="switch", status=status, controller_id=ctrl.id)
        for name, status in (("stays", "online"), ("leaves", "offline"))
    ]
    db_session.add_all(devices)
    await db_session.flush()
    for device, score in zip(devices, (100, 0), strict=True):
        db_session.add(
            DeviceHealth(
                device_id=device.id,
                site_id=site.id,
                organization_id=org.id,
                health_score=score,
                health_status="healthy" if score else "critical",
            )
        )
    for key, value in change.items():
        setattr(devices[1], key, value)
    await db_session.flush()

    result = await pass_()

    assert result["removed"] >= 1
    assert await _health(db_session, site) == {"stays": (100, "healthy")}


@pytest.mark.parametrize(
    ("desired", "kept"),
    [
        ({"vlan": 10, "ntp": "a"}, True),
        ({"vlan": 11, "ntp": "a"}, False),
        ({"vlan": 10, "ntp": "b"}, False),
        ({"vlan": 20, "ntp": "a"}, False),
    ],
    ids=["the same", "another value", "another key too", "none any more"],
)
async def test_an_acknowledgement_is_of_the_drift_that_was_seen(
    db_session, pass_, monkeypatch, desired, kept
):
    """E601: once acknowledged, every later drift of the device was shown as acknowledged."""
    org, site, ctrl = await _site(db_session)
    device = Device(
        site=site, name="sw", device_type="switch", status="online", controller_id=ctrl.id
    )
    db_session.add(device)
    await db_session.flush()
    config = DeviceConfig(
        device_id=device.id, organization_id=org.id, pushed_config={"vlan": 20, "ntp": "a"}
    )
    db_session.add(config)
    await db_session.commit()
    wanted: dict = {"vlan": 10, "ntp": "a"}

    async def _resolve(_self, _device):
        return dict(wanted)

    monkeypatch.setattr(reconciliation.TemplateResolver, "resolve", _resolve)
    assert (await reconciliation._reconcile_device(str(device.id)))["has_drift"] is True
    config.drift_acknowledged = True
    await db_session.commit()

    wanted = desired
    await reconciliation._reconcile_device(str(device.id))

    acknowledged = await db_session.scalar(
        select(DeviceConfig.drift_acknowledged).where(DeviceConfig.device_id == device.id)
    )
    assert acknowledged is kept


@pytest.mark.parametrize(
    "waiting",
    [
        {"status": "adopting"},
        {"status": "adoption_failed"},
        {"status": "offline", "device_metadata": {"statusCategory": 2, "status": 20}},
        {"status": "offline", "device_metadata": {"adopted": False}},
    ],
    ids=["adopting", "adoption failed", "pending on Omada", "not adopted on UniFi"],
)
async def test_a_device_that_waits_for_its_adoption_does_not_count_in_the_sla(
    db_session, pass_, waiting
):
    """Review of the third round, point 4: a controller reports it, and FreeSDN has it as
    "discovered". It has no health row, so no policy counts it."""
    from app.models.sla import SLAPolicy
    from app.services.sla import SLAMonitoringService

    org, site, ctrl = await _site(db_session)
    common = {"site": site, "device_type": "switch", "controller_id": ctrl.id}
    db_session.add(Device(name="up", status="online", **common))
    db_session.add(Device(name="waits", **common, **waiting))
    await db_session.flush()

    await pass_()

    assert await _health(db_session, site) == {"up": (100, "healthy")}
    policy = SLAPolicy(organization_id=org.id, name="p", scope="site", scope_id=site.id)
    measured = await SLAMonitoringService(db_session)._gather_health_data(policy)
    assert (measured["avg_health_score"], measured["total_devices"]) == (100.0, 1)
