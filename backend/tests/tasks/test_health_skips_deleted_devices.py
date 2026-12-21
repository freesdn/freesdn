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

from sqlalchemy import select

from app.api.v1.endpoints.enterprise import get_org_health
from app.core.dependencies import CurrentUser
from app.models.core import Organization, Site, User
from app.models.devices import Device
from app.models.enterprise import DeviceHealth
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
