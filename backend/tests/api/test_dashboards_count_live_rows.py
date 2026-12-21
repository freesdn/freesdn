# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The Dashboard and the Analytics overview count live devices, sites and controllers.

On the lab (2026-12-10) the Dashboard said 14 devices on 9 sites for an organization
with 9 devices on 3 sites: its counts used ``select_from(Device)`` and
``select_from(Site)`` with no deleted filter, which the soft-delete guard does not
see. Its health average read a device metadata key nothing writes, so it was always
0.0. The Analytics overview counted deleted devices in the fleet, per site and per
controller. Real PostgreSQL.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from app.api.v1.endpoints.analytics import get_enterprise_analytics
from app.core.dependencies import CurrentUser
from app.models.core import Controller, Organization, Site, User
from app.models.devices import Device
from app.models.enterprise import DeviceHealth
from app.services.analytics import PersistentAnalyticsService as svc


async def _org(db):
    now = datetime.now(UTC)
    org = Organization(name="Live counts", slug="live-counts-" + uuid4().hex)
    db.add(org)
    await db.flush()
    live = Site(organization_id=org.id, name="Main", slug="main-" + uuid4().hex[:8])
    gone_site = Site(
        organization_id=org.id, name="Gone", slug="gone-" + uuid4().hex[:8], deleted_at=now
    )
    db.add_all([live, gone_site])
    await db.flush()
    ctrl = Controller(
        site_id=live.id, name="fw", controller_type="opnsense", host="192.0.2.1", port=443
    )
    gone_ctrl = Controller(
        site_id=live.id,
        name="old fw",
        controller_type="opnsense",
        host="192.0.2.2",
        port=443,
        deleted_at=now,
    )
    db.add_all([ctrl, gone_ctrl])
    await db.flush()
    rows = [
        # (site, status, deleted, health)
        (live, "online", False, 100),
        (live, "offline", False, 0),
        (live, "online", True, 100),  # deleted device on a live site
        (gone_site, "online", False, 100),  # live device on a deleted site
    ]
    for site, status, deleted, score in rows:
        dev = Device(
            site=site,
            name=f"{status}-{deleted}",
            device_type="firewall",
            status=status,
            controller_id=ctrl.id if site is live else None,
            deleted_at=now if deleted else None,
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
    await db.flush()
    user = CurrentUser(
        User(id=uuid4(), organization_id=org.id, role="org_admin"),
        permissions=["analytics:read"],
    )
    return org, user


async def test_the_dashboard_summary_counts_live_rows(db_session):
    org, _ = await _org(db_session)

    summary = await svc.get_dashboard_summary(db_session, organization_id=org.id)

    assert summary["total_devices"] == 2
    assert (summary["devices_online"], summary["devices_offline"]) == (1, 1)
    assert summary["total_sites"] == 1
    assert summary["health_score_avg"] == 50.0


async def test_the_analytics_overview_counts_live_rows(db_session):
    _, user = await _org(db_session)

    data = await get_enterprise_analytics(hours=24, site_id=None, session=db_session, user=user)

    assert (data["fleet"]["total"], data["fleet"]["online"]) == (2, 1)
    assert data["total_sites"] == 1
    assert [s["devices"] for s in data["sites"]] == [2]
    assert [(c["name"], c["device_count"]) for c in data["controllers"]] == [("fw", 2)]
