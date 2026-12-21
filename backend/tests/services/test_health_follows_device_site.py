# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A device's health moves with it to another site (lab, 2026-12-10).

The health row took its site when it was first made and kept it: lab-opnsense and
lab-pfsense were moved to Lab Core and Lab Branch, and the Health dashboard still
counted them on Main Site. Per-site health, site SLA policies and site grants all
read that column. Real PostgreSQL.
"""

from __future__ import annotations

from uuid import uuid4

from app.api.v1.endpoints.enterprise import get_site_health
from app.core.dependencies import CurrentUser
from app.models.core import Organization, Site, User
from app.models.devices import Device
from app.services.enterprise import HealthService


async def test_health_follows_a_device_to_its_new_site(db_session):
    org = Organization(name="Moved health", slug="moved-health-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    main = Site(organization_id=org.id, name="Main", slug="main")
    core = Site(organization_id=org.id, name="Core", slug="core")
    db_session.add_all([main, core])
    await db_session.flush()
    dev = Device(site=main, name="fw", device_type="firewall", status="online")
    db_session.add(dev)
    await db_session.flush()
    service = HealthService(db_session)
    await service.compute_device_health(dev, reachability_score=100)
    await db_session.flush()
    user = CurrentUser(
        User(id=uuid4(), organization_id=org.id, role="org_admin"), permissions=["device:read"]
    )
    assert (await get_site_health(main.id, db_session, user)).device_count == 1

    dev.site_id = core.id
    await db_session.flush()
    health = await service.compute_device_health(dev, reachability_score=100)
    await db_session.flush()

    assert (health.site_id, health.organization_id) == (core.id, org.id)
    assert (await get_site_health(main.id, db_session, user)).device_count == 0
    assert (await get_site_health(core.id, db_session, user)).device_count == 1
