# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The device metrics read takes any number of online devices (G05-3).

It passed one parameter per online device, and a query may carry 32,767: a large
installation's collector failed every run. The devices go
as one array parameter, as the alert rules' do.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from app.models.core import Organization, Site
from app.models.devices import Device, DeviceStatus
from app.tasks import analytics as analytics_tasks


async def test_forty_thousand_online_devices_are_read_in_one_query(db_session) -> None:
    org = Organization(name="Many devices", slug="many-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="Many devices", slug="many-" + uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    device = Device(
        site_id=site.id,
        name="sw-many",
        device_type="switch",
        status=DeviceStatus.ONLINE,
        last_seen=datetime.now(UTC),
        cpu_usage_percent=42.0,
    )
    db_session.add(device)
    await db_session.flush()
    online = [device.id, *(uuid4() for _ in range(40_000))]

    points = await analytics_tasks._resource_points(
        db_session, online, [(device.id, site.id, org.id)]
    )

    assert {(p["device_id"], p["metric_name"], p["value"]) for p in points} >= {
        (device.id, "device.cpu_usage", 42.0)
    }
