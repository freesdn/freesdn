# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A deleted device is in none of the network module's lists (E1186)."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest

from app.models.core import Organization, Site
from app.models.devices import Device
from app.modules.network.models import TopologyLink
from app.modules.network.service import (
    DeviceNotFoundError,
    NetworkDeviceService,
    TopologyService,
)


async def test_a_deleted_device_is_not_listed_counted_or_linked(db_session) -> None:
    org = Organization(name="Net", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="HQ", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    here, there, gone = (
        Device(
            id=uuid4(),
            site_id=site.id,
            name=name,
            device_type="switch",
            status="online",
            mac_address=f"02:00:00:00:{uuid4().hex[:2]}:0{n}",
        )
        for n, name in enumerate(("here", "there", "gone"))
    )
    gone.deleted_at = datetime.now(UTC)
    db_session.add_all([here, there, gone])
    await db_session.flush()
    db_session.add_all(
        TopologyLink(source_device_id=here.id, target_device_id=end.id) for end in (there, gone)
    )
    await db_session.flush()
    devices = NetworkDeviceService(db_session)

    listed, total = await devices.list(org.id)
    assert ([d.name for d in listed], total) == (["here", "there"], 2)
    stats = await devices.get_stats(org.id)
    assert (stats["total_devices"], stats["online_devices"]) == (2, 2)
    assert stats["by_type"]["switch"] == 2
    with pytest.raises(DeviceNotFoundError):
        await devices.get(gone.id, org.id)
    assert (await devices.get(here.id, org.id)).id == here.id

    shown = await TopologyService(db_session).get_topology(org.id)
    assert {n["name"] for n in shown["nodes"]} == {"here", "there"}
    assert [(e["source"], e["target"]) for e in shown["links"]] == [(str(here.id), str(there.id))]
