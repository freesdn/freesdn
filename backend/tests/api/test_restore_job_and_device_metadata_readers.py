# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Who reads a restore's report, and what a device's reported data shows.

E616: the report of a restore names accounts and records of the whole organization, and
its job number stands in the row of the snapshot taken before it, which every active user
reads. E615: the device list gave out what a controller had reported as it was stored,
which every other way out of the system redacts. Real PostgreSQL.
"""

from __future__ import annotations

from types import SimpleNamespace
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException

from app.api.v1.endpoints.backups import get_restore_job
from app.api.v1.endpoints.devices import get_device, list_devices
from app.core.dependencies import CurrentUser
from app.models.core import Organization, Site, User
from app.models.devices import Device
from app.modules.backup.models import Backup, RestoreJob


@pytest_asyncio.fixture
async def world(db_session):
    db = db_session
    org = Organization(name="Owned readers", slug=uuid4().hex)
    db.add(org)
    await db.flush()
    site = Site(name="main", slug=uuid4().hex, organization_id=org.id)
    backup = Backup(organization_id=org.id, name="before", status="completed")
    db.add_all([site, backup])
    await db.flush()
    job = RestoreJob(
        backup_id=backup.id,
        status="completed",
        restore_log={"contributors": [{"warnings": ["owned-account came back inactive"]}]},
    )
    device = Device(
        name="core",
        device_type="switch",
        status="online",
        site_id=site.id,
        device_metadata={"snmp": {"community": "owned-community"}, "password": "p", "ports": 24},
    )
    db.add_all([job, device])
    await db.flush()

    def person(role: str) -> CurrentUser:
        user = User(id=uuid4(), organization_id=org.id, role=role, username=role)
        return CurrentUser(user, permissions=["device:read", "backup:read"])

    return SimpleNamespace(db=db, job=job.id, person=person)


@pytest.mark.parametrize("role", ["viewer", "operator", "org_admin"])
async def test_only_who_may_restore_reads_the_report_of_a_restore(world, role) -> None:
    """E616: starting a restore needs a super administrator, its report needed a login."""
    with pytest.raises(HTTPException) as refused:
        await get_restore_job(world.job, world.db, world.person(role))
    assert refused.value.status_code == 403

    job = await get_restore_job(world.job, world.db, world.person("super_admin"))
    assert job.id == world.job


async def test_a_device_hides_a_login_its_controller_reported(world) -> None:
    """E615: the keys stay, their secret values do not, in the list and on the device's page."""
    viewer = world.person("viewer")
    page = await list_devices(viewer, world.db, search=None, page=1, per_page=25)

    [listed] = page.items
    for device in (listed, await get_device(listed.id, viewer, world.db)):
        assert device.metadata["ports"] == 24
        assert set(device.metadata) == {"snmp", "password", "ports"}
        assert "owned-community" not in str(device.metadata)
        assert device.metadata["password"] != "p"
