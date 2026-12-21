# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A backup carries live sites, controllers and devices only.

The core export selected sites and controllers without a ``deleted_at`` filter and
the archive carries no ``deleted_at``, so a deleted site or controller came back
live on restore: the lab's ``.fsdnvault`` copy (2026-12-10) had two sites and a
TrueNAS controller that were deleted on the lab. A controller or device of a deleted
site is left out too: its site is not in the archive. Real PostgreSQL.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import pytest_asyncio

from app.models.core import Controller, Organization, Site
from app.models.devices import Device
from app.services.backup import BackupService

NOW = datetime.now(UTC)


@pytest_asyncio.fixture
async def world(db_session):
    org = Organization(name="backup deleted rows", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    live = Site(name="live", slug=uuid4().hex, organization_id=org.id)
    gone = Site(name="gone", slug=uuid4().hex, organization_id=org.id, deleted_at=NOW)
    db_session.add_all([live, gone])
    await db_session.flush()

    def controller(name: str, site: Site, *, deleted: bool = False) -> Controller:
        return Controller(
            name=name,
            site_id=site.id,
            controller_type="omada",
            host=f"192.0.2.{len(name)}",
            port=443,
            deleted_at=NOW if deleted else None,
        )

    ctrls = [
        controller("kept", live),
        controller("deleted", live, deleted=True),
        controller("in-gone-site", gone),
    ]
    db_session.add_all(ctrls)
    await db_session.flush()

    def device(name: str, site: Site, mac: str) -> Device:
        return Device(
            name=name, site_id=site.id, device_type="switch", mac_address=mac, status="online"
        )

    db_session.add_all(
        [
            device("dev-kept", live, "aa:bb:cc:00:02:01"),
            device("dev-gone", gone, "aa:bb:cc:00:02:02"),
        ]
    )
    await db_session.flush()
    return SimpleNamespace(org=org, live=live, gone=gone)


async def test_deleted_sites_controllers_and_their_devices_are_left_out(db_session, world) -> None:
    envelope = await BackupService(db_session).collect_backup_data(organization_id=world.org.id)
    data = envelope.get("data", envelope)
    assert [s["name"] for s in data["sites"]] == ["live"]
    assert [c["name"] for c in data["controllers"]] == ["kept"]
    assert [d["name"] for d in data.get("devices", [])] == ["dev-kept"]
    assert str(world.gone.id) not in str(data)
