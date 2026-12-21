# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What the Firmware page says about a device (fsdn-lab, 2026-12-10).

With no image for a model in the firmware library, the check marked every device
"up to date" (the lab's ten, with "-" as the latest version); deleted devices
kept their status rows and every read counted them (14 devices for 10); the
vendor breakdown listed "mikrotik" and "MikroTik" apart, and with a site picked
the breakdowns still counted every site.
"""

from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.models.core import Organization, Site
from app.models.devices import Device
from app.models.firmware import DeviceFirmwareStatus, FirmwareImage
from app.services.firmware import PersistentFirmwareService as svc


async def _site(db_session, org=None):
    suffix = uuid4().hex[:8]
    if org is None:
        org = Organization(name="Fw Org", slug=f"fw-{suffix}")
        db_session.add(org)
        await db_session.flush()
    site = Site(name=f"Fw Site {suffix}", slug=f"fw-site-{suffix}", organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    return org, site


def _device(site, name, manufacturer, model, version, **kw):
    return Device(
        site_id=site.id,
        name=name,
        device_type="firewall",
        mac_address=f"AA:BB:CC:{uuid4().hex[:2]}:{uuid4().hex[:2]}:{uuid4().hex[:2]}",
        status="online",
        last_seen=datetime.now(UTC),
        manufacturer=manufacturer,
        model=model,
        firmware_version=version,
        **kw,
    )


@pytest.fixture
def no_module_sync(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.services.device_sync import DeviceSyncService

    monkeypatch.setattr(DeviceSyncService, "sync_all", AsyncMock(return_value={}))


async def test_the_check_says_unknown_without_a_library_image(db_session, no_module_sync):
    org, site = await _site(db_session)
    known = _device(site, "Known", "TP-Link", "ER605", "1.0")
    unknown = _device(site, "Unknown", "MikroTik", "CHR", "7.25.2")
    current = _device(site, "Current", "TP-Link", "ER707", "3.1")
    gone = _device(site, "Gone", "TP-Link", "ER605", "1.0", deleted_at=datetime.now(UTC))
    db_session.add_all([known, unknown, current, gone])
    db_session.add_all(
        [
            FirmwareImage(vendor="TP-Link", model="ER605", version="2.0", organization_id=org.id),
            FirmwareImage(vendor="TP-Link", model="ER707", version="3.1", organization_id=org.id),
        ]
    )
    await db_session.flush()

    out = await svc.check_updates(db_session, site_id=site.id, organization_id=org.id)

    assert out["checked"] == 3  # the deleted device is not checked
    rows = {
        r.device_name: r
        for r in (
            await db_session.execute(
                select(DeviceFirmwareStatus).where(DeviceFirmwareStatus.site_id == site.id)
            )
        ).scalars()
    }
    assert set(rows) == {"Known", "Unknown", "Current"}
    state = {
        name: (r.is_up_to_date, r.update_available, r.latest_version) for name, r in rows.items()
    }
    assert state == {
        "Known": (False, True, "2.0"),
        "Unknown": (False, False, None),  # was (True, False, None): "up to date"
        "Current": (True, False, "3.1"),
    }
    assert {r.vendor for r in rows.values()} == {"tp-link", "mikrotik"}


async def test_the_reads_count_devices_that_exist(db_session):
    org, site = await _site(db_session)
    _org, other = await _site(db_session, org)
    a = _device(site, "A", "mikrotik", "CHR", "7.25.2")
    b = _device(site, "B", "MikroTik", "CHR", "7.25.2")
    gone = _device(site, "Gone", "mikrotik", "CHR", "7.25.2", deleted_at=datetime.now(UTC))
    elsewhere = _device(other, "Elsewhere", "OPNsense", "VM", "26.7")
    db_session.add_all([a, b, gone, elsewhere])
    await db_session.flush()

    def row(dev, vendor, site_id, **kw):
        return DeviceFirmwareStatus(
            device_id=dev.id,
            site_id=site_id,
            device_name=dev.name,
            device_type="firewall",
            vendor=vendor,
            **kw,
        )

    db_session.add_all(
        [
            # checked before 27.01: "up to date" with nothing to compare against
            row(a, "mikrotik", site.id, current_version="7.25.2", is_up_to_date=True),
            row(
                b,
                "MikroTik",
                site.id,
                current_version="7.25.2",
                latest_version="7.25.2",
                is_up_to_date=True,
            ),
            row(gone, "mikrotik", site.id, current_version="7.25.2", is_up_to_date=True),
            row(elsewhere, "OPNsense", other.id, current_version="26.7", is_up_to_date=True),
        ]
    )
    await db_session.flush()

    summary = await svc.get_summary(db_session, site_id=site.id, organization_id=org.id)
    assert summary["total_devices"] == 2
    assert summary["up_to_date"] == 1
    assert summary["by_vendor"] == {"mikrotik": 2}
    assert summary["by_device_type"] == {"firewall": 2}

    listed = await svc.list_device_status(db_session, organization_id=org.id)
    assert listed["total"] == 3
    assert {r.device_name for r in listed["items"]} == {"A", "B", "Elsewhere"}
