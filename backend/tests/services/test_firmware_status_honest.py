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

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy import select, update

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


async def _status(db_session, device) -> DeviceFirmwareStatus:
    return await db_session.scalar(
        select(DeviceFirmwareStatus)
        .where(DeviceFirmwareStatus.device_id == device.id)
        .execution_options(populate_existing=True)
    )


async def test_an_older_image_is_never_offered_as_an_update(db_session, no_module_sync):
    """E337: "latest" was the newest upload, and any other version was "an update"."""
    org, site = await _site(db_session)
    model = f"M-{uuid4().hex[:8]}"
    behind = _device(site, "Behind", "MikroTik", model, "7.9.2")
    current = _device(site, "Current", "mikrotik", model.lower(), "7.16.1 (stable)")
    ahead = _device(site, "Ahead", "MikroTik", model, "7.17rc1")
    db_session.add_all([behind, current, ahead])
    now = datetime.now(UTC)
    for days, version, extra in (
        (9, "7.10", {}),
        (5, "7.16.1", {}),
        (1, "7.2", {"is_critical": True}),  # an old one, added last
        (0, "8.0", {"is_deprecated": True}),
    ):
        db_session.add(
            FirmwareImage(
                vendor="MikroTik",
                model=model,
                version=version,
                organization_id=org.id,
                created_at=now - timedelta(days=days),
                **extra,
            )
        )
    await db_session.flush()

    await svc.check_updates(db_session, site_id=site.id, organization_id=org.id)

    state = {}
    for device in (behind, current, ahead):
        row = await _status(db_session, device)
        state[device.name] = (
            row.latest_version,
            row.is_up_to_date,
            row.update_available,
            row.critical_update_available,
        )
    assert state == {
        "Behind": ("7.16.1", False, True, False),
        "Current": ("7.16.1", True, False, False),
        "Ahead": ("7.16.1", True, False, False),
    }


async def test_the_image_marked_latest_wins(db_session, no_module_sync):
    """E337: the mark an administrator sets on an image was not read."""
    org, site = await _site(db_session)
    model = f"M-{uuid4().hex[:8]}"
    device = _device(site, "Switch", "TP-Link", model, "1.0.0")
    db_session.add(device)
    for version, latest in (("1.1.0", True), ("2.0.0", False)):
        db_session.add(
            FirmwareImage(
                vendor="TP-Link",
                model=model,
                version=version,
                is_latest=latest,
                organization_id=org.id,
            )
        )
    await db_session.flush()

    await svc.check_updates(db_session, site_id=site.id, organization_id=org.id)

    assert (await _status(db_session, device)).latest_version == "1.1.0"


@pytest.mark.parametrize(
    ("older", "newer"),
    [
        ("7.9", "7.10"),
        ("7.17rc1", "7.17"),
        ("7.17beta4", "7.17rc1"),
        ("6.5.28", "6.5.28-hf2"),
        ("1.0.2 Build 20230101 Rel.100", "1.0.2 Build 20240101 Rel.100"),
        ("V5.7.3 build 220112", "V5.7.10 build 210101"),
        ("1.0.11.48", "1.0.11.64"),
    ],
)
def test_vendor_versions_compare_as_releases(older, newer) -> None:
    """E337: the forms the supported vendors write their versions in."""
    from app.services.firmware import _version_key

    assert _version_key(older) < _version_key(newer)
    assert _version_key(newer) == _version_key(newer.replace("V", "") + " ")
    assert _version_key("7.16") == _version_key("7.16.0 (stable)")
    assert _version_key("unknown") is None


async def test_the_status_row_moves_with_its_device(db_session, no_module_sync):
    """E341: discovery moved a device to another site, the Firmware page did not."""
    org, old_site = await _site(db_session)
    _, new_site = await _site(db_session, org)
    device = _device(old_site, "Moved", "TP-Link", "ER605", "1.0")
    db_session.add(device)
    await db_session.flush()
    await svc.check_updates(db_session, site_id=old_site.id, organization_id=org.id)
    assert (await _status(db_session, device)).site_id == old_site.id

    device.site_id = new_site.id
    await db_session.flush()
    await svc.check_updates(db_session, site_id=new_site.id, organization_id=org.id)

    assert (await _status(db_session, device)).site_id == new_site.id


async def test_each_device_is_on_one_page_after_a_check(db_session, no_module_sync) -> None:
    """E1108: a check writes every row at one time, and that time was the only order: the
    pages of the list showed a device twice and left another out."""
    org, site = await _site(db_session)
    names = [f"sw-{n}" for n in range(9)]
    for name in reversed(names):
        db_session.add(_device(site, name, "TP-Link", "SG3428", "1.0"))
        await db_session.flush()
    await svc.check_updates(db_session, site_id=site.id, organization_id=org.id)
    await db_session.execute(
        update(DeviceFirmwareStatus)
        .where(DeviceFirmwareStatus.site_id == site.id)
        .values(updated_at=datetime.now(UTC))
    )

    pages = [
        await svc.list_device_status(
            db_session, site_id=site.id, organization_id=org.id, page=page, page_size=4
        )
        for page in (1, 2, 3)
    ]

    assert [row.device_name for page in pages for row in page["items"]] == names


async def test_the_minimum_version_is_compared_as_a_version(db_session) -> None:
    """E1111: as texts, 7.9 was newer than 7.16 and got no warning, and 7.16 was older than
    7.9 and got one."""
    org, site = await _site(db_session)
    devices = {
        version: _device(site, version or "none", "MikroTik", "CHR", version)
        for version in ("7.9", "7.16", "7.16.1 (stable)", "7.20", "", "unknown")
    }
    images = {
        minimum: FirmwareImage(
            vendor="MikroTik",
            model="CHR",
            version=f"8.{n}",
            min_version=minimum,
            organization_id=org.id,
        )
        for n, minimum in enumerate(("7.16", "7.9", None))
    }
    db_session.add_all([*devices.values(), *images.values()])
    await db_session.flush()

    async def warned(minimum: str | None) -> set[str]:
        ids = {str(device.id): version for version, device in devices.items()}
        answer = await svc.check_compatibility(
            db_session, images[minimum].id, [device.id for device in devices.values()], org.id
        )
        assert set(answer["compatible"]) == set(ids)
        return {ids[warning["device_id"]] for warning in answer["warnings"]}

    assert await warned("7.16") == {"7.9"}
    assert await warned("7.9") == set()
    assert await warned(None) == set()
