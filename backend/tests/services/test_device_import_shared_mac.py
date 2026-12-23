# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""One device whose MAC is taken does not stop a module's import.

E241: the VoIP module keeps MACs in lower case and a controller's discovery in upper case.
The device import now writes one spelling, so a phone a controller had found as well meets
the unique index: it is imported without its MAC, and the phones after it are imported.
E242: a plugin's device that was deleted and registered again stayed hidden.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select, update

from app.models.core import Organization, Site
from app.models.devices import Device
from app.modules.voip.models import Phone
from app.modules.voip.module import VoIPModule
from app.services.device_sync import DeviceSyncService


def _mac() -> str:
    tail = uuid4().hex[:6].upper()
    return f"00:0B:82:{tail[:2]}:{tail[2:4]}:{tail[4:]}"


@pytest.fixture
async def world(db_session: Any) -> Any:
    org = Organization(name="Phones", slug="phones-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="Phones", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    return SimpleNamespace(db=db_session, org=org, site=site)


async def _import_phones(w: Any, *macs: str) -> dict[str, Any]:
    """Imports phones with these MACs twice; name -> the device's MAC."""
    phones = [
        Phone(name=f"phone {n}", site_id=w.site.id, mac_address=mac, ip_address=f"192.0.2.{n}")
        for n, mac in enumerate(macs, 1)
    ]
    w.db.add_all(phones)
    await w.db.flush()
    [source] = VoIPModule().get_device_sources()
    for _ in range(2):
        await DeviceSyncService._sync_source_batch(
            w.db, source, {w.site.id}, w.site.id, {w.site.id: w.org.id}
        )
        await w.db.flush()
    rows = await w.db.execute(
        select(Device.name, Device.mac_address).where(
            Device.external_id.in_([f"voip_phone:{p.id}" for p in phones])
        )
    )
    return dict(map(tuple, rows.all()))


async def test_an_imported_phone_has_its_mac_as_every_device(world: Any) -> None:
    """E241: a discovery looks for the upper-case form."""
    mac = _mac()
    assert await _import_phones(world, mac.lower()) == {"phone 1": mac}


async def test_a_phone_a_controller_found_too_does_not_stop_the_import(world: Any) -> None:
    """E241: the refused insert ended the import of every phone after it."""
    taken, free = _mac(), _mac()
    world.db.add(
        Device(name="found", device_type="switch", site_id=world.site.id, mac_address=taken)
    )
    await world.db.flush()

    imported = await _import_phones(world, taken.lower(), free.lower())

    assert imported == {"phone 1": None, "phone 2": free}


async def test_a_plugins_device_registered_again_is_shown_again(world: Any) -> None:
    """E242: the row was updated and stayed deleted."""
    fields: dict[str, Any] = {
        "external_id": f"plugin:{uuid4()}",
        "name": "sensor",
        "device_type": "other",
        "site_id": world.site.id,
        "mac_address": _mac().lower(),
        "within": [world.site.id],
    }
    device_id = await DeviceSyncService.upsert_single(world.db, **fields)
    await world.db.execute(
        update(Device).where(Device.id == device_id).values(deleted_at=datetime.now(UTC))
    )

    assert await DeviceSyncService.upsert_single(world.db, **fields) == device_id

    row = (
        await world.db.execute(
            select(Device.deleted_at, Device.mac_address).where(Device.id == device_id)
        )
    ).one()
    assert tuple(row) == (None, fields["mac_address"].upper())


async def test_a_deleted_phone_whose_mac_was_taken_meanwhile_comes_back(world: Any) -> None:
    """Review point 6: the row still held its MAC, so bringing it back met the unique
    index a second time, and the import of every phone after it stopped."""
    taken, free = _mac(), _mac()
    phones = [
        Phone(name=f"phone {n}", site_id=world.site.id, mac_address=mac, ip_address=f"192.0.2.{n}")
        for n, mac in enumerate((taken, free), 1)
    ]
    world.db.add_all(phones)
    await world.db.flush()
    [source] = VoIPModule().get_device_sources()

    async def _sync() -> None:
        await DeviceSyncService._sync_source_batch(
            world.db, source, {world.site.id}, world.site.id, {world.site.id: world.org.id}
        )
        await world.db.flush()

    await _sync()
    refs = [f"voip_phone:{p.id}" for p in phones]
    await world.db.execute(
        update(Device).where(Device.external_id == refs[0]).values(deleted_at=datetime.now(UTC))
    )
    world.db.add(
        Device(name="found", device_type="switch", site_id=world.site.id, mac_address=taken)
    )
    await world.db.flush()

    await _sync()

    rows = await world.db.execute(
        select(Device.external_id, Device.mac_address, Device.deleted_at).where(
            Device.external_id.in_(refs)
        )
    )
    assert {ref: (mac, deleted) for ref, mac, deleted in rows.all()} == {
        refs[0]: (None, None),
        refs[1]: (free, None),
    }
