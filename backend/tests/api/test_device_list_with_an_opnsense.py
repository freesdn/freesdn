# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""An OPNsense among the devices does not fail the device list.

Its adapter keeps the firewall's whole system status under "status", where Omada has a
number. The look whether another controller manages the device asked a set of numbers for
that object: a 500 for the list of every device of the organization (seen on the lab).
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.api.v1.endpoints import devices
from app.models.devices import Device, DeviceStatus
from app.services import ztp
from tests.api.test_adopted_device_type_known import place  # noqa: F401 - a fixture


async def _as_found() -> dict:
    """What the discovery of an OPNsense 26.7 stores with the device."""
    adapter = OPNsenseAdapter.__new__(OPNsenseAdapter)
    adapter.host = "192.0.2.11"
    adapter._api = SimpleNamespace(
        get_system_status=AsyncMock(return_value={"metadata": {"system": {"status": "OK"}}}),
        get_firmware_status=AsyncMock(return_value={"product": {"product_version": "26.7"}}),
        get_system_information=AsyncMock(return_value={"name": "fw.example.test"}),
    )
    (found,) = await adapter.discover_devices()
    assert isinstance(found.raw_data["status"], dict)
    return found.raw_data


async def test_the_list_shows_an_opnsense_and_the_devices_beside_it(
    db_session: AsyncSession,
    place,  # noqa: F811
) -> None:
    site, user = place
    for name, metadata in (("firewall", await _as_found()), ("switch", {"status": 14})):
        db_session.add(
            Device(
                site_id=site.id,
                name=name,
                device_type="firewall" if name == "firewall" else "switch",
                status=DeviceStatus.ONLINE,
                device_metadata=metadata,
            )
        )
    await db_session.flush()

    page = await devices.list_devices(
        current_user=user, session=db_session, search=None, page=1, per_page=25
    )

    assert sorted(item.name for item in page.items) == ["firewall", "switch"]


async def test_a_new_opnsense_is_looked_at_like_any_other_device(
    db_session: AsyncSession,
    place,  # noqa: F811
) -> None:
    """The discovery asks the same of each device it found for the first time."""
    site, _user = place
    device = Device(
        site_id=site.id,
        name="firewall",
        device_type="firewall",
        status=DeviceStatus.ONLINE,
        mac_address="02:00:00:00:00:11",
        device_metadata=await _as_found(),
    )
    db_session.add(device)
    await db_session.flush()

    assert await ztp.ZTPEngine().evaluate_device(device, db_session) is None
    assert device.lifecycle_error is None


@pytest.mark.parametrize("said", [{"metadata": {}}, [26], "26", None])
def test_what_is_no_number_of_omadas_says_nothing_of_another_controller(said: object) -> None:
    raw = {"status": said}
    device = Device(status=DeviceStatus.ONLINE, device_metadata=raw)
    assert not ztp.managed_elsewhere(raw) and not ztp.being_adopted_there(raw)
    assert not ztp.adoption_is_due(device)
    assert ztp.why_not_to_adopt(device, None) is None
