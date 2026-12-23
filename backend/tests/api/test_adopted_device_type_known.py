# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E344: a device adopted from an agent's scan no longer breaks the device list.

The agent names types the server has no member for (``printer``, ``workstation``,
``iot_device``). Both adoption routes stored the name as it came, and the device list,
whose answer knows only the server's types, then failed for every device on the page.
"""

from __future__ import annotations

from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints import devices, discovery
from app.core.dependencies import CurrentUser
from app.models.core import Organization, Site, User
from app.models.devices import Device, DeviceStatus, DeviceType, known_device_type
from app.schemas.devices import DeviceSummary


@pytest_asyncio.fixture
async def place(db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("app.services.organization.OrganizationService._check_quota", AsyncMock())
    org = Organization(name=f"types-{uuid4()}", slug=f"types-{uuid4().hex[:8]}")
    db_session.add(org)
    await db_session.flush()
    site = Site(organization_id=org.id, name="Lab", slug=f"lab-{uuid4().hex[:6]}")
    name = uuid4().hex[:8]
    user = User(
        email=f"{name}@example.invalid",
        username=name,
        organization_id=org.id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    db_session.add_all([site, user])
    await db_session.flush()
    return site, CurrentUser(user=user, permissions=["*"])


async def _listed(session: AsyncSession, user: CurrentUser) -> dict[str, str]:
    page = await devices.list_devices(
        current_user=user, session=session, search=None, page=1, per_page=25
    )
    return {item.name: str(item.device_type) for item in page.items}


async def _stored(session: AsyncSession, name: str) -> str:
    return str(await session.scalar(select(Device.device_type).where(Device.name == name)))


ADOPTED = [
    ("iot_device", "iot"),
    ("printer", "other"),
    ("workstation", "other"),
    ("camera", "camera"),
    ("unknown", "unknown"),
]


@pytest.mark.parametrize(("named", "known"), ADOPTED)
async def test_a_single_adoption_stores_a_known_type(
    db_session: AsyncSession, place, named: str, known: str
) -> None:
    site, user = place
    request = discovery.AdoptDeviceRequest(
        ip_address="192.0.2.21", name="hall", site_id=site.id, device_type=named
    )

    await discovery.adopt_device(request, user, db_session)

    assert await _stored(db_session, "hall") == known
    assert await _listed(db_session, user) == {"hall": known}


async def test_a_bulk_adoption_stores_known_types(db_session: AsyncSession, place) -> None:
    site, user = place
    request = discovery.BulkAdoptRequest(
        devices=[
            discovery.AdoptDeviceRequest(
                ip_address=f"192.0.2.{30 + n}", name=named, site_id=site.id, device_type=named
            )
            for n, (named, _known) in enumerate(ADOPTED)
        ]
    )

    answer = await discovery.bulk_adopt_devices(request, user, db_session)

    assert answer.failed == 0, answer.results
    assert await _listed(db_session, user) == dict(ADOPTED)


async def test_a_row_stored_before_the_fix_is_listed(db_session: AsyncSession, place) -> None:
    site, user = place
    for name in ("printer", "iot_device", "camera"):
        db_session.add(
            Device(
                name=name,
                device_type=name,
                ip_address="192.0.2.50",
                site_id=site.id,
                status=DeviceStatus.ONLINE,
            )
        )
    await db_session.flush()

    assert await _listed(db_session, user) == {
        "printer": "other",
        "iot_device": "iot",
        "camera": "camera",
    }


def test_the_short_form_reads_such_a_row_too() -> None:
    row = {
        "id": uuid4(),
        "name": "p",
        "device_type": "printer",
        "status": "online",
        "ip_address": None,
        "mac_address": None,
    }
    assert DeviceSummary.model_validate(row).device_type == "other"


def test_a_name_no_type_answers_to_is_still_not_a_known_type() -> None:
    """Alert rules read this: a rule for printers must not match every other device."""
    assert known_device_type("printer") is None
    assert known_device_type("iot_device") is DeviceType.IOT
