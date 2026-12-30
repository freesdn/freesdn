# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Which site a new row gets, and which site a listed one says. Real PostgreSQL.

E1545: a phone, a template or a scan without a site went to the oldest site its caller was
granted, also to one they may only read: refused, although they could have added it at another.
E1547: an IDS alert did not say its site, so the page offered Acknowledge at one the caller
may only read, and the answer was that there is no such alert.
E1544: the site comparison counted a device in an unknown state as neither online nor offline
and did not say so: the rest looked offline.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest

from app.api.v1.endpoints import analytics
from app.core.dependencies import CurrentUser
from app.core.site_access import request_need_var
from app.models.core import Organization, Site, User
from app.models.devices import Device
from app.modules.firewall import api as firewall_api
from app.modules.firewall.models import FirewallDevice, IDSAlert
from app.modules.voip import api as voip_api

NOW = datetime.now(UTC)


@pytest.fixture
async def place(db_session: Any) -> Any:
    """An organization with three sites, the oldest first."""
    org = Organization(id=uuid4(), name="Sites", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    sites = [
        Site(
            id=uuid4(),
            organization_id=org.id,
            name=name,
            slug=uuid4().hex,
            created_at=NOW - timedelta(days=age),
        )
        for name, age in (("first", 30), ("second", 20), ("third", 10))
    ]
    db_session.add_all(sites)
    await db_session.flush()
    return SimpleNamespace(db=db_session, org=org.id, sites=[site.id for site in sites])


def _caller(place: Any, levels: dict[UUID, str] | None) -> CurrentUser:
    user = User(
        id=uuid4(),
        email="jane@example.com",
        username="jane",
        hashed_password="x",
        role="site_admin" if levels else "org_admin",
        organization_id=place.org,
        is_active=True,
    )
    caller = CurrentUser(
        user=user,
        permissions=["voip.manage_phones", "firewall.view", "firewall.manage_ids"],
        accessible_site_ids=set(levels or {}),
    )
    caller._site_access_levels = dict(levels or {})
    return caller


@pytest.mark.parametrize(
    ("levels", "expected"),
    [
        (None, 0),
        ({0: "write", 2: "write"}, 0),
        ({0: "read", 1: "write", 2: "admin"}, 1),
        ({1: "read", 2: "read"}, 1),  # none to write to: refused there, with the reason
    ],
    ids=["every site", "the oldest", "not one to read", "only to read"],
)
async def test_a_row_without_a_site_goes_where_the_caller_may_write(
    place: Any, levels: dict[int, str] | None, expected: int
) -> None:
    granted = None if levels is None else {place.sites[i]: v for i, v in levels.items()}
    token = request_need_var.set("write")
    try:
        found = await voip_api._site_for_a_new_row(place.db, _caller(place, granted))
    finally:
        request_need_var.reset(token)
    assert found == place.sites[expected]


async def test_without_any_site_there_is_none(place: Any) -> None:
    caller = _caller(SimpleNamespace(org=uuid4()), None)
    assert await voip_api._site_for_a_new_row(place.db, caller) is None


async def test_an_ids_alert_says_its_site(place: Any) -> None:
    boxes = [
        FirewallDevice(
            id=uuid4(),
            site_id=site_id,
            name=f"fw-{n}",
            vendor="opnsense",
            ip_address=f"192.0.2.{n + 1}",
        )
        for n, site_id in enumerate(place.sites[:2])
    ]
    boxes[1].deleted_at = NOW  # its alerts stay, and can still be acknowledged
    place.db.add_all(boxes)
    await place.db.flush()
    place.db.add_all(
        IDSAlert(device_id=box.id, signature_name="Scan", severity="high", timestamp=NOW)
        for box in boxes
    )
    await place.db.commit()

    levels = {place.sites[0]: "read", place.sites[1]: "write"}
    reply = await firewall_api.search_alerts(_caller(place, levels), place.db, limit=10, offset=0)

    assert {a.device_id: a.site_id for a in reply.items} == {b.id: b.site_id for b in boxes}


async def test_the_comparison_counts_devices_nobody_could_tell(place: Any) -> None:
    states = ("online", "offline", "unknown")
    place.db.add_all(
        Device(
            site_id=place.sites[0],
            name=state,
            device_type="switch",
            status=state,
        )
        for state in states
    )
    await place.db.flush()

    reply = await analytics.get_sites_comparison(session=place.db, user=_caller(place, None))

    first = next(s for s in reply["sites"] if s["site_id"] == str(place.sites[0]))
    devices = first["devices"]
    assert (devices["total"], devices["online"], devices["unknown"]) == (3, 1, 1)
    assert devices["online_pct"] == 50.0
