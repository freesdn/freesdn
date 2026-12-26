# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a site's analytics count (lab, 2026-12-10).

The site network overview counted deleted devices (Main Site: 11 devices, 2
offline, where it has 7) and the clients of deleted devices; the cross-site
comparison counted phones as device type "phone", which no device has (they are
"voip_phone"), so it always said 0. Real PostgreSQL.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.api.v1.endpoints import analytics as ep
from app.models.core import Organization, Site
from app.models.devices import Device, DeviceClient


def _admin(org_id):
    from app.core.dependencies import CurrentUser
    from app.models.core import User

    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        organization_id=org_id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(user=user, permissions=["*"], accessible_site_ids=set())


async def _site(db):
    org = Organization(name="Counts", slug=f"counts-{uuid4().hex[:8]}")
    db.add(org)
    await db.flush()
    site = Site(name="Main", slug=f"main-{uuid4().hex[:8]}", organization_id=org.id)
    db.add(site)
    await db.flush()
    return org, site


def _device(site, name, device_type, status="online", **kw):
    return Device(
        site_id=site.id,
        name=name,
        device_type=device_type,
        mac_address=f"AA:BB:CC:{uuid4().hex[:2]}:{uuid4().hex[:2]}:{uuid4().hex[:2]}",
        status=status,
        last_seen=datetime.now(UTC),
        **kw,
    )


@pytest.fixture
def no_logdb(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ep.svc, "query_metrics", AsyncMock(return_value=[]))


async def test_the_network_overview_counts_devices_that_exist(db_session, no_logdb):
    org, site = await _site(db_session)
    live = _device(site, "fw", "firewall")
    phone = _device(site, "phone", "voip_phone")
    gone = _device(site, "old-fw", "firewall", status="offline", deleted_at=datetime.now(UTC))
    db_session.add_all([live, phone, gone])
    await db_session.flush()
    db_session.add_all(
        [
            DeviceClient(device_id=live.id, mac_address="AA:00:00:00:00:01", is_online=True),
            DeviceClient(device_id=gone.id, mac_address="AA:00:00:00:00:02", is_online=True),
        ]
    )
    await db_session.flush()

    out = await ep.get_network_overview(
        site.id, session=db_session, logdb=None, user=_admin(org.id)
    )

    assert (out.total_devices, out.devices_online, out.devices_offline) == (2, 2, 0)
    assert out.total_clients == 1


async def test_the_comparison_counts_phones(db_session):
    org, site = await _site(db_session)
    db_session.add_all([_device(site, "fw", "firewall"), _device(site, "desk", "voip_phone")])
    await db_session.flush()

    user = SimpleNamespace(organization_id=org.id, is_site_limited=False)
    out = await ep.get_sites_comparison(session=db_session, user=user)

    row = next(s for s in out["sites"] if s["site_id"] == str(site.id))
    assert (row["devices"]["total"], row["devices"]["phones"]) == (2, 1)


async def test_the_network_overview_tells_wired_from_wireless(db_session, no_logdb):
    """Every client was called wireless, those on a switch port too."""
    org, site = await _site(db_session)
    switch = _device(site, "switch", "switch")
    db_session.add(switch)
    await db_session.flush()
    for mac, seen in {
        "AA:00:00:00:00:11": {"ssid": "Office"},
        "AA:00:00:00:00:12": {},
        "AA:00:00:00:00:13": {},
        "AA:00:00:00:00:14": {"ssid": "Office", "is_online": False},
    }.items():
        db_session.add(
            DeviceClient(device_id=switch.id, mac_address=mac, **{"is_online": True, **seen})
        )
    await db_session.flush()

    out = await ep.get_network_overview(
        site.id, session=db_session, logdb=None, user=_admin(org.id)
    )

    assert (out.total_clients, out.wired_clients, out.wireless_clients) == (3, 2, 1)


async def test_the_clients_of_a_site_are_told_apart(db_session):
    """E1408: wired and wireless were always 0, the networks and the signal empty."""
    org, site = await _site(db_session)
    ap = _device(site, "ap", "access_point")
    db_session.add(ap)
    await db_session.flush()
    now = datetime.now(UTC)
    for n, seen in enumerate(
        [
            {"ssid": "Office", "signal_dbm": -50},
            {"ssid": "Office", "signal_dbm": -60, "is_online": False},
            {"ssid": "Guests"},
            {},
            {"ssid": "Office", "last_seen": now - timedelta(days=3)},
            {"ssid": "Office", "last_seen": None},
        ]
    ):
        row = {"is_online": True, "last_seen": now, **seen}
        db_session.add(DeviceClient(device_id=ap.id, mac_address=f"AA:00:00:00:01:{n:02X}", **row))
    await db_session.flush()

    out = await ep.get_client_analytics(site.id, hours=24, session=db_session, user=_admin(org.id))

    assert (out.total_clients, out.active_clients) == (4, 3)
    assert (out.wired_clients, out.wireless_clients) == (1, 3)
    assert out.clients_by_ssid == {"Office": 2, "Guests": 1}
    assert out.avg_signal_strength == -55.0
