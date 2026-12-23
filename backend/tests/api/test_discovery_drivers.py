# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Discovery drivers cover every shipped adapter and report its real maturity.

``GET /discovery/drivers`` listed 6 drivers (5 adapters + generic) while 13
adapters ship, so the Drivers page and adopt-with-auto-match never offered
Proxmox, UniFi, UniFi Protect, FreePBX, Grandstream, OpenWrt, TrueNAS or ONVIF,
and every entry claimed version 1.0.0 whatever the adapter said. The version and
the read / write maturity now come from the adapter's manifest and
``app/adapters/maturity.py`` when the list is served.
"""

from __future__ import annotations

from collections import Counter
from types import SimpleNamespace
from typing import Any

import pytest

from app.adapters.maturity import get_maturity
from app.adapters.registry import get_adapter_registry
from app.api.v1.endpoints.discovery import (
    _DRIVER_PORT_HINTS,
    DRIVER_REGISTRY,
    _auto_pick_driver,
    _driver_view,
    _scan_driver_match,
    _score_drivers,
    _type_to_match,
)
from app.schemas.discovery import DriverDetailsSchema, DriverSchema


def test_every_shipped_adapter_has_one_driver() -> None:
    registry = get_adapter_registry()
    adapters = Counter(d["adapter_type"] for d in DRIVER_REGISTRY if d["id"] != "generic")
    assert set(adapters) == set(registry.list_adapters())
    assert all(n == 1 for n in adapters.values()), adapters


def test_driver_ids_are_unique_and_generic_is_last() -> None:
    ids = [d["id"] for d in DRIVER_REGISTRY]
    assert len(ids) == len(set(ids))
    assert ids[-1] == "generic"


def test_every_adapter_driver_has_port_hints() -> None:
    for d in DRIVER_REGISTRY:
        if d["id"] != "generic":
            assert _DRIVER_PORT_HINTS.get(d["id"]), d["id"]


@pytest.mark.parametrize("entry", DRIVER_REGISTRY, ids=lambda d: d["id"])
def test_the_view_reports_what_the_adapter_declares(entry: dict) -> None:
    view = _driver_view(entry)
    DriverSchema(**view)
    DriverDetailsSchema(**view)
    if entry["id"] == "generic":
        assert "read_maturity" not in view
        return
    manifest = get_adapter_registry().get_manifest(entry["adapter_type"])
    info = get_maturity(entry["adapter_type"])
    assert view["version"] == manifest.version
    assert (view["read_maturity"], view["write_maturity"]) == (
        str(info.maturity),
        str(info.write_maturity),
    )
    assert "version" not in entry  # the registry never claims a version itself


async def test_the_list_endpoint_serves_every_driver() -> None:

    from app.adapters.maturity import HIDDEN_ADAPTERS
    from app.api.v1.endpoints.discovery import list_drivers

    drivers = await list_drivers(current_user=SimpleNamespace())
    assert [d.id for d in drivers] == [
        d["id"] for d in DRIVER_REGISTRY if d["adapter_type"] not in HIDDEN_ADAPTERS
    ]
    unifi = next(d for d in drivers if d.adapter_type == "unifi")
    assert unifi.version == get_adapter_registry().get_manifest("unifi").version


@pytest.mark.parametrize(
    ("vendor", "device_type", "ports", "picked"),
    [
        # UniFi Protect is hidden for 27.01 (HIDDEN_ADAPTERS): its camera is inventory,
        # never the UniFi Network driver's.
        ("Ubiquiti", "camera", [7443, 7447], "generic"),
        ("Ubiquiti", "camera", [443, 8443], "generic"),
        ("Ubiquiti", "access_point", [8443], "unifi_network"),
        # A driver's devices report more types than the registry lists: a UniFi gateway
        # is a "router", MikroTik and OpenWrt boxes are "firewall"s. They keep their driver.
        ("Ubiquiti", "router", [443, 8443], "unifi_network"),
        ("MikroTik", "firewall", [80, 443], "mikrotik_routeros"),
        ("OpenWrt", "firewall", [80, 443], "openwrt_ubus"),
        ("Netgate", "router", [443], "pfsense_api"),
        ("Hikvision", "intercom", [80, 554], "hikvision_isapi"),
        # Outside network gear and video a type must be the driver's own: a Grandstream
        # PBX is not the phone driver's, a hypervisor not the storage driver's.
        ("Grandstream", "pbx", [80, 443], "generic"),
        ("iXsystems", "hypervisor", [80, 443], "generic"),
        ("iXsystems", "storage", [80, 443], "truenas"),
        ("Grandstream", "voip_phone", [80, 443], "grandstream_gxp"),
        ("Proxmox", "hypervisor", [8006], "proxmox_ve"),
        ("Hikvision", "camera", [80, 554], "hikvision_isapi"),
        ("Acme", "other", [22], "generic"),
    ],
)
def test_auto_match_picks_the_new_drivers(
    vendor: str, device_type: str, ports: list[int], picked: str
) -> None:
    assert (
        _auto_pick_driver(
            vendor=vendor,
            device_type=device_type,
            open_ports=ports,
            fingerprint_data={"vendor": vendor},
        )
        == picked
    )


def test_scan_match_and_auto_pick_agree_on_a_camera_the_network_driver_cannot_manage() -> None:
    """One decision: a Ubiquiti camera is neither recommended for, manageable by, nor
    adopted with the UniFi Network driver (the scan result, /match-drivers, /adopt)."""
    host = {"vendor": "Ubiquiti", "device_type": "camera", "open_ports": [443, 8443]}
    assert "unifi_network" not in [
        m["driver_id"] for m in _score_drivers(**host, fingerprint_data=None)
    ]
    assert _scan_driver_match(host) is None
    assert _auto_pick_driver(**host, fingerprint_data=None) == "generic"


@pytest.mark.parametrize(
    ("requested", "stored", "matched"),
    [
        ("other", "camera", "camera"),
        ("unknown", "camera", "camera"),
        ("", "camera", "camera"),
        ("router", "camera", "router"),
        ("other", None, "other"),
    ],
)
def test_adoption_matches_on_the_type_discovery_stored_when_the_request_says_none(
    requested: str, stored: str | None, matched: str
) -> None:
    host = SimpleNamespace(device_type=stored)
    assert _type_to_match(requested, host) == matched


def test_an_adoption_without_a_type_keeps_a_stored_camera_off_the_network_driver() -> None:
    host = SimpleNamespace(device_type="camera")
    picked = _auto_pick_driver(
        vendor="Ubiquiti",
        device_type=_type_to_match("other", host),
        open_ports=[7443, 7447],
        fingerprint_data={"vendor": "Ubiquiti"},
    )
    assert picked == "generic"


async def test_adopt_without_a_type_keeps_a_stored_camera_off_the_network_driver(
    db_session,
) -> None:
    """The stored-type fallback through ``/discovery/adopt`` itself, not only its helper
    (follow-up of the Protect hiding rounds): a Ubiquiti host that discovery stored as a
    camera, adopted with no type, is given the generic driver, not UniFi Network."""
    from datetime import UTC, datetime
    from uuid import uuid4

    from sqlalchemy import select

    from app.api.v1.endpoints.discovery import AdoptDeviceRequest, adopt_device
    from app.core.dependencies import CurrentUser
    from app.models.core import Organization, Site, User
    from app.models.devices import Device, DiscoveredHost

    org = Organization(name="adopt org", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="adopt site", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    now = datetime.now(UTC)
    db_session.add(
        DiscoveredHost(
            site_id=site.id,
            organization_id=org.id,
            ip_address="192.0.2.77",
            mac_address="aa:bb:cc:00:07:77",
            vendor="Ubiquiti",
            device_type="camera",
            open_ports=[7443, 7447],
            discovered_via=["arp"],
            first_seen=now,
            last_seen=now,
        )
    )
    await db_session.flush()
    user = CurrentUser(
        user=User(
            id=uuid4(),
            email=f"{uuid4().hex[:10]}@example.com",
            organization_id=org.id,
            role="org_admin",
            hashed_password="x",
            is_active=True,
        ),
        permissions=["*"],
    )

    answer = await adopt_device(
        AdoptDeviceRequest(
            ip_address="192.0.2.77",
            name="lobby camera",
            site_id=site.id,
            mac_address="aa:bb:cc:00:07:77",
        ),
        user,
        db_session,
    )

    assert answer.driver_id == "generic"
    device = (
        await db_session.execute(select(Device).where(Device.id == answer.device_id))
    ).scalar_one()
    assert device.driver_id == "generic"


@pytest.mark.parametrize(
    ("vendor", "device_type", "ports"),
    [
        ("MikroTik", None, []),
        ("MikroTik", "firewall", [80, 443]),
        ("Hikvision", "camera", [80, 554]),
        ("Grandstream", "pbx", [80, 443]),
        ("Proxmox", "hypervisor", [8006]),
        ("Ubiquiti", "camera", [443, 8443]),
        ("Acme", "other", [22]),
    ],
)
def test_the_scan_shows_the_driver_adopt_picks(
    vendor: str, device_type: str | None, ports: list[int]
) -> None:
    """The scan scored hosts without the fingerprint /adopt scores them with, so a host
    one vendor point short of the threshold (a MikroTik seen by its vendor alone)
    showed no driver in the scan and was adopted with one."""
    host = {"vendor": vendor, "device_type": device_type, "open_ports": ports, "hostname": None}
    shown = _scan_driver_match(host)
    picked = _auto_pick_driver(
        vendor=vendor,
        device_type=device_type,
        open_ports=ports,
        fingerprint_data={"vendor": vendor, "hostname": None},
    )
    assert (shown.driver_id if shown else "generic") == picked


@pytest.mark.parametrize("with_controller", [False, True])
async def test_a_device_adopted_without_a_controller_is_online(
    db_session: Any, with_controller: bool
) -> None:
    """E550: nothing reads a device without a controller, so nothing ended its
    "adopting"; adopted in bulk it was online. On a controller the next sync ends it."""
    from uuid import uuid4

    from sqlalchemy import select

    from app.api.v1.endpoints.discovery import AdoptDeviceRequest, adopt_device
    from app.core.dependencies import CurrentUser
    from app.models.core import Controller, Organization, Site, User
    from app.models.devices import Device

    org = Organization(name="adopt org", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="adopt site", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="c", controller_type="omada", host="192.0.2.1", port=8043, site_id=site.id
    )
    db_session.add(ctrl)
    await db_session.flush()
    user = CurrentUser(
        user=User(
            id=uuid4(),
            email=f"{uuid4().hex[:10]}@example.com",
            organization_id=org.id,
            role="org_admin",
            hashed_password="x",
            is_active=True,
        ),
        permissions=["*"],
    )

    answer = await adopt_device(
        AdoptDeviceRequest(
            ip_address="192.0.2.78",
            name="door",
            site_id=site.id,
            driver_id="generic",
            controller_id=ctrl.id if with_controller else None,
        ),
        user,
        db_session,
    )

    row = (
        await db_session.execute(
            select(Device.status, Device.last_seen).where(Device.id == answer.device_id)
        )
    ).one()
    expected = "adopting" if with_controller else "online"
    assert (answer.status, row.status) == (expected, expected)
    assert (row.last_seen is None) is with_controller
