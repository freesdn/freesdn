# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Controller discovery makes one device per box.

Found on fsdn-lab (2026-12-09/10):

* a firewall gateway's paired controller (the row a staged change needs, under the
  gateway's own id) was discovered like any controller, so the router got a second
  device next to the one the firewall module keeps for the gateway (``gateway:<id>``):
  two lab-openwrt and two lab-chr rows;
* OpenWrt's discovery reported the MAC ``00:00:00:00:00:00`` (its interface dump has
  none), and discovery matched it as a MAC: a second OpenWrt (or a PBX, which reports
  the same) took over the first one's device, and in another organization the insert
  hit ``uq_devices_mac_alive``.

Drives the real ``_discover_devices_for_controller_impl`` against a rolled-back
session with fake adapters, as test_discovery_e2e does."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select

import app.tasks.discovery as discovery
from app.adapters.base import DiscoveredDevice
from app.models.core import Controller, Organization, Site
from app.models.devices import Device
from app.modules.firewall.models import GatewayConnection
from app.tasks.discovery import _real_mac

ZERO = "00:00:00:00:00:00"


class _FakeAdapter:
    def __init__(self, devices: list[DiscoveredDevice]) -> None:
        self._devices = devices

    async def __aenter__(self) -> _FakeAdapter:
        return self

    async def __aexit__(self, *exc: Any) -> bool:
        return False

    async def connect(self) -> None:
        return None

    async def disconnect(self) -> None:
        return None

    async def discover_devices(self) -> list[DiscoveredDevice]:
        return list(self._devices)


def _box(name: str, ip: str, mac: str = ZERO, dtype: str = "firewall") -> DiscoveredDevice:
    return DiscoveredDevice(
        mac_address=mac, ip_address=ip, name=name, vendor="OpenWrt", model="x86",
        firmware_version="25.12", device_type=dtype, status="online",
    )  # fmt: skip


@pytest.fixture
async def world(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    suffix = uuid4().hex[:8]
    org = Organization(name="Box Org", slug=f"box-org-{suffix}")
    db_session.add(org)
    await db_session.flush()
    site = Site(name="Box Site", slug=f"box-site-{suffix}", organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    answers: dict[str, list[DiscoveredDevice]] = {}

    monkeypatch.setattr(
        discovery,
        "build_adapter_for_controller",
        lambda ctrl, *_a, **_k: _FakeAdapter(answers[str(ctrl.host)]),
    )

    class _Ctx:
        async def __aenter__(self) -> Any:
            return db_session

        async def __aexit__(self, *exc: Any) -> bool:
            return False

    monkeypatch.setattr(discovery, "AsyncSessionLocal", lambda: _Ctx())
    monkeypatch.setattr(db_session, "commit", db_session.flush)

    async def _noop(*a: Any, **k: Any) -> None:
        return None

    async def _deep(*a: Any, **k: Any) -> dict[str, Any]:
        return {}

    monkeypatch.setattr(discovery, "publish_controller_event", _noop)
    monkeypatch.setattr(discovery, "publish_device_event", _noop)
    monkeypatch.setattr(discovery, "deep_sync_controller", _deep)
    from app.services.ztp import ZTPEngine

    async def _ztp(self: Any, device: Any, session: Any) -> None:
        return None

    monkeypatch.setattr(ZTPEngine, "evaluate_device", _ztp)

    async def controller(host: str, devices: list[DiscoveredDevice], **kw: Any) -> Controller:
        ctrl = Controller(
            name=f"ctrl-{host}", controller_type="openwrt", host=host, port=443,
            site_id=site.id, is_active=True, sync_enabled=True, config={}, **kw,
        )  # fmt: skip
        db_session.add(ctrl)
        await db_session.flush()
        answers[host] = devices
        return ctrl

    async def live(**where: Any) -> list[Device]:
        stmt = select(Device).where(Device.deleted_at.is_(None))
        for column, value in where.items():
            stmt = stmt.where(getattr(Device, column) == value)
        return list((await db_session.execute(stmt)).scalars().all())

    return type(
        "World", (), {"db": db_session, "org": org, "site": site, "controller": controller,
                      "live": live}
    )  # fmt: skip


def test_placeholder_macs_are_no_mac() -> None:
    assert _real_mac(ZERO) == ""
    assert _real_mac("ff:ff:ff:ff:ff:ff") == ""
    assert _real_mac(None) == ""
    assert _real_mac(" bc:24:11:9a:f7:ae ") == "BC:24:11:9A:F7:AE"


async def test_two_routers_without_a_mac_stay_two_devices(world: Any) -> None:
    a = await world.controller("10.250.0.13", [_box("owrt-a", "10.250.0.13")])
    b = await world.controller("10.250.0.23", [_box("owrt-b", "10.250.0.23")])
    for ctrl in (a, b, a, b):
        result = await discovery._discover_devices_for_controller_impl(str(ctrl.id))
        assert result["success"] is True, result
    rows = await world.live(site_id=world.site.id)
    assert sorted((r.name, r.ip_address, r.mac_address) for r in rows) == [
        ("owrt-a", "10.250.0.13", None),
        ("owrt-b", "10.250.0.23", None),
    ]


async def test_a_gateways_box_is_not_made_twice(world: Any) -> None:
    gw_id = uuid4()
    world.db.add(
        GatewayConnection(
            id=gw_id, org_id=world.org.id, site_id=world.site.id, name="lab-openwrt",
            vendor="openwrt", host="10.250.0.13", port=443, credentials={},
        )
    )  # fmt: skip
    world.db.add(
        Device(
            name="lab-openwrt", ip_address="10.250.0.13", device_type="firewall",
            site_id=world.site.id, external_id=f"gateway:{gw_id}", status="online",
        )
    )  # fmt: skip
    await world.db.flush()
    neighbour = _box("switch", "10.251.3.2", mac="bc:24:11:00:00:02", dtype="switch")
    ctrl = await world.controller("10.250.0.13", [_box("lab-openwrt", "10.250.0.13"), neighbour],
                                  id=gw_id)  # fmt: skip
    result = await discovery._discover_devices_for_controller_impl(str(ctrl.id))
    assert result["success"] is True, result
    boxes = await world.live(ip_address="10.250.0.13")
    assert [b.external_id for b in boxes] == [f"gateway:{gw_id}"]
    assert [d.name for d in await world.live(controller_id=gw_id)] == ["switch"]


async def test_a_copy_made_before_is_kept_and_its_zero_mac_cleared(world: Any) -> None:
    """A tunnel may name the copy discovery made before, so it is not deleted."""
    gw_id = uuid4()
    world.db.add(
        GatewayConnection(
            id=gw_id, org_id=world.org.id, site_id=world.site.id, name="lab-openwrt",
            vendor="openwrt", host="10.250.0.13", port=443, credentials={},
        )
    )  # fmt: skip
    ctrl = await world.controller("10.250.0.13", [_box("lab-openwrt", "10.250.0.13")], id=gw_id)
    world.db.add(
        Device(
            name="old", ip_address="10.250.0.13", device_type="firewall", mac_address=ZERO,
            site_id=world.site.id, controller_id=ctrl.id, status="offline",
        )
    )  # fmt: skip
    await world.db.flush()
    result = await discovery._discover_devices_for_controller_impl(str(ctrl.id))
    assert result["success"] is True, result
    [copy] = await world.live(controller_id=gw_id)
    assert (copy.name, copy.mac_address, copy.status) == ("lab-openwrt", None, "online")
