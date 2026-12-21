# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""R5: a device renamed here keeps its name through the controller's syncs.

Drives the real ``_discover_devices_for_controller_impl`` against a real (rolled back)
database session with a fake adapter, as test_discovery_e2e does. The discovery wrote
the controller's name over a local rename at every run (every five minutes); a device
nobody renamed still follows a rename made on the controller."""

from __future__ import annotations

from uuid import uuid4

from sqlalchemy import select

import app.tasks.discovery as discovery
from app.adapters.base import DiscoveredDevice
from app.models.core import Controller, Organization, Site
from app.models.devices import Device


class _FakeAdapter:
    def __init__(self, state: dict) -> None:
        self._state = state

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def discover_devices(self):
        return list(self._state["devices"])


def _dev(mac: str, name: str, ip: str) -> DiscoveredDevice:
    return DiscoveredDevice(
        mac_address=mac,
        ip_address=ip,
        name=name,
        vendor="TP-Link",
        model="EAP670",
        firmware_version="1.0.0",
        device_type="access_point",
        status="online",
    )


async def test_a_device_renamed_here_keeps_its_name_through_controller_syncs(
    db_session, monkeypatch
) -> None:
    suffix = uuid4().hex[:8]
    org = Organization(name="R5 Org", slug=f"r5-{suffix}")
    db_session.add(org)
    await db_session.flush()
    site = Site(name="R5 Site", slug=f"r5-site-{suffix}", organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="R5 Omada",
        controller_type="omada",
        host="10.0.0.1",
        port=8043,
        site_id=site.id,
        is_active=True,
        sync_enabled=True,
        config={},
    )
    db_session.add(ctrl)
    await db_session.flush()

    state = {
        "devices": [
            _dev("AA:BB:CC:05:00:01", "AP-1", "10.0.0.11"),
            _dev("AA:BB:CC:05:00:02", "AP-2", "10.0.0.12"),
        ]
    }
    monkeypatch.setattr(
        discovery, "build_adapter_for_controller", lambda *_a, **_k: _FakeAdapter(state)
    )

    class _Ctx:
        async def __aenter__(self):
            return db_session

        async def __aexit__(self, *exc):
            return False

    monkeypatch.setattr(discovery, "AsyncSessionLocal", lambda: _Ctx())
    monkeypatch.setattr(db_session, "commit", db_session.flush)

    async def _noop(*a, **k):
        return None

    async def _deep(*a, **k):
        return {}

    monkeypatch.setattr(discovery, "publish_controller_event", _noop)
    monkeypatch.setattr(discovery, "publish_device_event", _noop)
    monkeypatch.setattr(discovery, "deep_sync_controller", _deep)
    from app.services.ztp import ZTPEngine

    async def _ztp(self, device, session):
        return None

    monkeypatch.setattr(ZTPEngine, "evaluate_device", _ztp)

    async def _by_mac() -> dict[str, Device]:
        rows = (
            (
                await db_session.execute(
                    select(Device).where(
                        Device.controller_id == ctrl.id, Device.deleted_at.is_(None)
                    )
                )
            )
            .scalars()
            .all()
        )
        return {row.mac_address: row for row in rows}

    first = await discovery._discover_devices_for_controller_impl(str(ctrl.id))
    assert first["devices_created"] == 2
    made = await _by_mac()

    # The operator renames one device here.
    made["AA:BB:CC:05:00:01"].name = "Lobby AP"
    await db_session.flush()

    # A sync with the controller's names unchanged: the rename stays.
    second = await discovery._discover_devices_for_controller_impl(str(ctrl.id))
    assert second["devices_updated"] == 2
    rows = await _by_mac()
    assert rows["AA:BB:CC:05:00:01"].name == "Lobby AP"

    # The controller renames both: the device renamed here keeps its name, the other
    # follows the controller.
    state["devices"] = [
        _dev("AA:BB:CC:05:00:01", "AP-1b", "10.0.0.11"),
        _dev("AA:BB:CC:05:00:02", "AP-2b", "10.0.0.12"),
    ]
    await discovery._discover_devices_for_controller_impl(str(ctrl.id))
    rows = await _by_mac()
    assert rows["AA:BB:CC:05:00:01"].name == "Lobby AP"
    assert rows["AA:BB:CC:05:00:01"].discovery_data["source_name"] == "AP-1b"
    assert rows["AA:BB:CC:05:00:02"].name == "AP-2b"
