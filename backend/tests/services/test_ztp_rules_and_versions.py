# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Adoption rules act on a device that waits to be adopted (E414), keep the site they
assign (E413), and a profile's firmware version is the one installed (E420).
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import select

from app.adapters.base import AdapterResult, BaseAdapter
from app.adapters.exceptions import AdapterTimeoutError
from app.models.core import Controller, Organization, Site
from app.models.devices import Device
from app.models.ztp import AdoptionJob, AutoAdoptionRule, MACPreRegistration
from app.services.ztp import AdoptionOrchestrator, ZTPEngine

MAC = "AA:BB:CC:00:00:09"


@pytest_asyncio.fixture
async def world(db_session):
    org = Organization(name="ztp", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    here, target = (Site(name=n, slug=uuid4().hex, organization_id=org.id) for n in ("h", "t"))
    db_session.add_all([here, target])
    await db_session.flush()
    controller = Controller(
        name="c", site_id=here.id, controller_type="omada", host="127.0.0.1", port=1, config={}
    )
    db_session.add(controller)
    await db_session.flush()
    return SimpleNamespace(db=db_session, org=org, here=here, target=target, controller=controller)


async def _found(w: SimpleNamespace, raw: dict[str, Any] | None) -> Device:
    """A device as the discovery stores one it saw for the first time."""
    device = Device(
        name="ap",
        site_id=w.here.id,
        controller_id=w.controller.id,
        device_type="access_point",
        mac_address=MAC,
        status="online",
        device_metadata=raw,
        discovery_data={"source": "discovery"},
    )
    w.db.add(device)
    await w.db.flush()
    return device


def _rule(w: SimpleNamespace) -> AutoAdoptionRule:
    return AutoAdoptionRule(
        organization_id=w.org.id, name="all", enabled=True, target_site_id=w.target.id
    )


@pytest.mark.parametrize(
    "raw",
    [
        {"adopted": True, "state": 1},  # UniFi, in use
        {"status": 14, "statusCategory": 1},  # Omada, connected
        {"status": 0, "statusCategory": 0},  # Omada, disconnected
        {},
        None,
    ],
)
async def test_a_rule_leaves_a_working_device_alone(world, raw) -> None:
    """E414: adding a controller in use matched each of its devices, moved it to the
    rule's site and started an adoption for it."""
    w = world
    w.db.add(_rule(w))
    device = await _found(w, raw)
    assert await ZTPEngine().evaluate_device(device, w.db) is None
    assert device.site_id == w.here.id
    assert (await w.db.execute(select(AdoptionJob.id))).all() == []


@pytest.mark.parametrize(
    "raw", [{"adopted": False}, {"status": 2}, {"status": 20, "statusCategory": 2}]
)
async def test_a_rule_adopts_a_waiting_device_and_keeps_its_site(world, raw) -> None:
    w = world
    w.db.add(_rule(w))
    device = await _found(w, raw)
    job = await ZTPEngine().evaluate_device(device, w.db)
    assert job is not None and job.device_id == device.id
    assert device.site_id == w.target.id
    # E413: what the next discovery reads to leave the site alone.
    assert device.discovery_data == {"source": "discovery", "site_assigned": True}


@pytest.mark.parametrize("gone", [{"is_active": False}, {"deleted_at": datetime.now(UTC)}])
@pytest.mark.parametrize("by", ["rule", "address"])
async def test_a_site_that_is_gone_is_no_target(world, gone, by) -> None:
    """The device went to a site nobody can open, and the next discovery did not find it
    there."""
    w = world
    for name, value in gone.items():
        setattr(w.target, name, value)
    w.db.add(
        _rule(w)
        if by == "rule"
        else MACPreRegistration(
            organization_id=w.org.id, mac_address=MAC, target_site_id=w.target.id, adopted=False
        )
    )
    device = await _found(w, {"adopted": False})
    assert await ZTPEngine().evaluate_device(device, w.db) is not None
    assert device.site_id == w.here.id
    assert device.discovery_data == {"source": "discovery"}


async def test_a_pre_registered_address_is_matched_whatever_its_state(world) -> None:
    w = world
    w.db.add(
        MACPreRegistration(
            organization_id=w.org.id, mac_address=MAC, target_site_id=w.target.id, adopted=False
        )
    )
    device = await _found(w, {"status": 14, "statusCategory": 1})
    assert await ZTPEngine().evaluate_device(device, w.db) is not None
    assert device.site_id == w.target.id
    assert device.discovery_data["site_assigned"] is True


# ── E420 ─────────────────────────────────────────────────────────────────────


class _Upgrading(BaseAdapter):
    """An adapter that installs whatever version its controller offers."""

    def __init__(self, offered: str | None) -> None:
        self.offered = offered
        self.started: list[str] = []

    async def __aenter__(self) -> _Upgrading:
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False

    async def get_firmware_info(self, device_id: str) -> dict[str, Any]:
        if self.offered == "nobody answered":  # only a read, so nothing was started (E1446)
            raise AdapterTimeoutError("no answer from the controller")
        return {"current_version": "1.0", "latest_version": self.offered}

    async def upgrade_firmware(self, device_id: str, *_a: Any, **_k: Any) -> AdapterResult:
        self.started.append(device_id)
        return AdapterResult.ok()


_Upgrading.__abstractmethods__ = frozenset()  # type: ignore[attr-defined]


@pytest.mark.parametrize("offered", ["2.0", "3.1", None, "nobody answered"])
async def test_only_the_version_of_the_profile_is_installed(offered) -> None:
    """E420: the job said that version 2.0 was being installed while the controller
    installed the newest one it had."""
    adapter = _Upgrading(offered)
    orch = AdoptionOrchestrator()

    async def _adapter(*_a: Any, **_k: Any) -> Any:
        return adapter

    async def _write(**kwargs: Any) -> Any:
        return await kwargs["perform"]()

    async def _profile(*_a: Any) -> Any:
        return SimpleNamespace(
            deleted_at=None, auto_firmware_update=True, target_firmware_version="2.0"
        )

    orch._get_adapter = _adapter  # type: ignore[method-assign]
    orch._device_write = _write  # type: ignore[method-assign]
    session = MagicMock()
    session.get = _profile
    device = SimpleNamespace(id=uuid4(), name="ap", mac_address=MAC, firmware_version="1.0")
    job = SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        triggered_by="manual",
        profile_id=uuid4(),
        retry_count=0,
    )
    out = await orch._step_firmware_check(device, job, session)
    assert out["success"] is True
    if offered == "2.0":
        assert adapter.started == [MAC]
        assert "skipped" not in out
    elif offered == "nobody answered":
        assert adapter.started == []
        assert "did not say which version it offers" in out["skipped"]
        assert "may have started" not in out["skipped"]
    else:
        assert adapter.started == []
        assert f"offers {offered or 'no version'}" in out["skipped"]
