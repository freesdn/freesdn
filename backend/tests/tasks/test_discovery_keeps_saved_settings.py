# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What an operator saves while a controller is discovered stays (E396), and a discovery
ends with the right status (E416, E417) and the right site (E413).

Real PostgreSQL, committed rows, through the discovery the worker runs.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select, update

from app.api.v1.endpoints import controllers
from app.core.controller_diagnostics import DETAILS_NOT_READ, public_controller_error
from app.core.login_backoff import LOGIN_LIMIT_WORDS
from app.db.session import CelerySessionLocal
from app.models.core import Controller, ControllerStatus
from app.models.devices import Device
from app.services.controller_sync import _sync_controller_metadata
from app.tasks import discovery, sync
from tests.tasks.test_discovery_tenant_device_authority import inventory, seed_device

__all__ = ["inventory"]

SAVED = {"password": "new-password", "connection_mode": "local", "site_mappings": {}}


class _Info:
    async def get_system_info(self) -> dict[str, Any]:
        return {"controllerVer": "6.3"}


@pytest.mark.parametrize(
    ("said", "version"),
    [
        ({"controllerVer": "6.3", "version": "x"}, "6.3"),
        ({"version": "7.16 (stable)"}, "7.16 (stable)"),
        ({"version": {"version": "2.8.0-RELEASE", "patch": "0"}}, "2.8.0-RELEASE"),
        ({"release_version": "24.10.0", "uptime": 5}, "24.10.0"),
        ({"version": "", "uptime": 5}, None),
    ],
    ids=["Omada", "MikroTik, OPNsense", "pfSense", "OpenWrt", "said nothing"],
)
async def test_each_vendors_version_is_stored(inventory, said, version) -> None:
    """E861: only Omada's name for it was read, so the pages had no version of the others."""

    class _Says:
        async def get_system_info(self) -> dict[str, Any]:
            return said

    async with CelerySessionLocal() as db:
        controller = await db.get(Controller, inventory.controller)
        await _sync_controller_metadata(db, _Says(), controller)
        await db.commit()

    assert (await _stored(inventory.controller)).config["runtime_status"].get("version") == version


async def _store(controller_id: Any, **values: Any) -> None:
    async with CelerySessionLocal() as db:
        await db.execute(update(Controller).where(Controller.id == controller_id).values(**values))
        await db.commit()


async def _stored(controller_id: Any) -> Controller:
    async with CelerySessionLocal() as db:
        return (
            await db.execute(select(Controller).where(Controller.id == controller_id))
        ).scalar_one()


async def test_settings_saved_during_a_discovery_are_kept(inventory) -> None:
    """E396: the discovery wrote back the whole config it had read minutes before, so the
    new password was gone and the old one went to the new address."""
    f = inventory
    await _store(f.controller, config={"password": "old-password", "connection_mode": "local"})

    async def _operator_saves() -> None:
        await _store(f.controller, config=SAVED, host="192.0.2.77")

    f.before_return = _operator_saves
    result = await discovery._discover_devices_for_controller_impl(str(f.controller))

    assert result["success"] is True
    row = await _stored(f.controller)
    assert row.host == "192.0.2.77"
    assert {k: row.config.get(k) for k in SAVED} == SAVED
    assert row.config["last_sync_duration_seconds"] == result["sync_duration_seconds"]


async def test_settings_saved_during_a_deep_sync_are_kept(inventory, monkeypatch) -> None:
    """E396, the longer half: the deep sync talks to the controller for minutes."""
    f = inventory
    await _store(f.controller, config={"password": "old-password"})

    async def _deep(*_a: Any, **_k: Any) -> dict[str, Any]:
        await _store(f.controller, config=SAVED)
        return {}

    monkeypatch.setattr(discovery, "deep_sync_controller", _deep)
    assert (await discovery._discover_devices_for_controller_impl(str(f.controller)))["success"]
    assert (await _stored(f.controller)).config["password"] == "new-password"


async def test_the_runtime_status_does_not_undo_a_saved_setting(inventory) -> None:
    """E396: the deep sync's own write of ``runtime_status`` did the same."""
    f = inventory
    await _store(f.controller, config={"password": "old-password"})
    async with CelerySessionLocal() as db:
        controller = (
            await db.execute(select(Controller).where(Controller.id == f.controller))
        ).scalar_one()
        await db.commit()
        await _store(f.controller, config=SAVED)
        await _sync_controller_metadata(db, _Info(), controller)
        await db.commit()
    config = (await _stored(f.controller)).config
    assert config["password"] == "new-password"
    assert "runtime_status" in config


async def test_a_failed_deep_sync_leaves_a_good_discovery(inventory, monkeypatch) -> None:
    """E417: the rollback expired the controller, the next read of it raised, and the
    discovery that had stored its devices was marked failed. E1453: that the rest was not
    read is said on the controller."""
    f = inventory

    async def _deep(session: Any, *_a: Any, **_k: Any) -> dict[str, Any]:
        # As the real one fails: with its own reads done, so the rollback has a
        # transaction to end.
        await session.execute(select(Controller.id).where(Controller.id == f.controller))
        raise RuntimeError("deep sync failed")

    monkeypatch.setattr(discovery, "deep_sync_controller", _deep)
    result = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert result["success"] is True, result
    row = await _stored(f.controller)
    assert (row.status, row.last_error) == (ControllerStatus.CONNECTED, DETAILS_NOT_READ)
    # E1512: the pages got the general "Controller operation failed" in its place.
    assert public_controller_error(row.last_error) == DETAILS_NOT_READ


# ── E416 ─────────────────────────────────────────────────────────────────────


@pytest.fixture
def lock(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """The solo lock, held by nobody unless a test says so."""
    from app.core import celery_app

    state: dict[str, Any] = {"token": "t"}
    monkeypatch.setattr(celery_app, "acquire_solo_lock", lambda *_a, **_k: state["token"])
    monkeypatch.setattr(celery_app, "release_solo_lock", lambda *_a, **_k: None)
    return state


OLD_SYNC = {"last_sync": datetime(2026, 12, 1, tzinfo=UTC)}


@pytest.mark.parametrize(
    ("found", "before", "after"),
    [
        ("connected", OLD_SYNC, ControllerStatus.CONNECTED),
        ("unreachable", OLD_SYNC, ControllerStatus.UNREACHABLE),
        ("error", {"last_error": "Discovery failed"}, ControllerStatus.ERROR),
        # Not known: asked for before the upgrade, or "syncing" already.
        (None, OLD_SYNC, ControllerStatus.UNKNOWN),
        ("syncing", OLD_SYNC, ControllerStatus.UNKNOWN),
        (None, {"last_error": "Discovery failed", **OLD_SYNC}, ControllerStatus.ERROR),
        (None, {}, ControllerStatus.UNKNOWN),
    ],
)
async def test_a_run_that_did_nothing_does_not_leave_syncing(
    inventory, lock, monkeypatch, found, before, after
) -> None:
    """E416: "Sync now" stores "syncing"; a run skipped because the controller was busy
    never took it back, and no other task does. It goes back to what "Sync now" found:
    a controller nobody reaches read "connected" for a sync it once had."""
    f = inventory
    await _store(f.controller, status=ControllerStatus.SYNCING, **before)

    async def _busy(*_a: Any, **_k: Any) -> None:
        return None

    async def _reason(*_a: Any, **_k: Any) -> str:
        return "in use"

    monkeypatch.setattr(
        discovery, "device_slots", SimpleNamespace(acquire=_busy, abusy_reason=_reason)
    )
    result = await discovery._discover_devices_for_controller(
        str(f.controller), status_before=found
    )
    assert result["reason"] == "device_busy"
    assert (await _stored(f.controller)).status == after


@pytest.mark.parametrize("fails", [False, True])
async def test_a_second_sync_now_waits_for_the_first(inventory, lock, monkeypatch, fails) -> None:
    """E416: a second "Sync now" while a discovery runs does nothing, and says nothing of
    the controller: the one in progress still is. That one ends "syncing" when it is over,
    also when the second came after it had stored "connected", in its longer half."""
    f = inventory
    during: list[Any] = []

    async def _deep(session: Any, *_a: Any, **_k: Any) -> dict[str, Any]:
        await session.commit()
        await _store(f.controller, status=ControllerStatus.SYNCING)
        lock["token"] = None
        second = await discovery._discover_devices_for_controller(
            str(f.controller), status_before="connected"
        )
        during.extend([second["reason"], (await _stored(f.controller)).status])
        if fails:
            raise RuntimeError("deep sync failed")
        return {}

    monkeypatch.setattr(discovery, "deep_sync_controller", _deep)
    result = await discovery._discover_devices_for_controller(str(f.controller))
    assert during == ["already_running", ControllerStatus.SYNCING]
    assert result["success"] is True
    assert (await _stored(f.controller)).status == ControllerStatus.CONNECTED


@pytest.mark.parametrize(
    ("minutes", "error", "after"),
    [
        (13, None, ControllerStatus.UNKNOWN),
        (13, "Discovery failed", ControllerStatus.ERROR),
        (13, DETAILS_NOT_READ, ControllerStatus.UNKNOWN),
        (13, f"Connection failed. {LOGIN_LIMIT_WORDS}", ControllerStatus.UNKNOWN),
        (11, None, ControllerStatus.SYNCING),
    ],
)
async def test_a_killed_run_does_not_leave_syncing_for_good(
    inventory, lock, monkeypatch, minutes, error, after
) -> None:
    """Its worker was killed, and the run given again found the lock it had left and did
    nothing. With auto sync off no other run came by. The lock lives 12 minutes."""
    f = inventory
    since = datetime.now(UTC) - timedelta(minutes=minutes)
    await _store(
        f.controller,
        status=ControllerStatus.SYNCING,
        sync_enabled=False,
        last_error=error,
        updated_at=since,
    )
    await _store(f.peer, status=ControllerStatus.CONNECTED, updated_at=since)
    probes = AsyncMock(return_value={"success": True})
    monkeypatch.setattr(sync, "_check_controller_health", probes)
    assert await asyncio.to_thread(sync.check_controller_health.run) == {"success": True}
    assert (await _stored(f.controller)).status == after
    assert (await _stored(f.peer)).status == ControllerStatus.CONNECTED


async def test_a_run_that_waited_for_a_worker_keeps_its_syncing(inventory, lock) -> None:
    """The time counted from "Sync now". A run that had waited in the queue lost its
    "syncing" to the health check in the middle of its work."""
    f = inventory
    asked = datetime.now(UTC) - timedelta(minutes=13)
    await _store(f.controller, status=ControllerStatus.SYNCING, updated_at=asked)
    during: list[Any] = []

    async def _the_health_check_comes_by() -> None:
        await discovery.take_back_syncing()
        during.append((await _stored(f.controller)).status)

    f.before_return = _the_health_check_comes_by
    result = await discovery._discover_devices_for_controller(str(f.controller))
    assert result["success"] is True
    assert during == [ControllerStatus.SYNCING]
    assert (await _stored(f.controller)).status == ControllerStatus.CONNECTED


def _operator(f: Any) -> Any:
    return SimpleNamespace(
        id=uuid4(), organization_id=f.org, is_superuser=True, role="super_admin", scoped=False
    )


async def test_sync_now_on_a_disabled_controller_says_so(inventory) -> None:
    """E416: it answered "Sync started", and the controller stayed on "syncing". An error:
    the pages show one, and did not look at a ``success: false``."""
    f = inventory
    await _store(f.controller, is_active=False, status=ControllerStatus.CONNECTED)
    async with CelerySessionLocal() as db:
        with pytest.raises(HTTPException) as refused:
            await controllers.sync_controller(f.controller, _operator(f), db, SimpleNamespace())
    assert refused.value.status_code == 409
    assert "disabled" in refused.value.detail
    assert (await _stored(f.controller)).status == ControllerStatus.CONNECTED


async def test_sync_now_tells_its_run_the_status_it_found(inventory, monkeypatch) -> None:
    f = inventory
    await _store(f.controller, status=ControllerStatus.UNREACHABLE)
    queued: list[tuple[Any, ...]] = []

    def _delay(*args: Any) -> Any:
        queued.append(args)
        return SimpleNamespace(id="task-1")

    monkeypatch.setattr(discovery.discover_devices_for_controller, "delay", _delay)
    async with CelerySessionLocal() as db:
        answer = await controllers.sync_controller(
            f.controller, _operator(f), db, SimpleNamespace()
        )
    assert answer["success"] is True
    assert queued == [(str(f.controller), "unreachable")]
    assert (await _stored(f.controller)).status == ControllerStatus.SYNCING


# ── E413 ─────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("assigned", [True, False])
async def test_a_site_assigned_by_provisioning_outlives_a_discovery(inventory, assigned) -> None:
    """E413: five minutes after a rule moved a device to its target site, the discovery
    moved it back to the controller's. A site nothing assigned still follows it."""
    f = inventory
    await seed_device(f, f.controller, f.sibling)
    async with CelerySessionLocal() as db:
        data = {"source_name": "x", **({"site_assigned": True} if assigned else {})}
        await db.execute(update(Device).where(Device.id == f.device).values(discovery_data=data))
        await db.commit()
    result = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert result["devices_updated"] == 1
    async with CelerySessionLocal() as db:
        site = await db.scalar(select(Device.site_id).where(Device.id == f.device))
    assert site == (f.sibling if assigned else f.site)
