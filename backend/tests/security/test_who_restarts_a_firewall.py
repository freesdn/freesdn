# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E1319: a restart of a firewall needs an administrator, whichever page starts it.

The gateway page asks an organization administrator, and a staged restart of an OPNsense a
site administrator. A bulk job and the device list asked for ``device:reboot`` alone, which
an operator holds for switches and access points, and a firewall has a row in that list too.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from app.api.v1.endpoints import devices as devices_api
from app.models.core import Controller, Site
from app.models.devices import Device
from app.services.managed_devices import restart_permission
from app.tasks import bulk_operations as bulk
from tests.security.test_who_starts_a_firmware_upgrade import _V1
from tests.security.test_who_starts_a_firmware_upgrade import world as world

_VENDORS = ("omada", "opnsense", "pfsense", "mikrotik")


@pytest.fixture
async def fleet(world: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    """One device behind a controller of each kind, and a gateway's own row."""
    site = Site(id=uuid4(), organization_id=world.org.id, name="Main", slug=uuid4().hex)
    world.db.add(site)
    await world.db.flush()
    rows: dict[str, Device] = {}
    for number, vendor in enumerate((*_VENDORS, "gateway")):
        controller = None
        if vendor != "gateway":
            controller = Controller(
                id=uuid4(),
                site_id=site.id,
                name=vendor,
                controller_type=vendor,
                host=f"192.0.2.{number + 10}",
                port=443,
            )
            world.db.add(controller)
            await world.db.flush()
        rows[vendor] = Device(
            id=uuid4(),
            name=vendor,
            site_id=site.id,
            controller_id=controller.id if controller else None,
            device_type="switch" if vendor == "omada" else "gateway",
            mac_address=f"AA:BB:CC:00:01:0{number}",
            external_id=f"gateway:{uuid4()}" if vendor == "gateway" else None,
            status="online",
            lifecycle_state="managed",
        )
        world.db.add(rows[vendor])
    await world.db.commit()
    monkeypatch.setattr(bulk.execute_bulk_operation, "apply_async", MagicMock())

    async def start(role: str, *names: str) -> Any:
        body = {
            "operation": "reboot",
            "target": {"scope": "device_list", "device_ids": [str(rows[n].id) for n in names]},
        }
        routes = {"job": ("POST", f"{_V1}/enterprise/bulk-operations", body)}
        return (await world.send(world.caller(role), routes))["job"]

    async def restart(role: str, name: str) -> Any:
        path = f"{_V1}/devices/{rows[name].id}/reboot?confirm=true"
        return (await world.send(world.caller(role), {"one": ("POST", path, None)}))["one"]

    return SimpleNamespace(world=world, rows=rows, start=start, restart=restart)


@pytest.mark.parametrize(
    ("role", "refused"),
    [
        ("operator", {"gateway", "opnsense", "pfsense", "mikrotik"}),
        ("site_admin", {"gateway"}),
        ("org_admin", set()),
        ("super_admin", set()),
    ],
)
async def test_a_bulk_restart_of_a_firewall_needs_an_administrator(
    fleet: Any, role: str, refused: set[str]
) -> None:
    for name in fleet.rows:
        answer = await fleet.start(role, name)
        expected = 403 if name in refused else 201
        assert answer.status_code == expected, (name, answer.text)
        assert ("is a firewall" in answer.text) is (name in refused)


async def test_one_firewall_among_switches_refuses_the_whole_job(fleet: Any) -> None:
    answer = await fleet.start("operator", "omada", "gateway")
    assert answer.status_code == 403 and "gateway is a firewall" in answer.text, answer.text


@pytest.mark.parametrize("name", ["opnsense", "pfsense", "mikrotik"])
async def test_nor_does_an_operator_restart_one_from_the_device_list(
    fleet: Any, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    reached = AsyncMock(side_effect=RuntimeError("the device was asked"))
    monkeypatch.setattr(devices_api, "_get_adapter_for_device", reached)
    refused = await fleet.restart("operator", name)
    assert refused.status_code == 403 and "needs an administrator" in refused.text, refused.text
    reached.assert_not_awaited()

    with pytest.raises(RuntimeError, match="the device was asked"):
        await fleet.restart("site_admin", name)
    with pytest.raises(RuntimeError, match="the device was asked"):
        await fleet.restart("operator", "omada")


@pytest.mark.parametrize(("role", "restarted"), [("operator", False), ("org_admin", True)])
async def test_the_job_asks_again_when_it_runs(
    fleet: Any, monkeypatch: pytest.MonkeyPatch, role: str, restarted: bool
) -> None:
    """One queued before this rule, or whose starter is an operator since."""
    sent = AsyncMock()
    monkeypatch.setattr(bulk, "_reboot_device", sent)
    service = SimpleNamespace(record_device_result=AsyncMock())
    job = SimpleNamespace(
        id=uuid4(),
        operation="reboot",
        organization_id=fleet.world.org.id,
        triggered_by=None,
        config=None,
    )
    for name in ("gateway", "omada"):
        await bulk._execute_on_device(
            fleet.world.db,
            service,
            job,
            fleet.rows[name].id,
            fleet.world.caller(role),
            "device:reboot",
        )

    results = [call.args[2] for call in service.record_device_result.await_args_list]
    assert results == (["success"] * 2 if restarted else ["skipped", "success"])
    assert sent.await_count == (2 if restarted else 1)


def test_a_device_without_a_controller_that_is_no_gateway() -> None:
    camera = SimpleNamespace(controller=None, external_id="camera:0b7c")
    assert restart_permission(camera) == "device:reboot"
    assert restart_permission(SimpleNamespace(controller=None, external_id=None)) == "device:reboot"
