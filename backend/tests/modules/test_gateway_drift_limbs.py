# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1538: a drift check looks at the site's other gateways too. Real PostgreSQL.

Lab, 2026-12-26: a VLAN was distributed to a MikroTik (brain) and an OpenWrt (limb), then
taken off the OpenWrt by hand and switched off on the MikroTik. The check answered that
there is no drift: it read the brain alone, and took a VLAN that is switched off as there.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
import pytest_asyncio

from app.adapters.base import AdapterResult
from app.core.crypto import encrypt_dict
from app.models.core import Controller
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.models import (
    DistributionRecord,
    DistributionStatus,
    DriftResolution,
    DriftType,
    ManagementState,
    NetworkRole,
    SiteRoleAssignment,
)
from app.modules.gateway.services import drift_service
from app.modules.gateway.services.drift_service import DriftService
from tests.modules.test_gateway_drift_not_checked import _Brain, _check, _events
from tests.modules.test_gateway_drift_not_checked import world as world  # noqa: F401

HAS = AdapterResult.ok(data=[{"vlan_id": 40, "name": "vlan40"}])
HAS_NONE = AdapterResult.ok(data=[])
OFF = AdapterResult.ok(data=[{"vlan_id": 40, "name": "vlan40", "disabled": True}])


def _run(world: Any, device_id: Any, *, minutes: int = 0, **fields: Any) -> DistributionRecord:
    steps = [
        {"device_id": str(world.gw.id), "action": "create_vlan_interface", "status": "success"},
        {"device_id": str(device_id), "action": "create_vlan", "status": "success"},
    ]
    values = {
        "resource_type": "vlan",
        "resource_id": world.kept[0].id,
        "action": "create",
        "status": DistributionStatus.COMPLETED,
        "step_results": steps,
        "created_at": datetime.now(UTC) + timedelta(minutes=minutes),
    }
    return DistributionRecord(**world.common, **(values | fields))


@pytest_asyncio.fixture
async def two(db_session, world, monkeypatch):
    """The site of ``world`` with a second gateway that VLAN 40 was distributed to."""
    second = GatewayConnection(
        org_id=world.org.id,
        site_id=world.site.id,
        name="Annex",
        vendor="openwrt",
        host="192.0.2.15",
        credentials=encrypt_dict({"username": "u", "password": "p"}),
        settings={},
        sync_enabled=True,
    )
    db_session.add(second)
    await db_session.flush()
    world.role_map.assignments.append(
        SiteRoleAssignment(gateway_id=second.id, device_type="gateway", role=NetworkRole.LIMB)
    )
    db_session.add(_run(world, second.id))
    await db_session.commit()
    limb = _Brain()
    limb.refused = {}
    asked: list[Any] = []

    def build(gw: Any) -> Any:
        asked.append(gw.id)
        return limb if gw.id == second.id else world.brain

    monkeypatch.setattr(drift_service, "build_adapter", build)
    return SimpleNamespace(gw=second, box=limb, asked=asked)


async def test_a_vlan_taken_off_the_second_gateway_is_found(db_session, world, two) -> None:
    assert await _check(db_session, world) == (0, [])

    two.box.refused = {"vlans": HAS_NONE}
    assert await _check(db_session, world) == (1, [])
    assert await _check(db_session, world) == (0, [])  # the same drift is one event
    [event] = await _events(db_session)
    assert (event.device_id, event.drift_type) == (two.gw.id, DriftType.RESOURCE_MISSING)
    assert event.message == "VLAN 40 (v) missing on limb device"

    two.box.refused = {}
    assert await _check(db_session, world) == (0, [])
    [event] = await _events(db_session)
    assert event.resolution == DriftResolution.AUTO_FIXED


@pytest.mark.parametrize("where", ["brain", "limb"])
async def test_a_vlan_that_is_switched_off_is_found(db_session, world, two, where: str) -> None:
    box, gw = (world.brain, world.gw) if where == "brain" else (two.box, two.gw)
    box.refused = {"vlans": OFF}
    assert await _check(db_session, world) == (1, [])
    [event] = await _events(db_session)
    assert (event.device_id, event.drift_type) == (gw.id, DriftType.RESOURCE_MODIFIED)
    assert event.message == f"VLAN 40 (v) is switched off on the {where} device: switch it on there"

    # A distribution does not switch it on: a reapply said "fixed" and sent nothing.
    with pytest.raises(ValueError, match="this is there but was changed"):
        await DriftService(db_session).resolve_event(event.id, "reapply")

    box.refused = {"vlans": HAS}
    await _check(db_session, world)
    [event] = await _events(db_session)
    assert event.resolution == DriftResolution.AUTO_FIXED


async def test_accepting_it_on_a_limb_keeps_the_vlan_managed(db_session, world, two) -> None:
    """On the brain it makes the VLAN a monitored one, compared nowhere any more."""
    two.box.refused = {"vlans": HAS_NONE}
    await _check(db_session, world)
    [event] = await _events(db_session)
    await DriftService(db_session).resolve_event(event.id, "accept")
    await db_session.commit()
    await db_session.refresh(world.kept[0])
    assert world.kept[0].management_state == ManagementState.MANAGED
    assert await _check(db_session, world) == (0, [])  # answered

    world.brain.refused = {"vlans": HAS_NONE}
    assert (await _check(db_session, world))[0] == 1
    [on_brain] = [e for e in await _events(db_session) if e.device_id == world.gw.id]
    await DriftService(db_session).resolve_event(on_brain.id, "accept")
    await db_session.commit()
    await db_session.refresh(world.kept[0])
    assert world.kept[0].management_state == ManagementState.MONITORED


@pytest.mark.parametrize(
    "later",
    [
        {"status": DistributionStatus.FAILED},
        {"action": "rollback", "step_results": [{"action": "delete_vlan", "status": "success"}]},
    ],
    ids=["failed", "undone"],
)
async def test_only_what_the_last_distribution_put_there_is_wanted(
    db_session,
    world,
    two,
    later: dict[str, Any],
) -> None:
    db_session.add(_run(world, two.gw.id, minutes=5, **later))
    await db_session.commit()
    two.box.refused = {"vlans": HAS_NONE}
    assert await _check(db_session, world) == (0, [])
    assert two.gw.id not in two.asked  # and it is not called for nothing


async def test_a_second_gateway_that_was_not_read_is_named(db_session, world, two) -> None:
    two.box.refused = {"vlans": AdapterResult.fail("403")}
    entry = {"device_id": str(two.gw.id), "device": "Annex", "kind": "vlan"}
    refused = {**entry, "reason": "The gateway refused the read"}
    assert await _check(db_session, world) == (0, [refused])

    two.gw = await db_session.get(GatewayConnection, two.gw.id)
    two.gw.sync_enabled = False
    await db_session.commit()
    two.asked.clear()
    paused = {**entry, "reason": "Sync is switched off for this gateway"}
    assert await _check(db_session, world) == (0, [paused])
    assert two.gw.id not in two.asked

    two.gw.deleted_at = datetime.now(UTC)
    await db_session.commit()
    [removed] = (await _check(db_session, world))[1]
    assert removed["reason"] == "The gateway was removed from FreeSDN"
    assert two.gw.id not in two.asked


async def test_a_network_controller_is_named_as_not_compared(db_session, world) -> None:
    controller = Controller(
        name="Wi-Fi", controller_type="omada", host="192.0.2.18", port=8043, site_id=world.site.id
    )
    db_session.add(controller)
    await db_session.flush()
    world.role_map.assignments.append(
        SiteRoleAssignment(
            controller_id=controller.id, device_type="controller", role=NetworkRole.LIMB
        )
    )
    db_session.add(_run(world, controller.id))
    await db_session.commit()

    assert await _check(db_session, world) == (
        0,
        [
            {
                "device_id": str(controller.id),
                "device": None,
                "kind": "vlan",
                "reason": "This is a network controller: FreeSDN compares VLANs on gateways only",
            }
        ],
    )
