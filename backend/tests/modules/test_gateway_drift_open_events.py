# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a drift check looks at and when an event is over. Real PostgreSQL.

* E1488: a VLAN an import took over from the brain was never compared, and nothing said so.
* E1489: an event nobody had answered stayed open after the drift was gone.
* E1494: a DNS record with a short name was called missing on OPNsense and pfSense, whose
  entries have the domain in a field of its own.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.adapters.base import AdapterResult
from app.modules.gateway.models import (
    CanonicalVLAN,
    DriftResolution,
    DriftType,
    ManagementState,
    SuppressionRule,
)
from app.modules.gateway.services.drift_service import DriftService
from tests.modules.test_gateway_drift_not_checked import _check, _events
from tests.modules.test_gateway_drift_not_checked import world as world  # noqa: F401

NOTHING = {
    "vlans": AdapterResult.ok(data=[]),
    "scopes": AdapterResult.ok(data={"scopes": []}),
    "dns": AdapterResult.ok(data=[]),
}


async def test_a_vlan_taken_over_from_the_brain_is_compared(db_session, world) -> None:
    """E1488: removed on the brain, and each check said there is no drift."""
    world.kept[0].management_state = ManagementState.ADOPTED
    await db_session.commit()
    assert await _check(db_session, world) == (0, [])

    world.brain.refused = {"vlans": NOTHING["vlans"], "scopes": NOTHING["scopes"]}
    assert await _check(db_session, world) == (2, [])
    assert {e.resource_type for e in await _events(db_session)} == {"vlan", "dhcp_scope"}


@pytest.mark.parametrize(
    ("more", "named"),
    [
        (0, "40 (v)"),
        (11, f"40 (v), {', '.join(f'{tag} (v{tag})' for tag in range(41, 50))} and 2 more"),
    ],
)
async def test_a_vlan_that_is_only_monitored_is_named(
    db_session, world, more: int, named: str
) -> None:
    """E1488: accepting a missing VLAN makes it one, and the next check found "no drift"."""
    world.kept[0].management_state = ManagementState.MONITORED
    db_session.add_all(
        CanonicalVLAN(
            **world.common,
            vlan_id=tag,
            name=f"v{tag}",
            subnet="",
            gateway_ip="",
            management_state=ManagementState.MONITORED,
        )
        for tag in range(41, 41 + more)
    )
    await db_session.commit()
    world.brain.refused = {"vlans": NOTHING["vlans"]}

    new, not_checked = await _check(db_session, world)

    assert (new, not_checked) == (
        0,
        [
            {
                "device_id": str(world.gw.id),
                "device": "Core router",
                "kind": "vlan",
                "reason": f"FreeSDN only monitors VLAN {named} and does not compare it with "
                "the gateway",
            }
        ],
    )


@pytest.mark.parametrize("read", ["vlans", "scopes", "dns"])
async def test_an_open_event_is_over_once_the_gateway_has_it_again(
    db_session, world, read: str
) -> None:
    """E1489. One that was answered keeps the time of its answer."""
    world.brain.refused = {read: NOTHING[read]}
    assert (await _check(db_session, world))[0] == 1
    [event] = await _events(db_session)
    assert (event.resolution, event.resolved_at) == (DriftResolution.PENDING, None)

    world.brain.refused = {read: AdapterResult.fail("timed out")}
    await _check(db_session, world)
    [event] = await _events(db_session)
    assert event.resolution == DriftResolution.PENDING  # not read is not "it is back"

    world.brain.refused = {}
    assert await _check(db_session, world) == (0, [])
    [event] = await _events(db_session)
    assert event.resolution == DriftResolution.AUTO_FIXED
    assert event.resolved_at is not None

    world.brain.refused = {read: NOTHING[read]}
    assert (await _check(db_session, world))[0] == 1  # gone again: news
    [again] = [e for e in await _events(db_session) if e.id != event.id]
    answered = (await DriftService(db_session).resolve_event(again.id, "ignore")).resolved_at
    world.brain.refused = {}
    await _check(db_session, world)
    [again] = [e for e in await _events(db_session) if e.id != event.id]
    assert (again.resolution, again.resolved_at) == (DriftResolution.AUTO_FIXED, answered)


async def test_an_open_event_about_dhcp_a_rule_keeps_off_is_over_with_it(db_session, world) -> None:
    """E1489: the same for a DHCP server that should be off."""
    db_session.add(
        SuppressionRule(
            **world.common,
            device_id=world.gw.id,
            resource_type="dhcp",
            scope="opt1",
            reason="another box serves DHCP there",
            suppression_action="disable",
            is_active=True,
        )
    )
    await db_session.commit()
    ours: dict[str, Any] = {"interface": "vlan40", "names": ["vlan40"], "enabled": True}

    async def state(opt1: bool) -> str:
        rows = [ours, {"interface": "opt1", "enabled": opt1}]
        world.brain.refused = {"scopes": AdapterResult.ok(data={"scopes": rows})}
        await _check(db_session, world)
        [event] = await _events(db_session)
        assert event.drift_type == DriftType.SUPPRESSION_VIOLATED
        return str(event.resolution)

    assert await state(True) == "pending"
    assert await state(True) == "pending"
    assert await state(False) == "auto_fixed"


async def test_a_record_with_a_short_name_is_found_under_its_domain(db_session, world) -> None:
    """E1494. A whole name is still compared as a whole."""
    record = world.kept[2]
    record.hostname = "nas"
    await db_session.commit()
    row = {"host": "NAS", "domain": "lab.example", "server": "10.40.0.5"}
    world.brain.refused = {"dns": AdapterResult.ok(data={"overrides": [row]})}
    assert await _check(db_session, world) == (0, [])

    record.hostname = "nas.other.example"
    await db_session.commit()
    assert await _check(db_session, world) == (1, [])
