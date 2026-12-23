# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A switch that leaves a PoE schedule's device group gets its power back (SORT E571).

A schedule switches on what its group holds when its window ends. A switch that had been
taken out of the group before that was dropped, and a deleted group took its schedules with
it: the ports they had switched off stayed without power for good.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.api.v1.endpoints import enterprise
from app.api.v1.endpoints import poe as poe_api
from app.models.core import Site
from app.models.devices import Device
from app.models.enterprise import DeviceGroupMembership
from app.models.poe import PoESchedule
from tests.tasks.test_poe_schedule_evaluation import EAST, WEST, _writes_on, lab, switches

__all__ = ["_writes_on", "lab", "switches"]


async def _leave(lab: Any, mac: str) -> None:
    await enterprise.remove_device_from_group(
        lab.group.id, lab.devices[mac].id, db=lab.db, user=lab.user
    )


async def _copies(lab: Any) -> list[PoESchedule]:
    rows = await lab.db.scalars(select(PoESchedule).where(PoESchedule.deleted_at.is_not(None)))
    return list(rows)


async def test_a_switch_taken_out_of_the_group_is_switched_on(lab, switches) -> None:
    """E571: the others stay off until the window ends."""
    row = await lab.schedule(port_numbers=[3, 4])
    await lab.at("Mon 22:00")

    await _leave(lab, EAST)
    await lab.at("Mon 23:00")

    west = {(WEST, 3): False, (WEST, 4): False}
    assert switches.power == {(EAST, 3): True, (EAST, 4): True, **west}
    await lab.at("Tue 06:00")
    assert set(switches.power.values()) == {True}
    assert row.last_action == "power_on" and row.deleted_at is None


async def test_a_deleted_group_leaves_no_port_off(lab, switches) -> None:
    """E571: its schedules are deleted with it, also one that was deleted before and still
    had to switch its ports on. A switch out of reach is tried again."""
    await lab.schedule()
    owes = await lab.schedule(port_numbers=[5])
    await lab.at("Mon 22:00")
    switches.unreachable = {WEST}
    await poe_api.delete_poe_schedule(str(owes.id), session=lab.db, _user=lab.user)
    await lab.at("Mon 22:30")
    assert switches.power[(EAST, 5)] is True and switches.power[(WEST, 5)] is False

    await enterprise.delete_device_group(lab.group.id, db=lab.db, user=lab.user)
    await lab.at("Mon 23:00")
    assert switches.power[(EAST, 3)] is True and switches.power[(WEST, 3)] is False
    switches.unreachable = set()
    await lab.through("Mon 23:00", 5)

    assert set(switches.power.values()) == {True} and len(switches.power) == 4
    sent = len(switches.calls)
    await lab.through("Tue 05:58", 5)
    assert len(switches.calls) == sent


@pytest.mark.parametrize("deletes", [False, True], ids=["one switch leaves", "group deleted"])
async def test_a_schedule_an_earlier_version_deleted_owes_nothing(lab, switches, deletes) -> None:
    """Up to 27.01.0-beta.2 a schedule deleted in its window kept what it did last, and its
    ports were the operator's since."""
    old = await lab.schedule()
    await lab.at("Mon 22:00")
    old_id, old.deleted_at = old.id, datetime(2026, 11, 2, 23, tzinfo=UTC)
    await lab.db.commit()

    if deletes:
        await enterprise.delete_device_group(lab.group.id, db=lab.db, user=lab.user)
    else:
        await _leave(lab, EAST)

    assert [row.id for row in await _copies(lab)] in ([old_id], [])


async def test_a_switch_another_schedule_wants_off_stays_off(lab, switches) -> None:
    """E571: a switch that is moved from one group to the other in the night."""
    await lab.schedule()
    await lab.schedule(device_group_id=None, device_id=lab.devices[EAST].id)
    await lab.at("Mon 22:00")

    await _leave(lab, EAST)
    await lab.through("Mon 22:00", 3)

    assert switches.power == {(EAST, 3): False, (WEST, 3): False}
    await lab.at("Tue 06:00")
    assert set(switches.power.values()) == {True}


@pytest.mark.parametrize("deletes", [False, True], ids=["one switch leaves", "group deleted"])
async def test_a_group_whose_ports_are_on_owes_nothing(lab, switches, deletes) -> None:
    """E571: nor does one for a device that was not in it, or that is no switch."""
    await lab.schedule()
    await lab.at("Mon 22:00")
    camera = Device(
        name="ap",
        site_id=lab.ctrl.site_id,
        controller_id=lab.ctrl.id,
        device_type="access_point",
        mac_address="AA:BB:CC:00:00:03",
        status="online",
    )
    lab.db.add(camera)
    await lab.db.flush()
    lab.db.add(DeviceGroupMembership(group_id=lab.group.id, device_id=camera.id))
    await lab.db.commit()
    for device_id in (camera.id, uuid4()):
        await enterprise.remove_device_from_group(lab.group.id, device_id, db=lab.db, user=lab.user)
    assert await _copies(lab) == []
    await lab.at("Tue 06:00")

    if deletes:
        await enterprise.delete_device_group(lab.group.id, db=lab.db, user=lab.user)
    else:
        await _leave(lab, EAST)

    assert await _copies(lab) == []


@pytest.mark.parametrize("site_too", [False, True], ids=["device", "device and its site"])
async def test_a_switch_deleted_in_the_window_is_switched_on(lab, switches, site_too) -> None:
    """E571: it is out of the inventory, not out of the rack: its cameras had no power until
    somebody looked at the controller. One that was deleted earlier is left alone."""
    before = lab.devices[WEST]
    before.deleted_at = datetime(2026, 11, 2, 21, tzinfo=UTC)
    if site_too:
        site = Site(name="annex", slug=uuid4().hex, organization_id=lab.group.organization_id)
        lab.db.add(site)
        await lab.db.flush()
        lab.devices[EAST].site_id = site.id
    await lab.db.commit()
    await lab.schedule()
    await lab.at("Mon 22:00")
    assert switches.power == {(EAST, 3): False}

    lab.devices[EAST].deleted_at = datetime(2026, 11, 2, 23, tzinfo=UTC)
    if site_too:
        site.deleted_at = datetime(2026, 11, 2, 23, 1, tzinfo=UTC)
    await lab.db.commit()
    await lab.at("Tue 06:00")

    assert switches.power == {(EAST, 3): True}
    await lab.at("Tue 22:00")
    assert switches.power == {(EAST, 3): True}


async def test_the_switches_of_a_deleted_controller_are_left_alone(lab, switches) -> None:
    """E571: with it went the way to them."""
    await lab.schedule()
    await lab.at("Mon 22:00")
    sent = len(switches.calls)
    gone = datetime(2026, 11, 2, 23, tzinfo=UTC)
    lab.ctrl.deleted_at = lab.devices[EAST].deleted_at = lab.devices[WEST].deleted_at = gone
    await lab.db.commit()

    await lab.at("Tue 06:00")

    assert len(switches.calls) == sent
