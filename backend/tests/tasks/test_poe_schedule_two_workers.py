# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""PoE schedules when a pass is killed, and when two workers run one (SORT E571).

With real connections and committed rows, removed after: a pass that is killed leaves what
it had committed, which is the staging ledger and not the schedule.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import delete, select, text

import app.services.device_writes as device_writes
from app.api.v1.endpoints import enterprise
from app.api.v1.endpoints import poe as poe_api
from app.db.models import Controller
from app.db.session import celery_session_factory
from app.models.core import Organization, Site, UserRole
from app.models.devices import Device
from app.models.enterprise import DeviceGroup, DeviceGroupMembership
from app.models.poe import PoESchedule
from app.tasks import poe
from tests.tasks.test_poe_schedule_evaluation import EAST, WEST, _Switches, _writes_on, switches

__all__ = ["_writes_on", "switches"]


class _KilledError(BaseException):
    """What nothing in the task catches: out of memory, the container is stopped."""


@pytest.fixture
async def night(switches: _Switches, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Any]:
    """Two switches in a group with a schedule from 22:00 to 06:00, which has run a night."""
    monkeypatch.setattr(device_writes, "ledger_session_factory", None)
    org_id, tag = uuid4(), uuid4().hex
    async with celery_session_factory() as setup:
        setup.add(Organization(id=org_id, name="poe-killed", slug=tag))
        await setup.flush()
        site = Site(name="s", slug=tag, organization_id=org_id)
        setup.add(site)
        await setup.flush()
        ctrl = Controller(
            name="c", site_id=site.id, controller_type="omada", host="192.0.2.1", port=443
        )
        group = DeviceGroup(name="cameras", organization_id=org_id, site_id=site.id)
        setup.add_all([ctrl, group])
        await setup.flush()
        devices = {}
        for mac in (EAST, WEST):
            devices[mac] = Device(
                name=mac,
                site_id=site.id,
                controller_id=ctrl.id,
                device_type="switch",
                mac_address=mac,
                status="online",
            )
            setup.add(devices[mac])
            await setup.flush()
            setup.add(DeviceGroupMembership(group_id=group.id, device_id=devices[mac].id))
        schedule = PoESchedule(
            organization_id=org_id,
            name="night",
            device_group_id=group.id,
            port_numbers=[3],
            power_off_time="22:00",
            power_on_time="06:00",
            days_of_week=[],
            timezone="UTC",
        )
        setup.add(schedule)
        await setup.commit()

    async def at(day: int, hour: int, minute: int = 0) -> dict[str, Any]:
        return await poe._evaluate_poe_schedules(datetime(2026, 11, day, hour, minute, tzinfo=UTC))

    async def last_action() -> str | None:
        async with celery_session_factory() as check:
            return await check.scalar(
                select(PoESchedule.last_action).where(PoESchedule.id == schedule.id)
            )

    try:
        await at(2, 22)
        await at(3, 6)
        assert switches.power == {(EAST, 3): True, (WEST, 3): True}
        assert await last_action() == "power_on"
        yield SimpleNamespace(
            at=at,
            last_action=last_action,
            schedule=schedule,
            group=group,
            devices=devices,
            user=SimpleNamespace(
                id=uuid4(),
                organization_id=org_id,
                role=UserRole.ORG_ADMIN,
                is_scoped=False,
                can_access_site=lambda _site_id: True,
            ),
        )
    finally:
        async with celery_session_factory() as cleanup:
            await cleanup.execute(delete(Organization).where(Organization.id == org_id))
            await cleanup.commit()


async def _killed_at_ten(night: Any, switches: _Switches) -> None:
    """The first switch is off, and the pass is killed at the second."""
    switches.stops = {WEST: _KilledError}
    with pytest.raises(_KilledError):
        await night.at(3, 22)
    assert switches.power == {(EAST, 3): False, (WEST, 3): True}
    assert await night.last_action() == "power_on"


async def test_ports_a_killed_pass_switched_off_are_on_after_the_window(night, switches) -> None:
    """E571: what a pass did was stored at its end. One that was killed after it had switched
    ports off left "power_on" there, and at six there was nothing to do: they stayed off
    until the end of the next window. No pass came between (the worker was down)."""
    await _killed_at_ten(night, switches)

    await night.at(4, 6)

    assert switches.power == {(EAST, 3): True, (WEST, 3): True}
    sent = len(switches.calls)
    await night.at(4, 6, 1)
    assert len(switches.calls) == sent and await night.last_action() == "power_on"


@pytest.mark.parametrize(
    "change", ["deleted", "switched off", "other ports", "left the group", "group deleted"]
)
async def test_what_ends_a_schedule_after_a_killed_pass_switches_its_ports_on(
    night, switches, change
) -> None:
    """E571: a schedule that was changed or deleted before the next pass seemed to have
    nothing off, and its ports stayed off for good."""
    await _killed_at_ten(night, switches)
    schedule_id, group_id = str(night.schedule.id), night.group.id
    user = {"_user": night.user}

    async with celery_session_factory() as session:
        if change == "deleted":
            await poe_api.delete_poe_schedule(schedule_id, session=session, **user)
        elif change == "left the group":
            await enterprise.remove_device_from_group(
                group_id, night.devices[EAST].id, db=session, user=night.user
            )
        elif change == "group deleted":
            await enterprise.delete_device_group(group_id, db=session, user=night.user)
        else:
            edit = {"enabled": False} if change == "switched off" else {"port_numbers": [4]}
            await poe_api.update_poe_schedule(
                schedule_id, poe_api.PoEScheduleUpdateIn(**edit), session=session, **user
            )
    await night.at(3, 23)

    assert switches.power[(EAST, 3)] is True


async def test_a_new_target_is_not_taken_for_switched_off(night, switches) -> None:
    """E571: a schedule that is pointed at another switch starts over: what a killed pass of
    it did elsewhere says nothing of that one."""
    await _killed_at_ten(night, switches)
    async with celery_session_factory() as session:
        await poe_api.update_poe_schedule(
            str(night.schedule.id),
            poe_api.PoEScheduleUpdateIn(device_id=str(night.devices[WEST].id)),
            session=session,
            _user=night.user,
        )

    assert await night.last_action() is None
    await night.at(3, 23)
    assert switches.power == {(EAST, 3): True, (WEST, 3): False}
    assert await night.last_action() == "power_off"


async def test_a_second_worker_leaves_the_schedules_to_the_first(
    night, switches, monkeypatch
) -> None:
    """E571: a pass can take longer than the minute to the next one. The other worker does
    not send the same changes a second time, nor wait for the first."""
    waits, go_on = asyncio.Event(), asyncio.Event()
    change = switches.change_switch_ports

    async def slow(*args: Any, **more: Any) -> Any:
        waits.set()
        await go_on.wait()
        return await change(*args, **more)

    monkeypatch.setattr(switches, "change_switch_ports", slow)
    sent = len(switches.calls)
    first = asyncio.create_task(night.at(3, 22))
    async with asyncio.timeout(20):
        await waits.wait()
        second = await night.at(3, 22, 1)
        assert second["evaluated"] == 0 and len(switches.calls) == sent
        go_on.set()
        assert (await first)["actions"] == 1

    assert switches.calls[sent:] == [(EAST, 3, False), (WEST, 3, False)]
    await night.at(3, 22, 2)
    assert len(switches.calls) == sent + 2


async def test_a_switch_leaves_its_group_after_one_turn(night, switches, monkeypatch) -> None:
    """E722: a pass holds its schedules until its end, and a switch that was taken out of the
    group meanwhile waited for the turns of all the others, up to two minutes. The rest of the
    pass is for the next one."""
    change, tasks = switches.change_switch_ports, []
    sent = len(switches.calls)

    async def leave() -> int:
        """What had been sent when the switch was out of the group."""
        async with celery_session_factory() as session:
            await enterprise.remove_device_from_group(
                night.group.id, night.devices[EAST].id, db=session, user=night.user
            )
        return len(switches.calls) - sent

    async def meanwhile(*args: Any, **more: Any) -> Any:
        """The switch leaves its group while the first one has its turn."""
        if not tasks:
            tasks.append(asyncio.create_task(leave()))
            async with celery_session_factory() as look:
                for _ in range(100):
                    if await look.scalar(text("SELECT count(*) FROM pg_locks WHERE NOT granted")):
                        break
                    await asyncio.sleep(0.05)
        else:
            await asyncio.sleep(1)
        return await change(*args, **more)

    monkeypatch.setattr(switches, "change_switch_ports", meanwhile)

    async with asyncio.timeout(30):
        await night.at(3, 22)
        assert await tasks[0] == 1

    assert switches.calls[sent:] == [(EAST, 3, False)]
    await night.at(3, 22, 1)
    assert switches.power == {(EAST, 3): True, (WEST, 3): False}
    await night.at(4, 6)
    assert switches.power == {(EAST, 3): True, (WEST, 3): True}
