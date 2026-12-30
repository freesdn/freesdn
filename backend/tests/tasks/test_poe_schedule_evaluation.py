# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a PoE schedule sends to the switches, minute by minute (SORT E243, E244).

E244: a schedule on a device group was marked done as soon as one switch took the
change. A switch out of reach at 22:00 kept its ports on all night, and one out of reach
at 06:00 left its cameras without power until the next evening. A schedule deleted,
switched off or pointed at other ports during its window left the ports off for good.

And what a second look at those fixes found: two schedules on one port, a switch that can
never take the change, a lost answer, a port switched by hand, a port taken out and put
back.
"""

from __future__ import annotations

import asyncio
import contextlib
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from celery.exceptions import SoftTimeLimitExceeded
from fastapi import HTTPException
from sqlalchemy import select

import app.core.runtime_flags as rf
from app.adapters import io_policy
from app.adapters.apply_context import count_device_write
from app.adapters.base import AdapterResult
from app.api.v1.endpoints import poe as poe_api
from app.core import device_breaker
from app.db.models import Controller
from app.models.core import Organization, Site, UserRole
from app.models.devices import Device, DevicePort
from app.models.enterprise import DeviceGroup, DeviceGroupMembership
from app.models.poe import PoESchedule
from app.models.staging import AdapterPendingChange
from app.services import adapter_factory
from app.tasks import poe

EAST, WEST = "AA:BB:CC:00:00:01", "AA:BB:CC:00:00:02"


class _Switches:
    """The controller's switches: what was written, and the PoE state that left."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, int, bool]] = []
        self.power: dict[tuple[str, int], bool] = {}
        self.unreachable: set[str] = set()
        self.refused: set[tuple[str, int]] = set()
        self.lost: set[tuple[str, int]] = set()
        self.not_sent: set[tuple[str, int]] = set()
        # The ports that follow their port profile, and the ones somebody changed since.
        self.follows: set[tuple[str, int]] = set()
        self.changed: set[tuple[str, int]] = set()
        # The ports that get their power and not yet their profile.
        self.halfway: set[tuple[str, int]] = set()
        # The task runs out of time at this switch, with this.
        self.stops: dict[str, type[BaseException]] = {}
        # The seconds a switch takes, and what is left of the pass (``lab.at`` begins one).
        self.takes: dict[str, float] = {}
        self.left = 110.0

    async def __aenter__(self) -> _Switches:
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False

    async def still_answers(self) -> bool:
        return True

    async def read_switch_ports(self, mac: str, ports: list[int]) -> tuple[Any, dict[int, Any]]:
        return None, {n: {"profileId": "desk"} for n in ports if (mac, n) in self.follows}

    async def change_switch_ports(
        self, mac: str, changes: dict[int, Any], seen: Any = None
    ) -> dict[int, AdapterResult]:
        self.left -= self.takes.get(mac, 0)
        return {n: await self.change_switch_port(mac, n, c) for n, c in changes.items()}

    async def change_switch_port(self, mac: str, port: int, change: Any) -> AdapterResult:
        enabled = change["poe_enabled"]
        if mac in self.stops:
            raise self.stops.pop(mac)
        self.calls.append((mac, port, enabled))
        if mac in self.unreachable or (mac, port) in self.refused:
            return AdapterResult.fail("the switch did not answer", error_code="POE_FAILED")
        if (mac, port) in self.lost:
            # The write path raises for this one; a plain failure it hands back.
            return AdapterResult.fail("the answer was lost", error_code="OUTCOME_UNKNOWN")
        if (mac, port) in self.not_sent:
            late = AdapterResult.fail("it was not its turn", error_code="NOT_SENT")
            late.data = {"time_over": True}
            return late
        if self.power.get((mac, port)) is enabled and "follow_again" not in change:
            return AdapterResult.ok({})  # it is as asked: the adapter sends nothing

        async def taken() -> None:
            self.power[(mac, port)] = enabled

        await count_device_write(taken())
        self.follows.discard((mac, port))
        if (mac, port) in self.halfway:
            return AdapterResult.fail("on, not on its profile", error_code="OUTCOME_UNKNOWN")
        if "follow_again" in change and (mac, port) in self.changed:
            return AdapterResult.ok({"own_settings": True}, message="settings of its own now")
        if "follow_again" in change:
            assert change["follow_again"] == {"profileId": "desk"}
            self.follows.add((mac, port))
        return AdapterResult.ok({})


class _Store:
    """The few calls the pauses make to Valkey, kept in memory."""

    def __init__(self) -> None:
        self.kept: dict[str, str] = {}

    def get(self, key: str) -> str | None:
        return self.kept.get(key)

    def set(self, key: str, value: str, *, ex: int, nx: bool = False) -> bool | None:
        if nx and key in self.kept:
            return None
        self.kept[key] = value
        return True

    def delete(self, *keys: str) -> None:
        for key in keys:
            self.kept.pop(key, None)


@pytest.fixture(autouse=True)
def _writes_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    store = _Store()
    monkeypatch.setattr(device_breaker, "_default_redis", lambda: store)
    # Pauses of exactly 1, 2, 4, 8 and 15 minutes.
    monkeypatch.setattr(device_breaker.random, "uniform", lambda _low, _high: 1.0)


@pytest.fixture
def switches(monkeypatch: pytest.MonkeyPatch) -> _Switches:
    fake = _Switches()
    monkeypatch.setattr(adapter_factory, "get_adapter", lambda **_k: fake)
    return fake


@pytest_asyncio.fixture
async def lab(db_session, monkeypatch: pytest.MonkeyPatch) -> Any:
    """Two switches in a group, and a way to run the evaluation at a time of the week."""
    org = Organization(name="poe", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="c", site_id=site.id, controller_type="omada", host="127.0.0.1", port=443
    )
    group = DeviceGroup(name="cameras", organization_id=org.id, site_id=site.id)
    db_session.add_all([ctrl, group])
    await db_session.flush()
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
        db_session.add(devices[mac])
        await db_session.flush()
        db_session.add(DeviceGroupMembership(group_id=group.id, device_id=devices[mac].id))
    await db_session.commit()

    monkeypatch.setattr(poe, "AsyncSessionLocal", lambda: contextlib.nullcontext(db_session))

    async def at(when: str) -> dict[str, Any]:
        """Evaluate at e.g. ``Fri 22:00``, in the week from Monday 2026-11-02."""
        day, clock = when.split()
        number = 2 + ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].index(day)
        hour, minute = clock.split(":")
        now = datetime(2026, 11, number, int(hour), int(minute), tzinfo=UTC)
        return await poe._evaluate_poe_schedules(now)

    async def through(when: str, minutes: int, step: int = 1) -> None:
        """Evaluate every ``step`` minutes for ``minutes`` minutes after ``when``."""
        day, clock = when.split()
        number = 2 + ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].index(day)
        hour, minute = clock.split(":")
        start = datetime(2026, 11, number, int(hour), int(minute), tzinfo=UTC)
        for past in range(step, minutes + 1, step):
            await poe._evaluate_poe_schedules(start + timedelta(minutes=past))

    async def by_hand(mac: str, port: int, enabled: bool) -> None:
        """Switch a port's PoE on the PoE page."""
        row = await db_session.scalar(
            select(DevicePort).where(
                DevicePort.device_id == devices[mac].id, DevicePort.port_number == port
            )
        )
        await poe_api.update_poe_port(
            str(row.id),
            poe_api.PoEPortUpdateIn(poe_enabled=enabled),
            session=db_session,
            _user=user,
        )

    async def ports(mac: str, *numbers: int) -> None:
        """The switch ``mac`` was synced and has these ports."""
        db_session.add_all(
            DevicePort(device_id=devices[mac].id, port_number=number) for number in numbers
        )
        await db_session.commit()

    async def failures() -> list[tuple[str, int, bool, str]]:
        """The failed schedule writes in the change history."""
        rows = await db_session.execute(
            select(AdapterPendingChange).where(AdapterPendingChange.status == "failed")
        )
        return sorted(
            (r.target_id, port, r.payload["enabled"], r.failure_reason or "")
            for r in rows.scalars()
            for group in r.payload.get("changes") or [r.payload]
            for port in group.get("ports") or [group["port"]]
        )

    async def schedule(**fields: Any) -> PoESchedule:
        values: dict[str, Any] = {
            "organization_id": org.id,
            "name": "night",
            "device_group_id": group.id,
            "port_numbers": [3],
            "power_off_time": "22:00",
            "power_on_time": "06:00",
            "days_of_week": [0, 1, 2, 3, 4],
            "timezone": "UTC",
            **fields,
        }
        row = PoESchedule(**values)
        db_session.add(row)
        await db_session.commit()
        return row

    user = SimpleNamespace(
        id=uuid4(),
        organization_id=org.id,
        role=UserRole.ORG_ADMIN,
        is_scoped=False,
        can_access_site=lambda _site_id: True,
    )
    return SimpleNamespace(
        db=db_session,
        ctrl=ctrl,
        group=group,
        devices=devices,
        at=at,
        through=through,
        schedule=schedule,
        by_hand=by_hand,
        ports=ports,
        failures=failures,
        user=user,
    )


async def test_friday_nights_ports_are_on_again_on_saturday(lab, switches) -> None:
    """E243: the weekday schedule never switched its ports on on Saturday."""
    await lab.schedule()

    await lab.at("Fri 22:00")
    assert switches.power == {(EAST, 3): False, (WEST, 3): False}
    await lab.at("Sat 05:59")
    assert switches.power == {(EAST, 3): False, (WEST, 3): False}
    await lab.at("Sat 06:00")
    assert switches.power == {(EAST, 3): True, (WEST, 3): True}

    sent = len(switches.calls)
    await lab.at("Sun 22:00")
    assert len(switches.calls) == sent, "Sunday is not listed"


async def test_a_switch_out_of_reach_is_tried_again(lab, switches) -> None:
    """E244: one switch that answered marked the whole group done. The other is tried
    again until it takes the change; the first is not written again."""
    row = await lab.schedule()
    switches.unreachable = {WEST}

    await lab.at("Mon 22:00")
    await lab.at("Mon 22:01")
    assert switches.power == {(EAST, 3): False}
    assert (row.last_action, row.last_action_at) == ("power_off", None)

    switches.unreachable = set()
    await lab.at("Mon 22:03")
    assert switches.power == {(EAST, 3): False, (WEST, 3): False}
    assert row.last_action_at is not None
    assert [c for c in switches.calls if c[0] == EAST] == [(EAST, 3, False)]

    sent = len(switches.calls)
    await lab.at("Mon 22:04")
    assert len(switches.calls) == sent


async def test_a_power_on_owed_on_an_unlisted_day_is_tried_again(lab, switches) -> None:
    """E243 and E244 together: Saturday is not listed, and one switch misses 06:00."""
    await lab.schedule()
    await lab.at("Fri 22:00")
    switches.unreachable = {WEST}
    await lab.at("Sat 06:00")
    switches.unreachable = set()

    await lab.at("Sat 06:01")

    assert switches.power == {(EAST, 3): True, (WEST, 3): True}


async def test_a_port_a_switch_refuses_does_not_stop_the_others(lab, switches) -> None:
    """E244: the ports after a refused one were never tried, and the ones before it, off
    already, were forgotten: the morning found nothing to switch on."""
    row = await lab.schedule(
        device_group_id=None, device_id=lab.devices[EAST].id, port_numbers=[3, 4, 5]
    )
    switches.refused = {(EAST, 4)}

    await lab.at("Mon 22:00")
    assert switches.power == {(EAST, 3): False, (EAST, 5): False}
    assert (row.last_action, row.last_action_at) == ("power_off", None)

    switches.refused = set()
    await lab.at("Tue 06:00")
    assert switches.power == {(EAST, 3): True, (EAST, 4): True, (EAST, 5): True}


async def test_a_change_no_switch_took_is_not_recorded(lab, switches) -> None:
    """Kept as it was: nothing was switched, so nothing is marked and all is tried again."""
    row = await lab.schedule()
    switches.unreachable = {EAST, WEST}

    await lab.at("Mon 22:00")

    assert (row.last_action, row.last_action_at) == (None, None)


async def test_a_schedule_deleted_in_its_window_switches_its_ports_on(lab, switches) -> None:
    """E244: the ports stayed off, and nothing in FreeSDN named them any more."""
    row = await lab.schedule()
    await lab.at("Mon 22:00")

    await poe_api.delete_poe_schedule(str(row.id), session=lab.db, _user=lab.user)
    switches.unreachable = {WEST}
    await lab.at("Mon 23:00")
    assert switches.power == {(EAST, 3): True, (WEST, 3): False}
    switches.unreachable = set()
    await lab.at("Mon 23:01")
    assert switches.power == {(EAST, 3): True, (WEST, 3): True}

    sent = len(switches.calls)
    await lab.at("Tue 22:00")
    assert len(switches.calls) == sent, "a deleted schedule switches nothing off"


async def test_a_schedule_switched_off_in_its_window_switches_its_ports_on(lab, switches) -> None:
    """E244, the same for the enabled switch; switched on again it works as before."""
    row = await lab.schedule()
    await lab.at("Mon 22:00")

    async def _set(enabled: bool) -> None:
        await poe_api.update_poe_schedule(
            str(row.id),
            poe_api.PoEScheduleUpdateIn(enabled=enabled),
            session=lab.db,
            _user=lab.user,
        )

    await _set(False)
    await lab.at("Mon 23:00")
    assert switches.power == {(EAST, 3): True, (WEST, 3): True}
    await _set(True)
    await lab.at("Mon 23:30")
    assert switches.power == {(EAST, 3): False, (WEST, 3): False}


async def test_a_port_taken_out_in_the_window_is_switched_on(lab, switches) -> None:
    """E244: port 3 was dropped and port 5 added while the ports were off. Port 3 stayed
    off for good and port 5 stayed on until the next evening."""
    row = await lab.schedule(
        device_group_id=None, device_id=lab.devices[EAST].id, port_numbers=[3, 4]
    )
    await lab.at("Mon 22:00")

    await poe_api.update_poe_schedule(
        str(row.id),
        poe_api.PoEScheduleUpdateIn(port_numbers=[4, 5]),
        session=lab.db,
        _user=lab.user,
    )
    await lab.at("Mon 23:00")

    assert switches.power == {(EAST, 3): True, (EAST, 4): False, (EAST, 5): False}
    listed = await poe_api.list_poe_schedules(site_id=None, session=lab.db, _user=lab.user)
    assert [s.id for s in listed] == [str(row.id)]
    await lab.at("Tue 06:00")
    assert set(switches.power.values()) == {True}


async def test_a_schedule_pointed_at_another_switch_frees_the_first(lab, switches) -> None:
    """E244: the switch it no longer covers is switched on, the new one off."""
    row = await lab.schedule(device_group_id=None, device_id=lab.devices[EAST].id)
    await lab.at("Mon 22:00")

    await poe_api.update_poe_schedule(
        str(row.id),
        poe_api.PoEScheduleUpdateIn(device_id=str(lab.devices[WEST].id)),
        session=lab.db,
        _user=lab.user,
    )
    await lab.at("Mon 23:00")

    assert switches.power == {(EAST, 3): True, (WEST, 3): False}


async def test_a_rename_in_the_window_switches_nothing(lab, switches) -> None:
    """E244: nothing is owed after it. The edit is also answered: it was saved, and then
    the reply failed on the time the database had set."""
    row = await lab.schedule()
    await lab.at("Mon 22:00")
    sent = len(switches.calls)

    reply = await poe_api.update_poe_schedule(
        str(row.id),
        poe_api.PoEScheduleUpdateIn(name="nights", port_numbers=[3]),
        session=lab.db,
        _user=lab.user,
    )
    await lab.at("Mon 23:00")

    assert (reply.name, reply.last_action) == ("nights", "power_off") and reply.updated_at
    assert len(switches.calls) == sent
    assert len((await lab.db.execute(select(PoESchedule))).scalars().all()) == 1


async def test_a_schedule_an_earlier_version_left_switched_off_is_left_alone(lab, switches) -> None:
    """A schedule switched off months ago with its last action "power_off" is no order to
    switch ports on after an update, nor is deleting it."""
    row = await lab.schedule(
        enabled=False, last_action="power_off", last_action_at=datetime(2026, 9, 1, tzinfo=UTC)
    )

    await lab.at("Mon 12:00")
    await poe_api.delete_poe_schedule(str(row.id), session=lab.db, _user=lab.user)
    await lab.at("Mon 12:01")

    assert switches.calls == []


async def test_a_port_another_schedule_holds_off_stays_off(lab, switches) -> None:
    """E244: weeknights and the whole weekend on the same ports. Friday's window ended on
    Saturday at 06:00 and switched the ports on; the weekend schedule had switched them off
    at midnight and did not look again."""
    await lab.schedule()
    weekend = {"days_of_week": [5, 6], "power_off_time": "00:00", "power_on_time": "23:59"}
    await lab.schedule(name="weekend", port_numbers=[3], **weekend)
    await lab.at("Fri 22:00")
    await lab.at("Sat 00:00")

    await lab.at("Sat 06:00")
    await lab.at("Sat 06:01")
    assert switches.power == {(EAST, 3): False, (WEST, 3): False}

    await lab.at("Sat 23:59")
    assert switches.power == {(EAST, 3): True, (WEST, 3): True}


async def test_only_the_ports_both_schedules_have_are_held(lab, switches) -> None:
    """E244: port 4 is Friday's alone and comes on at 06:00. Port 3 waits for the weekend
    schedule, also when that one is switched off instead of coming to its end."""
    east = {"device_group_id": None, "device_id": lab.devices[EAST].id}
    night = await lab.schedule(**east, port_numbers=[3, 4])
    weekend = await lab.schedule(
        **east,
        name="weekend",
        days_of_week=[5, 6],
        power_off_time="00:00",
        power_on_time="23:59",
    )
    await lab.at("Fri 22:00")
    await lab.at("Sat 00:00")
    await lab.at("Sat 06:00")
    assert switches.power == {(EAST, 3): False, (EAST, 4): True}

    await poe_api.update_poe_schedule(
        str(weekend.id),
        poe_api.PoEScheduleUpdateIn(enabled=False),
        session=lab.db,
        _user=lab.user,
    )
    await lab.at("Sat 07:00")
    assert switches.power == {(EAST, 3): True, (EAST, 4): True}
    assert night.last_action_at is not None


async def test_a_deleted_schedule_leaves_its_replacements_ports_off(lab, switches) -> None:
    """E244: a new schedule was made for the same ports and the old one deleted. The old
    one switched them on in the middle of the night."""
    old = await lab.schedule()
    await lab.at("Mon 22:00")
    await lab.schedule(name="new")
    await lab.at("Mon 22:30")

    await poe_api.delete_poe_schedule(str(old.id), session=lab.db, _user=lab.user)
    await lab.at("Mon 23:00")
    assert switches.power == {(EAST, 3): False, (WEST, 3): False}

    await lab.at("Tue 06:00")
    assert switches.power == {(EAST, 3): True, (WEST, 3): True}
    await lab.at("Tue 06:01")
    assert old.last_action_at is not None, "nothing is owed any more"


async def test_what_can_never_work_is_said_once_and_not_sent(lab, switches) -> None:
    """E244: an access point in the group, and a switch without that port, got a login, a
    write and a new row in the change history every minute, for ever."""
    access_point = Device(
        name="ap",
        site_id=lab.devices[EAST].site_id,
        controller_id=lab.ctrl.id,
        device_type="access_point",
        mac_address="AA:BB:CC:00:00:03",
        status="online",
    )
    lab.db.add(access_point)
    await lab.db.flush()
    lab.db.add(DeviceGroupMembership(group_id=lab.group.id, device_id=access_point.id))
    await lab.ports(EAST, 1, 2, 3)
    await lab.ports(WEST, 1, 2)
    switches.unreachable = {WEST, access_point.mac_address}
    row = await lab.schedule()

    await lab.at("Mon 22:00")
    await lab.through("Mon 22:00", 30)

    assert switches.calls == [(EAST, 3, False)]
    assert row.last_action_at is not None, "nothing is owed"
    [west, ap] = await lab.failures()
    assert west[:3] == (WEST, 3, False) and "This switch has no port 3" in west[3]
    assert ap[:3] == (access_point.mac_address, 3, False) and "not a switch" in ap[3]


async def test_another_vendors_switch_is_said_once_and_not_sent(lab, switches) -> None:
    """E244: the same for a switch of a controller FreeSDN cannot switch PoE on."""
    lab.ctrl.controller_type = "unifi"
    switches.unreachable = {EAST}
    await lab.schedule(device_group_id=None, device_id=lab.devices[EAST].id)

    await lab.at("Mon 22:00")
    await lab.through("Mon 22:00", 10)

    assert switches.calls == []
    [east] = await lab.failures()
    assert "cannot switch PoE ports on a unifi controller" in east[3]


async def test_a_switch_that_is_gone_is_tried_less_and_less(lab, switches) -> None:
    """E244: tried every minute of the night: a login and a new row each time."""
    await lab.schedule()
    switches.unreachable = {WEST}

    await lab.at("Mon 22:00")
    await lab.through("Mon 22:00", 60)

    # At 22:00, 22:01, :03, :07, :15, :30, :45 and 23:00.
    assert [c for c in switches.calls if c[0] == WEST] == [(WEST, 3, False)] * 8
    assert [c for c in switches.calls if c[0] == EAST] == [(EAST, 3, False)]
    switches.unreachable = set()
    await lab.at("Mon 23:15")
    assert switches.power == {(EAST, 3): False, (WEST, 3): False}


async def test_a_power_on_no_switch_takes_ends_some_hours_later(lab, switches) -> None:
    """E244: the hidden copy of a deleted schedule was tried every minute for ever. It
    ends, and the change history says that the port was left without power."""
    row = await lab.schedule(device_group_id=None, device_id=lab.devices[EAST].id)
    await lab.at("Mon 22:00")
    await poe_api.delete_poe_schedule(str(row.id), session=lab.db, _user=lab.user)
    switches.unreachable = {EAST}

    await lab.through("Mon 22:00", 11 * 60, step=5)
    assert row.last_action_at is None, "still tried in the morning"
    await lab.through("Tue 09:00", 5 * 60, step=5)

    assert row.last_action_at is not None
    assert any("switch it on by hand" in reason for *_what, reason in await lab.failures())
    switches.unreachable = set()
    sent = len(switches.calls)
    assert sent < 60
    await lab.through("Tue 14:00", 12 * 60, step=60)
    assert len(switches.calls) == sent


async def test_a_port_switched_by_hand_since_is_left_alone(lab, switches) -> None:
    """E244: after the schedule was deleted, someone switched the port on and off again.
    The deleted schedule then switched it on."""
    await lab.ports(EAST, 3)
    row = await lab.schedule(device_group_id=None, device_id=lab.devices[EAST].id)
    await lab.at("Mon 22:00")
    await lab.by_hand(EAST, 3, True)
    await lab.by_hand(EAST, 3, False)
    await poe_api.delete_poe_schedule(str(row.id), session=lab.db, _user=lab.user)

    await lab.at("Mon 23:00")

    assert switches.power == {(EAST, 3): False}
    assert row.last_action_at is not None


async def test_a_change_by_hand_counts_from_when_it_was_made(lab, switches) -> None:
    """E1558: staged before the schedule's time and applied after it, a power on counted as
    older than the schedule. Its next try switched the port off again."""
    await lab.ports(EAST, 3)
    await lab.schedule(device_group_id=None, device_id=lab.devices[EAST].id)
    switches.refused = {(EAST, 3)}
    await lab.at("Mon 22:00")
    switches.refused = set()
    await lab.by_hand(EAST, 3, True)
    made = await lab.db.scalar(
        select(AdapterPendingChange).where(AdapterPendingChange.status == "applied")
    )
    made.created_at = datetime(2026, 11, 2, 21, 55, tzinfo=UTC)
    await lab.db.commit()

    await lab.at("Mon 22:03")

    assert switches.power == {(EAST, 3): True}


@pytest.mark.parametrize("stopped", [False, True], ids=["answer lost", "stopped before 22:00"])
async def test_a_change_by_hand_without_an_answer_counts_from_when_it_was_sent(
    lab, switches, stopped
) -> None:
    """E1582: staged at 21:50 and sent after 22:00, a power on whose answer was lost counted as
    older than the schedule, whose next try took the port off again. One whose task was stopped
    is closed by the sweep, five minutes later: it was sent before the schedule's time."""
    await lab.ports(EAST, 3)
    await lab.schedule(device_group_id=None, device_id=lab.devices[EAST].id)
    switches.refused = {(EAST, 3)}
    await lab.at("Mon 22:00")
    switches.refused, switches.lost = set(), {(EAST, 3)}
    with pytest.raises(HTTPException, match="the answer was lost"):
        await lab.by_hand(EAST, 3, True)
    switches.lost = set()
    sent = await lab.db.scalar(
        select(AdapterPendingChange).where(
            AdapterPendingChange.status == "reconciliation_required"
        )
    )
    assert sent.applied_at is None
    sent.created_at = datetime(2026, 11, 2, 21, 50, tzinfo=UTC)
    if stopped:
        sent.updated_at = datetime(2026, 11, 2, 22, 1, tzinfo=UTC)
        sent.failure_reason = "apply timed out in the 'applying' state: the outcome is UNKNOWN."
    await lab.db.commit()
    calls = len(switches.calls)

    await lab.at("Mon 22:03")

    assert switches.calls[calls:] == ([(EAST, 3, False)] if stopped else [])


async def test_a_port_that_gives_no_clear_answer_does_not_stop_the_others(lab, switches) -> None:
    """E244: the write itself raises when the answer was lost, and the ports after that
    one were never tried."""
    row = await lab.schedule(
        device_group_id=None, device_id=lab.devices[EAST].id, port_numbers=[3, 4, 5]
    )
    switches.lost = {(EAST, 3)}

    await lab.at("Mon 22:00")

    assert switches.power == {(EAST, 4): False, (EAST, 5): False}
    # Port 3 may be off: the morning switches it on as well.
    assert (row.last_action, row.last_action_at) == ("power_off", None)
    switches.lost = set()
    await lab.at("Tue 06:00")
    assert switches.power == {(EAST, 3): True, (EAST, 4): True, (EAST, 5): True}


async def test_a_port_taken_out_and_put_back_is_off_again(lab, switches) -> None:
    """E244: port 3 was taken out during the window, which switched it on, and put back.
    The schedule found its own "off" from 22:00 and left the port on."""
    row = await lab.schedule(
        device_group_id=None, device_id=lab.devices[EAST].id, port_numbers=[3, 4]
    )
    await lab.at("Mon 22:00")

    async def _set(port_numbers: list[int]) -> None:
        await poe_api.update_poe_schedule(
            str(row.id),
            poe_api.PoEScheduleUpdateIn(port_numbers=port_numbers),
            session=lab.db,
            _user=lab.user,
        )

    await _set([4])
    await lab.at("Mon 23:00")
    assert switches.power == {(EAST, 3): True, (EAST, 4): False}
    await _set([3, 4])
    await lab.at("Mon 23:30")
    assert switches.power == {(EAST, 3): False, (EAST, 4): False}


async def test_read_only_mode_uses_up_no_try(lab, switches, monkeypatch) -> None:
    """Read-only mode refuses every write. It is no failure of the switch: once it is
    over, the ports come on with the next look."""
    row = await lab.schedule(device_group_id=None, device_id=lab.devices[EAST].id)
    await lab.at("Mon 22:00")
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: True)
    await lab.at("Tue 06:00")
    await lab.through("Tue 06:00", 14 * 60, step=15)
    assert row.last_action == "power_off" and switches.power == {(EAST, 3): False}

    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    await lab.at("Tue 20:01")
    assert switches.power == {(EAST, 3): True}


async def _schedule_rows(lab: Any) -> list[AdapterPendingChange]:
    rows = await lab.db.execute(
        select(AdapterPendingChange)
        .where(AdapterPendingChange.feature == "direct.switch.port.poe.schedule")
        .order_by(AdapterPendingChange.created_at)
    )
    return list(rows.scalars())


async def test_the_ports_of_a_switch_are_one_change(lab, switches) -> None:
    """E571: 48 ports were 48 changes of four requests each, and the task was stopped long
    before the last. One change per switch now; what a port of it refused is on record."""
    await lab.schedule(port_numbers=list(range(1, 49)))
    switches.refused = {(EAST, 7)}

    await lab.at("Mon 22:00")

    rows = {row.target_id: row for row in await _schedule_rows(lab)}
    assert len(rows) == len(await _schedule_rows(lab)) == 2
    assert rows[WEST].status == "applied"
    assert rows[WEST].payload["changes"] == [
        {"ports": list(range(1, 49)), "config": {"poe_enabled": False}}
    ]
    # The switch took 47 of them: not a refusal, and the row says which one it was.
    assert rows[EAST].status == "reconciliation_required"
    states = rows[EAST].applied_response["outcome_unknown"]["data"]["ports"]
    assert states == {str(n): "failed" if n == 7 else "done" for n in range(1, 49)}
    assert rows[EAST].failure_reason == "port 7 failed: the switch did not answer"

    sent = len(switches.calls)
    switches.refused = set()
    await lab.at("Mon 22:01")
    assert switches.calls[sent:] == [(EAST, 7, False)]


async def test_each_port_of_a_change_has_its_own_outcome(lab, switches) -> None:
    """E571: a schedule read the outcome of a port from the row of the switch. One that was
    refused, or not sent, counted as "may be off" with one whose answer was lost."""
    row = await lab.schedule(
        device_group_id=None, device_id=lab.devices[EAST].id, port_numbers=[3, 4, 5, 6]
    )
    switches.refused, switches.lost = {(EAST, 4)}, {(EAST, 5)}
    switches.not_sent = {(EAST, 6)}

    await lab.at("Mon 22:00")

    since = datetime(2026, 11, 2, 22, tzinfo=UTC) - timedelta(days=400)
    newest, failed, _ = await poe._poe_writes(lab.db, row, lab.devices[EAST], since)
    assert {port: made[:2] for port, made in newest.items()} == {
        3: (False, "applied"),
        5: (False, "reconciliation_required"),
    }
    assert failed == {(4, False), (6, False)}

    sent = len(switches.calls)
    switches.refused = switches.lost = switches.not_sent = set()
    await lab.at("Mon 22:01")
    # The one whose answer was lost is last: it can end the turn of those behind it.
    assert switches.calls[sent:] == [(EAST, n, False) for n in (4, 6, 5)]


async def test_a_port_that_was_off_already_is_done_in_a_failed_row_too(lab, switches) -> None:
    """E571: nothing was sent to it, the only other port was refused, and the row kept the
    refusal alone. The next try switched off again what somebody had switched on since."""
    await lab.schedule(device_group_id=None, device_id=lab.devices[EAST].id, port_numbers=[3, 4])
    switches.power = {(EAST, 3): False}
    switches.refused = {(EAST, 4)}

    await lab.at("Mon 22:00")
    [row] = await _schedule_rows(lab)
    assert row.status == "failed" and "port 4 failed" in row.failure_reason
    assert row.applied_response == {"data": {"ports": {"3": "done", "4": "failed"}}}

    switches.power[(EAST, 3)] = True  # on the controller's own page
    switches.refused = set()
    await lab.at("Mon 22:01")
    assert switches.power == {(EAST, 3): True, (EAST, 4): False}


async def test_a_switch_without_time_left_has_its_turn_in_the_next_pass(
    lab, switches, monkeypatch
) -> None:
    """E571: the pass ends before the task's time limit. A switch it does not reach did not
    fail: it is not kept waiting. That it had no turn is on record, once a window."""
    row = await lab.schedule(port_numbers=[3, 4])
    left = iter([100.0, 10.0, 10.0])
    monkeypatch.setattr(io_policy, "time_left", lambda: next(left, 100.0), raising=False)

    await lab.at("Mon 22:00")

    assert len(switches.power) == 2
    assert (row.last_action, row.last_action_at) == ("power_off", None)
    said = await lab.failures()
    late = next(mac for mac in (EAST, WEST) if (mac, 3) not in switches.power)
    assert [(mac, port, on) for mac, port, on, _why in said] == [(late, 3, False), (late, 4, False)]
    assert "before this switch had its turn. Nothing was sent" in said[0][3]
    await lab.at("Mon 22:01")
    assert len(switches.power) == 2 and await lab.failures() == said
    await lab.at("Mon 22:02")
    assert len(switches.power) == 4 and row.last_action_at is not None


@pytest.fixture
def clock(switches, monkeypatch) -> _Switches:
    """The time of a pass goes as ``switches.takes`` says."""
    monkeypatch.setattr(io_policy, "time_left", lambda: switches.left)
    evaluate = poe._evaluate_poe_schedules

    async def one_pass(now: datetime) -> dict[str, Any]:
        switches.left = 110.0
        return await evaluate(now)

    monkeypatch.setattr(poe, "_evaluate_poe_schedules", one_pass)
    return switches


async def test_a_large_switch_behind_a_dead_one_is_switched(lab, clock) -> None:
    """E571: a switch was begun only with time for all its ports. Behind one that did not
    answer, one of 48 ports was put off in every pass: its ports kept their power all
    night, and nothing said so."""
    await lab.schedule(port_numbers=list(range(1, 49)))
    clock.unreachable, clock.takes = {EAST}, {EAST: 45.0}

    await lab.at("Mon 22:00")

    assert clock.power == {(WEST, port): False for port in range(1, 49)}


async def test_a_switch_that_failed_comes_after_the_others(lab, clock) -> None:
    """E571: a switch that takes all the time of a pass and gives no answer was asked first
    in each of them, and the one behind it never."""
    await lab.schedule()
    clock.unreachable, clock.takes = {EAST}, {EAST: 105.0}

    await lab.at("Mon 22:00")
    assert clock.power == {}
    assert (WEST, 3) in [(mac, port) for mac, port, _on, _why in await lab.failures()]
    await lab.through("Mon 22:00", 3)

    assert clock.power == {(WEST, 3): False}


@pytest.mark.parametrize("ends", ["no time left", "stopped"])
async def test_a_pass_that_was_cut_does_not_block_the_next(lab, clock, ends) -> None:
    """E571: the pass after a pause holds the right to try again for five minutes. One that
    ended without a failure of a switch kept it, and those after it did nothing."""
    await lab.schedule()
    clock.unreachable, clock.takes = {WEST}, {}
    await lab.at("Mon 22:00")
    clock.unreachable = set()
    if ends == "stopped":
        clock.stops = {WEST: SoftTimeLimitExceeded}
        with pytest.raises(SoftTimeLimitExceeded):
            await lab.at("Mon 22:03")
    else:
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(io_policy, "time_left", lambda: 5.0)
            await lab.at("Mon 22:03")
    assert (WEST, 3) not in clock.power

    await lab.at("Mon 22:04")

    assert clock.power == {(EAST, 3): False, (WEST, 3): False}


@pytest.mark.parametrize("wanted", [True, False])
async def test_a_switch_on_by_hand_without_an_answer_ends_no_retry(lab, switches, wanted) -> None:
    """E571: the schedule still owed the port its power. Somebody switched it on by hand and
    the answer was lost: that counted as done, and the port stayed off. One who wanted it
    off is not overruled."""
    await lab.ports(EAST, 3)
    await lab.schedule()
    await lab.at("Mon 22:00")
    switches.unreachable = {EAST}
    await lab.at("Tue 06:00")
    switches.unreachable, switches.lost = set(), {(EAST, 3)}
    with pytest.raises(HTTPException, match="the answer was lost"):
        await lab.by_hand(EAST, 3, wanted)
    switches.lost = set()
    by_hand = await lab.db.scalar(
        select(AdapterPendingChange).where(AdapterPendingChange.feature == "direct.switch.port.poe")
    )
    assert by_hand.status == "reconciliation_required"
    # The rows of a test are of one transaction, so of one time: this one came last.
    by_hand.updated_at = datetime.now(UTC)
    await lab.db.commit()

    await lab.through("Tue 06:00", 5)

    assert switches.power == {(EAST, 3): wanted, (WEST, 3): True}


async def test_a_port_with_power_that_does_not_follow_its_profile_yet(lab, switches) -> None:
    """E571: it counts as on, and only the way back to its profile is tried again."""
    switches.follows = {(EAST, 3)}
    await lab.schedule(device_group_id=None, device_id=lab.devices[EAST].id)
    await lab.at("Mon 22:00")
    switches.halfway = {(EAST, 3)}

    await lab.at("Tue 06:00")
    assert switches.power == {(EAST, 3): True} and switches.follows == set()
    [status] = [row.status for row in await _schedule_rows(lab) if row.payload["enabled"]]
    assert status == "reconciliation_required"
    switches.halfway = set()
    await lab.through("Tue 06:00", 3)

    assert switches.power == {(EAST, 3): True} and switches.follows == {(EAST, 3)}


@pytest.mark.parametrize("stopped", [SoftTimeLimitExceeded, asyncio.CancelledError])
async def test_a_pass_that_runs_out_of_time_keeps_what_it_did(lab, switches, stopped) -> None:
    """E571: the time limit was taken for a failure of the switch, or ended the pass before
    anything was saved: the next one began again at the first switch, and the morning
    found nothing to switch on."""
    row = await lab.schedule(port_numbers=[3, 4])
    switches.stops = {WEST: stopped}

    # The first switch is done, and the time is up at the other one.
    with pytest.raises(stopped):
        await lab.at("Mon 22:00")
    assert (row.last_action, row.last_action_at) == ("power_off", None)
    assert switches.power == {(EAST, 3): False, (EAST, 4): False}
    sent = len(switches.calls)
    await lab.at("Mon 22:01")

    assert set(switches.power.values()) == {False} and len(switches.power) == 4
    assert EAST not in {mac for mac, _port, _on in switches.calls[sent:]}
    assert row.last_action_at is not None


async def test_ports_follow_their_profile_again_in_the_morning(lab, switches) -> None:
    """E571: every port a schedule switched off had settings of its own from then on, and
    no change of its port profile reached it any more. A port that never followed one, or
    that somebody changed during the night, is left as it is."""
    switches.follows = {(EAST, 3), (EAST, 4), (WEST, 3)}
    await lab.schedule(port_numbers=[3, 4])

    await lab.at("Mon 22:00")
    assert switches.follows == set()
    switches.changed = {(EAST, 4)}
    await lab.at("Tue 06:00")

    assert set(switches.power.values()) == {True}
    assert switches.follows == {(EAST, 3), (WEST, 3)}
    # Said where the change is on record, for the port that has its own settings now.
    states = [row.applied_response["data"]["ports"] for row in await _schedule_rows(lab)]
    assert {"3": "done", "4": "own_settings"} in states


async def test_a_port_switched_by_hand_stays_off_its_profile(lab, switches) -> None:
    """E571: somebody switched it on during the night: that is a change of theirs."""
    await lab.ports(EAST, 3)
    switches.follows = {(EAST, 3)}
    await lab.schedule(device_group_id=None, device_id=lab.devices[EAST].id)
    await lab.at("Mon 22:00")
    await lab.by_hand(EAST, 3, True)

    await lab.at("Tue 06:00")

    assert switches.power == {(EAST, 3): True} and switches.follows == set()


async def test_the_profile_is_remembered_across_two_schedules_and_a_stop(lab, switches) -> None:
    """E571: the first schedule takes the port off its profile, the second finds it off and
    is the one that switches it on. A task killed in its write leaves the row open."""
    switches.follows = {(EAST, 3)}
    east = {"device_group_id": None, "device_id": lab.devices[EAST].id}
    await lab.schedule(**east)
    await lab.at("Fri 22:00")
    [row] = await _schedule_rows(lab)
    row.status = "applying"
    await lab.db.commit()
    weekend = {"days_of_week": [5, 6], "power_off_time": "00:00", "power_on_time": "23:59"}
    await lab.schedule(**east, name="weekend", **weekend)
    await lab.at("Sat 00:00")

    await lab.at("Sat 06:00")
    await lab.at("Sat 23:59")

    assert switches.power == {(EAST, 3): True} and switches.follows == {(EAST, 3)}
