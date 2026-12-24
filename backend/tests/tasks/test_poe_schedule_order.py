# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Which switch a pass of the PoE schedules asks first (SORT E571).

A small simulation: controllers that answer and controllers that do not, with the time each
takes, and the passes of the schedule task one after the other. The bound that is asserted:

A switch whose controller answers, and is free, has its turn within K passes, whatever the
others do, with

    K = 1 + (L x the controllers that have just gone + the work of the due switches of
        controllers that answer, in seconds) // (110 s - L)

L is what a controller that gives no answer costs: here 30 seconds, one request. In FreeSDN
it is up to 47: a request (30), what is read back (4), whether it answers anything (10), and
the logout (3). Each controller that has just gone costs that once, and each other switch its
own turn once: who had a turn is behind who had none. Nor does a pass do less than its 110
seconds, but for the L of a controller whose request it cuts at its end: that one is not
known to be gone, and is asked again. A controller already known to be gone takes nothing, as
it comes last, nor does a busy one: it is waited for when all others had their turn. (Work is
also a write that hangs at a controller that answers. A switch that takes longer than a pass
counts twice.)
"""

from __future__ import annotations

import contextlib
import math
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import select, text

import app.core.runtime_flags as rf
from app.adapters import io_policy
from app.adapters.apply_context import count_device_write
from app.adapters.base import AdapterResult
from app.adapters.exceptions import AdapterTimeoutError
from app.adapters.omada.exceptions import OmadaLoginCutShortError
from app.core import device_breaker, device_slot
from app.db.models import Controller
from app.models.core import Organization, Site
from app.models.devices import Device
from app.models.enterprise import DeviceGroup, DeviceGroupMembership
from app.models.poe import PoESchedule
from app.models.staging import AdapterPendingChange
from app.services import adapter_factory
from app.tasks import poe
from tests.tasks.test_poe_schedule_evaluation import _Store

#: Seconds: a pass, a request nobody answers, a login, a port, and what a port needs to begin.
PASS, SILENCE, LOGIN, PORT, PORT_NEEDS = 110.0, 30.0, 2.0, 1.4, 8.0
#: Seconds until a controller that is well has answered whether it is there.
SIGN = 1.0
ALL = list(range(1, 49))
WORK = LOGIN + 48 * PORT
EVENING = datetime(2026, 11, 2, 22, tzinfo=UTC)
MORNING = datetime(2026, 11, 3, 6, tzinfo=UTC)


class _Gear:
    """The controllers and their switches, and the time that is left of the pass."""

    def __init__(self) -> None:
        self.left = PASS
        self.login = LOGIN
        self.dead: set[str] = set()
        #: Ports that are always refused, and ports whose write is never answered.
        self.refused: set[tuple[str, int]] = set()
        self.silent: set[tuple[str, int]] = set()
        #: Switches whose ports the controller does not answer to a read, and single ports.
        self.unreadable: set[str] = set()
        self.unread: set[tuple[str, int]] = set()
        #: Controllers that take a login and answer nothing after it, those with a slow
        #: login (seconds), and those somebody else has the turn of.
        self.hangs: set[str] = set()
        self.slow: dict[str, float] = {}
        self.busy: set[str] = set()
        #: Who asked for the turn of a controller, and how long it would have waited.
        self.turns: list[tuple[str, float]] = []
        self.ends_the_task: set[str] = set()
        self.logins: list[str] = []
        self.asked: list[str] = []
        self.power: dict[tuple[str, int], bool] = {}

    def spend(self, seconds: float) -> bool:
        """Whether the pass had that much time left: if not, it cuts the request."""
        enough = seconds <= self.left
        self.left = max(0.0, self.left - seconds)
        return enough


class _Session:
    """One login at one controller."""

    def __init__(self, gear: _Gear, host: str) -> None:
        self.gear, self.host = gear, host

    async def __aenter__(self) -> _Session:
        self.gear.logins.append(self.host)
        dead = self.host in self.gear.dead
        login = SILENCE if dead else self.gear.slow.get(self.host, self.gear.login)
        if not self.gear.spend(login):
            raise OmadaLoginCutShortError("Omada connection failed: Request timed out")
        if dead:
            raise AdapterTimeoutError("Request timed out")
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False

    async def read_switch_ports(self, mac: str, _ports: list[int]) -> tuple[Any, dict[int, Any]]:
        if mac in self.gear.unreadable:
            self.gear.spend(SILENCE)
            raise AdapterTimeoutError("Request timed out")
        return None, {}

    async def still_answers(self) -> bool | None:
        """None: the end of the pass cut the question."""
        if self.host in self.gear.dead | self.gear.hangs:
            return False
        return True if self.gear.spend(SIGN) else None

    async def change_switch_ports(
        self, mac: str, changes: dict[int, Any], _seen: Any = None
    ) -> dict[int, AdapterResult]:
        gear = self.gear
        gear.asked.append(mac)
        if mac in gear.ends_the_task:
            raise SoftTimeLimitExceeded
        done: dict[int, AdapterResult] = {}
        ended: dict[str, bool] = {}
        for port, change in changes.items():
            if gear.left < PORT_NEEDS:
                ended = ended or {"time_over": True}
            if ended:
                done[port] = AdapterResult.fail("Nothing was sent to it.", error_code="NOT_SENT")
                done[port].data = dict(ended)
                continue
            if (mac, port) in gear.unread and change["poe_enabled"]:
                # Before a power-on each port is read by itself.
                ended = {"controller_gone" if gear.spend(SILENCE) else "time_over": True}
                done[port] = AdapterResult.fail("Nothing was sent to it.", error_code="NOT_SENT")
                done[port].data = dict(ended)
                continue
            if (mac, port) in gear.silent or self.host in gear.hangs:
                ended = {"controller_gone" if gear.spend(SILENCE) else "time_over": True}
                done[port] = AdapterResult.fail("may have been made", error_code="OUTCOME_UNKNOWN")
                done[port].data = dict(ended)
                continue
            gear.spend(PORT)
            if (mac, port) in gear.refused:
                done[port] = AdapterResult.fail("no PoE", error_code="PORT_UPDATE_FAILED")
                continue

            async def taken(port: int = port, on: bool = change["poe_enabled"]) -> None:
                gear.power[(mac, port)] = on

            await count_device_write(taken())
            done[port] = AdapterResult.ok({"port": port})
        return done


@pytest_asyncio.fixture
async def lab(db_session, monkeypatch: pytest.MonkeyPatch) -> Any:
    gear, store = _Gear(), _Store()
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    monkeypatch.setattr(device_breaker, "_default_redis", lambda: store)
    monkeypatch.setattr(device_breaker.controller_breaker, "_redis_factory", lambda: store)
    monkeypatch.setattr(device_breaker.random, "uniform", lambda _low, _high: 1.0)
    monkeypatch.setattr(adapter_factory, "get_adapter", lambda **k: _Session(gear, k["host"]))
    monkeypatch.setattr(poe, "AsyncSessionLocal", lambda: contextlib.nullcontext(db_session))
    monkeypatch.setattr(io_policy, "time_left", lambda: gear.left)
    hosts: dict[str, str] = {}
    take = device_slot.device_slots.acquire

    async def acquire(key: str, holder: str, *, wait: float = 0.0, **more: Any) -> Any:
        """The turn of a controller, which somebody else may have."""
        host = hosts.get(key, "")
        gear.turns.append((host, wait))
        if host in gear.busy:
            gear.spend(wait)
            return None
        return await take(key, holder, wait=wait, **more)

    monkeypatch.setattr(device_slot.device_slots, "acquire", acquire)
    # Schedules that never had a turn go in the order the table has them, which is any. Room
    # that other tests left puts a later row before the first ones, so begin with an empty
    # table: the rows are then read as they are made. The end of the test takes this back.
    await db_session.execute(text("TRUNCATE devices.poe_schedules"))
    org = Organization(name="order", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    devices: list[Device] = []

    async def controller(host: str, switches: int = 1) -> list[str]:
        """A controller with that many switches; their MAC addresses."""
        ctrl = Controller(name=host, site_id=site.id, controller_type="omada", host=host, port=443)
        db_session.add(ctrl)
        await db_session.flush()
        hosts[device_slot.controller_slot_key(ctrl)] = host
        macs = []
        for _ in range(switches):
            macs.append(f"AA:BB:CC:00:00:{len(devices) + 1:02X}")
            device = Device(
                name=f"{len(devices):03}",
                site_id=site.id,
                controller_id=ctrl.id,
                device_type="switch",
                mac_address=macs[-1],
                status="online",
            )
            db_session.add(device)
            await db_session.flush()
            device.controller = ctrl
            devices.append(device)
        return macs

    async def schedules(ports: list[int], *, one_for_all: bool) -> None:
        """Every switch made so far is off from 22:00 to 06:00."""
        values: dict[str, Any] = {
            "organization_id": org.id,
            "port_numbers": ports,
            "power_off_time": "22:00",
            "power_on_time": "06:00",
            "days_of_week": [],
            "timezone": "UTC",
        }
        if one_for_all:
            group = DeviceGroup(name="all", organization_id=org.id, site_id=site.id)
            db_session.add(group)
            await db_session.flush()
            for device in devices:
                db_session.add(DeviceGroupMembership(group_id=group.id, device_id=device.id))
            db_session.add(PoESchedule(name="all", device_group_id=group.id, **values))
        else:
            for device in devices:
                db_session.add(PoESchedule(name=device.name, device_id=device.id, **values))
                await db_session.flush()
        await db_session.commit()

    async def passes(start: datetime, count: int, *, every: int = 1) -> list[int]:
        """The task runs every minute, and again once a pass is over; how many switches had
        a turn, by pass."""
        turns = []
        for _ in range(count):
            before, gear.left = len(gear.asked), PASS
            await poe._evaluate_poe_schedules(start)
            turns.append(len(gear.asked) - before)
            start += timedelta(minutes=max(every, math.ceil((PASS - gear.left) / 60)))
        return turns

    async def failures() -> list[tuple[str, str]]:
        """The switches whose change is on record as failed, with the reason."""
        rows = await db_session.execute(
            select(AdapterPendingChange).where(AdapterPendingChange.status == "failed")
        )
        return sorted((r.target_id, r.failure_reason or "") for r in rows.scalars())

    return SimpleNamespace(
        db=db_session,
        gear=gear,
        devices=devices,
        controller=controller,
        schedules=schedules,
        passes=passes,
        failures=failures,
    )


def _bound(just_gone: int, seconds: float) -> int:
    """K, as the module's docstring has it."""
    return 1 + int((SILENCE * just_gone + seconds) // (PASS - SILENCE))


@pytest.mark.parametrize("one_for_all", [True, False], ids=["one schedule", "one per switch"])
@pytest.mark.parametrize(
    ("controllers", "switches_each"), [(20, 1), (1, 20)], ids=["20 gone", "one with 20 switches"]
)
async def test_every_switch_of_a_controller_that_answers_has_its_turn(
    lab, one_for_all, controllers, switches_each
) -> None:
    """E571: 20 switches that gave no answer, ahead of three that would. With one schedule
    for all of them the whole schedule waited after each pass, and the healthy ones had
    their first turn half an hour later; with one for each the four first ones filled every
    pass, and the others had none."""
    for number in range(controllers):
        lab.gear.dead.add(f"10.0.0.{number}")
        await lab.controller(f"10.0.0.{number}", switches_each)
    healthy = [(await lab.controller(f"10.0.1.{number}"))[0] for number in range(3)]
    lab.gear.refused = {(healthy[0], 5)}
    await lab.schedules(ALL, one_for_all=one_for_all)
    bound = _bound(controllers, len(healthy) * WORK)
    assert bound == (11 if controllers == 20 else 3)

    await lab.passes(EVENING, bound)

    assert set(healthy) <= set(lab.gear.asked)
    # And what is not begun in a turn is not forgotten: two passes later all of it is done.
    await lab.passes(EVENING + timedelta(minutes=30), 2)
    off = {(mac, port) for mac in healthy for port in ALL} - lab.gear.refused
    assert set(lab.gear.power) == off and set(lab.gear.power.values()) == {False}


@pytest.mark.parametrize("one_for_all", [True, False], ids=["one schedule", "one per switch"])
async def test_a_switch_with_one_bad_port_does_not_go_behind_dead_controllers(
    lab, one_for_all
) -> None:
    """E571: a switch whose port 5 is always refused had gathered a night of failures, and
    the switches of four controllers that died at five had none: at six they went first in
    every pass, and the other 47 ports stayed without power for some eight hours."""
    gone = [f"10.0.0.{number}" for number in range(4)]
    for host in gone:
        await lab.controller(host)
    [switch] = await lab.controller("10.0.1.1")
    lab.gear.refused = {(switch, 5)}
    await lab.schedules(ALL, one_for_all=one_for_all)
    await lab.passes(EVENING, 32, every=15)
    assert {port for mac, port in lab.gear.power if mac == switch} == set(ALL) - {5}
    lab.gear.dead = set(gone)
    bound = _bound(4, WORK)
    assert bound == 3

    await lab.passes(MORNING, bound)

    assert {n for n in ALL if lab.gear.power.get((switch, n))} == set(ALL) - {5}


@pytest.mark.parametrize("one_for_all", [True, False], ids=["one schedule", "one per switch"])
async def test_a_controller_that_is_gone_is_asked_once(lab, one_for_all) -> None:
    """E571: each of its switches was tried by itself, 30 seconds each, and every try was
    counted: after some twelve hours the ports were given up, though nothing had been sent to
    them. The others go on record once, and are switched when the controller is back."""
    macs = await lab.controller("10.0.0.1", 6)
    [other] = await lab.controller("10.0.1.1")
    await lab.schedules([1], one_for_all=one_for_all)
    await lab.passes(EVENING, 1)
    assert len(lab.gear.power) == 7
    lab.gear.dead, lab.gear.logins = {"10.0.0.1"}, []

    await lab.passes(MORNING, 1)

    assert sorted(lab.gear.logins) == ["10.0.0.1", "10.0.1.1"]
    assert lab.gear.power[(other, 1)] is True
    said = await lab.failures()
    assert [mac for mac, _why in said] == macs
    assert all("Nothing was sent to the switch" in why for _mac, why in said)
    # Tried after 1, 2, 4, 8 and then every 15 minutes: once each time, all night long.
    lab.gear.logins = []
    await lab.passes(MORNING + timedelta(minutes=1), 15 * 4, every=15)
    assert lab.gear.logins == ["10.0.0.1"] * 60
    assert await lab.failures() == said
    lab.gear.dead = set()
    await lab.passes(MORNING + timedelta(hours=15, minutes=1), 1)
    assert set(lab.gear.power.values()) == {True}


async def test_a_controller_the_health_check_lost_comes_last(lab) -> None:
    """E571: eight controllers have been gone for hours when the schedule begins. That is
    known: the switch that answers does not wait for them once."""
    for number in range(8):
        lab.gear.dead.add(f"10.0.0.{number}")
        await lab.controller(f"10.0.0.{number}")
        gone = lab.devices[-1].controller_id
        device_breaker.controller_breaker.record_failure(device_breaker.controller_key(gone))
    [switch] = await lab.controller("10.0.1.1")
    await lab.schedules(ALL, one_for_all=False)

    await lab.passes(EVENING, _bound(0, WORK))

    assert len([mac for mac, _port in lab.gear.power if mac == switch]) == 48


async def test_dead_controllers_have_their_turn_too(lab) -> None:
    """E571: they come last, and of them the one that was asked longest ago is first."""
    hosts = [f"10.0.0.{number}" for number in range(9)]
    for host in hosts:
        await lab.controller(host, 2)
    lab.gear.dead = set(hosts)
    await lab.schedules([1], one_for_all=False)

    await lab.passes(EVENING, 3)

    # (One whose login the end of a pass had cut is the first of the next.)
    assert list(dict.fromkeys(lab.gear.logins)) == hosts


async def test_a_switch_that_ends_the_task_does_not_keep_the_others_waiting(lab) -> None:
    """E571: the time limit of the task came at the same switch in every pass, and the next
    pass began with it again."""
    [first, second] = await lab.controller("10.0.1.1", 2)
    lab.gear.ends_the_task = {first}
    await lab.schedules([1], one_for_all=True)
    with pytest.raises(SoftTimeLimitExceeded):
        await lab.passes(EVENING, 1)

    with pytest.raises(SoftTimeLimitExceeded):
        await lab.passes(EVENING + timedelta(minutes=2), 1)

    assert lab.gear.asked == [first, second, first]
    assert lab.gear.power == {(second, 1): False}


async def test_a_port_that_is_never_answered_keeps_no_other_waiting(lab) -> None:
    """E571: the write of port 1 is never answered, and ends the turn of its switch: it was
    the first again at the next try, and ports 2 to 48 were never sent. Nor does the other
    switch of the controller wait for it."""
    [first, second] = await lab.controller("10.0.1.1", 2)
    lab.gear.silent = {(first, 1)}
    await lab.schedules(ALL, one_for_all=True)

    await lab.passes(EVENING, 4)

    assert {port for mac, port in lab.gear.power if mac == first} == set(ALL) - {1}
    assert {port for mac, port in lab.gear.power if mac == second} == set(ALL)


async def test_a_turn_without_time_for_a_port_is_no_failed_try(lab) -> None:
    """E571: a switch begun with little time left found none for any port. That counted as a
    failure: it waited 1, 2, 4 and more minutes though nothing had been sent to it."""
    [switch] = await lab.controller("10.0.1.1")
    await lab.schedules([1], one_for_all=True)
    lab.gear.login = 6.0

    for minute in range(4):
        lab.gear.left = 13.0
        await poe._evaluate_poe_schedules(EVENING + timedelta(minutes=minute))
    assert lab.gear.asked == [switch] * 4 and lab.gear.power == {}
    await lab.passes(EVENING + timedelta(minutes=4), 1)

    assert lab.gear.power == {(switch, 1): False}


async def test_each_switch_has_its_own_tries(lab) -> None:
    """E571: the tries were the schedule's. A switch that took its first change late was
    given up after one failure, with one that had refused all day."""
    [bad] = await lab.controller("10.0.1.1")
    [late] = await lab.controller("10.0.1.2")
    await lab.schedules([1], one_for_all=True)
    await lab.passes(EVENING, 1)
    lab.gear.refused, lab.gear.dead = {(bad, 1)}, {"10.0.1.2"}
    await lab.passes(MORNING, 5)
    await lab.passes(MORNING + timedelta(minutes=30), 40, every=15)
    # It is back, and refuses its port for two hours.
    lab.gear.dead, lab.gear.refused = set(), {(bad, 1), (late, 1)}
    await lab.passes(MORNING + timedelta(hours=10, minutes=30), 16, every=15)
    given_up = [mac for mac, why in await lab.failures() if "switch it on by hand" in why]
    assert given_up == [bad]

    lab.gear.refused = set()
    await lab.passes(MORNING + timedelta(hours=15), 1)

    assert lab.gear.power == {(bad, 1): False, (late, 1): True}


async def test_what_is_not_begun_goes_on_record_without_the_controllers_turn(
    lab, monkeypatch
) -> None:
    """E571: the record waited up to five seconds for a poll of the controller to end, with
    less than twelve left of the pass: three of them reached the time limit of the task. And
    it said that the controller was busy, not why the switch had no turn."""
    hosts = {}
    for number in range(3):
        await lab.controller(f"10.0.1.{number}", 1)
        hosts[device_slot.controller_slot_key(lab.devices[-1].controller)] = number
    turn = device_slot.acquire_write_turn

    async def busy(device: str | None, holder: str, **more: Any) -> Any:
        if device in hosts and not device_slot.holds_here(device):
            raise device_slot.DeviceWriteBusyError("A poll of this device is running")
        return await turn(device, holder, **more)

    monkeypatch.setattr(device_slot, "acquire_write_turn", busy)
    await lab.schedules(ALL, one_for_all=False)
    lab.gear.left = 10.0

    await poe._evaluate_poe_schedules(EVENING)

    said = await lab.failures()
    assert len(said) == 3
    assert all("before this switch had its turn. Nothing was sent" in why for _mac, why in said)


@pytest.mark.parametrize("one_for_all", [True, False], ids=["one schedule", "one per switch"])
async def test_a_busy_controller_is_not_a_dead_one(lab, one_for_all) -> None:
    """E571: a discovery can have the turn of a controller for minutes. The controller was
    paused as if it gave no answer, up to 15 minutes, and its switches came after all others.
    Its turn is asked for at once and, when all others had theirs, with a wait: not for each of
    its switches."""
    macs = await lab.controller("10.0.0.1", 3)
    [other] = await lab.controller("10.0.1.1")
    lab.gear.busy = {"10.0.0.1"}
    await lab.schedules([1], one_for_all=one_for_all)

    await lab.passes(EVENING, 5)

    assert lab.gear.power == {(other, 1): False}
    busy = [wait for host, wait in lab.gear.turns if host == "10.0.0.1"]
    assert busy == [0.0, 10.0] * 5
    said = await lab.failures()
    assert [mac for mac, _why in said] == macs
    assert all("was busy with something else. Nothing was sent" in why for _mac, why in said)
    # The other one has a new thing to do as well: who is asked first?
    lab.gear.busy, lab.gear.asked = set(), []
    lab.gear.power.clear()
    await lab.passes(EVENING + timedelta(minutes=5), 1)
    assert lab.gear.asked == macs
    assert lab.gear.power == {(mac, 1): False for mac in macs}


async def test_a_busy_controller_keeps_its_place(lab) -> None:
    """E571: the switch behind a busy controller had the longest wait. It lost its place to
    others, which had their turn meanwhile and fill one pass each."""
    [waits] = await lab.controller("10.0.0.1")
    others = [(await lab.controller(f"10.0.1.{number}"))[0] for number in range(4)]
    lab.gear.busy = {"10.0.0.1"}
    lab.gear.slow = {f"10.0.1.{number}": 100.0 for number in range(4)}
    await lab.schedules([1], one_for_all=False)
    await lab.passes(EVENING, 1)
    assert lab.gear.asked == others[:1]
    lab.gear.busy = set()

    await lab.passes(EVENING + timedelta(minutes=2), 1)

    assert lab.gear.asked[1:] == [waits, others[1]]


async def test_busy_controllers_do_not_use_up_a_pass(lab) -> None:
    """E571: each was waited for, ten seconds and for each of its switches: eleven filled
    the pass, and those behind them had no turn as long as they were busy."""
    for number in range(15):
        lab.gear.busy.add(f"10.0.0.{number}")
        await lab.controller(f"10.0.0.{number}", 2)
    [switch] = await lab.controller("10.0.1.1")
    await lab.schedules(ALL, one_for_all=False)

    await lab.passes(EVENING, 1)

    assert lab.gear.power == {(switch, port): False for port in ALL}


async def test_a_controller_cut_by_the_end_of_a_pass_is_not_gone(lab) -> None:
    """E571: a turn may begin with 12 seconds left. A slow controller that needed more was
    taken for one that gives no answer: paused, on record as that, and behind all others."""
    macs = []
    for number in range(3):
        host = f"10.0.1.{number}"
        macs += await lab.controller(host)
        lab.gear.slow[host] = 75.0
    await lab.schedules([1], one_for_all=False)

    await lab.passes(EVENING, 1)
    assert [mac for mac, _port in lab.gear.power] == macs[:1]
    assert lab.gear.logins == ["10.0.1.0", "10.0.1.1"]
    [(late, why)] = await lab.failures()
    assert late == macs[1] and "The time of this run was over" in why
    await lab.passes(EVENING + timedelta(minutes=2), 1)
    assert [mac for mac, _port in lab.gear.power] == macs[:2]
    await lab.passes(EVENING + timedelta(minutes=4), 1)

    assert [mac for mac, _port in lab.gear.power] == macs


async def test_a_controller_slower_than_a_pass_is_not_first_in_each(lab) -> None:
    """E571: a switch whose turn the end of the pass had cut keeps its place, and one that
    takes a whole pass would keep all others waiting with it."""
    [slow] = await lab.controller("10.0.0.1")
    others = await lab.controller("10.0.1.1", 2)
    lab.gear.slow = {"10.0.0.1": 200.0}
    await lab.schedules([1], one_for_all=False)

    await lab.passes(EVENING, 2)

    assert lab.gear.logins[0] == "10.0.0.1"
    assert lab.gear.power == {(mac, 1): False for mac in others} and slow not in lab.gear.asked


@pytest.mark.parametrize("one_for_all", [True, False], ids=["one schedule", "one per switch"])
async def test_a_port_that_is_never_answered_is_a_failed_try(lab, one_for_all) -> None:
    """E571: a port whose write is never answered was no failed try but a controller that is
    gone, though that had let FreeSDN in and answered for the other ports: its other switches
    were paused with it, and it was tried for good, every 15 minutes."""
    [first, second] = await lab.controller("10.0.1.1", 2)
    await lab.schedules([1, 2], one_for_all=one_for_all)
    await lab.passes(EVENING, 1)
    # The rows of a test are of one transaction, so of one time: these came first.
    for row in await lab.db.scalars(select(AdapterPendingChange)):
        row.created_at -= timedelta(hours=8)
    await lab.db.commit()
    lab.gear.silent, lab.gear.asked = {(first, 1)}, []

    await lab.passes(MORNING, 1)
    assert sorted(lab.gear.asked) == [first, second]
    await lab.passes(MORNING + timedelta(minutes=2), 60, every=15)

    assert lab.gear.power == {(first, 1): False} | dict.fromkeys(
        [(first, 2), (second, 1), (second, 2)], True
    )
    assert lab.gear.asked[2:] == [first] * 51
    given_up = [mac for mac, why in await lab.failures() if "switch it on by hand" in why]
    assert given_up == [first]


async def test_a_controller_that_hangs_after_its_login_is_asked_until_it_answers(lab) -> None:
    """E571: a controller that lets FreeSDN in and answers nothing after that is paused for
    all its switches. That is no failure of the switch: its ports get their power once the
    controller is back, however long it took."""
    [switch] = await lab.controller("10.0.1.1")
    await lab.schedules([1], one_for_all=True)
    await lab.passes(EVENING, 1)
    lab.gear.hangs, lab.gear.asked = {"10.0.1.1"}, []

    await lab.passes(MORNING, 60, every=15)
    assert lab.gear.asked == [switch] * 60 and lab.gear.power == {(switch, 1): False}
    lab.gear.hangs = set()
    await lab.passes(MORNING + timedelta(hours=15), 1)

    assert lab.gear.power == {(switch, 1): True}


@pytest.mark.parametrize("silent", ["a write", "a read"])
async def test_a_question_cut_by_the_end_of_a_pass_pauses_nobody(lab, silent) -> None:
    """E722: a switch gave no answer at the end of a pass, which left a moment to ask whether
    its controller is there. That it had not answered by then counted as gone: it was paused,
    with its other switch, and the change history said that it gave no answer."""
    [ahead] = await lab.controller("10.0.0.1")
    [first, second] = await lab.controller("10.0.1.1", 2)
    # What is left when the first of them has its turn: the login, the silence, half a second.
    lab.gear.slow = {"10.0.0.1": PASS - PORT - LOGIN - SILENCE - SIGN / 2}
    if silent == "a write":
        lab.gear.silent = {(first, 1)}
    else:
        lab.gear.unreadable = {first}
    await lab.schedules([1], one_for_all=True)

    await lab.passes(EVENING, 1)
    assert lab.gear.logins == ["10.0.0.1", "10.0.1.1"]
    said = [why for _mac, why in await lab.failures()]
    assert not any("The controller of this switch gave no" in why for why in said)
    lab.gear.logins = []
    await lab.passes(EVENING + timedelta(seconds=30), 1)

    assert lab.gear.logins == ["10.0.1.1", "10.0.1.1"]
    assert lab.gear.power == {(ahead, 1): False, (second, 1): False}


async def test_a_port_that_cannot_be_read_keeps_no_other_without_power(lab) -> None:
    """E722: before a power-on each port is read by itself. One whose read is never answered
    ends the turn, and it was the first again at each try: the ports behind it stayed without
    power until the switch was given up."""
    [switch] = await lab.controller("10.0.1.1")
    ports = [1, 2, 3, 4]
    await lab.schedules(ports, one_for_all=True)
    await lab.passes(EVENING, 1)
    for row in await lab.db.scalars(select(AdapterPendingChange)):
        row.created_at -= timedelta(hours=8)
    await lab.db.commit()
    assert set(lab.gear.power.values()) == {False}
    lab.gear.unread = {(switch, 2)}

    await lab.passes(MORNING, 8)

    assert lab.gear.power == {(switch, port): port != 2 for port in ports}
    lab.gear.unread = set()
    await lab.passes(MORNING + timedelta(minutes=30), 1)
    assert set(lab.gear.power.values()) == {True}


async def test_a_power_off_is_not_sent_after_its_window(lab) -> None:
    """E571: the pass decided what to do when it began. The turn of a switch came 76 seconds
    later, after the end of the window, and its ports were switched off then."""
    [first, second] = [(await lab.controller(f"10.0.1.{number}"))[0] for number in range(2)]
    lab.gear.slow = {"10.0.1.0": 75.0}
    await lab.schedules([1], one_for_all=True)

    await lab.passes(MORNING - timedelta(minutes=1), 1)
    assert lab.gear.power == {(first, 1): False}
    await lab.passes(MORNING + timedelta(minutes=1), 1)

    assert lab.gear.asked == [first, second, first]
    assert lab.gear.power == {(first, 1): True, (second, 1): True}


async def test_a_switch_that_cannot_be_read_is_not_a_dead_controller(lab) -> None:
    """E571: a switch whose ports could not be read before its power-off had its controller
    paused, with all other switches of it."""
    [first, second] = await lab.controller("10.0.1.1", 2)
    lab.gear.unreadable = {first}
    await lab.schedules([1], one_for_all=True)

    await lab.passes(EVENING, 1)

    assert lab.gear.power == {(second, 1): False}
    [(mac, why)] = await lab.failures()
    assert mac == first and "This switch gave no answer. Nothing was sent to it" in why
    lab.gear.unreadable = set()
    await lab.passes(EVENING + timedelta(minutes=1), 1)
    assert lab.gear.power == {(first, 1): False, (second, 1): False}
