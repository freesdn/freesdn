# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - PoE Schedule Tasks
=================================

Celery tasks for evaluating PoE schedules and toggling port power
based on time-of-day rules.
"""

import asyncio
import contextlib
import logging
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, time, timedelta
from typing import Any

from celery.exceptions import SoftTimeLimitExceeded

from app.core.celery_app import celery_app
from app.db.session import CelerySessionLocal as AsyncSessionLocal
from app.services.poe_schedules import LEDGER_FEATURE as _LEDGER_FEATURE
from app.services.poe_schedules import notice_a_killed_pass
from app.tasks.base import FreeSDNTask

logger = logging.getLogger(__name__)

#: How long a scheduled PoE change waits for the slot of a busy controller, once the
#: switches of all others had their turn.
_SLOT_WAIT = 10.0

#: What one pass has for its device work: the task's limit is 120 seconds.
_PASS_SECONDS = 110.0

#: Every ledger row that can say what a port's PoE was last set to: a schedule's, and the
#: ones made by hand (the PoE page, its bulk edit, the port form, a port profile, a staged
#: change).
_PORT_FEATURES = (
    f"direct.{_LEDGER_FEATURE}",
    "direct.switch.port.poe",
    "direct.switch.port.poe.bulk",
    "direct.switch.port.config",
    "direct.switch.port.profile",
    "switch.port.poe",
)

#: A power-on a switch refused this often in a row is given up. The tries are about 1, 2, 4,
#: 8 and then 15 minutes apart, so that is some 12 hours after the window ended. (A
#: power-off needs no such end: its window has one. Nor does a controller that gives no
#: answer: its switches get their power once it is back.)
_POWER_ON_TRIES = 52


class _SwitchSilentError(Exception):
    """A switch could not be read, and its controller answers."""


#: Why a switch was not asked, as the change history says it.
_NO_ANSWER = (
    "The controller of this switch gave no answer. Nothing was sent to the switch; it is tried "
    "again"
)
_NO_TIME = (
    "The time of this run was over before this switch had its turn. Nothing was sent to it; it "
    "is tried again"
)


def _windows(schedule: Any, now_local: datetime, days_back: int) -> Iterator[tuple[Any, Any]]:
    """Start and end of a schedule's windows that start today or up to ``days_back`` days
    earlier, the newest first.

    A window belongs to the day it STARTS on: one from 22:00 to 06:00 listed for Friday
    runs until Saturday 06:00, whether or not Saturday is listed. No days listed means
    every day. The ends are moments, not clock texts: in the night the clocks go back,
    the hour that comes twice would otherwise run a window twice.
    """
    days = schedule.days_of_week or range(7)
    off_at = time.fromisoformat(schedule.power_off_time)
    on_at = time.fromisoformat(schedule.power_on_time)
    overnight = timedelta(days=1 if off_at > on_at else 0)
    zone = now_local.tzinfo
    for back in range(days_back + 1):
        start_day = now_local.date() - timedelta(days=back)
        if start_day.weekday() in days:
            starts = datetime.combine(start_day, off_at, tzinfo=zone).astimezone(UTC)
            ends = datetime.combine(start_day + overnight, on_at, tzinfo=zone).astimezone(UTC)
            yield starts, ends


def scheduled_poe_action(schedule: Any, now_local: datetime) -> str | None:
    """What a schedule wants at ``now_local`` (a time in its own time zone).

    ``power_off`` inside one of its windows (:func:`_windows`), ``power_on`` outside
    them, or None when it has nothing to say. Friday 03:00 is in Thursday's window
    from 22:00 to 06:00, not in Friday's.
    """
    now = now_local.astimezone(UTC)
    if any(starts <= now < ends for starts, ends in _windows(schedule, now_local, 1)):
        return "power_off"
    # A schedule that has switched its ports before switches them on whenever its
    # window ends, listed day or not. One that never acted leaves a day it does not
    # list alone; on a listed day it switches the ports on, as it always has.
    if schedule.last_action is not None or now_local.weekday() in (
        schedule.days_of_week or range(7)
    ):
        return "power_on"
    return None


def _zone(schedule: Any) -> Any:
    from zoneinfo import ZoneInfo

    try:
        return ZoneInfo(schedule.timezone or "UTC")
    except (KeyError, ValueError):
        return ZoneInfo("UTC")


async def _device_ids(session: Any, schedule: Any) -> list[Any]:
    """The devices a schedule names: its one device, or the members of its group."""
    from sqlalchemy import select

    from app.models.enterprise import DeviceGroupMembership

    if schedule.device_id:
        return [schedule.device_id]
    if not schedule.device_group_id:
        return []
    members = await session.execute(
        select(DeviceGroupMembership.device_id).where(
            DeviceGroupMembership.group_id == schedule.device_group_id
        )
    )
    return list(members.scalars().all())


async def _wanted_off(session: Any, now: datetime) -> list[tuple[Any, set[Any], set[int]]]:
    """The schedules in use that want their ports off at ``now``: id, devices, ports.

    Two schedules can cover one port (weeknights, and the whole weekend): the one whose
    window ends first must not switch the port on inside the other's.
    """
    from sqlalchemy import select

    from app.models.poe import PoESchedule

    rows = await session.execute(
        select(PoESchedule).where(PoESchedule.enabled.is_(True), PoESchedule.deleted_at.is_(None))
    )
    wanted = []
    for schedule in rows.scalars().all():
        try:
            action = scheduled_poe_action(schedule, now.astimezone(_zone(schedule)))
        except (TypeError, ValueError):  # its own turn reports it
            continue
        if action == "power_off":
            devices = set(await _device_ids(session, schedule))
            wanted.append((schedule.id, devices, set(schedule.port_numbers or [])))
    return wanted


async def _never_works(session: Any, device: Any, ports: list[int]) -> dict[int, str]:
    """The ports no try can ever switch on this device, each with the reason: a group
    may hold access points, another vendor's switches or ones with fewer ports."""
    from sqlalchemy import select

    from app.adapters.exceptions import AdapterNotFoundError
    from app.models.devices import DevicePort, DeviceType
    from app.services.adapter_factory import get_adapter_class

    if device.device_type != DeviceType.SWITCH:
        return dict.fromkeys(ports, "This device is not a switch: it has no PoE ports to schedule")
    kind = device.controller.controller_type
    try:
        switches_ports = hasattr(get_adapter_class(kind), "change_switch_port")
    except AdapterNotFoundError:
        switches_ports = False
    if not switches_ports:
        return dict.fromkeys(ports, f"FreeSDN cannot switch PoE ports on a {kind} controller")
    rows = await session.execute(
        select(DevicePort.port_number).where(DevicePort.device_id == device.id)
    )
    known = set(rows.scalars().all())
    return {
        port: f"This switch has no port {port}" for port in ports if known and port not in known
    }


def _poe_of(payload: dict[str, Any]) -> Iterator[tuple[int, bool]]:
    """The ports whose PoE a ledger row wrote, and to what: a row is about one port, or
    about many ports of a switch (``changes``)."""
    for group in payload.get("changes") or [payload]:
        config = group.get("config")
        config = config if isinstance(config, dict) else {}
        enabled = config.get("poe_enabled", group.get("enabled"))
        if enabled is None and isinstance(config.get("poe"), dict):  # rows before 27.01
            enabled = config["poe"].get("enable")
        if isinstance(enabled, bool):  # else a port change that left PoE alone
            for port in group.get("ports") or [group.get("port", group.get("port_index"))]:
                yield port, enabled


def _port_outcomes(answer: Any) -> dict[str, str]:
    """What became of each port of a row about many, as ``write_switch_ports`` kept it."""
    from app.adapters.base import OUTCOME_UNKNOWN_ANSWER

    answer = answer if isinstance(answer, dict) else {}
    data = answer.get(OUTCOME_UNKNOWN_ANSWER, answer).get("data")
    return (data.get("ports") if isinstance(data, dict) else None) or {}


async def _poe_writes(
    session: Any, schedule: Any, device: Any, since: datetime
) -> tuple[
    dict[int, tuple[bool, str, datetime | None]], set[tuple[int, bool]], dict[int, dict[str, Any]]
]:
    """What the ledger says about the PoE of one device's ports since ``since``.

    First, per port, the newest change that was made (``applied``) or may have been
    (``reconciliation_required``, the switch's answer was lost; ``applying``, the task was
    stopped), whoever made it: the state, the status and, for one made by hand, when.
    Judged by the schedule's own rows alone, a port taken out of it and put back counted
    as off after another row had switched it on. Second, the (port, state) pairs this
    schedule failed at. Third, the ports a schedule took off their port profile when it
    switched them off, with what they had from it: any schedule's, as two can cover a
    port, and only while nobody has switched its PoE since.
    """
    from sqlalchemy import case, func, select

    from app.adapters.omada.utils import normalize_mac
    from app.models.staging import AdapterPendingChange
    from app.services.adapter_staging import (
        APPLY_STOPPED,
        STATUS_RECONCILIATION_REQUIRED,
        AdapterStagingService,
    )
    from app.services.device_writes import _target

    # When it reached the switch, not when it was staged: one staged before the schedule's
    # time and applied after it counted as older, and the schedule undid it (E1558). Only an
    # applied one has that time. The others were last written when they were sent or a moment
    # after, but for one whose task was stopped: the sweep closed that one later (E1582).
    swept = timedelta(seconds=AdapterStagingService.APPLYING_TTL_SECONDS)
    made = func.coalesce(
        AdapterPendingChange.applied_at,
        case(
            (
                AdapterPendingChange.failure_reason.startswith(APPLY_STOPPED),
                AdapterPendingChange.updated_at - swept,
            ),
            else_=AdapterPendingChange.updated_at,
        ),
    )
    rows = await session.execute(
        select(
            AdapterPendingChange.feature,
            AdapterPendingChange.payload,
            AdapterPendingChange.status,
            made,
            AdapterPendingChange.applied_response,
        )
        .where(
            AdapterPendingChange.feature.in_(_PORT_FEATURES),
            AdapterPendingChange.controller_id == device.controller_id,
            AdapterPendingChange.target_id.in_(
                {_target(device), normalize_mac(device.mac_address or "")}
            ),
            AdapterPendingChange.status.in_(
                ("applied", STATUS_RECONCILIATION_REQUIRED, "applying", "failed")
            ),
            # Another schedule's window, in which it took a port off its profile, can have
            # begun before this one's.
            made >= since - timedelta(days=2),
        )
        .order_by(made.desc(), AdapterPendingChange.created_at.desc())
    )
    # A port of a row about many has an outcome of its own: one that was refused or not sent
    # is as it was, whatever became of the others.
    by_outcome = {
        "done": "applied",
        "own_settings": "applied",
        "failed": "failed",
        "not_sent": "failed",
        "unknown": STATUS_RECONCILIATION_REQUIRED,
    }
    newest: dict[int, tuple[bool, str, datetime | None]] = {}
    failed: set[tuple[int, bool]] = set()
    follows: dict[int, dict[str, Any]] = {}
    switched_since: set[int] = set()
    for feature, payload, status, made_at, answer in rows.all():
        scheduled = feature == _PORT_FEATURES[0]
        outcomes = _port_outcomes(answer)
        for port, enabled in _poe_of(payload):
            state = by_outcome.get(outcomes.get(str(port), ""), status)
            if state == "failed":
                if payload.get("schedule_id") == str(schedule.id) and made_at >= since:
                    failed.add((port, enabled))
                continue
            if made_at >= since:
                newest.setdefault(port, (enabled, state, None if scheduled else made_at))
            if not scheduled or (enabled and state == "applied"):
                switched_since.add(port)
        for group in payload.get("follows") or []:
            for port in group["ports"]:
                if port not in switched_since:
                    follows.setdefault(port, group["config"])
    return newest, failed, follows


async def _record_failure(
    session: Any, schedule: Any, device: Any, *ports: int, poe_enabled: bool, reason: str
) -> None:
    """Put ports a schedule does not switch in the change history, with the reason. Nothing
    is sent, so it does not wait for the controller's turn: a poll had it for five seconds,
    and a few of these at the end of a pass took the task over its time limit."""
    from app.adapters.exceptions import AdapterRefusedError
    from app.services.device_writes import ports_with_the_same, write_device_config

    async def _refuse() -> None:
        # The kind of error whose text the change history keeps.
        raise AdapterRefusedError(reason)

    which: dict[str, Any] = {"port": ports[0]}
    if len(ports) > 1:
        which = {"changes": ports_with_the_same({n: {"poe_enabled": poe_enabled} for n in ports})}
    logger.warning(
        "PoE schedule '%s', device %s, port %s: %s",
        schedule.name,
        device.id,
        ", ".join(map(str, ports)),
        reason,
    )
    try:
        await write_device_config(
            session,
            device,
            actor_id=None,
            feature=_LEDGER_FEATURE,
            operation="update",
            payload={"schedule_id": str(schedule.id), **which, "enabled": poe_enabled},
            perform=_refuse,
            slot_key=_unit_key(schedule, device),
        )
    except SoftTimeLimitExceeded:
        raise
    except Exception:  # noqa: BLE001, S110 - the refusal itself; it is recorded and logged
        pass


async def _apply_schedule_to_device(
    session: Any,
    schedule: Any,
    device: Any,
    *,
    poe_enabled: bool,
    ports: list[int] | None = None,
    follows: dict[int, dict[str, Any]] | None = None,
    wait: float = _SLOT_WAIT,
) -> dict[int, Any]:
    """Switch PoE on or off on a schedule's ports of one device; the result of each port
    that failed. Raises when the switch was not asked at all: ``DeviceWriteBusyError`` when
    its controller was still busy after ``wait`` seconds.

    ``ports`` limits it to the ports still to do (a retry). ``follows`` is what the
    schedule's power-off kept of the ports it took off their port profile: they go back to
    following it, unless somebody changed them since.

    A scheduled on/off is a CONFIGURATION change (STAGING-MIGRATION option 2),
    not an operational action: it sets the port's PoE administrative state,
    which the switch keeps (across a reboot too) until the next window changes
    it, exactly what the interactive PoE toggle changes (``switch.port.poe``,
    staged). A PoE cycle, by contrast, ends where it started and is audited as
    an action. So a switch's ports go through the staging chokepoint: refused
    while read-only mode is on, and recorded in the staging ledger
    (``direct.switch.port.poe.schedule``) with the schedule, ports and state.
    The schedule, set up by an administrator, is the standing request, so it
    writes with force.
    """
    from app.adapters.exceptions import AdapterError, AdapterOutOfTimeError
    from app.adapters.omada.client import controller_gone
    from app.services.adapter_factory import build_adapter_for_controller
    from app.services.device_writes import ports_with_the_same, write_switch_ports

    ctrl = device.controller
    adapter = build_adapter_for_controller(ctrl, device)
    # A scheduled change takes the controller's device slot like every poller.
    from app.core.device_slot import DeviceWriteBusyError, controller_slot_key, device_slots

    slot_key = controller_slot_key(ctrl)
    lease = await device_slots.acquire(slot_key, "PoE schedule", wait=wait)
    if lease is None:
        raise DeviceWriteBusyError(await device_slots.abusy_reason(slot_key))
    wanted = list((schedule.port_numbers or []) if ports is None else ports)
    described: dict[str, Any] = {"schedule_id": str(schedule.id), "enabled": poe_enabled}
    try:
        async with adapter:
            seen = None
            changes: dict[int, dict[str, Any]] = {n: {"poe_enabled": poe_enabled} for n in wanted}
            if poe_enabled:
                for port in set(wanted) & set(follows or {}):
                    changes[port]["follow_again"] = follows[port]
            else:
                try:
                    seen, following = await adapter.read_switch_ports(device.mac_address, wanted)
                except AdapterError as e:
                    if not controller_gone(e) or isinstance(e, AdapterOutOfTimeError):
                        raise
                    answers = await adapter.still_answers()
                    if answers:
                        raise _SwitchSilentError(
                            "This switch gave no answer. Nothing was sent to it; it is tried again"
                        ) from e
                    if answers is None:
                        raise AdapterOutOfTimeError(_NO_TIME) from e
                    raise
                if following:
                    # On record before the first write: a task stopped after it would
                    # otherwise leave its ports off their profile for good.
                    described["follows"] = ports_with_the_same(following)
            # A refused write does not raise: read as done, a failed 22:00 power-off was
            # recorded as last_action and never tried again, and the cameras scheduled
            # down stayed on all night (CONV2-001). Each port has its own result.
            done = await write_switch_ports(
                session,
                device,
                adapter,
                changes,
                actor_id=None,
                feature=_LEDGER_FEATURE,
                described=described,
                seen=seen,
            )
            unanswered = [r for r in done.values() if (r.data or {}).get("controller_gone")]
            if unanswered and (answers := await adapter.still_answers()) is not False:
                for result in unanswered:
                    result.data = {"controller_gone": False} if answers else {"time_over": True}
    finally:
        await device_slots.arelease(lease)
    for result in done.values():
        if result.success and (result.data or {}).get("own_settings"):
            logger.warning(
                "PoE schedule '%s', device %s: %s", schedule.name, device.id, result.message
            )
    return {n: r for n, r in done.items() if not r.success}


@dataclass
class _Run:
    """A schedule whose action is due in this pass, and what came of it."""

    schedule: Any
    action: str
    #: Switched off or deleted while its ports were off: it only switches them on.
    ended: bool
    #: It was tried before: what is right already, or was changed by hand since, stays.
    retrying: bool
    #: What the ledger says counts from here, and a change by hand from ``due``.
    since: datetime
    due: datetime
    #: One of its switches was asked.
    begun: bool = False
    #: A port of it is as it should be, or may be.
    done: bool = False
    #: A port of it is not: the action is still owed.
    left: bool = False
    #: How many of its switches had no turn.
    not_asked: int = 0


@dataclass
class _Pass:
    """What the turns of one pass have in common."""

    now: datetime
    #: What the schedules in use want off (:func:`_wanted_off`).
    wanted_off: list[tuple[Any, set[Any], set[int]]]
    #: When each unit had its last turn, and what waits for its next try.
    turns: Any
    pauses: Any
    #: The device slots somebody else had, each asked for once, and what waits for them: it
    #: is asked again when all others had their turn (``last``).
    busy: set[str] = field(default_factory=set)
    later: list[tuple[_Run, Any]] = field(default_factory=list)
    last: bool = False
    #: A switch had its turn.
    begun: bool = False
    #: Somebody waits for these schedules (:func:`_somebody_waits`): the rest is for the next.
    over: bool = False


def _unit_key(schedule: Any, device: Any) -> str:
    """What takes a turn: one schedule on one switch."""
    return f"poe-schedule:{schedule.id}:{device.id}"


def _tries_key(schedule: Any, device: Any, action: str) -> str:
    """What the failed tries of a unit are counted under. An edit of the ports starts a new
    count: what was just added is not kept waiting for what failed before."""
    ports = ",".join(str(port) for port in schedule.port_numbers or [])
    return f"{_unit_key(schedule, device)}:{action}:{ports}"


def _controller_key(device: Any) -> str:
    """What a controller that gave no answer is remembered under."""
    return f"poe-schedule-controller:{device.controller_id}"


def _place(schedule: Any, device: Any, turns: Any, pauses: Any) -> tuple[bool, float, float]:
    """The place of a unit in the order of a pass, for all schedules together: whose last
    turn is the longest ago comes first, and before it who never had one.

    A controller that gave no answer when it was last asked, by a schedule or by the health
    check, comes after all others, and of several the one asked longest ago: it can take the
    time of many ports. So a switch whose controller answers waits for those asked longer
    ago, and once for each controller that has just gone, whatever fails and however often.
    """
    from app.core.device_breaker import controller_breaker, controller_key

    gone = pauses.status(_controller_key(device)) or controller_breaker.status(
        controller_key(device.controller_id)
    )
    turn = turns.status(_unit_key(schedule, device))
    return (
        bool(gone),
        gone.get("last_failure_at") or 0.0,
        turn.get("last_failure_at") or 0.0,
    )


def _run_of(schedule: Any, now: datetime) -> _Run | None:
    """What a schedule has to do at ``now``; None when it has nothing to do."""
    # Local time in the schedule's timezone
    local = now.astimezone(_zone(schedule))
    ended = not schedule.enabled or schedule.deleted_at is not None
    desired_action = "power_on" if ended else scheduled_poe_action(schedule, local)
    if desired_action is None:
        return None

    # Skip if already in desired state. With no last_action_at, a switch
    # still owes the action: it is tried again on the ports left.
    retrying = False
    if schedule.last_action == desired_action:
        if schedule.last_action_at is not None:
            return None
        retrying = True

    # What the ledger says counts from the window this is about: an older row
    # is no proof of how a port is now. A schedule that ended may have other
    # times by now, but its window was shorter than a day and ran at its edit.
    since = due = min(now, schedule.updated_at) - timedelta(days=2)
    if not ended:
        started, over = next((w for w in _windows(schedule, local, 7) if w[0] <= now), (since, due))
        since, due = started, over if desired_action == "power_on" else started
    return _Run(schedule, desired_action, ended, retrying, since, due)


async def _devices(session: Any, run: _Run) -> list[Any]:
    """The devices of a schedule with their controllers, scoped to its organization.

    A switch that was deleted while the schedule had its ports off is still there, without
    power: it is switched on as well, as long as FreeSDN knows its controller."""
    from sqlalchemy import or_, select
    from sqlalchemy.orm import selectinload

    from app.models.core import Site
    from app.models.devices import Device

    schedule = run.schedule
    owed = run.action == "power_on" and schedule.last_action is not None

    def there(deleted_at: Any) -> Any:
        return or_(deleted_at.is_(None), deleted_at >= run.since) if owed else deleted_at.is_(None)

    dev_q = (
        select(Device)
        .options(selectinload(Device.controller))
        .join(Site, Device.site_id == Site.id)
        .where(
            Device.id.in_(await _device_ids(session, schedule)),
            Site.organization_id == schedule.organization_id,
            there(Site.deleted_at),
            there(Device.deleted_at),
        )
        .order_by(Device.name, Device.id)
    )
    devices = []
    for device in (await session.execute(dev_q)).scalars().all():
        if device.controller and device.controller.deleted_at is None:
            devices.append(device)
        elif not device.controller:
            logger.warning("Device %s has no controller, skipping", device.id)
    return devices


async def _ports_to_do(
    session: Any,
    run: _Run,
    device: Any,
    wanted_off: list[tuple[Any, set[Any], set[int]]],
    pauses: Any,
) -> tuple[list[int], set[int], dict[int, dict[str, Any]]]:
    """The ports of one switch a schedule still has to switch, the ports that are on record
    as failed since its window began, and what its ports had from their port profile."""
    schedule, poe_enabled = run.schedule, run.action == "power_on"
    ports = list(schedule.port_numbers or [])
    never = await _never_works(session, device, ports)
    held: set[int] = set()
    if poe_enabled:
        for other_id, other_devices, other_ports in wanted_off:
            if other_id != schedule.id and device.id in other_devices:
                held |= other_ports
    newest, failed, follows = await _poe_writes(session, schedule, device, run.since)
    on_record = {port for port, state in failed if state is poe_enabled}
    run.retrying = run.retrying or bool(on_record - set(never))
    trusted = run.ended or run.retrying
    todo = []
    for port in ports:
        state, status, by_hand = newest.get(port, (None, "", None))
        if port in never:
            # Said once a window; the others of the group go on.
            if port not in on_record:
                await _record_failure(
                    session, schedule, device, port, poe_enabled=poe_enabled, reason=never[port]
                )
        elif port in held:
            # Another schedule wants it off now: on again after that one.
            run.left = True
        elif (
            trusted
            and by_hand is not None
            and by_hand >= run.due
            and (status == "applied" or state is not poe_enabled)
        ):
            # Switched by hand since: that is how someone wants it. One who
            # wanted the same and got no answer is helped by another try.
            run.done = True
        elif trusted and (state, status) == (poe_enabled, "applied"):
            run.done = True
        else:
            todo.append(port)
    # One that gave no answer may do so again, and end the turn of those behind it: each try
    # begins with another port, as one that was only read is not known from the ledger.
    if todo:
        tries = pauses.status(_tries_key(schedule, device, run.action)).get("failures", 0)
        first = tries % len(todo)
        todo = todo[first:] + todo[:first]
    todo.sort(key=lambda port: newest.get(port, (None,))[0] is poe_enabled)
    return todo, on_record, follows


async def _somebody_waits(session: Any) -> bool:
    """Whether an edit of one of these schedules, or of a device group of theirs, waits for this
    pass to end. It holds the schedules until then: a switch taken out of its group waited for
    the turns of all the others, up to two minutes (E722)."""
    from sqlalchemy import text

    # Not pg_stat_activity, which stays as it was at the first look of a transaction.
    waits = text(
        "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted "
        "AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))"
    )
    return bool(await session.scalar(waits))


async def _take_turn(session: Any, this: _Pass, run: _Run, device: Any) -> None:
    """Switch what a schedule owes on one switch, when it is to be asked now.

    A controller that gives no answer, to the login or to anything after it, waits with all
    its switches until its pause is over. That is no failed try of a switch. A switch that
    refused a port, or gave no answer while its controller still does, has failed: only this
    switch waits. A controller that was busy, and a turn that ended with the time of the pass,
    say nothing of either: the switch keeps its place, but for the first of a pass, which had
    all the time there is and would come first in every pass.
    """
    from app.adapters.base import AdapterResult
    from app.adapters.exceptions import AdapterOutOfTimeError
    from app.adapters.io_policy import time_left
    from app.adapters.omada.client import controller_gone
    from app.core.device_breaker import OPEN, DeviceBreaker
    from app.core.device_slot import DeviceWriteBusyError, controller_slot_key
    from app.services.device_writes import SWITCH_TURN_SECONDS

    pauses = this.pauses
    schedule, poe_enabled = run.schedule, run.action == "power_on"
    seconds = time_left()
    tries_key = _tries_key(schedule, device, run.action)
    pauses.record_success(_tries_key(schedule, device, "power_off" if poe_enabled else "power_on"))
    if poe_enabled and pauses.status(tries_key).get("failures", 0) >= _POWER_ON_TRIES:
        run.done = True  # given up, and on record
        return
    if seconds <= 0 or pauses.peek(tries_key) == OPEN:
        run.left = True
        return
    todo, on_record, follows = await _ports_to_do(session, run, device, this.wanted_off, pauses)
    if not todo:
        return

    async def put_on_record(reason: str) -> None:
        """Once a window."""
        if not set(todo) <= on_record:
            await _record_failure(
                session, schedule, device, *todo, poe_enabled=poe_enabled, reason=reason
            )

    async def not_asked(reason: str) -> None:
        """No failure of this switch."""
        run.left = True
        run.not_asked += 1
        await put_on_record(reason)

    async def busy() -> None:
        this.busy.add(slot)
        if not this.last:
            this.later.append((run, device))
            return
        await not_asked(
            "The controller of this switch was busy with something else. Nothing was sent to the "
            "switch; it is tried again"
        )

    slot = controller_slot_key(device.controller)
    if pauses.peek(_controller_key(device)) == OPEN:
        await not_asked(_NO_ANSWER)
        return
    if slot in this.busy:
        await busy()
        return
    if seconds < SWITCH_TURN_SECONDS:
        await not_asked(_NO_TIME)
        return
    wait = min(_SLOT_WAIT, seconds - SWITCH_TURN_SECONDS) if this.last else 0.0
    # The pass decided when it began. The window may have ended since.
    at = this.now + timedelta(seconds=_PASS_SECONDS - seconds + wait)
    if not run.ended and run.action != scheduled_poe_action(
        schedule, at.astimezone(_zone(schedule))
    ):
        run.left = True
        return

    was_begun, run.begun = run.begun, True
    # Before it begins: one that uses up the time, or ends the task, is behind the others in
    # the next pass as well.
    unit = _unit_key(schedule, device)
    last_turn = this.turns.status(unit).get("last_failure_at")

    def keep_place() -> None:
        this.turns.record_success(unit)
        if last_turn is not None:
            DeviceBreaker(failure_threshold=sys.maxsize, clock=lambda: last_turn).record_failure(
                unit
            )

    this.turns.record_failure(unit)
    try:
        problems = await _apply_schedule_to_device(
            session,
            schedule,
            device,
            poe_enabled=poe_enabled,
            ports=todo,
            follows=follows,
            wait=wait,
        )
        said = [result.data or {} for result in problems.values()]
        gone = any(data.get("controller_gone") for data in said)
        time_over = any(data.get("time_over") for data in said) and not any(
            "controller_gone" in data for data in said
        )
    except SoftTimeLimitExceeded:
        raise
    except DeviceWriteBusyError:
        keep_place()
        run.begun = was_begun
        await busy()
        return
    except Exception as e:
        problems = dict.fromkeys(todo, AdapterResult.fail(str(e)))
        time_over = isinstance(e, AdapterOutOfTimeError)
        gone = controller_gone(e) and not time_over
        if gone or time_over:
            await not_asked(_NO_ANSWER if gone else _NO_TIME)
        elif isinstance(e, _SwitchSilentError):
            await put_on_record(str(e))
    if time_over and this.begun:
        keep_place()
    this.begun = True
    run.done = run.done or len(problems) < len(todo)
    last_error = next((str(result.error or result.message) for result in problems.values()), "")
    if gone:
        pauses.record_failure(_controller_key(device), last_error)
    elif not time_over:
        pauses.record_success(_controller_key(device))
    if not problems:
        pauses.record_success(tries_key)
        return
    logger.warning(
        "PoE schedule '%s' failed on device %s port(s) %s: %s",
        schedule.name,
        device.id,
        list(problems),
        last_error,
    )
    # A port whose answer was lost may have been switched. It counts:
    # otherwise the opposite action later finds nothing to undo.
    newest = (await _poe_writes(session, schedule, device, run.since))[0]
    if any(newest.get(port, (None,))[0] is poe_enabled for port in problems):
        run.done = True
    if not gone and not time_over:
        tries = pauses.record_failure(tries_key, last_error).consecutive_failures
        if poe_enabled and tries >= _POWER_ON_TRIES:
            await _record_failure(
                session,
                schedule,
                device,
                *problems,
                poe_enabled=True,
                reason=(
                    "It could not be switched on again for some 12 hours and FreeSDN stopped "
                    "trying; it may have no PoE power, switch it on by hand"
                ),
            )
            run.done = True
            return
    run.left = True


async def _evaluate_poe_schedules(now: datetime | None = None) -> dict[str, Any]:
    """One pass of :func:`evaluate_poe_schedules`; ``now`` is the current time (tests)."""
    from sqlalchemy import and_, or_, select

    from app.adapters.io_policy import start_time_limit
    from app.core.device_breaker import DeviceBreaker
    from app.core.runtime_flags import is_adapter_read_only
    from app.models.poe import PoESchedule

    now = now or datetime.now(UTC)
    start_time_limit(_PASS_SECONDS)
    if is_adapter_read_only():
        # Nothing may be written, and that is no failure of a switch: a try counted here
        # would use up those of a power-on that is owed once the mode is off.
        return {"evaluated": 0, "actions": 0}
    # How long a controller that gave no answer, and a switch that refused a port, wait for
    # their next try: 1, 2, 4, 8, then 15 minutes. A switch that is gone got a login and new
    # ledger rows every minute.
    pauses = DeviceBreaker(
        failure_threshold=1, base_cooldown=60.0, max_cooldown=900.0, clock=now.timestamp
    )
    # When each unit had its last turn: this one never opens, it only remembers the time.
    turns = DeviceBreaker(failure_threshold=sys.maxsize, clock=now.timestamp)
    async with AsyncSessionLocal() as session:
        # The enabled, non-deleted schedules, and the ones switched off or deleted
        # while their ports were off (app/api/v1/endpoints/poe.py), which still have to
        # switch them on. Those come first where nothing else decides (``_place``).
        in_use = and_(PoESchedule.enabled.is_(True), PoESchedule.deleted_at.is_(None))
        q = (
            select(PoESchedule)
            .where(
                or_(
                    in_use,
                    and_(
                        PoESchedule.last_action.is_not(None),
                        PoESchedule.last_action_at.is_(None),
                    ),
                )
            )
            .order_by(in_use)
            .with_for_update(skip_locked=True)
        )
        result = await session.execute(q)
        schedules = result.scalars().all()

        if not schedules:
            return {"evaluated": 0, "actions": 0}

        actions_taken = 0
        errors = 0
        await notice_a_killed_pass(session, schedules)
        this = _Pass(now, await _wanted_off(session, now), turns, pauses)
        runs: list[_Run] = []
        units: list[tuple[_Run, Any]] = []
        try:
            for schedule in schedules:
                try:
                    run = _run_of(schedule, now)
                    if run is None:
                        continue
                    units += [(run, device) for device in await _devices(session, run)]
                    runs.append(run)
                except SoftTimeLimitExceeded:
                    raise
                except Exception as e:
                    logger.error(
                        "Error evaluating PoE schedule '%s' (%s): %s",
                        schedule.name,
                        schedule.id,
                        e,
                    )
                    errors += 1
            units.sort(key=lambda unit: _place(unit[0].schedule, unit[1], turns, pauses))
            for part in (units, this.later):
                this.last, this.busy = part is this.later, set()
                for run, device in part:
                    try:
                        this.over = this.over or (this.begun and await _somebody_waits(session))
                        if this.over:
                            run.left = True
                            run.not_asked += 1
                            continue
                        await _take_turn(session, this, run, device)
                    except SoftTimeLimitExceeded:
                        raise
                    except Exception as e:
                        logger.error(
                            "Error in PoE schedule '%s' (%s), device %s: %s",
                            run.schedule.name,
                            run.schedule.id,
                            device.id,
                            e,
                        )
                        errors += 1
                        run.left = True
        except (SoftTimeLimitExceeded, asyncio.CancelledError):
            # Out of time (the limit is raised here, or it ends the event loop, which
            # cancels this): what was done is kept, and a schedule that was begun still owes
            # its action. The next pass writes only the ports that are not right yet.
            for run in runs:
                if run.begun:
                    run.schedule.last_action, run.schedule.last_action_at = run.action, None
            with contextlib.suppress(Exception):
                await session.commit()
            raise

        for run in runs:
            # Nothing is left that could still owe it (the devices are gone, or can
            # never do it).
            settled = not run.left and (run.ended or run.retrying)

            # Update schedule status only if at least one device push succeeded. The
            # time is written once no switch owes the action any more; one switch out
            # of reach used to count as done and kept its old state for the window.
            if run.done or settled:
                schedule = run.schedule
                schedule.last_action = run.action
                schedule.last_action_at = None if run.left else now
                actions_taken += 1
        await session.commit()

        logger.info(
            "PoE schedule evaluation: %d schedules, %d actions, %d errors, %d switches not asked",
            len(schedules),
            actions_taken,
            errors,
            sum(run.not_asked for run in runs),
        )
        return {
            "evaluated": len(schedules),
            "actions": actions_taken,
            "errors": errors,
        }


@celery_app.task(
    bind=True, base=FreeSDNTask, name="poe.evaluate_schedules", soft_time_limit=120, time_limit=180
)
def evaluate_poe_schedules(self) -> dict[str, Any]:
    """
    Every 1 minute: check all enabled PoE schedules against the
    current time and toggle port power accordingly.

    For each schedule:
        1. Determine the current local time in the schedule's timezone.
        2. Decide whether its ports should be off or on now (``scheduled_poe_action``).
        3. If the needed action differs from last_action, execute it
           via the device adapter and update the schedule.
        4. If a switch refused a port, try the ports it still owes again: after 1, 2, 4, 8
           and then every 15 minutes, until the window ends, or for some 12 hours when the
           ports are to be switched on. A controller that gives no answer is asked again
           after the same times, once for all its switches. One that is busy is asked again
           when all others had their turn, and in the next pass.

    The switches of all schedules are asked in one order: whose last turn is the longest
    ago comes first, and a controller that gave no answer last time comes after all others
    (``_place``). What a pass has no time for is first in the next, and so is what is left
    when an edit of a schedule or a device group waits for the pass.

    A schedule that was switched off, deleted or pointed at other ports while its
    ports were off switches them on again first. A port that another schedule wants off
    at that moment is left off until that one ends.
    """
    return asyncio.run(_evaluate_poe_schedules())
