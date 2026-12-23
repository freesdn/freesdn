# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Whether the scans of an edge agent still find a device.

A device adopted from an agent's scan has no controller, and no module reads it: it is
seen when a scan finds it, once an hour, a day or a week. Judged by the age of its last
sighting, as one that is polled every minute, a healthy camera went offline half an hour
after every scan and came back with the next one.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections.abc import Collection
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_network
from typing import Any
from uuid import UUID

from croniter import CroniterError, croniter
from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agents import AgentSchedule, AgentScheduleRun, RemoteAgent
from app.models.devices import Device, DeviceStatus, DeviceType, DiscoveredHost, device_mac

#: An address as a pair that compares with any other: its version and its number.
_Place = tuple[int, int]

#: Where ``Device.discovery_data`` keeps the scheduled scans that found the device. By the
#: schedule's id: the ``agent`` that ran it, how many runs in a row ``missed`` the device
#: since, and when a run last told (``at``).
FOUND_BY = "found_by_scans"
#: The schedules kept for a device.
_KEPT = 10

#: One run can miss a device that is there: a ping is lost, a scanner fails.
MISSES = 2

#: Nobody knows of a device that nothing saw for this long, or for two turns of its scan
#: when those take longer.
UNSEEN_FOR = timedelta(hours=24)

#: The kinds of device that an agent can run on, a recorder that is a PC or a Linux router
#: among them. Any other one is never the agent itself.
_RUNS_AN_AGENT = (
    DeviceType.NVR,
    DeviceType.DVR,
    DeviceType.ROUTER,
    DeviceType.GATEWAY,
    DeviceType.FIREWALL,
    DeviceType.SERVER,
    DeviceType.HYPERVISOR,
    DeviceType.PBX,
    DeviceType.IOT,
    DeviceType.OTHER,
    DeviceType.UNKNOWN,
)

_NOT_JUDGED = "The devices this run did not find do not count as missing"


async def note_found(
    session: AsyncSession, device: Device, now: datetime, scan: tuple[UUID | None, UUID | None]
) -> None:
    """A scan found ``device`` at ``now``: no scan has missed it since (:func:`missed_since`).
    ``scan`` is the agent and, for a scheduled one, the schedule.

    A schedule that had missed it is forgotten until it finds the device itself: it may be
    a short scan that found it once by luck, and would call it offline after each full one."""
    data = device.discovery_data or {}
    entries = {
        key: {**entry, "missed": 0}
        for key, entry in (data.get(FOUND_BY) or {}).items()
        if entry["missed"] < MISSES
    }
    agent_id, schedule_id = scan
    if agent_id is not None and schedule_id is not None:
        if entries and str(schedule_id) not in entries:
            found = await session.scalars(
                select(AgentSchedule.id).where(
                    AgentSchedule.id.in_([UUID(key) for key in entries]),
                    AgentSchedule.deleted_at.is_(None),
                )
            )
            newest = sorted(map(str, found), key=lambda key: str(entries[key]["at"]))
            entries = {key: entries[key] for key in newest[1 - _KEPT :]}
        before = entries.get(str(schedule_id))
        at = max(now, datetime.fromisoformat(before["at"])) if before else now
        entries[str(schedule_id)] = {"agent": str(agent_id), "at": at.isoformat(), "missed": 0}
    if entries != (data.get(FOUND_BY) or {}):
        device.discovery_data = {**data, FOUND_BY: entries}


def missed_since(device: Device, seen_at: datetime) -> bool:
    """Whether a run that began after ``seen_at`` did not find ``device``. An agent sends
    what it held while it was away: a sighting from before that run says nothing any more."""
    entries = ((device.discovery_data or {}).get(FOUND_BY) or {}).values()
    return any(e["missed"] and datetime.fromisoformat(e["at"]) > seen_at for e in entries)


async def count_misses(
    session: AsyncSession,
    run: AgentScheduleRun,
    schedule: AgentSchedule,
    hosts: list[dict[str, Any]],
) -> None:
    """Count a miss for each device that ``schedule`` found before and that this ``run`` of
    the same agent did not. ``hosts`` is what it found.

    A run that failed, or says that a part of it did, tells nothing, and its record says so.
    Neither does one that found no other host where the device is: an agent that is cut off
    from that network finds itself, and ends well. When none of the hosts is known to be the
    agent, any one of them may be: then it takes two, or one that is an adopted device no
    agent runs on, as a camera."""
    if run.status != "completed" or run.error_message:
        why = (run.error_message or f"The scan ended as {run.status}").rstrip(". ")
        run.error_message = f"{why}. {_NOT_JUDGED}"
        return
    if not hosts or run.agent_id is None:
        return
    agent = await session.get(RemoteAgent, run.agent_id)
    macs: set[str | None] = set()
    addresses: set[str] = set()
    found: set[_Place] = set()  # without the agent's own
    found_itself = False
    for host in hosts:
        address = str(host.get("ip_address") or host.get("ip") or "")
        addresses.add(address)
        if mac := host.get("mac_address") or host.get("mac"):
            macs.add(device_mac(str(mac)))
        # Its address is the one it has here, which is another one behind a NAT.
        name = _machine_name(host.get("hostname"))
        if agent is not None and (
            address == agent.last_ip or (name and name == _machine_name(agent.last_hostname))
        ):
            found_itself = True
        elif (at := _place(address)) is not None:
            found.add(at)
    macs.discard(None)
    await session.flush()
    others = sorted(found)
    # Of these a single one is enough.
    not_the_agent = others if found_itself else sorted(found & await _adopted(session, run, hosts))

    def near(places: list[_Place], around: tuple[_Place, _Place]) -> int:
        return bisect_right(places, around[1]) - bisect_left(places, around[0])

    key = str(schedule.id)
    # One that another report is writing just now was found by it: skipped, not waited for,
    # since that report may wait for one that this one holds.
    expected = await session.execute(
        select(Device, DiscoveredHost.ip_address, DiscoveredHost.mac_address)
        .join(DiscoveredHost, DiscoveredHost.adopted_device_id == Device.id)
        .where(
            Device.discovery_data[(FOUND_BY, key, "agent")].astext == str(run.agent_id),
            Device.controller_id.is_(None),
            Device.deleted_at.is_(None),
            DiscoveredHost.deleted_at.is_(None),
        )
        .order_by(DiscoveredHost.last_seen)
        .with_for_update(of=Device, skip_locked=True)
        .execution_options(populate_existing=True)
    )
    known: dict[UUID, list[Any]] = {}
    for row in expected.all():
        known.setdefault(row.Device.id, []).append(row)
    now = datetime.now(UTC)
    began = min(run.started_at, now)
    for rows in known.values():
        device: Device = rows[-1].Device
        # Its MAC may be found in another site by now, where it has a row of its own. What
        # answers at its address with another MAC is another machine or a router that
        # answers for it: neither a sighting nor a miss. Whether a host without a MAC is
        # the device was decided when it was stored (``upsert_discovered_host``).
        own = {device_mac(mac) for mac in (device.mac_address, *(r.mac_address for r in rows))}
        if own & macs or any(row.ip_address in addresses for row in rows):
            continue
        if not any(
            near(not_the_agent, around) or near(others, around) > 1
            for around in _scanned_around(schedule, rows[-1].ip_address)
        ):
            continue
        data = device.discovery_data or {}
        entry = data[FOUND_BY][key]
        # A report that comes late is of a run from before the last word on the device.
        last_word = max(datetime.fromisoformat(entry["at"]), device.last_seen or began)
        if began > last_word:
            missed = min(entry["missed"] + 1, MISSES)
            entry = {**entry, "missed": missed, "at": began.isoformat()}
            device.discovery_data = {**data, FOUND_BY: {**data[FOUND_BY], key: entry}}


async def _adopted(
    session: AsyncSession, run: AgentScheduleRun, hosts: list[dict[str, Any]]
) -> set[_Place]:
    """Where ``run`` found adopted devices that no agent runs on: by their MAC addresses, or
    by the address of one that has none."""
    seen: dict[str, set[str | None]] = {}
    for host in hosts:
        mac = host.get("mac_address") or host.get("mac")
        address = str(host.get("ip_address") or host.get("ip") or "")
        seen.setdefault(address, set()).add(device_mac(str(mac)) if mac else None)
    rows = await session.execute(
        select(DiscoveredHost.ip_address, DiscoveredHost.mac_address)
        .join(Device, DiscoveredHost.adopted_device_id == Device.id)
        .where(
            DiscoveredHost.discovered_by_agent_id == run.agent_id,
            DiscoveredHost.ip_address.in_(seen),
            DiscoveredHost.deleted_at.is_(None),
            Device.deleted_at.is_(None),
            Device.device_type.not_in(_RUNS_AN_AGENT),
        )
    )
    found = [row.ip_address for row in rows if device_mac(row.mac_address) in seen[row.ip_address]]
    return {place for address in found if (place := _place(address)) is not None}


async def judged_by_scans(
    session: AsyncSession, device_ids: Collection[UUID], now: datetime
) -> dict[UUID, DeviceStatus]:
    """The status of those of ``device_ids``, devices that only an agent's scans see, that
    are not in time any more.

    Offline is one that a schedule which finds it missed :data:`MISSES` times in a row.
    Unknown is one that nothing saw for :data:`UNSEEN_FOR`, or for two turns of its scan:
    the agent is away, or found it in a scan that somebody started. Nobody looked."""
    rows = await session.execute(
        select(
            Device.id,
            Device.last_seen,
            Device.discovery_data[FOUND_BY].label("found_by"),
            DiscoveredHost.discovered_by_agent_id.label("agent_id"),
            DiscoveredHost.ip_address,
        )
        .outerjoin(
            DiscoveredHost,
            and_(
                DiscoveredHost.adopted_device_id == Device.id, DiscoveredHost.deleted_at.is_(None)
            ),
        )
        .where(Device.id.in_(device_ids))
        .order_by(DiscoveredHost.last_seen)
    )
    site_wide = and_(AgentSchedule.agent_id.is_(None), AgentSchedule.site_id == RemoteAgent.site_id)
    schedules = await session.execute(
        select(RemoteAgent.id.label("agent_id"), AgentSchedule)
        .join(AgentSchedule, or_(AgentSchedule.agent_id == RemoteAgent.id, site_wide))
        .where(AgentSchedule.enabled.is_(True), AgentSchedule.deleted_at.is_(None))
    )
    scans = {
        (str(agent_id), str(schedule.id)): (schedule, _longest_pause(schedule.cron, now))
        for agent_id, schedule in schedules.all()
    }

    judged: dict[UUID, DeviceStatus] = {}
    for row in {row.id: row for row in rows.all()}.values():
        entries: dict[str, Any] = row.found_by or {}
        if any(entry["missed"] >= MISSES for entry in entries.values()):
            judged[row.id] = DeviceStatus.OFFLINE
            continue
        finders = {(entry["agent"], key) for key, entry in entries.items()} & scans.keys()
        pauses = [scans[key][1] for key in finders] or [
            pause  # none has found it since its adoption: those that will look for it
            for (agent_id, _), (schedule, pause) in scans.items()
            if agent_id == str(row.agent_id) and _covers(schedule, row.ip_address)
        ]
        pause = min(pauses, default=timedelta())
        if now - row.last_seen > max(UNSEEN_FOR, 2 * pause):
            judged[row.id] = DeviceStatus.UNKNOWN
    return judged


def _machine_name(name: Any) -> str:
    """A machine's own name, as it says it itself and as the network does
    (``EDGE-BOX``, ``edge-box.lan``)."""
    return str(name or "").partition(".")[0].strip().lower()


def _place(text: str) -> _Place | None:
    try:
        address = ip_address(text)
    except ValueError:
        return None
    return address.version, int(address)


def _range(target: str) -> tuple[_Place, _Place] | None:
    """The first and the last address of a scan target: an address, a CIDR, or ``a-b``, where
    ``b`` may be the last number only (``app/schemas/discovery.py``)."""
    first, dash, last = (part.strip() for part in target.partition("-"))
    try:
        if not dash:
            network = ip_network(first, strict=False)
            return (network.version, int(network[0])), (network.version, int(network[-1]))
        start = ip_address(first)
        whole = "." in last or ":" in last
        end = int(ip_address(last)) if whole else int(start) & ~0xFF | int(last)
    except ValueError:
        return None
    return (start.version, int(start)), (start.version, end)


def _scanned_around(schedule: AgentSchedule, address: str | None) -> list[tuple[_Place, _Place]]:
    """The ranges in which ``schedule`` looks for ``address``, first and last address: its
    targets that hold it, as far as they are in the usual network around the address. One
    without targets scans its agent's own networks, whose size nobody told: that usual one,
    also for a target that is one address. Another host found there says that the scan
    reached that network; one elsewhere in a target of many networks does not."""
    at = _place(address or "")
    usual = _range(f"{address}/{24 if at[0] == 4 else 64}") if at else None
    if at is None or usual is None:
        return []
    if not schedule.targets:
        return [usual]
    holding = [found for found in map(_range, schedule.targets) if found]
    return [
        usual if first == last else (max(first, usual[0]), min(last, usual[1]))
        for first, last in holding
        if first <= at <= last
    ]


def _covers(schedule: AgentSchedule, address: str | None) -> bool:
    """Whether ``schedule`` scans ``address`` still."""
    return not schedule.targets or bool(_scanned_around(schedule, address))


def _longest_pause(cron: str, now: datetime) -> timedelta:
    """The longest time between two turns of ``cron`` in the last two weeks: a scan on
    workdays pauses from Friday to Monday. Zero when it has no turns.

    Looked up around one moment in each half day, not turn by turn: a scan every minute has
    20,000 of them. A pause this passes over is under twelve hours, and does not count."""
    longest = timedelta()
    try:
        for half_days in range(29):
            turns = croniter(cron, now - half_days * timedelta(hours=12))
            before: datetime = turns.get_prev(datetime)
            after: datetime = turns.get_next(datetime)
            longest = max(longest, after - before)
    except (CroniterError, ValueError):
        return timedelta()
    return longest
