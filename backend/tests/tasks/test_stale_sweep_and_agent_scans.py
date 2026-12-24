# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A device that only an agent's scans see is judged by those scans.

Review of the third round, point 2: a healthy camera, phone or firewall adopted from a scan
went offline thirty minutes after every scan and came back with the next one, with an event
each time, and after an upgrade all of them changed at once.

Review of the fourth round: one scan is no evidence, since an agent that is cut off reports
a completed one, and a lost ping hides a MAC. Two in a row are; a device nobody looked for
is unknown, and nobody is alarmed.

The scan's report, the sweep and the database are real; only the event bus is a stand-in.
"""

from __future__ import annotations

import contextlib
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select, update

import app.tasks.sync as sync_tasks
from app.models.agents import AgentSchedule, AgentScheduleRun, RemoteAgent
from app.models.core import Organization, Site
from app.models.devices import Device, DeviceStatus, DiscoveredHost
from app.services import remote_agent as ra
from app.services import scan_sightings
from app.services.remote_agent import AgentReport, AgentReportType

_DAILY, _HOURLY, _WEEKLY = "0 3 * * *", "0 * * * *", "0 3 * * 1"
_CAMERA = {"ip_address": "192.0.2.50", "mac_address": "AA:BB:CC:20:00:01"}
_OTHER = {"ip_address": "192.0.2.51", "mac_address": "AA:BB:CC:20:00:02"}
_STRANGER = {"ip_address": "192.0.2.52", "mac_address": "AA:BB:CC:20:00:03"}
#: The agent's own machine, which every scan of its network finds.
_ITSELF = {"ip_address": "192.0.2.2", "mac_address": "AA:BB:CC:20:00:FE"}


@pytest.fixture
async def w(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    """An agent with a daily scan; ``announced`` is what was told of ``device``."""
    org = Organization(name="Scans", slug="scans-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="HQ", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    agents = [
        RemoteAgent(site_id=site.id, organization_id=org.id, name=name, agent_key=uuid4().hex)
        for name in ("edge", "second")
    ]
    for agent in agents:
        agent.last_ip = _ITSELF["ip_address"]
    db_session.add_all(agents)
    await db_session.flush()
    announced: list[tuple[str, str]] = []

    @contextlib.asynccontextmanager
    async def _session() -> AsyncIterator[Any]:
        yield db_session

    async def _publish(_event_type: Any, **kwargs: Any) -> None:
        if kwargs["device_id"] == str(world.device):
            announced.append((kwargs["data"]["old_status"], kwargs["data"]["new_status"]))

    async def _quiet(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(sync_tasks, "AsyncSessionLocal", _session)
    monkeypatch.setattr(sync_tasks, "publish_device_event", _publish)
    monkeypatch.setattr(
        "app.services.discovered_hosts.publish_device_event", _publish, raising=False
    )
    monkeypatch.setattr("app.db.async_session_factory", _session)
    monkeypatch.setattr(ra, "_maybe_notify_schedule_run", _quiet)
    registry = ra.AgentRegistryService.__new__(ra.AgentRegistryService)
    registry._connections = {
        str(agent.id): SimpleNamespace(info=SimpleNamespace(site_id=site.id)) for agent in agents
    }
    world = SimpleNamespace(
        db=db_session,
        org_id=org.id,
        site_id=site.id,
        agent=agents[0].id,
        second=agents[1].id,
        registry=registry,
        announced=announced,
        device=None,
    )
    world.daily = await _schedule(world, "daily", _DAILY)
    return world


async def _schedule(w: Any, name: str, cron: str, **fields: Any) -> UUID:
    row = AgentSchedule(
        organization_id=w.org_id, site_id=w.site_id, name=name, cron=cron, scan_type="full"
    )
    for key, value in fields.items():
        setattr(row, key, value)
    w.db.add(row)
    await w.db.commit()
    return row.id


async def _scan(w: Any, *hosts: dict[str, str], **report: Any) -> None:
    """The report of a scheduled scan that just ran and found ``hosts``, and the agent's own
    machine with them (not with ``itself=False``); of one that somebody started, with
    ``schedule=None``."""
    now = datetime.now(UTC)
    found = [*hosts, _ITSELF] if hosts and report.pop("itself", True) else list(hosts)
    schedule = report.pop("schedule", w.daily)
    ran = {"schedule_id": str(schedule), "schedule_name": "by its id", "run_id": str(uuid4())}
    sent = AgentReport(
        type=AgentReportType.SCAN_RESULT,
        payload={
            **(ran if schedule else {}),
            "status": "completed",
            "started_at": now.isoformat(),
            "timestamp": now.isoformat(),
            "devices": found,
            **{k: v for k, v in report.items() if k != "agent"},
        },
    )
    sent.agent_id = str(report.get("agent", w.agent))
    await w.registry._persist_scan_result(sent)


async def _adopt(w: Any, kind: str = "camera", host: dict[str, str] = _CAMERA) -> None:
    """Adopted from the Discovery page: online, and linked to the found host. ``w.device``
    is the one adopted last."""
    now = datetime.now(UTC)
    device = Device(
        site_id=w.site_id,
        name="cam",
        device_type=kind,
        status=DeviceStatus.ONLINE,
        is_adopted=True,
        adopted_at=now,
        last_seen=now,
        **host,
    )
    w.db.add(device)
    await w.db.flush()
    await w.db.execute(
        update(DiscoveredHost)
        .where(DiscoveredHost.site_id == w.site_id)
        .where(DiscoveredHost.mac_address == host["mac_address"])
        .values(is_adopted=True, adopted_device_id=device.id)
        .execution_options(synchronize_session=False)
    )
    w.device = device.id
    await w.db.commit()
    w.db.expire_all()


async def _known(w: Any) -> None:
    """The daily scan found the camera and another device, both are adopted, and it found
    them once more since."""
    await _scan(w, _CAMERA, _OTHER)
    await _adopt(w, host=_OTHER)
    await _adopt(w)
    await _scan(w, _CAMERA, _OTHER)


async def _pass(w: Any, **time: float) -> str:
    """Lets ``time`` go by and sweeps; the device's status then."""
    past = timedelta(**time)
    for model, columns in (
        (Device, ("last_seen", "adopted_at")),
        (DiscoveredHost, ("last_seen",)),
        (AgentScheduleRun, ("created_at", "started_at")),
    ):
        await w.db.execute(
            update(model)
            .values({name: getattr(model, name) - past for name in columns})
            .execution_options(synchronize_session=False)
        )
    await w.db.commit()
    w.db.expire_all()
    await sync_tasks._mark_stale_devices_offline()
    w.db.expire_all()
    return str(await w.db.scalar(select(Device.status).where(Device.id == w.device)))


@pytest.mark.parametrize("kind", ["camera", "voip_phone", "firewall", "printer"])
async def test_a_device_the_last_scan_found_stays_online_until_the_next(w: Any, kind: str) -> None:
    """Point 2: a daily scan, and the hours between two of them."""
    await _scan(w, _CAMERA, _OTHER)
    await _adopt(w, kind)
    await _scan(w, _CAMERA, _OTHER)

    assert [await _pass(w, hours=6) for _ in range(3)] == ["online"] * 3

    await _scan(w, _CAMERA, _OTHER)
    assert await _pass(w, hours=6) == "online"
    assert w.announced == []


async def test_a_device_that_two_scans_in_a_row_do_not_find_is_offline(w: Any) -> None:
    """Review of the fourth round, point 1: one run is not enough. The second in a row says
    it, once. The scan that finds the device again says so as well."""
    await _known(w)
    assert await _pass(w, hours=20) == "online"

    await _scan(w, _OTHER)
    assert await _pass(w, hours=1) == "online"
    await _scan(w, _OTHER)

    assert await _pass(w, minutes=1) == "offline"
    assert await _pass(w, minutes=1) == "offline"
    assert w.announced == [("online", "offline")]

    await _scan(w, _CAMERA, _OTHER)
    assert await _pass(w, hours=1) == "online"
    assert w.announced == [("online", "offline"), ("offline", "online")]


async def test_a_scan_that_finds_it_between_two_that_do_not_starts_the_count_again(w: Any) -> None:
    """Review of the fourth round, point 1: two in a row."""
    await _known(w)

    for hosts in ([_OTHER], [_CAMERA, _OTHER], [_OTHER]):
        assert await _pass(w, hours=1) == "online"
        await _scan(w, *hosts)

    assert await _pass(w, hours=1) == "online"


async def _only_the_agent_itself(w: Any) -> None:
    """The agent's own machine is a device here, and is cut off from the network."""
    agent = await w.db.get(RemoteAgent, w.agent)
    agent.last_ip = _OTHER["ip_address"]
    await w.db.commit()
    await _scan(w, _OTHER, itself=False)
    agent = await w.db.get(RemoteAgent, w.agent)
    agent.last_ip = _ITSELF["ip_address"]
    await w.db.commit()


async def _another_schedule(w: Any) -> None:
    await _scan(w, _OTHER, schedule=await _schedule(w, uuid4().hex, _HOURLY))


async def _another_network(w: Any) -> None:
    """The schedule was pointed somewhere else since it found the device."""
    for targets in (["198.51.100.0/24"], ["198.51.100.0/24", "192.0.2.0/24"]):
        schedule = await w.db.get(AgentSchedule, w.daily)
        schedule.targets = targets
        await w.db.commit()
        if len(targets) == 1:
            await _scan(w, _OTHER)


@pytest.mark.parametrize(
    "says_nothing",
    [
        lambda w: _scan(w, _OTHER, status="failed"),
        lambda w: _scan(w, _OTHER, error="the ONVIF scanner failed"),
        lambda w: _scan(w),
        _only_the_agent_itself,
        _another_schedule,
        lambda w: _scan(w, _OTHER, agent=w.second),
        _another_network,
        lambda w: _scan(w, _OTHER, schedule=None),
    ],
    ids=[
        "failed",
        "a scanner failed",
        "found nothing",
        "found the agent itself",
        "another schedule",
        "another agent",
        "another network",
        "started by hand",
    ],
)
async def test_a_scan_that_could_not_find_it_says_nothing(w: Any, says_nothing: Any) -> None:
    """Review of the third round, point 2, and of the fourth, point 1: it is no miss, and
    it does not start the count again either."""
    await _known(w)
    assert await _pass(w, hours=1) == "online"
    await _scan(w, _OTHER)

    for _ in range(3):
        await says_nothing(w)
        assert await _pass(w, hours=1) == "online"

    await _scan(w, _OTHER)
    assert await _pass(w, minutes=1) == "offline"


async def test_a_device_found_without_its_mac_is_found(w: Any) -> None:
    """Review of the fourth round, point 1: one lost ping, and ONVIF finds the camera
    without a MAC. That is a host of its own in the list, and the camera was missed. It is
    the camera while its MAC was seen there within a day; after that nobody knows who
    answers, and that is no miss either."""
    await _known(w)
    nameless = {"ip_address": _CAMERA["ip_address"]}
    assert await _pass(w, hours=24) == "online"
    await _scan(w, nameless, _OTHER)
    assert await _pass(w, hours=40) == "online"

    for _ in range(2):
        await _scan(w, nameless, _OTHER)

    assert await _pass(w, hours=7) == "online"
    assert await _pass(w, hours=2) == "unknown"
    assert w.announced == []


async def test_another_machine_at_its_address_says_nothing_of_it(w: Any) -> None:
    """Review of the fourth round, point 1: the address answers, so it is not missed. It is
    not the camera's MAC, so the camera was not seen either."""
    await _known(w)

    for _ in range(2):
        await _scan(w, {**_STRANGER, "ip_address": _CAMERA["ip_address"]}, _OTHER)
        assert await _pass(w, hours=1) == "online"

    assert await _pass(w, hours=47) == "unknown"
    assert w.announced == []


async def test_a_report_that_comes_late_is_not_counted_after_a_newer_sighting(w: Any) -> None:
    """Review of the fourth round, point 1: the agent held two reports while it was away,
    from before a scan by hand found the device."""
    await _known(w)
    assert await _pass(w, hours=5) == "online"
    await _scan(w, _CAMERA, schedule=None)

    for hours in (3, 2):
        ran = (datetime.now(UTC) - timedelta(hours=hours)).isoformat()
        await _scan(w, _OTHER, started_at=ran, timestamp=ran)

    assert await _pass(w, hours=1) == "online"


async def test_a_weekly_scan_does_not_hide_what_the_daily_one_misses(w: Any) -> None:
    """Review of the fourth round, point 3: the device kept the scan that found it last,
    the weekly one, and six daily scans that did not find it counted for nothing."""
    await _known(w)
    await _scan(w, _CAMERA, _OTHER, schedule=await _schedule(w, "weekly", _WEEKLY))
    assert await _pass(w, hours=23) == "online"

    await _scan(w, _OTHER)
    assert await _pass(w, hours=24) == "online"
    await _scan(w, _OTHER)

    assert await _pass(w, minutes=1) == "offline"


async def test_a_scan_that_misses_a_device_others_find_is_not_asked_again(w: Any) -> None:
    """Review of the fourth round, point 3: a short scan found it once by luck. It would
    call the device offline again after each full scan."""
    await _known(w)
    quick = await _schedule(w, "quick", _HOURLY)
    await _scan(w, _CAMERA, _OTHER, schedule=quick)
    for _ in range(2):
        await _scan(w, _OTHER, schedule=quick)
    assert await _pass(w, hours=1) == "offline"

    await _scan(w, _CAMERA, _OTHER)
    for _ in range(3):
        await _scan(w, _OTHER, schedule=quick)
        assert await _pass(w, hours=1) == "online"


async def test_a_device_keeps_ten_schedules_and_none_that_is_gone(w: Any) -> None:
    """Review of the fourth round, point 3: one entry per schedule, within bounds."""

    async def _kept() -> set[str]:
        data = await w.db.scalar(select(Device.discovery_data).where(Device.id == w.device))
        return set(data["found_by_scans"])

    await _known(w)
    ids = [w.daily] + [await _schedule(w, f"s{n}", _DAILY) for n in range(11)]
    for schedule in ids[1:3]:
        await _scan(w, _CAMERA, schedule=schedule)
    assert await _kept() == {str(i) for i in ids[:3]}

    await w.db.execute(
        update(AgentSchedule)
        .where(AgentSchedule.id == ids[1])
        .values(deleted_at=datetime.now(UTC))
        .execution_options(synchronize_session=False)
    )
    await w.db.commit()
    for schedule in ids[3:]:
        await _scan(w, _CAMERA, schedule=schedule)

    assert await _kept() == {str(i) for i in ids[2:]}


@pytest.mark.parametrize(
    ("cron", "online"),
    [(_HOURLY, 23), (_DAILY, 47), (_WEEKLY, 14 * 24 - 1), ("0 2 * * 1-5", 6 * 24 - 1)],
    ids=["hourly", "daily", "weekly", "on workdays"],
)
async def test_a_device_nobody_looked_for_is_unknown_and_nobody_is_alarmed(
    w: Any, cron: str, online: int
) -> None:
    """Review of the fourth round, points 2 and 4: the agent is gone, so no scan runs.
    After 24 hours, or twice the scan's longest pause: a scan on workdays pauses from Friday
    to Monday, and the devices went offline every Sunday."""
    schedule = await _schedule(w, "own", cron)
    await _scan(w, _CAMERA, schedule=schedule)
    await _adopt(w)
    await _scan(w, _CAMERA, schedule=schedule)

    assert await _pass(w, hours=online) == "online"
    assert await _pass(w, hours=2) == "unknown"
    assert await _pass(w, hours=2) == "unknown"
    assert w.announced == []


@pytest.mark.parametrize(
    ("cron", "hours"),
    [("0 2 * * 1-5", 72), (_DAILY, 24), (_WEEKLY, 168), ("0 3 1 * *", 31 * 24), ("no cron", 0)],
)
@pytest.mark.parametrize("day", range(1, 8))
def test_the_longest_pause_is_the_same_on_every_day_of_the_week(
    cron: str, hours: int, day: int
) -> None:
    """Review of the fourth round, point 2: the last two turns say it on Mondays only."""
    now = datetime(2026, 1, 11 + day, 12, tzinfo=UTC)

    assert scan_sightings._longest_pause(cron, now) == timedelta(hours=hours)


async def test_a_device_that_was_unknown_is_offline_once_two_scans_miss_it(w: Any) -> None:
    """Review of the fourth round, point 4: the agent is back, and has looked."""
    await _known(w)
    assert await _pass(w, days=5) == "unknown"

    await _scan(w, _OTHER)
    assert await _pass(w, hours=1) == "unknown"
    await _scan(w, _OTHER)

    assert await _pass(w, hours=1) == "offline"
    assert w.announced == [("unknown", "offline")]


async def test_a_device_a_scan_by_hand_found_becomes_unknown_later(w: Any) -> None:
    """Review of the fourth round, point 4: nobody looks for it but the one who started
    that scan. It was announced as offline a day after each."""
    await w.db.execute(update(AgentSchedule).values(enabled=False))
    await _scan(w, _CAMERA, schedule=None)
    await _adopt(w)
    await _scan(w, _CAMERA, schedule=None)

    assert await _pass(w, hours=23) == "online"
    assert await _pass(w, hours=2) == "unknown"

    await _scan(w, _CAMERA, schedule=None)
    assert await _pass(w, minutes=1) == "online"
    assert w.announced == []


async def test_a_device_not_seen_since_its_adoption_is_unknown_after_that_time(w: Any) -> None:
    """Review of the third round, point 2: nobody looked since, so nobody can say that it
    is gone. The time is that of its agent's scan, not of one of another network."""
    await _schedule(w, "elsewhere", _HOURLY, targets=["198.51.100.0/24"])
    await _scan(w, _CAMERA)
    await _adopt(w)

    assert await _pass(w, hours=47) == "online"
    assert await _pass(w, hours=2) == "unknown"


# --------------------------------------------------------------------------
# Review of the fifth round
# --------------------------------------------------------------------------

_FAR = {"ip_address": "198.51.100.7", "mac_address": "AA:BB:CC:20:00:07"}


async def _aim(w: Any, *targets: str) -> None:
    schedule = await w.db.get(AgentSchedule, w.daily)
    schedule.targets = list(targets)
    await w.db.commit()


@pytest.mark.parametrize(
    ("targets", "found", "status"),
    [
        ([], _STRANGER, "offline"),
        ([], _FAR, "online"),
        (["192.0.2.0/24", "198.51.100.0/24"], _STRANGER, "offline"),
        (["192.0.2.0/24", "198.51.100.0/24"], _FAR, "online"),
        (["192.0.2.40-60"], _STRANGER, "offline"),
        (["192.0.2.40-192.0.2.60"], _STRANGER, "offline"),
        (["192.0.2.40-192.0.2.51", "192.0.2.52-60"], _STRANGER, "online"),
        (["192.0.2.50", "192.0.2.52"], _STRANGER, "offline"),
        (["192.0.2.60-70"], {**_STRANGER, "ip_address": "192.0.2.61"}, "online"),
        (["192.0.0.0/16"], _STRANGER, "offline"),
        (["192.0.0.0/16"], {**_STRANGER, "ip_address": "192.0.77.5"}, "online"),
    ],
)
async def test_what_a_run_found_beside_a_device_says_whether_it_looked_there(
    w: Any, targets: list[str], found: dict[str, str], status: str
) -> None:
    """Points 2, 4a and 4b: one known device anywhere proved every network of the scan, a
    site with one adopted device never had a proof, and the devices in a range of addresses
    were never judged. Any other host in the same target proves it, if it is in the usual
    network around the device: one host proved all 256 networks of a /16 (review of the
    merged sync round, point 8)."""
    await _scan(w, _CAMERA)
    await _adopt(w)
    await _scan(w, _CAMERA)
    await _aim(w, *targets)

    for _ in range(2):
        assert await _pass(w, hours=1) == "online"
        await _scan(w, found)

    assert await _pass(w, hours=1) == status


async def test_the_agent_itself_does_not_say_that_its_network_was_reached(w: Any) -> None:
    """Point 2: a cut-off agent finds its own address, by which it is connected, or its
    own name."""
    await _known(w)
    agent = await w.db.get(RemoteAgent, w.agent)
    agent.last_ip, agent.last_hostname = _STRANGER["ip_address"], "edge-box"
    await w.db.commit()
    named = {"ip_address": "192.0.2.53", "hostname": "edge-box"}

    for own in (_STRANGER, named, _STRANGER):
        await _scan(w, own, itself=False)
        assert await _pass(w, hours=1) == "online"


@pytest.mark.parametrize("name", ["edge-box.lan", "EDGE-BOX", "Edge-Box.example.com.", None])
async def test_an_agent_behind_a_nat_does_not_say_so_either(w: Any, name: str | None) -> None:
    """Review of the merged sync round, point 3: the server sees another address then, and
    the network writes the name with its domain or in other letters. The agent itself was
    taken for another host, and every device there went offline. Nameless it is not known
    from any one host that was found alone."""
    await _known(w)
    agent = await w.db.get(RemoteAgent, w.agent)
    agent.last_ip, agent.last_hostname = "203.0.113.9", "edge-box"
    await w.db.commit()
    own = {"ip_address": "192.0.2.53", **({"hostname": name} if name else {})}

    for _ in range(3):
        await _scan(w, own, itself=False)
        assert await _pass(w, hours=1) == "online"

    for status in ("online", "offline"):  # with another host it did look there
        await _scan(w, own, _STRANGER, itself=False)
        assert await _pass(w, hours=1) == status


@pytest.mark.parametrize(
    ("kind", "status"),
    [("camera", "offline"), ("switch", "offline"), ("server", "online"), ("nvr", "online")],
)
async def test_an_adopted_device_that_is_not_the_agent_is_enough(
    w: Any, kind: str, status: str
) -> None:
    """Review of the fix of E672: a scan of two cameras, and not of the agent, which it does
    not know from its hosts then. The one that was left was no proof, and the dead one stayed
    online for good. A server, or a recorder that is a PC, may be the agent's own machine,
    behind a NAT."""
    agent = await w.db.get(RemoteAgent, w.agent)
    agent.last_ip, agent.last_hostname = "203.0.113.9", "edge-box"
    await _aim(w, _CAMERA["ip_address"], _OTHER["ip_address"])
    await _scan(w, _CAMERA, _OTHER, itself=False)
    await _adopt(w, kind, _OTHER)
    await _adopt(w)
    await _scan(w, _CAMERA, _OTHER, itself=False)

    for _ in range(2):
        assert await _pass(w, hours=1) == "online"
        await _scan(w, _OTHER, itself=False)

    assert await _pass(w, hours=1) == status


def test_a_target_of_many_networks_is_proved_one_by_one() -> None:
    """Review of the merged sync round, point 8: of IPv6, too."""

    def around(address: str, *targets: str) -> list[tuple[str, str]]:
        ranges = scan_sightings._scanned_around(AgentSchedule(targets=list(targets)), address)
        return [(str(ip_address(a[1])), str(ip_address(b[1]))) for a, b in ranges]

    assert around("10.1.2.3", "10.1.0.0/16") == [("10.1.2.0", "10.1.2.255")]
    assert around("10.1.2.3", "10.1.2.0/28", "10.1.2.3-10.1.9.9") == [
        ("10.1.2.0", "10.1.2.15"),
        ("10.1.2.3", "10.1.2.255"),
    ]
    assert around("2001:db8:0:7::9", "2001:db8::/48") == [
        ("2001:db8:0:7::", "2001:db8:0:7:ffff:ffff:ffff:ffff")
    ]
    assert around("10.1.2.3", "10.2.0.0/16") == []


async def test_a_held_report_does_not_undo_what_a_host_was_called_since(w: Any) -> None:
    """Review of the merged sync round, the older point: the report the agent held put the
    old name, vendor and services back. What nobody knew yet is taken from it."""
    now = {"hostname": "door-cam", "services": {"80": "http"}}
    then = {"hostname": "old-name", "vendor": "ACME", "services": {"80": "telnet", "22": "ssh"}}
    await _scan(w, {**_CAMERA, **now})
    ran = (datetime.now(UTC) - timedelta(hours=5)).isoformat()

    await _scan(w, {**_CAMERA, **then}, started_at=ran, timestamp=ran)

    w.db.expire_all()
    host = (
        await w.db.scalars(
            select(DiscoveredHost).where(DiscoveredHost.mac_address == _CAMERA["mac_address"])
        )
    ).one()
    assert (host.hostname, host.vendor) == ("door-cam", "ACME")
    assert host.services == {"80": "http", "22": "ssh"}


async def _seen(w: Any) -> datetime:
    w.db.expire_all()
    return (await w.db.get(Device, w.device)).last_seen


async def test_a_held_report_is_a_sighting_of_its_own_time(w: Any) -> None:
    """Point 3: the report the agent held for ten hours made the device "seen now"."""
    await _known(w)
    assert await _pass(w, hours=20) == "online"
    ran = datetime.now(UTC) - timedelta(hours=10)

    await _scan(w, _CAMERA, started_at=ran.isoformat(), timestamp=ran.isoformat())

    assert await _seen(w) == ran
    older = (ran - timedelta(hours=1)).isoformat()
    await _scan(w, _CAMERA, started_at=older, timestamp=older)
    assert await _seen(w) == ran


async def test_a_held_report_does_not_undo_what_newer_runs_said(w: Any) -> None:
    """Point 3: two runs did not find the device, it was announced as offline, and a report
    from before them brought it back, with an event."""
    await _known(w)
    assert await _pass(w, hours=20) == "online"
    for status in ("online", "offline"):
        await _scan(w, _OTHER)
        assert await _pass(w, hours=2) == status
    before_the_last = datetime.now(UTC)
    await _scan(w, _OTHER)
    before = await _seen(w)

    for ran in (before_the_last - timedelta(hours=7), before_the_last):
        at = ran.isoformat()
        await _scan(w, _CAMERA, _OTHER, started_at=at, timestamp=at)

    assert await _pass(w, minutes=1) == "offline"
    assert (await _seen(w), w.announced) == (
        before - timedelta(minutes=1),
        [("online", "offline")],
    )


async def test_a_sighting_from_days_ago_brings_no_device_back(w: Any) -> None:
    """Point 3: it says where the device was then."""
    await _known(w)
    assert await _pass(w, days=5) == "unknown"
    ran = (datetime.now(UTC) - timedelta(days=3)).isoformat()

    await _scan(w, _CAMERA, _OTHER, started_at=ran, timestamp=ran)

    w.db.expire_all()
    assert str((await w.db.get(Device, w.device)).status) == "unknown"


@pytest.mark.parametrize(
    ("report", "why"),
    [
        ({"status": "failed", "error": "no permission."}, "no permission. The devices"),
        ({"error": "the ONVIF scanner failed"}, "the ONVIF scanner failed. The devices"),
        ({"status": "cancelled"}, "The scan ended as cancelled. The devices"),
    ],
)
async def test_a_run_that_did_not_end_says_that_it_judged_nothing(
    w: Any, report: dict[str, str], why: str
) -> None:
    """Point 4c: its devices are not counted as missing, and nobody could tell why."""
    await _known(w)

    await _scan(w, _OTHER, **report)

    said = await w.db.scalar(
        select(AgentScheduleRun.error_message).order_by(AgentScheduleRun.started_at.desc()).limit(1)
    )
    assert said.startswith(why) and said.endswith("did not find do not count as missing")


async def test_two_hosts_at_one_address_are_not_a_sighting(w: Any) -> None:
    """Point 5: one scanner says who has the address now, another one only that something
    answers there."""
    await _known(w)
    now_there = {**_STRANGER, "ip_address": _CAMERA["ip_address"]}
    before = await _seen(w)

    await _scan(w, {"ip_address": _CAMERA["ip_address"]}, now_there, _OTHER)

    assert await _seen(w) == before


@pytest.mark.parametrize(
    "beside", [{}, {"ip_address": "198.51.100.8", "mac_address": "AA:BB:CC:20:00:08"}], ids=str
)
async def test_a_device_found_in_another_site_is_not_missed(w: Any, beside: dict[str, str]) -> None:
    """Point 6: the device's address belongs to another site than the agent, and it moved
    to one of the agent's own."""
    branch = Site(
        name="Branch",
        slug=uuid4().hex,
        organization_id=w.org_id,
        subnets=[{"cidr": "198.51.100.0/24"}],
    )
    w.db.add(branch)
    await w.db.commit()
    await _scan(w, _FAR, _OTHER)
    await _adopt(w, host=_OTHER)
    await _adopt(w, host=_FAR)
    await w.db.execute(
        update(DiscoveredHost)
        .where(DiscoveredHost.mac_address == _FAR["mac_address"])
        .values(is_adopted=True, adopted_device_id=w.device)
        .execution_options(synchronize_session=False)
    )
    await w.db.commit()
    await _scan(w, _FAR, _OTHER)

    for _ in range(3):
        assert await _pass(w, hours=1) == "online"
        await _scan(w, {**_FAR, "ip_address": "192.0.2.77"}, _OTHER, beside)

    assert await _pass(w, hours=1) == "online"


async def test_a_report_that_was_cut_misses_nothing(w: Any) -> None:
    """Point 7: the device may be in the part that was not taken."""
    await _known(w)

    for _ in range(2):
        await _scan(w, _OTHER, *[{} for _ in range(5000)], _CAMERA)
        assert await _pass(w, hours=1) == "online"

    said = await w.db.scalar(
        select(AgentScheduleRun.error_message).order_by(AgentScheduleRun.started_at.desc()).limit(1)
    )
    assert said.startswith("The report was cut at 5000 hosts. ")


async def test_what_another_report_wrote_meanwhile_stays(w: Any) -> None:
    """Point 8: the found schedules and the other machines at the address are in one JSON
    value, written as a whole from what the session had read before."""
    await _known(w)
    schedule = await _schedule(w, "second", _HOURLY)
    device = await w.db.get(Device, w.device)
    assert device.discovery_data  # read by this session, before the other one writes
    await w.db.execute(
        update(Device)
        .where(Device.id == w.device)
        .values(discovery_data={**device.discovery_data, "other_macs": ["02:00:00:00:00:99"]})
        .execution_options(synchronize_session=False)
    )

    await _scan(w, _CAMERA, _OTHER, schedule=schedule)

    w.db.expire_all()
    data = (await w.db.get(Device, w.device)).discovery_data
    assert data["other_macs"] == ["02:00:00:00:00:99"]
    assert set(data["found_by_scans"]) == {str(w.daily), str(schedule)}
