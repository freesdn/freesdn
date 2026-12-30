# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The edge agent sweeps on real rows: who gets an offline alert, and which tasks end.

Most agents go offline by their socket closing, which marks the row "offline" at once. The
sweep that queues the alert looked only at rows still "online", so an agent that was
switched off never alerted (E304). An agent whose first heartbeat after an outage had not
arrived yet was marked offline although it had just connected (E318). A task that never
reached its agent stayed "pending" for good (E319).

Real PostgreSQL through the ``db_session`` savepoint fixture.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.core import api_uptime, redis_client
from app.models.agents import AgentTask, RemoteAgent
from app.models.core import Organization, Site
from app.tasks import agents as agents_tasks


class _Valkey:
    """The alert's claim, and what the API's processes keep there. Its clock can be set."""

    def __init__(self) -> None:
        self.keys: dict[str, tuple[Any, datetime | None]] = {}
        self.at: datetime | None = None

    def now(self, _tz: Any = None) -> datetime:
        return self.at or datetime.now(UTC)

    def _ends(self, ex: Any) -> datetime | None:
        return self.now() + (ex if isinstance(ex, timedelta) else timedelta(seconds=ex or 10**9))

    def get(self, key: str) -> Any:
        value, ends = self.keys.get(key, (None, None))
        return value if ends is None or self.now() < ends else None

    def set(
        self, key: str, value: Any, *, nx: bool = False, ex: Any = None, get: bool = False
    ) -> Any:
        before = self.get(key)
        if nx and before is not None:
            return None
        self.keys[key] = (value, self._ends(ex))
        return before if get else True

    def expire(self, key: str, ex: Any) -> bool:
        self.keys[key] = (self.keys[key][0], self._ends(ex))
        return True

    def delete(self, key: str) -> int:
        return int(self.keys.pop(key, None) is not None)

    def close(self) -> None:
        return None


class _AsyncValkey:
    """The API's own client of it."""

    def __init__(self, valkey: _Valkey) -> None:
        self._valkey = valkey

    def __getattr__(self, name: str) -> Any:
        async def _call(*args: Any, **kw: Any) -> Any:
            return getattr(self._valkey, name)(*args, **kw)

        return _call


async def _api_ran(f: SimpleNamespace, *periods: tuple[timedelta, timedelta]) -> None:
    """The API was up in these periods only, each from one time ago to another; one that
    ends at zero is still going on. Its processes write what they write."""
    for key in [k for k in f.valkey.keys if k.startswith("api:")]:
        del f.valkey.keys[key]
    now = datetime.now(UTC)
    for start, end in periods:
        f.valkey.at = now - start
        while f.valkey.at < now - end:
            await api_uptime.renew_api_up_since(_AsyncValkey(f.valkey))
            f.valkey.at += timedelta(seconds=15)
        f.valkey.at = now - end
        await api_uptime.renew_api_up_since(_AsyncValkey(f.valkey))
    f.valkey.at = None


_NOW = timedelta(0)


@pytest.fixture
async def fleet(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    org = Organization(name="fleet", slug=f"fleet-{uuid4().hex[:8]}")
    db_session.add(org)
    await db_session.flush()
    site = Site(organization_id=org.id, name="lab", slug=f"lab-{uuid4().hex[:6]}")
    db_session.add(site)
    await db_session.flush()

    class _Session:
        async def __aenter__(self) -> Any:
            return db_session

        async def __aexit__(self, *_exc: object) -> bool:
            return False

    queued: list[str] = []
    f = SimpleNamespace(db=db_session, site=site, org=org, queued=queued, broker_down=False)

    def _enqueue(*, args: list[Any], **_kw: Any) -> None:
        if f.broker_down:
            raise OSError("broker unreachable")
        queued.append(args[0])

    valkey = _Valkey()
    f.valkey = valkey
    monkeypatch.setattr(
        api_uptime,
        "datetime",
        SimpleNamespace(now=valkey.now, fromisoformat=datetime.fromisoformat),
    )
    await _api_ran(f, (timedelta(hours=1), _NOW))
    monkeypatch.setattr(redis_client, "get_sync_redis", lambda *_a, **_k: valkey)
    monkeypatch.setattr(agents_tasks, "AsyncSessionLocal", _Session)
    monkeypatch.setattr(agents_tasks.notify_offline_agent, "apply_async", _enqueue)
    # The task bodies run in this test's loop, on its session.
    monkeypatch.setattr(agents_tasks, "asyncio", SimpleNamespace(run=lambda coro: coro))
    return f


async def _agent(f: SimpleNamespace, **kw: Any) -> RemoteAgent:
    now = datetime.now(UTC)
    row = RemoteAgent(
        **{
            "site_id": f.site.id,
            "organization_id": f.org.id,
            "name": "edge",
            "agent_key": f"key-{uuid4().hex}",
            "status": "offline",
            "is_enabled": True,
            "is_approved": True,
            "last_heartbeat": now - timedelta(minutes=10),
            "connected_at": now - timedelta(hours=5),
            "disconnected_at": now - timedelta(minutes=10),
            "offline_threshold_seconds": 180,
            "notification_channels": {"email": {"to": ["ops@example.invalid"]}},
            **kw,
        }
    )
    f.db.add(row)
    await f.db.flush()
    return row


async def test_an_agent_whose_socket_closed_is_alerted_once(fleet: SimpleNamespace) -> None:
    """E304."""
    agent = await _agent(fleet)

    await agents_tasks.cleanup_stale_agents.run()
    await agents_tasks.cleanup_stale_agents.run()

    assert fleet.queued == [str(agent.id)]


async def test_the_next_offline_period_is_alerted_again(fleet: SimpleNamespace) -> None:
    """E304: once per period, not once per agent."""
    agent = await _agent(fleet)
    await agents_tasks.cleanup_stale_agents.run()
    agent.disconnected_at = datetime.now(UTC) - timedelta(minutes=5)
    await fleet.db.flush()

    await agents_tasks.cleanup_stale_agents.run()

    assert fleet.queued == [str(agent.id)] * 2


@pytest.mark.parametrize(
    "change",
    [
        {"is_enabled": False},
        {"is_approved": False},
        {"deleted_at": timedelta(0)},
        {"offline_notified_at": timedelta(0)},
        {"disconnected_at": timedelta(days=3)},
        {"disconnected_at": timedelta(seconds=20)},
    ],
    ids=["disabled", "not-approved", "deleted", "told-already", "long-gone", "just-now"],
)
async def test_no_alert_for_an_agent_that_is_not_missing(
    fleet: SimpleNamespace, change: dict[str, Any]
) -> None:
    """E304: not for one an administrator disabled or revoked, nor (after an upgrade) for
    one that has been gone for days, nor for a short reconnect."""
    # The ages count from here: this module may be imported minutes before it runs.
    now = datetime.now(UTC)
    await _agent(
        fleet, **{k: now - v if isinstance(v, timedelta) else v for k, v in change.items()}
    )

    await agents_tasks.cleanup_stale_agents.run()

    assert fleet.queued == []


@pytest.mark.parametrize("status", ["offline", "online"], ids=["stopped", "crashed"])
async def test_the_controllers_own_downtime_is_no_offline_alert(
    fleet: SimpleNamespace, status: str
) -> None:
    """E304: every socket closes when the API stops (after a crash the row still says
    online), and an agent comes back at its own next try, up to five minutes after the
    API did. Each of them got an alert after an upgrade of a few minutes."""
    agent = await _agent(fleet, status=status)
    before = (timedelta(hours=1), timedelta(minutes=10))
    await _api_ran(fleet, before)  # still down
    await agents_tasks.cleanup_stale_agents.run()
    await _api_ran(fleet, before, (timedelta(seconds=300), _NOW))
    await agents_tasks.cleanup_stale_agents.run()
    assert (agent.status, fleet.queued) == ("offline", [])

    # It did not come back. The row's own time moves on too.
    await _api_ran(fleet, (timedelta(hours=1), timedelta(minutes=17)), (timedelta(minutes=7), _NOW))
    agent.disconnected_at = datetime.now(UTC) - timedelta(minutes=17)
    await fleet.db.flush()
    await agents_tasks.cleanup_stale_agents.run()

    assert fleet.queued == [str(agent.id)]


async def test_an_agent_that_came_back_and_went_is_alerted_at_its_threshold(
    fleet: SimpleNamespace,
) -> None:
    """E304, the control: the time to return is for an agent that was not back yet."""
    now = datetime.now(UTC)
    agent = await _agent(
        fleet,
        connected_at=now - timedelta(seconds=290),
        last_heartbeat=now - timedelta(seconds=230),
        disconnected_at=now - timedelta(seconds=200),
    )
    await _api_ran(
        fleet, (timedelta(hours=1), timedelta(minutes=8)), (timedelta(seconds=300), _NOW)
    )

    await agents_tasks.cleanup_stale_agents.run()

    assert fleet.queued == [str(agent.id)]


async def test_a_threshold_of_a_whole_day_still_alerts(fleet: SimpleNamespace) -> None:
    """E304: a closed connection was looked for one day back, so by the time this agent
    counted as missing it was no longer found."""
    gone = datetime.now(UTC) - timedelta(days=1, minutes=1)
    agent = await _agent(
        fleet,
        offline_threshold_seconds=86400,
        connected_at=gone - timedelta(hours=5),
        last_heartbeat=gone,
        disconnected_at=gone,
    )

    await agents_tasks.cleanup_stale_agents.run()

    assert fleet.queued == [str(agent.id)]


@pytest.mark.parametrize(
    ("threshold", "restarted"),
    [(timedelta(days=1), timedelta(hours=20)), (timedelta(hours=5), timedelta(hours=4))],
    ids=["a-day", "five-hours"],
)
async def test_a_restart_does_not_put_off_a_long_threshold(
    fleet: SimpleNamespace, threshold: timedelta, restarted: timedelta
) -> None:
    """E304: the sweep waited the whole threshold again after every restart of the API. The
    only worker of a small install is replaced every few hours, so an agent with a longer
    threshold was never alerted."""
    gone = datetime.now(UTC) - threshold - timedelta(minutes=1)
    agent = await _agent(
        fleet,
        offline_threshold_seconds=int(threshold.total_seconds()),
        connected_at=gone - timedelta(hours=5),
        last_heartbeat=gone,
        disconnected_at=gone,
    )
    await _api_ran(
        fleet,
        (threshold + timedelta(hours=1), restarted + timedelta(seconds=30)),
        (restarted, _NOW),
    )

    await agents_tasks.cleanup_stale_agents.run()

    assert fleet.queued == [str(agent.id)]


@pytest.mark.parametrize(
    "since",
    [
        [(timedelta(minutes=7), _NOW)],
        [(timedelta(minutes=12), timedelta(minutes=9)), (timedelta(minutes=8), _NOW)],
    ],
    ids=["up-again", "and-restarted-at-once"],
)
async def test_an_agent_that_a_long_stop_left_behind_is_alerted_once(
    fleet: SimpleNamespace, since: list[tuple[timedelta, timedelta]]
) -> None:
    """E304: an agent that went with the API and never returned was too old to be looked at
    once the API had been away for longer than two days."""
    stop = timedelta(days=4)
    now = datetime.now(UTC)
    agent = await _agent(
        fleet, connected_at=now - timedelta(days=9), last_heartbeat=now - stop,
        disconnected_at=now - stop,
    )  # fmt: skip
    long_gone = now - stop - timedelta(days=3)  # before the stop, so no news now
    await _agent(fleet, connected_at=long_gone, last_heartbeat=long_gone, disconnected_at=long_gone)
    await _api_ran(fleet, (stop + timedelta(hours=1), stop), *since)

    await agents_tasks.cleanup_stale_agents.run()
    await agents_tasks.cleanup_stale_agents.run()

    assert fleet.queued == [str(agent.id)]


@pytest.mark.parametrize("gone", ["after-the-stop", "before-the-stop"])
async def test_a_long_stop_does_not_repeat_an_alert(
    fleet: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, gone: str
) -> None:
    """E304: one of its channels is broken, so the alert never counts as delivered. The
    note that it was queued ended after four days, and after a stop of ten days the sweep
    looked twelve days back: alerted again on days 4, 8 and 12."""
    start = datetime.now(UTC)
    clock = SimpleNamespace(now=fleet.valkey.now, fromisoformat=datetime.fromisoformat)
    monkeypatch.setattr(agents_tasks, "datetime", clock)
    day = timedelta(days=1)

    async def _sweep(at: timedelta, since: timedelta, stopped: timedelta) -> None:
        times = {"since": since, "seen": at, "stopped": stopped}
        record = {k: (start + v).isoformat() for k, v in times.items()}
        fleet.valkey.at = start + at
        fleet.valkey.keys[api_uptime.API_UPTIME_KEY] = (json.dumps(record), None)
        await agents_tasks.cleanup_stale_agents.run()

    agent = await _agent(
        fleet, connected_at=start - day, last_heartbeat=start, disconnected_at=start
    )
    if gone == "after-the-stop":
        for later in (timedelta(minutes=10), 4.5 * day, 9 * day, 11.9 * day):
            await _sweep(later, since=-day, stopped=-11 * day)
    else:
        await _sweep(timedelta(minutes=10), since=-day, stopped=-day)
        for later in (timedelta(minutes=10), timedelta(hours=20)):
            await _sweep(11 * day + later, since=11 * day, stopped=day)

    assert fleet.queued == [str(agent.id)]


@pytest.mark.parametrize("status", ["offline", "online"], ids=["stopped", "crashed"])
async def test_our_own_downtime_does_not_count_towards_a_threshold(
    fleet: SimpleNamespace, status: str
) -> None:
    """E304: an agent may be set to wait up to an hour between two tries, and has a
    threshold to match. After a stop of two hours it was alerted six minutes after the API
    came up."""
    stop, threshold = timedelta(hours=2), timedelta(minutes=65)
    now = datetime.now(UTC)
    agent = await _agent(
        fleet, status=status, offline_threshold_seconds=int(threshold.total_seconds()),
        connected_at=now - timedelta(hours=9),
        last_heartbeat=now - stop - timedelta(minutes=10),
        disconnected_at=now - stop - timedelta(minutes=10),
    )  # fmt: skip
    await _api_ran(
        fleet, (stop + timedelta(hours=1), stop + timedelta(minutes=10)),
        (timedelta(minutes=10), _NOW),
    )  # fmt: skip

    await agents_tasks.cleanup_stale_agents.run()

    assert fleet.queued == []

    # It did not come back within its threshold.
    up = threshold + timedelta(minutes=1)
    agent.last_heartbeat = agent.disconnected_at = now - stop - up
    await fleet.db.flush()
    await _api_ran(fleet, (stop + up + timedelta(hours=1), stop + up), (up, _NOW))
    await agents_tasks.cleanup_stale_agents.run()

    assert (agent.status, fleet.queued) == ("offline", [str(agent.id)])


async def test_a_clock_that_was_set_back_does_not_stop_the_alerts(fleet: SimpleNamespace) -> None:
    """E304: the time the API came up lay in the future, and until the clock reached it no
    agent was alerted."""
    gone = datetime.now(UTC) - timedelta(minutes=30)
    agent = await _agent(fleet, last_heartbeat=gone, disconnected_at=gone)
    await _api_ran(fleet, (timedelta(hours=-5), timedelta(hours=-6)), (timedelta(minutes=10), _NOW))

    await agents_tasks.cleanup_stale_agents.run()

    assert fleet.queued == [str(agent.id)]


async def test_an_alert_the_broker_refused_is_queued_by_the_next_sweep(
    fleet: SimpleNamespace,
) -> None:
    """E304."""
    agent = await _agent(fleet)
    fleet.broker_down = True
    await agents_tasks.cleanup_stale_agents.run()
    fleet.broker_down = False

    await agents_tasks.cleanup_stale_agents.run()

    assert fleet.queued == [str(agent.id)]


async def test_an_agent_that_just_reconnected_stays_online(fleet: SimpleNamespace) -> None:
    """E318: its last heartbeat is still the one from before the outage."""
    now = datetime.now(UTC)
    agent = await _agent(
        fleet,
        status="online",
        last_heartbeat=now - timedelta(hours=1),
        connected_at=now - timedelta(seconds=5),
        disconnected_at=now - timedelta(hours=1),
    )

    await agents_tasks.cleanup_stale_agents.run()

    assert agent.status == "online" and fleet.queued == []


async def test_a_scan_has_its_whole_limit_and_time_to_report(fleet: SimpleNamespace) -> None:
    """E1586: a scan may take 30 minutes, and at 30 minutes it was ended while it still ran."""
    now = datetime.now(UTC)
    agent = await _agent(fleet)
    rows = [
        AgentTask(
            agent_id=agent.id,
            task_type=kind,
            task_data={},
            status="running",
            started_at=now - timedelta(minutes=minutes),
        )
        for kind, minutes in (
            ("scan_network", 35),
            ("scan_network", 41),
            ("fingerprint_device", 29),
            ("fingerprint_device", 31),
        )
    ]
    fleet.db.add_all(rows)
    await fleet.db.flush()

    await agents_tasks.cleanup_stuck_tasks.run()

    for row in rows:
        await fleet.db.refresh(row)
    assert [row.status for row in rows] == ["running", "failed", "running", "failed"]
    assert [rows[n].error_message for n in (1, 3)] == [
        "Task timed out after 40 minutes",
        "Task timed out after 30 minutes",
    ]


async def test_a_task_nobody_fetched_for_a_day_fails(fleet: SimpleNamespace) -> None:
    """E319: refused with 409 because the agent was not connected, or lost with it."""
    now = datetime.now(UTC)
    agent = await _agent(fleet)

    async def _task(**kw: Any) -> AgentTask:
        row = AgentTask(agent_id=agent.id, task_type="scan_network", task_data={}, **kw)
        fleet.db.add(row)
        await fleet.db.flush()
        return row

    lost = await _task(status="pending", created_at=now - timedelta(days=2))
    waiting = await _task(status="pending", created_at=now - timedelta(hours=1))
    later = await _task(
        status="pending", created_at=now - timedelta(days=2), scheduled_at=now + timedelta(days=1)
    )
    running = await _task(status="running", started_at=now - timedelta(minutes=5))
    stuck = await _task(status="running", started_at=now - timedelta(hours=1))

    out = await agents_tasks.cleanup_stuck_tasks.run()

    for row in (lost, waiting, later, running, stuck):
        await fleet.db.refresh(row)
    assert (lost.status, lost.completed_at is not None) == ("failed", True)
    assert "within a day" in lost.error_message
    assert [r.status for r in (waiting, later, running, stuck)] == [
        "pending", "pending", "running", "failed",
    ]  # fmt: skip
    assert out["failed_tasks"] >= 2
