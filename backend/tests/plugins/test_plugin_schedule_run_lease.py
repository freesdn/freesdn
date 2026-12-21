# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A schedule runs one copy at a time across workers (baseline review B41).

The no-overlap rule ("a slow run is not stacked on top of itself") held only in
the process that ran it: the slot claim's key changes at each boundary, so a run
still going when the next slot began could be joined by a second copy on another
worker. A run now holds a renewable per-schedule lease in Valkey.
"""

from __future__ import annotations

import asyncio
import contextlib
from types import SimpleNamespace
from uuid import UUID

import pytest

from app.plugins import scheduler as module
from app.plugins.scheduler import PluginScheduler, _Key
from app.plugins.schema import PluginSchedule

ORG = UUID("22222222-2222-2222-2222-222222222222")
KEY = _Key("serial-probe", ORG, "probe")
SCHEDULE = PluginSchedule(name="probe", method="scan", interval_seconds=900)
LEASE = f"plugin:sched:run:{KEY.redis_suffix()}"


class SharedValkey:
    """One Valkey shared by every worker: SET NX and the lease scripts."""

    def __init__(self) -> None:
        self.values: dict[str, str] = {}
        self.renewals = 0

    async def set(self, key, value, *, nx=False, **_kw):
        if nx and key in self.values:
            return None
        self.values[key] = value
        return True

    async def get(self, key):
        return self.values.get(key)

    async def eval(self, script, _numkeys, key, token, *_args):
        held = self.values.get(key)
        if script == module._LEASE_RENEW_LUA:
            self.renewals += 1
            if held is None:
                self.values[key] = token
                return 1
            return 1 if held == token else 0
        if script == module._LEASE_RELEASE_LUA:
            if held == token:
                del self.values[key]
                return 1
            return 0
        raise AssertionError("unexpected script")


class _NoRow:
    async def execute(self, *_a, **_kw):
        return SimpleNamespace(first=lambda: None)


@pytest.fixture(autouse=True)
def enabled_schedule(monkeypatch):
    """Each run's own session finds no operator row: the schedule is on."""
    from app.plugins import sdk

    @contextlib.asynccontextmanager
    async def scope():
        token = sdk._plugin_session.set(_NoRow())
        try:
            yield None
        finally:
            sdk._plugin_session.reset(token)

    monkeypatch.setattr(sdk, "plugin_session_scope", scope)


@pytest.fixture(autouse=True)
def preserve_health_status():
    from app.core.startup import SUBSYSTEM_STATUS

    before = dict(SUBSYSTEM_STATUS)
    yield
    SUBSYSTEM_STATUS.clear()
    SUBSYSTEM_STATUS.update(before)


class Runtime:
    """A plugin whose scheduled scan blocks until released."""

    def __init__(self) -> None:
        self._plugin_manifest_data = SimpleNamespace(schedules=[SCHEDULE])
        self.release = asyncio.Event()
        self.started = 0
        self.running = 0
        self.most_at_once = 0
        self.cancelled = 0

    async def scan(self) -> None:
        self.started += 1
        self.running += 1
        self.most_at_once = max(self.most_at_once, self.running)
        try:
            await self.release.wait()
        except asyncio.CancelledError:
            self.cancelled += 1
            raise
        finally:
            self.running -= 1


async def _until(predicate, seconds: float = 2.0) -> None:
    for _ in range(int(seconds / 0.01)):
        if predicate():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("condition not reached")


def _slot_start(k: int) -> float:
    return k * SCHEDULE.interval_seconds - PluginScheduler._offset(KEY, SCHEDULE.interval_seconds)


async def test_a_run_past_the_slot_boundary_is_not_joined_by_another_worker(monkeypatch):
    from app.plugins.loader import plugin_loader

    shared = SharedValkey()
    runtime = Runtime()
    clock = [_slot_start(2_000_000) + 5]
    monkeypatch.setattr(module.time, "time", lambda: clock[0])
    monkeypatch.setattr(plugin_loader, "get_active", lambda: {(KEY.plugin_id, ORG): runtime})
    first, second = PluginScheduler(), PluginScheduler()
    first._redis = second._redis = shared

    await first._tick()
    await _until(lambda: runtime.started == 1)

    # The next slot begins while the first run still holds the schedule.
    clock[0] = _slot_start(2_000_001) + 5
    await second._tick()
    await first._tick()
    await asyncio.sleep(0.05)
    assert runtime.started == 1, "a second copy started while the first was running"
    assert not second._inflight

    runtime.release.set()
    await asyncio.gather(*list(first._inflight))
    assert LEASE not in shared.values, "the lease outlived its run"
    assert first.stats(KEY.plugin_id, ORG)["probe"]["last"]["status"] == "ok"

    # The skipped slot is not queued; the slot after it runs on either worker.
    clock[0] = _slot_start(2_000_002) + 5
    await second._tick()
    await asyncio.gather(*list(second._inflight))
    assert runtime.started == 2
    assert runtime.most_at_once == 1


async def test_a_run_whose_lease_another_run_holds_is_stopped(monkeypatch):
    monkeypatch.setattr(module, "RUN_LEASE_RENEW_SECONDS", 0.01)
    shared = SharedValkey()
    runtime = Runtime()
    scheduler = PluginScheduler()
    scheduler._redis = shared
    lease = await scheduler._take_lease(KEY)
    assert lease is not None

    run = asyncio.create_task(scheduler._run(runtime, KEY, SCHEDULE, lease=lease))
    await _until(lambda: runtime.started == 1)
    shared.values[LEASE] = "someone-else"
    await asyncio.wait_for(run, 2)

    assert runtime.cancelled == 1
    last = scheduler.stats(KEY.plugin_id, ORG)["probe"]["last"]
    assert last["status"] == "lease_lost"
    assert shared.values[LEASE] == "someone-else", "a run released a lease it did not hold"


async def test_a_lease_valkey_cannot_confirm_stops_the_run_before_it_lapses(monkeypatch):
    monkeypatch.setattr(module, "RUN_LEASE_RENEW_SECONDS", 0.01)
    monkeypatch.setattr(module, "RUN_LEASE_SECONDS", 0.05)

    class Unconfirmed(SharedValkey):
        async def eval(self, script, *args):
            if script == module._LEASE_RENEW_LUA:
                raise ConnectionError("synthetic outage")
            return await super().eval(script, *args)

    shared = Unconfirmed()
    runtime = Runtime()
    scheduler = PluginScheduler()
    scheduler._redis = shared
    lease = await scheduler._take_lease(KEY)

    await asyncio.wait_for(scheduler._run(runtime, KEY, SCHEDULE, lease=lease), 2)

    assert runtime.cancelled == 1
    assert scheduler.stats(KEY.plugin_id, ORG)["probe"]["last"]["status"] == "lease_lost"


async def test_a_long_run_keeps_its_lease_and_one_lost_reply_does_not_stop_it(monkeypatch):
    monkeypatch.setattr(module, "RUN_LEASE_RENEW_SECONDS", 0.01)
    monkeypatch.setattr(module, "RUN_LEASE_SECONDS", 0.05)

    class OneLostReply(SharedValkey):
        lost = False

        async def eval(self, script, *args):
            if script == module._LEASE_RENEW_LUA and not self.lost:
                self.lost = True
                raise ConnectionError("synthetic lost reply")
            return await super().eval(script, *args)

    shared = OneLostReply()
    runtime = Runtime()
    scheduler = PluginScheduler()
    scheduler._redis = shared
    lease = await scheduler._take_lease(KEY)
    run = asyncio.create_task(scheduler._run(runtime, KEY, SCHEDULE, lease=lease))
    await _until(lambda: shared.renewals >= 5)
    # A Valkey restart loses the key: the run takes it again, nobody else had.
    del shared.values[LEASE]
    await _until(lambda: shared.values.get(LEASE) == lease)
    runtime.release.set()
    await asyncio.wait_for(run, 2)

    assert runtime.cancelled == 0
    assert scheduler.stats(KEY.plugin_id, ORG)["probe"]["last"]["status"] == "ok"
    assert LEASE not in shared.values


@pytest.mark.parametrize("reply", ["OK", 1, {}])
async def test_an_uncertain_lease_reply_runs_nothing_and_pauses(reply):
    class Malformed(SharedValkey):
        async def set(self, key, value, **kw):
            if key == LEASE:
                return reply
            return await super().set(key, value, **kw)

    scheduler = PluginScheduler()
    scheduler._redis = Malformed()
    assert await scheduler._take_lease(KEY) is None
    assert scheduler._blocked[KEY.tuple()]["reason"] == "coordination_unavailable"


async def test_a_lease_write_that_fails_runs_nothing_and_pauses():
    class Failing(SharedValkey):
        async def set(self, *args, **kwargs):
            raise ConnectionError("synthetic coordination failure")

    scheduler = PluginScheduler()
    scheduler._redis = Failing()
    assert await scheduler._take_lease(KEY) is None
    assert scheduler._blocked[KEY.tuple()]["reason"] == "coordination_unavailable"


def test_the_overlap_rule_is_written_down():
    assert "NEVER TWICE AT ONCE" in (module.__doc__ or "")
