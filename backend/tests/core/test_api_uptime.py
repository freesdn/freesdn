# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Since when the API is up (E304): the agent sweep counts no agent's absence from before.

gunicorn replaces a worker after some thousand requests, and a deployment may run several
api containers: neither is a restart of the API. Only a time with no process at all is.
What the sweep makes of it: tests/tasks/test_agent_tasks_and_offline_sweep.py.
"""

from __future__ import annotations

import asyncio
import inspect
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest

from app.core import api_uptime, redis_client


class _Valkey:
    """The one record."""

    def __init__(self) -> None:
        self.value: str | bytes | None = None
        self.written = 0
        self.closed = False
        self.fails = False

    async def get(self, _key: str) -> str | bytes | None:
        if self.fails:
            raise ConnectionError("valkey is restarting")
        return self.value

    async def set(self, _key: str, value: str) -> bool:
        self.value = value
        self.written += 1
        return True

    async def aclose(self) -> None:
        self.closed = True


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    c = SimpleNamespace(at=datetime(2026, 12, 1, 12, tzinfo=UTC))
    fake = SimpleNamespace(now=lambda _tz: c.at, fromisoformat=datetime.fromisoformat)
    monkeypatch.setattr(api_uptime, "datetime", fake)
    return c


def _read(valkey: _Valkey) -> api_uptime.ApiUptime | None:
    return api_uptime.read_api_uptime(SimpleNamespace(get=lambda _key: valkey.value))


async def _run(valkey: _Valkey, clock: SimpleNamespace, seconds: int) -> None:
    """The API's processes for this long."""
    for _ in range(0, seconds, 5):
        await api_uptime.renew_api_up_since(valkey)
        clock.at += timedelta(seconds=5)


async def test_a_replaced_worker_does_not_start_the_time_again(clock) -> None:
    valkey, start = _Valkey(), clock.at
    await _run(valkey, clock, 600)
    clock.at += timedelta(seconds=10)  # the new worker starts
    await _run(valkey, clock, 600)

    up = _read(valkey)

    assert up is not None
    assert (up.since, up.downtime) == (start, timedelta(0))


async def test_a_time_without_any_process_is_a_stop(clock) -> None:
    valkey = _Valkey()
    await _run(valkey, clock, 600)
    clock.at += timedelta(hours=3)
    assert _read(valkey) is None  # down

    start = clock.at
    await _run(valkey, clock, 5)

    up = _read(valkey)
    assert up is not None and up.since == start
    assert timedelta(hours=3) <= up.downtime <= timedelta(hours=3, seconds=10)


async def test_a_stop_goes_on_until_the_agents_had_time_to_return(clock) -> None:
    """An upgrade that starts the API twice is one stop, not a short one at the end."""
    valkey = _Valkey()
    await _run(valkey, clock, 600)
    clock.at += timedelta(hours=3)
    await _run(valkey, clock, 60)
    clock.at += timedelta(seconds=60)
    await _run(valkey, clock, 600)
    up = _read(valkey)
    assert up is not None and up.downtime > timedelta(hours=3)

    clock.at += timedelta(seconds=60)
    await _run(valkey, clock, 600)
    up = _read(valkey)
    assert up is not None and up.downtime < timedelta(minutes=2)


async def test_a_clock_that_was_set_back_leaves_no_time_in_the_future(clock) -> None:
    valkey = _Valkey()
    await _run(valkey, clock, 600)
    clock.at -= timedelta(hours=1)
    set_back = clock.at
    assert _read(valkey) is not None

    await _run(valkey, clock, 600)

    up = _read(valkey)
    assert up is not None and up.since == set_back


@pytest.mark.parametrize("value", [None, "", "2026-12-01T12:00:00+00:00", "[]", "{}", b"\xff"])
async def test_a_record_that_cannot_be_read_is_written_anew(clock, value: Any) -> None:
    valkey = _Valkey()
    valkey.value = value
    assert _read(valkey) is None

    await _run(valkey, clock, 5)

    assert _read(valkey) is not None


async def test_it_is_renewed_until_the_api_stops(monkeypatch: pytest.MonkeyPatch) -> None:
    """Also after Valkey was away for a moment."""
    valkey = _Valkey()
    valkey.fails = True
    monkeypatch.setattr(redis_client, "get_async_redis", lambda *_a, **_k: valkey)
    monkeypatch.setattr(api_uptime, "_RENEW_SECONDS", 0.01)
    task = asyncio.create_task(api_uptime.keep_api_up_since())
    await asyncio.sleep(0.05)
    assert valkey.value is None and not task.done()

    valkey.fails = False
    for _ in range(200):
        if valkey.written >= 2:
            break
        await asyncio.sleep(0.01)
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)

    assert valkey.written >= 2
    assert valkey.closed


def test_the_api_keeps_it_while_it_serves() -> None:
    """Started last before the first request, and ended before the rest of the stop."""
    from app import main

    source: Any = inspect.getsource(main.lifespan)
    start = source.index("create_task(keep_api_up_since())")
    serving = source.index("\n    yield\n")
    stop = source.index("up_since_task.cancel()")
    assert start < serving < stop < source.index("await listening_stopped")
