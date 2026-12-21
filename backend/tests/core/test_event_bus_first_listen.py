"""A first bus subscription that failed (baseline review B23).

Valkey passed its health check and did not answer the subscription moments later: the
API stayed degraded, and not ready, until a restart. The listen is tried again in the
background until Valkey answers.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import pytest

from app import main
from app.core import events


class _Bus:
    """A bus whose first ``failures`` listens fail."""

    def __init__(self, failures: int) -> None:
        self.failures = failures
        self.calls = 0

    async def start_listening(self) -> None:
        self.calls += 1
        if self.calls <= self.failures:
            raise ConnectionError("Valkey did not answer")


@pytest.fixture
def quick_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(main, "_BUS_RETRY_SECONDS", 0.01)
    monkeypatch.setattr(main, "_BUS_RETRY_MAX_SECONDS", 0.02)
    monkeypatch.setattr(main.settings, "STRICT_STARTUP", False)
    monkeypatch.setitem(main.SUBSYSTEM_STATUS, "event_bus", "healthy")


@pytest.mark.parametrize("failures", [1, 3])
async def test_a_failed_first_listen_is_tried_again_until_it_listens(
    monkeypatch: pytest.MonkeyPatch, quick_retry: None, failures: int
) -> None:
    bus = _Bus(failures)
    monkeypatch.setattr(main, "event_bus", bus)
    app = SimpleNamespace(state=SimpleNamespace())

    await main._start_bus_listening(app)
    assert main.SUBSYSTEM_STATUS["event_bus"] == "degraded"

    await asyncio.wait_for(app.state._bus_listen_retry, 2)
    assert bus.calls == failures + 1
    assert main.SUBSYSTEM_STATUS["event_bus"] == "healthy"


async def test_a_strict_startup_stops_and_tries_nothing_again(
    monkeypatch: pytest.MonkeyPatch, quick_retry: None
) -> None:
    monkeypatch.setattr(main.settings, "STRICT_STARTUP", True)
    monkeypatch.setattr(main, "event_bus", _Bus(1))
    app = SimpleNamespace(state=SimpleNamespace())

    with pytest.raises(RuntimeError, match="event_bus"):
        await main._start_bus_listening(app)
    assert not hasattr(app.state, "_bus_listen_retry")


async def test_a_listen_that_works_at_once_schedules_nothing(
    monkeypatch: pytest.MonkeyPatch, quick_retry: None
) -> None:
    monkeypatch.setattr(main, "event_bus", _Bus(0))
    app = SimpleNamespace(state=SimpleNamespace())

    await main._start_bus_listening(app)
    assert main.SUBSYSTEM_STATUS["event_bus"] == "healthy"
    assert not hasattr(app.state, "_bus_listen_retry")


async def test_a_failed_subscription_closes_its_pubsub_and_a_later_one_listens(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    made: list[Any] = []

    class _PubSub:
        def __init__(self, fails: bool) -> None:
            self.fails = fails
            self.closed = False

        async def psubscribe(self, pattern: str) -> None:
            if self.fails:
                raise ConnectionError("Valkey did not answer")

        async def punsubscribe(self) -> None:
            return None

        async def get_message(self, ignore_subscribe_messages: bool, timeout: float) -> Any:
            await asyncio.sleep(timeout)
            return None

        async def aclose(self) -> None:
            self.closed = True

    class _Client:
        def pubsub(self) -> _PubSub:
            made.append(_PubSub(fails=not made))
            return made[-1]

        async def aclose(self) -> None:
            return None

    monkeypatch.setattr("app.core.redis_client.get_async_redis", lambda **_: _Client())
    bus = events.EventBus()
    bus._redis_url = "redis://test"
    await bus.connect(listen=False)

    with pytest.raises(ConnectionError):
        await bus.start_listening()
    assert made[0].closed and bus._pubsub is None and not bus._running

    await bus.start_listening()
    assert bus._running and bus._pubsub is made[1]
    await bus.stop_listening(drain=0.1)
    await bus.disconnect()
