"""A stop's drain and the dispatch under way (High).

A stop gave the listener 1.5 s to dispatch what it had received, then cancelled it. A
plugin's event this worker had claimed, still being handled, was then handled by no
worker: the others had seen the claim and left the event to this one. The stop may not
wait longer (the application bounds it at 2 s, and automation's stop starts after it),
so the dispatch under way is left to finish on its own.
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from app.core import events


def _bus_receiving(monkeypatch: Any, sent: list[events.Event]) -> events.EventBus:
    """A bus whose Valkey delivers ``sent`` and then waits, as an idle channel does."""
    queue = [{"type": "pmessage", "data": json.dumps(event.to_dict())} for event in sent]

    class _PubSub:
        async def psubscribe(self, pattern: str) -> None:
            return None

        async def punsubscribe(self) -> None:
            return None

        async def get_message(self, ignore_subscribe_messages: bool, timeout: float) -> Any:
            if queue:
                return queue.pop(0)
            await asyncio.sleep(timeout)
            return None

        async def aclose(self) -> None:
            return None

    class _Client:
        def pubsub(self) -> _PubSub:
            return _PubSub()

        async def aclose(self) -> None:
            return None

    monkeypatch.setattr("app.core.redis_client.get_async_redis", lambda **_: _Client())
    bus = events.EventBus()
    bus._redis_url = "redis://test"
    return bus


async def test_a_dispatch_under_way_outlives_the_drain_and_nothing_after_it_is_read(
    monkeypatch: Any,
) -> None:
    """The handler of the first event outlasts the drain: on the old code it was
    cancelled there. It finishes now, the stop returning on time all the same, and the
    second event, received but not yet read, is left to the other workers (this one
    claimed nothing of it)."""
    first = events.Event(event_type="plugin.thing", payload={"n": 1})
    second = events.Event(event_type="plugin.thing", payload={"n": 2})
    bus = _bus_receiving(monkeypatch, [first, second])
    started = asyncio.Event()
    handled: list[str] = []

    async def handler(event: events.Event) -> None:
        if event.id == first.id:
            started.set()
            await asyncio.sleep(0.4)
        handled.append(event.id)

    bus.subscribe("*", handler)
    await bus.connect(listen=False)
    await bus.start_listening()
    listener = bus._listener_task
    assert listener is not None
    await asyncio.wait_for(started.wait(), 2)

    began = time.monotonic()
    await bus.stop_listening(drain=0.1)
    assert time.monotonic() - began < 0.3
    await asyncio.wait({listener}, timeout=2)

    assert handled == [first.id]
    assert listener.done() and not listener.cancelled()
    await bus.disconnect()


async def test_an_idle_listener_is_still_cancelled_at_the_drain(monkeypatch: Any) -> None:
    """With nothing being dispatched the stop ends its listener at the drain."""
    bus = _bus_receiving(monkeypatch, [])
    bus.subscribe("*", lambda _event: asyncio.sleep(0))
    await bus.connect(listen=False)
    await bus.start_listening()
    listener = bus._listener_task
    assert listener is not None
    await asyncio.sleep(0.05)

    began = time.monotonic()
    await bus.stop_listening(drain=0.1)

    assert time.monotonic() - began < 1.0
    assert listener.done() and bus._listener_task is None
    await bus.disconnect()


async def test_a_dispatch_left_to_finish_is_cut_by_the_disconnect(monkeypatch: Any) -> None:
    """The stop returns at its drain however long the dispatch runs; the disconnect at
    the end of the teardown cancels what is left."""
    sent = events.Event(event_type="plugin.thing", payload={})
    bus = _bus_receiving(monkeypatch, [sent])
    started = asyncio.Event()

    async def handler(_event: events.Event) -> None:
        started.set()
        await asyncio.sleep(3600)

    bus.subscribe("*", handler)
    await bus.connect(listen=False)
    await bus.start_listening()
    listener = bus._listener_task
    assert listener is not None
    await asyncio.wait_for(started.wait(), 2)

    began = time.monotonic()
    await bus.stop_listening(drain=0.1)
    assert time.monotonic() - began < 0.5
    assert not listener.done()

    await bus.disconnect()
    assert listener.done()
