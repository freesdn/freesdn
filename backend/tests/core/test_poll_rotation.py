"""The least-recently-visited order the device sweeps share (baseline B36, B37)."""

from __future__ import annotations

import asyncio
from typing import Any

from app.core import poll_rotation
from app.core.poll_rotation import PollRotation


class _Valkey:
    """A sorted set in memory, with the calls PollRotation makes."""

    def __init__(self, store: dict[str, dict[str, float]], fail: bool = False) -> None:
        self.store, self.fail, self.closed = store, fail, 0

    async def zmscore(self, key: str, members: list[str]) -> list[float | None]:
        if self.fail:
            raise ConnectionError("no valkey")
        scores = self.store.get(key, {})
        return [scores.get(m) for m in members]

    async def zadd(self, key: str, mapping: dict[str, float]) -> None:
        if self.fail:
            raise ConnectionError("no valkey")
        self.store.setdefault(key, {}).update(mapping)

    async def zremrangebyscore(self, key: str, low: Any, high: float) -> None:
        scores = self.store.get(key, {})
        for member in [m for m, s in scores.items() if s <= high]:
            del scores[member]

    async def expire(self, key: str, seconds: int) -> None:
        return None

    async def aclose(self) -> None:
        self.closed += 1


def _rotation(store: dict[str, dict[str, float]], fail: bool = False) -> PollRotation:
    return PollRotation("t", client=lambda: _Valkey(store, fail))


async def test_never_visited_first_in_their_order_then_the_least_recent() -> None:
    store = {"freesdn:poll-rotation:t": {"a": 30.0, "b": 10.0, "d": 20.0}}

    ordered = await _rotation(store).order(["a", "b", "c", "d", "e"])

    assert ordered == ["c", "e", "b", "d", "a"]


async def test_a_visit_moves_a_target_to_the_back() -> None:
    store: dict[str, dict[str, float]] = {}
    rotation = _rotation(store)

    await rotation.visited(["a", "b"], at=100.0)
    await rotation.visited(["a"], at=200.0)

    assert await rotation.order(["a", "b", "c"]) == ["c", "b", "a"]


async def test_old_visits_are_forgotten() -> None:
    store: dict[str, dict[str, float]] = {}
    rotation = _rotation(store)
    now = 10 * poll_rotation.KEEP_SECONDS

    await rotation.visited(["gone"], at=now - poll_rotation.KEEP_SECONDS - 1)
    await rotation.visited(["here"], at=now)

    assert set(store["freesdn:poll-rotation:t"]) == {"here"}


async def test_valkey_not_answering_keeps_the_given_order_and_records_nothing() -> None:
    store: dict[str, dict[str, float]] = {}
    rotation = _rotation(store, fail=True)

    assert await rotation.order(["b", "a"]) == ["b", "a"]
    await rotation.visited(["a"])
    assert store == {}


async def test_a_stalled_valkey_is_given_up(monkeypatch) -> None:
    class _Stalled(_Valkey):
        async def zmscore(self, key: str, members: list[str]) -> list[float | None]:
            await asyncio.sleep(10)
            return []

    monkeypatch.setattr(poll_rotation, "VALKEY_SECONDS", 0.05)
    rotation = PollRotation("t", client=lambda: _Stalled({}))

    assert await rotation.order(["b", "a"]) == ["b", "a"]
