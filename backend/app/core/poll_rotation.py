# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Least recently visited first, across runs and workers.

A sweep that cannot visit every target in one run, or whose targets answer at very
different speeds, must not start every run with the same targets: in a fixed order
(by name, recorders before cameras) the ones at the end were reached late or not at
all, run after run (baseline review B36, B37). The time each target was last visited
lives in a Valkey sorted set that every worker shares. A sweep visits the targets it
never visited first, then the longest unvisited, and records what it visited. When
Valkey does not answer, the sweep keeps its own order for that run.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable, Iterable, Sequence
from typing import Any

logger = logging.getLogger(__name__)

#: A visit older than this is forgotten, so a removed target leaves the set.
KEEP_SECONDS = 7 * 24 * 3600
#: The longest a sweep waits for Valkey before it keeps its own order.
VALKEY_SECONDS = 3.0


def _default_client() -> Any:
    from app.core.redis_client import get_async_redis

    return get_async_redis()


class PollRotation:
    """The visit order of one sweep's targets, by when each was last visited."""

    def __init__(self, name: str, *, client: Callable[[], Any] = _default_client) -> None:
        self.key = f"freesdn:poll-rotation:{name}"
        self._client = client

    async def order[T](self, targets: Sequence[T], key: Callable[[T], str] = str) -> list[T]:
        """``targets`` with the never visited first (in their given order), then the
        least recently visited. Valkey not answering leaves the given order."""
        if not targets:
            return []
        try:
            scores = await asyncio.wait_for(self._scores([key(t) for t in targets]), VALKEY_SECONDS)
        except Exception as exc:
            logger.warning(
                "Visit order %s not read (%s); this run keeps its own order",
                self.key,
                type(exc).__name__,
            )
            return list(targets)
        ranked = sorted(
            range(len(targets)),
            key=lambda i: (scores[i] is not None, scores[i] or 0.0, i),
        )
        return [targets[i] for i in ranked]

    async def visited[T](
        self, targets: Iterable[T], key: Callable[[T], str] = str, *, at: float | None = None
    ) -> None:
        """Record ``targets`` as visited ``at`` (now). A failure is logged: the next
        run then visits them a little early, nothing worse."""
        now = time.time() if at is None else at
        members = {key(t): now for t in targets}
        if not members:
            return
        try:
            await asyncio.wait_for(self._record(members, now), VALKEY_SECONDS)
        except Exception as exc:
            logger.warning("Visits for %s not recorded (%s)", self.key, type(exc).__name__)

    async def _scores(self, members: list[str]) -> list[float | None]:
        client = self._client()
        try:
            raw = await client.zmscore(self.key, members)
        finally:
            await client.aclose()
        return [None if score is None else float(score) for score in raw]

    async def _record(self, members: dict[str, float], now: float) -> None:
        client = self._client()
        try:
            await client.zadd(self.key, members)
            await client.zremrangebyscore(self.key, "-inf", now - KEEP_SECONDS)
            await client.expire(self.key, KEEP_SECONDS)
        finally:
            await client.aclose()
