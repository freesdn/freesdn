# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Since when the API has been up, for a task that asks why an agent is not connected.

Agents reach FreeSDN through the API. While it is down (an upgrade, a restart, a crash)
none can connect, and afterwards each comes back at its own next retry, minutes apart.
Counted as the agents' own absence, that was an offline alert for every one of them.

Every API process renews one record in Valkey, so a worker that gunicorn replaces (it
does after some thousand requests) or one replica of several does not start the time
again. Only a gap with no process at all does, and the record says when it began: what an
agent missed during it is not the agent's absence either.
"""

import asyncio
import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

logger = logging.getLogger(__name__)

API_UPTIME_KEY = "api:uptime"

#: How long after the API came up an agent may still be on its way back. It tries again
#: 5, 10, 20 ... seconds after the last try, at most 300 s (its ``reconnect_max_delay``;
#: one that is set to wait longer, up to an hour, needs a longer offline threshold too).
AGENT_RETURN_TIME = timedelta(seconds=360)

_RENEW_SECONDS = 5
#: Shorter than an agent's shortest offline threshold (60 s): a restart that this does
#: not see is over before any agent counts as missing.
_LAPSE = timedelta(seconds=20)


@dataclass(frozen=True)
class ApiUptime:
    """The API's present uptime: when it began, its last sign of life, and when the one
    before it ended (None when that is not known)."""

    since: datetime
    seen: datetime
    stopped: datetime | None = None

    @property
    def downtime(self) -> timedelta:
        """How long the API was away before it came up."""
        return max(self.since - self.stopped, timedelta(0)) if self.stopped else timedelta(0)

    def downtime_after(self, moment: datetime) -> timedelta:
        """How much of that lies after ``moment``."""
        return min(self.downtime, max(self.since - moment, timedelta(0)))


def _parse(raw: Any, now: datetime) -> ApiUptime | None:
    """The record, None when there is none. A clock that was set back left its times in the
    future: they are now."""
    if not raw:
        return None
    try:
        data = json.loads(raw)
        since, seen = (min(datetime.fromisoformat(data[k]), now) for k in ("since", "seen"))
        stopped = data.get("stopped")
        return ApiUptime(since, seen, datetime.fromisoformat(stopped) if stopped else None)
    except (ValueError, TypeError, KeyError):
        return None


def _renewed(last: ApiUptime | None, now: datetime) -> ApiUptime:
    if last is None:
        return ApiUptime(now, now)
    if now - last.seen <= _LAPSE:
        return ApiUptime(last.since, now, last.stopped)
    # Up again. A stop that was followed by too short an uptime for the agents to return
    # still goes on for them.
    goes_on = last.stopped is not None and last.seen - last.since < AGENT_RETURN_TIME
    return ApiUptime(now, now, last.stopped if goes_on else last.seen)


async def renew_api_up_since(redis: Any) -> None:
    """One sign of life of this API process."""
    now = datetime.now(UTC)
    up = _renewed(_parse(await redis.get(API_UPTIME_KEY), now), now)
    record = {
        "since": up.since.isoformat(),
        "seen": up.seen.isoformat(),
        "stopped": up.stopped.isoformat() if up.stopped else None,
    }
    await redis.set(API_UPTIME_KEY, json.dumps(record))


async def keep_api_up_since() -> None:
    """Renew it until cancelled. Without Valkey nothing is recorded, and nothing asks."""
    from app.core.redis_client import get_async_redis

    redis = get_async_redis()
    try:
        while True:
            try:
                await renew_api_up_since(redis)
            except Exception:  # noqa: BLE001 - the next turn tries again
                logger.debug("Could not renew the API's sign of life", exc_info=True)
            await asyncio.sleep(_RENEW_SECONDS)
    finally:
        await redis.aclose()


def read_api_uptime(redis: Any) -> ApiUptime | None:
    """The uptime of the API processes; None while none is up."""
    now = datetime.now(UTC)
    up = _parse(redis.get(API_UPTIME_KEY), now)
    return up if up is not None and now - up.seen <= _LAPSE else None
