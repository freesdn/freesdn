# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
# ruff: noqa: F811 - the fixtures imported from the tests beside this one
"""A provider's hourly and daily limits hold for its retries too (E125).

A message the limit stopped was recorded as a failed delivery and queued for a retry, and
the retry asked nobody: minutes later every message over the limit went out, and none of
them was counted. A retry now counts as a send does, and one over the limit waits, unsent
and with no attempt used up, until the hour is over, or the day: then it is looked at every
hour, as a provider may be repaired or its limit raised meanwhile.

What waits has an order and an end: the most severe goes first, then the newest, and a
message the limit has held back for a day is given up, with the reason on it.

SQLite for the delivery rows (as in test_notification_retry_authority), a counting fake for
Valkey.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from app.core.channel_secrets import open_value
from app.models.notification import NotificationDelivery
from app.tasks import notification_retry as retry
from tests.services.test_alert_fire_retry_after_resolve import fire_retry  # noqa: F401
from tests.services.test_notification_providers import redis  # noqa: F401
from tests.services.test_notification_retry_authority import owned_retry  # noqa: F401


def _limit(retry_case, **limits: int) -> None:
    runtime = retry_case.runtime
    runtime.provider_record_id = uuid4()
    runtime.rate_limit_per_hour = limits.get("per_hour", 0)
    runtime.rate_limit_per_day = limits.get("per_day", 0)


def _waits_until(row) -> datetime:
    """When the sweep takes the delivery."""
    due = row["retry_due_at"]
    due = due if due.tzinfo else due.replace(tzinfo=UTC)
    return due + timedelta(seconds=retry.RETRY_SWEEP_GRACE_SECONDS)


@pytest.mark.parametrize("window", ["per_hour", "per_day"])
async def test_a_retry_over_the_limit_waits_for_the_window_to_open(owned_retry, redis, window):
    f = owned_retry
    _limit(f, **{window: 1})
    redis.counts = dict.fromkeys(_keys(f, window), 1)  # the one send is used up

    outcome = await retry._do_retry(**f.values)

    assert outcome["put_off"] is True and "rate limit reached" in outcome["error"]
    f.runtime.send.assert_not_awaited()
    f.enqueue.assert_not_called()
    row = f.row()
    assert row["attempt"] == 1 and not row["retry_dead_letter"]
    assert "rate limit reached" in row["error_message"]
    # The sweep can send it: the address is there, sealed.
    assert open_value(row["retry_payload"]["recipient"]) == f.values["recipient"]
    now = datetime.now(UTC)
    opens = now.replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
    if window == "per_day":
        opens = opens.replace(hour=0) + timedelta(days=0 if opens.day != now.day else 1)
    looked_at = min(opens, now + timedelta(hours=1))
    assert abs(_waits_until(row) - looked_at) < timedelta(seconds=30)


def _keys(f, window: str) -> list[str]:
    now = datetime.now(UTC)
    name, stamp = ("hour", "%Y%m%d%H") if window == "per_hour" else ("day", "%Y%m%d")
    return [f"notif:ratelimit:{f.runtime.provider_record_id}:{name}:{now.strftime(stamp)}"]


async def test_a_retry_is_counted_against_the_limit(owned_retry, redis):
    f = owned_retry
    _limit(f, per_hour=5)

    outcome = await retry._do_retry(**f.values)

    assert outcome["success"] is True
    f.runtime.send.assert_awaited_once()
    assert list(redis.counts.values()) == [1]


def _waiting(f, *, severity: str, minutes_old: float) -> str:
    """Another message that waited for the same hour to open, and is due now."""
    row, identity = f.row(), uuid4()
    row.update(
        id=identity,
        severity=severity,
        sent_at=datetime.now(UTC) - timedelta(minutes=minutes_old),
        retry_dead_letter=False,
    )
    f.connection.execute(NotificationDelivery.__table__.insert().values(**row))
    f.connection.commit()
    return str(identity)


async def test_the_most_severe_waiting_message_goes_first_then_the_newest(owned_retry, redis):
    """E125: every message a storm left waiting is due at the same moment, and a new
    critical alert waited for days behind hundreds of older ones."""
    f = owned_retry
    _limit(f, per_hour=1)
    redis.counts = dict.fromkeys(_keys(f, "per_hour"), 1)
    await retry._do_retry(**f.values)
    due = datetime.now(UTC) - timedelta(seconds=retry.RETRY_SWEEP_GRACE_SECONDS + 1)
    f.change(NotificationDelivery, f.delivery, retry_due_at=due, severity="info")
    old_warning = _waiting(f, severity="warning", minutes_old=300)
    new_warning = _waiting(f, severity="warning", minutes_old=5)
    critical = _waiting(f, severity="critical", minutes_old=60)

    assert await retry._sweep_due_retries() == {"queued": 4, "lost": 0}

    queued = [call.kwargs["kwargs"]["delivery_id"] for call in f.enqueue.call_args_list]
    assert queued == [critical, new_warning, old_warning, str(f.delivery)]


@pytest.mark.parametrize("room", [False, True], ids=["no-room", "room"])
async def test_a_message_the_limit_held_back_for_a_day_is_given_up(owned_retry, redis, room):
    """E125: with more messages than the limit lets through, the last of them waited, and
    were sent, days later. One with room at last is sent."""
    f = owned_retry
    _limit(f, per_hour=1)
    redis.counts = dict.fromkeys(_keys(f, "per_hour"), 1)
    assert (await retry._do_retry(**f.values))["put_off"] is True
    waiting = f.row()["retry_payload"]
    since = waiting[retry.LIMITED_SINCE] - retry.LIMIT_WAIT_MAX_SECONDS
    f.change(
        NotificationDelivery,
        f.delivery,
        retry_payload={**waiting, retry.LIMITED_SINCE: since},
    )
    if room:
        redis.counts.clear()

    outcome = await retry._do_retry(**f.values)

    row = f.row()
    if room:
        assert outcome["success"] is True and row["status"] == "sent"
        return
    assert outcome["dead_letter"] is True
    f.runtime.send.assert_not_awaited()
    assert row["retry_dead_letter"] and row["attempt"] == 1
    assert "over 24 hours" in row["error_message"] and "hourly" in row["error_message"]
    assert (row["retry_due_at"], row["retry_payload"]) == (None, None)


async def test_the_last_look_is_at_the_end_of_its_day(owned_retry, monkeypatch):
    """Put off to the end of a daily limit in its 24th hour, it waited nearly two days."""
    f = owned_retry

    async def _closed(*_args, **_kwargs):
        return "daily", datetime.now(UTC) + timedelta(hours=20)

    monkeypatch.setattr(retry.NotificationService, "_rate_limit_closed", _closed)
    assert (await retry._do_retry(**f.values))["put_off"] is True
    waiting = f.row()["retry_payload"]
    since = datetime.now(UTC) - timedelta(hours=23, minutes=30)
    payload = {**waiting, retry.LIMITED_SINCE: since.timestamp()}
    f.change(NotificationDelivery, f.delivery, retry_payload=payload)

    assert (await retry._do_retry(**f.values))["put_off"] is True

    row = f.row()
    assert abs(_waits_until(row) - (since + timedelta(hours=24))) < timedelta(seconds=1)
    assert row["attempt"] == 1 and row["retry_payload"][retry.LIMITED_SINCE] == since.timestamp()


async def test_the_time_an_alert_is_suppressed_is_not_time_the_limit_took(fire_retry):
    """A suppression can last longer than a day: the message has its day after it."""
    f = fire_retry
    f.store_alert("firing")
    async with retry.AsyncSessionLocal() as db:
        await db.execute(
            NotificationDelivery.__table__.update().values(
                retry_payload={"body": "x", "limited_since": 1.0}
            )
        )
        await db.execute(
            retry.Alert.__table__.update().values(
                suppressed=True, suppressed_until=datetime.now(UTC) + timedelta(hours=2)
            )
        )
        await db.commit()

    assert (await retry._do_retry(**f.values, alert_id=str(f.alert)))["put_off"] is True

    assert f.row()["retry_payload"] == {"body": "x"}


async def test_a_message_that_waited_is_sent_once_the_window_opens(owned_retry, redis):
    """However often it waits within a day, waiting never moves it to the dead letters."""
    f = owned_retry
    _limit(f, per_hour=1)
    redis.counts = dict.fromkeys(_keys(f, "per_hour"), 1)
    for _ in range(f.values["max_retries"] + 1):
        assert (await retry._do_retry(**f.values))["put_off"] is True

    redis.counts.clear()  # the next hour
    outcome = await retry._do_retry(**f.values)

    assert outcome["success"] is True
    f.runtime.send.assert_awaited_once()
    row = f.row()
    assert row["success"] and row["status"] == "sent" and row["attempt"] == 2
