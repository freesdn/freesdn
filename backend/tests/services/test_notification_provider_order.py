# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
# ruff: noqa: F811 - the fixture imported from the tests beside this one
"""A channel's first provider sends; the others send only when it could not (E547).

Discord, ntfy, Gotify and the generic webhook share one channel, all mail services
another. One provider per channel was loaded, so with the default down nothing went out
although another was set up; sent through all of them, everybody got two mails.

Real PostgreSQL, the real providers and the real retry task; what would go out is recorded
instead. The rows are committed, as a retry reads them in its own session.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import delete, select, update

from app.api.v1.endpoints import notifications as endpoint
from app.core.fabric.builtin_ops import _notify_handler
from app.core.fabric.execution import OperationContext
from app.db.session import CelerySessionLocal
from app.models.core import Organization
from app.models.notification import NotificationDelivery, NotificationProviderRecord
from app.services import notification as nt
from app.services.automation import ActionType, AutomationEngine
from app.services.notification import NotificationChannel, NotificationService, WebhookProvider
from app.services.notification_helpers import dispatch_notifications
from app.tasks import notification_retry as retry
from tests.services.test_notification_providers import (  # noqa: F401
    _Response,
    captured,
    redis,
)

HOOK = "https://hooks.example.test/in"
NTFY = "https://ntfy.example.test"
GOTIFY = "https://gotify.example.test"
POSTMARK = "https://api.postmarkapp.com/email"
RESEND = "https://api.resend.com/emails"
WEBHOOK = {"webhook": {"enabled": True}}


class _Killed(BaseException):
    """The worker is gone: nothing after this line runs in it."""


def _provider(org: Any, name: str, day: int, **fields: Any) -> NotificationProviderRecord:
    kinds: dict[str, tuple[str, str, dict[str, Any]]] = {
        "hook": ("webhook", "generic_webhook", {"url": HOOK}),
        "ntfy": ("webhook", "ntfy", {"server": NTFY, "topic": "noc"}),
        "gotify": ("webhook", "gotify", {"server": GOTIFY, "token": "t"}),
        "postmark": ("email", "postmark", {"server_token": "t", "from_email": "a@example.com"}),
        "resend": ("email", "resend", {"api_key": "t", "from_email": "a@example.com"}),
    }
    channel, kind, config = kinds[name]
    return NotificationProviderRecord(
        id=uuid4(),
        organization_id=org,
        name=name,
        channel=channel,
        provider_type=kind,
        config=config,
        created_at=datetime(2026, 1, day, tzinfo=UTC),
        **fields,
    )


@pytest_asyncio.fixture
async def lab(monkeypatch, redis):
    """An organization whose webhook channel has a generic webhook (its default, and the
    newest), an ntfy server and a Gotify server (the oldest).

    ``posted``: the servers a message was posted to, and ``bodies`` what; ``answers``: what
    one answers instead of 200 (a status, or an exception); ``queued``: the retries handed
    to the broker, and ``waits`` in how many seconds each."""
    org, other = uuid4(), uuid4()
    records = {
        "hook": _provider(org, "hook", 9, is_default=True),
        "ntfy": _provider(org, "ntfy", 5),
        "gotify": _provider(org, "gotify", 1),
    }
    async with CelerySessionLocal() as db:
        for identity in (org, other):
            db.add(Organization(id=identity, name="Order", slug="ord-" + identity.hex))
        await db.flush()
        db.add_all(records.values())
        await db.commit()
    case = SimpleNamespace(
        org=org,
        other=other,
        ids={name: record.id for name, record in records.items()},
        posted=[],
        bodies=[],
        answers={},
        queued=[],
        waits=[],
    )

    async def _request(_method: str, url: str, **kwargs: Any) -> httpx.Response:
        server = GOTIFY if url.startswith(GOTIFY) else url
        case.posted.append(server)
        case.bodies.append(json.loads(kwargs.get("content") or "{}"))
        answer = case.answers.get(server, 200)
        if isinstance(answer, BaseException):
            raise answer
        return httpx.Response(answer, json={}, request=httpx.Request("POST", url))

    monkeypatch.setattr(nt, "safe_http_request", _request)

    def _queue(*_args: Any, **options: Any) -> None:
        case.queued.append(options.get("kwargs") or {})
        case.waits.append(options.get("countdown"))

    monkeypatch.setattr(retry.retry_notification_delivery, "apply_async", _queue)
    yield case
    async with CelerySessionLocal() as db:
        await db.execute(
            delete(NotificationDelivery).where(NotificationDelivery.organization_id == org)
        )
        for identity in (org, other):
            await db.execute(
                delete(NotificationProviderRecord).where(
                    NotificationProviderRecord.organization_id == identity
                )
            )
            await db.execute(delete(Organization).where(Organization.id == identity))
        await db.commit()


async def _change(case: SimpleNamespace, name: str, **values: Any) -> None:
    async with CelerySessionLocal() as db:
        await db.execute(
            update(NotificationProviderRecord)
            .where(NotificationProviderRecord.id == case.ids[name])
            .values(**values)
        )
        await db.commit()


async def _dispatch(case: SimpleNamespace, channels: Any = None, **kwargs: Any) -> list[str]:
    outcomes: dict[str, str] = {}
    async with CelerySessionLocal() as db:
        await dispatch_notifications(
            db,
            channels or WEBHOOK,
            "Disk full",
            "nas-1",
            organization_id=case.org,
            outcomes=outcomes,
            **kwargs,
        )
        await db.commit()
    return list(outcomes.values())


async def _rows(case: SimpleNamespace) -> dict[str, list[NotificationDelivery]]:
    """The delivery history by provider type."""
    async with CelerySessionLocal() as db:
        rows = await db.scalars(
            select(NotificationDelivery)
            .where(NotificationDelivery.organization_id == case.org)
            .order_by(NotificationDelivery.sent_at)
        )
        found: dict[str, list[NotificationDelivery]] = {}
        for row in rows:
            found.setdefault(str(row.provider), []).append(row)
        return found


def _sent(rows: dict[str, list[NotificationDelivery]]) -> list[str]:
    return [kind for kind, own in rows.items() for row in own if row.status == "sent"]


def _waiting(rows: dict[str, list[NotificationDelivery]]) -> list[NotificationDelivery]:
    """The rows that still have a retry."""
    return [row for own in rows.values() for row in own if row.retry_due_at or row.retry_payload]


# ── the order ───────────────────────────────────────────────────────────────


async def test_the_default_sends_and_nobody_else_is_called(lab) -> None:
    """E547: with two mail services set up, everybody got every alert twice."""
    assert await _dispatch(lab) == ["made"]

    assert lab.posted == [HOOK]
    rows = await _rows(lab)
    assert list(rows) == ["generic_webhook"]
    assert rows["generic_webhook"][0].error_message is None


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (httpx.ConnectError("refused"), "unreachable"),
        (httpx.ConnectTimeout("no answer"), "timed out"),
        (401, "HTTP 401"),
        (404, "HTTP 404"),
        (429, "HTTP 429"),
        (503, "HTTP 503"),
    ],
    ids=["refused", "no-connection", "login", "gone", "too-many", "error"],
)
async def test_one_other_sends_when_the_default_failed(lab, answer, reason) -> None:
    """E547: the newest of the others, and only that one. Both tries are in the history."""
    lab.answers[HOOK] = answer

    assert await _dispatch(lab) == ["made"]

    assert lab.posted == [HOOK, NTFY]
    rows = await _rows(lab)
    (failed,), (sent,) = rows["generic_webhook"], rows["ntfy"]
    assert failed.status == "failed" and reason in failed.error_message
    assert sent.status == "sent"
    assert sent.error_message == 'Sent in place of the provider "hook"'
    assert _waiting(rows) == [] and lab.queued == []


async def test_a_default_that_cannot_be_set_up_is_replaced(lab, monkeypatch) -> None:
    real = NotificationService._build_runtime_provider

    def _build(self: NotificationService, record: NotificationProviderRecord) -> Any:
        if record.id == lab.ids["hook"]:
            raise ValueError("unreadable settings")
        return real(self, record)

    monkeypatch.setattr(NotificationService, "_build_runtime_provider", _build)

    assert await _dispatch(lab) == ["made"]

    assert lab.posted == [NTFY]
    rows = await _rows(lab)
    assert "could not be set up" in rows["generic_webhook"][0].error_message
    assert "in place of" in rows["ntfy"][0].error_message


async def test_a_default_that_is_switched_off_is_not_in_the_order(lab) -> None:
    await _change(lab, "hook", is_enabled=False)

    await _dispatch(lab)

    assert lab.posted == [NTFY]
    assert (await _rows(lab))["ntfy"][0].error_message is None


async def test_the_others_follow_newest_first(lab) -> None:
    """As the release chose among them: whoever set up a new service meant it to send."""
    lab.answers.update({HOOK: 503, NTFY: 503})

    assert await _dispatch(lab) == ["made"]

    assert lab.posted == [HOOK, NTFY, GOTIFY]
    assert _sent(await _rows(lab)) == ["gotify"]


async def test_with_no_default_marked_the_newest_sends(lab) -> None:
    """The usual state: nobody marks one. After an upgrade the oldest sent, a mail server
    replaced long ago, and the password resets with it. The dispatch, the retry and a
    sender of its own go by one rule."""
    await _change(lab, "hook", is_default=False)

    await _dispatch(lab)
    assert lab.posted == [HOOK]
    assert (await _rows(lab))["generic_webhook"][0].error_message is None

    lab.posted.clear()
    async with CelerySessionLocal() as db:
        service = NotificationService(db)
        await service.load_providers_from_db(lab.org)
        await service.send(channel=NotificationChannel.WEBHOOK, recipient="", title="t", body="b")
    assert lab.posted == [HOOK]

    lab.answers.update({HOOK: 503, NTFY: 503, GOTIFY: 503})
    await _dispatch(lab)
    lab.posted.clear()
    await retry._do_retry(**lab.queued[0])
    assert lab.posted == [HOOK, NTFY, GOTIFY]


async def test_the_order_is_the_one_the_release_chose_by(lab) -> None:
    """It loaded the first of ``is_default DESC, created_at DESC, id`` for each channel:
    the same rows, in the same order, two defaults and two of one moment included."""
    async with CelerySessionLocal() as db:
        for day, default in ((3, True), (7, False), (7, False), (11, False), (2, True)):
            db.add(_provider(lab.org, "hook", day, is_default=default))
        db.add(_provider(lab.org, "hook", 12, is_default=True, is_enabled=False))
        await db.commit()
        record = NotificationProviderRecord
        chosen = list(
            await db.scalars(
                select(record)
                .where(record.organization_id == lab.org, record.is_enabled.is_(True))
                .order_by(record.is_default.desc(), record.created_at.desc(), record.id)
            )
        )
        every = await db.scalars(select(record).where(record.organization_id == lab.org))

        assert [r.id for r in nt.provider_order(every)] == [r.id for r in chosen]
        assert len(chosen) == 8


@pytest.mark.parametrize("owner", ["another-organization", "the-platform"])
async def test_a_provider_of_somebody_else_never_sends(lab, owner) -> None:
    foreign = _provider(lab.other if owner == "another-organization" else None, "resend", 1)
    foreign.channel, foreign.provider_type = "webhook", "generic_webhook"
    foreign.config = {"url": "https://foreign.example.test/in"}
    async with CelerySessionLocal() as db:
        db.add(foreign)
        await db.commit()
    lab.answers.update({HOOK: 503, NTFY: 503, GOTIFY: 503})
    try:
        await _dispatch(lab)
        await retry._do_retry(**lab.queued[0])
        assert lab.posted == [HOOK, NTFY, GOTIFY] * 2
    finally:
        async with CelerySessionLocal() as db:
            await db.execute(
                delete(NotificationProviderRecord).where(
                    NotificationProviderRecord.id == foreign.id
                )
            )
            await db.commit()


# ── what is not passed on ───────────────────────────────────────────────────


@pytest.mark.parametrize(
    "answer",
    [
        httpx.ReadTimeout("late"),
        httpx.RemoteProtocolError("closed"),
        httpx.ReadError("reset"),
        502,
        504,
    ],
    ids=["no-answer", "closed", "reset", "bad-gateway", "gateway-timeout"],
)
async def test_a_try_with_no_clear_end_is_not_passed_on(lab, answer) -> None:
    """E547: the service may have the message, and another would deliver it twice. It is
    tried again as before, through that provider only, whatever that one says then."""
    lab.answers[HOOK] = answer

    assert await _dispatch(lab) == ["handed"]

    assert lab.posted == [HOOK]
    rows = await _rows(lab)
    (row,) = _waiting(rows)
    assert row.provider == "generic_webhook" and "may have arrived" in row.error_message
    (queued,) = lab.queued
    assert queued["provider_id"] == str(lab.ids["hook"])

    lab.answers[HOOK] = 503
    await retry._do_retry(**queued)
    assert lab.posted == [HOOK, HOOK]
    assert lab.queued[1]["provider_id"] == str(lab.ids["hook"])

    lab.answers.clear()
    await retry._do_retry(**lab.queued[1])
    assert lab.posted == [HOOK] * 3 and _sent(await _rows(lab)) == ["generic_webhook"]


async def test_no_clear_end_of_a_stand_in_binds_the_message_to_it(lab) -> None:
    lab.answers.update({HOOK: 503, NTFY: httpx.ReadTimeout("late")})
    assert await _dispatch(lab) == ["handed"]
    assert lab.posted == [HOOK, NTFY]
    assert [q["provider_id"] for q in lab.queued] == [str(lab.ids["ntfy"])]

    lab.answers.clear()
    await retry._do_retry(**lab.queued[0])

    assert lab.posted == [HOOK, NTFY, NTFY]
    rows = await _rows(lab)
    assert _sent(rows) == ["ntfy"]
    assert rows["ntfy"][0].error_message == 'Sent in place of the provider "hook"'


@pytest.mark.parametrize("gone", ["switched-off", "deleted"])
async def test_a_message_bound_to_a_provider_that_is_gone_says_so(lab, gone, caplog) -> None:
    """Its try had no clear end, and that provider was the only one to ask again. The
    message ended with "no provider available" although the channel had two others, and
    with no line in the log."""
    lab.answers[HOOK] = httpx.ReadTimeout("late")
    await _dispatch(lab)
    lab.posted.clear()
    if gone == "deleted":
        async with CelerySessionLocal() as db:
            await db.execute(
                delete(NotificationProviderRecord).where(
                    NotificationProviderRecord.id == lab.ids["hook"]
                )
            )
            await db.commit()
    else:
        await _change(lab, "hook", is_enabled=False)

    with caplog.at_level("ERROR"):
        outcome = await retry._do_retry(**lab.queued[0])

    assert outcome["dead_letter"] is True and lab.posted == []
    (row,) = (await _rows(lab))["generic_webhook"]
    assert row.retry_dead_letter and row.retry_payload is None
    for text in (row.error_message, row.last_error):
        assert "may have arrived" in text and "switched off or deleted" in text
    (said,) = [r.getMessage() for r in caplog.records if "retry_no_provider" in r.getMessage()]
    assert str(row.id) in said and str(lab.ids["hook"]) in said


# ── a provider at its own limit ─────────────────────────────────────────────


def _count(case: SimpleNamespace, name: str, window: str = "hour") -> str:
    stamp = datetime.now(UTC).strftime("%Y%m%d%H" if window == "hour" else "%Y%m%d")
    return f"notif:ratelimit:{case.ids[name]}:{window}:{stamp}"


async def _limited(case: SimpleNamespace, redis: Any, *names: str) -> None:
    """These have sent the one message an hour they may."""
    for name in names:
        await _change(case, name, rate_limit_per_hour=1)
        redis.counts[_count(case, name)] = 1


async def test_the_next_one_sends_when_the_first_is_at_its_limit(lab, redis) -> None:
    """Nothing went out through it, so nobody gets the message twice. It waited for the
    hour to end although another service was there."""
    await _limited(lab, redis, "hook")

    assert await _dispatch(lab) == ["made"]

    assert lab.posted == [NTFY] and lab.queued == []
    rows = await _rows(lab)
    assert "hourly rate limit reached" in rows["generic_webhook"][0].error_message
    assert rows["ntfy"][0].error_message == 'Sent in place of the provider "hook"'
    assert _waiting(rows) == []
    assert redis.counts[_count(lab, "hook")] == 1, "what it did not send is not counted"


async def test_the_retry_goes_past_a_limit_too(lab, redis) -> None:
    lab.answers.update({HOOK: 503, NTFY: 503, GOTIFY: 503})
    await _dispatch(lab)
    lab.posted.clear()
    lab.answers.clear()
    await _limited(lab, redis, "hook", "ntfy")

    outcome = await retry._do_retry(**lab.queued[0])

    assert outcome["success"] is True and lab.posted == [GOTIFY]
    rows = await _rows(lab)
    assert _sent(rows) == ["gotify"] and _waiting(rows) == []
    (closed,) = rows["generic_webhook"]
    assert "rate limit" in closed.error_message and "another provider" in closed.error_message


async def test_with_every_provider_at_its_limit_the_message_waits(lab, redis) -> None:
    await _limited(lab, redis, "hook", "ntfy", "gotify")

    assert await _dispatch(lab) == ["handed"]
    outcome = await retry._do_retry(**lab.queued[0])

    assert outcome["put_off"] is True and lab.posted == []
    (row,) = _waiting(await _rows(lab))
    assert row.attempt == 1, "waiting for a limit uses up no attempt"
    assert row.error_message.count("rate limit") == 3
    opens = datetime.now(UTC).replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
    assert row.retry_due_at + timedelta(seconds=retry.RETRY_SWEEP_GRACE_SECONDS) == opens
    assert set(redis.counts.values()) == {1}


@pytest.mark.parametrize("mended", ["limit-raised", "provider-added"])
async def test_a_waiting_message_is_looked_at_every_hour(lab, redis, mended) -> None:
    """Every provider had reached its limit of the day: the message waited for midnight,
    also when somebody raised a limit or set up another provider meanwhile."""
    for name in ("hook", "ntfy", "gotify"):
        await _change(lab, name, rate_limit_per_day=1)
        redis.counts[_count(lab, name, "day")] = 1
    await _dispatch(lab)
    assert (await retry._do_retry(**lab.queued[0]))["put_off"] is True
    if mended == "limit-raised":
        await _change(lab, "gotify", rate_limit_per_day=50)
    else:
        async with CelerySessionLocal() as db:
            record = _provider(lab.org, "gotify", 2)
            db.add(record)
            await db.commit()
    async with CelerySessionLocal() as db:
        await db.execute(  # an hour and a minute later
            update(NotificationDelivery)
            .where(NotificationDelivery.organization_id == lab.org)
            .values(retry_due_at=NotificationDelivery.retry_due_at - timedelta(minutes=61))
        )
        await db.commit()
    lab.queued.clear()

    await retry._sweep_due_retries()
    (again,) = [kwargs for kwargs in lab.queued if kwargs["title"] == "Disk full"]
    assert again["attempt"] == 2, "no attempt was used up"
    await retry._do_retry(**again)

    assert lab.posted == [GOTIFY] and len(_sent(await _rows(lab))) == 1


async def test_one_that_was_only_down_is_not_waited_for_by_the_hour(lab, redis) -> None:
    """The first was down for a minute, and the message waited for the limit of the
    second, up to a day."""
    lab.answers[HOOK] = 503
    await _limited(lab, redis, "ntfy", "gotify")
    redis.counts[_count(lab, "ntfy", "day")] = redis.counts[_count(lab, "gotify", "day")] = 1
    for name in ("ntfy", "gotify"):
        await _change(lab, name, rate_limit_per_hour=0, rate_limit_per_day=1)
    assert await _dispatch(lab) == ["handed"]

    outcome = await retry._do_retry(**lab.queued[0])

    back_off = retry._backoff_minutes(2) * 60
    assert outcome["rescheduled"] is True and lab.queued[1]["attempt"] == 3
    assert 0 < lab.waits[1] <= back_off
    (row,) = _waiting(await _rows(lab))
    assert row.attempt == 2
    assert row.retry_due_at <= datetime.now(UTC) + timedelta(seconds=back_off)
    assert "HTTP 503" in row.error_message and "rate limit" in row.error_message

    lab.answers.clear()
    lab.posted.clear()
    await retry._do_retry(**lab.queued[1])
    assert lab.posted == [HOOK] and _sent(await _rows(lab)) == ["generic_webhook"]


async def test_one_that_refuses_for_good_is_not_asked_until_a_limit_opens(lab, redis) -> None:
    """Its login is wrong: asked again after the back-off, it would say the same, and the
    message's few attempts would be gone before the others have room."""
    lab.answers[HOOK] = 401
    await _limited(lab, redis, "ntfy", "gotify")
    assert await _dispatch(lab) == ["handed"]

    outcome = await retry._do_retry(**lab.queued[0])

    assert outcome["put_off"] is True and len(lab.queued) == 1
    (row,) = _waiting(await _rows(lab))
    assert row.attempt == 1 and not row.retry_dead_letter


async def test_a_limit_that_opens_sooner_is_what_it_waits_for(lab, monkeypatch) -> None:
    lab.answers.update({HOOK: 503, NTFY: 503, GOTIFY: 503})
    await _dispatch(lab)
    opens = datetime.now(UTC) + timedelta(seconds=40)

    async def _closed(_self: Any, provider: Any, **_kwargs: Any) -> Any:
        return ("hourly", opens) if provider.provider_name == "ntfy" else None

    monkeypatch.setattr(NotificationService, "_rate_limit_closed", _closed)

    await retry._do_retry(**lab.queued[0])

    assert 30 <= lab.waits[1] <= 41
    (row,) = _waiting(await _rows(lab))
    assert row.retry_due_at == opens


async def test_a_message_that_met_a_limit_outlives_its_attempts(lab, redis) -> None:
    """Its last attempt found the first one down and the others at their limit: given up,
    it was lost although one of them had room minutes later."""
    lab.answers[HOOK] = 503
    await _limited(lab, redis, "ntfy", "gotify")
    await _dispatch(lab)
    last = {**lab.queued[0], "attempt": lab.queued[0]["max_retries"]}
    async with CelerySessionLocal() as db:
        await db.execute(
            update(NotificationDelivery)
            .where(NotificationDelivery.id == UUID(last["delivery_id"]))
            .values(attempt=last["attempt"] - 1)
        )
        await db.commit()

    outcome = await retry._do_retry(**last)

    assert outcome["put_off"] is True
    (row,) = _waiting(await _rows(lab))
    assert row.attempt == last["attempt"] - 1 and not row.retry_dead_letter
    assert retry.CLAIMED not in row.retry_payload and retry.LIMITED_SINCE in row.retry_payload

    redis.counts.clear()  # the next hour
    await retry._do_retry(**last)
    assert _sent(await _rows(lab)) == ["ntfy"]


async def test_no_clear_end_waits_for_the_limit_of_that_provider_only(lab, redis) -> None:
    lab.answers[HOOK] = httpx.ReadTimeout("late")
    await _dispatch(lab)
    lab.posted.clear()
    lab.answers.clear()
    await _limited(lab, redis, "hook")

    outcome = await retry._do_retry(**lab.queued[0])

    assert outcome["put_off"] is True and lab.posted == []
    (row,) = _waiting(await _rows(lab))
    assert row.retry_payload["provider_id"] == str(lab.ids["hook"])


@pytest.mark.parametrize(
    ("answer", "counted"),
    [
        (200, 1),
        (503, 0),
        (401, 0),
        (httpx.ConnectError("refused"), 0),
        (httpx.ReadTimeout("late"), 1),
    ],
    ids=["sent", "error", "login", "refused", "no-clear-end"],
)
async def test_only_what_may_have_gone_out_counts_against_a_limit(
    lab, redis, answer, counted
) -> None:
    """A server that was down used up its limit with messages nobody got. In the first
    send and in the retry, and only where it was counted."""
    await _change(lab, "hook", rate_limit_per_hour=5, rate_limit_per_day=9)
    await _change(lab, "ntfy", is_enabled=False)
    await _change(lab, "gotify", is_enabled=False)
    lab.answers[HOOK] = answer
    keys = [_count(lab, "hook"), _count(lab, "hook", "day")]

    await _dispatch(lab)
    assert redis.counts == dict.fromkeys(keys, counted)

    for queued in lab.queued[:1]:
        await retry._do_retry(**queued)
        assert redis.counts == dict.fromkeys(keys, 2 * counted)


async def test_a_server_that_is_back_has_its_whole_limit(lab, redis) -> None:
    await _change(lab, "hook", rate_limit_per_hour=1)
    lab.answers[HOOK] = 503
    for _ in range(3):
        await _dispatch(lab)
    lab.posted.clear()
    lab.answers.clear()

    await _dispatch(lab)

    assert lab.posted == [HOOK]


async def test_a_count_is_given_back_in_valkey_and_never_below_zero() -> None:
    """The real script: one down, not below zero, its end kept, and no count made anew
    where the hour is over and the count gone."""
    from app.core.redis_client import get_async_redis

    client = get_async_redis(decode_responses=True)
    held, gone = f"test:give-back:{uuid4()}", f"test:give-back:{uuid4()}"
    service = NotificationService.__new__(NotificationService)
    provider = WebhookProvider({"url": HOOK})
    try:
        await client.set(held, 2, ex=900)
        for left in ("1", "0", "0"):
            provider.counted_in = (held, gone)
            await service.give_back(provider)
            assert await client.get(held) == left
        assert 0 < await client.ttl(held) <= 900
        assert await client.exists(gone) == 0
        await client.set(held, 5)
        await service.give_back(provider)
        assert await client.get(held) == "5", "one message is given back once"
    finally:
        await client.delete(held)


# ── the retry ───────────────────────────────────────────────────────────────


async def test_when_all_failed_there_is_one_retry_that_starts_with_the_default(lab) -> None:
    """E547: one entry for the message, not one per provider."""
    lab.answers.update({HOOK: 503, NTFY: 503, GOTIFY: 503})

    assert await _dispatch(lab) == ["handed"]

    rows = await _rows(lab)
    assert sorted(rows) == ["generic_webhook", "gotify", "ntfy"]
    (waiting,) = _waiting(rows)
    (queued,) = lab.queued
    assert queued["delivery_id"] == str(waiting.id) and queued["provider_id"] is None

    lab.posted.clear()
    del lab.answers[NTFY]
    outcome = await retry._do_retry(**queued)

    assert outcome["success"] is True and lab.posted == [HOOK, NTFY]
    rows = await _rows(lab)
    assert _sent(rows) == ["ntfy"] and _waiting(rows) == []
    assert "in place of" in rows["ntfy"][-1].error_message
    (closed,) = rows["generic_webhook"]
    assert closed.status == "failed" and closed.attempt == 2 and not closed.retry_dead_letter
    assert "HTTP 503" in closed.error_message and "another provider" in closed.error_message


async def test_the_default_sends_its_retry_when_it_is_back(lab) -> None:
    lab.answers.update({HOOK: 503, NTFY: 503, GOTIFY: 503})
    await _dispatch(lab)
    lab.posted.clear()
    lab.answers.clear()

    await retry._do_retry(**lab.queued[0])

    assert lab.posted == [HOOK] and _sent(await _rows(lab)) == ["generic_webhook"]


async def test_a_default_that_refuses_for_good_does_not_end_the_message(lab) -> None:
    """Its login is wrong; the others are down for now: the message is tried again."""
    lab.answers.update({HOOK: 401, NTFY: 503, GOTIFY: 503})
    assert await _dispatch(lab) == ["handed"]
    assert len(lab.queued) == 1

    lab.answers.update({NTFY: 401, GOTIFY: 401})
    outcome = await retry._do_retry(**lab.queued[0])

    assert outcome["dead_letter"] is True and _waiting(await _rows(lab)) == []


async def test_two_workers_send_a_retry_once(lab) -> None:
    lab.answers.update({HOOK: 503, NTFY: 503, GOTIFY: 503})
    await _dispatch(lab)
    lab.posted.clear()
    del lab.answers[NTFY]

    outcomes = await asyncio.gather(*(retry._do_retry(**lab.queued[0]) for _ in range(2)))

    assert sorted(outcome["success"] for outcome in outcomes) == [False, True]
    assert lab.posted == [HOOK, NTFY]
    assert _sent(await _rows(lab)) == ["ntfy"]


@pytest.mark.parametrize("dies_at", [HOOK, NTFY], ids=["the-default", "the-next"])
async def test_a_worker_that_dies_while_sending_leaves_it_to_that_provider(lab, dies_at) -> None:
    """E547: nobody knows whether the provider it was at took the message."""
    lab.answers.update({HOOK: 503, NTFY: 503, GOTIFY: 503})
    await _dispatch(lab)
    lab.posted.clear()
    lab.answers[dies_at] = _Killed()
    with pytest.raises(_Killed):
        await retry._do_retry(**lab.queued[0])
    assert lab.posted[-1] == dies_at
    lab.posted.clear()
    lab.answers.clear()
    async with CelerySessionLocal() as db:
        await db.execute(  # the claim lapses
            update(NotificationDelivery)
            .where(NotificationDelivery.retry_due_at.is_not(None))
            .where(NotificationDelivery.organization_id == lab.org)
            .values(retry_due_at=datetime.now(UTC) - timedelta(hours=1))
        )
        await db.commit()

    await retry._sweep_due_retries()
    (again,) = [kwargs for kwargs in lab.queued[1:] if kwargs["title"] == "Disk full"]
    await retry._do_retry(**again)

    assert lab.posted == [dies_at]
    assert len(_sent(await _rows(lab))) == 1


# ── every sender ────────────────────────────────────────────────────────────


async def test_a_mail_server_that_does_not_answer_is_waited_for_once(lab) -> None:
    """Ten seconds for each recipient outlasted the pass that sends an alert. Cut off, it
    was made again, also to those the second server had reached."""
    async with CelerySessionLocal() as db:
        db.add(_provider(lab.org, "postmark", 1, is_default=True))
        db.add(_provider(lab.org, "resend", 2))
        await db.commit()
    lab.answers[POSTMARK] = httpx.ConnectTimeout("no answer")
    recipients = [f"{who}@example.com" for who in ("ada", "ben", "cy")]

    assert await _dispatch(lab, {"email": {"to": recipients}}) == ["made"] * 3

    assert lab.posted.count(POSTMARK) == 1 and lab.posted.count(RESEND) == 3
    rows = await _rows(lab)
    assert [row.status for row in rows["postmark"]] == ["failed"] * 3
    assert _sent(rows) == ["resend"] * 3


async def test_an_automation_action_and_fabric_follow_the_order(lab, monkeypatch) -> None:
    """E547: both have worked once one provider took the message."""
    monkeypatch.setattr("app.db.async_session_factory", CelerySessionLocal)
    lab.answers[HOOK] = 503
    handler = AutomationEngine()._action_handlers[ActionType.NOTIFY_WEBHOOK]

    answer = await handler(
        {"title": "t", "body": "b", "__context__": {"organization_id": str(lab.org)}}
    )
    assert answer["success"] is True and lab.posted == [HOOK, NTFY]

    lab.posted.clear()
    async with CelerySessionLocal() as db:
        step = await _notify_handler(OperationContext(lab.org, {"channels": WEBHOOK}, db=db))
        await db.commit()
    assert step.success is True and step.output == {"dispatched": 1}
    assert lab.posted == [HOOK, NTFY]


async def test_a_sender_without_a_retry_says_that_the_end_is_open(lab, monkeypatch) -> None:
    """Nobody sends it again, and no other provider may: whoever reads the result has to
    know that it may have arrived."""
    monkeypatch.setattr("app.db.async_session_factory", CelerySessionLocal)
    lab.answers[HOOK] = httpx.ReadTimeout("late")
    handler = AutomationEngine()._action_handlers[ActionType.NOTIFY_WEBHOOK]
    admin = SimpleNamespace(
        id=uuid4(), organization_id=lab.org, role="admin", is_superuser=False, is_active=True
    )

    rule = await handler({"title": "t", "__context__": {"organization_id": str(lab.org)}})
    async with CelerySessionLocal() as db:
        page = await endpoint.send_notification(
            endpoint.SendNotificationRequest(
                channel=NotificationChannel.WEBHOOK, recipient="x", title="t", body="b"
            ),
            session=db,
            current_user=admin,
        )

    assert lab.posted == [HOOK, HOOK] and lab.queued == []
    for answer in (rule["error"], page.error):
        assert "the message may have arrived" in answer and "not sent again" in answer

    lab.answers.update({HOOK: 503, NTFY: 503, GOTIFY: 503})
    rule = await handler({"title": "t", "__context__": {"organization_id": str(lab.org)}})
    assert "HTTP 503" in rule["error"] and "not sent again" not in rule["error"]


@pytest.mark.parametrize(
    ("severity", "priority"), [("critical", 5), ("high", 4), ("medium", 4), ("low", 3)]
)
async def test_ntfy_is_told_how_severe_an_alert_is(lab, severity, priority) -> None:
    """Every alert arrived as "info", a critical one too; from the retry as well."""
    await _change(lab, "hook", is_enabled=False)
    await _change(lab, "gotify", is_enabled=False)
    lab.answers[NTFY] = 503
    await _dispatch(lab, severity=severity)
    lab.answers.clear()
    await retry._do_retry(**lab.queued[0])

    assert [body["priority"] for body in lab.bodies] == [priority] * 2


async def test_discord_and_gotify_are_told_too_and_a_webhook_gets_what_it_got(lab) -> None:
    await _dispatch(lab, severity="critical")
    assert "severity" not in json.dumps(lab.bodies.pop())

    await _change(lab, "hook", is_enabled=False)
    await _change(lab, "ntfy", is_enabled=False)
    await _dispatch(lab, severity="critical")
    assert lab.bodies.pop()["priority"] == 10

    await _change(
        lab,
        "gotify",
        provider_type="discord_webhook",
        config={"webhook_url": "https://discord.com/api/webhooks/1/own"},
    )
    await _dispatch(lab, severity="critical")
    assert lab.bodies.pop()["embeds"][0]["color"] == 0xDC2626


async def test_the_delivery_history_shows_what_an_automation_sent(lab, monkeypatch) -> None:
    """The row was written in a session nobody committed, and without its organization:
    the history showed nothing of what the automation rules sent."""
    monkeypatch.setattr("app.db.async_session_factory", CelerySessionLocal)
    handler = AutomationEngine()._action_handlers[ActionType.NOTIFY_WEBHOOK]

    await handler({"title": "From a rule", "__context__": {"organization_id": str(lab.org)}})

    (row,) = (await _rows(lab))["generic_webhook"]
    assert row.subject == "From a rule" and row.status == "sent"


@pytest.mark.parametrize(
    ("trigger", "stored"),
    [({"severity": "critical"}, "critical"), ({"severity": "odd"}, "warning"), ({}, "warning")],
)
async def test_fabric_says_how_severe_its_message_is(lab, trigger, stored) -> None:
    """E125: stored as "info", it was the last to go out once a limit held messages back."""
    async with CelerySessionLocal() as db:
        await _notify_handler(
            OperationContext(lab.org, {"channels": WEBHOOK}, trigger=trigger, db=db)
        )
        await db.commit()

    assert (await _rows(lab))["generic_webhook"][0].severity == stored


# ── what the page shows ─────────────────────────────────────────────────────


async def test_the_reply_says_who_sends_and_in_which_order(lab, db_session) -> None:
    """``send_order``: 1 sends, 2 and on only when those before it could not, null is off."""
    admin = SimpleNamespace(
        id=uuid4(), organization_id=lab.org, role="admin", is_superuser=False, is_active=True
    )

    async def _shown(**only: Any) -> dict[str, int | None]:
        replies = await endpoint.list_providers(
            session=db_session, current_user=admin, channel=None, **{"enabled_only": False, **only}
        )
        return {reply.name: reply.send_order for reply in replies}

    assert await _shown() == {"hook": 1, "ntfy": 2, "gotify": 3}

    await _change(lab, "ntfy", is_enabled=False)
    assert await _shown() == {"hook": 1, "ntfy": None, "gotify": 2}

    await _change(lab, "hook", is_default=False)
    assert await _shown() == {"hook": 1, "ntfy": None, "gotify": 2}

    await _change(lab, "gotify", is_default=True)
    assert await _shown(enabled_only=True) == {"hook": 2, "gotify": 1}
    one = await endpoint.get_provider(lab.ids["hook"], session=db_session, current_user=admin)
    assert one.send_order == 2


# ── the generic webhook's method (E554) ─────────────────────────────────────


@pytest.mark.parametrize(
    ("config", "method"),
    [({"method": "PUT"}, "PUT"), ({"method": "POST"}, "POST"), ({}, "POST")],
)
async def test_the_webhook_is_sent_with_the_method_chosen(captured, config, method) -> None:
    """E554: PUT was offered and saved, and every message went out as POST."""
    provider = WebhookProvider({"url": HOOK, **config})

    result = await provider.send("", nt.NotificationPayload(title="t", body="b"))

    assert result.success
    assert [call["method"] for call in captured.calls] == [method]


async def test_one_message_is_one_whoever_sends_it(lab) -> None:
    """A password reset, or the page's own Send, follows the order too."""
    lab.answers[HOOK] = 503
    async with CelerySessionLocal() as db:
        service = NotificationService(db)
        await service.load_providers_from_db(lab.org)
        result = await service.send(
            channel=NotificationChannel.WEBHOOK, recipient="", title="t", body="b"
        )

    assert result.success and lab.posted == [HOOK, NTFY]
