# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Delayed retries must recheck persisted authority before external delivery.

The SQL fixture executes production queries using SQLite. PostgreSQL row locks,
commit races and external provider acceptance require separate qualification.
"""

import asyncio
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, select, update
from sqlalchemy.orm import Session

from app.core.channel_secrets import is_sealed, open_value
from app.models.alert_rules import Alert
from app.models.core import Organization
from app.models.notification import NotificationDelivery, NotificationProviderRecord
from app.services.notification import DeliveryResult, DeliveryStatus, NotificationChannel
from app.tasks import notification_retry as retry

CANARY = "qualification-only-private-retry-detail"


@pytest.fixture
def owned_retry(monkeypatch):
    engine = create_engine("sqlite://")
    connection = engine.connect()
    connection.exec_driver_sql("ATTACH DATABASE ':memory:' AS core")
    connection.exec_driver_sql("ATTACH DATABASE ':memory:' AS events")
    for model in [Organization, NotificationDelivery, NotificationProviderRecord, Alert]:
        schema = model.__table__.schema
        columns = ", ".join('"' + c.name + '"' for c in model.__table__.columns)
        connection.exec_driver_sql(f"CREATE TABLE {schema}.{model.__tablename__} ({columns})")
    org, foreign, delivery, provider = [uuid4() for _ in range(4)]
    for oid in [org, foreign]:
        connection.execute(
            Organization.__table__.insert().values(
                id=oid, name="Owned fixture", slug=str(oid), is_active=True
            )
        )
    connection.execute(
        NotificationDelivery.__table__.insert().values(
            id=delivery,
            organization_id=org,
            channel="email",
            subject="Owned subject",
            success=False,
            status="failed",
            provider="smtp",
            attempt=1,
            retry_dead_letter=False,
            sent_at=datetime.now(UTC),
        )
    )
    connection.execute(
        NotificationProviderRecord.__table__.insert().values(
            id=provider,
            organization_id=org,
            name="Owned synthetic provider",
            channel="email",
            provider_type="smtp",
            is_enabled=True,
            is_default=True,
            config={},
            created_at=datetime.now(UTC),
        )
    )
    connection.commit()
    runtime = SimpleNamespace(
        provider_type="smtp",
        send=AsyncMock(
            return_value=DeliveryResult(True, NotificationChannel.EMAIL, DeliveryStatus.SENT)
        ),
    )
    build = MagicMock(return_value=runtime)
    monkeypatch.setattr(retry.NotificationService, "_build_runtime_provider", build)
    faults = {}

    @asynccontextmanager
    async def factory():
        with Session(bind=connection, expire_on_commit=False) as session:

            class Database:
                async def execute(self, statement):
                    return session.execute(statement)

                async def commit(self):
                    if faults.get("commit_ok"):  # that many commits go through first
                        faults["commit_ok"] -= 1
                        session.commit()
                        return
                    if faults.get("commit"):
                        if faults["commit"] is not True:  # a count: that many fail
                            faults["commit"] -= 1
                        raise RuntimeError(CANARY)
                    session.commit()

                async def rollback(self):
                    session.rollback()

                async def flush(self):
                    session.flush()

            yield Database()

    monkeypatch.setattr(retry, "AsyncSessionLocal", factory)
    enqueue = MagicMock()
    monkeypatch.setattr(retry.retry_notification_delivery, "apply_async", enqueue)

    def change(model, identity, **values):
        connection.execute(update(model).where(model.id == identity).values(**values))
        connection.commit()

    def row():
        with Session(bind=connection) as session:
            item = session.scalar(
                select(NotificationDelivery).where(NotificationDelivery.id == delivery)
            )
            if item is None:
                return None
            return {c.name: getattr(item, c.name) for c in NotificationDelivery.__table__.columns}

    values = {
        "delivery_id": str(delivery),
        "provider_id": str(provider),
        "channel": "email",
        "recipient": "owned@example.invalid",
        "title": "Owned subject",
        "body": "Synthetic retry fixture only",
        "body_html": None,
        "organization_id": str(org),
        "attempt": 2,
        "max_retries": 5,
    }
    try:
        yield SimpleNamespace(
            values=values,
            org=org,
            foreign=foreign,
            delivery=delivery,
            provider=provider,
            change=change,
            row=row,
            runtime=runtime,
            build=build,
            enqueue=enqueue,
            connection=connection,
            faults=faults,
        )
    finally:
        connection.close()
        engine.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "state",
    [
        "missing",
        "foreign",
        "wrong_channel",
        "wrong_subject",
        "sent",
        "skipped",
        "success",
        "dead_letter",
        "stale_attempt",
        "future_attempt",
        "org_inactive",
        "org_deleted",
        "org_missing",
    ],
)
async def test_ineligible_delivery_never_sends_or_changes_its_row(owned_retry, state):
    f = owned_retry
    changes = {
        "foreign": {"organization_id": f.foreign},
        "wrong_channel": {"channel": "sms"},
        "wrong_subject": {"subject": "Unrelated subject"},
        "sent": {"status": "sent"},
        "skipped": {"status": "skipped"},
        "success": {"success": True},
        "dead_letter": {"retry_dead_letter": True},
        "stale_attempt": {"attempt": 2},
        "future_attempt": {"attempt": 0},
    }
    if state == "missing":
        f.connection.execute(NotificationDelivery.__table__.delete())
        f.connection.commit()
    elif state.startswith("org_"):
        if state == "org_missing":
            f.connection.execute(Organization.__table__.delete().where(Organization.id == f.org))
            f.connection.commit()
        else:
            f.change(
                Organization,
                f.org,
                **(
                    {"is_active": False}
                    if state == "org_inactive"
                    else {"deleted_at": datetime.now(UTC)}
                ),
            )
    else:
        f.change(NotificationDelivery, f.delivery, **changes[state])
    before = f.row()
    outcome = await retry._do_retry(**f.values)
    f.runtime.send.assert_not_awaited()
    if state == "missing":  # not committed yet, for all it can tell: looked for again
        assert f.enqueue.call_args.kwargs["kwargs"]["looked"] == 1
    else:
        f.enqueue.assert_not_called()
    assert outcome["success"] is False
    assert f.row() == before


@pytest.mark.asyncio
@pytest.mark.parametrize("state", ["foreign", "disabled", "wrong_channel", "missing"])
async def test_explicit_provider_must_be_owned_enabled_and_channel_matched(owned_retry, state):
    f = owned_retry
    if state == "missing":
        # Keep an eligible default available: an explicit stale ID cannot fall back.
        f.values["provider_id"] = str(uuid4())
    else:
        f.change(
            NotificationProviderRecord,
            f.provider,
            **{
                "foreign": {"organization_id": f.foreign},
                "disabled": {"is_enabled": False},
                "wrong_channel": {"channel": "sms"},
            }[state],
        )
    outcome = await retry._do_retry(**f.values)
    f.runtime.send.assert_not_awaited()
    f.enqueue.assert_not_called()
    assert outcome["success"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("provider_id", ["explicit", "default"])
async def test_owned_retry_sends_once_then_duplicate_is_refused(owned_retry, provider_id):
    f = owned_retry
    if provider_id == "default":
        f.values["provider_id"] = None
    first = await retry._do_retry(**f.values)
    assert first["success"] is True
    assert f.row()["status"] == "sent" and f.row()["attempt"] == 2
    second = await retry._do_retry(**f.values)
    assert second["success"] is False
    f.runtime.send.assert_awaited_once()
    assert f.runtime.send.await_args.args[0] == f.values["recipient"]
    assert f.runtime.send.await_args.args[1].title == f.values["title"]
    assert f.runtime.send.await_args.args[1].body == f.values["body"]


@pytest.mark.asyncio
@pytest.mark.parametrize("provider_scope", ["platform", "foreign"])
async def test_platform_delivery_never_loads_a_tenant_provider(owned_retry, provider_scope):
    f = owned_retry
    f.change(NotificationDelivery, f.delivery, organization_id=None)
    f.values.update(organization_id=None, provider_id=None)
    if provider_scope == "platform":
        f.change(NotificationProviderRecord, f.provider, organization_id=None)
    outcome = await retry._do_retry(**f.values)
    assert outcome["success"] is (provider_scope == "platform")
    assert f.runtime.send.await_count == (1 if provider_scope == "platform" else 0)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "values",
    [
        {"delivery_id": "invalid"},
        {"organization_id": "invalid"},
        {"provider_id": "invalid"},
        {"attempt": 1},
        {"attempt": 6},
        {"attempt": True},
        {"max_retries": 0},
    ],
)
async def test_invalid_retry_arguments_have_no_external_effect(owned_retry, values):
    f = owned_retry
    before = f.row()
    outcome = await retry._do_retry(**(f.values | values))
    f.runtime.send.assert_not_awaited()
    f.enqueue.assert_not_called()
    assert outcome["success"] is False and f.row() == before


@pytest.mark.asyncio
async def test_owned_transient_failure_commits_before_next_attempt_is_queued(owned_retry):
    f = owned_retry
    f.runtime.send.return_value = DeliveryResult(
        False, NotificationChannel.EMAIL, DeliveryStatus.FAILED, error="timeout"
    )
    observations = []
    f.enqueue.side_effect = lambda **_kwargs: observations.append(f.row()["attempt"])
    outcome = await retry._do_retry(**f.values)
    assert outcome["success"] is False and outcome["rescheduled"] is True
    assert observations == [2]
    assert f.enqueue.call_args.kwargs["kwargs"]["attempt"] == 3


def scheduling_values():
    return {
        "delivery_id": str(uuid4()),
        "provider_id": None,
        "channel": "email",
        "recipient": "owned@example.invalid",
        "title": "Owned title",
        "body": "Owned body",
        "body_html": None,
        "organization_id": str(uuid4()),
        "error": "timeout",
        "attempt": 1,
    }


def test_exhausted_attempt_does_not_schedule_an_extra_delivery(monkeypatch):
    enqueue = MagicMock()
    monkeypatch.setattr(retry.retry_notification_delivery, "apply_async", enqueue)
    retry.schedule_retry(**(scheduling_values() | {"attempt": 5, "max_retries": 5}))
    enqueue.assert_not_called()


def test_broker_failure_is_not_logged_as_a_scheduled_retry(monkeypatch, caplog):
    enqueue = MagicMock(side_effect=RuntimeError(CANARY))
    monkeypatch.setattr(retry.retry_notification_delivery, "apply_async", enqueue)
    caplog.set_level("INFO", logger="freesdn.tasks.notification_retry")
    retry.schedule_retry(**(scheduling_values() | {"error": CANARY}))
    assert "notification.delivery.retry_scheduled" not in caplog.text
    assert CANARY not in repr([r.__dict__ for r in caplog.records])


def test_successful_enqueue_keeps_the_next_attempt_and_delay(monkeypatch, caplog):
    enqueue = MagicMock()
    monkeypatch.setattr(retry.retry_notification_delivery, "apply_async", enqueue)
    caplog.set_level("INFO", logger="freesdn.tasks.notification_retry")
    retry.schedule_retry(**scheduling_values())
    assert enqueue.call_args.kwargs["kwargs"]["attempt"] == 2
    assert enqueue.call_args.kwargs["countdown"] == 120
    assert "notification.delivery.retry_scheduled" in caplog.text


@pytest.mark.asyncio
async def test_worker_reports_broker_rejection_without_claiming_reschedule(owned_retry, caplog):
    f = owned_retry
    f.runtime.send.return_value = DeliveryResult(
        False, NotificationChannel.EMAIL, DeliveryStatus.FAILED, error="timeout"
    )
    f.enqueue.side_effect = RuntimeError(CANARY)
    outcome = await retry._do_retry(**f.values)
    # the failed attempt was left for a retry nothing would make.
    # Since G11-1 the next attempt is recorded with the row, and the sweep makes it.
    assert outcome == {
        "success": False,
        "rescheduled": False,
        "left_to_sweep": True,
        "error": "timeout",
    }
    row = f.row()
    assert (row["attempt"], row["status"], row["retry_dead_letter"]) == (2, "failed", False)
    assert row["retry_due_at"] is not None
    assert open_value(row["retry_payload"]["recipient"]) == f.values["recipient"]
    assert is_sealed(row["retry_payload"]["recipient"]), "kept sealed (R24)"
    assert CANARY not in repr([r.__dict__ for r in caplog.records])


def _later(at: datetime | None) -> bool:
    """A time after now (SQLite gives it back without its zone)."""
    return at is not None and (at if at.tzinfo else at.replace(tzinfo=UTC)) > datetime.now(UTC)


@pytest.mark.asyncio
async def test_commit_failure_after_send_is_not_a_persisted_success(owned_retry, caplog):
    f = owned_retry
    before = f.row()
    f.faults["commit_ok"] = 1  # the attempt's claim
    f.faults["commit"] = True
    outcome = await retry._do_retry(**f.values)
    assert outcome["success"] is False
    f.runtime.send.assert_awaited_once()
    f.enqueue.assert_not_called()
    row = f.row()
    # Still this attempt's claim, never a success: the sweep sends it once the claim
    # lapses only if nothing recorded the send.
    assert (row["success"], row["attempt"]) == (False, f.values["attempt"])
    assert _later(row["retry_due_at"])
    # 12-18 review: a row queued without a payload gets the retry's own with its claim,
    # so the sweep can send it again (it stayed empty and the attempt was never sent).
    assert before["retry_payload"] is None
    assert row["retry_payload"][retry.CLAIMED] == f.values["attempt"]
    assert open_value(row["retry_payload"]["recipient"]) == f.values["recipient"]
    assert is_sealed(row["retry_payload"]["recipient"]), "kept sealed (R24)"
    assert CANARY not in str(outcome) + repr([r.__dict__ for r in caplog.records])


async def test_a_claim_that_cannot_be_committed_sends_nothing(owned_retry):
    f = owned_retry
    before = f.row()
    f.faults["commit"] = True
    outcome = await retry._do_retry(**f.values)
    assert outcome == {"success": False, "error": "retry_state_unavailable"}
    f.runtime.send.assert_not_awaited()
    assert f.row() == before


@pytest.mark.asyncio
async def test_provider_exception_does_not_disclose_private_details(owned_retry, caplog):
    f = owned_retry
    f.runtime.send.side_effect = RuntimeError(CANARY)
    outcome = await retry._do_retry(**f.values)
    assert outcome["success"] is False
    assert CANARY not in str(outcome) + str(f.row()) + repr([r.__dict__ for r in caplog.records])


@pytest.mark.asyncio
async def test_provider_cancellation_propagates_and_leaves_the_attempt_claimed(owned_retry):
    """The send may have gone out: the attempt stays claimed, and the sweep sends it
    again only once the claim has lapsed."""
    f = owned_retry
    before = f.row()
    f.runtime.send.side_effect = asyncio.CancelledError()
    with pytest.raises(asyncio.CancelledError):
        await retry._do_retry(**f.values)
    row = f.row()
    assert (row["success"], row["status"]) == (before["success"], before["status"])
    assert row["attempt"] == f.values["attempt"] and _later(row["retry_due_at"])
    f.enqueue.assert_not_called()


@pytest.mark.asyncio
async def test_provider_skip_remains_skipped_in_delivery_history(owned_retry):
    f = owned_retry
    f.runtime.send.return_value = DeliveryResult(
        True, NotificationChannel.EMAIL, DeliveryStatus.SKIPPED
    )
    outcome = await retry._do_retry(**f.values)
    assert outcome["success"] is True and f.row()["status"] == "skipped"
    f.enqueue.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["missing_provider", "permanent", "exhausted"])
async def test_final_failure_is_committed_without_an_extra_attempt(owned_retry, failure):
    f = owned_retry
    if failure == "missing_provider":
        f.connection.execute(NotificationProviderRecord.__table__.delete())
        f.connection.commit()
    else:
        f.runtime.send.return_value = DeliveryResult(
            False,
            NotificationChannel.EMAIL,
            DeliveryStatus.FAILED,
            error="forbidden" if failure == "permanent" else "timeout",
        )
    if failure == "exhausted":
        f.change(NotificationDelivery, f.delivery, attempt=4)
        f.values["attempt"] = 5
    outcome = await retry._do_retry(**f.values)
    assert outcome["success"] is False and f.row()["retry_dead_letter"] is True
    assert f.row()["attempt"] == f.values["attempt"]
    f.enqueue.assert_not_called()


@pytest.mark.asyncio
async def test_explicit_platform_retry_cannot_use_a_tenant_provider(owned_retry):
    f = owned_retry
    f.change(NotificationDelivery, f.delivery, organization_id=None)
    f.values["organization_id"] = None
    outcome = await retry._do_retry(**f.values)
    assert outcome["success"] is False
    f.runtime.send.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_retry_before_its_delivery_is_committed_looks_again(owned_retry):
    """the first attempt queues its retry before its sender
    commits the delivery (a long evaluation pass commits at its end); a retry that ran
    first found nothing and was dropped."""
    f = owned_retry
    values = {**f.values, "delivery_id": str(uuid4())}
    outcome = await retry._do_retry(**values)
    assert outcome == {"success": False, "error": "delivery_not_committed", "queued": True}
    f.runtime.send.assert_not_called()
    call = f.enqueue.call_args.kwargs
    assert call["countdown"] == 60 and call["kwargs"]["looked"] == 1
    assert {k: v for k, v in call["kwargs"].items() if k != "looked"} == {
        k: v for k, v in values.items() if k != "looked"
    }


@pytest.mark.asyncio
async def test_a_delivery_never_committed_is_given_up_after_ten_looks(owned_retry):
    f = owned_retry
    values = {**f.values, "delivery_id": str(uuid4()), "looked": retry.UNCOMMITTED_LOOKS}
    outcome = await retry._do_retry(**values)
    assert outcome == {"success": False, "error": "delivery_not_retryable"}
    f.enqueue.assert_not_called()


@pytest.mark.asyncio
async def test_a_committed_delivery_not_retryable_is_not_looked_for_again(owned_retry):
    f = owned_retry
    values = {**f.values, "attempt": f.values["attempt"] + 1}
    outcome = await retry._do_retry(**values)
    assert outcome == {"success": False, "error": "delivery_not_retryable"}
    f.enqueue.assert_not_called()


async def test_a_delivery_committed_while_its_retry_reads_it_is_looked_for_again(
    owned_retry, monkeypatch
):
    """the retry read the eligible row, found none, and
    read again by its id; a delivery its sender committed between the two reads was
    found by the second, judged not retryable, and its retry was lost."""
    f = owned_retry
    saved = f.row()
    f.connection.execute(NotificationDelivery.__table__.delete())
    f.connection.commit()
    factory = retry.AsyncSessionLocal

    @asynccontextmanager
    async def committed_meanwhile():
        async with factory() as db:
            read = db.execute

            async def execute(statement):
                result = await read(statement)
                if f.row() is None:  # its sender commits it now
                    f.connection.execute(NotificationDelivery.__table__.insert().values(**saved))
                    f.connection.commit()
                return result

            db.execute = execute
            yield db

    monkeypatch.setattr(retry, "AsyncSessionLocal", committed_meanwhile)
    outcome = await retry._do_retry(**f.values)
    assert outcome == {"success": False, "error": "delivery_not_committed", "queued": True}
    f.runtime.send.assert_not_called()


# ── G11-1: a retry is recorded with its delivery, and the sweep sends a lost one ──


def _naive(value):
    """SQLite gives the stored time back without its zone (stored in UTC)."""
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    return value.replace(tzinfo=None)


async def test_a_failed_retry_records_its_next_attempt_with_the_delivery(owned_retry):
    f = owned_retry
    f.runtime.send.return_value = DeliveryResult(
        False, NotificationChannel.EMAIL, DeliveryStatus.FAILED, error="timeout"
    )
    before = datetime.now(UTC).replace(tzinfo=None)
    await retry._do_retry(**f.values)
    row = f.row()
    due = _naive(row["retry_due_at"]) - before
    assert timedelta(minutes=4) <= due < timedelta(minutes=5)  # the countdown of attempt 2
    payload = row["retry_payload"]
    assert is_sealed(payload["recipient"]), "kept sealed (R24)"
    assert {**payload, "recipient": open_value(payload["recipient"])} == {
        "provider_id": f.values["provider_id"],
        "recipient": f.values["recipient"],
        "body": f.values["body"],
        "body_html": None,
        "max_retries": 5,
        "organization_id": f.values["organization_id"],
    }
    assert f.enqueue.call_args.kwargs["countdown"] == 240


@pytest.mark.parametrize("ending", ["made", "given up"])
async def test_a_retry_made_or_given_up_clears_its_record(owned_retry, ending):
    f = owned_retry
    f.change(
        NotificationDelivery,
        f.delivery,
        retry_due_at=datetime.now(UTC),
        retry_payload={"recipient": f.values["recipient"]},
    )
    if ending == "given up":
        f.runtime.send.return_value = DeliveryResult(
            False, NotificationChannel.EMAIL, DeliveryStatus.FAILED, error="forbidden"
        )
    await retry._do_retry(**f.values)
    row = f.row()
    assert (row["retry_due_at"], row["retry_payload"]) == (None, None)
    assert row["retry_dead_letter"] is (ending == "given up")


def _lost(f, *, minutes_ago: float, attempt: int = 2, payload: Any = "default") -> None:
    """The delivery's attempt ``attempt`` failed, its retry recorded ``minutes_ago``
    minutes past due and never made."""
    f.change(
        NotificationDelivery,
        f.delivery,
        attempt=attempt,
        retry_due_at=datetime.now(UTC) - timedelta(minutes=minutes_ago),
        retry_payload=(
            retry.retry_payload(
                provider_id=f.values["provider_id"],
                recipient=f.values["recipient"],
                body=f.values["body"],
                body_html=None,
                max_retries=5,
                organization_id=f.values["organization_id"],
            )
            if payload == "default"
            else payload
        ),
    )


async def test_a_retry_whose_attempt_never_came_is_sent_by_the_sweep(owned_retry):
    """a retry lived only in the broker; one it lost
    (or a worker stopped holding) left the delivery failed for good."""
    f = owned_retry
    _lost(f, minutes_ago=20)

    assert await retry._sweep_due_retries() == {"queued": 1, "lost": 0}

    kwargs = f.enqueue.call_args.kwargs["kwargs"]
    assert kwargs == {**f.values, "attempt": 3}
    assert _naive(f.row()["retry_due_at"]) > datetime.now(UTC).replace(tzinfo=None)
    assert await retry._sweep_due_retries() == {"queued": 0, "lost": 0}  # claimed

    outcome = await retry._do_retry(**kwargs)
    assert outcome["success"] is True
    f.runtime.send.assert_awaited_once()
    assert (f.row()["retry_due_at"], f.row()["retry_payload"]) == (None, None)


async def test_a_send_whose_commit_failed_is_recorded_and_not_swept_again(owned_retry):
    """Gate 11 (Medium 9): the provider took the message and the commit recording
    it failed; the row stayed a failed attempt past its due time, and the sweep sent it
    again. A second commit, in a fresh session, records the send."""
    f = owned_retry
    _lost(f, minutes_ago=20, attempt=1)
    f.faults["commit_ok"] = 1  # the attempt's claim
    f.faults["commit"] = 1  # the commit recording the send fails, once

    outcome = await retry._do_retry(**f.values)

    assert outcome == {"success": False, "error": "retry_state_unavailable"}
    row = f.row()
    assert (row["success"], row["attempt"], row["retry_due_at"]) == (True, 2, None)
    assert await retry._sweep_due_retries() == {"queued": 0, "lost": 0}
    f.enqueue.assert_not_called()
    f.runtime.send.assert_awaited_once()


async def test_a_copy_that_takes_the_row_before_the_send_is_recorded_sends_nothing(
    owned_retry, monkeypatch
):
    """12-17 evening logic review (High): the commit recording a send failed, and its
    rollback let the row's lock go; a copy of the same retry waiting on that lock found
    the attempt before this one and sent again before the fresh session recorded the
    send. The attempt is now claimed before it is sent."""
    f = owned_retry
    _lost(f, minutes_ago=20, attempt=1)
    f.faults["commit_ok"] = 1  # the attempt's claim
    f.faults["commit"] = 1  # the commit recording the send fails, once
    record = retry._record_sent_again
    copies: list[dict[str, Any]] = []

    async def _copy_first(*args: Any) -> None:
        # The waiting copy gets the row between the rollback and the fresh session.
        copies.append(await retry._do_retry(**f.values))
        await record(*args)

    monkeypatch.setattr(retry, "_record_sent_again", _copy_first)

    await retry._do_retry(**f.values)

    assert copies == [{"success": False, "error": "delivery_not_retryable"}]
    f.runtime.send.assert_awaited_once()
    row = f.row()
    assert (row["success"], row["attempt"], row["retry_due_at"]) == (True, 2, None)


async def _stopped_holding(f, attempt: int) -> None:
    """The retry task claims ``attempt`` and its worker stops before the send is
    recorded; the claim then lapses."""
    _lost(f, minutes_ago=20, attempt=attempt - 1)
    f.runtime.send.side_effect = asyncio.CancelledError()
    with pytest.raises(asyncio.CancelledError):
        await retry._do_retry(**{**f.values, "attempt": attempt})
    f.runtime.send.side_effect = None
    f.change(
        NotificationDelivery, f.delivery, retry_due_at=datetime.now(UTC) - timedelta(minutes=20)
    )


@pytest.mark.parametrize("attempt", [2, 5])
async def test_an_attempt_a_worker_stopped_holding_is_sent_again(owned_retry, attempt):
    """12-17 late logic review (Medium): the sweep took a claimed attempt for one that ran
    and sent the next one; the last attempt it moved to the dead letters unsent. It now
    sends the claimed attempt again under its own number."""
    f = owned_retry
    await _stopped_holding(f, attempt)

    assert await retry._sweep_due_retries() == {"queued": 1, "lost": 0}

    kwargs = f.enqueue.call_args.kwargs["kwargs"]
    assert kwargs == {**f.values, "attempt": attempt}
    row = f.row()
    assert row["attempt"] == attempt - 1 and retry.CLAIMED not in row["retry_payload"]
    assert row["retry_dead_letter"] is False
    assert await retry._sweep_due_retries() == {"queued": 0, "lost": 0}  # claimed

    assert (await retry._do_retry(**kwargs))["success"] is True
    assert f.runtime.send.await_count == 2
    assert (f.row()["attempt"], f.row()["retry_payload"]) == (attempt, None)


@pytest.mark.parametrize(("attempt", "after"), [(2, {"queued": 1, "lost": 0}), (5, None)])
async def test_an_attempt_sent_again_once_is_not_sent_again_twice(owned_retry, attempt, after):
    """12-18 review (High): every sweep sent an attempt whose worker stopped holding it,
    so a provider that took it while each worker died sent it without end. Sent again
    once and stopped holding again, it counts as sent: the next attempt follows, and
    after the last one the delivery goes to the dead letters."""
    f = owned_retry
    await _stopped_holding(f, attempt)
    assert await retry._sweep_due_retries() == {"queued": 1, "lost": 0}
    kwargs = f.enqueue.call_args.kwargs["kwargs"]
    f.runtime.send.side_effect = asyncio.CancelledError()
    with pytest.raises(asyncio.CancelledError):
        await retry._do_retry(**kwargs)
    f.runtime.send.side_effect = None
    f.change(
        NotificationDelivery, f.delivery, retry_due_at=datetime.now(UTC) - timedelta(minutes=20)
    )
    f.enqueue.reset_mock()

    swept = await retry._sweep_due_retries()

    assert f.runtime.send.await_count == 2
    if after is None:
        assert swept == {"queued": 0, "lost": 1}
        f.enqueue.assert_not_called()
        assert f.row()["retry_dead_letter"] is True
    else:
        assert swept == after
        assert f.enqueue.call_args.kwargs["kwargs"]["attempt"] == attempt + 1


async def test_a_retry_queued_without_a_payload_is_still_sent_again(owned_retry):
    """12-18 review (Medium): a retry queued after its intent's savepoint failed has no
    payload on its row. Its claim recorded none, so a worker stopped before the send
    left an attempt the sweep could not rebuild, and it went to the dead letters."""
    f = owned_retry
    _lost(f, minutes_ago=20, attempt=1, payload=None)
    f.runtime.send.side_effect = asyncio.CancelledError()
    with pytest.raises(asyncio.CancelledError):
        await retry._do_retry(**{**f.values, "attempt": 2})
    f.runtime.send.side_effect = None
    f.change(
        NotificationDelivery, f.delivery, retry_due_at=datetime.now(UTC) - timedelta(minutes=20)
    )

    assert await retry._sweep_due_retries() == {"queued": 1, "lost": 0}
    assert f.enqueue.call_args.kwargs["kwargs"] == {**f.values, "attempt": 2}
    assert f.row()["retry_dead_letter"] is False


async def test_a_recorded_failure_is_not_taken_for_a_claim(owned_retry):
    f = owned_retry
    _lost(f, minutes_ago=20, attempt=1)
    f.runtime.send.return_value = DeliveryResult(
        False, NotificationChannel.EMAIL, DeliveryStatus.FAILED, error="timeout"
    )
    await retry._do_retry(**f.values)
    assert retry.CLAIMED not in f.row()["retry_payload"]
    f.change(
        NotificationDelivery, f.delivery, retry_due_at=datetime.now(UTC) - timedelta(minutes=20)
    )
    f.enqueue.reset_mock()

    assert await retry._sweep_due_retries() == {"queued": 1, "lost": 0}

    assert f.enqueue.call_args.kwargs["kwargs"]["attempt"] == 3
    assert f.row()["attempt"] == 2


async def test_a_late_original_and_the_sweeps_copy_send_once(owned_retry):
    f = owned_retry
    _lost(f, minutes_ago=20)
    await retry._sweep_due_retries()
    copy = f.enqueue.call_args.kwargs["kwargs"]
    original = {**f.values, "attempt": 3}

    assert (await retry._do_retry(**original))["success"] is True
    assert await retry._do_retry(**copy) == {"success": False, "error": "delivery_not_retryable"}
    f.runtime.send.assert_awaited_once()


async def test_a_retry_still_within_its_grace_is_left_to_its_task(owned_retry):
    f = owned_retry
    _lost(f, minutes_ago=5)
    assert await retry._sweep_due_retries() == {"queued": 0, "lost": 0}
    f.enqueue.assert_not_called()


@pytest.mark.parametrize(
    "case",
    [
        "no payload",
        "retries used up",
        "no recipient",
        "provider id no uuid",
        "unknown channel",
    ],
    ids=lambda c: c.replace(" ", "-"),
)
async def test_a_lost_retry_that_cannot_be_rebuilt_goes_to_the_dead_letters(owned_retry, case):
    """The last two: the retry task refuses them and leaves them as they are, so each
    sweep queued them again."""
    f = owned_retry
    if case == "no payload":
        _lost(f, minutes_ago=20, payload=None)
    elif case == "retries used up":
        _lost(f, minutes_ago=20, attempt=5)
    elif case == "no recipient":
        _lost(f, minutes_ago=20, payload={"body": "b", "max_retries": 5})
    elif case == "provider id no uuid":
        _lost(f, minutes_ago=20)
        payload = f.row()["retry_payload"]
        f.change(NotificationDelivery, f.delivery, retry_payload={**payload, "provider_id": "p-1"})
    else:
        _lost(f, minutes_ago=20)
        f.change(NotificationDelivery, f.delivery, channel="carrier-pigeon")

    assert await retry._sweep_due_retries() == {"queued": 0, "lost": 1}
    row = f.row()
    assert row["retry_dead_letter"] is True and row["retry_due_at"] is None
    f.enqueue.assert_not_called()


async def test_a_sweep_the_queue_refuses_leaves_its_claim_to_lapse(owned_retry):
    f = owned_retry
    _lost(f, minutes_ago=20)
    f.enqueue.side_effect = RuntimeError(CANARY)
    assert await retry._sweep_due_retries() == {"queued": 0, "lost": 0}
    row = f.row()
    assert row["retry_dead_letter"] is False and row["retry_due_at"] is not None


def test_the_sweep_runs_every_five_minutes_on_the_default_queue():
    from app.core.celery_app import celery_app

    (entry,) = [
        e
        for e in celery_app.conf.beat_schedule.values()
        if e["task"] == "app.tasks.notification_retry.sweep_due_retries"
    ]
    assert (entry["schedule"], entry["options"]["queue"]) == (300.0, "default")


@pytest.mark.parametrize("state", ["inactive", "deleted", "missing"])
async def test_a_retry_of_an_organization_made_inactive_or_deleted_ends(owned_retry, state):
    """the retry task refuses an inactive or
    deleted organization's retry and leaves it as it is, so every sweep queued it
    again. The sweep ends it in the dead letters."""
    f = owned_retry
    _lost(f, minutes_ago=20)
    if state == "missing":
        f.connection.execute(Organization.__table__.delete().where(Organization.id == f.org))
        f.connection.commit()
    else:
        f.change(
            Organization,
            f.org,
            **({"is_active": False} if state == "inactive" else {"deleted_at": datetime.now(UTC)}),
        )

    assert await retry._sweep_due_retries() == {"queued": 0, "lost": 1}
    f.enqueue.assert_not_called()
    row = f.row()
    assert (row["retry_dead_letter"], row["retry_due_at"], row["retry_payload"]) == (
        True,
        None,
        None,
    )
    assert row["attempt"] == 2  # no attempt is counted that was never made
    assert await retry._sweep_due_retries() == {"queued": 0, "lost": 0}


async def test_a_lost_retry_of_a_deleted_organization_is_not_sent_as_the_platforms(
    owned_retry,
):
    """deleting an organization clears its deliveries'
    organization, and the sweep rebuilt the retry from that: a platform send."""
    f = owned_retry
    _lost(f, minutes_ago=20)
    f.change(NotificationDelivery, f.delivery, organization_id=None)

    assert await retry._sweep_due_retries() == {"queued": 0, "lost": 1}
    f.enqueue.assert_not_called()
    assert f.row()["retry_dead_letter"] is True


async def test_a_claimed_payload_is_one_jsonb_can_hold(owned_retry):
    """12-18 recheck (Medium): a retry queued without a payload on its row claims with
    its own; a NUL in its body (which may be what failed the intent) failed the claim
    in PostgreSQL's JSONB, and the retry was never sent. The send keeps its body."""
    f = owned_retry
    _lost(f, minutes_ago=20, attempt=1, payload=None)
    body = "relay answered \x00 then closed"
    f.runtime.send.side_effect = asyncio.CancelledError()

    with pytest.raises(asyncio.CancelledError):
        await retry._do_retry(**{**f.values, "attempt": 2, "body": body})

    claimed = f.row()["retry_payload"]
    assert claimed[retry.CLAIMED] == 2
    assert "\x00" not in claimed["body"]
    assert claimed["body"] == "relay answered \ufffd then closed"
    assert f.runtime.send.await_args.args[1].body == body


async def test_an_unconfirmed_retry_keeps_its_note_in_the_delivery_history(owned_retry):
    """(Medium)a retry whose SMTP message the relay never confirmed is recorded
    as sent and not sent again; its success cleared the note, so the delivery history
    read it as confirmed. The note stays, as the first send keeps it."""
    from app.services.notification import _SMTP_UNCONFIRMED

    f = owned_retry
    f.runtime.send.return_value = DeliveryResult(
        True, NotificationChannel.EMAIL, DeliveryStatus.SENT, error=_SMTP_UNCONFIRMED
    )

    outcome = await retry._do_retry(**f.values)

    row = f.row()
    assert outcome["success"] is True
    assert (row["success"], row["status"]) == (True, "sent")
    assert row["error_message"] == _SMTP_UNCONFIRMED
    assert row["last_error"] is None
    f.enqueue.assert_not_called()


async def test_a_failed_retry_records_its_next_payload_as_jsonb_holds_it(owned_retry):
    """12-18 (Medium): a retry that failed again recorded its next attempt's
    payload with the body as it came. A NUL in it failed that record in PostgreSQL's
    JSONB and left the claim, so the sweep sent this attempt again in place of the next.
    The next attempt is queued with the body as it came."""
    f = owned_retry
    body = "relay answered \x00 then closed"
    f.runtime.send.return_value = DeliveryResult(
        False, NotificationChannel.EMAIL, DeliveryStatus.FAILED, error="timeout"
    )

    outcome = await retry._do_retry(**{**f.values, "body": body})

    assert outcome["success"] is False and outcome["rescheduled"] is True
    recorded = f.row()["retry_payload"]
    assert retry.CLAIMED not in recorded
    assert recorded["body"] == "relay answered \ufffd then closed"
    assert f.enqueue.call_args.kwargs["kwargs"]["body"] == body
