# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A firing notification's retry is not sent once its alert has resolved (G05-8 M4).

A fired alert's notification that failed for a passing reason was retried minutes later
(the queue's backoff), and the alert could resolve in between: the resolve notification
went out first and the late "fired" one read as an alert still open. The retry now
carries the alert it announces (in the queue's arguments and in the payload recorded
with its delivery, so the sweep's copy does too) and ends in the dead letters, unsent,
once that alert has resolved or is gone. A resolve notification names no alert; a retry
queued before this change names none and is sent as before.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.models.alert_rules import Alert, AlertRule, AlertStatus
from app.models.core import Organization
from app.models.notification import NotificationDelivery, NotificationProviderRecord
from app.services import notification_helpers as helpers
from app.services.alert_rules import AlertRuleService
from app.services.notification import DeliveryResult, DeliveryStatus, NotificationChannel
from app.tasks import notification_retry as retry


@pytest.fixture
def fire_retry(monkeypatch):
    engine = create_engine("sqlite://")
    connection = engine.connect()
    connection.exec_driver_sql("ATTACH DATABASE ':memory:' AS core")
    connection.exec_driver_sql("ATTACH DATABASE ':memory:' AS events")
    for model in [Organization, NotificationDelivery, NotificationProviderRecord, Alert]:
        schema = model.__table__.schema
        columns = ", ".join('"' + c.name + '"' for c in model.__table__.columns)
        connection.exec_driver_sql(f"CREATE TABLE {schema}.{model.__tablename__} ({columns})")
    org, delivery, provider, alert = [uuid4() for _ in range(4)]
    connection.execute(
        Organization.__table__.insert().values(
            id=org, name="Fire org", slug=str(org), is_active=True
        )
    )
    connection.execute(
        NotificationDelivery.__table__.insert().values(
            id=delivery,
            organization_id=org,
            channel="email",
            subject="CPU high on core-1",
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
            name="Fire provider",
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
    monkeypatch.setattr(
        retry.NotificationService, "_build_runtime_provider", MagicMock(return_value=runtime)
    )

    opened: list[Session] = []

    @asynccontextmanager
    async def factory():
        with Session(bind=connection, expire_on_commit=False) as session:
            opened.append(session)

            class Database:
                async def execute(self, statement):
                    return session.execute(statement)

                async def commit(self):
                    session.commit()

                async def rollback(self):
                    session.rollback()

            yield Database()

    monkeypatch.setattr(retry, "AsyncSessionLocal", factory)
    enqueue = MagicMock()
    monkeypatch.setattr(retry.retry_notification_delivery, "apply_async", enqueue)

    def store_alert(status: str) -> None:
        connection.execute(
            Alert.__table__.insert().values(
                id=alert, organization_id=org, title="CPU high on core-1", status=status
            )
        )
        connection.commit()

    def set_alert_status(status: str) -> None:
        """Another writer's committed resolve, as the retry's open session sees it."""
        opened[-1].execute(
            Alert.__table__.update().where(Alert.__table__.c.id == alert).values(status=status)
        )

    def row() -> dict[str, Any]:
        with Session(bind=connection) as session:
            item = session.scalar(
                select(NotificationDelivery).where(NotificationDelivery.id == delivery)
            )
            return {c.name: getattr(item, c.name) for c in NotificationDelivery.__table__.columns}

    values = {
        "delivery_id": str(delivery),
        "provider_id": str(provider),
        "channel": "email",
        "recipient": "ops@example.invalid",
        "title": "CPU high on core-1",
        "body": "CPU above 90% for 5 minutes",
        "body_html": None,
        "organization_id": str(org),
        "attempt": 2,
        "max_retries": 5,
    }
    try:
        yield SimpleNamespace(
            values=values,
            alert=alert,
            store_alert=store_alert,
            set_alert_status=set_alert_status,
            row=row,
            runtime=runtime,
            enqueue=enqueue,
        )
    finally:
        connection.close()
        engine.dispose()


@pytest.mark.parametrize("status", [AlertStatus.RESOLVED.value, None])
async def test_a_fire_retry_of_an_alert_resolved_or_gone_is_not_sent(fire_retry, status) -> None:
    f = fire_retry
    if status is not None:
        f.store_alert(status)

    outcome = await retry._do_retry(**f.values, alert_id=str(f.alert))

    assert outcome == {"success": False, "error": "alert_resolved", "dead_letter": True}
    f.runtime.send.assert_not_awaited()
    f.enqueue.assert_not_called()
    stored = f.row()
    assert stored["retry_dead_letter"] is True
    assert stored["error_message"] == retry.ALERT_ENDED
    assert stored["attempt"] == 1, "no further attempt was made"
    assert (stored["retry_due_at"], stored["retry_payload"]) == (None, None)


@pytest.mark.parametrize(
    "status",
    [AlertStatus.FIRING.value, AlertStatus.ACKNOWLEDGED.value, AlertStatus.SUPPRESSED.value],
)
async def test_a_fire_retry_of_an_alert_still_open_is_sent(fire_retry, status) -> None:
    f = fire_retry
    f.store_alert(status)

    outcome = await retry._do_retry(**f.values, alert_id=str(f.alert))

    assert outcome["success"] is True
    f.runtime.send.assert_awaited_once()


async def test_a_retry_naming_no_alert_is_sent_as_before(fire_retry) -> None:
    """A retry queued before this change, or of any other notification, names none."""
    f = fire_retry

    outcome = await retry._do_retry(**f.values)

    assert outcome["success"] is True
    f.runtime.send.assert_awaited_once()


async def test_a_failed_fire_retry_keeps_its_alert_for_the_next(fire_retry) -> None:
    f = fire_retry
    f.store_alert(AlertStatus.FIRING.value)
    f.runtime.send.return_value = DeliveryResult(
        False, NotificationChannel.EMAIL, DeliveryStatus.FAILED, error="timeout"
    )

    outcome = await retry._do_retry(**f.values, alert_id=str(f.alert))

    assert outcome["rescheduled"] is True
    assert f.enqueue.call_args.kwargs["kwargs"]["alert_id"] == str(f.alert)
    assert f.row()["retry_payload"]["alert_id"] == str(f.alert)


async def test_a_retry_looked_for_again_keeps_its_alert(monkeypatch) -> None:
    enqueue = MagicMock()
    monkeypatch.setattr(retry.retry_notification_delivery, "apply_async", enqueue)
    session = SimpleNamespace(
        execute=AsyncMock(return_value=SimpleNamespace(scalar_one_or_none=lambda: None))
    )

    @asynccontextmanager
    async def factory():
        yield session

    monkeypatch.setattr(retry, "AsyncSessionLocal", factory)
    alert = str(uuid4())

    await retry._do_retry(
        delivery_id=str(uuid4()),
        provider_id=None,
        channel="email",
        recipient="ops@example.invalid",
        title="t",
        body="b",
        body_html=None,
        organization_id=None,
        attempt=2,
        max_retries=5,
        alert_id=alert,
    )

    assert enqueue.call_args.kwargs["kwargs"]["alert_id"] == alert


def _swept_row(payload: dict[str, Any]) -> Any:
    return SimpleNamespace(
        id=uuid4(),
        organization_id=None,
        channel="email",
        subject="CPU high on core-1",
        attempt=1,
        retry_payload={
            "provider_id": None,
            "recipient": "ops@example.invalid",
            "body": "b",
            "body_html": None,
            "max_retries": 5,
            "organization_id": None,
            **payload,
        },
    )


def test_the_sweep_s_copy_keeps_the_alert() -> None:
    alert = str(uuid4())
    assert retry._swept_kwargs(_swept_row({"alert_id": alert}))["alert_id"] == alert
    assert "alert_id" not in retry._swept_kwargs(_swept_row({}))


@pytest.mark.parametrize("bad", ["not-an-alert", 7])
def test_the_sweep_does_not_rebuild_a_retry_naming_no_readable_alert(bad) -> None:
    assert retry._swept_kwargs(_swept_row({"alert_id": bad})) is None


def test_a_payload_names_its_alert_only_when_given() -> None:
    base = {
        "provider_id": None,
        "recipient": "r",
        "body": "b",
        "body_html": None,
        "max_retries": 5,
        "organization_id": None,
    }
    assert "alert_id" not in retry.retry_payload(**base)
    assert retry.retry_payload(**base, alert_id="a")["alert_id"] == "a"


async def test_dispatch_hands_the_alert_to_the_recorded_and_queued_retry(monkeypatch) -> None:
    service = MagicMock()
    service.load_providers_from_db = AsyncMock()
    failed = DeliveryResult(
        False, NotificationChannel.EMAIL, DeliveryStatus.FAILED, error="timeout"
    )
    failed.delivery_id = uuid4()
    service.send = AsyncMock(return_value=failed)
    monkeypatch.setattr(helpers, "NotificationService", lambda _db: service)
    queued = MagicMock(return_value=True)
    monkeypatch.setattr(retry, "schedule_retry", queued)
    # Nobody has saved notification preferences (E124).
    monkeypatch.setattr(helpers, "turned_off_by_user", AsyncMock(return_value=None))
    db = MagicMock()
    db.execute = AsyncMock(return_value=SimpleNamespace(rowcount=1))
    alert = uuid4()

    await helpers.dispatch_notifications(
        db, {"email": {"to": ["ops@example.invalid"]}}, "s", "b", uuid4(), alert_id=alert
    )

    assert queued.call_args.kwargs["alert_id"] == str(alert)
    (statement,) = [call.args[0] for call in db.execute.await_args_list]
    assert statement.compile().params["retry_payload"]["alert_id"] == str(alert)


async def test_dispatch_without_an_alert_queues_as_before(monkeypatch) -> None:
    service = MagicMock()
    service.load_providers_from_db = AsyncMock()
    failed = DeliveryResult(
        False, NotificationChannel.EMAIL, DeliveryStatus.FAILED, error="timeout"
    )
    failed.delivery_id = uuid4()
    service.send = AsyncMock(return_value=failed)
    monkeypatch.setattr(helpers, "NotificationService", lambda _db: service)
    queued = MagicMock(return_value=True)
    monkeypatch.setattr(retry, "schedule_retry", queued)
    # Nobody has saved notification preferences (E124).
    monkeypatch.setattr(helpers, "turned_off_by_user", AsyncMock(return_value=None))
    db = MagicMock()
    db.execute = AsyncMock(return_value=SimpleNamespace(rowcount=1))

    await helpers.dispatch_notifications(
        db, {"email": {"to": ["ops@example.invalid"]}}, "s", "b", uuid4()
    )

    assert queued.call_args.kwargs["alert_id"] is None
    (statement,) = [call.args[0] for call in db.execute.await_args_list]
    assert "alert_id" not in statement.compile().params["retry_payload"]


async def test_the_alert_path_names_the_alert_for_a_firing_only(db_session, monkeypatch) -> None:
    """A firing notification names its alert; the resolve notification names none (a
    resolve sent late still reads true)."""
    org = Organization(name="fire retry", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    rule = AlertRule(
        organization_id=org.id,
        name="disk full",
        cooldown_seconds=300,
        notify_on_resolve=True,
        notification_channels={"webhook": {"enabled": True}},
    )
    db_session.add(rule)
    await db_session.flush()
    named: list[tuple[str, Any]] = []

    async def _dispatch(*, title, alert_id=None, **_kw):
        named.append((title, alert_id))
        return [DeliveryResult(True, NotificationChannel.WEBHOOK, DeliveryStatus.SENT)]

    monkeypatch.setattr("app.services.notification_helpers.dispatch_notifications", _dispatch)

    class _Bus:
        async def publish(self, event: Any, *, fanout_required: bool = False) -> None:
            return None

    monkeypatch.setattr("app.services.alert_rules.get_event_bus", lambda: _Bus())
    service = AlertRuleService(db_session)
    alert = await service._fire_alert(rule, {"metric": f"m-{uuid4().hex[:8]}"})
    assert alert is not None
    alert_id, title = alert.id, alert.title
    service._fired.clear()
    await db_session.commit()
    assert await service.resolve_alert(alert_id, None) is not None
    await service.deliver_pending_announcements()

    assert named == [(title, alert_id), (f"[RESOLVED] {title}", None)]


async def test_an_alert_resolved_during_the_provider_lookup_is_not_announced_as_firing(
    fire_retry, monkeypatch
) -> None:
    """12-17 evening logic review (Medium): the alert was checked before the provider
    lookup only; resolved and announced meanwhile, it was then announced as firing."""
    f = fire_retry
    f.store_alert(AlertStatus.FIRING.value)

    def _looked_up(_record: Any) -> Any:
        f.set_alert_status(AlertStatus.RESOLVED.value)
        return f.runtime

    monkeypatch.setattr(
        retry.NotificationService, "_build_runtime_provider", MagicMock(side_effect=_looked_up)
    )

    outcome = await retry._do_retry(**f.values, alert_id=str(f.alert))

    assert outcome == {"success": False, "error": "alert_resolved", "dead_letter": True}
    f.runtime.send.assert_not_awaited()
    stored = f.row()
    assert stored["retry_dead_letter"] is True
    assert stored["error_message"] == retry.ALERT_ENDED
    assert stored["attempt"] == 1, "no further attempt was made"
    assert (stored["retry_due_at"], stored["retry_payload"]) == (None, None)
