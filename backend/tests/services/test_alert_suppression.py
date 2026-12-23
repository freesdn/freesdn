# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
# ruff: noqa: F811 - the fixtures imported from the tests beside this one
"""A suppressed alert is quiet while it is suppressed, and an alert like any other
afterwards (E128).

"Suppress" set three columns nothing read: the alert's notification still went out, its
resolution was announced, and once the rule's dedupe window had passed the same condition
fired a new alert with a new notification.

Quiet means that nobody is notified. The event of its resolution goes out at once: an
incident opened elsewhere by ``alert.fired`` is closed by it.

Real PostgreSQL; the bus and the notifications are recorders.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import func, select, update

from app.models.alert_rules import FIRED_ANNOUNCE_KEY, RESOLUTION_ANNOUNCE_KEY, Alert
from app.models.core import User
from app.plugins.sdk import AlertSDK
from app.services.alert_rules import AlertRuleService
from app.tasks import notification_retry as retry
from tests.services.test_alert_fire_retry_after_resolve import fire_retry  # noqa: F401
from tests.services.test_alert_fired_announcement import (  # noqa: F401
    _subject,
    deliveries,
    events,
    rule,
)


async def _fired(db: Any, rule: Any, subject: dict[str, Any]) -> tuple[Any, str]:
    """A new alert, committed, its announcement still owed (the worker stopped)."""
    service = AlertRuleService(db)
    alert = await service._fire_alert(rule, subject)
    assert alert is not None
    service._fired.clear()
    await db.commit()
    return alert.id, alert.title


async def _set(db: Any, alert_id: Any, **values: Any) -> None:
    await db.execute(update(Alert).where(Alert.id == alert_id).values(**values))
    await db.commit()


def _ago(**delta: float) -> datetime:
    return datetime.now(UTC) - timedelta(**delta)


async def test_nothing_is_announced_until_the_suppression_ends(
    db_session, rule, deliveries, events
):
    sent, _ = deliveries
    service = AlertRuleService(db_session)
    alert_id, title = await _fired(db_session, rule, _subject())
    await service.suppress_alert(alert_id, 60, "maintenance")
    await db_session.commit()

    assert await service.deliver_pending_announcements() == 0
    assert sent == [] and events == []

    await _set(db_session, alert_id, suppressed_until=_ago(seconds=1))
    await service.deliver_pending_announcements()

    assert sent == [title]
    assert [e.event_type for e in events] == ["alert.fired"]


async def test_a_resolution_is_published_at_once_and_notified_afterwards(
    db_session, rule, deliveries, events
):
    """E128: the ``alert.resolved`` event waited for the end of the suppression too, up
    to 30 days, with the incident it closes open elsewhere all that time."""
    sent, _ = deliveries
    service = AlertRuleService(db_session)
    alert = await service._fire_alert(rule, _subject())
    assert alert is not None
    alert_id, title = alert.id, alert.title
    await db_session.commit()
    await service.deliver_fired()
    await service.suppress_alert(alert_id, 60, "maintenance")
    assert await service.resolve_alert(alert_id, None) is not None
    await db_session.commit()

    await service.deliver_resolutions()
    await service.deliver_pending_announcements()

    assert [e.event_type for e in events] == ["alert.fired", "alert.resolved"]
    assert sent == [title]

    owed = await service.get_alert(alert_id, fresh=True)
    assert owed is not None
    await _set(
        db_session,
        alert_id,
        suppressed_until=_ago(seconds=1),
        # The first delivery's claim has lapsed by then.
        extra_metadata={**(owed.extra_metadata or {}), RESOLUTION_ANNOUNCE_KEY: 0},
    )
    await service.deliver_pending_announcements()

    assert sent == [title, f"[RESOLVED] {title}"]
    assert [e.event_type for e in events] == ["alert.fired", "alert.resolved"]


async def test_an_alert_over_before_anybody_heard_of_it_is_not_announced(
    db_session, rule, deliveries, events
):
    """Fired and resolved while suppressed: afterwards there is nothing left to say."""
    sent, _ = deliveries
    service = AlertRuleService(db_session)
    alert_id, _title = await _fired(db_session, rule, _subject())
    await service.suppress_alert(alert_id, 60)
    assert await service.resolve_alert(alert_id, None) is not None
    await db_session.commit()
    await service.deliver_resolutions()
    await _set(db_session, alert_id, resolved_at=_ago(hours=1), suppressed_until=_ago(seconds=1))

    await service.deliver_pending_announcements()

    assert sent == [] and events == []
    stored = await service.get_alert(alert_id, fresh=True)
    assert stored is not None
    assert not {FIRED_ANNOUNCE_KEY, RESOLUTION_ANNOUNCE_KEY} & set(stored.extra_metadata or {})


@pytest.mark.parametrize("by_hand", [False, True], ids=["by-itself", "by-an-operator"])
async def test_the_condition_that_returns_stays_suppressed(
    db_session, rule, deliveries, events, by_hand
):
    """E128: a suppressed alert resolved by itself, the condition came back within the
    suppression, and the new alert was announced. An operator's own resolution ends the
    suppression: what comes after it is news."""
    sent, _ = deliveries
    service = AlertRuleService(db_session)
    operator = User(
        username=uuid4().hex,
        email=f"{uuid4().hex}@example.test",
        hashed_password="synthetic",
        role="org_admin",
        organization_id=rule.organization_id,
        is_active=True,
    )
    db_session.add(operator)
    await db_session.flush()
    subject = _subject()
    first = await service._fire_alert(rule, subject)
    assert first is not None
    first_id, title = first.id, first.title
    await db_session.commit()
    await service.deliver_fired()
    await service.suppress_alert(first_id, 60, "maintenance")
    await service.resolve_alert(first_id, operator.id if by_hand else None)
    await _set(db_session, first_id, fired_at=_ago(hours=2))  # past the cooldown
    sent.clear()
    events.clear()

    again = await service._fire_alert(rule, subject)
    assert again is not None and again.id != first_id
    again_id, suppressed = again.id, again.suppressed
    await db_session.commit()
    await service.deliver_fired()

    if by_hand:
        assert not suppressed and sent == [title]
        return
    assert suppressed and again.suppression_reason == "maintenance"
    assert sent == [] and events == []

    # Still there when the suppression ends: announced then.
    await _set(db_session, first_id, suppressed_until=_ago(seconds=1))
    await _set(db_session, again_id, suppressed_until=_ago(seconds=1))
    await service.deliver_pending_announcements()
    assert sent.count(title) == 1
    assert [e.payload["alert_id"] for e in events if e.event_type == "alert.fired"] == [
        str(again_id)
    ]


async def test_a_plugins_finding_that_returns_stays_suppressed(
    db_session, rule, monkeypatch, events
):
    """E128, for the alerts a plugin raises."""
    told: list[str] = []

    async def _tell(self: Any, alert: Any, _rule: Any) -> None:
        told.append(str(alert.id))

    monkeypatch.setattr(AlertSDK, "_notify", _tell)
    monkeypatch.setattr(AlertSDK, "_publish_fired", _tell)
    sdk = AlertSDK("quiet", ["alerts.read", "alerts.write"], rule.organization_id, db_session)
    first = await sdk.create(title="Port 3 is half-duplex", message="m")
    until = datetime.now(UTC) + timedelta(hours=1)
    await _set(db_session, first["id"], status="resolved", suppressed=True, suppressed_until=until)

    second = await sdk.create(title="Port 3 is half-duplex", message="m")

    assert second["deduplicated"] is False
    assert told == [first["id"], first["id"]]
    service = AlertRuleService(db_session)
    stored = await service.get_alert(second["id"], fresh=True)
    assert stored is not None and stored.suppressed_until == until

    # Announced by the sweep once the suppression is over.
    await _set(db_session, second["id"], suppressed_until=_ago(seconds=1))
    await service.deliver_pending_announcements()
    assert [e.payload["alert_id"] for e in events] == [second["id"]]


async def test_a_new_alert_suppressed_before_its_delivery_is_not_announced(
    db_session, rule, deliveries, events
):
    """The check commits the alert, an operator suppresses it, then its delivery runs."""
    sent, _ = deliveries
    service = AlertRuleService(db_session)
    alert = await service._fire_alert(rule, _subject())
    assert alert is not None
    await db_session.commit()
    await _set(
        db_session,
        alert.id,
        suppressed=True,
        suppressed_until=datetime.now(UTC) + timedelta(hours=1),
    )

    await service.deliver_fired()

    assert sent == [] and events == []


@pytest.mark.parametrize("lifted", [False, True], ids=["before-the-pass", "after-the-pass"])
async def test_a_long_suppression_does_not_use_up_the_time_to_announce(
    db_session, rule, deliveries, events, lifted
):
    """An announcement is given up a day after its alert fired. Suppressed for longer, it
    would have been given up before it could be made."""
    sent, _ = deliveries
    service = AlertRuleService(db_session)
    alert_id, title = await _fired(db_session, rule, _subject())
    await _set(
        db_session,
        alert_id,
        fired_at=_ago(days=3),
        suppressed=True,
        suppressed_until=_ago(minutes=1),
    )
    if lifted:  # the pass that lifts expired suppressions ran first
        assert await service.unsuppress_expired() >= 1
        await db_session.commit()

    await service.deliver_pending_announcements()

    assert sent == [title]
    stored = await service.get_alert(alert_id, fresh=True)
    assert stored is not None and FIRED_ANNOUNCE_KEY not in (stored.extra_metadata or {})


async def test_the_condition_seen_while_suppressed_fires_no_new_alert(
    db_session, rule, deliveries, events
):
    sent, _ = deliveries
    service = AlertRuleService(db_session)
    subject = _subject()
    alert_id, _title = await _fired(db_session, rule, subject)
    await _set(
        db_session,
        alert_id,
        fired_at=_ago(hours=5),  # long past the dedupe window and the cooldown
        suppressed=True,
        suppressed_until=datetime.now(UTC) + timedelta(hours=1),
    )

    again = await service._fire_alert(rule, subject)
    await db_session.commit()
    await service.deliver_fired()

    assert again is not None and again.id == alert_id
    assert again.occurrence_count == 2
    count = select(func.count()).select_from(Alert).where(Alert.rule_id == rule.id)
    assert await db_session.scalar(count) == 1
    assert sent == []

    # Afterwards it is an alert like any other: the window has passed, so a new one.
    await _set(db_session, alert_id, suppressed_until=_ago(seconds=1))
    after = await service._fire_alert(rule, subject)
    assert after is not None and after.id != alert_id


async def test_a_retry_of_its_notification_waits(fire_retry):
    """The first try failed before the operator suppressed the alert: the queued retry
    sent it all the same."""
    f = fire_retry
    f.store_alert("firing")
    until = datetime.now(UTC) + timedelta(hours=2)
    async with retry.AsyncSessionLocal() as db:
        await db.execute(
            Alert.__table__.update()
            .where(Alert.__table__.c.id == f.alert)
            .values(suppressed=True, suppressed_until=until)
        )
        await db.commit()

    outcome = await retry._do_retry(**f.values, alert_id=str(f.alert))

    assert outcome["put_off"] is True
    f.runtime.send.assert_not_awaited()
    stored = f.row()
    assert stored["attempt"] == 1 and not stored["retry_dead_letter"]
    assert stored["error_message"] == retry.ALERT_SUPPRESSED
    assert stored["retry_payload"]["alert_id"] == str(f.alert)
    # The sweep takes it once the suppression has ended.
    due = stored["retry_due_at"]
    due = due if due.tzinfo else due.replace(tzinfo=UTC)
    waits = due + timedelta(seconds=retry.RETRY_SWEEP_GRACE_SECONDS)
    assert abs((waits - until).total_seconds()) < 1
