# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An alert rule's cooldown is per alert, and an alert counts what it delivered.

Found on the lab (2026-12-10) with a rule for "any device up":
- the cooldown was measured from the rule's last fire, so the rule's alert for one
  device held back the alert for every other device (the form calls it the "wait
  between re-fires");
- ``notifications_sent`` and ``last_notified_at`` were never written, so the Alerts
  and Alert Rules pages said 0 notifications sent for alerts that had been delivered.

Real PostgreSQL; the notification dispatch is replaced by a recorder.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
import pytest_asyncio

from app.models.alert_rules import AlertRule
from app.models.core import Organization
from app.schemas.alert_rules import AlertResponse
from app.services.alert_rules import AlertRuleService
from app.services.notification import DeliveryResult, DeliveryStatus, NotificationChannel


@pytest_asyncio.fixture
async def rule(db_session):
    org = Organization(name="alert cooldown", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    row = AlertRule(
        organization_id=org.id,
        name="any device up",
        cooldown_seconds=300,
        notify_on_resolve=True,
        notification_channels={"webhook": {"enabled": True}},
    )
    db_session.add(row)
    await db_session.flush()
    return row


@pytest.fixture
def deliveries(monkeypatch):
    results = [
        DeliveryResult(True, NotificationChannel.WEBHOOK, DeliveryStatus.SENT),
        DeliveryResult(True, NotificationChannel.EMAIL, DeliveryStatus.SKIPPED),
        DeliveryResult(False, NotificationChannel.SLACK, DeliveryStatus.FAILED),
    ]
    sent: list[str] = []

    async def _dispatch(*, db, channels_config, title, body, organization_id=None, **_kw):
        sent.append(title)
        return list(results)

    class _Bus:
        """Another process receives each event (the firing's must reach one before a
        resolution goes out, G05-8)."""

        async def publish(self, event, *, fanout_required: bool = False) -> None:
            return None

    monkeypatch.setattr("app.services.notification_helpers.dispatch_notifications", _dispatch)
    monkeypatch.setattr("app.services.alert_rules.get_event_bus", lambda: _Bus())
    return sent


async def test_one_devices_alert_does_not_hold_back_anothers(db_session, rule, deliveries):
    """Two series of one rule (two devices on the lab; two metrics here, which the
    fingerprint separates the same way without device rows)."""
    service = AlertRuleService(db_session)
    first = await service._fire_alert(rule, {"metric": f"m-{uuid4().hex[:8]}"})
    second = await service._fire_alert(rule, {"metric": f"m-{uuid4().hex[:8]}"})
    assert first is not None and second is not None
    assert first.id != second.id
    await service.deliver_fired()  # after the caller's commit (G05-8)
    assert len(deliveries) == 2


async def test_the_same_alert_waits_out_its_cooldown_after_a_resolve(db_session, rule, deliveries):
    service = AlertRuleService(db_session)
    device = {"metric": f"m-{uuid4().hex[:8]}"}
    first = await service._fire_alert(rule, device)
    assert first is not None
    await service.resolve_alert(first.id, None)
    assert await service._fire_alert(rule, device) is None


async def test_an_alert_counts_the_notifications_it_delivered(db_session, rule, deliveries):
    """One delivered, one skipped by preferences, one failed: one sent."""
    service = AlertRuleService(db_session)
    alert = await service._fire_alert(rule, {"metric": f"m-{uuid4().hex[:8]}"})
    assert alert is not None
    await service.deliver_fired()  # after the caller's commit (G05-8)
    alert = await service.get_alert(alert.id, fresh=True)
    assert alert is not None
    assert alert.notifications_sent == 1
    assert alert.last_notified_at is not None
    resolved = await service.resolve_alert(alert.id, None)
    await service.deliver_resolutions()  # after the caller's commit
    assert resolved is not None and resolved.notifications_sent == 2
    assert deliveries[-1].startswith("[RESOLVED]")
    # What the resolve endpoint answers, read outside the async session as FastAPI
    # does: counting the resolve notification must not leave a column unloaded.
    body = AlertResponse.model_validate(resolved)
    assert body.notifications_sent == 2 and body.updated_at is not None
