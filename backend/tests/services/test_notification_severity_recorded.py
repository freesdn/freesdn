# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
# ruff: noqa: F811 - the fixtures imported from the tests beside this one
"""An alert's delivery is recorded with the alert's severity (E125).

Every one was recorded as "info", the critical ones too, so nothing could tell which of
the messages a provider's limit held back should go first.

Real PostgreSQL; the mail provider is a recorder that is over its limit.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

from sqlalchemy import select

from app.models.notification import NotificationDelivery
from app.services.alert_rules import AlertRuleService
from app.services.notification import (
    DeliveryResult,
    DeliveryStatus,
    NotificationChannel,
    NotificationService,
)
from app.tasks import notification_retry as retry
from tests.services.test_alert_fired_announcement import events, rule  # noqa: F401


async def test_an_alerts_delivery_says_how_severe_it_is(db_session, rule, events, monkeypatch):
    async def _send(_recipient: str, _payload: Any) -> DeliveryResult:
        return DeliveryResult(False, NotificationChannel.EMAIL, DeliveryStatus.FAILED, error="429")

    async def _load(self: NotificationService, organization_id: Any = None) -> None:
        self._providers[NotificationChannel.EMAIL] = SimpleNamespace(
            provider_type="smtp", send=_send
        )

    monkeypatch.setattr(NotificationService, "load_providers_from_db", _load)
    monkeypatch.setattr(retry.retry_notification_delivery, "apply_async", lambda **_kw: None)
    rule.severity = "critical"
    rule.notification_channels = {"email": {"to": ["noc@example.test"]}}
    await db_session.flush()
    service = AlertRuleService(db_session)
    assert await service._fire_alert(rule, {"metric": f"m-{uuid4().hex[:8]}"}) is not None
    org = rule.organization_id
    await db_session.commit()

    await service.deliver_fired()

    recorded = await db_session.scalars(
        select(NotificationDelivery.severity).where(NotificationDelivery.organization_id == org)
    )
    assert list(recorded) == ["critical"]
