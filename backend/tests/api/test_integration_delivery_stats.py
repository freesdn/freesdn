# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The Integrations page shows what the delivery log holds (E136).

``last_delivery_at``, ``last_delivery_status`` and the two seven-day counts were read from
columns nothing writes: every integration showed "never delivered" and 0 of 0, one whose
every delivery failed included.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest_asyncio

from app.api.v1.endpoints import integrations as endpoint
from app.models import UserRole
from app.models.core import Organization
from app.models.integrations import Integration
from app.models.webhooks import DeliveryStatus, Webhook, WebhookDelivery


@pytest_asyncio.fixture
async def org(db_session):
    row = Organization(name="Integrations", slug="int-" + uuid4().hex)
    db_session.add(row)
    await db_session.flush()
    return row


async def _integration(db, org, name: str) -> Integration:
    hook = Webhook(
        name=name, url="https://hooks.example.test/x", event_types=["*"], organization_id=org.id
    )
    db.add(hook)
    await db.flush()
    row = Integration(
        organization_id=org.id,
        name=name,
        integration_type="webhook",
        webhook_id=hook.id,
        event_subscriptions=["*"],
        config={},
    )
    db.add(row)
    await db.flush()
    return row


async def _delivered(db, integration, status: DeliveryStatus, ago: timedelta, *, sent=True):
    at = datetime.now(UTC) - ago
    db.add(
        WebhookDelivery(
            webhook_id=integration.webhook_id,
            event_type="alert.fired",
            status=status,
            sent_at=at if sent else None,
            created_at=at,
        )
    )
    await db.flush()
    return at


def _user(org):
    return SimpleNamespace(
        id=uuid4(), organization_id=org.id, role=UserRole.ORG_ADMIN, is_scoped=False
    )


async def _list(db, org):
    reply = await endpoint.list_integrations(
        page=1, per_page=20, integration_type=None, session=db, user=_user(org)
    )
    return {item["name"]: item for item in reply["items"]}


async def test_each_integration_shows_its_own_deliveries(db_session, org):
    n8n = await _integration(db_session, org, "n8n")
    siem = await _integration(db_session, org, "siem")
    await _integration(db_session, org, "unused")
    await _delivered(db_session, n8n, DeliveryStatus.FAILED, timedelta(days=9))
    await _delivered(db_session, n8n, DeliveryStatus.DELIVERED, timedelta(days=2))
    await _delivered(db_session, n8n, DeliveryStatus.DELIVERED, timedelta(hours=3))
    last = await _delivered(db_session, n8n, DeliveryStatus.FAILED, timedelta(minutes=5))
    # Not sent at all, the endpoint was failing: a failure, but no attempt.
    await _delivered(db_session, n8n, DeliveryStatus.FAILED, timedelta(minutes=1), sent=False)
    # The first attempt is under way.
    await _delivered(db_session, n8n, DeliveryStatus.PENDING, timedelta(0), sent=False)
    await _delivered(db_session, siem, DeliveryStatus.DELIVERED, timedelta(hours=1))

    items = await _list(db_session, org)

    assert items["n8n"]["last_delivery_status"] == "failed"
    assert items["n8n"]["last_delivery_at"] == last.isoformat()
    assert (items["n8n"]["delivery_count_7d"], items["n8n"]["success_count_7d"]) == (4, 2)
    assert items["siem"]["last_delivery_status"] == "delivered"
    assert (items["siem"]["delivery_count_7d"], items["siem"]["success_count_7d"]) == (1, 1)
    assert items["unused"]["last_delivery_at"] is None
    assert items["unused"]["last_delivery_status"] is None
    assert (items["unused"]["delivery_count_7d"], items["unused"]["success_count_7d"]) == (0, 0)


async def test_one_integration_and_its_update_answer_the_same(db_session, org):
    row = await _integration(db_session, org, "n8n")
    await _delivered(db_session, row, DeliveryStatus.DELIVERED, timedelta(hours=1))
    listed = (await _list(db_session, org))["n8n"]

    one = await endpoint.get_integration(row.id, session=db_session, user=_user(org))
    assert one == listed

    updated = await endpoint.update_integration(
        row.id,
        endpoint.IntegrationUpdate(description="on call"),
        session=db_session,
        user=_user(org),
    )
    assert updated["last_delivery_status"] == "delivered"
    assert (updated["delivery_count_7d"], updated["success_count_7d"]) == (1, 1)
    assert set(updated) == set(endpoint.IntegrationResponse.model_fields)
