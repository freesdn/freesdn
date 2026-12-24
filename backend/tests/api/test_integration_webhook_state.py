# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An integration and the webhook that does its sending stay together (E494).

Deleting that webhook on the Webhooks page deleted the integration with it, unasked, and
switching the webhook off left the integration "active" although nothing was sent any more.
Real PostgreSQL, rolled back.
"""

from __future__ import annotations

from types import SimpleNamespace
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import func, select

from app.api.v1.endpoints import integrations, webhooks
from app.models import UserRole
from app.models.core import Organization
from app.models.integrations import Integration
from app.models.webhooks import Webhook
from app.schemas.webhooks import WebhookUpdate


@pytest_asyncio.fixture
async def user(db_session, monkeypatch):
    org = Organization(name="Pairs", slug="pair-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    monkeypatch.setattr(db_session, "commit", db_session.flush)
    return SimpleNamespace(
        id=uuid4(), organization_id=org.id, role=UserRole.ORG_ADMIN, is_scoped=False
    )


async def _webhook(db, user) -> Webhook:
    hook = Webhook(
        name="hook",
        url="https://hooks.example.test/x",
        event_types=["alert.fired"],
        organization_id=user.organization_id,
    )
    db.add(hook)
    await db.flush()
    return hook


async def _integration(db, user) -> Integration:
    row = Integration(
        organization_id=user.organization_id,
        name="Night shift n8n",
        integration_type="n8n",
        webhook_id=(await _webhook(db, user)).id,
        event_subscriptions=["alert.fired"],
        config={},
    )
    db.add(row)
    await db.flush()
    return row


async def _count(db, model, row_id) -> int:
    return await db.scalar(select(func.count()).select_from(model).where(model.id == row_id))


async def test_a_webhook_of_an_integration_is_not_deleted_alone(db_session, user):
    row = await _integration(db_session, user)
    integration_id, webhook_id = row.id, row.webhook_id

    with pytest.raises(HTTPException) as refused:
        await webhooks.delete_webhook(webhook_id, session=db_session, user=user)

    assert refused.value.status_code == 409
    assert "Night shift n8n" in refused.value.detail
    assert await _count(db_session, Webhook, webhook_id) == 1
    assert await _count(db_session, Integration, integration_id) == 1


async def test_the_integrations_own_delete_takes_its_webhook_along(db_session, user):
    row = await _integration(db_session, user)
    integration_id, webhook_id = row.id, row.webhook_id

    await integrations.delete_integration(integration_id, session=db_session, user=user)

    assert await _count(db_session, Webhook, webhook_id) == 0
    assert await _count(db_session, Integration, integration_id) == 0


async def test_a_webhook_of_its_own_is_deleted(db_session, user):
    hook_id = (await _webhook(db_session, user)).id

    await webhooks.delete_webhook(hook_id, session=db_session, user=user)

    assert await _count(db_session, Webhook, hook_id) == 0


async def test_another_organizations_webhook_is_not_found(db_session, user):
    row = await _integration(db_session, user)
    stranger = SimpleNamespace(**{**vars(user), "organization_id": uuid4()})

    with pytest.raises(HTTPException) as refused:
        await webhooks.delete_webhook(row.webhook_id, session=db_session, user=stranger)

    assert refused.value.status_code == 404


async def test_an_integration_says_whether_its_webhook_sends(db_session, user):
    row = await _integration(db_session, user)

    async def shown() -> set[bool]:
        one = await integrations.get_integration(row.id, session=db_session, user=user)
        every = await integrations.list_integrations(
            page=1, per_page=20, integration_type=None, session=db_session, user=user
        )
        return {one["is_enabled"], *(item["is_enabled"] for item in every["items"])}

    assert await shown() == {True}
    await webhooks.disable_webhook(row.webhook_id, session=db_session, user=user)
    assert await shown() == {False}
    await integrations.enable_integration(row.id, session=db_session, user=user)
    assert await shown() == {True}


async def test_an_integration_shows_the_events_its_webhook_sends(db_session, user):
    """E1216: events changed on the Webhooks page were sent, and the integration went on
    showing the ones it was made with; saving its form then put those back."""
    row = await _integration(db_session, user)
    data = WebhookUpdate(event_types=["device.status.changed"])

    await webhooks.update_webhook(row.webhook_id, data, session=db_session, user=user)

    one = await integrations.get_integration(row.id, session=db_session, user=user)
    every = await integrations.list_integrations(
        page=1, per_page=20, integration_type=None, session=db_session, user=user
    )
    assert one["event_subscriptions"] == ["device.status.changed"]
    assert [i["event_subscriptions"] for i in every["items"]] == [["device.status.changed"]]

    changed = await integrations.update_integration(
        row.id,
        integrations.IntegrationUpdate(event_subscriptions=["alert.fired"]),
        session=db_session,
        user=user,
    )
    assert changed["event_subscriptions"] == ["alert.fired"]
