# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The first admin of an install (an unscoped super_admin) can manage webhooks.

Found on the lab (2026-12-10): for that admin ``_org_id`` is None (reads are
platform-wide), and the create route passed None as the new webhook's organization,
which the service refuses, so every create answered 422. The dead-letter routes
compared ``organization_id`` with that None, so they answered 404 for every webhook.
Real PostgreSQL; the routes are called directly, as the delivery tests do.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException

from app.api.v1.endpoints import webhooks as endpoint
from app.core.config import settings
from app.core.dependencies import CurrentUser
from app.models.core import Organization, User
from app.schemas.webhooks import WebhookCreate

HOST = "198.51.100.7"  # an address on the deploy owner's list (no DNS)


async def _principal(db_session, org, *, role="super_admin", scoped=False):
    # A real row: a webhook records who created it.
    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        username=f"wh-{uuid4().hex[:8]}",
        organization_id=org,
        role=role,
        hashed_password="x",
        is_active=True,
    )
    db_session.add(user)
    await db_session.flush()
    return CurrentUser(user=user, permissions=["*"], scoped=scoped)


@pytest_asyncio.fixture
async def org(db_session, monkeypatch):
    monkeypatch.setattr(settings, "WEBHOOK_ALLOWED_HOSTS", HOST)
    row = Organization(name="first admin webhooks", slug=uuid4().hex)
    db_session.add(row)
    await db_session.flush()
    return row


async def _create(db_session, user):
    data = WebhookCreate(name="n8n", url=f"https://{HOST}/hook", event_types=["alert.*"])
    return await endpoint.create_webhook(data, session=db_session, user=user)


async def test_the_first_admin_creates_a_webhook_in_its_own_organization(db_session, org):
    wh = await _create(db_session, await _principal(db_session, org.id))
    assert wh.organization_id == org.id


async def test_the_first_admin_reaches_the_dead_letter_routes(db_session, org):
    user = await _principal(db_session, org.id)
    wh = await _create(db_session, user)
    listed = await endpoint.list_dead_letters(
        wh.id, page=1, per_page=20, session=db_session, user=user
    )
    assert listed["items"] == []
    replayed = await endpoint.replay_all_dead_letters(wh.id, session=db_session, user=user)
    assert replayed["count"] == 0


async def test_an_admin_without_an_organization_is_told_why(db_session, org):
    with pytest.raises(HTTPException) as exc:
        await _create(db_session, await _principal(db_session, None))
    assert exc.value.status_code == 422
    assert "organization" in str(exc.value.detail)


async def test_an_org_admin_still_sees_only_its_own_webhooks(db_session, org):
    wh = await _create(db_session, await _principal(db_session, org.id))
    other = Organization(name="other org", slug=uuid4().hex)
    db_session.add(other)
    await db_session.flush()
    with pytest.raises(HTTPException) as exc:
        await endpoint.list_dead_letters(
            wh.id,
            page=1,
            per_page=20,
            session=db_session,
            user=await _principal(db_session, other.id, role="admin"),
        )
    assert exc.value.status_code == 404
