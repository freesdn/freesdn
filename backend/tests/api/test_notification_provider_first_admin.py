# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A notification provider the first admin makes delivers its organization's alerts.

Found on the lab (2026-12-10): an alert rule fired, the bell showed it, and its webhook
channel sent nothing ("Notification attempt failed via webhook"). Every automatic
delivery loads its organization's providers only, and a provider made by the first
admin of an install (an unscoped super_admin) belonged to no organization. Real
PostgreSQL; the provider's transport is replaced by a recorder.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException

from app.api.v1.endpoints import notifications as endpoint
from app.core.config import settings
from app.core.dependencies import CurrentUser
from app.models.core import Organization, User
from app.services.notification import (
    DeliveryResult,
    DeliveryStatus,
    NotificationChannel,
    NotificationService,
)
from app.services.notification_helpers import dispatch_notifications

HOST = "198.51.100.9"  # an address on the deploy owner's list (no DNS)


async def _principal(db_session, org, *, role="super_admin"):
    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        username=f"np-{uuid4().hex[:8]}",
        organization_id=org,
        role=role,
        hashed_password="x",
        is_active=True,
    )
    db_session.add(user)
    await db_session.flush()
    return CurrentUser(user=user, permissions=["*"], scoped=False)


@pytest_asyncio.fixture
async def org(db_session, monkeypatch):
    monkeypatch.setattr(settings, "NOTIFICATION_ALLOWED_HOSTS", HOST)
    row = Organization(name="first admin notifications", slug=uuid4().hex)
    db_session.add(row)
    await db_session.flush()
    return row


@pytest.fixture
def sends(monkeypatch):
    sent: list[UUID] = []

    def build(record):
        async def send(_recipient, _payload):
            sent.append(record.id)
            return DeliveryResult(True, NotificationChannel.WEBHOOK, DeliveryStatus.SENT)

        return SimpleNamespace(provider_type=record.provider_type, send=send)

    monkeypatch.setattr(
        NotificationService, "_build_runtime_provider", MagicMock(side_effect=build)
    )
    return sent


async def test_the_first_admins_provider_delivers_its_organizations_alerts(db_session, org, sends):
    admin = await _principal(db_session, org.id)
    made = await endpoint.create_provider(
        endpoint.ProviderCreateRequest(
            name="lab receiver",
            provider_type="generic_webhook",
            config={"url": f"http://{HOST}/notify"},
            is_enabled=True,
        ),
        session=db_session,
        current_user=admin,
    )
    results = await dispatch_notifications(
        db_session,
        {"webhook": {"url": f"http://{HOST}/alert"}},
        "[INFO] lab rule",
        "fired",
        organization_id=org.id,
    )
    assert [r.success for r in results] == [True]
    assert sends == [UUID(str(made.id))]


async def test_another_organizations_alerts_do_not_use_it(db_session, org, sends):
    admin = await _principal(db_session, org.id)
    await endpoint.create_provider(
        endpoint.ProviderCreateRequest(
            name="lab receiver",
            provider_type="generic_webhook",
            config={"url": f"http://{HOST}/notify"},
            is_enabled=True,
        ),
        session=db_session,
        current_user=admin,
    )
    other = Organization(name="other org", slug=uuid4().hex)
    db_session.add(other)
    await db_session.flush()
    results = await dispatch_notifications(
        db_session, {"webhook": {"url": f"http://{HOST}/alert"}}, "t", "b", organization_id=other.id
    )
    assert not any(r.success for r in results)
    assert sends == []


async def test_a_template_call_without_one_of_its_values_names_it(db_session, org):
    """E1826: the call ended as a server error, and nobody was told which value was missing."""
    admin = await _principal(db_session, org.id)
    call = ("device_offline", "198.51.100.9", {"device_name": "sw-01"}, db_session, admin)
    with pytest.raises(HTTPException) as refused:
        await endpoint.send_template_notification(NotificationChannel.WEBHOOK, *call)
    assert refused.value.status_code == 422 and "device_ip" in refused.value.detail
