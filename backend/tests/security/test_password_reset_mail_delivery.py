# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Mail goes out through the organization's own notification providers.

The password reset request found the organization's enabled email provider, then
sent through a NotificationService that held no providers: ``send()`` answered
"No provider configured for channel: email", nothing was mailed, and the route
logged "Password reset email sent" all the same (fsdn-lab, 2026-12-10, an SMTP sink
that never saw a message). The automation email, Slack and webhook actions built
the service the same way and failed on every run.
"""

from __future__ import annotations

import logging
import secrets
from contextlib import asynccontextmanager
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints import auth as auth_endpoints
from app.core.config import settings
from app.core.security import get_password_hash
from app.main import app
from app.models.core import Organization, User
from app.models.notification import NotificationProviderRecord
from app.services.automation import ActionType, AutomationEngine
from app.services.notification import (
    DeliveryResult,
    DeliveryStatus,
    NotificationChannel,
    NotificationService,
    SMTPProvider,
)

SMTP_HOST = "smtp.example.test"


async def _user_with_org_smtp(db: AsyncSession) -> User:
    org = Organization(name="Reset mail", slug="reset-mail-" + uuid4().hex)
    db.add(org)
    await db.flush()
    tag = uuid4().hex[:10]
    user = User(
        id=uuid4(),
        email=f"reset-mail-{tag}@example.com",
        username=f"reset-mail-{tag}",
        full_name="Reset Mail",
        hashed_password=get_password_hash("Old-Local-Passw0rd!"),
        role="viewer",
        is_active=True,
        is_verified=True,
        organization_id=org.id,
        auth_provider="local",
    )
    db.add(user)
    db.add(
        NotificationProviderRecord(
            organization_id=org.id,
            name="Organization SMTP",
            channel="email",
            provider_type="smtp",
            is_enabled=True,
            is_verified=True,
            rate_limit_per_hour=0,
            rate_limit_per_day=0,
            config={
                "host": SMTP_HOST,
                "port": 587,
                "use_tls": True,
                "from_email": "freesdn@example.test",
            },
        )
    )
    await db.flush()
    return user


async def test_a_reset_with_no_clear_end_says_it_is_not_sent_again(
    async_client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The server took the mail and never confirmed it: no second one goes out, and who
    reads the log must know that the first may have arrived."""
    user = await _user_with_org_smtp(db_session)

    async def _no_answer(_self: SMTPProvider, _recipient: str, _payload) -> DeliveryResult:  # noqa: ANN001
        error = "Notification provider timed out (the message may have arrived)"
        return DeliveryResult(
            False, NotificationChannel.EMAIL, DeliveryStatus.FAILED, error=error, provider="smtp"
        )

    monkeypatch.setattr(SMTPProvider, "send", _no_answer)

    with caplog.at_level(logging.WARNING, logger="app.api.v1.endpoints.auth"):
        async with _own_address_client() as client:
            await client.post("/api/v1/auth/password/reset-request", json={"email": user.email})

    (said,) = [r.getMessage() for r in caplog.records if "not delivered" in r.getMessage()]
    assert "may have arrived" in said and "not sent again" in said


def _own_address_client() -> AsyncClient:
    """The reset route counts requests per client address; stay clear of other tests'."""
    address = f"198.51.100.{secrets.randbelow(250) + 1}"
    return AsyncClient(
        transport=ASGITransport(app=app, client=(address, 40000)), base_url="http://test"
    )


def _smtp_answering(success: bool, sent: list[tuple[str, str, str]]):
    async def _send(self: SMTPProvider, recipient: str, payload) -> DeliveryResult:  # noqa: ANN001
        sent.append((self.host, recipient, payload.body))
        return DeliveryResult(
            success=success,
            channel=NotificationChannel.EMAIL,
            status=DeliveryStatus.SENT if success else DeliveryStatus.FAILED,
            message_id="m-1" if success else None,
            error=None if success else "SMTP permanent failure (code 550)",
            provider="smtp",
        )

    return _send


async def test_the_reset_link_is_mailed_through_the_organizations_provider(
    async_client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = await _user_with_org_smtp(db_session)
    sent: list[tuple[str, str, str]] = []
    monkeypatch.setattr(SMTPProvider, "send", _smtp_answering(True, sent))

    async with _own_address_client() as client:
        response = await client.post(
            "/api/v1/auth/password/reset-request", json={"email": user.email}
        )

    assert response.status_code == 200, response.text
    assert len(sent) == 1, "the organization's SMTP provider was never handed the mail"
    host, recipient, body = sent[0]
    assert (host, recipient) == (SMTP_HOST, user.email)
    assert "/reset-password?token=" in body


async def test_a_failed_delivery_is_not_taken_for_a_sent_mail(
    async_client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    user = await _user_with_org_smtp(db_session)
    sent: list[tuple[str, str, str]] = []
    monkeypatch.setattr(SMTPProvider, "send", _smtp_answering(False, sent))

    with caplog.at_level(logging.INFO, logger="app.api.v1.endpoints.auth"):
        async with _own_address_client() as client:
            response = await client.post(
                "/api/v1/auth/password/reset-request", json={"email": user.email}
            )

    assert response.status_code == 200, response.text
    assert len(sent) == 1
    said = [r.getMessage() for r in caplog.records if r.name == "app.api.v1.endpoints.auth"]
    assert not any(m.startswith("Password reset email sent") for m in said), (
        "a refused delivery was reported as sent"
    )
    assert any(m.startswith("Password reset link not delivered") for m in said)


@pytest.mark.parametrize("debug", [True, False], ids=["DEBUG on", "DEBUG off"])
@pytest.mark.parametrize("delivered", [None, False, True], ids=["no provider", "refused", "sent"])
async def test_the_reset_link_never_comes_back_in_the_reply(
    async_client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    debug: bool,
    delivered: bool | None,
) -> None:
    """Gate S1: with DEBUG on and no mail set up, the reply used to carry a live
    one-hour reset link for any account, to a caller who need not own it."""
    monkeypatch.setattr(settings, "DEBUG", debug)
    sent: list[tuple[str, str, str]] = []
    user = await _user_with_org_smtp(db_session)
    if delivered is None:
        await db_session.execute(
            update(NotificationProviderRecord)
            .where(NotificationProviderRecord.organization_id == user.organization_id)
            .values(is_enabled=False)
        )
        await db_session.flush()
    else:
        monkeypatch.setattr(SMTPProvider, "send", _smtp_answering(delivered, sent))
    minted: list[str] = []
    real = auth_endpoints.create_access_token

    def _recording(*args: object, **kwargs: object) -> str:
        token = real(*args, **kwargs)  # type: ignore[arg-type]
        minted.append(token)
        return token

    monkeypatch.setattr(auth_endpoints, "create_access_token", _recording)

    async with _own_address_client() as client:
        response = await client.post(
            "/api/v1/auth/password/reset-request", json={"email": user.email}
        )

    assert response.status_code == 200, response.text
    assert minted, "control: a link was made for the account"
    assert response.json() == {"message": "If the email exists, a reset link has been sent"}
    assert not any(token in response.text for token in minted)
    assert len(sent) == (0 if delivered is None else 1)


async def test_an_automation_email_goes_through_the_rules_organizations_provider(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = await _user_with_org_smtp(db_session)
    sent: list[tuple[str, str, str]] = []
    monkeypatch.setattr(SMTPProvider, "send", _smtp_answering(True, sent))

    async def _no_tracking(self: NotificationService, **_kwargs: object) -> None:
        return None

    monkeypatch.setattr(NotificationService, "_track_delivery", _no_tracking)

    @asynccontextmanager
    async def _test_session():
        yield db_session

    monkeypatch.setattr("app.db.async_session_factory", _test_session)
    handler = AutomationEngine()._action_handlers[ActionType.NOTIFY_EMAIL]

    result = await handler(
        {
            "to": "ops@example.com",
            "subject": "Rule fired",
            "body": "a device went down",
            "__context__": {"organization_id": str(user.organization_id)},
        }
    )

    assert result == {"success": True, "error": None}
    assert sent == [(SMTP_HOST, "ops@example.com", "a device went down")]

    refused = await handler({"to": "ops@example.com", "body": "x"})
    assert refused == {"success": False, "error": "no organization context"}
    assert len(sent) == 1


async def test_the_channel_test_goes_through_the_organizations_provider(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Notifications channel test used a service with no providers loaded, so it
    failed for every configured provider (fsdn-lab, 2026-12-11)."""
    from app.api.v1.endpoints import notifications as notifications_ep

    user = await _user_with_org_smtp(db_session)
    user.role = "org_admin"
    sent: list[tuple[str, str, str]] = []
    monkeypatch.setattr(SMTPProvider, "send", _smtp_answering(True, sent))

    reply = await notifications_ep.test_notification_provider(
        test_data=notifications_ep.ProviderTestRequest(
            channel=NotificationChannel.EMAIL, recipient="ops@example.test"
        ),
        session=db_session,
        current_user=user,
    )

    assert reply.success, reply.error
    assert [(host, recipient) for host, recipient, _ in sent] == [(SMTP_HOST, "ops@example.test")]
