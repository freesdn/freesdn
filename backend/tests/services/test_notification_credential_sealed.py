# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A provider setting that holds a credential is never stored in plain text.

When the credential could not be encrypted (a missing or broken key), the provider
was saved with it as written (security review, Low). Nothing is stored now: the
create and the update answer 503 and commit nothing.
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.api.v1.endpoints import notifications as routes
from app.services import notification as nt

CANARY = "https://hooks.example.invalid/owned-webhook-canary"


def _broken(_value: str) -> str:
    raise RuntimeError("no key")


def test_a_credential_that_cannot_be_encrypted_is_never_kept(monkeypatch, caplog) -> None:
    monkeypatch.setattr(nt, "encrypt_credential", _broken)

    with pytest.raises(nt.CredentialNotSealed) as refused:
        nt.NotificationService._encrypt_sensitive_config({"name": "x", "webhook_url": CANARY})

    assert refused.value.args == ("webhook_url",)
    assert CANARY not in caplog.text


def test_a_generic_webhook_url_is_sealed_like_any_webhook_url(monkeypatch, caplog) -> None:
    """12-17 evening logic review (High): a generic webhook keeps its endpoint under
    ``url``, which was never encrypted, so a URL carrying a credential was stored as
    written and never reached the refusal above."""
    sealed = nt.NotificationService._encrypt_sensitive_config({"name": "x", "url": CANARY})
    assert sealed["url"] != CANARY and nt.is_encrypted(sealed["url"])
    assert nt.NotificationService._decrypt_sensitive_config(sealed)["url"] == CANARY

    monkeypatch.setattr(nt, "encrypt_credential", _broken)
    with pytest.raises(nt.CredentialNotSealed) as refused:
        nt.NotificationService._encrypt_sensitive_config({"name": "x", "url": CANARY})
    assert refused.value.args == ("url",)
    assert CANARY not in caplog.text


def test_settings_without_a_credential_need_no_key(monkeypatch) -> None:
    monkeypatch.setattr(nt, "encrypt_credential", _broken)

    plain = {"name": "x", "topic": "owned", "webhook_url": ""}
    assert nt.NotificationService._encrypt_sensitive_config(plain) == plain


@pytest.fixture
def route(monkeypatch):
    monkeypatch.setattr(routes, "_require_admin", lambda _user: None)
    monkeypatch.setattr(routes, "_delivery_org", lambda _user: None)
    monkeypatch.setattr(routes, "org_scope_or_platform", lambda _user: None)
    monkeypatch.setattr(routes, "_assert_may_change_stored_provider", AsyncMock())
    refuse = AsyncMock(side_effect=nt.CredentialNotSealed("webhook_url"))
    monkeypatch.setattr(nt.NotificationService, "create_provider", refuse)
    monkeypatch.setattr(nt.NotificationService, "update_provider", refuse)
    return SimpleNamespace(session=SimpleNamespace(commit=AsyncMock()), user=SimpleNamespace())


async def test_a_create_whose_credential_cannot_be_encrypted_saves_nothing(route) -> None:
    body = routes.ProviderCreateRequest(
        name="Owned hook", provider_type="webhook", config={"url": CANARY}
    )

    with pytest.raises(HTTPException) as answer:
        await routes.create_provider(body, route.session, route.user)

    assert answer.value.status_code == 503
    assert "nothing was saved" in answer.value.detail
    route.session.commit.assert_not_awaited()


async def test_an_update_whose_credential_cannot_be_encrypted_saves_nothing(route) -> None:
    body = routes.ProviderUpdateRequest(config={"url": CANARY})

    with pytest.raises(HTTPException) as answer:
        await routes.update_provider(uuid4(), body, route.session, route.user)

    assert answer.value.status_code == 503
    route.session.commit.assert_not_awaited()
