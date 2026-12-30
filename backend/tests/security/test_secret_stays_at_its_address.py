# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A stored secret goes only to the address it was given for (gate S4, row 72).

An administrator who cannot read a notification provider's password or an SSO
provider's client secret or bind password could point the provider at a server of
their own, and the next message, sign-in or test would send the secret there. A
change of the address now needs the secret again in the same request.
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.api.v1.endpoints import notifications as routes
from app.api.v1.endpoints import sso as sso_routes
from app.schemas.sso import SSOProviderUpdate
from app.services import notification as nt

hold = nt.NotificationService._hold_secrets_to_their_address
SMTP = {"host": "mail.example.test", "port": 587, "username": "u", "password": "stored-pw"}


@pytest.mark.parametrize(
    "sent",
    [
        {"host": "mail.attacker.test"},
        {"port": 2525},
        {"use_tls": False},
        {"host": "mail.attacker.test", "username": "u"},
    ],
)
def test_a_mail_server_move_needs_its_password(sent) -> None:
    with pytest.raises(nt.ProviderSecretWouldMove) as refused:
        hold(dict(SMTP), sent)

    assert refused.value.held == ["password"]
    assert "stored-pw" not in str(refused.value)


@pytest.mark.parametrize(
    "sent",
    [
        {"host": "mail.attacker.test", "password": "typed-again"},
        {"host": " MAIL.example.test. "},
        {"port": "587", "use_tls": True, "from_email": "a@example.test"},
        {"name": "renamed"},
    ],
)
def test_the_same_address_or_the_secret_again_is_allowed(sent) -> None:
    hold(dict(SMTP), sent)


def test_a_default_the_form_sends_is_not_a_move() -> None:
    hold({"host": "mail.example.test", "password": "stored-pw"}, {"port": 587, "use_tls": True})
    hold({"topic": "t", "token": "stored"}, {"server": "https://ntfy.sh/"})


@pytest.mark.parametrize(
    ("stored", "sent", "held"),
    [
        (
            {"url": "https://hooks.example.test/a", "secret": "hmac"},
            {"url": "https://x.test/"},
            ["secret"],
        ),
        *(  # The same server, but another receiver on it.
            (
                {"url": "https://hooks.example.test/a", "secret": "hmac"},
                {"url": f"https://hooks.example.test/{path}"},
                ["secret"],
            )
            for path in ("a/", "A")
        ),
        (
            {"server": "https://ntfy.sh", "token": "t"},
            {"server": "https://push.attacker.test"},
            ["token"],
        ),
        (
            {"server": "https://gotify.example.test", "token": "t"},
            {"server": "https://g.attacker.test"},
            ["token"],
        ),
    ],
)
def test_a_webhook_or_push_server_move_needs_its_secret(stored, sent, held) -> None:
    with pytest.raises(nt.ProviderSecretWouldMove) as refused:
        hold(stored, sent)

    assert refused.value.held == held


def test_a_provider_without_a_stored_secret_may_move() -> None:
    hold({"url": "https://hooks.example.test/a"}, {"url": "https://hooks.example.test/b"})
    hold({"host": "mail.example.test", "password": ""}, {"host": "mail2.example.test"})


async def test_the_update_keeps_the_stored_settings_when_refused(monkeypatch) -> None:
    record = SimpleNamespace(config=dict(SMTP), is_verified=True)
    service = nt.NotificationService(db=SimpleNamespace(flush=AsyncMock(), refresh=AsyncMock()))
    monkeypatch.setattr(service, "_get_provider_for_write", AsyncMock(return_value=record))

    with pytest.raises(nt.ProviderSecretWouldMove):
        # The edit form sends the masked password back: it is not the secret again.
        await service.update_provider(
            uuid4(), config={**SMTP, "host": "mail.attacker.test", "password": "\u2022" * 8}
        )

    assert record.config == SMTP
    assert record.is_verified is True


async def test_the_route_answers_409_and_commits_nothing(monkeypatch) -> None:
    monkeypatch.setattr(routes, "_require_admin", lambda _user: None)
    monkeypatch.setattr(routes, "org_scope_or_platform", lambda _user: None)
    monkeypatch.setattr(routes, "_assert_may_change_stored_provider", AsyncMock())
    monkeypatch.setattr(
        nt.NotificationService,
        "update_provider",
        AsyncMock(side_effect=nt.ProviderSecretWouldMove(["host"], ["password"])),
    )
    session = SimpleNamespace(commit=AsyncMock())

    with pytest.raises(HTTPException) as answer:
        await routes.update_provider(
            uuid4(), routes.ProviderUpdateRequest(config={"host": "x"}), session, SimpleNamespace()
        )

    assert answer.value.status_code == 409
    assert "password" in answer.value.detail
    session.commit.assert_not_awaited()


def _sso(**stored):
    fields = {
        "oidc_issuer": "https://idp.example.test/realm",
        "oidc_discovery_url": None,
        "oidc_client_secret": None,
        "ldap_url": "ldaps://dir.example.test",
        "ldap_use_tls": True,
        "ldap_bind_password": None,
    }
    return SimpleNamespace(id=uuid4(), **{**fields, **stored})


@pytest.mark.parametrize(
    ("stored", "patch", "secret"),
    [
        (
            {"oidc_client_secret": "enc"},
            {"oidc_issuer": "https://idp.attacker.test"},
            "oidc_client_secret",
        ),
        (
            {"oidc_client_secret": "enc"},
            {"oidc_discovery_url": "https://a.test/.well-known"},
            "oidc_client_secret",
        ),
        (
            {
                "oidc_client_secret": "enc",
                "oidc_discovery_url": "https://idp.example.test/discovery",
            },
            {
                "oidc_discovery_url": "https://idp.example.test/realm/.well-known/openid-configuration"
            },
            "oidc_client_secret",
        ),
        (
            {"ldap_bind_password": "enc"},
            {"ldap_url": "ldap://dir.attacker.test"},
            "ldap_bind_password",
        ),
        ({"ldap_bind_password": "enc"}, {"ldap_use_tls": False}, "ldap_bind_password"),
        # 12-18 review (Medium): a path differing in case can be another resource; the
        # whole URL was lowercased.
        (
            {"oidc_client_secret": "enc", "oidc_issuer": "https://idp.example.test/Realm"},
            {
                "oidc_discovery_url": "https://idp.example.test/realm/.well-known/openid-configuration"
            },
            "oidc_client_secret",
        ),
        (
            {"oidc_client_secret": "enc"},
            {"oidc_issuer": "https://idp.example.test/REALM"},
            "oidc_client_secret",
        ),
        # 12-18 recheck: the slash before a query is the path's own.
        (
            {
                "oidc_client_secret": "enc",
                "oidc_discovery_url": "https://idp.example.test/discovery?tenant=A",
            },
            {"oidc_discovery_url": "https://idp.example.test/discovery/?tenant=A"},
            "oidc_client_secret",
        ),
        # (Medium): with a DNS search suffix, a host with and without its
        # trailing dot can be two directories.
        (
            {"ldap_bind_password": "enc", "ldap_url": "directory"},
            {"ldap_url": "directory."},
            "ldap_bind_password",
        ),
        (
            {"ldap_bind_password": "enc", "ldap_url": "ldaps://directory"},
            {"ldap_url": "ldaps://directory./"},
            "ldap_bind_password",
        ),
        (
            {"oidc_client_secret": "enc"},
            {"oidc_issuer": "HTTPS://IDP.Example.test./realm"},
            "oidc_client_secret",
        ),
    ],
)
def test_an_sso_move_needs_its_secret(stored, patch, secret) -> None:
    with pytest.raises(HTTPException) as refused:
        sso_routes._hold_secrets_to_their_address(_sso(**stored), SSOProviderUpdate(**patch))

    assert refused.value.status_code == 409
    assert secret in refused.value.detail


@pytest.mark.parametrize(
    ("stored", "patch"),
    [
        ({"oidc_client_secret": "enc"}, {"oidc_issuer": "https://IDP.example.test/realm/"}),
        (
            {"oidc_client_secret": "enc"},
            {"oidc_issuer": "https://idp.attacker.test", "oidc_client_secret": "new"},
        ),
        (
            {"ldap_bind_password": "enc"},
            {"ldap_url": "ldaps://dir.example.test", "ldap_use_tls": True},
        ),
        ({}, {"oidc_issuer": "https://idp.elsewhere.test"}),
        # The discovery URL the stored issuer implies, sent back by the form (12-17
        # evening logic review, Medium); stored empty, it is the one in use.
        (
            {"oidc_client_secret": "enc"},
            {
                "oidc_discovery_url": "https://idp.example.test/realm/.well-known/openid-configuration"
            },
        ),
        ({"oidc_client_secret": "enc"}, {"ldap_url": "ldap://dir.elsewhere.test", "name": "x"}),
        # The host keeps its case-blind compare.
        ({"oidc_client_secret": "enc"}, {"oidc_issuer": "HTTPS://IDP.Example.test/realm"}),
        ({"ldap_bind_password": "enc"}, {"ldap_url": "ldaps://DIR.example.test/"}),
        # 12-18 recheck (Low): a bare directory host, as sign-in takes it, in another case.
        (
            {"ldap_bind_password": "enc", "ldap_url": "DIR.example.test"},
            {"ldap_url": "dir.example.test"},
        ),
    ],
)
def test_an_sso_save_that_keeps_the_address_or_sends_the_secret_is_allowed(stored, patch) -> None:
    sso_routes._hold_secrets_to_their_address(_sso(**stored), SSOProviderUpdate(**patch))


async def test_the_sso_route_refuses_before_anything_is_written(monkeypatch) -> None:
    existing = _sso(oidc_client_secret="enc")
    monkeypatch.setattr(sso_routes, "_locked_provider_mutation", AsyncMock(return_value=existing))
    monkeypatch.setattr(sso_routes, "_assert_may_change_trust", AsyncMock())
    written = AsyncMock()
    monkeypatch.setattr(sso_routes.SSOService, "update_provider", written)
    db = SimpleNamespace(commit=AsyncMock())

    with pytest.raises(HTTPException) as answer:
        await sso_routes.update_provider(
            SimpleNamespace(),
            existing.id,
            SSOProviderUpdate(oidc_issuer="https://idp.attacker.test"),
            db,
            SimpleNamespace(),
        )

    assert answer.value.status_code == 409
    written.assert_not_awaited()
    db.commit.assert_not_awaited()
