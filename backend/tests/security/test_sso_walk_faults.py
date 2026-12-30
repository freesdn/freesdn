# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What the walk with a real Keycloak and a real LDAP server found (2026-12-26).

E1353: an account was bound to a person's name in the directory (DN): renamed or moved to
another department they were locked out, and whoever got the name later got the account.
E1354: a page opened under another address than the public one answered that its error text
is hidden. E1355: with the provider down, the person was sent to a made-up address. E1358: a
pasted text that is no certificate was taken, and the reason of the failure hidden.

E1548 (2026-12-27): an account still bound to the name went over to the id of whoever had the
name by then: a new colleague called like one who left got that account, with its role.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException
from sqlalchemy import func, select

from app.api.v1.endpoints import sso as api
from app.core.config import settings
from app.core.url_secrets import reply_text
from app.models.core import Organization, User
from app.models.sso import SSOProtocol, SSOProvider, SSOProviderStatus
from app.schemas.sso import (
    SSOAuthorizeRequest,
    SSOProviderCreate,
    SSOProviderResponse,
    SSOProviderUpdate,
)
from app.services import sso
from app.services.sso import SSOAuthError, SSOConfigError, SSOService, SSOUnavailableError

HIRED = "uid=lena,ou=sales,dc=example"
MOVED = "uid=lena,ou=support,dc=example"
LASTING = "entryuuid=597ae2f6-16a6-1027-98f4-d28b5365dc14"
OTHERS = "entryuuid=00000000-16a6-1027-98f4-d28b5365dc14"


@pytest.fixture
async def ldap(db_session: Any) -> SSOProvider:
    org = Organization(name="walk", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    provider = SSOProvider(
        id=uuid4(),
        organization_id=org.id,
        name="Directory",
        slug=uuid4().hex,
        protocol=SSOProtocol.LDAP,
        status=SSOProviderStatus.ACTIVE,
        jit_provisioning=True,
        default_role="viewer",
        attribute_mapping={},
        role_mapping={},
    )
    db_session.add(provider)
    await db_session.commit()
    return provider


async def _signs_in(
    db: Any,
    provider: SSOProvider,
    dn: str,
    lasting: str | None,
    email: str | None = "lena@example.com",
    since: datetime | None = None,
) -> User:
    user = await SSOService(db)._provision_or_update_user(
        provider,
        {"email": email, "username": "lena"} if email else {"username": "lena"},
        {"dn": dn},
        lasting_subject=lasting,
        **({"in_directory_since": since} if since else {}),
    )
    await db.commit()
    return user


async def test_a_person_moved_in_the_directory_keeps_the_account(
    db_session: Any, ldap: SSOProvider
) -> None:
    first = await _signs_in(db_session, ldap, HIRED, LASTING)
    assert first.external_id == LASTING

    again = await _signs_in(db_session, ldap, MOVED, LASTING)

    assert again.id == first.id
    assert await db_session.scalar(select(func.count()).select_from(User)) == 1


async def test_an_account_bound_to_the_name_is_bound_to_the_id_at_its_next_sign_in(
    db_session: Any, ldap: SSOProvider
) -> None:
    before = await _signs_in(db_session, ldap, HIRED, None)
    assert before.external_id == HIRED

    assert (await _signs_in(db_session, ldap, HIRED, LASTING)).id == before.id
    assert (await _signs_in(db_session, ldap, MOVED, LASTING)).id == before.id
    assert before.external_id == LASTING


@pytest.mark.parametrize("email", ["lena@example.com", "lena.new@example.com"])
async def test_the_next_person_with_the_name_does_not_get_the_account(
    db_session: Any, ldap: SSOProvider, email: str
) -> None:
    first = await _signs_in(db_session, ldap, HIRED, LASTING)
    if email == first.email:
        with pytest.raises(SSOAuthError, match="exists already"):
            await _signs_in(db_session, ldap, HIRED, OTHERS, email)
    else:
        other = await _signs_in(db_session, ldap, HIRED, OTHERS, email)
        assert other.id != first.id
        assert other.external_id == OTHERS


@pytest.fixture
async def left(db_session: Any, ldap: SSOProvider) -> User:
    """An administrator who left: the account is bound to the name in the directory."""
    account = await _signs_in(db_session, ldap, HIRED, None)
    account.role = "org_admin"
    account.last_login = datetime.now(UTC) - timedelta(days=200)
    await db_session.commit()
    return account


@pytest.mark.parametrize("lasting", [LASTING, None])
async def test_a_new_colleague_with_the_name_and_address_gets_no_account_of_before(
    db_session: Any, ldap: SSOProvider, left: User, lasting: str | None
) -> None:
    seen = left.last_login
    with pytest.raises(SSOAuthError):
        await _signs_in(
            db_session, ldap, HIRED, lasting, since=datetime.now(UTC) - timedelta(days=3)
        )
    await db_session.rollback()

    await db_session.refresh(left)
    assert (left.external_id, left.last_login) == (HIRED, seen)
    assert await db_session.scalar(select(func.count()).select_from(User)) == 1


async def test_a_new_colleague_with_the_name_and_another_address_gets_an_own_account(
    db_session: Any, ldap: SSOProvider, left: User
) -> None:
    hired = datetime.now(UTC) - timedelta(days=3)
    other = await _signs_in(db_session, ldap, HIRED, OTHERS, "lena.new@example.com", hired)

    assert other.id != left.id
    assert (other.role, other.external_id, left.external_id) == ("viewer", OTHERS, HIRED)


@pytest.mark.parametrize("long_there", [True, False], ids=["made before", "not told"])
async def test_another_address_under_the_name_waits_for_an_administrator(
    db_session: Any, ldap: SSOProvider, left: User, long_there: bool
) -> None:
    """Somebody else who was renamed, or the same person with a new address: nobody can tell."""
    since = datetime.now(UTC) - timedelta(days=900) if long_there else None
    address = "lena.new@example.com"
    with pytest.raises(SSOAuthError) as refused:
        await _signs_in(db_session, ldap, HIRED, LASTING, address, since)
    assert refused.value.why == "account_address_differs"
    await db_session.rollback()
    await db_session.refresh(left)
    await db_session.refresh(ldap)
    assert left.external_id == HIRED

    left.email = address  # what an administrator does when it is the same person
    await db_session.commit()
    assert (await _signs_in(db_session, ldap, HIRED, LASTING, address, since)).id == left.id
    assert left.external_id == LASTING


async def test_the_person_of_the_account_keeps_it(
    db_session: Any, ldap: SSOProvider, left: User
) -> None:
    since = datetime.now(UTC) - timedelta(days=900)
    assert (
        await _signs_in(db_session, ldap, HIRED, LASTING, "Lena@Example.com", since)
    ).id == left.id
    assert (left.external_id, left.role) == (LASTING, "org_admin")


async def test_with_no_address_the_time_of_the_entry_has_to_speak_for_the_person(
    db_session: Any, ldap: SSOProvider, left: User
) -> None:
    with pytest.raises(SSOAuthError) as refused:
        await _signs_in(db_session, ldap, HIRED, LASTING, None)
    assert refused.value.why == "account_address_differs"
    await db_session.rollback()
    await db_session.refresh(left)
    await db_session.refresh(ldap)

    since = datetime.now(UTC) - timedelta(days=900)
    assert (await _signs_in(db_session, ldap, HIRED, LASTING, None, since)).id == left.id


async def test_bound_to_the_id_neither_address_nor_time_matters(
    db_session: Any, ldap: SSOProvider, left: User
) -> None:
    left.external_id = LASTING
    await db_session.commit()
    now = datetime.now(UTC)
    assert (
        await _signs_in(db_session, ldap, HIRED, LASTING, "lena.new@example.com", now)
    ).id == left.id


async def test_the_id_counts_more_than_the_name(db_session: Any, ldap: SSOProvider) -> None:
    """Two accounts: one bound to Lena's id, one still to the name she has now."""
    lena = await _signs_in(db_session, ldap, HIRED, LASTING)
    earlier = await _signs_in(db_session, ldap, MOVED, None, "somebody@example.com")
    assert earlier.id != lena.id

    assert (await _signs_in(db_session, ldap, MOVED, LASTING)).id == lena.id
    assert earlier.external_id == MOVED


async def test_a_deleted_account_is_found_by_the_id_too(
    db_session: Any, ldap: SSOProvider, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Else a person whose account was deleted gets a new, active one after a move."""
    monkeypatch.setattr(sso, "announce_waiting_account", AsyncMock())
    account = await _signs_in(db_session, ldap, HIRED, LASTING)
    account.deleted_at = datetime.now(UTC)
    await db_session.commit()

    with pytest.raises(SSOAuthError):
        await _signs_in(db_session, ldap, MOVED, LASTING, "lena.new@example.com")

    made = await db_session.scalar(select(User).where(User.deleted_at.is_(None)))
    assert made is None or made.is_active is False


def _oidc(**fields: Any) -> SSOProvider:
    values = {
        "id": uuid4(),
        "protocol": SSOProtocol.OIDC,
        "status": SSOProviderStatus.ACTIVE,
        "oidc_issuer": "https://idp.example.com/realms/lab",
        "oidc_client_id": "freesdn",
        "extra_settings": {},
        **fields,
    }
    return SSOProvider(**values)


def _answers(monkeypatch: pytest.MonkeyPatch, answer: Any) -> list[str]:
    asked: list[str] = []

    async def _request(_method: str, url: str, **_kw: Any) -> httpx.Response:
        asked.append(url)
        if isinstance(answer, Exception):
            raise answer
        return httpx.Response(answer, json={})

    monkeypatch.setattr(sso, "safe_http_request", _request)
    return asked


@pytest.mark.parametrize("answer", [503, 404, 200, httpx.ConnectError("no route")])
async def test_with_the_provider_down_nobody_is_sent_anywhere(
    monkeypatch: pytest.MonkeyPatch, answer: Any
) -> None:
    asked = _answers(monkeypatch, answer)
    monkeypatch.setattr(SSOService, "get_provider_by_slug", AsyncMock(return_value=_oidc()))
    db = SimpleNamespace(add=lambda _row: pytest.fail("a sign-in was begun"))

    with pytest.raises(HTTPException) as refused:
        await api.oidc_authorize(
            SSOAuthorizeRequest(provider_slug="lab", redirect_uri="https://any.example/"), db
        )

    assert refused.value.status_code == 502
    assert "could not read its settings" in refused.value.detail
    assert len(asked) == 1


async def test_with_the_provider_down_the_code_goes_nowhere(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The client secret went to a made-up path with it."""
    asked = _answers(monkeypatch, 503)
    service = SSOService(SimpleNamespace())  # type: ignore[arg-type]
    session = SimpleNamespace(provider_id=uuid4(), nonce="n", redirect_uri="")
    monkeypatch.setattr(service, "_validate_sso_session", AsyncMock(return_value=session))
    monkeypatch.setattr(service, "get_provider", AsyncMock(return_value=_oidc()))

    with pytest.raises(SSOUnavailableError, match="could not read its settings"):
        await service.oidc_callback("state", "code")

    assert asked == ["https://idp.example.com/realms/lab/.well-known/openid-configuration"]


def test_another_address_is_told_which_one_works(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "PUBLIC_BASE_URL", "https://sdn.example.com:8443/")
    with pytest.raises(SSOConfigError) as refused:
        SSOService._validate_redirect_uri(_oidc(), "https://10.250.9.20/auth/sso/callback")
    shown = reply_text(refused.value)
    assert "works under https://sdn.example.com:8443 only" in shown
    assert "allowed_redirect_uris" in shown


@pytest.mark.parametrize(
    "pem", ["not a certificate", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"]
)
async def test_a_pasted_text_that_is_no_certificate_is_refused_in_words(pem: str) -> None:
    body = SSOProviderCreate(
        organization_id=uuid4(),
        name="Directory",
        slug="dir",
        protocol="ldap",
        ldap_url="ldaps://dir.example.com",
        ldap_tls_ca_cert=pem,
    )
    who = SimpleNamespace(id=uuid4(), organization_id=uuid4(), role="super_admin")
    with pytest.raises(HTTPException) as refused:
        await api.create_provider(body, SimpleNamespace(), who)
    assert refused.value.status_code == 422
    assert "cannot be read" in refused.value.detail

    # One stored before: its test says so too, and no sign-in goes on without it.
    monkey = SSOProvider(**{**_LDAPS, "ldap_tls_ca_cert": pem})
    answer = await SSOService(SimpleNamespace())._test_ldap(monkey)  # type: ignore[arg-type]
    assert (answer.success, answer.message) == (False, sso.UNREADABLE_CA)


_LDAPS = {
    "id": uuid4(),
    "slug": "dir",
    "protocol": SSOProtocol.LDAP,
    "ldap_url": "ldaps://192.0.2.9",
    "ldap_use_tls": True,
}


ELSEWHERE = "https://other.example.com/auth/sso/callback"


@pytest.mark.parametrize(
    ("stored", "shown"),
    [
        (
            {"allowed_redirect_uris": [ELSEWHERE], "trust_idp_mfa": True, "own": "kept"},
            {"allowed_redirect_uris": [ELSEWHERE], "trust_idp_mfa": True},
        ),
        ({}, {"allowed_redirect_uris": [], "trust_idp_mfa": False}),
        # Stored before the values were checked: the list of providers still opens.
        (
            {"allowed_redirect_uris": ELSEWHERE, "trust_idp_mfa": "true"},
            {"allowed_redirect_uris": [], "trust_idp_mfa": False},
        ),
    ],
)
async def test_the_further_settings_are_in_the_reply(
    db_session: Any, ldap: SSOProvider, stored: dict[str, Any], shown: dict[str, Any]
) -> None:
    """E1359: nothing showed what a provider trusts, so nobody could check or change it."""
    ldap.extra_settings = stored
    await db_session.commit()
    await db_session.refresh(ldap)

    reply = SSOProviderResponse.model_validate(ldap).model_dump(mode="json")

    assert reply["extra_settings"] == shown


def test_what_the_reply_leaves_out_stays_when_the_rest_is_sent_back() -> None:
    held = SSOProvider(extra_settings={"trust_idp_mfa": True, "own": "kept"})
    body = SSOProviderUpdate(extra_settings={"allowed_redirect_uris": [ELSEWHERE]})

    api._keep_what_is_not_shown(held, body)
    assert body.extra_settings == {"allowed_redirect_uris": [ELSEWHERE], "own": "kept"}

    untouched = SSOProviderUpdate(name="Directory")
    api._keep_what_is_not_shown(held, untouched)
    assert untouched.model_dump(exclude_unset=True) == {"name": "Directory"}


@pytest.mark.parametrize("addresses", [ELSEWHERE, [""], [7], ["ftp://example.com"], ["/auth"]])
def test_a_further_address_is_an_address(addresses: Any) -> None:
    with pytest.raises(ValueError, match="allowed_redirect_uris|URL"):
        SSOProviderUpdate(extra_settings={"allowed_redirect_uris": addresses})
