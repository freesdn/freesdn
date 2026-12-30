# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What an account may be named, and what the sign-in routes answer.

E1687: ``<script>`` as a username and "zz" as a language were taken, an unknown SSO protocol
was an error 500, an SSO sign-in named half of its session's life, and switching MFA off
where it was off signed the account out everywhere.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import jwt
import pytest
from sqlalchemy import select

from app.models.core import User
from app.services.sso import SSOService
from tests.account_helpers import PASSWORD, account, organization, signed_in, use_session

PROFILE = "/api/v1/auth/me"


@pytest.fixture
async def w(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    use_session(db_session, monkeypatch)
    org = await organization(db_session)
    admin = await account(db_session, org, "org_admin")
    person = await account(db_session, org, "viewer")
    await db_session.commit()
    return SimpleNamespace(db=db_session, org=org, admin=admin, person=person)


@pytest.mark.parametrize(
    ("change", "said"),
    [
        ({"username": "<script>alert(1)</script>"}, "username"),
        ({"username": "     "}, "username"),
        ({"username": "a\u0000bcd"}, "username"),
        ({"language": "zz"}, "en, es, zh"),
    ],
)
async def test_an_odd_username_or_language_is_refused(
    w: Any, change: dict[str, str], said: str
) -> None:
    """E1687: on the own profile, and where an administrator changes an account."""
    async with signed_in(w.person) as client:
        own = await client.patch(PROFILE, json=change)
    async with signed_in(w.admin) as client:
        other = await client.patch(f"/api/v1/users/{w.person.id}", json=change)
    assert (own.status_code, other.status_code) == (422, 422), own.text + other.text
    assert said in own.text
    assert said in other.text


async def test_what_an_old_account_has_may_be_sent_along(w: Any) -> None:
    """E1687: its other fields can still be changed; and a region is no other language."""
    old = await account(w.db, w.org, "viewer", username="<old name>", language="fr")
    await w.db.commit()
    key = old.id
    async with signed_in(old) as client:
        kept = {"username": "<old name>", "language": "fr", "full_name": "New Name"}
        assert (await client.patch(PROFILE, json=kept)).status_code == 200
        refused = await client.patch(PROFILE, json={**kept, "username": "<other>"})
        assert refused.status_code == 422
        assert (await client.patch(PROFILE, json={"language": "en-GB"})).status_code == 200
    row = (
        await w.db.execute(
            select(User.username, User.language, User.full_name).where(User.id == key)
        )
    ).one()
    assert tuple(row) == ("<old name>", "en-GB", "New Name")


async def test_an_unknown_protocol_is_refused(w: Any) -> None:
    """E1687: it was an error 500."""
    async with signed_in(w.admin) as client:
        unknown = await client.get("/api/v1/auth/sso/providers", params={"protocol": "nonsense"})
        known = await client.get("/api/v1/auth/sso/providers", params={"protocol": "ldap"})
    assert (unknown.status_code, known.status_code) == (422, 200), unknown.text


async def test_an_sso_sign_in_says_how_long_its_token_lives(w: Any) -> None:
    """E1687: it said 1800 seconds and lived 3600; the token itself is as it was."""
    issued = await SSOService(w.db)._issue_tokens(w.person)
    claims = jwt.decode(issued.access_token, options={"verify_signature": False})
    assert issued.expires_in == claims["exp"] - claims["iat"]


async def test_switching_off_mfa_that_is_off_ends_no_session(w: Any) -> None:
    """E1687: it said that it worked. Without the password it says nothing about MFA."""
    async with signed_in(w.person) as client:
        wrong = await client.post("/api/v1/auth/mfa/disable", json={"password": "wrong"})
        answer = await client.post("/api/v1/auth/mfa/disable", json={"password": PASSWORD})
        still = await client.get("/api/v1/auth/me")
    assert wrong.status_code == 400, wrong.text
    assert "not on" not in wrong.text
    assert (answer.status_code, still.status_code) == (409, 200), answer.text
    assert "MFA is not on for this account" in answer.text
