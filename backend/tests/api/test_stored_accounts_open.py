# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1049: what is stored is shown, also when nobody could type it now.

The replies had the limits of what is typed. One username of two letters, or an address of a
directory such as ``jo@corp.local``, was a server error for the whole list of users, and that
person's own page did not open either, so nobody could correct it.
"""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.core.config import settings
from app.core.security import create_access_token
from app.models.core import Organization, User
from tests.account_helpers import (
    PASSWORD,
    account,
    client_from,
    fresh_address,
    organization,
    use_session,
)

USERS, ME = "/api/v1/users/", "/api/v1/auth/me"
#: Accounts as a directory, an import, the command line or an older version stored them.
STORED: list[dict[str, Any]] = [
    {"username": "jo"},
    {"username": ""},
    {"email": "jo@corp.local"},
    {"email": "jo@corp"},
    {"email": "admin"},
    {"language": "x"},
    {"full_name": ""},
]


@pytest.fixture
async def org(db_session, monkeypatch: pytest.MonkeyPatch) -> Organization:
    use_session(db_session, monkeypatch)
    return await organization(db_session)


async def _call(user: User, method: str, path: str, body: Any = None) -> Any:
    token = create_access_token(subject=str(user.id), token_version=user.token_version)
    async with client_from(fresh_address()) as client:
        client.headers["Authorization"] = "Bearer " + token
        return await client.request(method, path, json=body)


@pytest.mark.parametrize("stored", STORED, ids=str)
async def test_the_list_and_the_account_open(db_session, org, stored: dict[str, str]) -> None:
    """E1049: for the administrator, with everybody else in it, and for the person."""
    admin = await account(db_session, org, "org_admin")
    user = await account(db_session, org, "viewer", **stored)
    listed = await _call(admin, "GET", USERS)
    one = await _call(admin, "GET", USERS + str(user.id))
    me = await _call(user, "GET", ME)
    assert [a.status_code for a in (listed, one, me)] == [200, 200, 200], listed.text
    [row] = [item for item in listed.json()["items"] if item["id"] == str(user.id)]
    assert str(admin.id) in listed.text
    for shown in (row, one.json(), me.json()):
        assert {name: shown[name] for name in stored} == stored


@pytest.mark.parametrize("stored", STORED[:5], ids=str)
async def test_the_account_can_be_corrected_and_deleted(
    db_session, org, stored: dict[str, str]
) -> None:
    """E1049: by whoever finds it in the list. What is typed is still checked, and the stored
    value sent along is not: nobody could save an account that a directory made with the
    address jo@corp (E1082)."""
    admin = await account(db_session, org, "org_admin")
    user = await account(db_session, org, "viewer", **stored)
    path, tag = USERS + str(user.id), uuid4().hex[:8]
    named = await _call(admin, "PATCH", path, {"full_name": "Jo Smith"})
    own = await _call(user, "PATCH", ME, {"full_name": "Jo Smit"})
    along = await _call(admin, "PATCH", path, {**stored, "full_name": "Jo Smith-Lee"})
    assert along.status_code == 200, along.text
    assert {name: along.json()[name] for name in stored} == stored
    for typed in ({"username": "jo"}, {"email": "jo@corp.local"}, {"email": "jo@corp"}):
        if typed != stored:
            refused = await _call(admin, "PATCH", path, typed)
            assert refused.status_code == 422, refused.text
            [said] = refused.json()["error"]["details"]
            assert said["field"] == f"body.{next(iter(typed))}"
    new = {"username": f"jo-{tag}", "email": f"jo-{tag}@example.com"}
    renamed = await _call(admin, "PATCH", path, new)
    assert [a.status_code for a in (named, own, renamed)] == [200, 200, 200], renamed.text
    assert {name: renamed.json()[name] for name in new} == new
    assert (await _call(admin, "DELETE", path)).status_code == 204


@pytest.mark.parametrize("name", ["j", "jo"])
async def test_who_registers_gets_a_name_that_can_be_saved(
    db_session, org, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """E1049: the part before the @ became the username, whatever its length."""
    monkeypatch.setattr(settings, "ALLOW_REGISTRATION", True)
    email = f"{name}@{uuid4().hex[:10]}.example.com"
    async with client_from(fresh_address()) as client:
        answer = await client.post(
            "/api/v1/auth/register", json={"email": email, "password": PASSWORD}
        )
    assert answer.status_code == 201, answer.text
    user = await db_session.scalar(select(User).where(User.email == email))
    assert user.username.startswith(f"{name}_")
    assert 3 <= len(user.username) <= 100


@pytest.mark.parametrize(
    "stored",
    [
        {"contact_email": "it@corp.local"},
        {"contact_phone": "+1 (555) 555-1234 extension 12345 (night)"},
        {"slug": "Head Office"},
        {"description": "d" * 2500},
    ],
    ids=lambda stored: next(iter(stored)),
)
async def test_an_organization_opens_whatever_is_stored(
    db_session, org, stored: dict[str, str]
) -> None:
    """E1049: the same limits, so one such organization took the whole list away."""
    admin = await account(db_session, None, "super_admin")
    for name, value in stored.items():
        setattr(org, name, value)
    await db_session.flush()
    path = f"/api/v1/organizations/{org.id}"
    listed = await _call(admin, "GET", "/api/v1/organizations/?per_page=200")
    one = await _call(admin, "GET", path)
    dashboard = await _call(admin, "GET", path + "/dashboard")
    saved = await _call(admin, "PATCH", path, {"name": "Renamed"})
    assert [a.status_code for a in (listed, one, dashboard, saved)] == [200] * 4, listed.text
    [row] = [item for item in listed.json()["items"] if item["id"] == str(org.id)]
    for shown in (row, one.json(), dashboard.json(), saved.json()):
        assert {name: shown[name] for name in stored} == stored


@pytest.mark.parametrize("field", ["username", "language"])
async def test_null_is_not_taken_for_the_own_name_or_language(db_session, org, field: str) -> None:
    """E1050: the answer was that the username is already taken, for both."""
    user = await account(db_session, org, "viewer")
    before = getattr(user, field)
    answer = await _call(user, "PATCH", ME, {field: None})
    assert answer.status_code == 422, answer.text
    assert "null is not a value" in answer.text
    assert getattr(user, field) == before
    # The full name can be empty, so null still clears that.
    cleared = await _call(user, "PATCH", ME, {"full_name": None})
    assert (cleared.status_code, cleared.json()["full_name"]) == (200, None), cleared.text
