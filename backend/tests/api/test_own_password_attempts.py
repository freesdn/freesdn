# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1017: wrong passwords of whoever is signed in are counted per account.

Changing the password, a new phone for MFA and switching MFA off ask for it. Whoever had
taken over a session could guess there as fast as the general request limit let them: each
wrong one was recorded, and none was counted.

The last one allowed ends every session of the account. When only the next ones were
refused, the right one with them, whoever had the session kept the owner from changing the
password, and nothing else on the pages ends that session.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app.api.v1.endpoints import auth
from app.api.v1.endpoints.logs import _level_for_audit, _source_for_audit
from app.core import redis_client
from app.core.security import create_access_token
from app.models.api_keys import APIKey, generate_api_key
from app.models.core import User, UserSession
from app.models.security_audit import AuditLogRecord, SecurityEventRecord
from tests.account_helpers import (
    PASSWORD,
    account,
    client_from,
    fresh_address,
    organization,
    request_from,
    sign_in,
    use_session,
)

CHANGE = "/api/v1/auth/password"
SETUP, DISABLE = "/api/v1/auth/mfa/setup", "/api/v1/auth/mfa/disable"
#: What each has always answered to a wrong password.
REFUSED = {CHANGE: 400, SETUP: 403, DISABLE: 400}
#: Wrong ones in an hour.
LIMIT = 10


@pytest.fixture
async def user(db_session, monkeypatch: pytest.MonkeyPatch) -> User:
    use_session(db_session, monkeypatch)
    return await account(db_session, await organization(db_session), mfa_enabled=True)


@asynccontextmanager
async def _attempts(user: User) -> AsyncIterator[tuple[Any, str]]:
    client = redis_client.get_async_redis()
    try:
        yield client, f"auth:mfa:attempts:password:{user.id}:{user.token_version}"
    finally:
        await client.aclose()


async def _count(user: User) -> int:
    async with _attempts(user) as (client, key):
        return int(await client.get(key) or 0)


async def _seconds_left(user: User) -> int:
    async with _attempts(user) as (client, key):
        return int(await client.ttl(key))


async def _ask(user: User, route: str, password: str) -> httpx.Response:
    """From a session and an address of its own: neither is what is counted."""
    token = create_access_token(subject=str(user.id), token_version=user.token_version)
    body = {"password": password}
    if route == CHANGE:
        body = {"current_password": password, "new_password": "Another-Horse-7!"}
    async with client_from(fresh_address()) as client:
        client.headers["Authorization"] = "Bearer " + token
        return await client.post(route, json=body)


async def _sign_in(user: User) -> dict[str, Any]:
    """A real session: its access and refresh token."""
    async with client_from(fresh_address()) as client:
        answer = await client.post(
            "/api/v1/auth/token", data={"username": user.email, "password": PASSWORD}
        )
    assert answer.status_code == 200, answer.text
    return dict(answer.json())


async def _with(session: dict[str, Any], method: str, route: str, **body: Any) -> httpx.Response:
    async with client_from(fresh_address()) as client:
        client.headers["Authorization"] = "Bearer " + session["access_token"]
        return await client.request(method, route, json=body or None)


async def _guess(session: dict[str, Any], count: int, route: str = CHANGE) -> list[int]:
    """The answers to so many wrong passwords in one session."""
    given = {"new_password": "Another-Horse-7!"} if route == CHANGE else {}
    name = "current_password" if route == CHANGE else "password"
    return [
        (await _with(session, "POST", route, **{name: f"Wrong-{n}!"}, **given)).status_code
        for n in range(count)
    ]


@pytest.fixture
async def plain(user: User, db_session) -> User:
    """Without MFA, so that a password is all a sign-in takes."""
    user.mfa_enabled = False
    await db_session.flush()
    return user


async def test_whoever_guesses_does_not_keep_the_owner_out(plain: User) -> None:
    """E1017: after ten wrong ones the owner's right password was refused too, for an hour,
    and again after every hour. The other session stayed all that time."""
    taken_over = await _sign_in(plain)
    await _guess(taken_over, LIMIT + 1)

    own = await _sign_in(plain)
    changed = await _with(
        own, "POST", CHANGE, current_password=PASSWORD, new_password="Another-Horse-7!"
    )
    assert changed.status_code == 200, changed.text


@pytest.mark.parametrize("route", [CHANGE, SETUP, DISABLE])
async def test_the_last_wrong_password_ends_every_session(
    db_session, user: User, route: str
) -> None:
    """E1017: this one and a second one, neither of which can be refreshed, and the API
    keys, one of which the session could have made. Nine are no reason yet."""
    raw, prefix, key_hash = generate_api_key()
    key = APIKey(user_id=user.id, name="own", key_prefix=prefix, key_hash=key_hash, scopes=[])
    user.mfa_enabled = False
    db_session.add(key)
    await db_session.flush()
    guessing, other = await _sign_in(user), await _sign_in(user)
    user.mfa_enabled = True
    await db_session.flush()

    assert await _guess(guessing, LIMIT - 1, route) == [REFUSED[route]] * (LIMIT - 1)
    assert (await _with(other, "GET", "/api/v1/auth/me")).status_code == 200
    last = await _with(
        guessing,
        "POST",
        route,
        **{"current_password" if route == CHANGE else "password": "Wrong-Horse-9!"},
        **({"new_password": "Another-Horse-7!"} if route == CHANGE else {}),
    )
    assert last.status_code == 429, last.text
    said = last.json()["error"]["message"]
    assert "signed out on every device" in said and "Sign in again" in said

    for session in (guessing, other):
        assert (await _with(session, "GET", "/api/v1/auth/me")).status_code == 401
        async with client_from(fresh_address()) as client:
            refreshed = await client.post(
                "/api/v1/auth/refresh", json={"refresh_token": session["refresh_token"]}
            )
        assert refreshed.status_code == 401, refreshed.text
    ended = await db_session.scalars(
        select(UserSession.is_revoked).where(UserSession.user_id == user.id)
    )
    assert list(ended) == [True, True]
    await db_session.refresh(key)
    assert key.is_active is False
    async with client_from(fresh_address()) as client:
        by_key = await client.get("/api/v1/users/", headers={"X-API-Key": raw})
    assert by_key.status_code == 401, by_key.text


async def test_the_end_of_the_sessions_is_recorded(db_session, plain: User) -> None:
    """E1017: with how many there were, and with every attempt before it. What was typed is
    in none of them."""
    assert (await _guess(await _sign_in(plain), LIMIT))[-1] == 429
    rows = list(
        await db_session.scalars(
            select(AuditLogRecord)
            .where(AuditLogRecord.actor_id == str(plain.id), AuditLogRecord.action != "login")
            .order_by(AuditLogRecord.append_sequence)
        )
    )
    assert [row.action for row in rows] == ["password_change"] * LIMIT + ["sessions_ended"]
    assert (rows[-1].changes, rows[-1].tags) == (
        {"wrong_attempts": LIMIT},
        ["auth", "wrong_passwords"],
    )
    assert (_source_for_audit(rows[-1]), _level_for_audit(rows[-1])) == ("auth", "warning")
    events = list(
        await db_session.scalars(
            select(SecurityEventRecord).where(
                SecurityEventRecord.user_id == plain.id,
                SecurityEventRecord.event_type != "login_success",
            )
        )
    )
    assert sorted((e.event_type, e.severity) for e in events) == [
        *[("password_change", "medium")] * LIMIT,
        ("session_revoked", "high"),
    ]
    assert not [row for row in rows if "Wrong-" in str(row.changes)]


@pytest.mark.parametrize("way", ["logout-all", "reset"])
async def test_a_new_start_has_a_new_count(plain: User, way: str) -> None:
    """E1017: whoever was guessing is out then, so the owner does not pay for it."""
    guessing = await _sign_in(plain)
    await _guess(guessing, LIMIT - 1)
    if way == "logout-all":
        ended = await _with(guessing, "POST", "/api/v1/auth/logout-all")
    else:
        link = create_access_token(
            subject=str(plain.id),
            token_version=plain.token_version,
            extra_claims={"type": "password_reset"},
        )
        async with client_from(fresh_address()) as client:
            ended = await client.post(
                "/api/v1/auth/password/reset", json={"token": link, "new_password": PASSWORD}
            )
    assert ended.status_code == 200, ended.text
    own = await _sign_in(plain)
    assert await _guess(own, 2) == [400, 400], "two typing mistakes"
    changed = await _with(
        own, "POST", CHANGE, current_password=PASSWORD, new_password="Another-Horse-7!"
    )
    assert changed.status_code == 200, changed.text


async def test_wrong_passwords_are_limited_for_the_account(user: User) -> None:
    """Together, whichever session they come from, and for an hour from the first one."""
    for number in range(LIMIT - 1):
        route = (SETUP, DISABLE)[number % 2]
        answer = await _ask(user, route, f"Wrong-Horse-{number}!")
        assert answer.status_code == REFUSED[route], answer.text
    before = await _seconds_left(user)
    async with _attempts(user) as (client, key):
        await client.expire(key, 1)
    await asyncio.sleep(1.5)
    assert 3000 < before <= 3600

    for _ in range(LIMIT - 1):
        assert (await _ask(user, SETUP, "Wrong-Horse-9!")).status_code == 403
    assert 0 < await _seconds_left(user) <= 3600
    assert (await _ask(user, CHANGE, "Wrong-Horse-9!")).status_code == 429


async def test_sessions_that_could_not_be_ended_are_ended_by_the_next_one(user: User) -> None:
    """E1017: the count went through and the database did not. The right password does not
    help then, or whoever guesses could go on until it is found."""
    async with _attempts(user) as (client, key):
        await client.set(key, LIMIT, ex=3000)
    before = user.token_version
    assert (await _ask(user, SETUP, PASSWORD)).status_code == 429
    assert user.token_version == before + 1
    assert (await _ask(user, SETUP, PASSWORD)).status_code == 200, "after a new sign-in"


async def test_an_account_without_a_password_is_told_so(db_session, user: User) -> None:
    """It signs in only through SSO, and was told that the current password is wrong. That
    is no attempt: there is nothing to guess."""
    user.hashed_password = "!SSO_MANAGED"
    await db_session.flush()
    answer = await _ask(user, CHANGE, PASSWORD)
    assert answer.status_code == 400, answer.text
    assert "no password here" in answer.json()["error"]["message"]
    assert await _count(user) == 0


async def test_a_wrong_current_password_is_counted_with_them(user: User) -> None:
    assert (await _ask(user, SETUP, "Wrong-Horse-9!")).status_code == 403
    assert (await _ask(user, CHANGE, "Wrong-Horse-9!")).status_code == 400
    assert await _count(user) == 2


async def test_a_right_password_starts_the_count_again(user: User) -> None:
    async with _attempts(user) as (client, key):
        await client.set(key, LIMIT - 1, ex=3000)
    assert (await _ask(user, SETUP, PASSWORD)).status_code == 200
    assert await _count(user) == 0


async def test_nobody_else_fills_the_count(db_session, user: User) -> None:
    """Or whoever knows the name could keep its owner from changing the password."""
    other = await account(db_session, None, mfa_enabled=True)
    for _ in range(3):
        assert (await sign_in(fresh_address(), user.email, "Wrong-Horse-9!")).status_code == 401
    assert (await _ask(other, SETUP, "Wrong-Horse-9!")).status_code == 403
    assert (await _count(user), await _count(other)) == (0, 1)


async def test_a_password_that_cannot_be_counted_is_refused(
    db_session, user: User, monkeypatch: pytest.MonkeyPatch
) -> None:
    """As for a code, or whoever takes the counter down may guess without end."""

    def down(**_kwargs: Any) -> Any:
        raise ConnectionError("valkey")

    monkeypatch.setattr(redis_client, "get_async_redis", down)
    with pytest.raises(HTTPException) as refused:
        await auth._confirm_mfa_change(
            user,
            request=request_from(fresh_address()),
            session=db_session,
            password=PASSWORD,
            code=None,
            wrong_password=HTTPException(400),
        )
    assert refused.value.status_code == 503
