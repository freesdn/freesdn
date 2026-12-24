# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E954: an account that signs in only through SSO can change its MFA.

A new phone and switching MFA off both asked for the account's password. Such an account
has none here, so both were refused whatever it typed: once the phone was gone, so was
every change. It confirms with a code now, each used up once and counted like the codes of
a sign-in. An account with a password still confirms with that, and with nothing else.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import httpx
import pyotp
import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app.api.v1.endpoints import auth
from app.api.v1.endpoints.logs import _source_for_audit
from app.core import redis_client
from app.core.security import create_access_token, get_password_hash
from app.core.security_utils import decrypt_field, encrypt_field
from app.models.core import User
from app.models.security_audit import AuditLogRecord, SecurityEventRecord
from app.schemas.sso import SSOProviderCreate
from app.services.sso import SSOService
from tests.account_helpers import (
    PASSWORD,
    account,
    client_from,
    fresh_address,
    organization,
    request_from,
    use_session,
)

SETUP, DISABLE = "/api/v1/auth/mfa/setup", "/api/v1/auth/mfa/disable"
#: What each of the two routes has always answered to a wrong password.
REFUSED = {SETUP: 403, DISABLE: 400}
RECOVERY = "0A1B2C3D4E"
OTHER_RECOVERY = "5F6A7B8C9D"


@pytest.fixture
async def org(db_session, monkeypatch: pytest.MonkeyPatch) -> Any:
    use_session(db_session, monkeypatch)
    return await organization(db_session)


async def _user(db_session, org: Any, secret: str, **fields: Any) -> User:
    """With MFA on; only through SSO unless ``fields`` give it a password."""
    codes = [get_password_hash(code) for code in (RECOVERY, OTHER_RECOVERY)]
    values = {
        "hashed_password": "!SSO_MANAGED",
        "mfa_enabled": True,
        "mfa_secret": encrypt_field(secret),
        "mfa_backup_codes": json.dumps(codes),
        **fields,
    }
    return await account(db_session, org, **values)


@asynccontextmanager
async def _as(user: User) -> AsyncIterator[httpx.AsyncClient]:
    token = create_access_token(subject=str(user.id), token_version=user.token_version)
    async with client_from(fresh_address()) as client:
        client.headers["Authorization"] = "Bearer " + token
        yield client


@pytest.fixture
def secret() -> str:
    return pyotp.random_base32()


async def test_a_current_code_starts_a_new_phone(db_session, org, secret: str) -> None:
    """E954: a 403 for a password that does not exist. The code works once."""
    user = await _user(db_session, org, secret)
    code = pyotp.TOTP(secret).now()
    async with _as(user) as client:
        first = await client.post(SETUP, json={"code": code})
        again = await client.post(SETUP, json={"code": code})
    assert first.status_code == 200, first.text
    assert len(first.json()["backup_codes"]) == 10
    assert again.status_code == 403, "the same code was taken twice"
    assert user.mfa_enabled is True, "the old phone works until the new one is confirmed"


async def test_a_recovery_code_starts_a_new_phone_once(db_session, org, secret: str) -> None:
    """E954: whoever lost the phone has only these."""
    user = await _user(db_session, org, secret)
    async with _as(user) as client:
        first = await client.post(SETUP, json={"code": RECOVERY})
        again = await client.post(SETUP, json={"code": RECOVERY})
        other = await client.post(SETUP, json={"code": OTHER_RECOVERY})
    assert [a.status_code for a in (first, again, other)] == [200, 403, 200], first.text
    assert json.loads(user.mfa_backup_codes) == []


@pytest.mark.parametrize("proof", ["current", "recovery"])
async def test_mfa_can_be_switched_off(db_session, org, secret: str, proof: str) -> None:
    """E954: a 400 "Incorrect password", for any password."""
    user = await _user(db_session, org, secret)
    code = pyotp.TOTP(secret).now() if proof == "current" else RECOVERY
    async with _as(user) as client:
        answer = await client.post(DISABLE, json={"code": code})
    assert answer.status_code == 200, answer.text
    assert (user.mfa_enabled, user.mfa_secret) == (False, None)


@pytest.mark.parametrize("route", [SETUP, DISABLE])
@pytest.mark.parametrize("body", [{"password": "anything"}, {"code": "ABCDEF0123"}])
async def test_nothing_else_is_taken(
    db_session, org, secret: str, route: str, body: dict[str, str]
) -> None:
    """E954: neither a password it does not have, its placeholder in the database
    included, nor a code that is not its own."""
    user = await _user(db_session, org, secret)
    async with _as(user) as client:
        answer = await client.post(route, json=body)
        placeholder = await client.post(route, json={"password": "!SSO_MANAGED"})
    assert (answer.status_code, placeholder.status_code) == (REFUSED[route],) * 2
    # A page that asks for the password learns what to ask for instead.
    assert "no password here" in placeholder.json()["error"]["message"]
    assert (user.mfa_enabled, len(json.loads(user.mfa_backup_codes))) == (True, 2)


@pytest.mark.parametrize("route", [SETUP, DISABLE])
async def test_the_attempts_are_limited_as_in_a_sign_in(
    db_session, org, secret: str, route: str
) -> None:
    """E954: five, whichever session they come from. The last one ends them all: when the
    right code was refused as well, for an hour, whoever had the session kept the owner
    from switching MFA off or moving to a new phone (E1017)."""
    user = await _user(db_session, org, secret)
    before, answers = user.token_version, []
    for number in range(4):
        async with _as(user) as client:
            answers.append(await client.post(route, json={"code": f"ABCDEF000{number}"}))
    assert [a.status_code for a in answers] == [REFUSED[route]] * 4
    # As long as that: a stolen session had five more tries every five minutes.
    assert 3000 < await _seconds_left(user) <= 3600

    async with _as(user) as client:
        last = await client.post(route, json={"code": "ABCDEF0009"})
        me = await client.get("/api/v1/auth/me")
    assert (last.status_code, me.status_code) == (429, 401), last.text
    assert "Too many wrong codes" in last.json()["error"]["message"]
    assert "Sign in again" in last.json()["error"]["message"]
    assert (user.token_version, user.mfa_enabled) == (before + 1, True)
    async with _as(user) as client:  # after a new sign-in
        right = await client.post(route, json={"code": pyotp.TOTP(secret).now()})
    assert right.status_code == 200, right.text


def _attempts_of(user: User) -> str:
    return f"auth:mfa:attempts:change:{user.id}:{user.token_version}"


async def _seconds_left(user: User) -> int:
    """Until the attempts of this account are forgotten; -1 is never."""
    client = redis_client.get_async_redis()
    try:
        return int(await client.ttl(_attempts_of(user)))
    finally:
        await client.aclose()


async def test_a_lost_connection_does_not_lock_the_account_for_good(
    db_session, org, secret: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E954: the attempt was counted first and given its end after. With the connection
    lost in between it had none, and every later code was refused, for good."""
    real = redis_client.get_async_redis
    user = await _user(db_session, org, secret)

    def drops(*args: Any, **kwargs: Any) -> Any:
        client = real(*args, **kwargs)
        execute = client.execute_command

        async def until_the_expiry(command: str, *rest: Any, **options: Any) -> Any:
            if command == "EXPIRE" and rest and rest[0] == _attempts_of(user):
                raise ConnectionError("valkey")
            return await execute(command, *rest, **options)

        client.execute_command = until_the_expiry
        return client

    with monkeypatch.context() as lost:
        lost.setattr(redis_client, "get_async_redis", drops)
        async with _as(user) as client:
            await client.post(SETUP, json={"code": "ABCDEF0123"})
    assert await _seconds_left(user) > 0


async def test_attempts_without_an_end_get_one(db_session, org, secret: str) -> None:
    """E954: or they would count for good."""
    user = await _user(db_session, org, secret)
    client = redis_client.get_async_redis()
    try:
        await client.set(_attempts_of(user), 2)
    finally:
        await client.aclose()
    async with _as(user) as page:
        answer = await page.post(SETUP, json={"code": "ABCDEF0123"})
    assert answer.status_code == 403, answer.text
    assert 0 < await _seconds_left(user) <= 3600


@pytest.mark.parametrize("route", [SETUP, DISABLE])
@pytest.mark.parametrize("proof", ["password", "code"])
async def test_a_wrong_confirmation_is_recorded(
    db_session, org, secret: str, route: str, proof: str
) -> None:
    """E954: whoever tries is signed in as the account and may not be its owner. Nothing
    told: not the account's record, not the security page. What was typed is not in it."""
    fields = {"hashed_password": get_password_hash(PASSWORD)} if proof == "password" else {}
    user = await _user(db_session, org, secret, **fields)
    typed = "Wrong-Horse-9!" if proof == "password" else "ABCDEF0123"
    async with _as(user) as client:
        # Asked with nothing, it says what it needs. That is no try.
        asked = await client.post(route, json={"code": "123456"} if proof == "password" else None)
        answer = await client.post(route, json={proof: typed})
    assert asked.status_code in (REFUSED[route], 422)
    assert answer.status_code == REFUSED[route], answer.text

    [row] = await db_session.scalars(
        select(AuditLogRecord).where(
            AuditLogRecord.actor_id == str(user.id), AuditLogRecord.status == "failure"
        )
    )
    assert (row.action, row.actor_email, row.organization_id) == ("mfa_change", user.email, org.id)
    assert (row.request_path, row.tags) == (route, ["auth", "mfa" if proof == "code" else proof])
    assert _source_for_audit(row) == "auth"
    [event] = await db_session.scalars(
        select(SecurityEventRecord).where(SecurityEventRecord.user_id == user.id)
    )
    assert (event.event_type, event.success, event.organization_id) == ("mfa_failed", False, org.id)
    said = json.dumps([row.changes, row.extra_metadata, row.error_message, event.details])
    assert typed not in said


async def test_the_new_phone_is_confirmed_in_the_same_half_minute(
    db_session, org, secret: str
) -> None:
    """E954: the code of the old phone used up this half minute for the new one as well,
    so its first code, a right one, was refused."""
    user = await _user(db_session, org, secret)
    async with _as(user) as client:
        setup = await client.post(SETUP, json={"code": pyotp.TOTP(secret).now()})
        new = pyotp.TOTP(setup.json()["secret"])
        code = new.now()
        enabled = await client.post("/api/v1/auth/mfa/enable", json={"code": code})
    assert (setup.status_code, enabled.status_code) == (200, 200), enabled.text
    assert decrypt_field(user.mfa_secret) == new.secret
    # And it is used up for the new phone now.
    assert auth._use_mfa_code(user, code) is False


async def test_the_code_that_confirmed_a_phone_does_not_sign_in(
    db_session, org, secret: str
) -> None:
    """The step of the new phone is kept, whatever the old one's was."""
    user = await _user(db_session, org, secret, hashed_password=get_password_hash(PASSWORD))
    user.mfa_last_totp_step = pyotp.TOTP(secret).timecode(datetime.now(UTC))
    await db_session.flush()
    async with _as(user) as client:
        setup = await client.post(SETUP, json={"password": PASSWORD})
        code = pyotp.TOTP(setup.json()["secret"]).now()
        enabled = await client.post("/api/v1/auth/mfa/enable", json={"code": code})
    assert enabled.status_code == 200, enabled.text
    async with client_from(fresh_address()) as client:
        first = await client.post(
            "/api/v1/auth/login", json={"login": user.email, "password": PASSWORD}
        )
        second = await client.post(
            "/api/v1/auth/login/mfa", json={"mfa_token": first.json()["mfa_token"], "code": code}
        )
    assert second.status_code == 401, second.text


async def test_an_attempt_that_cannot_be_counted_is_refused(
    db_session, org, secret: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E954: as in a sign-in, or whoever takes the counter down may guess without end."""

    def down(**_kwargs: Any) -> Any:
        raise ConnectionError("valkey")

    user = await _user(db_session, org, secret)
    monkeypatch.setattr("app.core.redis_client.get_async_redis", down)
    with pytest.raises(HTTPException) as refused:
        await auth._confirm_mfa_change(
            user,
            request=request_from(fresh_address()),
            session=db_session,
            password=None,
            code=pyotp.TOTP(secret).now(),
            wrong_password=HTTPException(400),
        )
    assert refused.value.status_code == 503
    assert user.mfa_last_totp_step is None


@pytest.mark.parametrize("route", [SETUP, DISABLE])
async def test_an_account_with_a_password_confirms_with_nothing_else(
    db_session, org, secret: str, route: str
) -> None:
    """E954: a code instead of the password would let in whoever took phone and session."""
    user = await _user(db_session, org, secret, hashed_password=get_password_hash(PASSWORD))
    async with _as(user) as client:
        by_code = await client.post(route, json={"code": pyotp.TOTP(secret).now()})
        by_recovery = await client.post(route, json={"code": RECOVERY})
        used_up = (user.mfa_last_totp_step, len(json.loads(user.mfa_backup_codes)))
        by_password = await client.post(route, json={"password": PASSWORD})
    assert (by_code.status_code, by_recovery.status_code) == (REFUSED[route],) * 2
    assert used_up == (None, 2), "a code that was not asked for was used up"
    assert by_password.status_code == 200, by_password.text


async def test_switching_off_still_needs_something(db_session, org, secret: str) -> None:
    user = await _user(db_session, org, secret)
    async with _as(user) as client:
        answer = await client.post(DISABLE, json={})
    assert answer.status_code == 422
    assert user.mfa_enabled is True


async def _from_a_directory(db_session, org: Any) -> User:
    """As a first sign-in through LDAP or AD makes the account."""
    service = SSOService(db_session)
    provider = await service.create_provider(
        SSOProviderCreate(
            name="Company directory",
            slug=uuid4().hex,
            organization_id=org.id,
            protocol="ldap",
            status="active",
            ldap_url="ldaps://directory.example.com",
            ldap_base_dn="dc=example,dc=com",
            jit_provisioning=True,
            default_role="viewer",
        )
    )
    name = f"jane-{uuid4().hex[:8]}"
    return await service._provision_or_update_user(
        provider,
        {"email": f"{name}@example.com", "username": name, "full_name": "Jane"},
        {"dn": f"cn={name},dc=example,dc=com"},
        verified_provider_state=service._provider_security_state(provider),
    )


@pytest.mark.parametrize("kind", ["sso", "directory", "local", "unknown password"])
async def test_the_page_is_told_what_the_server_takes(db_session, org, kind: str) -> None:
    """E1009: the page could not tell, and asked an account without a password for it. What
    it is told and what switching MFA off takes are the same, for every kind of account.
    One from a directory that was given a password nobody knows is asked for that."""
    if kind == "directory":
        user = await _from_a_directory(db_session, org)
        user.mfa_enabled, user.mfa_secret = True, encrypt_field(pyotp.random_base32())
        user.mfa_backup_codes = json.dumps([get_password_hash(RECOVERY)])
        await db_session.flush()
    else:
        fields: dict[str, Any] = {}
        if kind == "local":
            fields = {"hashed_password": get_password_hash(PASSWORD)}
        elif kind == "unknown password":
            unknown = get_password_hash(uuid4().hex)
            fields = {"hashed_password": unknown, "auth_provider": "ldap"}
        user = await _user(db_session, org, pyotp.random_base32(), **fields)

    async with _as(user) as client:
        me = await client.get("/api/v1/auth/me")
        saved = await client.patch("/api/v1/auth/me", json={"full_name": "New"})
        told = me.json()["has_local_password"]
        proofs = {"password": PASSWORD, "code": RECOVERY}
        wanted = "password" if told else "code"
        other = "code" if told else "password"
        refused = await client.post(DISABLE, json={other: proofs[other]})
        taken = await client.post(DISABLE, json={wanted: proofs[wanted]})
    assert told is (kind in ("local", "unknown password"))
    assert saved.json()["has_local_password"] is told
    assert refused.status_code == 400, refused.text
    assert taken.status_code == (400 if kind == "unknown password" else 200), taken.text


async def test_nobody_is_told_it_about_somebody_else(db_session, org) -> None:
    """E1009: which accounts have a password here is their own business."""
    admin = await account(db_session, org, "org_admin")
    user = await _user(db_session, org, pyotp.random_base32())
    async with _as(admin) as client:
        listed = await client.get("/api/v1/users/")
        one = await client.get(f"/api/v1/users/{user.id}")
        changed = await client.patch(f"/api/v1/users/{user.id}", json={"full_name": "New"})
    assert [a.status_code for a in (listed, one, changed)] == [200, 200, 200], changed.text
    assert str(user.id) in listed.text
    for answer in (listed, one, changed):
        assert "has_local_password" not in answer.text


async def test_a_right_code_starts_the_count_again(db_session, org, secret: str) -> None:
    """E1007: as a right password does. An administrator may have several to confirm."""
    user = await _user(db_session, org, secret)
    client = redis_client.get_async_redis()
    try:
        await client.set(_attempts_of(user), auth._MFA_MAX_ATTEMPTS - 1, ex=3000)
    finally:
        await client.aclose()
    async with _as(user) as page:
        answer = await page.post(SETUP, json={"code": pyotp.TOTP(secret).now()})
    assert answer.status_code == 200, answer.text
    assert await _seconds_left(user) == -2, "the key is gone"
