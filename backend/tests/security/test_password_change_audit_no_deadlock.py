# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A wrong current password on Change password must not stall the audit chain.

``_get_security_mutation_user`` locks the user's row (FOR UPDATE) until the endpoint
ends. A wrong current password was audited before that: the audit writes through its
own connection, takes the audit chain's advisory lock, and its security event's foreign
key to the user waits for the row lock the request still held. The request waited on
itself, and every audited request on the instance, logins included, queued behind the
advisory lock until the API was restarted (fsdn-lab, 2026-12-10).

The same holds for every change that keeps this lock and is recorded: E955 added a
reset link, MFA on and off and ending all sessions, and E958 a wrong code at sign-in.

The tests use two real connections and committed rows, as production does; the
usual harness hands the audit the test's own session, where this cannot happen.
The audit rows they write stay in place, as in production (see
``test_audit_row_delete_ratchet.py``); the user and organization are removed.
"""

from __future__ import annotations

import asyncio
import os
import time
from datetime import timedelta
from unittest.mock import AsyncMock
from uuid import uuid4

import pyotp
import pytest
from fastapi import HTTPException, Response
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool
from starlette.requests import Request

from app.api.v1.endpoints import auth
from app.core.security import create_access_token, get_password_hash
from app.core.security_utils import encrypt_field
from app.models.core import Organization, User
from app.models.security_audit import SecurityEventRecord
from app.schemas.core import (
    MfaDisableRequest,
    MfaEnableRequest,
    MfaLoginRequest,
    PasswordChangeRequest,
    PasswordResetConfirmSchema,
)

OLD_PASSWORD = "Old-Local-Passw0rd!x"


def _request() -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/auth/password",
            "headers": [(b"user-agent", b"pytest")],
            "client": ("198.51.100.7", 40000),
            "query_string": b"",
            "server": ("test", 80),
            "scheme": "http",
        }
    )


@pytest.fixture
async def committed_user(monkeypatch: pytest.MonkeyPatch):
    engine = create_async_engine(os.environ["DATABASE_URL"], poolclass=NullPool)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    # The audit gets its own real connection, as in production.
    monkeypatch.setattr("app.db.session.audit_session_factory", factory)
    org_id, user_id, tag = uuid4(), uuid4(), uuid4().hex[:10]
    async with factory() as seed:
        seed.add(Organization(id=org_id, name="Audit lock", slug=f"audit-lock-{tag}"))
        await seed.flush()
        seed.add(
            User(
                id=user_id,
                email=f"audit-lock-{tag}@example.com",
                username=f"audit-lock-{tag}",
                full_name="Audit Lock",
                hashed_password=get_password_hash(OLD_PASSWORD),
                role="viewer",
                is_active=True,
                is_verified=True,
                organization_id=org_id,
                auth_provider="local",
            )
        )
        await seed.commit()
    try:
        yield factory, user_id
    finally:
        async with engine.begin() as cleanup:
            await cleanup.execute(
                delete(SecurityEventRecord).where(SecurityEventRecord.user_id == user_id)
            )
            await cleanup.execute(delete(User).where(User.id == user_id))
            await cleanup.execute(delete(Organization).where(Organization.id == org_id))
        await engine.dispose()


async def _events(factory, user_id) -> int:
    async with factory() as reader:
        return await reader.scalar(
            select(func.count())
            .select_from(SecurityEventRecord)
            .where(SecurityEventRecord.user_id == user_id)
        )


async def test_a_wrong_current_password_is_refused_and_audited_without_a_deadlock(
    committed_user,
) -> None:
    factory, user_id = committed_user
    body = PasswordChangeRequest(
        current_password="Not-The-Passw0rd!x", new_password="New-Local-Passw0rd!x"
    )

    async with factory() as session:
        # What the endpoint's dependency holds when the endpoint runs.
        user = (
            await session.execute(select(User).where(User.id == user_id).with_for_update())
        ).scalar_one()
        with pytest.raises(HTTPException) as refused:
            await asyncio.wait_for(
                auth.change_password(
                    request=_request(), password_data=body, current_user=user, session=session
                ),
                timeout=8,
            )

    assert refused.value.status_code == 400
    # The failed attempt is on the record: the audit was not starved.
    assert await _events(factory, user_id) == 1


async def test_an_auth_audit_waits_a_bounded_time_for_a_held_row_lock(
    committed_user, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Whatever a future caller holds, the audit chain is not stalled for good."""
    factory, user_id = committed_user
    monkeypatch.setattr(auth, "_AUTH_AUDIT_LOCK_TIMEOUT", "500ms")

    async with factory() as holder:
        user = (
            await holder.execute(select(User).where(User.id == user_id).with_for_update())
        ).scalar_one()
        started = time.monotonic()
        await asyncio.wait_for(
            auth._audit_auth_event(
                action="password_change", request=_request(), user=user, status_="failure"
            ),
            timeout=8,
        )
        assert time.monotonic() - started < 5
        await holder.rollback()

    # The advisory lock was given back: the next audit goes through.
    async with factory() as session:
        user = await session.get(User, user_id)
        await auth._audit_auth_event(
            action="password_change", request=_request(), user=user, status_="failure"
        )
    assert await _events(factory, user_id) == 1


async def _event_types(factory, user_id) -> list[str]:
    async with factory() as reader:
        rows = await reader.scalars(
            select(SecurityEventRecord.event_type).where(SecurityEventRecord.user_id == user_id)
        )
        return list(rows)


async def test_a_wrong_code_at_sign_in_is_the_accounts_event_too(
    committed_user, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E958: a wrong password was on the security pages of the account's organization, and
    a wrong code, from somebody who already has the password, was not. The sign-in holds
    the account's row: recorded while it does, the request waits on itself."""
    factory, user_id = committed_user
    monkeypatch.setattr(auth, "check_auth_rate_limit", AsyncMock())
    secret = pyotp.random_base32()
    async with factory() as seed:
        user = await seed.get(User, user_id)
        user.mfa_enabled, user.mfa_secret = True, encrypt_field(secret)
        token = create_access_token(
            subject=str(user_id),
            expires_delta=timedelta(minutes=5),
            token_version=user.token_version or 0,
            extra_claims={"type": "mfa_pending", "aud": "freesdn-mfa"},
        )
        await seed.commit()

    async with factory() as session:
        with pytest.raises(HTTPException) as refused:
            await asyncio.wait_for(
                auth.login_mfa(
                    request=_request(),
                    response=Response(),
                    data=MfaLoginRequest(mfa_token=token, code="ABCDEF"),
                    session=session,
                ),
                timeout=8,
            )

    assert (refused.value.status_code, refused.value.detail) == (401, "Invalid MFA code")
    assert await _event_types(factory, user_id) == ["login_failed"]


@pytest.mark.parametrize(
    ("change", "event"),
    [
        ("reset", "password_reset"),
        ("mfa_on", "mfa_enabled"),
        ("mfa_off", "mfa_disabled"),
        ("everywhere", "session_revoked"),
    ],
)
async def test_a_change_that_locks_the_account_is_recorded_after_it(
    committed_user, change: str, event: str
) -> None:
    """E955: the change is saved, and its record does not wait for the change's own lock."""
    factory, user_id = committed_user
    secret = pyotp.random_base32()
    async with factory() as seed:
        user = await seed.get(User, user_id)
        user.mfa_enabled = change == "mfa_off"
        if change == "mfa_on":
            user.mfa_pending_secret = encrypt_field(secret)
        version = user.token_version or 0
        await seed.commit()

    async with factory() as session:
        # What the endpoint's dependency holds when the endpoint runs.
        user = (
            await session.execute(select(User).where(User.id == user_id).with_for_update())
        ).scalar_one()
        # The reset takes the lock itself, and is not signed in.
        if change == "reset":
            await session.rollback()
            token = create_access_token(
                subject=str(user_id),
                token_version=version,
                extra_claims={"type": "password_reset"},
            )
            call = auth.reset_password(
                PasswordResetConfirmSchema(token=token, new_password="New-Local-Passw0rd!x"),
                session,
                request=_request(),
            )
        elif change == "mfa_on":
            body = MfaEnableRequest(code=pyotp.TOTP(secret).now())
            call = auth.mfa_enable(body, user, session, request=_request())
        elif change == "mfa_off":
            body = MfaDisableRequest(password=OLD_PASSWORD)
            call = auth.mfa_disable(body, user, session, request=_request())
        else:
            call = auth.logout_all(Response(), user, session, request=_request())
        await asyncio.wait_for(call, timeout=8)

    assert await _event_types(factory, user_id) == [event]
    async with factory() as reader:
        assert (await reader.get(User, user_id)).token_version == version + 1


@pytest.mark.parametrize("proof", ["password", "code"])
async def test_a_refused_change_of_mfa_is_recorded_without_a_deadlock(
    committed_user, proof: str
) -> None:
    """E954: a wrong password or code for a change of the second factor. The change holds
    the account's row, and the record of the refusal waits for it."""
    factory, user_id = committed_user
    async with factory() as seed:
        user = await seed.get(User, user_id)
        user.mfa_enabled, user.mfa_secret = True, encrypt_field(pyotp.random_base32())
        if proof == "code":
            user.hashed_password = "!SSO_MANAGED"
        await seed.commit()

    body = {"password": "Not-The-Passw0rd!x"} if proof == "password" else {"code": "ABCDEF0123"}
    async with factory() as session:
        user = (
            await session.execute(select(User).where(User.id == user_id).with_for_update())
        ).scalar_one()
        with pytest.raises(HTTPException) as refused:
            await asyncio.wait_for(
                auth.mfa_disable(MfaDisableRequest(**body), user, session, request=_request()),
                timeout=8,
            )

    assert refused.value.status_code == 400
    assert await _event_types(factory, user_id) == ["mfa_failed"]
    async with factory() as reader:
        assert (await reader.get(User, user_id)).mfa_enabled is True
