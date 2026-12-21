# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A wrong current password on Change password must not stall the audit chain.

``_get_security_mutation_user`` locks the user's row (FOR UPDATE) until the endpoint
ends. A wrong current password was audited before that: the audit writes through its
own connection, takes the audit chain's advisory lock, and its security event's foreign
key to the user waits for the row lock the request still held. The request waited on
itself, and every audited request on the instance, logins included, queued behind the
advisory lock until the API was restarted (fsdn-lab, 2026-12-10).

Both tests use two real connections and committed rows, as production does; the
usual harness hands the audit the test's own session, where this cannot happen.
The audit rows they write stay in place, as in production (see
``test_audit_row_delete_ratchet.py``); the user and organization are removed.
"""

from __future__ import annotations

import asyncio
import os
import time
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool
from starlette.requests import Request

from app.api.v1.endpoints import auth
from app.core.security import get_password_hash
from app.models.core import Organization, User
from app.models.security_audit import SecurityEventRecord
from app.schemas.core import PasswordChangeRequest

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
