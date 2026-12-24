# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A sign-in and a change of its account or organization do not wait for each other.

Deleting an organization, changing an account and making an API key hold its row and then
wait for the audit chain, for their own record. A sign-in of a member holds the chain, and its
security event
refers to both rows. With a lock against that too each waited for the other: the database
ended one of them, the change or the record of the sign-in.

Here the sign-in is recorded at the moment in between, on a connection of its own, as in
production. The audit rows stay (see ``test_audit_row_delete_ratchet.py``).
"""

from __future__ import annotations

import importlib.util
from collections.abc import AsyncIterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pyotp
import pytest
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.v1.endpoints import api_keys, auth, organizations, users
from app.core.security import create_access_token
from app.db.session import create_test_engine, get_session
from app.main import app
from app.models.api_keys import APIKey
from app.models.core import Organization, User, UserSession
from app.models.security_audit import SecurityEventRecord
from app.models.sso import SSOProtocol, SSOProvider, SSOProviderStatus
from app.services.sso import SSOService
from tests.account_helpers import (
    PASSWORD,
    account,
    client_from,
    fresh_address,
    request_from,
    sign_in,
)


@pytest.fixture
async def world(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[SimpleNamespace]:
    engine = create_test_engine()
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async def database_session() -> AsyncIterator[AsyncSession]:
        async with factory() as session:
            try:
                yield session
                await session.commit()
            except BaseException:
                await session.rollback()
                raise

    monkeypatch.setitem(app.dependency_overrides, get_session, database_session)
    monkeypatch.setattr("app.db.session.audit_session_factory", factory)
    monkeypatch.setattr(auth, "_AUTH_AUDIT_LOCK_TIMEOUT", "1s")
    async with factory() as seed:
        org = Organization(id=uuid4(), name="Sign-in fixture", slug=uuid4().hex)
        seed.add(org)
        await seed.flush()
        admin = await account(seed, None, "super_admin")
        member = await account(seed, org, "viewer", mfa_enabled=True, mfa_secret="owned")
        await seed.commit()
    ids = [admin.id, member.id]
    try:
        yield SimpleNamespace(factory=factory, org=org, admin=admin, member=member)
    finally:
        async with factory() as cleanup:
            await cleanup.execute(
                delete(SecurityEventRecord).where(SecurityEventRecord.user_id.in_(ids))
            )
            await cleanup.execute(delete(APIKey).where(APIKey.user_id.in_(ids)))
            await cleanup.execute(delete(UserSession).where(UserSession.user_id.in_(ids)))
            await cleanup.execute(delete(User).where(User.id.in_(ids)))
            await cleanup.execute(delete(Organization).where(Organization.id == org.id))
            await cleanup.commit()
        await engine.dispose()


@pytest.mark.parametrize("change", ["organization", "mfa reset", "rename", "delete", "api key"])
async def test_a_sign_in_is_recorded_while_the_change_is(
    world: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    """E1006 for the organization; the others had it before."""
    w, signed_in = world, []
    where, name = {
        "organization": (organizations, "_record_organization_change"),
        "api key": (api_keys, "log_request_change"),
    }.get(change, (users, "_audit_user_change"))
    record = getattr(where, name)

    async def after_a_sign_in(*args: Any, **kwargs: Any) -> None:
        await auth._audit_auth_event(
            action="login", request=request_from(fresh_address()), user=w.member
        )
        signed_in.append(change)
        await record(*args, **kwargs)

    monkeypatch.setattr(where, name, after_a_sign_in)
    person = f"/api/v1/users/{w.member.id}"
    method, path, body = {
        "organization": ("DELETE", f"/api/v1/organizations/{w.org.id}", None),
        "mfa reset": ("POST", person + "/mfa/reset", {"password": PASSWORD}),
        "rename": ("PATCH", person, {"username": f"renamed-{uuid4().hex[:8]}"}),
        "delete": ("DELETE", person, None),
        "api key": ("POST", "/api/v1/api-keys/", {"name": "own", "scopes": []}),
    }[change]
    who = w.member if change == "api key" else w.admin
    token = create_access_token(subject=str(who.id), token_version=who.token_version)
    async with client_from(fresh_address()) as client:
        client.headers["Authorization"] = "Bearer " + token
        answer = await client.request(method, path, json=body)
    assert answer.status_code in (200, 201, 204), answer.text
    assert signed_in == [change]
    async with w.factory() as db:
        events = await db.scalars(
            select(SecurityEventRecord.event_type).where(SecurityEventRecord.user_id == w.member.id)
        )
        assert "login_success" in list(events), "the sign-in waited for the change"


async def test_a_sign_in_is_recorded_while_the_token_is_checked(
    world: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1085: a change of the own account holds its row and asks Valkey about the token.
    While that took long, the record of a sign-in waited for the row with the chain."""
    w, checked = world, []
    verify = auth.verify_token

    async def during_a_sign_in(token: str, **kwargs: Any) -> Any:
        if not kwargs:  # the second check, under the lock
            await auth._audit_auth_event(
                action="login", request=request_from(fresh_address()), user=w.member
            )
            checked.append(token)
        return await verify(token, **kwargs)

    monkeypatch.setattr(auth, "verify_token", during_a_sign_in)
    token = create_access_token(subject=str(w.member.id), token_version=w.member.token_version)
    async with client_from(fresh_address()) as client:
        client.headers["Authorization"] = "Bearer " + token
        answer = await client.post("/api/v1/auth/mfa/disable", json={"password": "Wrong-1!"})
    assert answer.status_code == 400, answer.text
    assert checked == [token]
    async with w.factory() as db:
        events = await db.scalars(
            select(SecurityEventRecord.event_type).where(SecurityEventRecord.user_id == w.member.id)
        )
        assert "login_success" in list(events), "the sign-in waited for the change"


async def _a_sign_in(w: SimpleNamespace) -> None:
    await auth._audit_auth_event(
        action="login", request=request_from(fresh_address()), user=w.member
    )


async def _sign_ins(w: SimpleNamespace) -> int:
    async with w.factory() as db:
        events = await db.scalars(
            select(SecurityEventRecord.event_type).where(SecurityEventRecord.user_id == w.member.id)
        )
        return list(events).count("login_success")


async def test_a_sign_in_is_recorded_while_the_command_line_changes_it(
    world: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1085: manage.py held the row as well, and then waited for the audit chain."""
    w = world
    path = Path(__file__).resolve().parents[2] / "scripts" / "manage.py"
    spec = importlib.util.spec_from_file_location("manage_under_test", path)
    assert spec is not None and spec.loader is not None
    manage = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(manage)
    record = manage._record

    async def after_a_sign_in(*args: Any) -> None:
        await _a_sign_in(w)
        await record(*args)

    monkeypatch.setattr("app.db.session.async_session_factory", w.factory)
    monkeypatch.setattr(manage, "_record", after_a_sign_in)
    done = ({"mfa_enabled": False, "mfa_secret": None}, "MFA removed by CLI", "Removed.")
    await manage._change_user_async(w.member.email, "manage.remove_mfa", lambda _user: done)
    async with w.factory() as db:
        assert (await db.get(User, w.member.id)).mfa_enabled is False
    assert await _sign_ins(w) == 1, "the sign-in waited for the change"


async def test_a_sign_in_is_recorded_while_another_one_ends(
    world: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1085: the second step of a sign-in holds the row while its token is claimed, on a
    connection of its own."""
    w, claimed = world, []
    secret = pyotp.random_base32()
    async with w.factory() as db:
        (await db.get(User, w.member.id)).mfa_secret = secret
        await db.commit()
    first = await sign_in(fresh_address(), w.member.email)
    assert first.status_code == 200, first.text
    before = await _sign_ins(w)

    from app.core import token_blacklist

    claim = token_blacklist.claim_token_jti

    async def during_a_sign_in(*args: Any) -> bool:
        await _a_sign_in(w)
        claimed.append(await _sign_ins(w))
        return await claim(*args)

    monkeypatch.setattr(token_blacklist, "claim_token_jti", during_a_sign_in)
    async with client_from(fresh_address()) as client:
        body = {"mfa_token": first.json()["mfa_token"], "code": pyotp.TOTP(secret).now()}
        answer = await client.post("/api/v1/auth/login/mfa", json=body)
    assert answer.status_code == 200, answer.text
    assert claimed == [before + 1], "the sign-in waited for the other one"


async def test_a_sign_in_is_recorded_while_one_through_sso_goes_on(
    world: SimpleNamespace,
) -> None:
    """E1085: the callback holds the row from here to the end of its request."""
    w = world
    async with w.factory() as db:
        provider = SSOProvider(
            id=uuid4(),
            organization_id=w.org.id,
            name="Sign-in fixture",
            slug=uuid4().hex,
            protocol=SSOProtocol.OIDC,
            status=SSOProviderStatus.ACTIVE,
            oidc_issuer="https://owned.example.invalid",
            oidc_client_id="owned-client",
            default_role="viewer",
        )
        db.add(provider)
        await db.flush()
        member = await db.get(User, w.member.id)
        member.auth_provider, member.external_id = "oidc", "asserted-subject"
        member.sso_provider_id = provider.id
        await db.commit()
    async with w.factory() as db:
        user = await SSOService(db)._provision_or_update_user(
            await db.get(SSOProvider, provider.id),
            {"email": w.member.email, "username": w.member.username},
            {"sub": "asserted-subject", "email": w.member.email, "email_verified": True},
        )
        assert user.id == w.member.id
        await _a_sign_in(w)
        assert await _sign_ins(w) == 1, "the sign-in waited for the callback"
        await db.commit()
