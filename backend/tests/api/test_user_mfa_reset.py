# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An administrator's MFA reset (project decision D1, 2026-12-11), on the real app and database.

A user who lost the authenticator and the backup codes stayed locked out until someone
edited the database: turning MFA off needs the account's own password (an SSO-only user
has none) and no administrator could reset it.
"""

import json
import secrets
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pyotp
import pytest
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints import auth
from app.core import redis_client
from app.core.security import create_access_token, decode_token, get_password_hash
from app.core.security_utils import encrypt_field
from app.db.session import create_test_engine, get_session
from app.main import app
from app.models.api_keys import APIKey, generate_api_key
from app.models.core import Organization, User, UserSession
from app.models.security_audit import AuditLogRecord, SecurityEventRecord

RECOVERY = "0A1B2C3D4E"
PEOPLE = {
    # name: (role, organization (None: no organization), MFA: on, off or "pending")
    "super": ("super_admin", 0, False),
    "super2": ("super_admin", 1, True),
    "orgadmin": ("org_admin", 0, False),
    "orgadmin2": ("org_admin", 0, True),
    "siteadmin": ("site_admin", 0, False),
    "viewer": ("viewer", 0, True),
    "outsider": ("viewer", 1, True),
    "plain": ("viewer", 0, False),
    "enrolling": ("viewer", 0, "pending"),
    "loneadmin": ("org_admin", None, False),
    "lone": ("viewer", None, True),
}


@pytest.fixture
async def world(monkeypatch):
    engine = create_test_engine()

    async def database_session():
        async with AsyncSession(engine, expire_on_commit=False) as session:
            try:
                yield session
                await session.commit()
            except BaseException:
                await session.rollback()
                raise

    monkeypatch.setitem(app.dependency_overrides, get_session, database_session)
    w = SimpleNamespace(
        engine=engine,
        orgs=[uuid4(), uuid4()],
        ids={name: uuid4() for name in PEOPLE},
        # each person their own password, so a test can tell whose was checked
        passwords={name: secrets.token_urlsafe(18) + "Aa1!" for name in PEOPLE},
        tokens={},
        key=None,
    )
    try:
        async with AsyncSession(engine) as seed:
            seed.add_all(
                Organization(id=org, name="Owned MFA reset", slug=uuid4().hex) for org in w.orgs
            )
            await seed.flush()
            for name, (role, org, mfa) in PEOPLE.items():
                login = "owned-mfa-reset-" + uuid4().hex
                on = mfa is True
                seed.add(
                    User(
                        id=w.ids[name],
                        organization_id=None if org is None else w.orgs[org],
                        username=login,
                        email=login + "@example.com",
                        full_name="Owned MFA reset " + name,
                        hashed_password=get_password_hash(w.passwords[name]),
                        role=role,
                        is_active=True,
                        is_verified=True,
                        token_version=1,
                        mfa_enabled=on,
                        mfa_secret="owned-secret" if on else None,
                        mfa_backup_codes="owned-codes" if on else None,
                        mfa_pending_secret="owned-pending" if mfa == "pending" else None,
                        mfa_pending_backup_codes="owned-pending" if mfa == "pending" else None,
                    )
                )
            await seed.flush()
            for name in PEOPLE:
                token = create_access_token(str(w.ids[name]), token_version=1)
                claims = await decode_token(token)
                w.tokens[name] = token
                seed.add(
                    UserSession(
                        user_id=w.ids[name],
                        access_jti=claims["jti"],
                        created_at=datetime.now(UTC),
                        expires_at=datetime.now(UTC) + timedelta(minutes=10),
                    )
                )
            raw, prefix, key_hash = generate_api_key()
            w.key = raw
            seed.add(
                APIKey(
                    user_id=w.ids["orgadmin"],
                    name="Owned MFA reset key",
                    key_prefix=prefix,
                    key_hash=key_hash,
                    scopes=[],
                    is_active=True,
                )
            )
            await seed.commit()
        yield w
    finally:
        async with AsyncSession(engine) as cleanup:
            ids = list(w.ids.values())
            await cleanup.execute(delete(APIKey).where(APIKey.user_id.in_(ids)))
            await cleanup.execute(delete(UserSession).where(UserSession.user_id.in_(ids)))
            await cleanup.execute(delete(User).where(User.id.in_(ids)))
            await cleanup.execute(delete(Organization).where(Organization.id.in_(w.orgs)))
            await cleanup.commit()
        await engine.dispose()


async def _call(method, path, *, headers, json=None):
    # A fresh client address per call: the route shares the 5-a-minute auth limit.
    peer = uuid4().int
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(
            app=app,
            raise_app_exceptions=False,
            client=(f"198.18.{peer >> 8 & 255}.{peer & 255}", 41000),
        ),
        base_url="http://test",
    ) as client:
        return await client.request(method, path, headers=headers, json=json)


async def _reset(w, actor, target, password=None, headers=None):
    return await _call(
        "POST",
        f"/api/v1/users/{w.ids[target]}/mfa/reset",
        headers=headers or {"Authorization": "Bearer " + w.tokens[actor]},
        json={"password": w.passwords[actor] if password is None else password},
    )


async def _user(w, name):
    async with AsyncSession(w.engine) as db:
        return await db.get(User, w.ids[name])


async def test_an_org_admin_resets_a_users_mfa_and_ends_their_sessions(world):
    w = world
    me = {"Authorization": "Bearer " + w.tokens["viewer"]}
    assert (await _call("GET", "/api/v1/auth/me", headers=me)).status_code == 200

    reply = await _reset(w, "orgadmin", "viewer")
    assert reply.status_code == 200, reply.text
    assert reply.json()["id"] == str(w.ids["viewer"])
    assert reply.json()["mfa_enabled"] is False

    user = await _user(w, "viewer")
    assert (user.mfa_enabled, user.mfa_secret, user.mfa_backup_codes) == (False, None, None)
    assert user.token_version == 2
    # the user's sessions are over
    assert (await _call("GET", "/api/v1/auth/me", headers=me)).status_code == 401
    async with AsyncSession(w.engine) as db:
        rows = (
            (await db.execute(select(UserSession).where(UserSession.user_id == w.ids["viewer"])))
            .scalars()
            .all()
        )
        assert rows and all(row.revoked_at is not None for row in rows)
        audit = (
            (
                await db.execute(
                    select(AuditLogRecord).where(
                        AuditLogRecord.resource_id == str(w.ids["viewer"]),
                        AuditLogRecord.action == "user.mfa_reset",
                    )
                )
            )
            .scalars()
            .all()
        )
        assert len(audit) == 1 and audit[0].actor_id == str(w.ids["orgadmin"])
        assert audit[0].changes["confirmed_with"] == "password"
        events = (
            (
                await db.execute(
                    select(SecurityEventRecord).where(
                        SecurityEventRecord.user_id == w.ids["viewer"],
                        SecurityEventRecord.event_type == "mfa_disabled",
                    )
                )
            )
            .scalars()
            .all()
        )
        assert [event.success for event in events] == [True]
        assert events[0].details["confirmed_with"] == "password"
    # the administrator's own session goes on
    admin = {"Authorization": "Bearer " + w.tokens["orgadmin"]}
    assert (await _call("GET", "/api/v1/auth/me", headers=admin)).status_code == 200


async def test_a_wrong_administrator_password_changes_nothing(world):
    w = world
    reply = await _reset(w, "orgadmin", "viewer", password="not-the-password-1A!")
    assert reply.status_code == 400
    # the user's own password is not the administrator's
    reply = await _reset(w, "orgadmin", "viewer", password=w.passwords["viewer"])
    assert reply.status_code == 400
    user = await _user(w, "viewer")
    assert (user.mfa_enabled, user.token_version) == (True, 1)
    async with AsyncSession(w.engine) as db:
        events = (
            (
                await db.execute(
                    select(SecurityEventRecord).where(
                        SecurityEventRecord.user_id == w.ids["viewer"],
                        SecurityEventRecord.event_type == "mfa_disabled",
                    )
                )
            )
            .scalars()
            .all()
        )
        assert [event.success for event in events] == [False, False]  # attempts recorded


@pytest.mark.parametrize(
    ("actor", "target", "status"),
    [
        ("super", "super2", 200),  # a super admin resets anyone, in any organization
        ("orgadmin", "orgadmin2", 403),  # not an equal
        ("orgadmin", "outsider", 403),  # not another organization's user
        ("siteadmin", "viewer", 403),  # not below an organization administrator
        ("viewer", "outsider", 403),
        ("orgadmin", "orgadmin", 400),  # never oneself
        ("orgadmin", "plain", 409),  # nothing to reset
        ("orgadmin", "enrolling", 200),  # an unfinished enrollment is cleared too
        ("loneadmin", "lone", 403),  # an administrator with no organization: nobody's
    ],
)
async def test_who_may_reset_whose_mfa(world, actor, target, status):
    w = world
    before = await _user(w, target)
    reply = await _reset(w, actor, target)
    assert reply.status_code == status, reply.text
    after = await _user(w, target)
    if status == 200:
        assert after.mfa_enabled is False and after.token_version == before.token_version + 1
        assert (after.mfa_secret, after.mfa_pending_secret) == (None, None)
    else:
        assert (after.mfa_enabled, after.mfa_secret, after.token_version) == (
            before.mfa_enabled,
            before.mfa_secret,
            before.token_version,
        )


async def _signs_in_through_sso(w, name, *, secret=None):
    """No password here; MFA with ``secret`` and one recovery code, or off."""
    async with AsyncSession(w.engine) as db:
        user = await db.get(User, w.ids[name])
        user.hashed_password = "!SSO_MANAGED"
        user.mfa_enabled = secret is not None
        user.mfa_secret = encrypt_field(secret) if secret else None
        user.mfa_backup_codes = json.dumps([get_password_hash(RECOVERY)]) if secret else None
        await db.commit()


async def _confirm(w, actor, target, **body):
    headers = {"Authorization": "Bearer " + w.tokens[actor]}
    path = f"/api/v1/users/{w.ids[target]}/mfa/reset"
    return await _call("POST", path, headers=headers, json=body)


async def test_an_administrator_without_a_password_confirms_with_a_code(world):
    """E1007: one who signs in only through SSO was asked for a password that does not
    exist, so could reset nobody. Each code works once, and the session goes on."""
    w = world
    secret = pyotp.random_base32()
    await _signs_in_through_sso(w, "orgadmin", secret=secret)
    wrong = await _confirm(w, "orgadmin", "viewer", code="ABCDEF0123")
    by_password = await _confirm(w, "orgadmin", "viewer", password=w.passwords["orgadmin"])
    assert (wrong.status_code, by_password.status_code) == (400, 400)
    assert "no password here" in by_password.json()["error"]["message"]
    await _unchanged(w, "viewer")

    code = pyotp.TOTP(secret).now()
    right = await _confirm(w, "orgadmin", "viewer", code=code)
    again = await _confirm(w, "orgadmin", "enrolling", code=code)
    recovery = await _confirm(w, "orgadmin", "enrolling", code=RECOVERY)
    assert [a.status_code for a in (right, again, recovery)] == [200, 400, 200], right.text
    assert (await _user(w, "viewer")).mfa_enabled is False
    admin = await _user(w, "orgadmin")
    assert (admin.mfa_enabled, admin.mfa_backup_codes, admin.token_version) == (True, "[]", 1)

    # Each wrong code is recorded for the one it was aimed at, as a wrong password is, and
    # not as a change of the administrator's own MFA. What went through says with what.
    assert await _reset_events(w, "orgadmin") == []
    was_wrong = "the administrator's code was wrong"
    assert await _reset_events(w, "viewer") == [(False, None, was_wrong), (True, "code", None)]
    assert await _reset_events(w, "enrolling") == [(False, None, was_wrong), (True, "code", None)]
    async with AsyncSession(w.engine) as db:
        own = await db.scalars(
            select(AuditLogRecord.action).where(
                AuditLogRecord.resource_id == str(w.ids["orgadmin"])
            )
        )
        assert list(own) == []
        rows = await db.scalars(
            select(AuditLogRecord.changes).where(
                AuditLogRecord.resource_id == str(w.ids["viewer"]),
                AuditLogRecord.action == "user.mfa_reset",
            )
        )
        assert [row["confirmed_with"] for row in rows] == ["code"]


async def _reset_events(w, name):
    """The security events of this person: went through or not, with what, and why not."""
    async with AsyncSession(w.engine) as db:
        events = await db.scalars(
            select(SecurityEventRecord)
            .where(SecurityEventRecord.user_id == w.ids[name])
            .order_by(SecurityEventRecord.timestamp)
        )
        return [
            (event.success, event.details.get("confirmed_with"), event.details.get("reason"))
            for event in events
        ]


async def test_an_administrator_without_password_and_mfa_is_told_what_to_do(world):
    """E1007: nothing would show that it is them. Turning MFA on ends every session, so
    whoever only has the session does not get further that way."""
    await _signs_in_through_sso(world, "orgadmin")
    for body in ({"code": "123456"}, {"password": "anything"}):
        reply = await _confirm(world, "orgadmin", "viewer", **body)
        assert reply.status_code == 409, reply.text
        assert "Turn on MFA for it first" in reply.json()["error"]["message"]
    await _unchanged(world, "viewer")


async def test_a_code_does_not_replace_an_administrators_password(world):
    """E1007: as for their own MFA. And something has to be given."""
    code = await _confirm(world, "orgadmin2", "viewer", code="123456")
    nothing = await _confirm(world, "orgadmin2", "viewer")
    assert (code.status_code, nothing.status_code) == (400, 422), code.text
    await _unchanged(world, "viewer")
    # No password was given, so none was wrong: nothing is counted or recorded.
    assert await _reset_events(world, "viewer") == []
    client = redis_client.get_async_redis()
    try:
        keys = await client.keys(f"auth:mfa:attempts:*{world.ids['orgadmin2']}*")
    finally:
        await client.aclose()
    assert keys == []


async def test_nobody_is_told_of_a_wrong_code_by_another_organizations_administrator(world):
    """E1007: or an administrator could fill the record of anybody. The code is not even
    looked at."""
    w = world
    secret = pyotp.random_base32()
    await _signs_in_through_sso(w, "orgadmin", secret=secret)
    for target in ("outsider", "orgadmin2"):
        for code in ("ABCDEF0123", RECOVERY):
            reply = await _confirm(w, "orgadmin", target, code=code)
            assert reply.status_code == 403, reply.text
        assert await _reset_events(w, target) == []
    recovery = await _confirm(w, "orgadmin", "viewer", code=RECOVERY)
    assert recovery.status_code == 200, "it was not used up"


@pytest.mark.parametrize("proof", ["password", "code"])
async def test_the_attempts_of_an_administrator_are_limited(world, proof):
    """E1007, E1017: with the count of their own changes, or the reset would be the place
    to go on guessing. The last one ends the administrator's sessions, nobody else's."""
    w = world
    secret = pyotp.random_base32()
    whose, limit = "password", 10
    if proof == "code":
        await _signs_in_through_sso(w, "orgadmin", secret=secret)
        whose, limit = "change", 5
    client = redis_client.get_async_redis()
    try:
        key = f"auth:mfa:attempts:{whose}:{w.ids['orgadmin']}:1"
        await client.set(key, limit - 1, ex=3000)
    finally:
        await client.aclose()
    right = {"password": w.passwords["orgadmin"], "code": pyotp.TOTP(secret).now()}
    wrong = {"password": "not-the-password-1A!", "code": "ABCDEF0123"}
    last = await _confirm(w, "orgadmin", "viewer", **{proof: wrong[proof]})
    refused = await _confirm(w, "orgadmin", "viewer", **{proof: right[proof]})
    assert (last.status_code, refused.status_code) == (429, 401), last.text
    assert "Your account is signed out on every device" in last.json()["error"]["message"]
    await _unchanged(w, "viewer")
    assert (await _user(w, "orgadmin")).token_version == 2
    was_wrong = f"the administrator's {proof} was wrong"
    assert await _reset_events(w, "viewer") == [(False, None, was_wrong)]

    w.tokens["orgadmin"] = create_access_token(str(w.ids["orgadmin"]), token_version=2)
    again = await _confirm(w, "orgadmin", "viewer", **{proof: right[proof]})
    assert again.status_code == 200, "after a new sign-in"


async def test_a_session_that_ended_does_not_confirm(world, monkeypatch):
    """E1007: the administrator's row is read again for the code. What ended meanwhile
    (here with the code already right) must not look current because of it."""
    w = world
    secret = pyotp.random_base32()
    await _signs_in_through_sso(w, "orgadmin", secret=secret)
    confirm = auth._confirm_mfa_change

    async def signed_out_after(user, **kwargs):
        await confirm(user, **kwargs)
        await kwargs["session"].commit()
        async with AsyncSession(w.engine) as db:
            admin = await db.get(User, w.ids["orgadmin"])
            admin.token_version += 1
            await db.commit()

    monkeypatch.setattr(auth, "_confirm_mfa_change", signed_out_after)
    reply = await _confirm(w, "orgadmin", "viewer", code=pyotp.TOTP(secret).now())
    assert reply.status_code == 401, reply.text
    await _unchanged(w, "viewer")


async def test_an_api_key_cannot_reset_mfa(world):
    w = world
    reply = await _reset(w, "orgadmin", "viewer", headers={"X-API-Key": w.key})
    assert reply.status_code == 403
    assert (await _user(w, "viewer")).mfa_enabled is True


async def _unchanged(w, name):
    """Nothing of the reset is kept: MFA, token version, sessions, its audit row."""
    user = await _user(w, name)
    assert (user.mfa_enabled, user.mfa_secret, user.token_version) == (True, "owned-secret", 1)
    async with AsyncSession(w.engine) as db:
        sessions = (
            (await db.execute(select(UserSession).where(UserSession.user_id == w.ids[name])))
            .scalars()
            .all()
        )
        assert sessions and all(row.revoked_at is None for row in sessions)
        audit = (
            await db.execute(
                select(AuditLogRecord.id).where(
                    AuditLogRecord.resource_id == str(w.ids[name]),
                    AuditLogRecord.action == "user.mfa_reset",
                )
            )
        ).all()
        assert audit == []


async def test_a_reset_without_its_audit_row_rolls_back(world, monkeypatch):
    from app.services.audit import AuditService

    async def broken(self, record):
        raise RuntimeError("audit store down")

    monkeypatch.setattr(AuditService, "persist_record", broken)
    reply = await _reset(world, "orgadmin", "viewer")
    assert reply.status_code == 500
    await _unchanged(world, "viewer")


async def test_a_reset_without_its_security_event_rolls_back(world, monkeypatch):
    from app.services.security_audit import PersistentSecurityAuditService

    async def broken(*args, **kwargs):
        raise RuntimeError("event store down")

    monkeypatch.setattr(PersistentSecurityAuditService, "create_security_event", broken)
    reply = await _reset(world, "orgadmin", "viewer")
    assert reply.status_code == 500
    await _unchanged(world, "viewer")


async def test_the_password_check_is_refused_while_the_rate_limit_is_down(world, monkeypatch):
    """Login answers 503 when Valkey is down; the reset's password check must as well,
    not fall back to a counter in each worker."""
    from app.core import redis_client

    real = redis_client.get_async_redis

    def flaky(*args, **kwargs):
        client = real(*args, **kwargs)

        class Down:
            def __getattr__(self, name):
                return getattr(client, name)

            async def incr(self, key, *a, **k):
                if str(key).startswith("auth:ratelimit:"):
                    raise ConnectionError("valkey down")
                return await client.incr(key, *a, **k)

        return Down()

    monkeypatch.setattr(redis_client, "get_async_redis", flaky)
    reply = await _reset(world, "orgadmin", "viewer")
    assert reply.status_code == 503, reply.text
    await _unchanged(world, "viewer")
