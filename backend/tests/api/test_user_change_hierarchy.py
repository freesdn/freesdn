# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Gate S2: another user's account is changed only by a caller of a higher role.

The role hierarchy was checked only when the role itself changed, so an organization
administrator could change a peer's or a super administrator's email (and then have a
reset link sent to it), disable them or delete them. On the real app and database.
"""

import secrets
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import validate_role_assignment
from app.core.security import create_access_token, decode_token, get_password_hash
from app.db.session import create_test_engine, get_session
from app.main import app
from app.models.api_keys import APIKey, generate_api_key
from app.models.core import Organization, User, UserSession

PEOPLE = {
    # name: role (all in one organization)
    "super": "super_admin",
    "super2": "super_admin",
    "orgadmin": "org_admin",
    "orgadmin2": "org_admin",
    "siteadmin": "site_admin",
    "viewer": "viewer",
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
    w = SimpleNamespace(engine=engine, org=uuid4(), ids={n: uuid4() for n in PEOPLE}, tokens={})
    try:
        async with AsyncSession(engine) as seed:
            seed.add(Organization(id=w.org, name="Owned account changes", slug=uuid4().hex))
            await seed.flush()
            for name, role in PEOPLE.items():
                login = "owned-change-" + uuid4().hex
                seed.add(
                    User(
                        id=w.ids[name],
                        organization_id=w.org,
                        username=login,
                        email=login + "@example.com",
                        full_name="Owned account " + name,
                        hashed_password=get_password_hash(secrets.token_urlsafe(18) + "Aa1!"),
                        role=role,
                        is_active=True,
                        is_verified=True,
                        language="en",
                        token_version=1,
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
            await seed.commit()
        yield w
    finally:
        async with AsyncSession(engine) as cleanup:
            ids = list(w.ids.values())
            await cleanup.execute(delete(UserSession).where(UserSession.user_id.in_(ids)))
            await cleanup.execute(delete(User).where(User.id.in_(ids)))
            await cleanup.execute(delete(Organization).where(Organization.id == w.org))
            await cleanup.commit()
        await engine.dispose()


async def _call(method, path, *, token=None, json=None):
    peer = uuid4().int
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(
            app=app,
            raise_app_exceptions=False,
            client=(f"198.18.{peer >> 8 & 255}.{peer & 255}", 41000),
        ),
        base_url="http://test",
    ) as client:
        headers = {"Authorization": "Bearer " + token} if token else {}
        return await client.request(method, path, headers=headers, json=json)


async def _patch(w, actor, target, body):
    return await _call("PATCH", f"/api/v1/users/{w.ids[target]}", token=w.tokens[actor], json=body)


async def _user(w, name):
    async with AsyncSession(w.engine) as db:
        return await db.get(User, w.ids[name])


def _state(user):
    return (
        user.email,
        user.username,
        user.full_name,
        user.is_active,
        user.language,
        user.token_version,
        user.deleted_at,
    )


def _changes():
    new = "owned-change-" + uuid4().hex
    return [
        {"email": new + "@example.com"},
        {"username": new},
        {"full_name": "Taken over"},
        {"is_active": False},
        {"language": "de"},
    ]


@pytest.mark.parametrize("target", ["orgadmin2", "super"])
@pytest.mark.parametrize("change", range(5))
async def test_an_org_admin_cannot_change_an_equal_or_higher_account(world, target, change):
    w = world
    before = _state(await _user(w, target))

    reply = await _patch(w, "orgadmin", target, _changes()[change])

    assert reply.status_code == 403, reply.text
    assert reply.json()["error"]["message"] == (
        "You can change only accounts whose role is below yours"
    )
    assert _state(await _user(w, target)) == before


@pytest.mark.parametrize("target", ["orgadmin2", "super"])
async def test_an_org_admin_cannot_delete_an_equal_or_higher_account(world, target):
    w = world

    reply = await _call("DELETE", f"/api/v1/users/{w.ids[target]}", token=w.tokens["orgadmin"])

    assert reply.status_code == 403, reply.text
    assert (await _user(w, target)).deleted_at is None


@pytest.mark.parametrize("target", ["siteadmin", "viewer"])
async def test_an_org_admin_changes_and_deletes_a_lower_account(world, target):
    w = world

    renamed = await _patch(w, "orgadmin", target, {"full_name": "Renamed"})
    assert renamed.status_code == 200, renamed.text
    user = await _user(w, target)
    assert (user.full_name, user.token_version) == ("Renamed", 1)

    deleted = await _call("DELETE", f"/api/v1/users/{w.ids[target]}", token=w.tokens["orgadmin"])
    assert deleted.status_code == 204, deleted.text
    assert (await _user(w, target)).deleted_at is not None


async def test_an_email_change_ends_the_accounts_sessions_and_reset_links(world):
    """An email change is a credential change: the reset link already sent to the old
    address carries the old version, and so does every session."""
    w = world
    link = create_access_token(
        str(w.ids["viewer"]),
        expires_delta=timedelta(hours=1),
        token_version=1,
        extra_claims={"type": "password_reset"},
    )
    assert (await _call("GET", "/api/v1/auth/me", token=w.tokens["viewer"])).status_code == 200

    new = "owned-change-" + uuid4().hex + "@example.com"
    reply = await _patch(w, "orgadmin", "viewer", {"email": new})

    assert reply.status_code == 200, reply.text
    user = await _user(w, "viewer")
    assert (user.email, user.token_version) == (new, 2)
    assert (await _call("GET", "/api/v1/auth/me", token=w.tokens["viewer"])).status_code == 401
    assert await _listed_active(w, "viewer") == 0
    reset = await _call(
        "POST",
        "/api/v1/auth/password/reset",
        json={"token": link, "new_password": secrets.token_urlsafe(18) + "Aa1!"},
    )
    assert reset.status_code == 401, reset.text
    assert (await _user(w, "viewer")).hashed_password == user.hashed_password


async def test_the_same_email_sent_again_is_no_change(world):
    w = world
    email = (await _user(w, "viewer")).email

    reply = await _patch(w, "orgadmin", "viewer", {"email": email})

    assert reply.status_code == 200, reply.text
    assert (await _user(w, "viewer")).token_version == 1
    assert await _listed_active(w, "viewer") == 1


async def _listed_active(w, name) -> int:
    async with AsyncSession(w.engine) as db:
        rows = (
            (await db.execute(select(UserSession).where(UserSession.user_id == w.ids[name])))
            .scalars()
            .all()
        )
    return sum(1 for row in rows if row.revoked_at is None and not row.is_revoked)


@pytest.mark.parametrize(
    "change", [{"is_active": False}, {"role": "viewer"}], ids=["disabled", "role changed"]
)
async def test_a_change_that_ends_the_sessions_ends_them_in_the_list_too(world, change):
    """an email change, a disable or a role change ended the
    account's sessions by its token version and left them listed as active."""
    w = world
    target = "siteadmin"
    assert await _listed_active(w, target) == 1

    reply = await _patch(w, "orgadmin", target, change)

    assert reply.status_code == 200, reply.text
    assert (await _user(w, target)).token_version == 2
    assert await _listed_active(w, target) == 0


async def test_an_unscoped_super_admin_changes_and_deletes_another_super_admin(world):
    """As for an MFA reset (project decision D1): a super administrator may change anyone's
    account; the last-super-administrator guard still keeps one."""
    w = world

    renamed = await _patch(w, "super", "super2", {"full_name": "Renamed"})
    assert renamed.status_code == 200, renamed.text
    assert (await _user(w, "super2")).full_name == "Renamed"

    deleted = await _call("DELETE", f"/api/v1/users/{w.ids['super2']}", token=w.tokens["super"])
    assert deleted.status_code == 204, deleted.text


async def test_an_org_admin_changes_their_own_account(world):
    """A caller's own account is left to the guards against self-lockout; changing one's
    own email ends one's own sessions too."""
    w = world

    renamed = await _patch(w, "orgadmin", "orgadmin", {"full_name": "Renamed"})
    assert renamed.status_code == 200, renamed.text

    new = "owned-change-" + uuid4().hex + "@example.com"
    moved = await _patch(w, "orgadmin", "orgadmin", {"email": new})
    assert moved.status_code == 200, moved.text
    assert (await _user(w, "orgadmin")).token_version == 2
    assert (await _call("GET", "/api/v1/auth/me", token=w.tokens["orgadmin"])).status_code == 401

    disabled = await _patch(w, "super", "super", {"is_active": False})
    assert disabled.status_code == 400, disabled.text


@pytest.mark.parametrize(
    ("owner", "target", "scopes", "change", "allowed"),
    [
        ("orgadmin", "orgadmin", [], "email", False),
        ("orgadmin", "orgadmin", ["user:update"], "email", False),
        ("orgadmin", "orgadmin", ["user:update"], "full_name", True),
        ("orgadmin", "viewer", ["user:update"], "email", False),
        ("orgadmin", "viewer", ["user:update"], "full_name", True),
        ("super", "super2", [], "email", False),
    ],
    ids=[
        "unscoped key, own email",
        "user:update key, own email",
        "user:update key, own name",
        "user:update key, a lower account's email",
        "user:update key, a lower account's name",
        "unscoped super admin key, a peer's email",
    ],
)
async def test_an_api_key_changes_no_email(world, owner, target, scopes, change, allowed):
    """a key holding ``user:update`` changed an
    account's email (its owner's, left to the self guards; a lower account's; with an
    unscoped super administrator's key, a peer super administrator's), and a reset
    mailed to the new address then set a password: the key became that account. An
    email changes in a signed-in session; other fields still change through a key."""
    w = world
    raw, prefix, key_hash = generate_api_key()
    async with AsyncSession(w.engine) as seed:
        key_id = uuid4()
        key = APIKey(
            id=key_id,
            user_id=w.ids[owner],
            name="Owned email key",
            key_prefix=prefix,
            key_hash=key_hash,
            scopes=scopes,
            is_active=True,
        )
        seed.add(key)
        await seed.commit()
    before = await _user(w, target)
    value = "owned-new-" + uuid4().hex + ("@example.com" if change == "email" else "")
    try:
        peer = uuid4().int
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(
                app=app,
                raise_app_exceptions=False,
                client=(f"198.18.{peer >> 8 & 255}.{peer & 255}", 41000),
            ),
            base_url="http://test",
        ) as client:
            reply = await client.patch(
                f"/api/v1/users/{w.ids[target]}",
                headers={"X-API-Key": raw},
                json={change: value},
            )
        after = await _user(w, target)
    finally:
        async with AsyncSession(w.engine) as cleanup:
            await cleanup.execute(delete(APIKey).where(APIKey.id == key_id))
            await cleanup.commit()

    if allowed:
        assert reply.status_code == 200, reply.text
        assert after.full_name == value
    else:
        assert reply.status_code == 403, reply.text
        assert "signed-in session" in reply.json()["error"]["message"]
        assert (after.email, after.token_version) == (before.email, before.token_version)


# --- who gives which role ---------------------------------------------------------


@pytest.mark.parametrize("role", ["site_admin", "org_admin", "super_admin"])
def test_a_site_admin_gives_no_role_as_high_as_their_own(role):
    with pytest.raises(HTTPException) as refused:
        validate_role_assignment("site_admin", role)
    assert refused.value.status_code == 403
    validate_role_assignment("site_admin", "operator")


async def _create(w, actor, role):
    login = "owned-change-" + uuid4().hex
    body = {
        "email": login + "@example.com",
        "username": login,
        "password": secrets.token_urlsafe(18) + "Aa1!",
        "role": role,
        "organization_id": str(w.org),
    }
    reply = await _call("POST", "/api/v1/users/", token=w.tokens[actor], json=body)
    async with AsyncSession(w.engine) as db:
        created = await db.scalar(select(User.id).where(User.username == login))
    if created:
        w.ids[login] = created
    return reply, created


@pytest.mark.parametrize(
    ("actor", "role", "allowed"),
    [
        ("super", "super_admin", False),
        ("super", "org_admin", True),
        ("orgadmin", "super_admin", False),
        ("orgadmin", "org_admin", False),
        ("orgadmin", "site_admin", True),
        ("siteadmin", "site_admin", False),
        ("siteadmin", "viewer", False),
    ],
)
async def test_an_account_is_created_only_below_the_callers_role(world, actor, role, allowed):
    """A site administrator creates no accounts at all, not even a viewer's."""
    reply, created = await _create(world, actor, role)

    assert reply.status_code == (201 if allowed else 403), reply.text
    assert (created is not None) is allowed


@pytest.mark.parametrize(
    ("actor", "target", "role", "allowed"),
    [
        ("super", "viewer", "super_admin", False),
        ("super", "viewer", "org_admin", True),
        ("orgadmin", "viewer", "super_admin", False),
        ("orgadmin", "viewer", "org_admin", False),
        ("orgadmin", "viewer", "site_admin", True),
        ("siteadmin", "viewer", "site_admin", False),
        ("siteadmin", "viewer", "operator", False),
        ("siteadmin", "viewer", None, False),
    ],
)
async def test_an_account_is_raised_only_below_the_callers_role(
    world, actor, target, role, allowed
):
    """A site administrator changes no account, neither its role nor its name."""
    w = world

    reply = await _patch(w, actor, target, {"role": role} if role else {"full_name": "Renamed"})

    assert reply.status_code == (200 if allowed else 403), reply.text
    after = await _user(w, target)
    assert str(after.role) == (role if allowed else "viewer")
    assert after.token_version == (2 if allowed else 1)
    assert after.full_name != "Renamed"


@pytest.mark.parametrize(
    ("scopes", "role", "allowed"),
    [
        (["user:update"], "operator", False),
        (["user:update"], "site_admin", False),
        (["site:read"], "operator", False),
        ([], "operator", True),
        ([], "org_admin", False),
    ],
    ids=[
        "user:update key, operator",
        "user:update key, site admin",
        "a key for something else",
        "unscoped key, operator",
        "unscoped key, its owner's role",
    ],
)
async def test_a_key_gives_no_role_with_more_than_it_holds(world, scopes, role, allowed):
    """Whoever holds the key could have set the account's password: a role above the key's
    own permissions would hand them out."""
    w = world
    raw, prefix, key_hash = generate_api_key()
    key_id = uuid4()
    async with AsyncSession(w.engine) as seed:
        seed.add(
            APIKey(
                id=key_id,
                user_id=w.ids["orgadmin"],
                name="Owned role key",
                key_prefix=prefix,
                key_hash=key_hash,
                scopes=scopes,
                is_active=True,
            )
        )
        await seed.commit()
    try:
        peer = uuid4().int
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(
                app=app,
                raise_app_exceptions=False,
                client=(f"198.18.{peer >> 8 & 255}.{peer & 255}", 41000),
            ),
            base_url="http://test",
        ) as client:
            reply = await client.patch(
                f"/api/v1/users/{w.ids['viewer']}", headers={"X-API-Key": raw}, json={"role": role}
            )
    finally:
        async with AsyncSession(w.engine) as cleanup:
            await cleanup.execute(delete(APIKey).where(APIKey.id == key_id))
            await cleanup.commit()

    assert reply.status_code == (200 if allowed else 403), reply.text
    after = await _user(w, "viewer")
    assert (str(after.role), after.token_version) == ((role, 2) if allowed else ("viewer", 1))
