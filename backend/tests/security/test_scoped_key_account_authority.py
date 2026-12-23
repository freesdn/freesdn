# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A scoped API key gives an account no more authority than the key holds (S14).

An organization administrator's key holding only ``user:create`` made a site
administrator, chose its password and so held a site administrator's authority. A key
makes no account at all since E504; a role change through a scoped key is bound to what
the key holds. An unscoped key holds its owner's authority, which the role hierarchy
already bounds.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app.api.v1.endpoints import users as users_ep
from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS, CurrentUser
from app.core.security import get_password_hash
from app.models.core import Organization, User
from tests.security.test_user_create_needs_an_organization import _new_user, _request


async def _org_admin(db) -> User:
    tag = uuid4().hex[:10]
    org = Organization(id=uuid4(), name="Key org", slug=f"key-org-{tag}")
    db.add(org)
    await db.flush()
    admin = User(
        id=uuid4(),
        email=f"admin-{tag}@example.com",
        username=f"admin-{tag}",
        full_name="Admin",
        hashed_password=get_password_hash("Admin-Local-Passw0rd!x"),
        role="org_admin",
        is_active=True,
        is_verified=True,
        organization_id=org.id,
        auth_provider="local",
    )
    db.add(admin)
    await db.flush()
    return admin


def _key(owner: User, permissions: list[str], *, scoped: bool = True) -> CurrentUser:
    return CurrentUser(
        user=owner,
        permissions=permissions,
        token_claims={"auth_method": "api_key", "key_id": str(uuid4())},
        scoped=scoped,
    )


@pytest.mark.parametrize("role", ["site_admin", "operator", "viewer"])
async def test_a_key_holding_only_user_create_makes_no_account(db_session, role) -> None:
    admin = await _org_admin(db_session)
    data = _new_user(organization_id=admin.organization_id, role=role)

    with pytest.raises(HTTPException) as refused:
        await users_ep.create_user(
            request=_request(),
            user_data=data,
            session=db_session,
            current_user=_key(admin, ["user:create"]),
        )

    assert refused.value.status_code == 403
    assert "Sign in to create a user" in refused.value.detail
    assert await db_session.scalar(select(User.id).where(User.email == data.email)) is None


async def test_a_key_holding_the_whole_role_may_give_it(db_session) -> None:
    admin = await _org_admin(db_session)
    whole = [*DEFAULT_ROLE_PERMISSIONS["operator"], "user:create"]

    users_ep._within_the_key(_key(admin, whole), "operator")
    with pytest.raises(HTTPException):
        users_ep._within_the_key(_key(admin, whole), "site_admin")


async def test_an_unscoped_key_is_bound_by_its_owner_s_role_only(db_session) -> None:
    admin = await _org_admin(db_session)

    users_ep._within_the_key(
        _key(admin, DEFAULT_ROLE_PERMISSIONS["org_admin"], scoped=False), "site_admin"
    )


def test_the_create_route_is_create_user() -> None:
    (route,) = [r for r in users_ep.router.routes if r.path == "/" and "POST" in r.methods]
    assert route.endpoint is users_ep.create_user


def test_a_scoped_key_s_star_gives_no_role_it_does_not_name() -> None:
    """A scoped key's "*" is no shortcut to every permission (has_permission), and the
    role check read it as one."""
    owner = User(id=uuid4(), role="org_admin", organization_id=uuid4())
    with pytest.raises(HTTPException) as refused:
        users_ep._within_the_key(_key(owner, ["*", "user:create"]), "site_admin")
    assert refused.value.status_code == 403
