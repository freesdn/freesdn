# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A user below super_admin is never created without an organization.

An unscoped super admin who left the Users page's organization empty created an
account with no organization: tenant_filter answers false() for such a principal,
so it could sign in and see nothing, and the seat quota was skipped (fsdn-lab,
2026-12-10).
"""

from __future__ import annotations

from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select
from starlette.requests import Request

from app.api.v1.endpoints import users as users_ep
from app.core.dependencies import CurrentUser
from app.core.security import get_password_hash
from app.models.core import Organization, User
from app.schemas.core import UserCreate


def _request() -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/users/",
            "headers": [(b"user-agent", b"pytest")],
            "client": ("198.51.100.8", 40000),
            "query_string": b"",
            "server": ("test", 80),
            "scheme": "http",
        }
    )


async def _super_admin(db) -> tuple[User, Organization]:
    tag = uuid4().hex[:10]
    org = Organization(id=uuid4(), name="Users org", slug=f"users-org-{tag}")
    db.add(org)
    await db.flush()
    admin = User(
        id=uuid4(),
        email=f"super-{tag}@example.com",
        username=f"super-{tag}",
        full_name="Super",
        hashed_password=get_password_hash("Super-Local-Passw0rd!x"),
        role="super_admin",
        is_active=True,
        is_verified=True,
        organization_id=org.id,
        auth_provider="local",
    )
    db.add(admin)
    await db.flush()
    return admin, org


def _new_user(organization_id=None, role: str = "viewer") -> UserCreate:
    tag = uuid4().hex[:10]
    return UserCreate(
        email=f"new-{tag}@example.com",
        username=f"new-{tag}",
        full_name="New",
        password="New-Local-Passw0rd!x",
        role=role,
        organization_id=organization_id,
    )


@pytest.mark.parametrize("role", ["org_admin", "site_admin", "operator", "viewer"])
async def test_a_user_without_an_organization_is_refused(db_session, role) -> None:
    admin, _org = await _super_admin(db_session)
    data = _new_user(role=role)

    with pytest.raises(HTTPException) as refused:
        await users_ep.create_user(
            request=_request(),
            user_data=data,
            session=db_session,
            current_user=CurrentUser(admin, permissions=[]),
        )

    assert refused.value.status_code == 422
    assert "organization" in refused.value.detail
    created = await db_session.scalar(select(User.id).where(User.email == data.email))
    assert created is None


async def test_a_user_with_an_organization_is_still_created(db_session) -> None:
    admin, org = await _super_admin(db_session)
    data = _new_user(organization_id=org.id)

    created = await users_ep.create_user(
        request=_request(),
        user_data=data,
        session=db_session,
        current_user=CurrentUser(admin, permissions=[]),
    )

    assert created.organization_id == org.id
