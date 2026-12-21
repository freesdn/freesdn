# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A custom role holds only permissions its author holds (the API-key scope ceiling).

An org admin could save a role with ``*`` or with permissions it lacks (fsdn-lab,
2026-12-11). Nobody can hold a custom role yet, so it granted nothing; it would be
an escalation the day roles become assignable.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.api.v1.endpoints import roles as roles_ep
from app.api.v1.endpoints.roles import RoleCreate, RoleUpdate
from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS, CurrentUser
from app.models.core import Organization, User


async def _org(db) -> Organization:
    org = Organization(id=uuid4(), name="Roles org", slug=f"roles-org-{uuid4().hex[:10]}")
    db.add(org)
    await db.flush()
    return org


def _principal(org_id, *, role="org_admin", permissions=None, scoped=False) -> CurrentUser:
    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        organization_id=org_id,
        role=role,
        hashed_password="x",
        is_active=True,
    )
    if permissions is None:
        permissions = list(DEFAULT_ROLE_PERMISSIONS[role])
    return CurrentUser(user=user, permissions=permissions, scoped=scoped)


def _create(name: str, permissions: list[str]) -> RoleCreate:
    return RoleCreate(name=name, slug=f"r-{uuid4().hex[:10]}", permissions=permissions)


@pytest.mark.parametrize("permissions", [["*"], ["device:read", "organization:delete"]])
async def test_an_org_admin_cannot_create_a_role_beyond_its_own_permissions(
    db_session, permissions
) -> None:
    org = await _org(db_session)
    with pytest.raises(HTTPException) as refused:
        await roles_ep.create_role(
            payload=_create("Too wide", permissions),
            current_user=_principal(org.id),
            session=db_session,
        )
    assert refused.value.status_code == 403


async def test_an_org_admin_cannot_widen_a_role_by_editing_it(db_session) -> None:
    org = await _org(db_session)
    admin = _principal(org.id)
    role = await roles_ep.create_role(
        payload=_create("Readers", ["device:read"]), current_user=admin, session=db_session
    )
    assert role.permissions == ["device:read"]

    with pytest.raises(HTTPException) as refused:
        await roles_ep.update_role(
            role_id=role.id,
            payload=RoleUpdate(permissions=["device:read", "*"]),
            current_user=admin,
            session=db_session,
        )
    assert refused.value.status_code == 403


async def test_a_scoped_key_cannot_give_a_role_what_the_key_lacks(db_session) -> None:
    org = await _org(db_session)
    key = _principal(org.id, permissions=["role:create", "device:read"], scoped=True)
    with pytest.raises(HTTPException) as refused:
        await roles_ep.create_role(
            payload=_create("Writers", ["device:write"]), current_user=key, session=db_session
        )
    assert refused.value.status_code == 403


async def test_permissions_the_author_holds_are_still_saved(db_session) -> None:
    org = await _org(db_session)
    role = await roles_ep.create_role(
        payload=_create("Operators", ["device:read", "device:reboot", "alert:read"]),
        current_user=_principal(org.id),
        session=db_session,
    )
    assert sorted(role.permissions) == ["alert:read", "device:read", "device:reboot"]
