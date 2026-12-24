# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A custom role cannot take the short name of a built-in one (E898)."""

from __future__ import annotations

from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.models.core import Organization
from app.services.custom_roles import CustomRoleService


async def test_a_built_in_name_is_refused_when_made_and_when_renamed(db_session) -> None:
    org = Organization(name="Roles", slug=f"roles-{uuid4().hex[:8]}")
    db_session.add(org)
    await db_session.flush()
    service = CustomRoleService(db_session)

    for name in ("Viewer", "super_admin"):
        with pytest.raises(HTTPException) as refused:
            await service.create(organization_id=org.id, name=name, permissions=[])
        assert refused.value.status_code == 409

    role = await service.create(organization_id=org.id, name="Night shift", permissions=[])
    assert role.slug == "night-shift"
    with pytest.raises(HTTPException) as refused:
        await service.update(role_id=role.id, organization_id=org.id, slug="viewer")
    assert refused.value.status_code == 409
    # Its own name is still its own.
    kept = await service.update(role_id=role.id, organization_id=org.id, slug="night-shift")
    assert kept.slug == "night-shift"
