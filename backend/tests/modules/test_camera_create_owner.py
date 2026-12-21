# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A new camera or NVR belongs to the caller's organization.

Found adding the first lab camera on fsdn-lab (2026-12-09): the FreeSDN admin is a
super_admin with an organization, and create_camera took the new row's owner from
``org_scope_or_platform``, a READ filter whose None means "every organization" for an
unscoped super_admin. The None reached the INSERT of the NOT NULL column: HTTP 500.
create_nvr had the same line.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException


def _user(org_id, role):
    from app.core.dependencies import CurrentUser
    from app.models.core import User

    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        organization_id=org_id,
        role=role,
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(user=user, permissions=["*"], accessible_site_ids=set())


def _body(site_id):
    return SimpleNamespace(model_dump=lambda **_kw: {"site_id": site_id, "name": "lab-cam-21"})


def _service(method: str):
    svc = MagicMock()
    svc.db = MagicMock()
    svc.db.scalar = AsyncMock(return_value=uuid4())  # the site is the caller's
    setattr(svc, method, AsyncMock(return_value=SimpleNamespace(id=uuid4(), name="x")))
    return svc


@pytest.mark.parametrize(
    ("create", "method"), [("create_camera", "create_camera"), ("create_nvr", "create_nvr")]
)
@pytest.mark.parametrize("role", ["super_admin", "org_admin"])
async def test_the_new_row_belongs_to_the_caller_s_organization(
    create: str, method: str, role: str, monkeypatch
) -> None:
    from app.modules.cameras import api

    monkeypatch.setattr(api, "AuditService", lambda **_kw: SimpleNamespace(log=AsyncMock()))
    org = uuid4()
    svc = _service(method)
    await getattr(api, create)(_body(uuid4()), _user(org, role), svc)
    stored = getattr(svc, method).await_args.args[0]
    assert stored["organization_id"] == org


@pytest.mark.parametrize(
    ("create", "method"), [("create_camera", "create_camera"), ("create_nvr", "create_nvr")]
)
async def test_a_caller_without_an_organization_is_refused_before_any_row(
    create: str, method: str
) -> None:
    from app.modules.cameras import api

    svc = _service(method)
    with pytest.raises(HTTPException) as exc:
        await getattr(api, create)(_body(uuid4()), _user(None, "super_admin"), svc)
    assert exc.value.status_code == 403
    getattr(svc, method).assert_not_called()
