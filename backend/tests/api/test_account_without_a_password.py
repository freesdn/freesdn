# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E342: an account a configuration restore created is not activated without a password.

Nobody can sign in to it, a reset link is refused for it, and once it was active every
full vault failed with a text that named neither the account nor the reason. Real
PostgreSQL.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select
from starlette.requests import Request

from app.api.v1.endpoints import backups
from app.api.v1.endpoints.users import update_user
from app.core.dependencies import CurrentUser
from app.core.security import get_password_hash
from app.models.core import Organization, User
from app.modules.backup.models import Backup
from app.schemas import UserUpdate
from app.schemas.backup import BackupCreate
from app.services import backup_contributors as contributors
from app.services.backup import BackupService


def _request() -> Request:
    return Request(
        {
            "type": "http",
            "method": "PATCH",
            "path": "/api/v1/users/x",
            "headers": [],
            "query_string": b"",
            "client": ("198.51.100.9", 40000),
            "server": ("test", 80),
            "scheme": "http",
        }
    )


async def _world(db, *, hashed_password: str, is_active: bool = False) -> SimpleNamespace:
    org = Organization(name="Owned restore", slug="restore-" + uuid4().hex)
    db.add(org)
    await db.flush()
    people = [
        User(
            email=f"{name}-{uuid4().hex}@example.com",
            username=f"{name}-{uuid4().hex}",
            organization_id=org.id,
            hashed_password=hashed,
            role=role,
            is_active=active,
        )
        for name, role, hashed, active in (
            ("admin", "super_admin", get_password_hash("Owned admin password"), True),
            ("restored", "viewer", hashed_password, is_active),
        )
    ]
    db.add_all(people)
    await db.commit()
    for person in people:
        await db.refresh(person)
    admin = CurrentUser(
        people[0],
        permissions=[],
        token_claims={
            "tv": people[0].token_version,
            "exp": (datetime.now(UTC) + timedelta(minutes=10)).timestamp(),
        },
    )
    return SimpleNamespace(admin=admin, target=people[1])


async def test_activating_it_is_refused_with_what_to_do(db_session) -> None:
    """E342: the row stays inactive and the answer says how to go on."""
    w = await _world(db_session, hashed_password="!")

    with pytest.raises(HTTPException) as refused:
        await update_user(_request(), w.target.id, UserUpdate(is_active=True), db_session, w.admin)

    assert refused.value.status_code == 400
    assert "no password" in refused.value.detail and "create" in refused.value.detail
    row = await db_session.get(User, w.target.id, populate_existing=True)
    assert row.is_active is False


async def test_only_the_administrator_is_told_which_account_stops_a_full_backup(
    db_session, monkeypatch
) -> None:
    """E342: the name stood in the backup's row, which every active user can read."""
    w = await _world(db_session, hashed_password="!", is_active=True)
    name = w.target.username

    async def confirmed(session, _request, user, data):
        return await BackupService(session).create_backup(
            **data.model_dump(mode="python"), organization_id=user.organization_id
        )

    registry = contributors.BackupContributorRegistry()
    registry.register(contributors.CoreBackupContributor())
    monkeypatch.setattr(contributors, "get_registry", lambda: registry)
    monkeypatch.setattr(BackupService, "_contributors_initialized", True)
    monkeypatch.setattr(backups, "_browser_context", lambda *_: None)
    monkeypatch.setattr(backups, "create_confirmed_vault", confirmed)
    body = BackupCreate(name="Full", include_secrets=True, passphrase="Owned vault passphrase 1")

    with pytest.raises(HTTPException) as failed:
        await backups.create_backup(body, _request(), db_session, w.admin)

    assert failed.value.status_code == 500
    assert name in failed.value.detail and "Deactivate or delete" in failed.value.detail
    row = await db_session.scalar(
        select(Backup).where(Backup.organization_id == w.admin.organization_id)
    )
    assert "no password" in row.error_message and name not in row.error_message
    # The dialog shows no reply, so the row says how to find the account.
    assert "never signed in" in row.error_message and "is told" not in row.error_message


@pytest.mark.parametrize(
    ("hashed_password", "is_active", "body"),
    [
        ("disabled", False, {"is_active": True}),
        ("!SSO_MANAGED", False, {"is_active": True}),
        ("!", False, {"full_name": "Renamed"}),
        # Activated before this check existed: it can still be edited and turned off.
        ("!", True, {"is_active": True, "full_name": "Renamed"}),
        ("!", True, {"is_active": False}),
    ],
)
async def test_every_other_change_still_goes_through(
    db_session, hashed_password, is_active, body
) -> None:
    """E342: only the step from inactive to active without a password is refused."""
    if hashed_password == "disabled":
        hashed_password = get_password_hash("Owned disabled account")
    w = await _world(db_session, hashed_password=hashed_password, is_active=is_active)

    await update_user(_request(), w.target.id, UserUpdate(**body), db_session, w.admin)

    row = await db_session.get(User, w.target.id, populate_existing=True)
    assert {name: getattr(row, name) for name in body} == body
