# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A backup record the delete cannot remove can be forgotten (SORT row 54).

The delete removes the file first and keeps the record whenever the destination does
not confirm it. On Google Drive, Dropbox and FTPS a file already gone (an earlier
delete removed it, then its commit failed) answers like a refused read, so the delete
answered 503 on every retry and the record could never go; a destination that cannot
prune answered 409 for good. An unscoped organization admin can now forget the record:
the destination is not touched, and the record goes only together with its audit row.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints import backups as backups_endpoint
from app.core.dependencies import CurrentUser
from app.models import AuditLogRecord
from app.models.core import Organization, User
from app.modules.backup.models import Backup, BackupStatus
from app.services.audit import AuditService
from app.services.backup import BackupService


def _user(organization_id: UUID, role: str = "org_admin") -> CurrentUser:
    user = User(
        id=uuid4(),
        email="backup-admin@example.com",
        full_name="Backup Admin",
        role=role,
        organization_id=organization_id,
        token_version=1,
        hashed_password="!fixture-context-only",
        is_active=True,
        is_verified=True,
        deleted_at=None,
    )
    return CurrentUser(
        user,
        permissions=[],
        token_claims={"tv": 1, "exp": (datetime.now(UTC) + timedelta(minutes=5)).timestamp()},
    )


async def _backup(db: AsyncSession, **fields: Any) -> Backup:
    org = Organization(name="Forget a backup record", slug=uuid4().hex)
    db.add(org)
    await db.flush()
    values: dict[str, Any] = {
        "name": "nightly",
        "organization_id": org.id,
        "status": BackupStatus.COMPLETED.value,
        "storage_type": "gdrive",
        "storage_path": "FreeSDN/2026/12/nightly.fsdn",
        "metadata_json": {},
    }
    values.update(fields)
    backup = Backup(**values)
    db.add(backup)
    await db.commit()
    return backup


async def _still_there(db: AsyncSession, backup_id: UUID) -> bool:
    found = await db.execute(select(Backup.id).where(Backup.id == backup_id))
    return found.first() is not None


@pytest.fixture
def storage_untouched(monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
    resolve = AsyncMock(side_effect=AssertionError("forgetting must not reach storage"))
    monkeypatch.setattr(BackupService, "_resolve_storage", resolve)
    return resolve


async def test_forgetting_removes_the_record_and_leaves_the_file(
    db_session: AsyncSession, storage_untouched: AsyncMock
) -> None:
    backup = await _backup(db_session)
    backup_id, org_id = backup.id, backup.organization_id
    assert org_id is not None

    await backups_endpoint.forget_backup(backup_id, session=db_session, current_user=_user(org_id))

    assert not await _still_there(db_session, backup_id)
    storage_untouched.assert_not_awaited()
    rows = (
        (
            await db_session.execute(
                select(AuditLogRecord).where(AuditLogRecord.resource_id == str(backup_id))
            )
        )
        .scalars()
        .all()
    )
    assert len(rows) == 1
    row = rows[0]
    assert str(row.action) == "delete"
    assert "forget" in row.tags
    assert row.extra_metadata["record_only"] is True
    assert row.extra_metadata["storage_type"] == "gdrive"
    assert row.extra_metadata["storage_path"] == "FreeSDN/2026/12/nightly.fsdn"
    assert row.resource_name == "nightly"


@pytest.mark.parametrize("status", [BackupStatus.PENDING, BackupStatus.IN_PROGRESS])
async def test_a_backup_still_being_written_is_not_forgotten(
    db_session: AsyncSession, storage_untouched: AsyncMock, status: BackupStatus
) -> None:
    backup = await _backup(db_session, status=status.value)
    assert backup.organization_id is not None
    backup_id = backup.id

    with pytest.raises(HTTPException) as refused:
        await backups_endpoint.forget_backup(
            backup.id, session=db_session, current_user=_user(backup.organization_id)
        )

    assert refused.value.status_code == 409
    await db_session.rollback()  # it expires ``backup``: its id was read before
    assert await _still_there(db_session, backup_id)


@pytest.mark.parametrize("restore_status", ["pending", "in_progress"])
async def test_a_backup_a_restore_is_running_from_is_not_forgotten(
    db_session: AsyncSession, storage_untouched: AsyncMock, restore_status: str
) -> None:
    """12-18 review: the record's delete cascades to its restore jobs, so forgetting it
    removed the row of a restore still being written."""
    from app.modules.backup.models import RestoreJob

    backup = await _backup(db_session)
    assert backup.organization_id is not None
    backup_id = backup.id
    db_session.add(RestoreJob(backup_id=backup_id, status=restore_status))
    await db_session.commit()

    with pytest.raises(HTTPException) as refused:
        await backups_endpoint.forget_backup(
            backup_id, session=db_session, current_user=_user(backup.organization_id)
        )

    assert refused.value.status_code == 409
    await db_session.rollback()
    assert await _still_there(db_session, backup_id)


async def test_a_finished_restore_does_not_keep_the_record(
    db_session: AsyncSession, storage_untouched: AsyncMock
) -> None:
    from app.modules.backup.models import RestoreJob

    backup = await _backup(db_session)
    assert backup.organization_id is not None
    backup_id = backup.id
    db_session.add(RestoreJob(backup_id=backup_id, status="completed"))
    await db_session.commit()

    await backups_endpoint.forget_backup(
        backup_id, session=db_session, current_user=_user(backup.organization_id)
    )

    assert not await _still_there(db_session, backup_id)


async def test_a_record_forgotten_meanwhile_is_not_forgotten_again(
    db_session: AsyncSession, storage_untouched: AsyncMock
) -> None:
    """12-18 review: the record was taken from the session as the route had read it, so
    a forget that committed meanwhile was not seen, and both wrote an audit row."""
    from sqlalchemy import text

    backup = await _backup(db_session)
    assert backup.organization_id is not None
    svc = BackupService(db_session)
    assert await svc.get_backup_for_organization(backup.id, backup.organization_id)
    # Another request's forget, committed after this one read the record.
    await db_session.execute(
        text("DELETE FROM backup.backups WHERE id = CAST(:id AS uuid)"), {"id": str(backup.id)}
    )

    assert await svc.forget_backup(backup.id) is False


async def test_a_backup_awaiting_remote_write_recovery_is_not_forgotten(
    db_session: AsyncSession, storage_untouched: AsyncMock
) -> None:
    backup = await _backup(db_session, metadata_json={"remote_write": {"recovery_required": True}})
    assert backup.organization_id is not None
    backup_id = backup.id

    with pytest.raises(HTTPException) as refused:
        await backups_endpoint.forget_backup(
            backup.id, session=db_session, current_user=_user(backup.organization_id)
        )

    assert refused.value.status_code == 409
    await db_session.rollback()  # it expires ``backup``: its id was read before
    assert await _still_there(db_session, backup_id)


@pytest.mark.parametrize("role", ["viewer", "operator", "site_admin"])
async def test_only_an_organization_admin_forgets(
    db_session: AsyncSession, storage_untouched: AsyncMock, role: str
) -> None:
    backup = await _backup(db_session)
    assert backup.organization_id is not None

    with pytest.raises(HTTPException) as refused:
        await backups_endpoint.forget_backup(
            backup.id, session=db_session, current_user=_user(backup.organization_id, role)
        )

    assert refused.value.status_code == 403
    assert await _still_there(db_session, backup.id)


async def test_another_organizations_backup_is_not_found(
    db_session: AsyncSession, storage_untouched: AsyncMock
) -> None:
    backup = await _backup(db_session)
    other = Organization(name="Another organization", slug=uuid4().hex)
    db_session.add(other)
    await db_session.commit()

    with pytest.raises(HTTPException) as refused:
        await backups_endpoint.forget_backup(
            backup.id, session=db_session, current_user=_user(other.id)
        )

    assert refused.value.status_code == 404
    assert await _still_there(db_session, backup.id)


async def test_the_record_stays_when_its_audit_row_cannot_be_written(
    db_session: AsyncSession, storage_untouched: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    backup = await _backup(db_session)
    assert backup.organization_id is not None
    backup_id = backup.id
    monkeypatch.setattr(
        AuditService, "persist_record", AsyncMock(side_effect=RuntimeError("audit down"))
    )

    with pytest.raises(RuntimeError):
        await backups_endpoint.forget_backup(
            backup.id, session=db_session, current_user=_user(backup.organization_id)
        )

    await db_session.rollback()  # it expires ``backup``: its id was read before
    assert await _still_there(db_session, backup_id)


class _OneBackupDB:
    def __init__(self, backup: Backup) -> None:
        self._backup = backup
        self.deleted = False

    async def get(self, _model: object, _pk: object) -> Backup:
        return self._backup

    async def scalar(self, _statement: object) -> None:
        return None  # no restore reads from it

    async def delete(self, _obj: object) -> None:  # pragma: no cover - must not be reached
        self.deleted = True

    async def commit(self) -> None:  # pragma: no cover - must not be reached
        raise AssertionError("the record must be kept")


class _GoneBackend:
    """Google Drive, Dropbox and FTPS: a file already gone raises."""

    async def delete(self, _path: str) -> bool:
        raise FileNotFoundError("not found")


class _NoPruneBackend:
    SUPPORTS_DELETE = False


@pytest.mark.parametrize(
    ("backend", "status_code"), [(_GoneBackend(), 503), (_NoPruneBackend(), 409)]
)
async def test_a_delete_that_keeps_the_record_names_forgetting_it(
    monkeypatch: pytest.MonkeyPatch, backend: object, status_code: int
) -> None:
    backup = Backup(
        id=uuid4(),
        name="nightly",
        metadata_json={},
        storage_type="gdrive",
        storage_path="FreeSDN/2026/12/nightly.fsdn",
        storage_location_id=uuid4(),
    )
    db = _OneBackupDB(backup)
    svc = BackupService.__new__(BackupService)
    svc.db = db  # type: ignore[assignment]
    svc.org_id = None
    monkeypatch.setattr(svc, "_resolve_storage", AsyncMock(return_value=(backend, None)))

    with pytest.raises(HTTPException) as kept:
        await svc.delete_backup(backup.id)

    assert kept.value.status_code == status_code
    assert "forget" in str(kept.value.detail)
    assert db.deleted is False
