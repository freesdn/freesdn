# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Who does what with the backups is written down before it is done (E1325).

A vault holds every stored login, a restore replaces the accounts, a storage location says
where the archives go: none of it left an audit row, only forgetting a record did. Without
the row nothing is done and nothing is handed out. The routes that only read ask for
``backup.view`` (E1332), and a backup a restore reads from is not deleted (E1329).
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app.api.v1.endpoints import backups as api
from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS
from app.models import AuditLogRecord
from app.modules.backup.models import BackupSchedule, RestoreJob, StorageLocation
from app.schemas.backup import (
    BackupCreate,
    BackupScheduleCreate,
    BackupScheduleUpdate,
    RestoreRequest,
    StorageLocationCreate,
    StorageLocationUpdate,
)
from app.services.audit import AuditService
from app.services.backup import BackupService
from tests.api.test_backup_forget_record import _backup, _still_there, _user


@pytest.fixture
def work(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Each piece of work the service is asked for, in order, instead of doing it."""
    done: list[str] = []

    def _stub(name: str, answer: Any) -> None:
        async def _do(_self: Any, *_a: Any, **_k: Any) -> Any:
            done.append(name)
            return answer

        monkeypatch.setattr(BackupService, name, _do)

    for name in ("create_backup", "restore_from_backup", "create_storage_location"):
        _stub(name, SimpleNamespace(id=uuid4()))
    for name in ("update_storage_location", "create_schedule", "update_schedule"):
        _stub(name, SimpleNamespace(id=uuid4()))
    for name in ("delete_backup", "delete_storage_location", "delete_schedule"):
        _stub(name, True)
    _stub("toggle_schedule", SimpleNamespace(id=uuid4()))
    _stub("export_config", b"{}")
    _stub("import_config", {"success": True})
    _stub("local_download_source", None)
    _stub("download_backup", (b"archive", "nightly.fsdn"))
    monkeypatch.setattr(BackupService, "webdav_download_source", lambda *_a, **_k: None)
    authority = SimpleNamespace(check=AsyncMock())
    monkeypatch.setattr(
        api.BackupDownloadAuthority, "start", AsyncMock(return_value=(authority, None))
    )
    return done


async def _world(db: Any) -> SimpleNamespace:
    backup = await _backup(db, storage_type="local")
    location = StorageLocation(
        name="nas", storage_type="local", config={}, organization_id=backup.organization_id
    )
    schedule = BackupSchedule(
        name="nights", cron_expression="0 2 * * *", organization_id=backup.organization_id
    )
    db.add_all([location, schedule])
    await db.commit()
    return SimpleNamespace(
        db=db,
        backup=backup,
        location=location,
        schedule=schedule,
        user=_user(backup.organization_id, "super_admin"),
        org=backup.organization_id,
    )


class _File:
    filename = "config.json"

    def __init__(self) -> None:
        self.parts = [b"{}", b""]

    async def read(self, _size: int) -> bytes:
        return self.parts.pop(0)


def _call(w: SimpleNamespace, name: str) -> Any:
    who = {"session": w.db, "current_user": w.user}
    calls = {
        "create": lambda: api.create_backup(BackupCreate(name="now"), SimpleNamespace(), **who),
        "download": lambda: api.download_backup(w.backup.id, SimpleNamespace(), **who),
        "delete": lambda: api.delete_backup(w.backup.id, **who),
        "restore": lambda: api.restore_backup(
            RestoreRequest(backup_id=w.backup.id, dry_run=False), **who
        ),
        "export": lambda: api.export_config(**who),
        "import": lambda: api.import_config(
            **who, file=_File(), dry_run=False, overwrite_existing=True
        ),
        "new location": lambda: api.create_storage_location(
            StorageLocationCreate(name="s3", storage_type="local", config={"path": "x"}), **who
        ),
        "changed location": lambda: api.update_storage_location(
            w.location.id, StorageLocationUpdate(name="nas 2"), **who
        ),
        "deleted location": lambda: api.delete_storage_location(w.location.id, **who),
        "new schedule": lambda: api.create_schedule(
            BackupScheduleCreate(name="days", cron_expression="0 3 * * *"), **who
        ),
        "changed schedule": lambda: api.update_schedule(
            w.schedule.id, BackupScheduleUpdate(retention_days=3), **who
        ),
        "switched schedule": lambda: api.toggle_schedule(
            w.schedule.id, api.ToggleBody(is_enabled=False), **who
        ),
        "deleted schedule": lambda: api.delete_schedule(w.schedule.id, **who),
    }
    return calls[name]()


WORK = {
    "create": ("backup", "backup", "now", "create_backup"),
    "download": ("export", "backup", "nightly", "download_backup"),
    "delete": ("delete", "backup", "nightly", "delete_backup"),
    "restore": ("restore", "backup", "nightly", "restore_from_backup"),
    "export": ("export", "configuration", None, "export_config"),
    "import": ("import", "configuration", "config.json", "import_config"),
    "new location": ("create", "storage_location", "s3", "create_storage_location"),
    "changed location": ("update", "storage_location", "nas", "update_storage_location"),
    "deleted location": ("delete", "storage_location", "nas", "delete_storage_location"),
    "new schedule": ("create", "schedule", "days", "create_schedule"),
    "changed schedule": ("update", "schedule", "nights", "update_schedule"),
    "switched schedule": ("update", "schedule", "nights", "toggle_schedule"),
    "deleted schedule": ("delete", "schedule", "nights", "delete_schedule"),
}


@pytest.mark.parametrize("name", WORK)
async def test_the_work_leaves_a_row(db_session, work, name) -> None:
    w = await _world(db_session)
    action, what, resource_name, method = WORK[name]

    await _call(w, name)

    assert method in work
    (row,) = (
        await db_session.scalars(
            select(AuditLogRecord).where(AuditLogRecord.organization_id == w.org)
        )
    ).all()
    assert (str(row.action), str(row.resource_type)) == (action, "backup")
    assert row.extra_metadata["what"] == what
    assert row.resource_name == resource_name
    assert str(row.actor_id) == str(w.user.id)


@pytest.mark.parametrize("name", WORK)
async def test_without_the_row_nothing_is_done(db_session, work, monkeypatch, name) -> None:
    w = await _world(db_session)
    monkeypatch.setattr(AuditService, "log", AsyncMock(side_effect=RuntimeError("no database")))

    with pytest.raises(HTTPException) as refused:
        await _call(w, name)

    assert refused.value.status_code == 503
    # The bytes of a download are read before its row, and are not handed out.
    assert set(work) <= {"local_download_source", "download_backup"}


async def test_a_vault_leaves_its_row_before_it_is_handed_out(
    db_session, work, monkeypatch
) -> None:
    w = await _world(db_session)
    w.backup.include_secrets = True
    await db_session.commit()
    plan = object()
    monkeypatch.setattr(api, "confirmed_vault_download", AsyncMock(return_value=plan))

    assert await _call(w, "download") is plan
    assert await api.download_legacy_vault(w.backup.id, SimpleNamespace(), w.db, w.user) is plan
    # It answers with a checksum of the archive only.
    assert await api.observe_legacy_vault(w.backup.id, SimpleNamespace(), w.db, w.user) is plan

    rows = (
        await db_session.scalars(
            select(AuditLogRecord).where(AuditLogRecord.organization_id == w.org)
        )
    ).all()
    assert [(str(r.action), r.extra_metadata["full"]) for r in rows] == [("export", True)] * 2


async def test_a_preview_leaves_none(db_session, work) -> None:
    w = await _world(db_session)
    who = {"session": w.db, "current_user": w.user}
    await api.restore_backup(RestoreRequest(backup_id=w.backup.id, dry_run=True), **who)
    await api.import_config(**who, file=_File(), dry_run=True, overwrite_existing=False)
    own = select(AuditLogRecord.id).where(AuditLogRecord.actor_id == str(w.user.id))
    assert (await db_session.scalars(own)).all() == []


@pytest.mark.parametrize("state", ["pending", "in_progress"])
async def test_a_backup_a_restore_reads_from_is_not_deleted(
    db_session, monkeypatch, state
) -> None:
    """E1329: its file went, and the restore's own row with the record."""
    asked = AsyncMock(side_effect=AssertionError("the file is not to be touched"))
    monkeypatch.setattr(BackupService, "_resolve_storage", asked)
    backup = await _backup(db_session)
    backup_id = backup.id
    db_session.add(RestoreJob(backup_id=backup_id, status=state))
    await db_session.commit()

    with pytest.raises(HTTPException) as refused:
        await BackupService(db_session).delete_backup(backup_id)

    assert refused.value.status_code == 409
    assert "delete it once it has finished" in refused.value.detail
    await db_session.rollback()
    assert await _still_there(db_session, backup_id)


READS = [
    api.list_storage_locations,
    api.get_storage_location,
    api.get_backup_stats,
    api.get_database_backup_status,
    api.list_schedules,
    api.get_schedule,
    api.preview_backup_manifest,
    api.get_restore_job,
    api.list_backups,
    api.get_backup,
]


@pytest.mark.parametrize("route", READS, ids=lambda route: route.__name__)
async def test_reading_backups_needs_the_right_to(route) -> None:
    """E1332: a guest, and a key without the scope, read names, paths and errors."""
    import inspect
    import typing

    hint = typing.get_type_hints(route, include_extras=True)["current_user"]
    check = hint.__metadata__[0].dependency
    assert "backup.view" in str(inspect.getclosurevars(check).nonlocals)
    assert "backup.view" not in DEFAULT_ROLE_PERMISSIONS["guest"]
    for role in ("viewer", "operator", "site_admin"):
        assert "backup.view" in DEFAULT_ROLE_PERMISSIONS[role]
