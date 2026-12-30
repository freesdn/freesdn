# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a backup, a schedule and a storage location accept, and what a run says about itself.

E1675: a schedule for chosen devices could not be saved. E1678: a type that is not the
location's, unknown types, blank names and devices that do not exist were taken, a restore
of a part the backup does not have ended as completed, and a backup to a switched-off
location lost its reason. Real PostgreSQL and real files.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import select

from app.api.v1.endpoints import backups as api
from app.core.dependencies import CurrentUser
from app.models.core import Organization, Site, User
from app.models.devices import Device
from app.modules.backup.models import Backup, BackupSchedule, BackupStatus, StorageLocation
from app.schemas.backup import (
    BackupCreate,
    BackupResponse,
    BackupScheduleCreate,
    BackupScheduleResponse,
    BackupScheduleUpdate,
    RestoreRequest,
    StorageLocationCreate,
    StorageLocationUpdate,
)
from app.services.backup import BackupService
from app.services.backup_contributors import BackupContributorRegistry, CoreBackupContributor


@pytest_asyncio.fixture
async def f(db_session, tmp_path, monkeypatch):
    # The parts of a backup, whatever a test before this one left registered.
    parts = BackupContributorRegistry()
    parts.register(CoreBackupContributor())
    monkeypatch.setattr("app.services.backup_contributors.get_registry", lambda: parts)
    monkeypatch.setattr(BackupService, "_contributors_initialized", True)
    db = db_session
    orgs, sites, devices = [], [], []
    for n in range(2):
        org = Organization(name=f"Owned checks {n}", slug=f"checks-{uuid4().hex[:10]}")
        db.add(org)
        await db.flush()
        orgs.append(org)
        for m in range(2):
            site = Site(name=f"Site {m}", slug=uuid4().hex[:12], organization_id=org.id)
            db.add(site)
            await db.flush()
            device = Device(site_id=site.id, name=f"sw-{n}{m}", device_type="switch")
            db.add(device)
            sites.append(site)
            devices.append(device)
    disk = StorageLocation(
        name="Own disk",
        organization_id=orgs[0].id,
        storage_type="local",
        config={"path": str(tmp_path)},
        is_active=True,
    )
    db.add(disk)
    admin = User(
        id=uuid4(),
        organization_id=orgs[0].id,
        email=f"{uuid4().hex}@example.invalid",
        username=uuid4().hex,
        hashed_password="not-a-login",
        role="super_admin",
    )
    db.add(admin)
    await db.commit()
    return SimpleNamespace(
        db=db,
        org_id=orgs[0].id,
        site_ids=[s.id for s in sites],
        device_ids=[d.id for d in devices],
        disk_id=disk.id,
        folder=tmp_path,
        admin=CurrentUser(admin, permissions=[]),
    )


async def _new_schedule(f, **values: Any) -> BackupScheduleResponse:
    body = BackupScheduleCreate(name="Nightly", cron_expression="0 2 * * *", **values)
    return BackupScheduleResponse.model_validate(await api.create_schedule(body, f.db, f.admin))


async def _change(f, schedule_id, **values: Any) -> BackupScheduleResponse:
    row = await api.update_schedule(
        schedule_id, BackupScheduleUpdate(**values), f.db, f.admin
    )
    return BackupScheduleResponse.model_validate(row)


async def _backup(f, **values: Any) -> BackupResponse:
    body = BackupCreate(name="Now", **values)
    return BackupResponse.model_validate(
        await api.create_backup(body, SimpleNamespace(), f.db, f.admin)
    )


async def _refused(call, status: int) -> str:
    with pytest.raises(HTTPException) as refused:
        await call
    assert refused.value.status_code == status, refused.value.detail
    return str(refused.value.detail)


# --- E1675 ---


async def test_a_schedule_for_chosen_devices_is_saved_changed_and_runs(f) -> None:
    """E1675: the ids went into a JSON column as they were, and the answer was 500. The run
    reads them from the row, as text."""
    first, second = f.device_ids[:2]
    made = await _new_schedule(f, device_ids=[first], storage_location_id=f.disk_id)
    assert made.device_ids == [str(first)]

    changed = await _change(f, made.id, device_ids=[first, second])
    assert changed.device_ids == [str(first), str(second)]

    row = await f.db.get(BackupSchedule, made.id, populate_existing=True)
    service = BackupService(f.db)
    data = await service.collect_backup_data(organization_id=f.org_id, device_ids=row.device_ids)
    assert {d["name"] for d in data["data"]["devices"]} == {"sw-00", "sw-01"}
    assert service.collect_warnings == []
    done = await service.create_backup(
        name="Nightly run",
        organization_id=f.org_id,
        device_ids=row.device_ids,
        storage_location_id=row.storage_location_id,
    )
    assert (done.status, done.error_message) == (BackupStatus.COMPLETED, None)

    assert (await _change(f, made.id, device_ids=[])).device_ids == []
    assert (await _change(f, made.id, device_ids=None)).device_ids is None


# --- E1678: the devices ---


async def test_devices_that_are_not_there_are_refused(f) -> None:
    """E1678: unknown, of another organization, or not at the chosen site."""
    mine, elsewhere, foreign = f.device_ids[0], f.device_ids[1], f.device_ids[2]
    made = await _new_schedule(f, device_ids=[mine])
    for wrong in (
        {"device_ids": [mine, uuid4()]},
        {"device_ids": [uuid4()]},
        {"device_ids": [foreign]},
        {"device_ids": [elsewhere], "site_id": f.site_ids[0]},
    ):
        for call in (_new_schedule(f, **wrong), _change(f, made.id, **wrong)):
            assert "devices were not found" in await _refused(call, 404)
        if mine not in wrong["device_ids"]:
            assert "devices were not found" in await _refused(_backup(f, **wrong), 404)
    # The devices stay where they are when only the site of the schedule changes.
    assert "at this site" in await _refused(_change(f, made.id, site_id=f.site_ids[1]), 404)
    assert await f.db.scalar(select(Backup.id).where(Backup.organization_id == f.org_id)) is None

    ok = {"device_ids": [mine], "site_id": f.site_ids[0], "storage_location_id": f.disk_id}
    assert (await _backup(f, **ok)).status == "completed"


async def test_a_schedule_whose_device_was_deleted_still_changes_and_says_so(f) -> None:
    """E1678: the row that names it can be edited, and its run says that one is missing."""
    mine, gone = f.device_ids[:2]
    row = BackupSchedule(
        name="Old",
        cron_expression="0 2 * * *",
        organization_id=f.org_id,
        storage_type="local",
        storage_location_id=f.disk_id,
        device_ids=[str(mine), str(gone)],
    )
    f.db.add(row)
    await f.db.delete(await f.db.get(Device, gone))
    await f.db.commit()

    for same in ({"retention_days": 9}, {"device_ids": [mine, gone], "retention_days": 9}):
        assert (await _change(f, row.id, **same)).retention_days == 9

    done = await BackupService(f.db).create_backup(
        name="Run",
        organization_id=f.org_id,
        device_ids=[str(mine), str(gone)],
        storage_location_id=f.disk_id,
    )
    assert done.status == BackupStatus.COMPLETED
    assert done.error_message == (
        "1 of the 2 chosen devices were not found and are not in this backup."
    )


async def test_run_now_of_a_schedule_goes_on_without_a_device_that_is_gone(f) -> None:
    """E1734: the page sends the devices of the schedule, and the answer was a 404, while the
    schedule's own runs went on and said that one is missing."""
    mine, gone = f.device_ids[:2]
    made = await _new_schedule(f, device_ids=[mine, gone], storage_location_id=f.disk_id)
    await f.db.delete(await f.db.get(Device, gone))
    await f.db.commit()

    done = await _backup(f, device_ids=made.device_ids, storage_location_id=f.disk_id)

    assert done.status == "completed"
    assert done.error_message == (
        "1 of the 2 chosen devices were not found and are not in this backup."
    )


# --- E1678: the storage type ---


async def test_the_storage_type_is_that_of_the_location(f) -> None:
    """E1678: "s3" with a location on this server's disk was saved and shown as s3."""
    wrong = {"storage_type": "s3", "storage_location_id": f.disk_id}
    made = await _new_schedule(f, storage_location_id=f.disk_id)
    assert made.storage_type == "local"
    for call in (_backup(f, **wrong), _new_schedule(f, **wrong), _change(f, made.id, **wrong)):
        assert "Own disk has the type local, not s3" in await _refused(call, 422)
    # Only the type is sent: the schedule keeps its location, so this contradicts it too.
    await _refused(_change(f, made.id, storage_type="s3"), 422)

    second = StorageLocation(
        name="NAS",
        organization_id=f.org_id,
        storage_type="nfs",
        config={"path": str(f.folder)},
        is_active=True,
    )
    f.db.add(second)
    await f.db.commit()
    assert (await _change(f, made.id, storage_location_id=second.id)).storage_type == "nfs"
    assert (await _backup(f, storage_location_id=second.id)).storage_type == "nfs"
    assert (await _new_schedule(f, storage_location_id=second.id)).storage_type == "nfs"


async def test_run_now_of_a_schedule_saved_with_another_type_makes_its_backup(f) -> None:
    """The page sends the type that the schedule was saved with. Before E1678 that was "local"
    for one made without a type, and the old one after the type of its location was changed.
    Its own runs go on, and "Run now" was refused."""
    row = BackupSchedule(
        name="Old",
        cron_expression="0 2 * * *",
        organization_id=f.org_id,
        storage_type="sftp",
        storage_location_id=f.disk_id,
    )
    f.db.add(row)
    await f.db.commit()

    as_saved = {"storage_type": row.storage_type, "storage_location_id": row.storage_location_id}
    done = await _backup(f, **as_saved)

    assert (done.status, done.storage_type) == ("completed", "local")
    await _refused(_backup(f, **{**as_saved, "storage_type": "s3"}), 422)


async def test_an_old_schedule_with_another_type_still_changes_and_its_backup_is_true(f) -> None:
    """E1678: what was saved before the check can be edited, and its run names the real type."""
    row = BackupSchedule(
        name="Old",
        cron_expression="0 2 * * *",
        backup_type="everything",
        organization_id=f.org_id,
        storage_type="s3",
        storage_location_id=f.disk_id,
    )
    f.db.add(row)
    await f.db.commit()
    same = {
        "backup_type": "everything",
        "storage_type": "s3",
        "storage_location_id": f.disk_id,
        "max_backups": 4,
    }
    assert (await _change(f, row.id, **same)).max_backups == 4

    done = await BackupService(f.db).create_backup(
        name="Run", organization_id=f.org_id, storage_type="s3", storage_location_id=f.disk_id
    )
    assert (done.status, done.storage_type) == (BackupStatus.COMPLETED, "local")
    assert (f.folder / done.storage_path).is_file()


async def test_a_backup_to_a_switched_off_location_says_why_it_failed(f) -> None:
    """E1678: the row and the answer only said that the storage is not valid."""
    location = await f.db.get(StorageLocation, f.disk_id)
    location.is_active = False
    await f.db.commit()

    reason = "The storage location Own disk is switched off."
    assert reason in await _refused(_backup(f, storage_location_id=f.disk_id), 400)
    row = await f.db.scalar(select(Backup).where(Backup.organization_id == f.org_id))
    assert row.status == BackupStatus.FAILED
    assert reason in row.error_message


# --- E1678: names and kinds ---


def test_blank_names_and_unknown_kinds_are_refused() -> None:
    """E1678: and what the page, the older callers and an update send is accepted."""
    cron = {"cron_expression": "0 2 * * *"}
    for refused in (
        lambda: BackupCreate(name=" "),
        lambda: BackupCreate(name="a", backup_type="everything"),
        lambda: BackupCreate(name="a", backup_type="rollback_slot"),
        lambda: BackupScheduleCreate(name="", **cron),
        lambda: BackupScheduleCreate(name="a", backup_type="", **cron),
        lambda: BackupScheduleUpdate(name=" "),
        lambda: StorageLocationCreate(name=" ", storage_type="local"),
        lambda: StorageLocationCreate(name="a", storage_type="floppy"),
        lambda: StorageLocationUpdate(name=""),
    ):
        with pytest.raises(ValidationError):
            refused()
    for kind in ("full", "device_config", "site_config", "database", "manual", "scheduled"):
        assert BackupCreate(name="a", backup_type=kind).backup_type == kind
    for kind in api.SUPPORTED_STORAGE_TYPES:
        StorageLocationCreate(name="a", storage_type=kind["id"])
    StorageLocationCreate(name="a", storage_type="nfs")
    assert BackupScheduleUpdate(name=None, backup_type=None).name is None


async def test_an_unknown_kind_is_refused_for_a_schedule_that_has_another(f) -> None:
    """E1678."""
    made = await _new_schedule(f)
    assert "Unknown backup type" in await _refused(_change(f, made.id, backup_type="tape"), 422)


# --- E1678: a restore ---


@pytest.mark.parametrize("dry_run", [True, False])
async def test_a_restore_of_a_part_the_backup_does_not_have_is_refused(f, dry_run) -> None:
    """E1678: nothing was restored for it, and the job ended as completed. The refusal comes
    before the snapshot that a restore takes."""
    made = await _backup(f, storage_location_id=f.disk_id)

    async def restore(*parts: str) -> Any:
        body = RestoreRequest(backup_id=made.id, contributors=list(parts), dry_run=dry_run)
        return await api.restore_backup(body, f.db, f.admin)

    detail = await _refused(restore("core", "coffee"), 400)
    assert "no part named coffee" in detail and "core" in detail
    kinds = await f.db.scalars(select(Backup.backup_type).where(Backup.organization_id == f.org_id))
    assert list(kinds) == ["full"]
    if dry_run:
        assert (await restore("core")).status == "completed"
