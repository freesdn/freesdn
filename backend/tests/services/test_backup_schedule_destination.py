# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Where a backup schedule writes is where the page says it writes.

E333: "back to local storage" and "every site" were answered with "updated" and not
stored. E334: a storage location could be deleted under a running schedule, which then
wrote to this server's own disk or failed on every run. E339: a remote storage type
was accepted without the location that holds its host and login. E515: two storage
locations were the default at once. Real PostgreSQL.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints import backups as api
from app.core.dependencies import CurrentUser
from app.db.session import create_test_engine
from app.models.core import Organization, Site, User
from app.modules.backup.models import Backup, BackupSchedule, BackupStatus, StorageLocation
from app.schemas.backup import (
    BackupCreate,
    BackupScheduleCreate,
    BackupScheduleUpdate,
    StorageLocationCreate,
    StorageLocationUpdate,
)
from app.services.backup import BackupInputError, BackupService


@pytest_asyncio.fixture
async def f(db_session, tmp_path):
    db = db_session
    tag = uuid4().hex[:10]
    org = Organization(name="Owned schedules", slug=f"sched-{tag}")
    db.add(org)
    await db.flush()
    site = Site(name="Main", slug=f"main-{tag}", organization_id=org.id)
    location = StorageLocation(
        name="NAS",
        description="Rack 2",
        organization_id=org.id,
        storage_type="nfs",
        config={"path": str(tmp_path)},
        is_active=True,
    )
    db.add_all([site, location])
    await db.flush()
    schedule = BackupSchedule(
        name="Nightly",
        description="All of it",
        cron_expression="0 2 * * *",
        organization_id=org.id,
        site_id=site.id,
        storage_type="nfs",
        storage_location_id=location.id,
        retention_days=14,
    )
    db.add(schedule)
    await db.commit()
    admin = CurrentUser(
        User(id=uuid4(), organization_id=org.id, role="super_admin"), permissions=[]
    )
    return SimpleNamespace(
        db=db,
        org_id=org.id,
        site_id=site.id,
        location_id=location.id,
        schedule_id=schedule.id,
        admin=admin,
    )


async def _stored(f) -> BackupSchedule:
    return await f.db.get(BackupSchedule, f.schedule_id, populate_existing=True)


async def _count(f, model) -> int:
    return await f.db.scalar(
        select(func.count()).select_from(model).where(model.organization_id == f.org_id)
    )


# ── E333 ───────────────────────────────────────────────────────────────────


async def test_a_schedule_goes_back_to_local_storage_and_every_site(f) -> None:
    """E333: what the edit dialog sends for "Local" and "All sites" is stored."""
    body = BackupScheduleUpdate(
        name="Nightly",
        description=None,
        site_id=None,
        storage_type="local",
        storage_location_id=None,
    )

    await api.update_schedule(f.schedule_id, body, f.db, f.admin)

    row = await _stored(f)
    assert (row.storage_type, row.storage_location_id) == ("local", None)
    assert (row.site_id, row.description) == (None, None)


async def test_a_null_for_a_column_that_needs_a_value_changes_nothing(f) -> None:
    """E333: the other fields cannot be empty, so a null still means "not sent"."""
    body = BackupScheduleUpdate(
        name=None, cron_expression=None, retention_days=None, is_enabled=None, storage_type=None
    )

    await api.update_schedule(f.schedule_id, body, f.db, f.admin)

    row = await _stored(f)
    assert (row.name, row.cron_expression, row.retention_days, row.is_enabled) == (
        "Nightly",
        "0 2 * * *",
        14,
        True,
    )
    assert (row.storage_type, row.storage_location_id) == ("nfs", f.location_id)
    assert row.site_id == f.site_id  # not sent at all


async def test_the_description_of_a_location_can_be_emptied(f) -> None:
    """E333: the same filter dropped it for storage locations."""
    body = StorageLocationUpdate(name=None, description=None)

    await api.update_storage_location(f.location_id, body, f.db, f.admin)

    row = await f.db.get(StorageLocation, f.location_id, populate_existing=True)
    assert (row.name, row.description) == ("NAS", None)


# ── E334 ───────────────────────────────────────────────────────────────────


async def test_a_location_in_use_by_a_schedule_is_not_deleted(f) -> None:
    """E334: the answer names the schedule. Off or on, it keeps the location: once it is
    gone, nothing shows that a local schedule had one, and it writes to this server."""
    with pytest.raises(HTTPException) as refused:
        await api.delete_storage_location(f.location_id, f.db, f.admin)

    assert refused.value.status_code == 409
    assert "Nightly" in refused.value.detail
    assert await _count(f, StorageLocation) == 1
    assert (await _stored(f)).storage_location_id == f.location_id

    await api.toggle_schedule(f.schedule_id, api.ToggleBody(is_enabled=False), f.db, f.admin)
    with pytest.raises(HTTPException) as refused:
        await api.delete_storage_location(f.location_id, f.db, f.admin)
    assert refused.value.status_code == 409
    assert "Nightly" in refused.value.detail and "turned off" in refused.value.detail
    assert (await _stored(f)).storage_location_id == f.location_id

    # The operator says where it writes from now on, or deletes it: then it goes.
    body = BackupScheduleUpdate(storage_type="local", storage_location_id=None)
    await api.update_schedule(f.schedule_id, body, f.db, f.admin)
    await api.delete_storage_location(f.location_id, f.db, f.admin)
    assert await _count(f, StorageLocation) == 0


async def test_a_schedule_that_lost_its_location_is_not_turned_on(f) -> None:
    """E334: one that lost it before the check would write to this server's own disk."""
    row = await _stored(f)
    row.is_enabled, row.storage_location_id = False, None
    await f.db.commit()
    f.db.expunge_all()

    for turn_on in (
        lambda: api.toggle_schedule(f.schedule_id, api.ToggleBody(is_enabled=True), f.db, f.admin),
        lambda: api.update_schedule(
            f.schedule_id, BackupScheduleUpdate(is_enabled=True), f.db, f.admin
        ),
    ):
        with pytest.raises(HTTPException) as refused:
            await turn_on()
        assert refused.value.status_code == 400
        assert "storage location" in refused.value.detail
    assert (await _stored(f)).is_enabled is False


# ── E339 ───────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("storage_type", ["s3", "sftp", "nfs"])
async def test_a_remote_type_without_a_location_is_refused(f, storage_type) -> None:
    """E339: on a new schedule, on a changed one and on a backup made now."""
    before = await _count(f, Backup)
    calls = (
        lambda: api.create_schedule(
            BackupScheduleCreate(
                name="Remote", cron_expression="0 3 * * *", storage_type=storage_type
            ),
            f.db,
            f.admin,
        ),
        lambda: api.update_schedule(
            f.schedule_id,
            BackupScheduleUpdate(storage_type=storage_type, storage_location_id=None),
            f.db,
            f.admin,
        ),
        lambda: api.create_backup(
            BackupCreate(name="Now", storage_type=storage_type), None, f.db, f.admin
        ),
    )
    for call in calls:
        with pytest.raises(HTTPException) as refused:
            await call()
        assert refused.value.status_code == 400
        assert "needs a storage location" in refused.value.detail
    assert await _count(f, BackupSchedule) == 1
    assert (await _stored(f)).storage_location_id == f.location_id
    assert await _count(f, Backup) == before


async def test_a_schedule_with_a_location_or_local_storage_is_saved(f) -> None:
    """E339: the two valid choices stay valid."""
    for extra in (
        {"storage_type": "local"},
        {"storage_type": "nfs", "storage_location_id": f.location_id},
    ):
        body = BackupScheduleCreate(name="Second", cron_expression="0 3 * * *", **extra)
        await api.create_schedule(body, f.db, f.admin)
    assert await _count(f, BackupSchedule) == 3


async def test_an_old_schedule_without_a_location_fails_with_the_reason(f) -> None:
    """E339: a schedule saved before the check says on its row what is wrong."""
    with pytest.raises(BackupInputError):
        await BackupService(f.db).create_backup(
            name="Nightly run", organization_id=f.org_id, storage_type="s3"
        )

    row = await f.db.scalar(select(Backup).where(Backup.organization_id == f.org_id))
    assert row.status == BackupStatus.FAILED
    assert "needs a storage location" in row.error_message


# ── E515 ───────────────────────────────────────────────────────────────────


def _local(name: str, *, is_default: bool = True) -> StorageLocationCreate:
    return StorageLocationCreate(
        name=name,
        storage_type="local",
        config={"path": "/data/backups/" + name},
        is_default=is_default,
    )


async def _defaults(db, org_id) -> list[str]:
    rows = await db.scalars(
        select(StorageLocation.name)
        .where(StorageLocation.organization_id == org_id, StorageLocation.is_default.is_(True))
        .order_by(StorageLocation.name)
    )
    return list(rows)


async def test_one_storage_location_is_the_default(f) -> None:
    """E515: the newest choice wins, for a new location and for a changed one."""
    other = Organization(name="Other", slug=f"other-{uuid4().hex[:10]}")
    f.db.add(other)
    await f.db.flush()
    other_id = other.id
    f.db.add(
        StorageLocation(
            name="theirs",
            organization_id=other_id,
            storage_type="local",
            config={},
            is_default=True,
        )
    )
    await f.db.commit()

    first = (await api.create_storage_location(_local("first"), f.db, f.admin)).id
    assert await _defaults(f.db, f.org_id) == ["first"]
    second = (await api.create_storage_location(_local("second"), f.db, f.admin)).id
    assert await _defaults(f.db, f.org_id) == ["second"]
    await api.create_storage_location(_local("third", is_default=False), f.db, f.admin)
    assert await _defaults(f.db, f.org_id) == ["second"]

    for location, body, expected in (
        (first, {"is_default": True}, ["first"]),
        (first, {"is_default": True, "name": "first"}, ["first"]),  # it already is
        (second, {"description": "Rack 3"}, ["first"]),
        (first, {"is_default": False}, []),
    ):
        reply = await api.update_storage_location(
            location, StorageLocationUpdate(**body), f.db, f.admin
        )
        assert reply.is_default is (reply.name in expected)
        assert await _defaults(f.db, f.org_id) == expected
    assert await _defaults(f.db, other_id) == ["theirs"]


@pytest.mark.parametrize("second", ["new", "changed"])
async def test_two_requests_at_once_leave_one_default(second) -> None:
    """E515: the second waits for the first, so it sees the choice it replaces."""
    engine = create_test_engine()
    org_id, changed_id = uuid4(), uuid4()
    saving, release = asyncio.Event(), asyncio.Event()
    waiting = None
    try:
        async with AsyncSession(engine) as setup:
            setup.add(Organization(id=org_id, name="Two at once", slug=uuid4().hex))
            await setup.flush()
            setup.add(
                StorageLocation(
                    id=changed_id,
                    name="changed",
                    organization_id=org_id,
                    storage_type="local",
                    config={},
                )
            )
            await setup.commit()
        async with (
            AsyncSession(engine, expire_on_commit=False) as one,
            AsyncSession(engine, expire_on_commit=False) as two,
        ):
            commit = one.commit

            async def held_commit() -> None:
                await one.flush()
                saving.set()
                await release.wait()
                await commit()

            one.commit = held_commit
            holding = asyncio.create_task(
                BackupService(one).create_storage_location(
                    **_local("held").model_dump(), organization_id=org_id
                )
            )
            await asyncio.wait_for(saving.wait(), timeout=10)
            waiting = asyncio.create_task(
                BackupService(two).create_storage_location(
                    **_local("new").model_dump(), organization_id=org_id
                )
                if second == "new"
                else BackupService(two).update_storage_location(changed_id, is_default=True)
            )
            await asyncio.wait({waiting}, timeout=1)
            release.set()
            await asyncio.wait_for(asyncio.gather(holding, waiting), timeout=10)
        async with AsyncSession(engine) as check:
            assert await _defaults(check, org_id) == [second]
    finally:
        release.set()
        async with AsyncSession(engine) as cleanup:
            await cleanup.execute(delete(Organization).where(Organization.id == org_id))
            await cleanup.commit()
        await engine.dispose()
