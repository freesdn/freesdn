# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Deleting a backup in a folder on a server that is gone ends, and keeps the record.

The kernel waits without an end for a network mount whose server does not answer. The delete
waited with it, and each new try took one more of the threads that all requests share.

Then a server that is back may carry out the delete that was left alone: its record stays,
without a file, and may not take the place of an archive that is there. Or that delete never
happens, and its archive can be the only complete copy left.
"""

from __future__ import annotations

import asyncio
import errno
import threading
import time
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.session import create_test_engine
from app.models.core import Organization
from app.modules.backup.models import Backup, BackupSchedule, StorageLocation
from app.services import backup as backups
from app.services.backup import BackupService


@pytest.fixture
def mount(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    """A folder whose server is gone until ``back`` is set. What waited for it then happens,
    or with ``lost`` it fails."""
    delete = backups.BackupFiles.delete
    state = SimpleNamespace(
        folder=tmp_path / "mount", back=threading.Event(), waiting=[], done=0, lost=False
    )
    state.folder.mkdir()

    def hangs(self: Any, path: str) -> bool:
        if self.root == state.folder:
            state.waiting.append(path)
            # Not for good, or the old code would hold up the end of this test run.
            state.back.wait(6)
        try:
            if state.lost:
                raise OSError(errno.ESTALE, "Stale file handle")
            return delete(self, path)
        finally:
            state.done += 1

    def limit(seconds: float) -> None:
        monkeypatch.setattr(backups, "_FOLDER_ANSWER_SECONDS", seconds, raising=False)

    monkeypatch.setattr(backups.BackupFiles, "delete", hangs)
    # Short for the dead folder only: a folder that answers can take longer than this on a
    # busy machine, so a test puts the normal limit back before it deletes in one.
    limit(1.0)
    state.normal_limit = lambda: limit(20.0)
    yield state
    state.back.set()


@pytest_asyncio.fixture
async def sessions() -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Sessions with a connection each, as the requests of a bulk delete have them."""
    engine = create_test_engine()
    make = async_sessionmaker(engine, expire_on_commit=False)
    yield make
    async with make() as db:
        await db.execute(delete(Organization).where(Organization.name == "Dead mount"))
        await db.commit()
    await engine.dispose()


async def _delete_at_once(sessions: async_sessionmaker[AsyncSession], ids: list[UUID]) -> list[Any]:
    """What each delete answers when the page sends those of a selection."""

    async def one(backup_id: UUID) -> bool:
        async with sessions() as db:
            return await BackupService(db).delete_backup(backup_id)

    return await asyncio.gather(*map(one, ids), return_exceptions=True)


async def _stored(db: AsyncSession, folder: Path, *names: str, **fields: Any) -> list[UUID]:
    org = Organization(name="Dead mount", slug=uuid4().hex)
    db.add(org)
    await db.flush()
    config = {"path": str(folder)}
    of = {"organization_id": org.id, "storage_type": "nfs"}
    location = StorageLocation(name=folder.name, config=config, **of)
    db.add(location)
    await db.flush()
    rows = []
    for name in names:
        (folder / name).write_bytes(b"backup")
        rows.append(
            Backup(
                name=name,
                status="completed",
                storage_path=name,
                storage_location_id=location.id,
                metadata_json={},
                **of,
                **fields,
            )
        )
    db.add_all(rows)
    await db.commit()
    return [row.id for row in rows]


async def _left(db: AsyncSession, ids: list[UUID]) -> set[UUID]:
    return set((await db.scalars(select(Backup.id).where(Backup.id.in_(ids)))).all())


async def _of_a_schedule(db: AsyncSession, ids: list[UUID], *partial: UUID) -> None:
    """Make them the expired archives of one schedule, newest first."""
    now = datetime.now(UTC)
    rows = [await db.get_one(Backup, backup_id) for backup_id in ids]
    schedule = BackupSchedule(
        organization_id=rows[0].organization_id,
        name="Nightly",
        cron_expression="0 3 * * *",
        timezone="UTC",
        is_enabled=True,
    )
    db.add(schedule)
    await db.flush()
    for age, row in enumerate(rows, start=2):
        row.schedule_id = schedule.id
        row.omitted_contributors = ["voip"] if row.id in partial else []
        row.created_at = now - timedelta(days=age)
        row.expires_at = now - timedelta(days=1)
    await db.commit()


async def _server_is_back(mount: Any) -> None:
    """What was left alone there has ended, and the service knows it."""
    left = backups._folders_silent[str(mount.folder)]
    mount.back.set()
    until = time.monotonic() + 10
    while not left.is_set() and time.monotonic() < until:
        await asyncio.sleep(0.02)
    assert left.is_set() and mount.done == len(mount.waiting)
    mount.normal_limit()


async def test_a_delete_on_a_dead_mount_ends_and_keeps_the_record(
    db_session: AsyncSession, mount: Any
) -> None:
    [backup_id] = await _stored(db_session, mount.folder, "nightly.fsdn")
    service = BackupService(db_session)
    started = time.monotonic()

    for _ in range(3):
        with pytest.raises(HTTPException) as kept:
            await service.delete_backup(backup_id)
        assert kept.value.status_code == 503
        assert "does not answer" in str(kept.value.detail)
        assert "record is retained" in str(kept.value.detail)

    assert time.monotonic() - started < 5
    assert mount.waiting == ["nightly.fsdn"], "each try left one more thread behind"
    assert await _left(db_session, [backup_id]) == {backup_id}

    # The server is back: the delete that was left alone ends, and a new one is allowed.
    await _server_is_back(mount)
    assert not (mount.folder / "nightly.fsdn").exists()
    assert await service.delete_backup(backup_id) is True
    assert await _left(db_session, [backup_id]) == set()


async def test_a_dead_mount_does_not_hold_up_another_folder(
    db_session: AsyncSession, mount: Any, tmp_path: Path
) -> None:
    other = tmp_path / "here"
    other.mkdir()
    [silent] = await _stored(db_session, mount.folder, "silent.fsdn")
    [here] = await _stored(db_session, other, "here.fsdn")
    service = BackupService(db_session)
    with pytest.raises(HTTPException, match="does not answer"):
        await service.delete_backup(silent)

    mount.normal_limit()
    assert await service.delete_backup(here) is True

    assert not (other / "here.fsdn").exists()
    assert await _left(db_session, [silent, here]) == {silent}


async def test_the_cleanup_asks_a_dead_mount_once(db_session: AsyncSession, mount: Any) -> None:
    """Its task has 120 seconds for all expired backups."""
    old = datetime.now(UTC) - timedelta(days=2)
    names = [f"{number}.fsdn" for number in range(4)]
    ids = await _stored(db_session, mount.folder, *names, created_at=old, expires_at=old)
    started = time.monotonic()

    assert await BackupService(db_session).cleanup_expired_backups() == 0

    assert time.monotonic() - started < 5
    assert len(mount.waiting) == 1
    assert await _left(db_session, ids) == set(ids)


async def test_a_folder_that_says_so_itself_is_asked_again(
    db_session: AsyncSession, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A soft mount answers with a timeout of its own: nothing is left waiting there."""
    [backup_id] = await _stored(db_session, tmp_path, "nightly.fsdn")
    delete = backups.BackupFiles.delete

    def timed_out(self: Any, path: str) -> bool:
        raise TimeoutError(110, "Connection timed out")

    monkeypatch.setattr(backups.BackupFiles, "delete", timed_out)
    with pytest.raises(HTTPException, match="could not be confirmed"):
        await BackupService(db_session).delete_backup(backup_id)
    monkeypatch.setattr(backups.BackupFiles, "delete", delete)

    assert await BackupService(db_session).delete_backup(backup_id) is True


async def test_a_bulk_delete_on_a_dead_mount_leaves_one_delete_behind(
    sessions: async_sessionmaker[AsyncSession], mount: Any
) -> None:
    """Sent at the same time, all of them began, and each one left a thread on the mount."""
    async with sessions() as db:
        ids = await _stored(db, mount.folder, *[f"{number}.fsdn" for number in range(8)])
    started = time.monotonic()

    answers = await _delete_at_once(sessions, ids)

    assert time.monotonic() - started < 5
    assert [getattr(answer, "status_code", answer) for answer in answers] == [503] * 8
    assert all("does not answer" in str(answer.detail) for answer in answers)
    assert len(mount.waiting) == 1
    async with sessions() as db:
        assert await _left(db, ids) == set(ids)


async def test_a_bulk_delete_in_a_folder_that_answers_deletes_all(
    sessions: async_sessionmaker[AsyncSession], tmp_path: Path
) -> None:
    async with sessions() as db:
        ids = await _stored(db, tmp_path, *[f"{number}.fsdn" for number in range(40)])

    assert await _delete_at_once(sessions, ids) == [True] * 40

    assert list(tmp_path.glob("*.fsdn")) == []
    async with sessions() as db:
        assert await _left(db, ids) == set()


async def test_a_delete_waits_only_so_long_for_the_one_before_it(
    sessions: async_sessionmaker[AsyncSession], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Its file was not touched. The answer said that the deletion could not be confirmed and
    to forget the record if the file is gone, and the page offers that after a 409 or a 503."""
    async with sessions() as db:
        ids = await _stored(db, tmp_path, "0.fsdn", "1.fsdn")
    delete_file = backups.BackupFiles.delete

    def slow(self: Any, path: str) -> bool:
        time.sleep(2)
        return delete_file(self, path)

    monkeypatch.setattr(backups.BackupFiles, "delete", slow)
    monkeypatch.setattr(backups, "_FOLDER_TURN_SECONDS", 0.3, raising=False)

    answers = await _delete_at_once(sessions, ids)

    late = 1 - answers.index(True)  # either of them can be the first
    assert answers[late].status_code == 423
    assert "still being deleted" in str(answers[late].detail)
    assert "forget" not in str(answers[late].detail)
    assert [file.name for file in tmp_path.glob("*.fsdn")] == [f"{late}.fsdn"]
    async with sessions() as db:
        assert await _left(db, ids) == {ids[late]}
    assert await _delete_at_once(sessions, [ids[late]]) == [True]


@pytest.mark.parametrize("asked", [1, 3])
async def test_an_archive_whose_delete_was_left_alone_is_no_copy_to_rely_on(
    sessions: async_sessionmaker[AsyncSession], mount: Any, asked: int
) -> None:
    """The server is back and carries that delete out. The record without a file counted as
    the newest complete archive of its schedule, so the cleanup deleted the last real one.
    One whose delete never began has its file, and still counts."""
    async with sessions() as db:
        ids = await _stored(db, mount.folder, "new.fsdn", "older.fsdn", "oldest.fsdn")
        await _of_a_schedule(db, ids)

    answers = await _delete_at_once(sessions, ids[:asked])
    assert [getattr(answer, "status_code", answer) for answer in answers] == [503] * asked
    await _server_is_back(mount)
    async with sessions() as db:
        await BackupService(db).cleanup_expired_backups()

    async with sessions() as db:
        [left] = await _left(db, ids)
        path = await db.scalar(select(Backup.storage_path).where(Backup.id == left))
    assert (mount.folder / str(path)).exists(), "the only archive left has no file"


async def test_an_archive_whose_delete_never_came_goes_once_there_is_another(
    sessions: async_sessionmaker[AsyncSession], mount: Any
) -> None:
    """The delete that was left alone failed after all, and the newer run lacks a module: the
    cleanup deleted the only complete archive, whose file was still there."""
    async with sessions() as db:
        ids = await _stored(db, mount.folder, "new.fsdn", "partial.fsdn", "complete.fsdn")
        new, partial, complete = ids
        await _of_a_schedule(db, ids, new, partial)
    [answer] = await _delete_at_once(sessions, [complete])
    assert answer.status_code == 503
    mount.lost = True
    await _server_is_back(mount)
    mount.lost = False

    async with sessions() as db:
        await BackupService(db).cleanup_expired_backups()
        assert await _left(db, ids) == {complete}
    assert (mount.folder / "complete.fsdn").exists()

    # A newer complete one takes its place, and then it goes.
    async with sessions() as db:
        [newest] = await _stored(db, mount.folder, "newest.fsdn", omitted_contributors=[])
        kept = await db.get_one(Backup, complete)
        row = await db.get_one(Backup, newest)
        row.organization_id, row.schedule_id = kept.organization_id, kept.schedule_id
        row.storage_location_id = kept.storage_location_id
        await db.commit()
    async with sessions() as db:
        await BackupService(db).cleanup_expired_backups()
        assert await _left(db, [*ids, newest]) == {newest}
    assert [file.name for file in mount.folder.glob("*.fsdn")] == ["newest.fsdn"]
