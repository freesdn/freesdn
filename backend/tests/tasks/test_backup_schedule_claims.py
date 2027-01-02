"""Real PostgreSQL/task/backup commits; owned local files and synthetic organizations."""

import asyncio
import contextlib
import contextvars
import hashlib
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, contextmanager
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import delete, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.backup_files import BackupFiles, BackupPublicationError
from app.core.remote_write_intent import RemoteWriteIntent
from app.models.core import Organization
from app.modules.backup.models import (
    Backup,
    BackupSchedule,
    BackupScheduleOccurrence,
    OccurrenceState,
)
from app.services import backup_occurrences as occurrences
from app.services.backup import (
    BackupRecoveryError,
    BackupService,
    LocalStorageBackend,
    _RemoteFileStorageBackend,
)
from app.services.backup_transport import StorageConfigurationError
from app.services.remote_write_journal import RemoteWriteJournal, operations
from app.tasks import backup as tasks

WORKER = contextvars.ContextVar("backup_test_worker", default="single")


@pytest.mark.parametrize(
    "values",
    [
        {"timezone": "No/Such_Zone"},
        {"timezone": ""},
        {"cron_expression": "not a schedule"},
        {"cron_expression": "0 2 31 2 *"},
        {"cron_expression": ""},
    ],
)
def test_invalid_stored_timing_fails_before_creating_an_archive(scheduler, values):
    f = scheduler

    async def change():
        async with AsyncSession(f.engine) as db:
            await db.execute(
                update(BackupSchedule).where(BackupSchedule.id == f.schedule_id).values(**values)
            )
            await db.commit()

    asyncio.run(change())
    result = tasks.run_scheduled_backups.run()
    assert result["triggered"] == 0 and result["errors"] == 1
    assert f.records()[0] == []


def test_schedule_service_persists_timezone_and_reenable_semantics(scheduler):
    from zoneinfo import ZoneInfo

    f = scheduler

    async def exercise():
        async with AsyncSession(f.engine, expire_on_commit=False) as db:
            service = BackupService(db)
            row = await service.create_schedule(
                name="Local calendar",
                organization_id=f.organization_id,
                cron_expression="0 2 * * *",
                timezone="Asia/Kathmandu",
            )
            assert row.next_run_at.astimezone(ZoneInfo("Asia/Kathmandu")).hour == 2
            row = await service.update_schedule(row.id, timezone="America/New_York")
            local = row.next_run_at.astimezone(ZoneInfo("America/New_York"))
            assert (local.hour, local.minute) == (2, 0)
            with pytest.raises(ValueError):
                await service.update_schedule(
                    row.id, name="Must not apply", timezone="No/Such_Zone"
                )
            assert row.name == "Local calendar" and row.timezone == "America/New_York"
            row.next_run_at = datetime.now(UTC) - timedelta(days=4)
            row.is_enabled = False
            await db.commit()
            row = await service.update_schedule(row.id, is_enabled=True)
            assert row.is_enabled and row.next_run_at > datetime.now(UTC)
            await service.toggle_schedule(row.id, False)
            assert not row.is_enabled
            await service.toggle_schedule(row.id, True)
            assert row.is_enabled and row.next_run_at > datetime.now(UTC)

    asyncio.run(exercise())


def test_schedule_http_validation_and_invalid_legacy_enable(scheduler):
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient

    from app.api.v1.endpoints import backups
    from app.models import UserRole

    f = scheduler
    api = FastAPI()
    api.include_router(backups.router)
    user = SimpleNamespace(id=uuid4(), role=UserRole.SUPER_ADMIN, organization_id=f.organization_id)

    async def session():
        async with AsyncSession(f.engine, expire_on_commit=False) as db:
            yield db

    api.dependency_overrides[backups.get_session] = session
    api.dependency_overrides[backups.get_current_active_user] = lambda: user

    async def exercise():
        async with AsyncClient(transport=ASGITransport(app=api), base_url="http://owned") as client:
            for payload in [
                {"name": "Invalid", "cron_expression": "0 2 * * *", "timezone": "No/Such_Zone"},
                {"name": "Invalid", "cron_expression": "0 2 31 2 *"},
            ]:
                response = await client.post("/schedules", json=payload)
                assert response.status_code == 422, response.text
            response = await client.put(
                f"/schedules/{f.schedule_id}", json={"timezone": "No/Such_Zone"}
            )
            assert response.status_code == 422, response.text
            async with AsyncSession(f.engine) as db:
                await db.execute(
                    update(BackupSchedule)
                    .where(BackupSchedule.id == f.schedule_id)
                    .values(timezone="No/Such_Zone", is_enabled=False)
                )
                await db.commit()
            response = await client.post(
                f"/schedules/{f.schedule_id}/toggle", json={"is_enabled": True}
            )
            assert response.status_code == 400, response.text
            # Bad legacy timing can still be disabled and repaired.
            response = await client.post(
                f"/schedules/{f.schedule_id}/toggle", json={"is_enabled": False}
            )
            assert response.status_code == 200, response.text
            response = await client.put(
                f"/schedules/{f.schedule_id}", json={"timezone": "UTC", "is_enabled": True}
            )
            assert response.status_code == 200, response.text
            assert datetime.fromisoformat(response.json()["next_run_at"]) > datetime.now(UTC)

    asyncio.run(exercise())


@pytest.fixture
def scheduler(tmp_path, monkeypatch):
    engine = create_async_engine(os.environ["DATABASE_URL"], poolclass=NullPool)
    f = SimpleNamespace(
        engine=engine,
        organization_id=uuid4(),
        schedule_id=uuid4(),
        changed_after_selection=None,
        sessions={},
        overlap=False,
        open={},
        a_selected=threading.Event(),
        b_selected=threading.Event(),
        a_saved=threading.Event(),
        b_finished=threading.Event(),
        root=tmp_path / "archives",
    )

    async def seed():
        async with AsyncSession(engine, expire_on_commit=False) as db:
            db.add(Organization(id=f.organization_id, name="Owned scheduler", slug=uuid4().hex))
            await db.flush()
            db.add(
                BackupSchedule(
                    id=f.schedule_id,
                    organization_id=f.organization_id,
                    name="Owned scheduled backup",
                    # Twelve hours from now, so a retry's pause never reaches the next time.
                    cron_expression=f"0 {(datetime.now(UTC).hour + 12) % 24} * * *",
                    timezone="UTC",
                    is_enabled=True,
                    next_run_at=datetime.now(UTC) - timedelta(minutes=5),
                    include_devices=False,
                    include_users=False,
                    include_automation=False,
                    include_vlans=False,
                    include_ssids=False,
                    max_backups=10,
                )
            )
            await db.commit()

    asyncio.run(seed())

    async def bounded_wait(event):
        assert await asyncio.to_thread(event.wait, 15), "Owned synchronization point timed out"

    class ObservedSession(AsyncSession):
        async def commit(self):
            completed = any(
                isinstance(row, Backup)
                and row.schedule_id == f.schedule_id
                and row.status == "completed"
                for row in self.identity_map.values()
            )
            await super().commit()
            # The real BackupService has durably committed the new archive here,
            # but its caller has not yet advanced the schedule. Let B inspect it.
            if f.overlap and WORKER.get() == "A" and completed and not f.a_saved.is_set():
                f.a_saved.set()
                await bounded_wait(f.b_finished)

    @asynccontextmanager
    async def session_factory():
        label = WORKER.get()
        ordinal = f.sessions.get(label, 0)
        f.sessions[label] = ordinal + 1
        async with ObservedSession(engine, expire_on_commit=False) as db:
            f.open[(label, ordinal)] = db
            yield db
        f.open.pop((label, ordinal), None)
        if ordinal == 0:
            if f.changed_after_selection:
                async with AsyncSession(engine) as writer:
                    if f.changed_after_selection == "delete":
                        await writer.execute(
                            delete(BackupSchedule).where(BackupSchedule.id == f.schedule_id)
                        )
                    else:
                        await writer.execute(
                            update(BackupSchedule)
                            .where(BackupSchedule.id == f.schedule_id)
                            .values(**f.changed_after_selection)
                        )
                    await writer.commit()
            if f.overlap:
                if label == "A":
                    f.a_selected.set()
                    await bounded_wait(f.b_selected)
                else:
                    f.b_selected.set()
                    await bounded_wait(f.a_saved)

    async def owned_storage(self, *_args):
        return "local", {"path": str(f.root)}, None

    monkeypatch.setattr(tasks, "AsyncSessionLocal", session_factory)
    monkeypatch.setattr(BackupService, "_storage_settings", owned_storage)

    async def records():
        async with AsyncSession(engine) as db:
            rows = (
                (
                    await db.execute(
                        select(Backup).where(Backup.organization_id == f.organization_id)
                    )
                )
                .scalars()
                .all()
            )
            schedule = await db.get(BackupSchedule, f.schedule_id)
            return [
                (r.status, r.storage_path) for r in rows
            ], None if schedule is None else schedule.next_run_at

    f.records = lambda: asyncio.run(records())
    yield f

    async def cleanup():
        async with AsyncSession(engine) as db:
            await db.execute(delete(Backup).where(Backup.organization_id == f.organization_id))
            await db.execute(
                delete(BackupSchedule).where(BackupSchedule.organization_id == f.organization_id)
            )
            await db.execute(delete(Organization).where(Organization.id == f.organization_id))
            await db.commit()
        await engine.dispose()

    asyncio.run(cleanup())


def test_schedules_a_run_has_no_time_left_for_stay_due(scheduler, monkeypatch):
    """A run has 300 seconds. The schedule it was cut off in counted as done for its time,
    and nothing showed that its backup was missing (E1877)."""
    f = scheduler
    monkeypatch.setattr(tasks, "_START_SCHEDULES_FOR_SECONDS", -1.0)
    result = tasks.run_scheduled_backups.run()
    records, next_run = f.records()
    assert (result["due"], result["triggered"], result["errors"]) == (1, 0, 0)
    assert records == [] and next_run <= datetime.now(UTC)
    monkeypatch.undo()


def test_the_schedules_that_wait_longest_come_first(scheduler, monkeypatch):
    f = scheduler
    later = uuid4()

    async def add():
        async with AsyncSession(f.engine) as db:
            first = await db.get(BackupSchedule, f.schedule_id)
            db.add(
                BackupSchedule(
                    id=later,
                    name="Later",
                    organization_id=f.organization_id,
                    cron_expression=first.cron_expression,
                    is_enabled=True,
                    next_run_at=first.next_run_at - timedelta(days=1),
                )
            )
            await db.commit()

    async def due():
        async with AsyncSession(f.engine) as db:
            rows = await db.execute(select(BackupSchedule.id, BackupSchedule.next_run_at))
            now = datetime.now(UTC)
            return [row.id for row in rows if row.next_run_at <= now]

    asyncio.run(add())
    clock = iter([0.0, 0.0, 1000.0])
    monkeypatch.setattr(
        tasks, "time", SimpleNamespace(monotonic=lambda: next(clock)), raising=True
    )
    result = tasks.run_scheduled_backups.run()
    assert (result["due"], result["triggered"]) == (2, 1)
    assert asyncio.run(due()) == [f.schedule_id]


@pytest.mark.parametrize("change", ["disable", "defer", "unset", "soft-delete", "delete"])
def test_schedule_is_rechecked_after_selection(scheduler, change):
    f = scheduler
    f.changed_after_selection = {
        "disable": {"is_enabled": False},
        "defer": {"next_run_at": datetime.now(UTC) + timedelta(days=1)},
        "unset": {"next_run_at": None},
        "soft-delete": {"deleted_at": datetime.now(UTC)},
        "delete": "delete",
    }[change]
    result = tasks.run_scheduled_backups.run()
    records, _ = f.records()
    assert records == [], "A schedule that became ineligible must not create an archive"
    assert result["triggered"] == 0
    assert result["errors"] == 0, "An obsolete selection is a skip, not a backup failure"


def test_due_schedule_creates_one_real_archive_and_advances(scheduler):
    f = scheduler
    result = tasks.run_scheduled_backups.run()
    records, next_run = f.records()
    assert result["triggered"] == 1 and result["errors"] == 0
    assert len(records) == 1 and records[0][0] == "completed"
    assert (f.root / records[0][1]).is_file()
    assert next_run > datetime.now(UTC)
    again = tasks.run_scheduled_backups.run()
    assert again["triggered"] == 0 and len(f.records()[0]) == 1


@pytest.mark.parametrize("state", ["disabled", "deleted", "future", "unset"])
def test_initially_ineligible_schedule_is_not_selected(scheduler, state):
    f = scheduler
    values = {
        "disabled": {"is_enabled": False},
        "deleted": {"deleted_at": datetime.now(UTC)},
        "future": {"next_run_at": datetime.now(UTC) + timedelta(days=1)},
        "unset": {"next_run_at": None},
    }[state]

    async def change():
        async with AsyncSession(f.engine) as db:
            await db.execute(
                update(BackupSchedule).where(BackupSchedule.id == f.schedule_id).values(**values)
            )
            await db.commit()

    asyncio.run(change())
    result = tasks.run_scheduled_backups.run()
    assert result["due"] == result["triggered"] == result["errors"] == 0
    assert f.records()[0] == []


def test_failed_storage_attempt_keeps_failure_record_and_remains_retryable(scheduler, monkeypatch):
    f = scheduler

    async def fail(*_args, **_kwargs):
        raise OSError("Owned simulated storage failure")

    monkeypatch.setattr(LocalStorageBackend, "save", fail)
    result = tasks.run_scheduled_backups.run()
    records, next_run = f.records()
    assert result["triggered"] == 0 and result["errors"] == 1
    assert records == [("failed", None)]
    assert next_run < datetime.now(UTC)


def test_retention_and_schedule_updates_commit_on_separate_connections(scheduler):
    f = scheduler
    assert tasks.run_scheduled_backups.run()["triggered"] == 1
    original_path = f.root / f.records()[0][0][1]
    assert original_path.is_file()

    async def due_again():
        async with AsyncSession(f.engine) as db:
            await db.execute(
                update(BackupSchedule)
                .where(BackupSchedule.id == f.schedule_id)
                .values(max_backups=1, next_run_at=datetime.now(UTC) - timedelta(minutes=1))
            )
            await db.commit()

    asyncio.run(due_again())
    result = tasks.run_scheduled_backups.run()
    records, next_run = f.records()
    assert result["triggered"] == 1 and result["errors"] == 0
    assert len(records) == 1 and records[0][0] == "completed"
    assert not original_path.exists() and (f.root / records[0][1]).is_file()
    assert next_run > datetime.now(UTC)


def test_retention_chooses_what_to_prune_while_the_claim_is_held(scheduler, monkeypatch):
    """Gate 06 follow-up: retention read the archive list after the claim committed, so
    a worker that stalled there applied the limit it read to a list that could already
    hold newer archives, and deleted the one it had just stored."""
    f = scheduler
    assert tasks.run_scheduled_backups.run()["triggered"] == 1
    [first] = _archives(f)
    _make_due(f, max_backups=1)
    newer = uuid4()
    inner = tasks.AsyncSessionLocal

    async def a_newer_archive_is_stored():
        async with AsyncSession(f.engine) as db:
            db.add(
                Backup(
                    id=newer,
                    name="Owned newer archive",
                    status="completed",
                    organization_id=f.organization_id,
                    schedule_id=f.schedule_id,
                    omitted_contributors=[],
                    created_at=datetime.now(UTC) + timedelta(seconds=5),
                    completed_at=datetime.now(UTC),
                )
            )
            await db.commit()

    @asynccontextmanager
    async def session_factory():
        async with inner() as db:
            commit = db.commit

            async def claim_commit():
                moves_the_schedule_on = any(isinstance(o, BackupSchedule) for o in db.dirty)
                await commit()
                if moves_the_schedule_on:
                    # The claim's lock is gone here: a worker that stalls at this point
                    # resumes after the schedule ran again.
                    await a_newer_archive_is_stored()

            db.commit = claim_commit
            yield db

    monkeypatch.setattr(tasks, "AsyncSessionLocal", session_factory)
    result = tasks.run_scheduled_backups.run()
    assert (result["triggered"], result["errors"]) == (1, 0)
    rows = _archives(f)
    assert first.id not in [row.id for row in rows]  # over the limit when it was chosen
    [stored] = [row for row in rows if row.id != newer]
    assert [row.id for row in rows] == [stored.id, newer]
    assert (f.root / stored.storage_path).is_file()


def test_overlapping_stale_pickers_do_not_duplicate_a_committed_backup(scheduler):
    f = scheduler
    f.overlap = True

    def run(label):
        token = WORKER.set(label)
        try:
            return tasks.run_scheduled_backups.run()
        finally:
            if label == "B":
                f.b_finished.set()
            WORKER.reset(token)

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(run, "A")
        assert f.a_selected.wait(15)
        second = pool.submit(run, "B")
        results = [first.result(timeout=30), second.result(timeout=30)]
    records, next_run = f.records()
    assert f.a_saved.is_set() and f.b_selected.is_set()
    assert len(records) == 1, "Two workers created backups for the same due occurrence"
    assert records[0][0] == "completed" and (f.root / records[0][1]).is_file()
    assert sum(r["triggered"] for r in results) == 1
    assert sum(r["errors"] for r in results) == 0
    assert next_run > datetime.now(UTC)


async def _owned_archive_ids(f):
    async with AsyncSession(f.engine) as db:
        return list(
            (
                await db.execute(
                    select(Backup.id)
                    .where(Backup.organization_id == f.organization_id)
                    .order_by(Backup.created_at.asc())
                )
            ).scalars()
        )


async def _make_owned_schedule_due(f):
    async with AsyncSession(f.engine) as db:
        await db.execute(
            update(BackupSchedule)
            .where(BackupSchedule.id == f.schedule_id)
            .values(next_run_at=datetime.now(UTC) - timedelta(minutes=1))
        )
        await db.commit()


@pytest.mark.parametrize("failure", ["false", "permission", "transport", "configuration"])
def test_http_delete_failure_keeps_real_archive_and_catalog_until_retry(
    scheduler, monkeypatch, caplog, failure
):
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient

    from app.api.v1.endpoints import backups
    from app.models import UserRole
    from app.services.backup_transport import StorageConfigurationError

    f = scheduler
    assert tasks.run_scheduled_backups.run()["triggered"] == 1
    backup_id = asyncio.run(_owned_archive_ids(f))[0]
    path = f.root / f.records()[0][0][1]
    original_delete = LocalStorageBackend.delete
    original_settings = BackupService._storage_settings
    private_marker = "synthetic-delete-failure-must-not-be-echoed"

    async def fail_delete(*_):
        if failure == "false":
            return False
        if failure == "permission":
            raise PermissionError(private_marker)
        raise OSError(private_marker)

    async def fail_settings(*_):
        raise StorageConfigurationError(private_marker)

    if failure == "configuration":
        monkeypatch.setattr(BackupService, "_storage_settings", fail_settings)
    else:
        monkeypatch.setattr(LocalStorageBackend, "delete", fail_delete)

    api = FastAPI()
    api.include_router(backups.router, prefix="/backups")
    user = SimpleNamespace(id=uuid4(), role=UserRole.SUPER_ADMIN, organization_id=f.organization_id)

    async def session():
        async with AsyncSession(f.engine, expire_on_commit=False) as db:
            yield db

    api.dependency_overrides[backups.get_session] = session
    api.dependency_overrides[backups.get_current_active_user] = lambda: user

    async def exercise():
        async with AsyncClient(transport=ASGITransport(app=api), base_url="http://owned") as client:
            response = await client.delete(f"/backups/{backup_id}")
            assert response.status_code == 503
            assert "retained" in response.json()["detail"]
            assert private_marker not in response.text
            assert path.is_file()
            assert await _owned_archive_ids(f) == [backup_id]
            monkeypatch.setattr(LocalStorageBackend, "delete", original_delete)
            monkeypatch.setattr(BackupService, "_storage_settings", original_settings)
            response = await client.delete(f"/backups/{backup_id}")
            assert response.status_code == 204
            assert not path.exists() and await _owned_archive_ids(f) == []

    asyncio.run(exercise())
    assert private_marker not in caplog.text


@pytest.mark.parametrize("failure", ["false", "permission", "database"])
def test_retention_failure_is_visible_without_replaying_the_successful_slot(
    scheduler, monkeypatch, failure
):
    from sqlalchemy import text

    f = scheduler
    assert tasks.run_scheduled_backups.run()["triggered"] == 1
    old_path = f.root / f.records()[0][0][1]

    async def due():
        async with AsyncSession(f.engine) as db:
            await db.execute(
                update(BackupSchedule)
                .where(BackupSchedule.id == f.schedule_id)
                .values(max_backups=1, next_run_at=datetime.now(UTC) - timedelta(minutes=1))
            )
            await db.commit()

    asyncio.run(due())
    original_delete = LocalStorageBackend.delete
    original_service_delete = BackupService.delete_backup

    async def storage_failure(*_):
        if failure == "false":
            return False
        raise PermissionError("owned retention refusal")

    async def database_failure(self, *_):
        await self.db.execute(text("SELECT 1 / 0"))

    if failure == "database":
        monkeypatch.setattr(BackupService, "delete_backup", database_failure)
    else:
        monkeypatch.setattr(LocalStorageBackend, "delete", storage_failure)
    result = tasks.run_scheduled_backups.run()
    records, next_run = f.records()
    assert result["triggered"] == 1 and result["errors"] == 1 and result["retention_errors"] == 1
    assert len(records) == 2 and old_path.is_file()
    assert next_run > datetime.now(UTC)
    assert tasks.run_scheduled_backups.run()["triggered"] == 0
    assert len(f.records()[0]) == 2
    monkeypatch.setattr(LocalStorageBackend, "delete", original_delete)
    monkeypatch.setattr(BackupService, "delete_backup", original_service_delete)
    asyncio.run(_make_owned_schedule_due(f))
    result = tasks.run_scheduled_backups.run()
    assert result["triggered"] == 1 and result["retention_errors"] == 0
    records, _ = f.records()
    assert len(records) == 1 and not old_path.exists()
    assert len(list(f.root.rglob("*.fsdn"))) == 1


@pytest.mark.parametrize("failure", ["storage", "database"])
def test_expiry_batch_retains_failed_record_and_continues_after_rollback(
    scheduler, monkeypatch, failure
):
    from sqlalchemy import text

    f = scheduler
    assert tasks.run_scheduled_backups.run()["triggered"] == 1
    for _ in range(2):
        asyncio.run(_make_owned_schedule_due(f))
        assert tasks.run_scheduled_backups.run()["triggered"] == 1
    ids = asyncio.run(_owned_archive_ids(f))
    # the newest complete archive of the schedule outlives its expiry (gate 01)
    assert len(ids) == 3
    original = BackupService.delete_backup

    async def fail_first(self, backup_id):
        if backup_id == ids[0]:
            if failure == "database":
                await self.db.execute(text("SELECT 1 / 0"))
            raise PermissionError("owned expiry refusal")
        return await original(self, backup_id)

    monkeypatch.setattr(BackupService, "delete_backup", fail_first)

    async def exercise():
        async with AsyncSession(f.engine, expire_on_commit=False) as db:
            await db.execute(
                update(Backup)
                .where(Backup.organization_id == f.organization_id)
                .values(expires_at=datetime.now(UTC) - timedelta(days=1))
            )
            await db.commit()
            count = await BackupService(db).cleanup_expired_backups()
            assert count == 1
        assert await _owned_archive_ids(f) == [ids[0], ids[2]]
        monkeypatch.setattr(BackupService, "delete_backup", original)
        async with AsyncSession(f.engine, expire_on_commit=False) as db:
            assert await BackupService(db).cleanup_expired_backups() == 1
        assert await _owned_archive_ids(f) == [ids[2]]

    asyncio.run(exercise())
    assert len(list(f.root.rglob("*.fsdn"))) == 1


def test_local_delete_is_idempotent_after_confirmed_absence(tmp_path):
    backend = LocalStorageBackend({"path": str(tmp_path)})

    async def exercise():
        path = await backend.save(str(uuid4()), b"owned configuration fixture", "owned.fsdn")
        assert await backend.delete(path) is True
        assert await backend.delete(path) is True

    asyncio.run(exercise())


def test_sftp_delete_missing_is_not_success_and_stat_reports_missing(monkeypatch):
    from contextlib import contextmanager

    from app.services.backup import SFTPStorageBackend

    def missing(*_):
        raise FileNotFoundError("owned fixture file is absent")

    @contextmanager
    def connected(*_):
        yield SimpleNamespace(remove=missing, stat=missing)

    monkeypatch.setattr("app.services.backup.sftp_connection", connected)
    backend = SFTPStorageBackend.__new__(SFTPStorageBackend)
    backend.host = "owned.invalid"
    backend.port = 22
    backend.username = "synthetic"
    backend.password = None
    backend.private_key_path = None
    backend.config = {}
    with pytest.raises(FileNotFoundError):  # a replaced server has no older file (E919)
        backend._run("delete", "/owned/absent.fsdn", None)
    assert backend._run("exists", "/owned/absent.fsdn", None) is False


def _diagnostic_api(f):
    from fastapi import FastAPI

    from app.api.v1.endpoints import backups

    app = FastAPI()
    app.include_router(backups.router, prefix="/backups")
    # Authentication is outside this diagnostic-response test. No real user,
    # credentials or external destination is used; nullable audit identity.
    user = SimpleNamespace(id=None, role="super_admin", organization_id=f.organization_id)

    async def session():
        async with AsyncSession(f.engine, expire_on_commit=False) as db:
            yield db

    app.dependency_overrides[backups.get_session] = session
    app.dependency_overrides[backups.get_current_active_user] = lambda: user
    return app


@pytest.mark.parametrize("failure", [ValueError, OSError])
@pytest.mark.parametrize("entrypoint", ["scheduled", "background", "api"])
def test_creation_failure_diagnostics_exclude_provider_text(
    scheduler, monkeypatch, caplog, failure, entrypoint
):
    import json

    from httpx import ASGITransport, AsyncClient

    f = scheduler
    marker = "synthetic-provider-private-detail-must-not-escape"

    async def unavailable(*_args, **_kwargs):
        raise failure(marker)

    monkeypatch.setattr(LocalStorageBackend, "save", unavailable)
    options = {
        "name": "Owned failed backup",
        "include_devices": False,
        "include_users": False,
        "include_automation": False,
        "include_vlans": False,
        "include_ssids": False,
    }
    if entrypoint == "scheduled":
        result = tasks.run_scheduled_backups.run()
        assert result["triggered"] == 0 and result["errors"] == 1
    elif entrypoint == "background":
        result = tasks.run_backup.run({**options, "organization_id": str(f.organization_id)})
        assert result["success"] is False
    else:

        async def request():
            async with AsyncClient(
                transport=ASGITransport(app=_diagnostic_api(f), raise_app_exceptions=False),
                base_url="http://owned",
            ) as client:
                response = await client.post("/backups/", json=options)
                assert response.status_code >= 400
                return {"body": response.text}

        result = asyncio.run(request())

    async def failed_rows():
        async with AsyncSession(f.engine) as db:
            return list(
                (
                    await db.execute(
                        select(Backup.status, Backup.error_message).where(
                            Backup.organization_id == f.organization_id
                        )
                    )
                ).all()
            )

    rows = asyncio.run(failed_rows())
    assert len(rows) == 1 and rows[0][0] == "failed" and rows[0][1]
    assert marker not in rows[0][1], "Catalog must not persist arbitrary provider diagnostics"
    assert marker not in json.dumps(result), "API/task response must not echo provider diagnostics"
    assert marker not in caplog.text, "Logs must not retain provider exception text/tracebacks"


@pytest.mark.parametrize("failure", [ValueError, OSError])
@pytest.mark.parametrize("entrypoint", ["service", "api"])
def test_restore_failure_diagnostics_exclude_provider_text(
    scheduler, monkeypatch, caplog, failure, entrypoint
):
    from httpx import ASGITransport, AsyncClient

    from app.modules.backup.models import RestoreJob

    f = scheduler
    assert tasks.run_scheduled_backups.run()["triggered"] == 1
    backup_id = asyncio.run(_owned_archive_ids(f))[0]
    marker = "synthetic-restore-private-detail-must-not-escape"

    async def unavailable(*_):
        raise failure(marker)

    monkeypatch.setattr(LocalStorageBackend, "load", unavailable)

    async def exercise():
        response_text = ""
        if entrypoint == "service":
            async with AsyncSession(f.engine, expire_on_commit=False) as db:
                with pytest.raises(failure):
                    await BackupService(db).restore_from_backup(
                        backup_id, dry_run=True, organization_id=f.organization_id
                    )
        else:
            async with AsyncClient(
                transport=ASGITransport(app=_diagnostic_api(f), raise_app_exceptions=False),
                base_url="http://owned",
            ) as client:
                response = await client.post(
                    "/backups/restore", json={"backup_id": str(backup_id), "dry_run": True}
                )
                assert response.status_code >= 400
                response_text = response.text
        async with AsyncSession(f.engine) as db:
            rows = list(
                (
                    await db.execute(
                        select(RestoreJob.status, RestoreJob.error_message).where(
                            RestoreJob.backup_id == backup_id
                        )
                    )
                ).all()
            )
        assert len(rows) == 1 and rows[0][0] == "failed" and rows[0][1]
        assert marker not in rows[0][1], (
            "Restore job must not persist arbitrary provider diagnostics"
        )
        assert marker not in response_text, "Restore API must not echo provider diagnostics"

    asyncio.run(exercise())
    assert marker not in caplog.text


# ── Gate 01: partial archives and retention ──


def _make_due(f, **values):
    async def change():
        async with AsyncSession(f.engine) as db:
            await db.execute(
                update(BackupSchedule)
                .where(BackupSchedule.id == f.schedule_id)
                .values(next_run_at=datetime.now(UTC) - timedelta(minutes=1), **values)
            )
            await db.commit()

    asyncio.run(change())


def _archives(f):
    async def read():
        async with AsyncSession(f.engine) as db:
            return (
                await db.execute(
                    select(Backup.id, Backup.storage_path, Backup.omitted_contributors)
                    .where(Backup.organization_id == f.organization_id)
                    .order_by(Backup.created_at.asc())
                )
            ).all()

    return asyncio.run(read())


def test_a_partial_archive_does_not_evict_the_last_complete_one(scheduler):
    from app.services.backup_contributors import get_registry
    from tests.services.test_backup_service_v2_dispatch import _FakeContributor

    f = scheduler
    assert tasks.run_scheduled_backups.run()["triggered"] == 1
    complete = f.root / _archives(f)[0].storage_path

    broken = _FakeContributor(
        contributor_id="owned_broken", collect_raises=RuntimeError("collector down")
    )
    get_registry().register(broken)
    try:
        _make_due(f, max_backups=1)
        assert tasks.run_scheduled_backups.run()["triggered"] == 1
    finally:
        get_registry().unregister("owned_broken")
    assert broken.collect_calls, "the failing module was not collected"
    rows = _archives(f)
    assert len(rows) == 2, "the partial archive took the complete one's place"
    assert complete.is_file()
    assert rows[0].omitted_contributors == []  # complete
    assert rows[1].omitted_contributors == ["owned_broken"]

    # the saved partial archive previews red, naming the module it lacks, after the
    # failing module is gone from this instance as well
    async def preview(backup_id):
        from app.services.backup import BackupService

        async with AsyncSession(f.engine, expire_on_commit=False) as db:
            return await BackupService(db).restore_from_backup(
                backup_id, organization_id=f.organization_id, dry_run=True
            )

    job = asyncio.run(preview(rows[1].id))
    assert job.status == "failed"
    by_id = {c["contributor_id"]: c for c in job.dry_run_report["contributors"]}
    assert by_id["owned_broken"]["status"] == "missing"
    assert "failed to collect" in by_id["owned_broken"]["errors"][0]
    assert job.dry_run_report["summary"]["total_errors"] == 1

    # a complete archive again: now both older ones go
    _make_due(f)
    assert tasks.run_scheduled_backups.run()["triggered"] == 1
    rows = _archives(f)
    assert len(rows) == 1 and rows[0].omitted_contributors == []
    assert not complete.exists() and (f.root / rows[0].storage_path).is_file()


def test_the_count_limit_keeps_the_complete_one_that_has_its_file(scheduler):
    """A delete of the newest complete archive got no answer from a dead mount, and its file
    may go once the server is back: with ``max_backups=1`` the older one went instead."""
    from app.services.backup_contributors import get_registry
    from tests.services.test_backup_service_v2_dispatch import _FakeContributor

    f = scheduler
    assert tasks.run_scheduled_backups.run()["triggered"] == 1
    _make_due(f)
    assert tasks.run_scheduled_backups.run()["triggered"] == 1
    older, newer = _archives(f)

    async def mark():
        async with AsyncSession(f.engine) as db:
            row = await db.get_one(Backup, newer.id)
            row.metadata_json = {**row.metadata_json, "delete_unanswered": True}
            await db.commit()

    asyncio.run(mark())
    get_registry().register(
        _FakeContributor(contributor_id="owned_broken", collect_raises=RuntimeError("down"))
    )
    try:
        _make_due(f, max_backups=1)
        assert tasks.run_scheduled_backups.run()["triggered"] == 1
    finally:
        get_registry().unregister("owned_broken")

    left = _archives(f)
    assert [row.omitted_contributors for row in left] == [[], ["owned_broken"]]
    assert left[0].id == older.id and (f.root / older.storage_path).is_file()


def test_expiry_keeps_a_schedules_newest_complete_archive(scheduler):
    f = scheduler
    now = datetime.now(UTC)
    names = ("old", "newest_complete", "partial", "manual", "deleted_schedule")
    ids = {name: uuid4() for name in names}
    gone_schedule = uuid4()

    async def seed_and_sweep():
        async with AsyncSession(f.engine, expire_on_commit=False) as db:
            db.add(
                BackupSchedule(
                    id=gone_schedule,
                    organization_id=f.organization_id,
                    name="Owned removed schedule",
                    cron_expression="0 3 * * *",
                    timezone="UTC",
                    is_enabled=False,
                    deleted_at=now,
                )
            )
            await db.flush()
            for name, days, schedule, omitted in (
                ("old", 9, f.schedule_id, []),
                ("newest_complete", 6, f.schedule_id, []),
                ("partial", 3, f.schedule_id, ["voip"]),
                ("manual", 5, None, []),
                ("deleted_schedule", 4, gone_schedule, []),
            ):
                db.add(
                    Backup(
                        id=ids[name],
                        organization_id=f.organization_id,
                        schedule_id=schedule,
                        name=f"expired {name}",
                        status="completed",
                        storage_type="local",
                        omitted_contributors=omitted,
                        created_at=now - timedelta(days=days),
                        expires_at=now - timedelta(days=1),
                    )
                )
            await db.commit()
        async with AsyncSession(f.engine) as db:
            deleted = await BackupService(db).cleanup_expired_backups()
            await db.commit()
        async with AsyncSession(f.engine) as db:
            left = (
                (
                    await db.execute(
                        select(Backup.id).where(Backup.organization_id == f.organization_id)
                    )
                )
                .scalars()
                .all()
            )
        return deleted, set(left)

    deleted, left = asyncio.run(seed_and_sweep())
    # the schedule's newest complete archive stays; an expired manual one, and
    # the last archive of a schedule the operator deleted, still go
    assert left == {ids["newest_complete"]}
    assert deleted >= 4


@contextmanager
def _real_core():
    """The real core collector: another test file may leave the registry without it."""
    from app.services.backup_contributors import CoreBackupContributor, get_registry

    registry = get_registry()
    previous = registry.get("core")
    registry.unregister("core")
    registry.register(CoreBackupContributor())
    try:
        yield
    finally:
        registry.unregister("core")
        if previous is not None:
            registry.register(previous)
        else:
            # the next real BackupService registers the core collector again
            BackupService._contributors_initialized = False


def test_automation_rules_that_cannot_be_read_leave_a_partial_archive(scheduler, monkeypatch):
    """A failed read of the automation rules once stored "no rules" in an archive that
    counted as complete, so it could take the place of the last one that has them."""
    import app.models.automation as automation_models

    f = scheduler
    with _real_core():
        _make_due(f, include_automation=True)
        assert tasks.run_scheduled_backups.run()["triggered"] == 1
        complete = f.root / _archives(f)[0].storage_path
        assert _archives(f)[0].omitted_contributors == []

        monkeypatch.delattr(automation_models, "AutomationRuleRecord")  # the read raises
        _make_due(f, include_automation=True, max_backups=1)
        assert tasks.run_scheduled_backups.run()["triggered"] == 1
    rows = _archives(f)
    assert len(rows) == 2 and complete.is_file()
    assert rows[1].omitted_contributors == ["core"]


def test_expiry_keeps_older_archives_until_the_schedule_has_a_complete_one(scheduler):
    """Archives from before 27.01 cannot be judged: a worker child stored core-only ones
    as complete without a word. None of them expires until its schedule has a complete
    one; each schedule is judged on its own archives."""
    f = scheduler
    now = datetime.now(UTC)
    names = (
        "genuine",
        "core_only",
        "partial",
        "complete",
        "other_old",
        "other_complete",
        "gone_old",
    )
    ids = {name: uuid4() for name in names}
    other, gone = uuid4(), uuid4()

    async def add_and_sweep(*rows):
        async with AsyncSession(f.engine, expire_on_commit=False) as db:
            for name, days, schedule, omitted in rows:
                db.add(
                    Backup(
                        id=ids[name],
                        organization_id=f.organization_id,
                        schedule_id=schedule,
                        name=f"expired {name}",
                        status="completed",
                        storage_type="local",
                        omitted_contributors=omitted,
                        created_at=now - timedelta(days=days),
                        expires_at=now - timedelta(days=1),
                    )
                )
            await db.commit()
        async with AsyncSession(f.engine) as db:
            await BackupService(db).cleanup_expired_backups()
            await db.commit()
        async with AsyncSession(f.engine) as db:
            return set(
                (
                    await db.execute(
                        select(Backup.id).where(Backup.organization_id == f.organization_id)
                    )
                )
                .scalars()
                .all()
            )

    async def add_schedules():
        async with AsyncSession(f.engine) as db:
            for schedule_id, deleted_at in ((other, None), (gone, now)):
                db.add(
                    BackupSchedule(
                        id=schedule_id,
                        organization_id=f.organization_id,
                        name=f"Owned schedule {schedule_id.hex[:6]}",
                        cron_expression="0 4 * * *",
                        timezone="UTC",
                        is_enabled=False,
                        deleted_at=deleted_at,
                    )
                )
            await db.commit()

    asyncio.run(add_schedules())
    left = asyncio.run(
        add_and_sweep(
            ("genuine", 9, f.schedule_id, None),
            ("core_only", 6, f.schedule_id, None),
            ("partial", 3, f.schedule_id, ["voip"]),
            # another schedule that has a complete archive: its older one may go
            ("other_old", 8, other, None),
            ("other_complete", 5, other, []),
            # a schedule the operator deleted: its archives expire as before
            ("gone_old", 7, gone, None),
        )
    )
    assert left == {ids["genuine"], ids["core_only"], ids["other_complete"]}
    # the first complete archive since 27.01 lets the older ones go
    left = asyncio.run(add_and_sweep(("complete", 2, f.schedule_id, [])))
    assert left == {ids["complete"], ids["other_complete"]}


def test_a_restore_is_refused_when_its_undo_snapshot_is_incomplete(scheduler, monkeypatch):
    """The snapshot taken before a restore is its undo. One that lacks the core's
    configuration cannot undo an overwrite of it, so the restore must not run."""
    import app.models.automation as automation_models
    from app.models.core import Site
    from app.modules.backup.models import RestoreJob
    from app.services.backup import BackupRecoveryError

    f = scheduler
    site_id = uuid4()

    async def site_name():
        async with AsyncSession(f.engine) as db:
            return (await db.get(Site, site_id)).name

    async def add_site():
        async with AsyncSession(f.engine) as db:
            db.add(
                Site(
                    id=site_id,
                    organization_id=f.organization_id,
                    name="Owned site as backed up",
                    slug="owned-" + uuid4().hex[:12],
                )
            )
            await db.commit()

    async def rename_site():
        async with AsyncSession(f.engine) as db:
            await db.execute(
                update(Site).where(Site.id == site_id).values(name="Owned site as it is now")
            )
            await db.commit()

    async def restore(backup_id):
        async with AsyncSession(f.engine, expire_on_commit=False) as db:
            return await BackupService(db).restore_from_backup(
                backup_id,
                organization_id=f.organization_id,
                dry_run=False,
                overwrite_existing=True,
            )

    async def cleanup():
        async with AsyncSession(f.engine) as db:
            ids = select(Backup.id).where(Backup.organization_id == f.organization_id)
            await db.execute(delete(RestoreJob).where(RestoreJob.backup_id.in_(ids)))
            await db.execute(delete(Site).where(Site.id == site_id))
            await db.commit()

    try:
        asyncio.run(add_site())
        with _real_core():
            _make_due(f, include_automation=True)
            assert tasks.run_scheduled_backups.run()["triggered"] == 1
            archive = _archives(f)[0]
            assert archive.omitted_contributors == []
            asyncio.run(rename_site())

            monkeypatch.delattr(automation_models, "AutomationRuleRecord")  # the read raises
            with pytest.raises(BackupRecoveryError, match="undo point"):
                asyncio.run(restore(archive.id))
        assert asyncio.run(site_name()) == "Owned site as it is now"  # nothing restored

        async def jobs():
            async with AsyncSession(f.engine) as db:
                return (
                    await db.execute(
                        select(RestoreJob.status, RestoreJob.error_message).where(
                            RestoreJob.backup_id == archive.id
                        )
                    )
                ).all()

        assert [
            (status, "undo point" in (message or "")) for status, message in asyncio.run(jobs())
        ] == [("failed", True)]
        snapshots = [row for row in _archives(f) if row.id != archive.id]
        assert [row.omitted_contributors for row in snapshots] == [["core"]]

        async def description():
            async with AsyncSession(f.engine) as db:
                return (await db.get(Backup, snapshots[0].id)).description

        # It stays in the catalog, and says it is no undo point (gate 01 follow-up:
        # it read "Restore this snapshot to undo that restore").
        stored = asyncio.run(description())
        assert "lacks: core" in stored and "not an undo point" in stored
        assert "to undo that restore" not in stored
    finally:
        asyncio.run(cleanup())


# --- One row per due time (gate 06) ----------------------------------------


async def _occurrence_rows(f):
    async with AsyncSession(f.engine) as db:
        return list(
            (
                await db.execute(
                    select(BackupScheduleOccurrence).where(
                        BackupScheduleOccurrence.schedule_id == f.schedule_id
                    )
                )
            ).scalars()
        )


def _occurrences(f):
    return asyncio.run(_occurrence_rows(f))


async def _due_at(f):
    async with AsyncSession(f.engine) as db:
        return (await db.get(BackupSchedule, f.schedule_id)).next_run_at


async def _set_next_run(f, when):
    async with AsyncSession(f.engine) as db:
        await db.execute(
            update(BackupSchedule)
            .where(BackupSchedule.id == f.schedule_id)
            .values(next_run_at=when)
        )
        await db.commit()


async def _schedule_times(f):
    async with AsyncSession(f.engine) as db:
        schedule = await db.get(BackupSchedule, f.schedule_id)
        return schedule.last_run_at, schedule.next_run_at


async def _seed_occurrence(f, **values):
    due_at = await _due_at(f)
    async with AsyncSession(f.engine) as db:
        db.add(
            BackupScheduleOccurrence(
                schedule_id=f.schedule_id,
                organization_id=f.organization_id,
                scheduled_for=due_at,
                **values,
            )
        )
        await db.commit()


async def _pause_over(f):
    async with AsyncSession(f.engine) as db:
        await db.execute(
            update(BackupScheduleOccurrence)
            .where(BackupScheduleOccurrence.schedule_id == f.schedule_id)
            .values(next_attempt_at=datetime.now(UTC) - timedelta(seconds=1))
        )
        await db.commit()


async def _journal_entry(f, backup_id, *actions):
    """A remote write of ``backup_id`` taken through ``actions`` (append-only history)."""
    async with f.engine.begin() as connection:
        await connection.run_sync(lambda sync: operations.create(sync, checkfirst=True))
    operation = uuid4()
    final = f"sftp://192.0.2.10:22/backups/owned/{backup_id}_scheduled.fsdn"
    intent = RemoteWriteIntent(
        operation,
        backup_id,
        f.organization_id,
        uuid4(),
        None,  # a scheduled write names its schedule, not a user
        f.schedule_id,
        False,
        final,
        final + ".partial-" + operation.hex,
        "a" * 64,
        hashlib.sha256(b"owned synthetic archive").hexdigest(),
        23,
    )
    journal = RemoteWriteJournal(f.engine)
    await journal.reserve(intent)
    for action in actions:
        await journal.advance(intent, action)


def _published(f):
    """Archives published under the local root (temporary files excluded)."""
    if not f.root.exists():
        return []
    return sorted(
        p.name
        for p in f.root.rglob("*")
        if p.is_file() and not p.name.startswith(".freesdn-archive-")
    )


def _temporary(f):
    return sorted(p.name for p in f.root.rglob(".freesdn-archive-*")) if f.root.exists() else []


class _CountingRemote:
    """A remote destination without the write journal (as S3, Google Drive, Dropbox,
    WebDAV and TrueNAS are): counts uploads; its read-back can fail after the upload."""

    def __init__(self, *, readback_fails=False):
        self.sent = []
        self.files = {}
        self.readback_fails = readback_fails

    async def save(self, backup_id, data, filename):
        path = f"owned-remote/{backup_id}_{filename}"
        self.sent.append(path)
        self.files[path] = data
        return path

    async def load(self, path):
        if self.readback_fails:
            raise OSError("Owned confirmation lost after the upload")
        return self.files[path]

    async def delete(self, path):
        self.files.pop(path, None)
        return True

    async def exists(self, path):
        return path in self.files

    async def get_size(self, path):
        return len(self.files.get(path, b""))


def _use_storage(monkeypatch, backend):
    async def resolve(self, *_args):
        return backend, None

    monkeypatch.setattr(BackupService, "_resolve_storage", resolve)


def _storage(f, monkeypatch, kind):
    """How many archives reached the destination: uploads to a remote without the write
    journal, or files published on local storage (as NFS is)."""
    if kind == "remote":
        remote = _CountingRemote()
        _use_storage(monkeypatch, remote)
        return lambda: len(remote.sent)
    return lambda: len(_published(f))


def _run_as(label):
    token = WORKER.set(label)
    try:
        return tasks.run_scheduled_backups.run()
    finally:
        WORKER.reset(token)


async def _lose_claim(f, label):
    """End worker ``label``'s claim connection, as a network or server failure would."""
    claim = f.open[(label, 1)]
    pid = (await claim.execute(text("SELECT pg_backend_pid()"))).scalar_one()
    async with f.engine.connect() as admin:
        await admin.execute(text("SELECT pg_terminate_backend(:pid)"), {"pid": pid})


def test_a_worker_that_stops_after_storing_its_archive_is_finished_not_repeated(
    scheduler, monkeypatch
):
    """The archive is committed, then the worker stops before the schedule moves on."""
    f = scheduler
    settle = occurrences.settle_attempt
    stopped = []

    async def stop_once(session, occurrence_id, backup_id, **kwargs):
        if kwargs.get("stored") and not stopped:
            stopped.append(backup_id)
            raise RuntimeError("Owned simulated worker stop")
        return await settle(session, occurrence_id, backup_id, **kwargs)

    monkeypatch.setattr(occurrences, "settle_attempt", stop_once)
    first = tasks.run_scheduled_backups.run()
    records, next_run = f.records()
    assert (first["triggered"], first["errors"]) == (0, 1)
    assert [status for status, _ in records] == ["completed"]
    assert next_run < datetime.now(UTC), "the claim rolled back, so the time is still due"
    [row] = _occurrences(f)
    assert (row.state, row.attempts, row.attempt_backup_id) == ("running", 1, stopped[0])

    second = tasks.run_scheduled_backups.run()
    records, next_run = f.records()
    assert (second["triggered"], second["errors"]) == (1, 0)
    assert [status for status, _ in records] == ["completed"], "a second archive was made"
    assert next_run > datetime.now(UTC)
    [row] = _occurrences(f)
    assert (row.state, row.attempts) == ("completed", 1)

    async def last_run_and_completed():
        async with AsyncSession(f.engine) as db:
            schedule = await db.get(BackupSchedule, f.schedule_id)
            completed = (
                await db.execute(
                    select(Backup.completed_at).where(Backup.organization_id == f.organization_id)
                )
            ).scalar_one()
            return schedule.last_run_at, completed

    last_run, completed = asyncio.run(last_run_and_completed())
    assert last_run == completed, "the resumed finish records when the backup ran"


@pytest.mark.parametrize("storage", ["remote", "local"])
def test_a_worker_that_lost_its_lock_sends_nothing_once_another_took_over(
    scheduler, monkeypatch, storage
):
    """A's claim connection ends before its archive leaves; B takes the occurrence over and
    pauses it; A's fence then refuses, so nothing reaches the destination. The retry sends
    once."""
    f = scheduler
    sent = _storage(f, monkeypatch, storage)
    mark = occurrences.mark_transfer
    seen = {}

    async def takeover_first(session, occurrence_id, backup_id, now):
        if "B" not in seen:
            await _lose_claim(f, "A")
            seen["B"] = await asyncio.to_thread(_run_as, "B")
        return await mark(session, occurrence_id, backup_id, now)

    monkeypatch.setattr(occurrences, "mark_transfer", takeover_first)
    first = _run_as("A")
    assert sent() == 0, "the stale worker sent its archive after the takeover"
    assert _temporary(f) == []
    assert (seen["B"]["triggered"], seen["B"]["errors"], seen["B"]["skipped"]) == (0, 0, 1)
    assert first["errors"] == 1
    [row] = _occurrences(f)
    assert (row.state, row.attempts, row.transfer_started_at) == ("retry", 1, None)
    _, next_run = f.records()
    assert next_run < datetime.now(UTC), "still due"

    asyncio.run(_pause_over(f))
    assert tasks.run_scheduled_backups.run()["triggered"] == 1
    assert sent() == 1
    [row] = _occurrences(f)
    assert (row.state, row.attempts) == ("completed", 2)


@pytest.mark.parametrize("storage", ["remote", "local"])
def test_an_upload_that_started_before_a_takeover_is_held_and_never_repeated(
    scheduler, monkeypatch, storage
):
    """A marks its transfer, then loses its claim; B finds the mark, holds the occurrence and
    moves the schedule on; A's archive is then stored. One transfer in all; A records when
    it ran without moving B's next time, and prunes nothing with settings it read before
    (it may choose what is over the limit before its claim commits; it deletes nothing
    once that commit fails)."""
    f = scheduler
    sent = _storage(f, monkeypatch, storage)
    mark = occurrences.mark_transfer
    delete = BackupService.delete_backup
    pruned_by = []
    seen = {}
    older = uuid4()

    async def an_older_archive():
        async with AsyncSession(f.engine) as db:
            db.add(
                Backup(
                    id=older,
                    name="Owned older archive",
                    status="completed",
                    organization_id=f.organization_id,
                    schedule_id=f.schedule_id,
                    omitted_contributors=[],
                    created_at=datetime.now(UTC) - timedelta(days=1),
                    completed_at=datetime.now(UTC) - timedelta(days=1),
                )
            )
            await db.commit()

    # Over the limit once A's archive is stored: a worker that pruned would delete it.
    asyncio.run(an_older_archive())
    _make_due(f, max_backups=1)

    async def counted(self, backup_id, *args, **kwargs):
        pruned_by.append(WORKER.get())
        return await delete(self, backup_id, *args, **kwargs)

    async def mark_then_takeover(session, occurrence_id, backup_id, now):
        await mark(session, occurrence_id, backup_id, now)
        await _lose_claim(f, "A")
        seen["B"] = await asyncio.to_thread(_run_as, "B")
        seen["after B"] = await _schedule_times(f)

    monkeypatch.setattr(BackupService, "delete_backup", counted)
    monkeypatch.setattr(occurrences, "mark_transfer", mark_then_takeover)
    started = datetime.now(UTC)
    _run_as("A")
    assert (seen["B"]["triggered"], seen["B"]["errors"]) == (0, 1), "B held it and moved on"
    assert sent() == 1
    records, _ = f.records()
    assert [status for status, _ in records] == ["completed", "completed"]
    assert older in [row.id for row in _archives(f)], "the older archive was pruned"
    [row] = _occurrences(f)
    assert row.state == "completed", "A's stored archive finishes the held occurrence"
    last_run, next_run = asyncio.run(_schedule_times(f))
    assert next_run == seen["after B"][1] and next_run > datetime.now(UTC)
    assert last_run is not None and last_run >= started, "A's run was not recorded"
    assert "A" not in pruned_by, "the worker that lost its claim pruned"
    assert tasks.run_scheduled_backups.run()["triggered"] == 0
    assert sent() == 1


def test_an_upload_without_the_journal_is_held_when_its_confirmation_is_lost(
    scheduler, monkeypatch
):
    f = scheduler
    remote = _CountingRemote(readback_fails=True)
    _use_storage(monkeypatch, remote)
    result = tasks.run_scheduled_backups.run()
    assert (result["triggered"], result["errors"]) == (0, 1)
    assert len(remote.sent) == 1
    _, next_run = f.records()
    assert next_run > datetime.now(UTC), "the schedule moves on to its next time"
    [row] = _occurrences(f)
    assert row.state == "needs_inspection" and row.transfer_started_at is not None
    again = tasks.run_scheduled_backups.run()
    assert (again["triggered"], again["errors"]) == (0, 0)
    assert len(remote.sent) == 1, "the upload was sent again"


def test_a_local_publication_that_cannot_be_confirmed_is_held(scheduler, monkeypatch):
    """The archive file is in place, then its directory sync fails: held, never written
    again (on NFS a retry would leave a second copy on the share)."""
    f = scheduler
    save = BackupFiles.save

    def published_unconfirmed(self, path, data, before_publish=None):
        save(self, path, data, before_publish)
        raise BackupPublicationError(path)

    monkeypatch.setattr(BackupFiles, "save", published_unconfirmed)
    result = tasks.run_scheduled_backups.run()
    assert (result["triggered"], result["errors"]) == (0, 1)
    assert len(_published(f)) == 1
    _, next_run = f.records()
    assert next_run > datetime.now(UTC), "the schedule moves on to its next time"
    [row] = _occurrences(f)
    assert row.state == "needs_inspection" and row.transfer_started_at is not None
    monkeypatch.setattr(BackupFiles, "save", save)
    again = tasks.run_scheduled_backups.run()
    assert (again["triggered"], again["errors"]) == (0, 0)
    assert len(_published(f)) == 1, "the archive was written again"


def test_a_local_write_that_fails_before_publication_is_retried(scheduler, monkeypatch):
    """Nothing is visible at the destination until the file is published, so a failure
    before that (a full disk) is retried, not held."""
    f = scheduler

    def full(self, path, data, before_publish=None):
        raise OSError("Owned disk full")

    monkeypatch.setattr(BackupFiles, "save", full)
    assert tasks.run_scheduled_backups.run()["errors"] == 1
    [row] = _occurrences(f)
    assert (row.state, row.transfer_started_at) == ("retry", None)
    assert _published(f) == []


def test_the_publication_hook_runs_once_right_before_the_file_appears(tmp_path):
    files = BackupFiles(tmp_path, 1 << 20)
    seen = []

    def present():
        return sorted(p.name for p in tmp_path.rglob("*") if p.is_file())

    files.save("owned/one.fsdn", b"owned archive", lambda: seen.append(present()))
    [before] = seen
    assert len(before) == 1 and before[0].startswith(".freesdn-archive-")
    assert present() == ["one.fsdn"]

    def refuse():
        raise RuntimeError("Owned refusal")

    with pytest.raises(RuntimeError):
        files.save("owned/two.fsdn", b"owned archive", refuse)
    assert present() == ["one.fsdn"], "a refused publication left a file behind"


def test_nfs_storage_is_local_storage_and_takes_its_fence(tmp_path):
    from app.services.backup import get_storage_backend

    assert type(get_storage_backend("nfs", {"path": str(tmp_path)})) is LocalStorageBackend


class _JournaledRemote(_RemoteFileStorageBackend):
    """Stands in for SFTP and FTP (the journaled path), without a server."""

    def __init__(self, steps):
        self.steps = steps
        self.files = {}

    def _run(self, *_args):
        raise AssertionError("no server in this test")

    def prepare_save(self, backup_id, data, filename):
        return SimpleNamespace(
            operation_id=uuid4(),
            location=f"sftp://owned.invalid:22/{backup_id}_{filename}",
            payload_size=len(data),
        )

    async def save_prepared(self, plan, data):
        self.steps.append("send")
        self.files[plan.location] = data
        return plan.location

    async def load(self, path):
        return self.files[path]


class _Writer:
    def __init__(self, steps, refuse):
        self.steps = steps
        self.refuse = refuse
        self.intent = SimpleNamespace(operation_id=uuid4())

    async def check_destination(self):
        self.steps.append("check")
        if self.refuse == "check":
            raise StorageConfigurationError("Owned destination changed")

    async def dispatch(self):
        self.steps.append("dispatch")
        if self.refuse == "dispatch":
            raise StorageConfigurationError("Owned destination changed")

    async def acknowledge(self):
        self.steps.append("acknowledge")

    async def cancel_before_dispatch(self):
        self.steps.append("cancel")


@pytest.mark.parametrize(
    "refuse,expected",
    [
        (None, ["reserve", "check", "fence", "dispatch", "send", "acknowledge"]),
        ("check", ["reserve", "check", "cancel"]),
        ("fence", ["reserve", "check", "fence", "cancel"]),
        ("dispatch", ["reserve", "check", "fence", "dispatch", "cancel"]),
    ],
)
def test_a_journaled_upload_is_fenced_before_dispatch(scheduler, monkeypatch, refuse, expected):
    """The destination is checked before the fence (a refused destination is not held);
    anything refused before dispatch returns closes the reservation and forgets the
    archive's possible location."""
    from app.services.remote_write_coordination import RemoteBackupWrite

    f = scheduler
    steps = []
    _use_storage(monkeypatch, _JournaledRemote(steps))

    async def reserve(*_args, **_kwargs):
        steps.append("reserve")
        return _Writer(steps, refuse)

    monkeypatch.setattr(RemoteBackupWrite, "reserve", staticmethod(reserve))

    async def fence():
        steps.append("fence")
        if refuse == "fence":
            raise occurrences.AttemptSuperseded("owned takeover")

    async def exercise():
        async with AsyncSession(f.engine, expire_on_commit=False) as db:
            with contextlib.suppress(occurrences.AttemptSuperseded, StorageConfigurationError):
                await BackupService(db).create_backup(
                    name="Owned journaled upload",
                    organization_id=f.organization_id,
                    schedule_id=f.schedule_id,
                    include_devices=False,
                    include_vlans=False,
                    include_ssids=False,
                    include_users=False,
                    include_automation=False,
                    before_transfer=fence,
                )
            row = (
                await db.execute(select(Backup).where(Backup.organization_id == f.organization_id))
            ).scalar_one()
            return row.status, row.remote_write_recovery_required, row.storage_path

    status, recovery_required, location = asyncio.run(exercise())
    if refuse is None:
        assert steps[: len(expected)] == expected and "cancel" not in steps
        assert (status, recovery_required) == ("completed", False)
    else:
        assert steps == expected, "nothing may be sent once refused"
        assert (status, recovery_required, location) == ("failed", False, None)


@pytest.mark.parametrize("actions", [("dispatch",), ("dispatch", "acknowledge")])
def test_an_upload_whose_outcome_is_unknown_is_never_sent_again(scheduler, monkeypatch, actions):
    """The worker stopped after the transfer started; only the write journal knows."""
    f = scheduler
    attempt = uuid4()
    asyncio.run(_seed_occurrence(f, state="running", attempts=1, attempt_backup_id=attempt))
    asyncio.run(_journal_entry(f, attempt, *actions))
    calls = []
    create_backup = BackupService.create_backup

    async def must_not_run(self, **kwargs):
        calls.append(kwargs)
        raise AssertionError("a new archive was attempted")

    monkeypatch.setattr(BackupService, "create_backup", must_not_run)
    result = tasks.run_scheduled_backups.run()
    records, next_run = f.records()
    assert calls == [] and records == []
    assert (result["triggered"], result["errors"]) == (0, 1)
    assert next_run > datetime.now(UTC), "the schedule moves on to its next time"
    [row] = _occurrences(f)
    assert (row.state, row.attempts) == ("needs_inspection", 1)

    # A later tick for the next due time is a new occurrence; this one stays held.
    asyncio.run(_make_owned_schedule_due(f))
    monkeypatch.setattr(BackupService, "create_backup", create_backup)
    assert tasks.run_scheduled_backups.run()["triggered"] == 1
    states = sorted(row.state for row in _occurrences(f))
    assert states == ["completed", "needs_inspection"]


def test_a_failed_attempt_whose_upload_started_is_not_retried(scheduler, monkeypatch):
    f = scheduler
    calls = []

    async def upload_then_fail(self, **kwargs):
        calls.append(kwargs["backup_id"])
        await kwargs["before_transfer"]()
        raise BackupRecoveryError("Owned remote publication could not be confirmed")

    monkeypatch.setattr(BackupService, "create_backup", upload_then_fail)
    result = tasks.run_scheduled_backups.run()
    _, next_run = f.records()
    assert (result["triggered"], result["errors"]) == (0, 1)
    assert next_run > datetime.now(UTC)
    [row] = _occurrences(f)
    assert (row.state, row.attempts, row.attempt_backup_id) == ("needs_inspection", 1, calls[0])
    second = tasks.run_scheduled_backups.run()
    assert (second["triggered"], second["errors"]) == (0, 0)
    assert len(calls) == 1, "a second upload was attempted"


@pytest.mark.parametrize(
    "actions,marked,state",
    [
        ((), False, "retry"),
        (("cancel_before_dispatch",), False, "retry"),
        # The fence marked it, then the reservation was closed from "reserved": the
        # journal's compare-and-set proves nothing was dispatched.
        (("cancel_before_dispatch",), True, "retry"),
        # Marked and still reserved: the worker stopped between the two; held.
        ((), True, "needs_inspection"),
    ],
)
def test_a_reservation_that_was_never_sent_is_retried(scheduler, actions, marked, state):
    """Reserved (or cancelled) and never dispatched: nothing reached the destination, so it
    runs again, after the pause any failed attempt gets (a worker that keeps stopping is
    not rerun every minute)."""
    f = scheduler
    attempt = uuid4()
    asyncio.run(
        _seed_occurrence(
            f,
            state="running",
            attempts=1,
            attempt_backup_id=attempt,
            transfer_started_at=datetime.now(UTC) if marked else None,
        )
    )
    asyncio.run(_journal_entry(f, attempt, *actions))
    result = tasks.run_scheduled_backups.run()
    [row] = _occurrences(f)
    assert (row.state, row.attempts) == (state, 1)
    if state == "needs_inspection":
        assert (result["triggered"], result["errors"]) == (0, 1)
        return
    assert (result["triggered"], result["errors"]) == (0, 0)
    assert row.last_error == "the worker stopped during the attempt"
    asyncio.run(_pause_over(f))
    result = tasks.run_scheduled_backups.run()
    records, next_run = f.records()
    assert (result["triggered"], result["errors"]) == (1, 0)
    assert [status for status, _ in records] == ["completed"]
    [row] = _occurrences(f)
    assert (row.state, row.attempts) == ("completed", 2)
    assert row.attempt_backup_id != attempt


@pytest.mark.parametrize(
    ("stored", "returned", "state"),
    [
        # Its upload was refused before dispatch after all: nothing was sent, but the
        # schedule already moved on, so a retry would be one nobody runs.
        (False, None, "needs_inspection"),
        # Its archive was stored after all: that finishes the occurrence.
        (True, "completed", "completed"),
    ],
)
def test_a_held_occurrence_is_not_reopened_by_its_stalled_worker(
    scheduler, stored, returned, state
):
    """Gate 06 follow-up: a worker took a stalled attempt over, held the occurrence (its
    transfer had started, the journal still reserved) and moved the schedule on. The
    stalled worker then cancelled its reservation and settled the attempt: "cancelled"
    proves nothing was sent, so the occurrence became a retry at a due time the schedule
    had left, and the hold an operator was meant to see was gone."""
    f = scheduler
    attempt = uuid4()
    asyncio.run(
        _seed_occurrence(
            f,
            state="needs_inspection",
            attempts=1,
            attempt_backup_id=attempt,
            transfer_started_at=datetime.now(UTC),
        )
    )
    asyncio.run(_journal_entry(f, attempt, "cancel_before_dispatch"))
    [held] = _occurrences(f)

    async def settle():
        async with AsyncSession(f.engine) as db:
            now = datetime.now(UTC)
            return await occurrences.settle_attempt(
                db,
                held.id,
                attempt,
                now=now,
                next_due=now + timedelta(hours=1),
                reason="the attempt failed (StorageConfigurationError)",
                stored=stored,
            )

    assert asyncio.run(settle()) == returned
    [row] = _occurrences(f)
    assert (row.state, row.attempts, row.attempt_backup_id) == (state, 1, attempt)
    assert row.next_attempt_at is None
    assert row.last_error == held.last_error


def test_an_attempt_that_left_an_archive_is_finished_not_replaced(scheduler):
    """An occurrence marked for a retry whose previous attempt's archive was stored after
    all (an order the fence prevents; the check is a second line): the retry does not
    start, and the next tick finishes it without another archive."""
    f = scheduler
    due = asyncio.run(_due_at(f))
    assert tasks.run_scheduled_backups.run()["triggered"] == 1

    async def reopen():
        async with AsyncSession(f.engine) as db:
            await db.execute(
                update(BackupScheduleOccurrence)
                .where(BackupScheduleOccurrence.schedule_id == f.schedule_id)
                .values(state="retry", next_attempt_at=datetime.now(UTC) - timedelta(seconds=1))
            )
            await db.commit()
        await _set_next_run(f, due)

    asyncio.run(reopen())
    first = tasks.run_scheduled_backups.run()
    assert (first["triggered"], first["errors"], first["skipped"]) == (0, 0, 1)
    [row] = _occurrences(f)
    assert (row.state, row.attempts) == ("completed", 1)
    assert tasks.run_scheduled_backups.run()["triggered"] == 1
    records, next_run = f.records()
    assert [status for status, _ in records] == ["completed"], "a second archive was made"
    assert next_run > datetime.now(UTC)


def test_a_worker_that_stalled_on_an_old_due_time_finds_it_taken(scheduler, monkeypatch):
    """A claims a time due 40 days ago and loses its claim before recording the
    occurrence; B runs that time; C runs a later one and cleans up. A must not find the
    old time free: the occurrence finished just now is kept, and the schedule is no
    longer due then."""
    f = scheduler
    old_due = datetime.now(UTC) - timedelta(days=40)
    asyncio.run(_set_next_run(f, old_due))
    start = occurrences.start_attempt
    seen = {}

    async def stall_first(session, schedule, due_at, occurrence, backup_id):
        if WORKER.get() == "A" and "B" not in seen:
            await _lose_claim(f, "A")
            seen["B"] = await asyncio.to_thread(_run_as, "B")
            await _set_next_run(f, datetime.now(UTC) - timedelta(minutes=1))
            seen["C"] = await asyncio.to_thread(_run_as, "C")
        return await start(session, schedule, due_at, occurrence, backup_id)

    monkeypatch.setattr(occurrences, "start_attempt", stall_first)
    first = _run_as("A")
    assert (seen["B"]["triggered"], seen["C"]["triggered"]) == (1, 1)
    assert first["triggered"] == 0
    records, _ = f.records()
    assert [status for status, _ in records] == ["completed", "completed"]
    assert len(_published(f)) == 2, "the stalled worker made another archive"
    rows = _occurrences(f)
    assert sorted(row.state for row in rows) == ["completed", "completed"]
    assert sum(1 for row in rows if row.scheduled_for == old_due) == 1


def test_an_occurrence_is_created_only_for_the_time_its_schedule_is_due(scheduler):
    f = scheduler

    async def exercise():
        # The schedule comes from the claim's session, as in the scheduler: the ledger's
        # rollbacks do not expire it.
        async with (
            AsyncSession(f.engine, expire_on_commit=False) as claim,
            AsyncSession(f.engine, expire_on_commit=False) as db,
        ):
            schedule = await claim.get(BackupSchedule, f.schedule_id)
            due = schedule.next_run_at
            with pytest.raises(occurrences.AttemptSuperseded):
                await occurrences.start_attempt(
                    db, schedule, due - timedelta(days=1), None, uuid4()
                )
            await occurrences.start_attempt(db, schedule, due, None, uuid4())
            # Inserted meanwhile by another worker: refused, not an error.
            with pytest.raises(occurrences.AttemptSuperseded):
                await occurrences.start_attempt(db, schedule, due, None, uuid4())

    asyncio.run(exercise())
    [row] = _occurrences(f)
    assert (row.state, row.attempts) == ("running", 1)


@pytest.mark.parametrize("meanwhile", ["another attempt ran", "a newer pause"])
def test_a_worker_that_stalled_on_a_retry_does_not_start_it_again(scheduler, meanwhile):
    """Gate 06 follow-up: a worker read an eligible retry (one attempt, its pause over),
    then stalled; meanwhile another attempt ran and failed, and set a newer pause. The
    lock re-read only the state (still retry), so the stalled worker started an attempt
    before that pause ended."""
    f = scheduler
    asyncio.run(
        _seed_occurrence(
            f,
            state=OccurrenceState.RETRY,
            attempts=1,
            next_attempt_at=datetime.now(UTC) - timedelta(minutes=1),
        )
    )

    async def exercise():
        async with (
            AsyncSession(f.engine, expire_on_commit=False) as claim,
            AsyncSession(f.engine, expire_on_commit=False) as db,
        ):
            schedule = await claim.get(BackupSchedule, f.schedule_id)
            due = schedule.next_run_at
            read = await occurrences.occurrence_for(db, schedule, due)
            assert (read.state, read.attempts) == (OccurrenceState.RETRY, 1)
            async with AsyncSession(f.engine) as other:
                await other.execute(
                    update(BackupScheduleOccurrence)
                    .where(BackupScheduleOccurrence.id == read.id)
                    .values(
                        attempts=2 if meanwhile == "another attempt ran" else 1,
                        next_attempt_at=datetime.now(UTC) + timedelta(minutes=5),
                    )
                )
                await other.commit()
            with pytest.raises(occurrences.AttemptSuperseded):
                await occurrences.start_attempt(db, schedule, due, read, uuid4())

    asyncio.run(exercise())
    [row] = _occurrences(f)
    assert row.state == OccurrenceState.RETRY and row.attempt_backup_id is None


def test_finished_occurrences_are_forgotten_by_when_they_finished(scheduler):
    f = scheduler
    now = datetime.now(UTC)
    rows = {
        # name: (days since it finished, state, kept)
        "finished yesterday": (1, "completed", True),
        "finished 31 days ago": (31, "completed", False),
        "given up 31 days ago": (31, "failed", False),
        "held 31 days": (31, "needs_inspection", True),
    }

    async def exercise():
        ids = {}
        async with AsyncSession(f.engine) as db:
            for name, (days, state, _) in rows.items():
                row = BackupScheduleOccurrence(
                    schedule_id=f.schedule_id,
                    organization_id=f.organization_id,
                    # Every one due 40 days ago: the due time must not decide.
                    scheduled_for=now - timedelta(days=40, minutes=len(ids)),
                    state=state,
                    attempts=1,
                    updated_at=now - timedelta(days=days),
                )
                db.add(row)
                await db.flush()
                ids[name] = row.id
            await db.commit()
            await occurrences.forget_finished(db, f.schedule_id, now, keep=uuid4())
        return ids

    ids = asyncio.run(exercise())
    left = {row.id for row in _occurrences(f)}
    assert {name for name, row_id in ids.items() if row_id in left} == {
        name for name, (_, _, kept) in rows.items() if kept
    }


def test_an_overdue_occurrence_is_kept_until_its_schedule_moves_on(scheduler, monkeypatch):
    """Due 40 days ago: the worker stops after the archive and before the schedule moves
    on. Nothing is cleaned up meanwhile, so the next tick finishes it without a second
    archive; then only occurrences that finished over 30 days ago are removed."""
    f = scheduler
    now = datetime.now(UTC)

    async def overdue():
        await _set_next_run(f, now - timedelta(days=40))
        async with AsyncSession(f.engine) as db:
            for days, state in ((50, "completed"), (45, "needs_inspection")):
                db.add(
                    BackupScheduleOccurrence(
                        schedule_id=f.schedule_id,
                        organization_id=f.organization_id,
                        scheduled_for=now - timedelta(days=days),
                        state=state,
                        attempts=1,
                        updated_at=now - timedelta(days=days),
                    )
                )
            await db.commit()

    asyncio.run(overdue())
    next_run = BackupService._calculate_next_run
    calls = []

    def stop_second(self, *args):
        # The first call is the next due time a retry must not reach; the second moves
        # the schedule on.
        calls.append(args)
        if len(calls) == 2:
            raise RuntimeError("Owned simulated stop before the schedule moved on")
        return next_run(self, *args)

    monkeypatch.setattr(BackupService, "_calculate_next_run", stop_second)
    assert tasks.run_scheduled_backups.run()["errors"] == 1
    states = sorted(row.state for row in _occurrences(f))
    assert states == ["completed", "completed", "needs_inspection"], "nothing forgotten yet"

    assert tasks.run_scheduled_backups.run()["triggered"] == 1
    records, next_run_at = f.records()
    assert [status for status, _ in records] == ["completed"], "a second archive was made"
    assert next_run_at > datetime.now(UTC)
    kept = sorted((row.state, (now - row.scheduled_for).days) for row in _occurrences(f))
    assert kept == [("completed", 40), ("needs_inspection", 45)]


def test_a_failed_attempt_waits_before_the_next(scheduler, monkeypatch):
    f = scheduler

    async def fail(*_args, **_kwargs):
        raise OSError("Owned simulated storage failure")

    monkeypatch.setattr(LocalStorageBackend, "save", fail)
    before = datetime.now(UTC)
    assert tasks.run_scheduled_backups.run()["errors"] == 1
    [row] = _occurrences(f)
    assert (row.state, row.attempts) == ("retry", 1)
    assert before + timedelta(seconds=50) < row.next_attempt_at < before + timedelta(seconds=90)
    assert row.last_error == "the attempt failed (OSError)"

    # Inside the pause: nothing is attempted, and the time stays due.
    result = tasks.run_scheduled_backups.run()
    records, next_run = f.records()
    assert (result["triggered"], result["errors"]) == (0, 0)
    assert len(records) == 1 and next_run < datetime.now(UTC)
    assert _occurrences(f)[0].attempts == 1

    asyncio.run(_pause_over(f))
    before = datetime.now(UTC)
    assert tasks.run_scheduled_backups.run()["errors"] == 1
    [row] = _occurrences(f)
    assert (row.state, row.attempts) == ("retry", 2)
    assert before + timedelta(seconds=110) < row.next_attempt_at < before + timedelta(seconds=150)


def test_the_last_attempt_gives_the_occurrence_up_and_moves_on(scheduler, monkeypatch):
    f = scheduler
    asyncio.run(
        _seed_occurrence(
            f,
            state="retry",
            attempts=occurrences.MAX_ATTEMPTS - 1,
            next_attempt_at=datetime.now(UTC) - timedelta(seconds=1),
        )
    )

    async def fail(*_args, **_kwargs):
        raise OSError("Owned simulated storage failure")

    monkeypatch.setattr(LocalStorageBackend, "save", fail)
    assert tasks.run_scheduled_backups.run()["errors"] == 1
    _, next_run = f.records()
    assert next_run > datetime.now(UTC)
    [row] = _occurrences(f)
    assert (row.state, row.attempts) == ("failed", occurrences.MAX_ATTEMPTS)
    assert row.next_attempt_at is None


@pytest.mark.parametrize(
    "attempts,minutes", [(1, 1), (2, 2), (3, 4), (4, 8), (5, 16), (6, 32), (7, 60), (12, 60)]
)
def test_the_pause_doubles_up_to_an_hour(attempts, minutes):
    assert occurrences.pause_after(attempts) == timedelta(minutes=minutes)


def test_a_pause_that_reaches_the_next_due_time_gives_up():
    now = datetime.now(UTC)
    retry = OccurrenceState.RETRY
    assert occurrences.next_state(retry, 3, now=now, next_due=now + timedelta(minutes=3)) == (
        "failed",
        None,
    )
    assert occurrences.next_state(retry, 3, now=now, next_due=now + timedelta(minutes=5)) == (
        "retry",
        now + timedelta(minutes=4),
    )
    held = OccurrenceState.NEEDS_INSPECTION
    assert occurrences.next_state(held, 9, now=now, next_due=now) == ("needs_inspection", None)
