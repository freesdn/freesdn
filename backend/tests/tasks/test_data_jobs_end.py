# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An export or import job always ends (E536).

One the queue did not take stayed "pending", and so did one whose worker was killed: a run
saved nothing before its end, so nothing told the two from a job still waiting. The first
fails at once now; the second is closed by the hourly cleanup, once no worker can hold it.
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException, UploadFile
from sqlalchemy import event, select, update

from app.api.v1.endpoints import data
from app.core.dependencies import CurrentUser
from app.models.core import Organization, Site, User
from app.models.import_export import ExportJob, ImportJob, JobStatus
from app.schemas.import_export import ExportRequest
from app.services import import_export
from app.tasks import import_export as tasks
from app.tasks import maintenance


@pytest.fixture
async def w(db_session: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Any:
    org = Organization(name="Data", slug="data-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    name = uuid4().hex[:10]
    admin = User(
        username=name,
        email=f"{name}@example.com",
        organization_id=org.id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    db_session.add(admin)
    await db_session.commit()

    class _Session:
        async def __aenter__(self) -> Any:
            return db_session

        async def __aexit__(self, *_exc: object) -> bool:
            return False

    monkeypatch.setattr(tasks, "AsyncSessionLocal", _Session)
    monkeypatch.setattr(maintenance, "AsyncSessionLocal", _Session)
    monkeypatch.setattr(import_export, "DATA_DIR", tmp_path)
    monkeypatch.setattr(data, "DATA_DIR", tmp_path)
    user = CurrentUser(user=admin, permissions=["*"], accessible_site_ids=set())
    return SimpleNamespace(db=db_session, org=org, user=user, dir=tmp_path)


async def _row(w: Any, model: Any, job_id: Any) -> Any:
    """The job as the database holds it."""
    return (
        await w.db.execute(
            select(model.status, model.error_message, model.completed_at).where(model.id == job_id)
        )
    ).one()


async def _job(w: Any, model: Any, status: str, age: timedelta, **fields: Any) -> Any:
    if model is ImportJob:
        fields = {"source_format": "freesdn", "conflict_resolution": "skip", **fields}
    job = model(organization_id=w.org.id, status=status, **fields)
    w.db.add(job)
    await w.db.flush()
    then = datetime.now(UTC) - age
    await w.db.execute(
        update(model)
        .where(model.id == job.id)
        .values(created_at=then, updated_at=then)
        .execution_options(synchronize_session=False)
    )
    await w.db.commit()
    return job.id


def _run(task: Any, job_id: Any) -> Any:
    """The task's own ``asyncio.run`` on the test's loop: its session is the test's."""
    loop = asyncio.get_running_loop()

    def _on_the_tests_loop(coro: Any) -> Any:
        return asyncio.run_coroutine_threadsafe(coro, loop).result(60)

    result: dict[str, Any] = {}
    real = tasks.asyncio
    tasks.asyncio = SimpleNamespace(run=_on_the_tests_loop)  # type: ignore[assignment]
    thread = threading.Thread(target=lambda: result.update(task.run(str(job_id))))
    thread.start()

    async def _wait() -> dict[str, Any]:
        try:
            while thread.is_alive():
                await asyncio.sleep(0.01)
        finally:
            tasks.asyncio = real
        return result

    return _wait()


@pytest.mark.parametrize("kind", ["export", "import"])
async def test_a_job_the_queue_did_not_take_fails_at_once(
    w: Any, kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E536: the answer was a 503, and the job stayed "pending" in the list for good."""

    def _no_broker(*_args: Any, **_kwargs: Any) -> None:
        raise ConnectionError("broker")

    model = ExportJob if kind == "export" else ImportJob
    monkeypatch.setattr(getattr(tasks, f"run_{kind}_job"), "apply_async", _no_broker)

    with pytest.raises(HTTPException) as failed:
        if kind == "export":
            await data.create_export(ExportRequest(), session=w.db, user=w.user)
        else:
            await data.create_import(
                UploadFile(filename="x.json", file=io.BytesIO(b"{}")),
                source_format="freesdn",
                conflict_resolution="skip",
                session=w.db,
                user=w.user,
            )

    assert failed.value.status_code == 503
    job_id = await w.db.scalar(select(model.id).where(model.organization_id == w.org.id))
    row = await _row(w, model, job_id)
    assert row.status == JobStatus.FAILED
    assert "could not be queued" in row.error_message
    assert f"Nothing was {kind}ed" in row.error_message
    assert row.completed_at is not None


@pytest.mark.parametrize("kind", ["export", "import"])
async def test_a_job_that_a_worker_has_already_is_not_failed(
    w: Any, kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1189: the queue took the job and only its answer was lost. The job was marked as
    failed over the worker that had started it, with "Nothing was imported"."""
    model = ExportJob if kind == "export" else ImportJob

    def _answer_lost(*_args: Any, **_kwargs: Any) -> None:
        raise ConnectionError("broker")

    real = data._close_unqueued

    async def _after_the_worker(session: Any, job: Any, nothing: str) -> Any:
        # Another process: this session's copy of the job still says "pending".
        await session.execute(
            update(model)
            .where(model.id == job.id)
            .values(status=JobStatus.IN_PROGRESS)
            .execution_options(synchronize_session=False)
        )
        return await real(session, job, nothing)

    monkeypatch.setattr(getattr(tasks, f"run_{kind}_job"), "apply_async", _answer_lost)
    monkeypatch.setattr(data, "_close_unqueued", _after_the_worker)

    # What became of the job is looked at first, whatever the answer was.
    with contextlib.suppress(HTTPException):
        if kind == "export":
            answer = await data.create_export(ExportRequest(), session=w.db, user=w.user)
        else:
            answer = await data.create_import(
                UploadFile(filename="x.json", file=io.BytesIO(b"{}")),
                source_format="freesdn",
                conflict_resolution="skip",
                session=w.db,
                user=w.user,
            )

    job_id = await w.db.scalar(select(model.id).where(model.organization_id == w.org.id))
    row = await _row(w, model, job_id)
    assert (row.status, row.error_message, row.completed_at) == (JobStatus.IN_PROGRESS, None, None)
    assert (answer.id, answer.status) == (job_id, JobStatus.IN_PROGRESS)


@pytest.mark.parametrize("kind", ["export", "import"])
async def test_the_answer_does_not_wait_for_a_worker_that_was_faster(
    w: Any, kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1194: a worker holds the row of its job until the job ends. The id of the task was
    written to that row after the queue had the job, so the answer to a large import came
    when the import was over. Now the row holds the id first and is left alone after."""
    model = ExportJob if kind == "export" else ImportJob
    queued: list[Any] = []
    written: list[str] = []

    def _taken_at_once(args: Any = None, kwargs: Any = None, **options: Any) -> Any:
        queued.append(options.get("task_id"))
        return SimpleNamespace(id="given by the queue")

    def _statement(_conn: Any, _cursor: Any, statement: str, *_rest: Any) -> None:
        if queued and statement.startswith("UPDATE") and model.__tablename__ in statement:
            written.append(statement)

    monkeypatch.setattr(getattr(tasks, f"run_{kind}_job"), "apply_async", _taken_at_once)
    connection = (await w.db.connection()).sync_connection
    event.listen(connection, "before_cursor_execute", _statement)
    try:
        if kind == "export":
            answer = await data.create_export(ExportRequest(), session=w.db, user=w.user)
        else:
            answer = await data.create_import(
                UploadFile(filename="x.json", file=io.BytesIO(b"{}")),
                source_format="freesdn",
                conflict_resolution="skip",
                session=w.db,
                user=w.user,
            )
    finally:
        event.remove(connection, "before_cursor_execute", _statement)

    assert written == []
    stored = await w.db.scalar(select(model.celery_task_id).where(model.id == answer.id))
    assert queued == [stored] and answer.celery_task_id == stored


@pytest.mark.parametrize("model", [ExportJob, ImportJob])
async def test_a_job_whose_worker_was_killed_is_closed(w: Any, model: Any) -> None:
    """E536: after the tasks' time limit, saying that nothing of it was saved: an import
    is committed in one piece at its end."""
    killed = await _job(w, model, JobStatus.IN_PROGRESS, timedelta(minutes=30))
    running = await _job(w, model, JobStatus.IN_PROGRESS, timedelta(minutes=5))
    waiting = await _job(w, model, JobStatus.PENDING, timedelta(hours=3))
    lost = await _job(w, model, JobStatus.PENDING, timedelta(days=2))
    done = await _job(w, model, JobStatus.COMPLETED, timedelta(days=2))

    assert await maintenance._fail_abandoned_data_jobs() == 2

    row = await _row(w, model, killed)
    assert row.status == JobStatus.FAILED and row.completed_at is not None
    assert "went away before the end. Nothing was" in row.error_message
    assert "No worker took it" in (await _row(w, model, lost)).error_message
    assert (await _row(w, model, running)).status == JobStatus.IN_PROGRESS
    assert (await _row(w, model, waiting)).status == JobStatus.PENDING
    assert (await _row(w, model, done)).status == JobStatus.COMPLETED


def test_the_hourly_cleanup_closes_them(monkeypatch: pytest.MonkeyPatch) -> None:
    """E536: it is part of the cleanup that runs already."""

    async def _none() -> int:
        return 0

    async def _three() -> int:
        return 3

    monkeypatch.setattr("app.tasks.base.progress_store.get_all_active", lambda _pattern: [])
    monkeypatch.setattr(maintenance, "_fail_abandoned_bulk_operations", _none)
    monkeypatch.setattr(maintenance, "_fail_abandoned_data_jobs", _three, raising=False)

    assert maintenance.cleanup_stale_progress.run()["data_jobs_failed"] == 3


def _import_file(w: Any) -> str:
    path = w.dir / f"{uuid4().hex}.json"
    path.write_text(
        json.dumps(
            {
                "format_version": "2.0",
                "entities": {"sites": [{"id": str(uuid4()), "name": "Imported"}]},
            }
        ),
        encoding="utf-8",
    )
    return str(path)


async def _sites(w: Any) -> list[str]:
    rows = await w.db.execute(select(Site.name).where(Site.organization_id == w.org.id))
    return list(rows.scalars())


async def test_a_running_job_says_so_and_is_held_by_its_worker(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E536: "in progress" is saved when the worker takes the job, so the cleanup can tell
    it from one that waits."""
    job_id = await _job(
        w, ImportJob, JobStatus.PENDING, timedelta(minutes=1), file_path=_import_file(w)
    )
    before: list[str] = []
    real = import_export.DataImportExportService.run_import

    async def _seen(session: Any, wanted: Any) -> Any:
        await session.rollback()  # what was not committed is not seen by the cleanup
        before.append((await _row(w, ImportJob, wanted)).status)
        return await real(session, wanted)

    monkeypatch.setattr(import_export.DataImportExportService, "run_import", _seen)

    result = await _run(tasks.run_import_job, job_id)

    assert before == [JobStatus.IN_PROGRESS]
    assert "error" not in result, result
    assert (await _row(w, ImportJob, job_id)).status == JobStatus.COMPLETED
    assert await _sites(w) == ["Imported"]


async def test_a_message_delivered_after_the_job_was_closed_runs_nothing(w: Any) -> None:
    """E536: the list said "failed, nothing was imported", and hours later the broker's
    redelivery imported it."""
    job_id = await _job(
        w, ImportJob, JobStatus.FAILED, timedelta(hours=2), file_path=_import_file(w)
    )

    result = await _run(tasks.run_import_job, job_id)

    assert result["success"] is False
    assert (await _row(w, ImportJob, job_id)).status == JobStatus.FAILED
    assert await _sites(w) == []
