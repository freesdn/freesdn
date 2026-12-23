# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Data Import/Export Celery Tasks
===============================================

Background tasks for data import/export:
- run_export_job: Execute an export in the background
- run_import_job: Execute an import in the background
- cleanup_old_data_files: Purge old export/import files
"""

import asyncio
import logging
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from sqlalchemy.engine import CursorResult

from app.core.celery_app import celery_app
from app.core.url_secrets import exception_text, reply_text
from app.db.session import CelerySessionLocal as AsyncSessionLocal
from app.tasks.base import FreeSDNTask

logger = logging.getLogger(__name__)


async def _record_job_failure(model_name: str, job_id: str, error: str) -> None:
    """Persist a job's FAILED state in its own transaction.

    ``run_export`` / ``run_import`` set ``status = FAILED`` + ``error_message``
    and then ``flush()`` -- they never commit, because the caller owns the
    transaction. The caller then rolled the whole thing back, which is right
    for the partial import writes and wrong for the verdict: the FAILED status
    went with it and the row stayed at PENDING.

    So a failed export or import sat in the jobs list as "pending" forever,
    with no error to explain it, and the UI polled a status that would never
    change. The operator's only signal was that it never finished.

    Best-effort and guarded on the row still being PENDING/RUNNING, so this
    cannot overwrite a job some other worker has since completed.
    """
    from uuid import UUID as _UUID

    from sqlalchemy import update as _update

    try:
        from app.models.import_export import ExportJob, ImportJob, JobStatus

        model = ExportJob if model_name == "export" else ImportJob
        async with AsyncSessionLocal() as session:
            await session.execute(
                _update(model)
                .where(
                    model.id == _UUID(job_id),
                    # The non-terminal states. There is no RUNNING on this
                    # enum -- it is PENDING / VALIDATING / IN_PROGRESS -- and
                    # naming one that does not exist would raise into the
                    # except below and make this whole fix a no-op.
                    model.status.in_(
                        [
                            JobStatus.PENDING,
                            JobStatus.VALIDATING,
                            JobStatus.IN_PROGRESS,
                        ]
                    ),
                )
                .values(
                    status=JobStatus.FAILED,
                    error_message=reply_text(error or "job failed")[:2000],
                    completed_at=datetime.now(UTC),
                )
            )
            await session.commit()
    except Exception:
        # Never let the bookkeeping write mask the real failure.
        logger.warning("Could not record failure for %s job %s", model_name, job_id, exc_info=True)


#: A worker that takes a job is stopped after this long (both tasks' hard limit).
JOB_TIME_LIMIT = 720


async def _start_job(model_name: str, job_id: str) -> bool:
    """Commit that a worker has taken the job. False when the job ended already.

    The run commits once, at its end, so until then the row read "pending", also after
    its worker was killed: nothing told it from a job still waiting in the queue (E536).
    A message the broker delivers again starts a killed worker's job over (nothing of it
    was saved), unless the sweep has closed it (``maintenance``)."""
    from uuid import UUID as _UUID

    from sqlalchemy import update as _update

    from app.models.import_export import ExportJob, ImportJob, JobStatus

    model: Any = ExportJob if model_name == "export" else ImportJob
    async with AsyncSessionLocal() as session:
        started = await session.execute(
            _update(model)
            .where(
                model.id == _UUID(job_id),
                model.status.in_([JobStatus.PENDING, JobStatus.VALIDATING, JobStatus.IN_PROGRESS]),
            )
            .values(status=JobStatus.IN_PROGRESS, updated_at=datetime.now(UTC))
        )
        await session.commit()
    taken = bool(cast(CursorResult[Any], started).rowcount)
    if not taken:
        logger.warning("The %s job %s ended already; it is not run again", model_name, job_id)
    return taken


@celery_app.task(
    bind=True,
    base=FreeSDNTask,
    name="data.run_export_job",
    soft_time_limit=600,
    time_limit=JOB_TIME_LIMIT,
)
def run_export_job(self, job_id: str) -> dict[str, Any]:
    """
    Execute an export job in the background.
    """

    async def _run() -> dict[str, Any]:
        from uuid import UUID

        from app.services.import_export import DataImportExportService as svc

        async with AsyncSessionLocal() as session:
            try:
                if not await _start_job("export", job_id):
                    return {"success": False, "error": "The job ended already"}
                result = await svc.run_export(session, UUID(job_id))
                await session.commit()
                logger.info("Export job %s completed: %s", job_id, result)
                return result
            except Exception as e:
                await session.rollback()
                # Rolled back the partial work; now record the verdict so the
                # job leaves PENDING instead of hanging there forever.
                await _record_job_failure("export", job_id, exception_text(e))
                logger.error("Export job %s failed: %s", job_id, e)
                return {"success": False, "error": reply_text(e)}

    return asyncio.run(_run())


@celery_app.task(
    bind=True,
    base=FreeSDNTask,
    name="data.run_import_job",
    soft_time_limit=600,
    time_limit=JOB_TIME_LIMIT,
)
def run_import_job(self, job_id: str) -> dict[str, Any]:
    """
    Execute an import job in the background.
    """

    async def _run() -> dict[str, Any]:
        from uuid import UUID

        from app.services.import_export import DataImportExportService as svc

        async with AsyncSessionLocal() as session:
            try:
                if not await _start_job("import", job_id):
                    return {"success": False, "error": "The job ended already"}
                result = await svc.run_import(session, UUID(job_id))
                await session.commit()
                logger.info("Import job %s completed: %s", job_id, result)

                # Update firmware status for any newly imported devices
                if result.get("imported", 0) > 0:
                    try:
                        from app.services.firmware import PersistentFirmwareService

                        await PersistentFirmwareService.check_updates(session)
                        await session.commit()
                    except Exception:
                        logger.debug("Post-import firmware check failed", exc_info=True)

                return result
            except Exception as e:
                await session.rollback()
                # Rolled back the partial work; now record the verdict so the
                # job leaves PENDING instead of hanging there forever.
                await _record_job_failure("import", job_id, exception_text(e))
                logger.error("Import job %s failed: %s", job_id, e)
                return {"success": False, "error": reply_text(e)}

    return asyncio.run(_run())


@celery_app.task(
    bind=True,
    base=FreeSDNTask,
    name="data.cleanup_old_data_files",
    soft_time_limit=120,
    time_limit=180,
)
def cleanup_old_data_files(self) -> dict[str, Any]:
    """
    Clean up old export/import files. Runs daily.
    Removes files older than 7 days.
    """
    from app.services.import_export import DATA_DIR

    cutoff = datetime.now(UTC) - timedelta(days=7)
    deleted = 0
    errors = 0

    try:
        for filepath in DATA_DIR.rglob("*"):
            if filepath.is_file():
                try:
                    mtime = datetime.fromtimestamp(filepath.stat().st_mtime, tz=UTC)
                    if mtime < cutoff:
                        filepath.unlink()
                        deleted += 1
                except OSError as e:
                    logger.warning("Failed to clean up %s: %s", filepath, e)
                    errors += 1
    except Exception as e:
        logger.error("Data file cleanup failed: %s", e)

    if deleted:
        logger.info("Cleaned up %d old data files", deleted)

    return {"deleted": deleted, "errors": errors}
