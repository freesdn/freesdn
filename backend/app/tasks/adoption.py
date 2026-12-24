# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Device Adoption Tasks
====================================

Celery tasks for executing the ZTP adoption pipeline.
"""

import asyncio
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, or_, select

from app.core.celery_app import celery_app
from app.core.url_secrets import exception_text, reply_text
from app.db.session import CelerySessionLocal as AsyncSessionLocal
from app.models.ztp import AdoptionJob, AdoptionJobStatus
from app.services.ztp import MAX_RETRY_COUNT, AdoptionOrchestrator, mark_adoption_failed

logger = logging.getLogger(__name__)

_TIME_LIMIT = 360
#: No run can still work on a job untouched for this long: it waits for its device, or
#: its worker went away.
_IDLE_AFTER = timedelta(seconds=_TIME_LIMIT + 60)


@celery_app.task(
    bind=True, max_retries=2, name="adoption.execute", soft_time_limit=300, time_limit=_TIME_LIMIT
)
def execute_adoption(self, job_id: str) -> dict[str, Any]:
    """Run AdoptionOrchestrator for a specific adoption job."""
    try:
        return asyncio.run(_execute_adoption(job_id))
    except Exception as e:
        logger.exception("Adoption task failed for job %s", job_id)
        raise self.retry(exc=e, countdown=60)


async def _record_terminal_failure(job_id: str, error: str) -> None:
    """Persist a job's FAILED state, and its device's, in its own transaction.

    ``AdoptionOrchestrator`` commits its own verdict once it has claimed the job. This is
    for a run that ended before it could: rolled back, the row stayed PENDING.

    That mattered because PENDING is a work queue. ``sync_controller`` selects
    every AdoptionJob in PENDING for its controller and dispatches
    ``execute_adoption`` for each, on every sync. So a job that failed was
    re-run in full -- validate, provision, configure, the whole pipeline,
    against real hardware -- on every single sync cycle, forever.

    And it bypassed the designed backstop entirely: ``retry_failed_adoptions``
    only looks at FAILED jobs and honours MAX_RETRY_COUNT. A job that never
    reaches FAILED is never counted, so the cap it enforces never applied.

    The UPDATE is guarded on ``status == PENDING`` so this cannot clobber a job
    another worker has since claimed, and cannot re-fail one that the "job is
    not in pending state" branch already declined to touch.
    """
    from uuid import UUID as _UUID

    from sqlalchemy import update as _update

    try:
        async with AsyncSessionLocal() as session:
            failed = await session.execute(
                _update(AdoptionJob)
                .where(
                    AdoptionJob.id == _UUID(job_id),
                    AdoptionJob.status == AdoptionJobStatus.PENDING,
                )
                .values(
                    status=AdoptionJobStatus.FAILED,
                    error_message=(error or "Adoption failed")[:2000],
                    completed_at=datetime.now(UTC),
                )
                .returning(AdoptionJob.id)
            )
            if failed.scalar_one_or_none() is not None:
                job = await session.get(AdoptionJob, _UUID(job_id), populate_existing=True)
                if job is not None and job.device is not None:
                    why = reply_text(error or "Adoption failed")[:2000]
                    await mark_adoption_failed(session, job.device, job, why)
            await session.commit()
    except Exception:
        # Best-effort: never let the bookkeeping write mask the real failure.
        logger.warning(
            "Could not record terminal failure for adoption job %s", job_id, exc_info=True
        )


async def _execute_adoption(job_id: str) -> dict[str, Any]:
    """Execute the adoption pipeline."""
    from uuid import UUID as _UUID

    async with AsyncSessionLocal() as session:
        try:
            orchestrator = AdoptionOrchestrator()
            result = await orchestrator.execute(_UUID(job_id), session)
            if result.get("success") or result.get("waiting"):
                await session.commit()
                return result
            await session.rollback()
        except Exception as exc:
            await session.rollback()
            await _record_terminal_failure(job_id, exception_text(exc))
            raise

    if result.get("not_run"):
        # The verdict is that of who has the job. A retry that was being stored at that
        # moment was recorded as failed before it ran (E797).
        return result

    # Rolled back the pipeline's partial work; now record the verdict, so the
    # job leaves the PENDING work queue instead of being re-dispatched forever.
    await _record_terminal_failure(job_id, str(result.get("error") or "Adoption failed"))
    return result


@celery_app.task(name="adoption.retry_failed", soft_time_limit=120, time_limit=180)
def retry_failed_adoptions() -> dict[str, Any]:
    """Periodic: retry failed adoption jobs, ask again after the devices that were still
    adopting (up to max retries), and start the jobs whose start was lost."""
    return asyncio.run(_retry_failed_adoptions())


async def _retry_failed_adoptions() -> dict[str, Any]:
    """Find failed and waiting adoption jobs and run them again.

    One that is pending for this long was never started: the queue was away right after the
    job had been stored. Until a discovery came to it, its device could not be adopted in any
    way (E777). Or it was put back, as its controller was busy. When its start is only late,
    it is there twice: the first of the two runs the job, and the other finds it not pending
    any more."""
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(AdoptionJob)
            .where(
                or_(
                    and_(
                        AdoptionJob.status == AdoptionJobStatus.FAILED,
                        AdoptionJob.retry_count < MAX_RETRY_COUNT,
                    ),
                    and_(
                        AdoptionJob.status.in_(
                            (AdoptionJobStatus.PENDING, AdoptionJobStatus.ADOPTING)
                        ),
                        AdoptionJob.updated_at < datetime.now(UTC) - _IDLE_AFTER,
                    ),
                )
            )
            .limit(100)
            .with_for_update(skip_locked=True)
        )
        jobs = result.scalars().all()
        # No run was made or nothing was sent, so none is counted, and what a person asked
        # for stays.
        not_started = [j for j in jobs if j.status == AdoptionJobStatus.PENDING]
        found = [j for j in jobs if j.status != AdoptionJobStatus.PENDING]
        # A job's last run ends it. One still "adopting" after that lost its worker.
        lost = [j for j in found if j.retry_count >= MAX_RETRY_COUNT]
        failed_jobs = [j for j in found if j.retry_count < MAX_RETRY_COUNT]

        retried = 0
        for job in failed_jobs:
            if job.current_step == "adopt":
                # At this step a run takes it that a person asked for the adoption
                # (``retry_job``), and adopts a device again that waits for one.
                job.current_step = "verify" if "adopt" in job.steps_completed else "validate"
            job.status = AdoptionJobStatus.PENDING
            job.retry_count += 1
            job.error_message = None
            job.started_at = datetime.now(UTC)
            job.completed_at = None
            retried += 1

        await session.commit()

        for job in lost:
            await AdoptionOrchestrator()._fail_job(
                job,
                "The device did not come online, and the last run was stopped before it ended",
                session,
                device=job.device,
            )

        # Dispatch retry tasks
        for job in (*not_started, *failed_jobs):
            execute_adoption.delay(str(job.id))

        return {
            "success": True,
            "retried": retried + len(not_started),
        }
