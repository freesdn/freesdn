# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Firmware Management Celery Tasks
================================================

Background tasks for firmware operations:
- run_firmware_upgrade: Execute upgrade job
- check_scheduled_upgrades: Check and trigger scheduled upgrades
- refresh_device_firmware_status: Update device firmware status
"""

import asyncio
import logging
from datetime import UTC, datetime
from typing import Any

from app.core.celery_app import celery_app
from app.core.url_secrets import reply_text
from app.db.session import CelerySessionLocal as AsyncSessionLocal
from app.tasks.base import FreeSDNTask

logger = logging.getLogger(__name__)

#: Set once this process has said that enabled catalog schedules are not run.
_SKIP_SAID: list[bool] = []


@celery_app.task(
    bind=True, base=FreeSDNTask, name="firmware.run_upgrade", soft_time_limit=600, time_limit=720
)
def run_firmware_upgrade(self, job_id: str) -> dict[str, Any]:
    """
    Execute a firmware upgrade job in the background.
    """

    async def _run() -> dict[str, Any]:
        from uuid import UUID

        from app.services.firmware import PersistentFirmwareService as svc

        async with AsyncSessionLocal() as session:
            try:
                result = await svc.run_upgrade_job(session, UUID(job_id))
                await session.commit()
                logger.info("Firmware upgrade job %s completed: %s", job_id, result)
                return result
            except Exception as e:
                await session.rollback()
                logger.error("Firmware upgrade job %s failed: %s", job_id, e)
                return {"success": False, "error": reply_text(str(e))}

    return asyncio.run(_run())


@celery_app.task(
    bind=True,
    base=FreeSDNTask,
    name="firmware.check_scheduled",
    soft_time_limit=120,
    time_limit=180,
)
def check_scheduled_upgrades(self) -> dict[str, Any]:
    """
    Check for scheduled firmware upgrades that are due to run.
    Runs every 5 minutes.
    """

    async def _run() -> dict[str, Any]:
        from sqlalchemy import select

        from app.models.firmware import FirmwareSchedule

        async with AsyncSessionLocal() as session:
            now = datetime.now(UTC)

            from app.services.firmware import (
                CATALOG_EXECUTION_AVAILABLE,
                PersistentFirmwareService,
            )

            if not CATALOG_EXECUTION_AVAILABLE:
                # A catalog schedule's job fails without reaching a device while no
                # executor is connected, so none is run, and the schedule routes refuse
                # to turn one on (SORT B44). One saved before stays for an operator to
                # read, turn off or delete.
                from sqlalchemy import func

                enabled = (
                    await session.execute(
                        select(func.count())
                        .select_from(FirmwareSchedule)
                        .where(FirmwareSchedule.is_enabled.is_(True))
                    )
                ).scalar_one()
                if enabled and not _SKIP_SAID:
                    _SKIP_SAID.append(True)
                    logger.warning(
                        "Firmware: %d enabled catalog schedule(s) are not run: no "
                        "verified firmware deployment driver is connected",
                        enabled,
                    )
                return {"checked": 0, "triggered": 0, "skipped": int(enabled)}

            # Backfill any enabled schedule that has no next_run_at.
            #
            # Nothing ever wrote that column, so EVERY existing row is NULL, and
            # `next_run_at <= now` is never true for NULL -- which is why
            # firmware schedules have never fired. New and edited schedules get
            # a next_run_at from the service now; this heals the rows that were
            # created before that. Self-healing rather than a migration, so an
            # operator's existing schedules start working on the next tick
            # without anyone having to notice.
            unscheduled = (
                (
                    await session.execute(
                        select(FirmwareSchedule).where(
                            FirmwareSchedule.is_enabled.is_(True),
                            FirmwareSchedule.next_run_at.is_(None),
                        )
                    )
                )
                .scalars()
                .all()
            )
            for stale in unscheduled:
                stale.next_run_at = PersistentFirmwareService.compute_next_run(stale, after=now)
            if unscheduled:
                await session.commit()
                logger.info(
                    "Firmware: computed a first next_run_at for %d schedule(s)",
                    len(unscheduled),
                )

            # Find enabled schedules that are due
            q = select(FirmwareSchedule).where(
                FirmwareSchedule.is_enabled.is_(True),
                FirmwareSchedule.next_run_at <= now,
            )
            schedules = (await session.execute(q)).scalars().all()

            triggered = 0
            dispatch_ids: list[str] = []
            for schedule in schedules:
                try:
                    from app.services.firmware import PersistentFirmwareService as svc

                    job = await svc.run_schedule_now(session, schedule.id)
                    if job:
                        triggered += 1
                        dispatch_ids.append(str(job.id))
                except Exception as e:
                    logger.error("Failed to trigger schedule %s: %s", schedule.id, e)

            # Commit BEFORE dispatching. ``run_schedule_now`` only flushes, so the
            # job row is not visible to another connection yet -- a worker that
            # picked the task up first would look up an id that does not exist and
            # the upgrade would be silently skipped. The API siblings already
            # commit first; this beat task was the one that did not.
            await session.commit()

            for job_id in dispatch_ids:
                try:
                    run_firmware_upgrade.delay(job_id)
                except Exception as e:
                    # The row is committed; losing the dispatch leaves a job the
                    # operator can retry, which is better than losing the row.
                    logger.error("Failed to dispatch firmware upgrade %s: %s", job_id, e)
            return {"checked": len(schedules), "triggered": triggered}

    return asyncio.run(_run())


@celery_app.task(
    bind=True, base=FreeSDNTask, name="firmware.refresh_status", soft_time_limit=120, time_limit=180
)
def refresh_device_firmware_status(self) -> dict[str, Any]:
    """
    Refresh all device firmware statuses.
    Runs every hour.
    """

    async def _run() -> dict[str, Any]:
        from app.services.firmware import PersistentFirmwareService as svc

        async with AsyncSessionLocal() as session:
            try:
                result = await svc.check_updates(session)
                await session.commit()
                logger.info("Firmware status refresh: %s", result)
                return result
            except Exception as e:
                await session.rollback()
                logger.error("Firmware status refresh failed: %s", e)
                return {"error": reply_text(str(e))}

    return asyncio.run(_run())
