# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Backup Celery Tasks
===================================

Background tasks for the backup system:
- run_backup: Execute a backup job (on-demand or from schedule)
- run_scheduled_backups: Check and trigger due schedules (runs every 60s)
- cleanup_expired_backups: Delete expired backups (runs daily)
"""

import asyncio
import logging
import time
from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException
from sqlalchemy.exc import SQLAlchemyError

from app.core.celery_app import celery_app
from app.core.url_secrets import reply_text
from app.db.session import CelerySessionLocal as AsyncSessionLocal
from app.tasks.base import FreeSDNTask

logger = logging.getLogger(__name__)


async def _release_claim(claim_session: Any) -> None:
    """Roll a schedule claim back. A claim whose connection was lost (the case the
    occurrence fence is for) has nothing left to roll back, and must not crash the run."""
    try:
        await claim_session.rollback()
    except SQLAlchemyError as exc:
        logger.debug("Schedule claim rollback failed (%s)", type(exc).__name__)


async def _record_late_run(schedule_id: Any, ran_at: datetime) -> None:
    """A stored backup whose claim was lost (another worker moved the schedule on): record
    when it ran, under a fresh lock, never moving the next time or going back in time."""
    from sqlalchemy import or_, update

    from app.modules.backup.models import BackupSchedule

    try:
        async with AsyncSessionLocal() as session:
            await session.execute(
                update(BackupSchedule)
                .where(
                    BackupSchedule.id == schedule_id,
                    BackupSchedule.deleted_at.is_(None),
                    or_(
                        BackupSchedule.last_run_at.is_(None),
                        BackupSchedule.last_run_at < ran_at,
                    ),
                )
                .values(last_run_at=ran_at)
            )
            await session.commit()
    except SQLAlchemyError as exc:
        logger.warning(
            "Could not record the run of scheduled backup %s (%s)",
            schedule_id,
            type(exc).__name__,
        )


@celery_app.task(
    bind=True, base=FreeSDNTask, name="backup.run_backup", soft_time_limit=600, time_limit=720
)
def run_backup(self, backup_params: dict[str, Any]) -> dict[str, Any]:
    """
    Execute a backup job in the background.

    backup_params should contain all keyword arguments for
    BackupService.create_backup(), including ``organization_id``.
    """

    async def _run() -> dict[str, Any]:
        from uuid import UUID

        from app.services.backup import BackupService, backup_failure_detail

        async with AsyncSessionLocal() as session:
            try:
                svc = BackupService(session)
                # Convert string UUIDs back
                # NOTE C4: organization_id added — required by create_backup().
                for key in (
                    "site_id",
                    "storage_location_id",
                    "created_by_id",
                    "schedule_id",
                    "organization_id",
                ):
                    if backup_params.get(key):
                        backup_params[key] = UUID(backup_params[key])
                if backup_params.get("device_ids"):
                    backup_params["device_ids"] = [UUID(d) for d in backup_params["device_ids"]]

                backup = await svc.create_backup(**backup_params)
                logger.info("Background backup %s completed", backup.id)
                return {
                    "success": True,
                    "backup_id": str(backup.id),
                    "status": backup.status,
                    "file_size": backup.file_size,
                }
            except Exception as e:
                logger.error("Background backup failed (%s)", type(e).__name__)
                return {
                    "success": False,
                    "error": reply_text(
                        backup_failure_detail(
                            e, "Backup creation failed; review storage access and retry."
                        )
                    ),
                }

    return asyncio.run(_run())


@celery_app.task(
    bind=True, base=FreeSDNTask, name="backup.run_scheduled", soft_time_limit=300, time_limit=360
)
def run_scheduled_backups(self) -> dict[str, Any]:
    """
    Check for backup schedules that are due and trigger them.
    Should be called every 60 seconds by Celery Beat.

    NOTE H9: each schedule iteration now opens a fresh AsyncSessionLocal()
    so a failure on one schedule cannot corrupt or leak transactional state
    into the next.
    Each due selection is rechecked under a schedule-row lock held in a
    separate transaction across BackupService commits. Concurrent workers skip
    the locked schedule rather than generating another archive for that slot. Missed runs
    are intentionally NOT replayed — we pick the latest "now" instead of
    catching up history. Re-running every cron tick that was missed during
    an outage would create a thundering herd of backups.
    """

    retention_errors = 0

    async def _select_due_ids() -> list[Any]:
        """Find candidates; selection alone does not claim an occurrence."""
        from sqlalchemy import select

        from app.modules.backup.models import BackupSchedule

        async with AsyncSessionLocal() as picker:
            now = datetime.now(UTC)
            q = (
                select(BackupSchedule.id)
                .where(
                    BackupSchedule.is_enabled.is_(True),
                    BackupSchedule.deleted_at.is_(None),
                    BackupSchedule.next_run_at.isnot(None),
                    BackupSchedule.next_run_at <= now,
                )
                .order_by(BackupSchedule.next_run_at, BackupSchedule.id)  # longest due first
            )
            result = await picker.execute(q)
            ids = [row[0] for row in result.all()]
            return ids

    async def _run_one(schedule_id: Any) -> bool | None:
        """Return True/False for an attempt, None for an obsolete/locked/paused selection."""
        nonlocal retention_errors
        from uuid import uuid4

        from sqlalchemy import select

        from app.modules.backup.models import (
            Backup,
            BackupSchedule,
            BackupStatus,
            OccurrenceState,
        )
        from app.services import backup_occurrences as occurrences
        from app.services.backup import BackupService

        # A separate transaction owns the schedule lock. The backup service
        # and retention operations commit their own session, which must not
        # release this lock before next_run_at has been updated. A third session
        # (the ledger) commits the occurrence's progress as it happens, so a worker
        # that resumes after this one stops knows what this attempt left.
        async with AsyncSessionLocal() as claim_session:
            try:
                now = datetime.now(UTC)
                row = (
                    await claim_session.execute(
                        select(BackupSchedule)
                        .where(
                            BackupSchedule.id == schedule_id,
                            BackupSchedule.is_enabled.is_(True),
                            BackupSchedule.deleted_at.is_(None),
                            BackupSchedule.next_run_at.isnot(None),
                            BackupSchedule.next_run_at <= now,
                        )
                        # NO KEY UPDATE excludes other claims/edits but permits
                        # the work session to insert Backup.schedule_id FKs.
                        .with_for_update(skip_locked=True, key_share=True)
                    )
                ).scalar_one_or_none()
                if row is None:
                    # Another worker claimed it, or an operator changed it.
                    return None

                schedule = row
                due_at = schedule.next_run_at
                cron = "0 2 * * *" if schedule.cron_expression is None else schedule.cron_expression
                tz = "UTC" if schedule.timezone is None else schedule.timezone
                async with AsyncSessionLocal() as session, AsyncSessionLocal() as ledger:
                    svc = BackupService(session)
                    # Reject invalid legacy timing before creating an archive.
                    next_due = svc._calculate_next_run(cron, tz)
                    occurrence = await occurrences.occurrence_for(ledger, schedule, due_at)
                    state = None if occurrence is None else occurrence.state
                    if occurrence is not None and state == OccurrenceState.RUNNING:
                        # Its worker stopped mid-attempt, or lost this lock and carries on:
                        # this and its transfer fence meet on the occurrence's own lock.
                        settled = await occurrences.settle_attempt(
                            ledger,
                            occurrence.id,
                            occurrence.attempt_backup_id,
                            now=now,
                            next_due=next_due,
                            reason="the worker stopped during the attempt",
                        )
                        if settled is None:
                            await _release_claim(claim_session)
                            return None
                        state = settled
                    if (
                        occurrence is not None
                        and state == OccurrenceState.RETRY
                        and occurrence.next_attempt_at is not None
                        and occurrence.next_attempt_at > now
                    ):
                        return None  # pausing before the next attempt; still due
                    if state in (OccurrenceState.NEEDS_INSPECTION, OccurrenceState.FAILED):
                        # Never another attempt at this due time: an upload may exist,
                        # or the attempts ran out. Move on to the next due time.
                        logger.error(
                            "Scheduled backup %s at %s: %s; moving on",
                            schedule_id,
                            due_at.isoformat(),
                            state,
                        )
                        schedule.next_run_at = svc._calculate_next_run(cron, tz)
                        await claim_session.commit()
                        return False
                    if state != OccurrenceState.COMPLETED:
                        backup_id = uuid4()
                        try:
                            attempt = await occurrences.start_attempt(
                                ledger, schedule, due_at, occurrence, backup_id
                            )
                        except occurrences.AttemptSuperseded:
                            await _release_claim(claim_session)
                            return None
                        # Held as a plain value: a refused fence rolls the ledger back,
                        # which expires the row.
                        attempt_id = attempt.id

                        async def before_transfer() -> None:
                            await occurrences.mark_transfer(
                                ledger, attempt_id, backup_id, datetime.now(UTC)
                            )

                        name = f"{schedule.name} — {now.strftime('%Y-%m-%d %H:%M')}"
                        try:
                            # NOTE C4: forward organization_id so the backup is org-scoped.
                            await svc.create_backup(
                                name=name,
                                description=f"Scheduled backup from '{schedule.name}'",
                                backup_type=schedule.backup_type or "full",
                                site_id=schedule.site_id,
                                device_ids=schedule.device_ids,
                                include_devices=schedule.include_devices,
                                include_vlans=schedule.include_vlans,
                                include_ssids=schedule.include_ssids,
                                include_users=schedule.include_users,
                                include_automation=schedule.include_automation,
                                storage_type=schedule.storage_type or "local",
                                storage_location_id=schedule.storage_location_id,
                                is_encrypted=schedule.is_encrypted,
                                retention_days=schedule.retention_days,
                                schedule_id=schedule.id,
                                organization_id=schedule.organization_id,
                                backup_id=backup_id,
                                before_transfer=before_transfer,
                            )
                        except Exception as exc:
                            failed = await occurrences.settle_attempt(
                                ledger,
                                attempt_id,
                                backup_id,
                                now=datetime.now(UTC),
                                next_due=next_due,
                                reason=f"the attempt failed ({type(exc).__name__})",
                            )
                            logger.error(
                                "Failed to run scheduled backup %s (%s); occurrence %s",
                                schedule_id,
                                type(exc).__name__,
                                failed,
                            )
                            if failed in (
                                OccurrenceState.NEEDS_INSPECTION,
                                OccurrenceState.FAILED,
                            ):
                                schedule.next_run_at = svc._calculate_next_run(cron, tz)
                                await claim_session.commit()
                            else:
                                await _release_claim(claim_session)
                            return False
                        stored = await occurrences.settle_attempt(
                            ledger, attempt_id, backup_id, now=now, next_due=next_due, stored=True
                        )
                        if stored is None:
                            # A newer attempt replaced this one while it ran (this worker had
                            # lost its lock): the schedule is that attempt's to move on.
                            await _release_claim(claim_session)
                            return False
                        finished_id = attempt_id
                        last_run = now
                    else:
                        # Stored by an attempt whose worker stopped before the schedule
                        # moved on: the backup ran when its archive was completed.
                        assert occurrence is not None
                        finished_id = occurrence.id
                        last_run = (
                            await session.scalar(
                                select(Backup.completed_at).where(
                                    Backup.id == occurrence.attempt_backup_id
                                )
                            )
                        ) or now

                    # Finish the occurrence once, even when a worker resumes after another
                    # stopped here. NOTE H10: pick the NEXT scheduled time relative to
                    # NOW; do NOT replay missed runs. This is intentional.
                    schedule.last_run_at = last_run
                    schedule.next_run_at = svc._calculate_next_run(cron, tz)
                    max_backups = schedule.max_backups
                    # Enforce max_backups: the oldest over the limit go, but never the
                    # newest complete archive (a partial one cannot replace it). Chosen
                    # here, while the claim's lock holds the limit and no other worker
                    # of this schedule runs; deleted only once the claim commits. Chosen
                    # after the commit, a worker that stalled there applied its old
                    # limit to a list that could already hold newer archives, and
                    # deleted those (gate 06 follow-up).
                    oldest: list[Any] = []
                    if max_backups and max_backups > 0:
                        from app.services.backup_retention import backups_to_prune

                        newest_first = (
                            await session.execute(
                                select(Backup.id, Backup.omitted_contributors, Backup.metadata_json)
                                .where(
                                    Backup.schedule_id == schedule_id,
                                    Backup.status == BackupStatus.COMPLETED,
                                )
                                .order_by(Backup.created_at.desc(), Backup.id.desc())
                            )
                        ).all()
                        oldest = list(backups_to_prune(newest_first, max_backups))
                    # Publish the next occurrence before releasing the claim lock.
                    try:
                        await claim_session.commit()
                    except Exception:
                        await _record_late_run(schedule_id, last_run)
                        raise

                    # Only a worker whose claim held prunes and forgets: one that lost it
                    # would act on settings it read before another worker took over.
                    if oldest:
                        for bid in oldest:
                            try:
                                await svc.delete_backup(bid)
                            except (SQLAlchemyError, OSError, HTTPException) as exc:
                                retention_errors += 1
                                await session.rollback()
                                logger.error(
                                    "Failed to prune backup %s for schedule %s (%s)",
                                    bid,
                                    schedule_id,
                                    type(exc).__name__,
                                )
                    try:
                        await occurrences.forget_finished(
                            ledger, schedule_id, now, keep=finished_id
                        )
                    except SQLAlchemyError as exc:
                        logger.warning(
                            "Could not remove old occurrences of schedule %s (%s)",
                            schedule_id,
                            type(exc).__name__,
                        )
                return True
            except Exception as e:
                logger.error(
                    "Failed to run scheduled backup %s (%s)",
                    schedule_id,
                    type(e).__name__,
                )
                await _release_claim(claim_session)
                return False

    async def _run() -> dict[str, Any]:
        ids = await _select_due_ids()
        triggered = 0
        errors = 0
        skipped = 0
        started = time.monotonic()
        for position, sid in enumerate(ids):
            if time.monotonic() - started > _START_SCHEDULES_FOR_SECONDS:
                logger.info("%d due schedules are left to the next run", len(ids) - position)
                break
            ok = await _run_one(sid)
            if ok is True:
                triggered += 1
            elif ok is False:
                errors += 1
            else:
                skipped += 1
        # A successful archive may still have failed pruning. Include those
        # failures in the existing error count as well as the explicit field.
        errors += retention_errors
        logger.info(
            "Scheduled backups check: %d due, %d triggered, %d errors, %d skipped; %d retention failures",
            len(ids),
            triggered,
            errors,
            skipped,
            retention_errors,
        )
        return {
            "due": len(ids),
            "triggered": triggered,
            "errors": errors,
            "skipped": skipped,
            "retention_errors": retention_errors,
        }

    return asyncio.run(_run())


@celery_app.task(
    bind=True,
    base=FreeSDNTask,
    name="backup.cleanup_expired",
    # It reads newer full backups before older ones go (``_FILES_READ_SECONDS``).
    soft_time_limit=1800,
    time_limit=2100,
)
def cleanup_expired_backups(self) -> dict[str, Any]:
    """
    Delete backups that have passed their expiry date.
    Should be called daily by Celery Beat.
    """

    async def _run() -> dict[str, Any]:
        from app.services.backup import BackupService, backup_failure_detail

        async with AsyncSessionLocal() as session:
            try:
                svc = BackupService(session)
                deleted = await svc.cleanup_expired_backups()
                logger.info("Expired backup cleanup: %d deleted", deleted)
                return {"deleted": deleted}
            except Exception as e:
                logger.error("Expired backup cleanup failed (%s)", type(e).__name__)
                return {
                    "deleted": 0,
                    "error": reply_text(
                        backup_failure_detail(
                            e,
                            "Backup expiry cleanup failed; review storage and database availability.",
                        )
                    ),
                }

    return asyncio.run(_run())


# Per-org timeout on the inner restore_from_backup call. Without this a
# single hung org (corrupt .fsdn, stalled
# storage backend, plugin deadlock) burns the whole Celery task's 30-min
# soft_time_limit and every subsequent org goes unvalidated that month.
# Generous for a dry-run restore, and longer than the wait for a TrueNAS that takes no
# more logins this minute (75 seconds): cut off in it, a good backup was reported as one
# that cannot be restored.
_PER_ORG_VALIDATE_TIMEOUT_SECONDS = 150.0

# No further schedule is started after this many seconds of a run, which has 300: one cut
# off in its upload was already counted as done for this time. What is left stays due, and
# the next run, a minute later, takes it.
_START_SCHEDULES_FOR_SECONDS = 150.0


async def _validate_restore_async() -> dict[str, Any]:
    """Async body of ``backup.validate_restore`` — extracted to module
    scope so tests can drive the loop without going through Celery's
    bind/self machinery.

    Result rows per org:
      - ``ok``      — backup parsed and validated successfully
      - ``warn``    — no completed backup in the last 60 days
      - ``error``   — restore validation raised
      - ``timeout`` — restore exceeded the per-org budget (readiness
        audit); the loop continues to the next org instead
        of blocking the whole monthly job behind one stuck org.
      - ``skipped``: the org's only recent backup is a vault, which this
        job cannot open

    The archive checked is the newest completed one the job can open, not the
    newest backup of any kind: a vault newer than a usable archive skipped the
    organization (baseline B21). A vault is reported on its row under ``vault``,
    never dry-run, and counted in ``vaults_unchecked``.
    """
    from datetime import timedelta

    from sqlalchemy import select

    from app.models.core import Organization
    from app.modules.backup.models import Backup, BackupStatus

    results: list[dict[str, Any]] = []
    cutoff = datetime.now(UTC) - timedelta(days=60)

    def _newest(org_id: Any, *, vault: bool) -> Any:
        # A vault (.fsdnvault, ``include_secrets``) is sealed with the operator's
        # passphrase; an archive opens unattended. The newest completed copy of each.
        kind = Backup.include_secrets.is_(True) if vault else Backup.include_secrets.isnot(True)
        return (
            select(Backup.id, Backup.completed_at)
            .where(
                Backup.organization_id == org_id,
                Backup.status == BackupStatus.COMPLETED,
                Backup.completed_at.isnot(None),
                kind,
            )
            .order_by(Backup.completed_at.desc())
            .limit(1)
        )

    # Read what to check first and leave this session: a dry run takes up to
    # _PER_ORG_VALIDATE_TIMEOUT_SECONDS, and one transaction held open across them all
    # outlasts the database's idle-in-transaction limit on a large instance.
    picks: list[tuple[Any, Any, Any]] = []
    async with AsyncSessionLocal() as session:
        orgs = (await session.execute(select(Organization))).scalars().all()
        logger.info("validate_restore: %d orgs to scan", len(orgs))
        for org in orgs:
            archive = (await session.execute(_newest(org.id, vault=False))).first()
            vault = (await session.execute(_newest(org.id, vault=True))).first()
            picks.append((org.id, archive, vault))

    for org_id, archive, vault in picks:
        # A Full (.fsdnvault) backup is sealed with the operator's passphrase, which
        # this unattended job does not have and must not store. Dry-running a restore
        # against one therefore ALWAYS fails -- and the job reported that as a
        # CRITICAL backup.validation.failed event plus a `failed` RestoreJob row nobody
        # initiated, every month, for a backup that is perfectly healthy. So a vault is
        # reported, not checked.
        recent_vault = vault is not None and vault.completed_at >= cutoff
        if archive is not None and archive.completed_at >= cutoff:
            row = await _dry_run_restore(org_id, archive.id)
        elif recent_vault:
            row = {
                "organization_id": str(org_id),
                "status": "skipped",
                "reason": "vault_requires_passphrase",
            }
        else:
            row = {
                "organization_id": str(org_id),
                "status": "warn",
                "reason": "no_recent_completed_backup",
            }
        if vault is not None:
            row["vault"] = {
                "backup_id": str(vault.id),
                "completed_at": vault.completed_at.isoformat(),
                "checked": False,
                "reason": "vault_requires_passphrase",
            }
        results.append(row)

    ok_count = sum(1 for r in results if r["status"] == "ok")
    error_count = sum(1 for r in results if r["status"] == "error")
    warn_count = sum(1 for r in results if r["status"] == "warn")
    timeout_count = sum(1 for r in results if r["status"] == "timeout")
    skipped_count = sum(1 for r in results if r["status"] == "skipped")
    vaults_unchecked = sum(1 for r in results if "vault" in r)
    logger.info(
        "validate_restore done: ok=%d warn=%d error=%d timeout=%d skipped=%d vaults_unchecked=%d",
        ok_count,
        warn_count,
        error_count,
        timeout_count,
        skipped_count,
        vaults_unchecked,
    )
    return {
        "ok": ok_count,
        "warn": warn_count,
        "error": error_count,
        "timeout": timeout_count,
        "skipped": skipped_count,
        "vaults_unchecked": vaults_unchecked,
        "results": results,
    }


async def _close_quietly(session: Any) -> None:
    try:
        await session.close()
    except Exception as exc:
        logger.warning(
            "validate_restore: a dry run's session did not close cleanly (%s)",
            type(exc).__name__,
        )


async def _dry_run_restore(org_id: Any, backup_id: Any) -> dict[str, Any]:
    """Dry-run restore of one organization's archive, in a session of its own: a
    restore the per-org timeout cuts off can leave its connection mid-statement, and the
    next organization's dry run must not use it (baseline B21)."""
    from app.services.backup import BackupService, backup_failure_detail

    failure_text = "Backup restore validation failed; review archive and storage access."
    start = datetime.now(UTC)
    restore_session = AsyncSessionLocal()
    try:
        svc = BackupService(restore_session)
        # per-org timeout. asyncio.wait_for cancels
        # the inner coroutine on timeout so a hung restore
        # cannot consume the rest of the budget.
        job = await asyncio.wait_for(
            svc.restore_from_backup(
                backup_id=backup_id,
                organization_id=org_id,
                dry_run=True,
                # Restore-everything switches so the validation
                # exercises every branch of the loader.
                restore_devices=True,
                restore_vlans=True,
                restore_ssids=True,
                restore_users=True,
                restore_automation=True,
            ),
            timeout=_PER_ORG_VALIDATE_TIMEOUT_SECONDS,
        )
        duration = (datetime.now(UTC) - start).total_seconds()
        ok = job.status == "completed"
        if not ok:
            await _emit_validation_failure(
                org_id=org_id,
                backup_id=backup_id,
                reason=f"dry-run restore status={job.status}",
            )
        return {
            "organization_id": str(org_id),
            "backup_id": str(backup_id),
            "restore_job_id": str(job.id),
            "status": "ok" if ok else "error",
            "job_status": job.status,
            "duration_sec": duration,
        }
    except TimeoutError:
        duration = (datetime.now(UTC) - start).total_seconds()
        logger.warning(
            "validate_restore TIMED OUT for org %s after %.1fs",
            org_id,
            duration,
        )
        await _emit_validation_failure(
            org_id=org_id,
            backup_id=backup_id,
            reason=(f"dry-run restore timed out after {_PER_ORG_VALIDATE_TIMEOUT_SECONDS:.0f}s"),
        )
        return {
            "organization_id": str(org_id),
            "backup_id": str(backup_id),
            "status": "timeout",
            "duration_sec": duration,
            "reason": (f"per-org timeout ({_PER_ORG_VALIDATE_TIMEOUT_SECONDS:.0f}s)"),
        }
    except SQLAlchemyError as e:
        # DB errors are recoverable across the loop; log and continue.
        logger.error("Restore validation DB failure for org %s (%s)", org_id, type(e).__name__)
        await _emit_validation_failure(
            org_id=org_id, backup_id=backup_id, reason=backup_failure_detail(e, failure_text)
        )
        return {
            "organization_id": str(org_id),
            "backup_id": str(backup_id),
            "status": "error",
            "reason": backup_failure_detail(e, failure_text),
        }
    except Exception as e:
        logger.error("Restore validation failed for org %s (%s)", org_id, type(e).__name__)
        await _emit_validation_failure(
            org_id=org_id, backup_id=backup_id, reason=backup_failure_detail(e, failure_text)
        )
        return {
            "organization_id": str(org_id),
            "backup_id": str(backup_id),
            "status": "error",
            "reason": backup_failure_detail(e, failure_text),
        }
    finally:
        await _close_quietly(restore_session)


@celery_app.task(
    bind=True,
    base=FreeSDNTask,
    name="backup.validate_restore",
    soft_time_limit=1800,
    time_limit=2100,
)
def validate_restore(self) -> dict[str, Any]:
    """Monthly backup → dry-run-restore validation.

    A backup that has never been read back is a backup you cannot
    trust. Once per month per organization we pick the most recent
    completed backup and run ``restore_from_backup(dry_run=True)``
    against it. The dry-run path loads the .fsdn header, verifies the
    SHA-256 checksum, decrypts the payload, parses the inner JSON
    and walks the restore plan — all without touching live tables.
    """
    return asyncio.run(_validate_restore_async())


@celery_app.task(
    bind=True,
    base=FreeSDNTask,
    name="backup.check_database_backups",
    soft_time_limit=120,
    time_limit=180,
)
def check_database_backups(self) -> dict[str, Any]:
    """Hourly: tell super admins when the pg-backup database dumps are off or stale.

    pg-backup refuses plaintext, so a fresh install writes NO database backups
    until a GPG public key exists, and said so only in its own container log.
    Reads the read-only status files pg-backup publishes (the worker mounts the
    pg_backups volume ``:ro``); never touches a dump.
    """

    async def _run() -> dict[str, Any]:
        from app.services.database_backup_status import (
            notify_database_backup_state,
            read_database_backup_status,
        )

        status = read_database_backup_status()
        if status.state == "unknown":
            logger.warning(
                "Database backup status unavailable (pg_backups volume not mounted here?)"
            )
            return {"state": "unknown", "notified": 0}
        async with AsyncSessionLocal() as session:
            notified = await notify_database_backup_state(session, status)
            await session.commit()
        return {"state": status.state, "reason": status.reason, "notified": notified}

    return asyncio.run(_run())


async def _emit_validation_failure(
    *,
    org_id: Any,
    backup_id: Any,
    reason: str,
) -> None:
    """Push a critical event on validation failure so ops gets paged.

    Kept defensive: any error here must not poison the validation loop.
    """
    try:
        from app.core.events import (
            Event,
            EventCategory,
            EventPriority,
            get_event_bus,
        )

        bus = get_event_bus()
        await bus.publish(
            Event(
                event_type="backup.validation.failed",
                category=EventCategory.SYSTEM,
                priority=EventPriority.CRITICAL,
                payload={
                    "organization_id": str(org_id),
                    "backup_id": str(backup_id),
                    "reason": reason,
                },
                organization_id=str(org_id),
            )
        )
    except Exception as exc:
        logger.debug("Failed to emit backup.validation.failed event (%s)", type(exc).__name__)
