# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Security Audit Celery Tasks
===========================================

Background tasks for the enhanced security audit module:
- scan_brute_force: Detect brute-force attempts and auto-block IPs
- expire_ip_blocks: Expire old IP blocks
- cleanup_audit_data: Purge old audit/security data per retention policy
- generate_anomaly_report: Periodic anomaly detection sweep
"""

import asyncio
import contextlib
import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any

from app.core.celery_app import celery_app
from app.core.url_secrets import reply_text
from app.db.session import CelerySessionLocal as AsyncSessionLocal
from app.tasks.base import FreeSDNTask

logger = logging.getLogger(__name__)


# =============================================================================
# Brute-Force Detection
# =============================================================================


@celery_app.task(
    bind=True,
    base=FreeSDNTask,
    name="security.scan_brute_force",
    soft_time_limit=120,
    time_limit=180,
)
def scan_brute_force(self) -> dict[str, Any]:
    """
    Scan recent failed logins and auto-block IPs that exceed the threshold.
    Runs every 5 minutes.
    """

    async def _run() -> dict[str, Any]:
        from sqlalchemy import exists, func, or_, select

        from app.models.core import User
        from app.models.security_audit import FailedLoginRecord
        from app.services.security_audit import (
            BRUTE_FORCE_MAX_ATTEMPTS,
            BRUTE_FORCE_WINDOW_MINUTES,
        )
        from app.services.security_audit import (
            PersistentSecurityAuditService as svc,
        )

        blocked_count = 0
        checked_count = 0

        async with AsyncSessionLocal() as session:
            try:
                # Get IPs with recent failed logins
                since = datetime.now(UTC) - timedelta(minutes=BRUTE_FORCE_WINDOW_MINUTES)
                ip_rows = (
                    await session.execute(
                        select(
                            FailedLoginRecord.ip_address,
                            func.count(FailedLoginRecord.id).label("cnt"),
                        )
                        .where(FailedLoginRecord.timestamp >= since)
                        .group_by(FailedLoginRecord.ip_address)
                        .having(func.count(FailedLoginRecord.id) >= BRUTE_FORCE_MAX_ATTEMPTS)
                    )
                ).all()

                checked_count = len(ip_rows)

                # Batch-fetch top targeted username per IP in a single query
                # to avoid N+1 sequential queries inside the loop. The most tried name
                # that is an account (as ``account_named`` finds it), else the most tried
                # one: with a made-up name tried more often, the organization of the
                # account under attack was not told (E493).
                is_account = exists(
                    select(User.id)
                    .where(
                        or_(
                            func.lower(User.email) == func.lower(FailedLoginRecord.username),
                            User.username == FailedLoginRecord.username,
                        ),
                        User.deleted_at.is_(None),
                    )
                    .correlate(FailedLoginRecord)
                )
                top_user_sub = (
                    select(
                        FailedLoginRecord.ip_address,
                        FailedLoginRecord.username,
                        func.count(FailedLoginRecord.id).label("cnt"),
                        func.row_number()
                        .over(
                            partition_by=FailedLoginRecord.ip_address,
                            order_by=(
                                is_account.desc(),
                                func.count(FailedLoginRecord.id).desc(),
                            ),
                        )
                        .label("rn"),
                    )
                    .where(FailedLoginRecord.timestamp >= since)
                    .group_by(
                        FailedLoginRecord.ip_address,
                        FailedLoginRecord.username,
                    )
                    .subquery()
                )
                top_user_rows = (
                    await session.execute(
                        select(top_user_sub.c.ip_address, top_user_sub.c.username).where(
                            top_user_sub.c.rn == 1
                        )
                    )
                ).all()
                ip_to_top_user: dict[str, str | None] = {r[0]: r[1] for r in top_user_rows}

                for row in ip_rows:
                    ip = row[0]
                    # Check if already blocked
                    if await svc.is_ip_blocked(session, ip):
                        continue

                    user_row = ip_to_top_user.get(ip)

                    block = await svc.auto_block_brute_force(session, ip, username=user_row)
                    if block:
                        blocked_count += 1

                await session.commit()
                await svc.publish_security_alerts(session)
                logger.info(
                    "Brute force scan: checked %d IPs, blocked %d",
                    checked_count,
                    blocked_count,
                )
            except Exception as e:
                await session.rollback()
                logger.error("Brute force scan error: %s", e)
                return {
                    "checked": checked_count,
                    "blocked": blocked_count,
                    "error": reply_text(e),
                }

        return {
            "checked": checked_count,
            "blocked": blocked_count,
        }

    return asyncio.run(_run())


# =============================================================================
# IP Block Expiry
# =============================================================================


@celery_app.task(
    bind=True, base=FreeSDNTask, name="security.expire_ip_blocks", soft_time_limit=60, time_limit=90
)
def expire_ip_blocks(self) -> dict[str, Any]:
    """
    Expire IP blocks that have passed their expiry time.
    Runs every 15 minutes.
    """

    async def _run() -> dict[str, Any]:
        from app.services.security_audit import PersistentSecurityAuditService as svc

        async with AsyncSessionLocal() as session:
            try:
                expired = await svc.expire_ip_blocks(session)
                await session.commit()
                if expired:
                    logger.info("Expired %d IP blocks", expired)
                return {"expired": expired}
            except Exception as e:
                await session.rollback()
                logger.error("IP block expiry error: %s", e)
                return {"expired": 0, "error": reply_text(e)}

    return asyncio.run(_run())


# =============================================================================
# Audit Data Cleanup
# =============================================================================


class AuditCleanupTask(FreeSDNTask):
    """A completed batch may still leave actionable retention work."""

    abstract = True

    def _success_message(self, retval: Any) -> str:
        progress = retval.get("retention") if isinstance(retval, dict) else None
        if not isinstance(progress, dict):
            return "Cleanup batch finished; retention status unavailable"
        if progress.get("blocked_prefix") is True:
            return "Cleanup batch committed; audit retention blocked. Review the retained prefix."
        if progress.get("more_available") is True:
            return "Cleanup batch committed; retention work remaining for the next scheduled batch"
        if progress.get("complete") is True:
            return "Cleanup batch committed; no eligible retention work remained at the check"
        return "Cleanup batch finished; retention status unavailable"


@celery_app.task(
    bind=True,
    base=AuditCleanupTask,
    name="security.cleanup_audit_data",
    soft_time_limit=120,
    time_limit=180,
)
def cleanup_audit_data(self) -> dict[str, Any]:
    """Commit one bounded batch per table; report remaining work for the next Beat tick.

    Each table in a transaction of its own. One that fails is reported by the task's own
    failure, and the others are cleaned all the same: an audit log that did not verify
    kept the security events, failed logins and anomalies for good as well.

    A successful batch is not necessarily completed retention. Repeated worker
    deliveries operate on committed database state, with no chained broker
    message required for continuation. A commit transport error can be uncertain;
    do not infer that an exception proves nothing committed.
    """

    async def _run() -> dict[str, Any]:
        from sqlalchemy import text

        from app.core.metrics import audit_retention_batches_total
        from app.services.audit_retention import RETENTION_KINDS, retention_progress
        from app.services.security_audit import PersistentSecurityAuditService as svc

        cutoff = datetime.now(UTC) - timedelta(days=90)
        deadline = asyncio.get_running_loop().time() + 90
        totals: dict[str, int] = {}
        failed = False

        async def in_transaction(what: str, work: Callable[[], Awaitable[Any]]) -> Any:
            """The answer of ``work``, or None where it failed, or what its transaction needs
            before and after it did: each counts for ``what`` alone."""
            nonlocal failed
            try:
                async with asyncio.timeout_at(deadline):
                    await session.execute(text("SET LOCAL lock_timeout = '5s'"))
                    await session.execute(text("SET LOCAL statement_timeout = '10s'"))
                    answer = await work()
                    await session.commit()
                    return answer
            except Exception as exc:
                failed = True
                logger.error("Audit cleanup batch failed: %s (%s)", what, type(exc).__name__)
                with contextlib.suppress(Exception):
                    await session.rollback()
                return None

        async with AsyncSessionLocal() as session:
            for kind in RETENTION_KINDS:
                clean = partial(svc.cleanup_old_entries, session, cutoff=cutoff, kinds=(kind,))
                totals |= await in_transaction(kind, clean) or {}
            if not failed:
                look = partial(
                    retention_progress, session, cutoff, audit_deleted=totals["audit_logs"]
                )
                progress = await in_transaction("retention", look)
            if failed:
                audit_retention_batches_total.labels(outcome="failed").inc()
                raise RuntimeError(
                    "Audit cleanup did not complete; inspect the last committed batch"
                )
            outcome = (
                "blocked"
                if progress["blocked_prefix"]
                else "incomplete"
                if progress["more_available"]
                else "complete"
            )
            audit_retention_batches_total.labels(outcome=outcome).inc()
            log = logger.info if progress["complete"] else logger.warning
            log("Audit cleanup batch %s: deleted=%s retention=%s", outcome, totals, progress)
            return {**totals, "retention": progress}

    return asyncio.run(_run())


# =============================================================================
# Anomaly Detection Sweep
# =============================================================================


@celery_app.task(
    bind=True,
    base=FreeSDNTask,
    name="security.detect_anomalies",
    soft_time_limit=120,
    time_limit=180,
)
def detect_anomalies(self) -> dict[str, Any]:
    """
    Periodic anomaly detection sweep.
    Looks for unusual patterns in recent security events.
    Runs every 30 minutes.
    """

    async def _run() -> dict[str, Any]:
        from sqlalchemy import func, select

        from app.models.security_audit import (
            FailedLoginRecord,
            SecurityEventRecord,
        )
        from app.services.security_audit import ACCOUNT_REFUSED
        from app.services.security_audit import PersistentSecurityAuditService as svc

        anomalies_created = 0

        async with AsyncSessionLocal() as session:
            try:
                now = datetime.now(UTC)
                check_window = now - timedelta(hours=1)

                # --- Check 1: Unusual number of failed logins per user ---
                user_fail_rows = (
                    await session.execute(
                        select(
                            FailedLoginRecord.username,
                            func.count(FailedLoginRecord.id).label("cnt"),
                        )
                        .where(
                            FailedLoginRecord.timestamp >= check_window,
                            ~FailedLoginRecord.reason.startswith(ACCOUNT_REFUSED, autoescape=True),
                        )
                        .group_by(FailedLoginRecord.username)
                        .having(func.count(FailedLoginRecord.id) >= 5)
                    )
                ).all()

                # Each finding belongs to the organization of the account it is about, so
                # that its administrators see it; without one it is for a super admin.
                for row in user_fail_rows:
                    username, count = row[0], row[1]
                    account = await svc.account_named(session, username)
                    created = await svc.report_anomaly(
                        session,
                        anomaly_type="excessive_failed_logins",
                        title=f"Excessive failed logins for {username}",
                        user_id=account.id if account else None,
                        user_email=account.email if account else None,
                        organization_id=account.organization_id if account else None,
                        severity="medium" if count < 10 else "high",
                        description=(
                            f"{count} failed login attempts for user '{username}' in the last hour."
                        ),
                        evidence={
                            "username": username,
                            "attempt_count": count,
                            "window_minutes": 60,
                        },
                        risk_score=min(90, 40 + count * 5),
                    )
                    anomalies_created += created is not None

                # --- Check 2: High-risk events without review ---
                unreviewed_by_org = (
                    await session.execute(
                        select(
                            SecurityEventRecord.organization_id,
                            func.count(SecurityEventRecord.id),
                        )
                        .where(
                            SecurityEventRecord.timestamp >= check_window,
                            SecurityEventRecord.severity.in_(["high", "critical"]),
                            SecurityEventRecord.reviewed == False,  # noqa: E712
                        )
                        .group_by(SecurityEventRecord.organization_id)
                    )
                ).all()
                unreviewed_high = sum(count for _org, count in unreviewed_by_org)

                if unreviewed_high >= 5:
                    created = await svc.report_anomaly(
                        session,
                        anomaly_type="configuration_tampering",
                        title="Multiple unreviewed high-severity events",
                        # The events of several organizations are nobody's but a super admin's.
                        organization_id=unreviewed_by_org[0][0]
                        if len(unreviewed_by_org) == 1
                        else None,
                        severity="medium",
                        description=(
                            f"{unreviewed_high} high/critical security events "
                            f"in the last hour remain unreviewed."
                        ),
                        evidence={"unreviewed_count": unreviewed_high},
                        risk_score=60,
                    )
                    anomalies_created += created is not None

                # --- Check 3: Multiple IPs per user in short window ---
                multi_ip_rows = (
                    await session.execute(
                        select(
                            SecurityEventRecord.user_email,
                            func.count(func.distinct(SecurityEventRecord.ip_address)).label(
                                "ip_cnt"
                            ),
                        )
                        .where(
                            SecurityEventRecord.timestamp >= check_window,
                            SecurityEventRecord.user_email.isnot(None),
                            SecurityEventRecord.event_type == "login_success",
                        )
                        .group_by(SecurityEventRecord.user_email)
                        .having(func.count(func.distinct(SecurityEventRecord.ip_address)) >= 3)
                    )
                ).all()

                for row in multi_ip_rows:
                    email, ip_count = row[0], row[1]
                    account = await svc.account_named(session, email)
                    created = await svc.report_anomaly(
                        session,
                        anomaly_type="impossible_travel",
                        title=f"Multiple IPs for {email}",
                        severity="medium",
                        user_id=account.id if account else None,
                        user_email=email,
                        organization_id=account.organization_id if account else None,
                        description=(
                            f"User '{email}' logged in from {ip_count} "
                            f"different IPs in the last hour."
                        ),
                        evidence={
                            "user_email": email,
                            "ip_count": ip_count,
                            "window_minutes": 60,
                        },
                        risk_score=55,
                    )
                    anomalies_created += created is not None

                await session.commit()
                logger.info("Anomaly detection: created %d anomalies", anomalies_created)
            except Exception as e:
                await session.rollback()
                logger.error("Anomaly detection error: %s", e)
                return {"anomalies_created": anomalies_created, "error": reply_text(e)}

        return {"anomalies_created": anomalies_created}

    return asyncio.run(_run())
