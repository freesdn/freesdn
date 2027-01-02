# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""How long reports, notifications, runs and resolved alerts are kept.

Project decision 2026-12-26: one year (``HISTORY_RETENTION_DAYS``, 365), adjustable. Nothing
deleted these rows before, so they grew for the life of the install (E1380):

* SLA reports with their files, the list of who got one, and the camera reports;
* bell messages (their outbox rows go with them) and the notification deliveries;
* the runs of connections, of automations and of an agent's scheduled scans;
* alerts that are resolved.

An alert that is still open stays, however old it is, and its year begins when it is
resolved. The values measured for a service level stay three months longer: a report of the
whole last year needs them, and it is made after that year is over.

What is still needed stays too, however short the time that is set (E1585): a report with a
mail that waits or is being sent, and the last scan runs of an agent.

Never here: the audit log (``app.services.audit_retention``), security events, evidence
archives and recordings. Nor incidents, closed ones either: the decision does not name them.

Same shape as ``app.services.webhook_retention``: at most 1,000 rows per committed batch, a
statement and lock timeout per batch, and a row that another transaction holds is skipped.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from time import monotonic
from typing import Any
from uuid import UUID

from sqlalchemy import ColumnElement, delete, exists, func, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import aliased

from app.models.agents import AgentScheduleRun
from app.models.alert_rules import Alert, AlertStatus
from app.models.analytics import AlertStatus as MetricAlertStatus
from app.models.analytics import AnalyticsAlert
from app.models.automation import AutomationExecutionRecord
from app.models.fabric import ConnectionRun
from app.models.notification import InAppNotification, NotificationDelivery
from app.models.sla import SLAReport, SLAReportDelivery, SLASnapshot
from app.modules.cameras.models import CameraReport
from app.services.event_retention import retention_cutoff

logger = logging.getLogger(__name__)

BATCH_SIZE = 1000
#: A table's part of one run: a full one leaves time for the tables after it, and the rest
#: goes the next day.
MAX_BATCHES = 50
RUN_BUDGET_SECONDS = 240

MEASURED_VALUES_LONGER = timedelta(days=92)

#: An agent keeps a report until the server has said that it is saved, however long it is away,
#: and sends those first when it is back. The run of a scan tells that it was saved before;
#: without it an old sighting counted as new. So a run goes once its agent has reported another
#: one so much later: by then it has sent the older ones again.
SENT_AGAIN_WITHIN = timedelta(days=1)
_later_run = aliased(AgentScheduleRun)
_REPORTED_SINCE = or_(
    AgentScheduleRun.agent_id.is_(None),
    exists().where(
        _later_run.agent_id == AgentScheduleRun.agent_id,
        _later_run.created_at > AgentScheduleRun.created_at + SENT_AGAIN_WITHIN,
    ),
)
#: A mail that waits for its turn, or that is being sent.
_MAIL_OPEN = SLAReportDelivery.state.in_(("pending", "retry", "sending"))


@dataclass(frozen=True)
class _Kept:
    """A table, since when a row of it is over, and which of its rows are."""

    name: str
    model: Any
    since: Any
    only: tuple[ColumnElement[bool], ...] = ()
    longer: timedelta = timedelta(0)


KEPT: tuple[_Kept, ...] = (
    _Kept("bell_messages", InAppNotification, InAppNotification.created_at),
    _Kept("notification_deliveries", NotificationDelivery, NotificationDelivery.sent_at),
    _Kept("connection_runs", ConnectionRun, ConnectionRun.created_at),
    _Kept("automation_runs", AutomationExecutionRecord, AutomationExecutionRecord.triggered_at),
    _Kept("scan_runs", AgentScheduleRun, AgentScheduleRun.started_at, (_REPORTED_SINCE,)),
    _Kept(
        "alerts",
        Alert,
        func.coalesce(Alert.resolved_at, Alert.last_occurrence_at),
        (Alert.status == AlertStatus.RESOLVED,),
    ),
    _Kept(
        "metric_alerts",
        AnalyticsAlert,
        func.coalesce(AnalyticsAlert.resolved_at, AnalyticsAlert.triggered_at),
        (AnalyticsAlert.status == MetricAlertStatus.RESOLVED,),
    ),
    _Kept("camera_reports", CameraReport, CameraReport.generated_at),
    _Kept("sla_report_deliveries", SLAReportDelivery, SLAReportDelivery.created_at, (~_MAIL_OPEN,)),
    _Kept(
        "sla_reports",
        SLAReport,
        SLAReport.generated_at,
        (~exists().where(SLAReportDelivery.report_id == SLAReport.id, _MAIL_OPEN),),
    ),
    _Kept("sla_values", SLASnapshot, SLASnapshot.recorded_at, longer=MEASURED_VALUES_LONGER),
)


def _remove_report_files(reports: Sequence[Any]) -> list[UUID]:
    """Delete the files of these reports, inside the report folder only. Answers the reports
    that may go: not one whose file is still there, as only its row says where that is."""
    from app.services.sla_reports import REPORTS_BASE_DIR

    done: list[UUID] = []
    for report_id, organization_id, file_path in reports:
        if not file_path:
            done.append(report_id)
            continue
        path = Path(file_path)
        folder = Path(REPORTS_BASE_DIR) / str(organization_id)
        try:
            if path.resolve().parent == folder.resolve():
                path.unlink(missing_ok=True)
            elif path.exists():
                logger.warning(
                    "The file of SLA report %s is not in the report folder: both are kept",
                    report_id,
                )
                continue
        except OSError as exc:
            logger.warning(
                "The file of SLA report %s could not be deleted (%s); it is tried again",
                report_id,
                type(exc).__name__,
            )
        else:
            done.append(report_id)
    return done


async def _prune(session: AsyncSession, kept: _Kept, conditions: list[Any], deadline: float) -> int:
    model = kept.model
    deleted = 0
    if model is SLAReport:
        return await _prune_reports(session, conditions, deadline)
    for _ in range(MAX_BATCHES):
        if monotonic() >= deadline:
            break
        async with session.begin():
            await session.execute(text("SET LOCAL statement_timeout = '10s'"))
            await session.execute(text("SET LOCAL lock_timeout = '1s'"))
            # Not sorted: few of these tables have an index on the time alone, and the old
            # rows are where a scan begins. Materialized, as in event_retention.
            victims = (
                select(model.id)
                .where(*conditions)
                .limit(BATCH_SIZE)
                .with_for_update(skip_locked=True)
                .cte(f"expired_{kept.name}_batch")
                .prefix_with("MATERIALIZED")
            )
            result = await session.execute(
                delete(model)
                .where(model.id.in_(select(victims.c.id)))
                .returning(model.id)
                .execution_options(synchronize_session=False)
            )
            rows = result.all()
        deleted += len(rows)
        if len(rows) < BATCH_SIZE:
            break
    return deleted


async def _prune_reports(session: AsyncSession, conditions: list[Any], deadline: float) -> int:
    """As :func:`_prune`, for reports with their files. One whose file could not be deleted
    stays for the next run, and the batches go on behind it."""
    deleted = 0
    behind: list[Any] = []
    for _ in range(MAX_BATCHES):
        if monotonic() >= deadline:
            break
        async with session.begin():
            await session.execute(text("SET LOCAL statement_timeout = '10s'"))
            await session.execute(text("SET LOCAL lock_timeout = '1s'"))
            found = await session.execute(
                select(SLAReport.id, SLAReport.organization_id, SLAReport.file_path)
                .where(*conditions, *behind)
                .order_by(SLAReport.id)
                .limit(BATCH_SIZE)
                .with_for_update(skip_locked=True)
            )
            rows = found.all()
            # The files first: stopped in between, the next run finds the reports again. The
            # other way round a file stays for good.
            gone = _remove_report_files(rows)
            await session.execute(
                delete(SLAReport)
                .where(SLAReport.id.in_(gone))
                .execution_options(synchronize_session=False)
            )
        deleted += len(gone)
        if len(rows) < BATCH_SIZE:
            break
        behind = [SLAReport.id > rows[-1].id]
    return deleted


async def prune_history(factory: async_sessionmaker[AsyncSession], days: int) -> dict[str, Any]:
    """Delete what has been over for more than ``days`` days, table by table.

    A table that fails (a lock, a slow disk) does not keep the others from their turn."""
    cutoff = retention_cutoff(days)
    deadline = monotonic() + RUN_BUDGET_SECONDS
    deleted: dict[str, int] = {}
    remaining: list[str] = []
    failed: list[str] = []
    async with factory() as session:
        for kept in KEPT:
            conditions = [*kept.only, kept.since < cutoff - kept.longer]
            try:
                deleted[kept.name] = await _prune(session, kept, conditions, deadline)
                async with session.begin():
                    await session.execute(text("SET LOCAL statement_timeout = '10s'"))
                    if (
                        await session.scalar(select(kept.model.id).where(*conditions).limit(1))
                        is not None
                    ):
                        remaining.append(kept.name)
            except Exception as exc:
                logger.warning(
                    "The clean-up of old %s failed: %s", kept.name, str(getattr(exc, "orig", exc))
                )
                failed.append(kept.name)
                await session.rollback()
    return {
        "success": not failed,
        "deleted": deleted,
        "cutoff_date": cutoff.isoformat(),
        "remaining_expired": remaining,
        "failed": failed,
        "complete": not remaining and not failed,
    }
