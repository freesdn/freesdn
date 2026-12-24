# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Unified Logs Endpoint
=====================================

The single source of truth for the chronological audit trail.
Aggregates audit logs + security events into one unified stream.

Endpoints:
  GET /logs              — paginated, filtered unified log list
  GET /logs/stats        — aggregate statistics + hourly histogram
  GET /logs/export/{fmt} — streaming JSON/CSV export
  GET /logs/health       — bird-eye system health overview

Other domains own their dedicated pages:
  /security/*     — failed logins, IP blocks, anomalies (SecurityPage)
  /correlation/*  — incidents, correlation rules (IncidentsPage)
  /audit/*        — audit trail drill-down (SecurityPage audit tab)
"""

from __future__ import annotations

import csv
import io
import json
import logging
import time
from collections.abc import AsyncIterator, Iterator, Sequence
from datetime import UTC, datetime, timedelta
from tempfile import SpooledTemporaryFile
from typing import IO, Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy import and_, case, desc, func, literal, or_, select, tuple_, union_all
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import get_current_active_user
from app.core.dependencies import is_unscoped_org_admin, org_scope_or_platform
from app.core.security_utils import csv_safe, escape_like
from app.db import get_session
from app.models import Site, User
from app.models.correlation import Incident
from app.models.security_audit import (
    AuditLogRecord,
    FailedLoginRecord,
    IPBlockRecord,
    SecurityAnomalyRecord,
    SecurityEventRecord,
)
from app.services.security_audit import counted

logger = logging.getLogger(__name__)

router = APIRouter()


# ═══════════════════════════════════════════════════════════════════════════════
# Schemas
# ═══════════════════════════════════════════════════════════════════════════════


class LogEntry(BaseModel):
    """Unified log entry returned to the UI."""

    id: str
    timestamp: str
    level: str  # debug | info | warning | error | critical | success
    source: str  # api | auth | device | database | system | user | network | scheduler
    message: str
    details: dict[str, Any] | None = None
    user_id: str | None = None
    user_email: str | None = None
    ip_address: str | None = None
    request_id: str | None = None
    duration_ms: float | None = None
    site_id: str | None = None
    site_name: str | None = None
    device_id: str | None = None
    device_name: str | None = None
    stack_trace: str | None = None


class LogListResponse(BaseModel):
    """Paginated log list."""

    items: list[LogEntry]
    total: int
    page: int
    per_page: int
    pages: int


class HourlyBucket(BaseModel):
    # ``hour`` is HH:MM alone, which a range of several days has once per day; ``start``
    # says which hour it is (E631).
    hour: str
    start: datetime
    count: int
    errors: int


class LogStatsResponse(BaseModel):
    """Aggregate statistics for the log viewer."""

    total: int
    by_level: dict[str, int]
    by_source: dict[str, int]
    by_hour: list[HourlyBucket]
    error_rate: float
    avg_duration_ms: float | None


# ── Health / bird-eye overview model ─────────────────────────────────────────


class SystemHealthResponse(BaseModel):
    """Top-level bird-eye overview for the log dashboard."""

    # Core metrics
    total_events_24h: int
    total_events_7d: int
    error_count_24h: int
    warning_count_24h: int
    critical_count_24h: int
    success_rate: float  # percentage 0-100

    # Security posture
    # null: not counted (these two belong to no organization)
    failed_logins_24h: int | None
    active_ip_blocks: int | None
    unresolved_anomalies: int
    open_incidents: int

    # Trend (compared to previous period)
    event_trend: float  # percentage change vs prior period
    error_trend: float

    # Recent critical items needing attention
    needs_attention: list[dict[str, Any]]  # [{type, id, title, severity, timestamp}]

    # Throughput
    avg_response_ms: float | None
    p95_response_ms: float | None

    # By-day histogram (7 days)
    daily_histogram: list[dict[str, Any]]  # [{date, total, errors, warnings}]


# ═══════════════════════════════════════════════════════════════════════════════
# Mapping helpers — translate audit/security rows → LogEntry
# ═══════════════════════════════════════════════════════════════════════════════

# Action → level mapping
_ACTION_LEVEL: dict[str, str] = {
    "create": "success",
    "update": "info",
    "delete": "warning",
    "login": "success",
    "logout": "info",
    "login_failed": "error",
    "password_change": "info",
    "enable": "success",
    "disable": "warning",
    "adopt": "success",
    "provision": "info",
    "reboot": "warning",
    "upgrade": "info",
    "sync": "info",
    "export": "info",
    "import": "info",
    "backup": "info",
    "restore": "warning",
    "sessions_ended": "warning",
}

# Action → source mapping
_ACTION_SOURCE: dict[str, str] = {
    "login": "auth",
    "logout": "auth",
    "login_failed": "auth",
    "password_change": "auth",
    "password_reset": "auth",
    "mfa_enable": "auth",
    "mfa_disable": "auth",
    "mfa_verify": "auth",
    "mfa_change": "auth",
    "sessions_ended": "auth",
    "adopt": "device",
    "provision": "device",
    "reboot": "device",
    "upgrade": "device",
    "locate": "device",
    "sync": "scheduler",
    "backup": "system",
    "restore": "system",
    "export": "system",
    "import": "system",
}

# Resource type → source
_RESOURCE_SOURCE: dict[str, str] = {
    "user": "user",
    "role": "user",
    "permission": "user",
    "device": "device",
    "controller": "device",
    "firmware": "device",
    "network": "network",
    "client": "network",
    "site": "api",
    "organization": "api",
    "alert": "system",
    "alert_rule": "system",
    "automation": "scheduler",
    "integration": "api",
    "webhook": "api",
    "api_key": "auth",
    "session": "auth",
    "config": "system",
    "settings": "system",
    "camera": "device",
    "nvr": "device",
}

# Security event type → level
_SEC_LEVEL: dict[str, str] = {
    "login_success": "success",
    "login_failed": "error",
    "logout": "info",
    "password_change": "info",
    "password_reset": "info",
    "password_reset_request": "info",
    "mfa_enabled": "success",
    "mfa_disabled": "warning",
    "mfa_failed": "error",
    "api_key_created": "info",
    "api_key_revoked": "warning",
    "api_key_used": "debug",
    "account_locked": "critical",
    "account_unlocked": "info",
    "suspicious_activity": "critical",
    "permission_escalation": "critical",
    "unauthorized_access": "error",
    "session_created": "debug",
    "session_revoked": "info",
    "brute_force_attempt": "critical",
}
#: The level of a security event type that has none above.
_SEC_LEVEL_OTHER = "warning"


def _level_for_audit(row: AuditLogRecord) -> str:
    """Derive log level from an audit record."""
    if row.status == "error" or row.error_message:
        return "error"
    if row.status == "failure":
        return "warning"
    return _ACTION_LEVEL.get(row.action, "info")


#: The levels the log viewer filters on (``level`` query parameter).
_LEVELS = ("debug", "info", "warning", "error", "critical", "success")


def _level_column(column: Any, levels: dict[str, str], other: str, *first: Any) -> Any:
    """A mapping of values to levels as SQL, ``other`` for a value it does not name."""
    named = [
        (column.in_([value for value, of in levels.items() if of == level]), level)
        for level in _LEVELS
        if level != other and level in levels.values()
    ]
    return case(*first, *named, else_=other)


def _audit_level_column() -> Any:
    """``_level_for_audit`` as SQL, so that a filter finds the rows shown with a level."""
    failed = or_(
        AuditLogRecord.status == "error",
        func.coalesce(AuditLogRecord.error_message, "") != "",
    )
    return _level_column(
        AuditLogRecord.action,
        _ACTION_LEVEL,
        "info",
        (failed, "error"),
        (AuditLogRecord.status == "failure", "warning"),
    )


def _security_level_column() -> Any:
    """The level ``_security_to_log`` shows, as SQL."""
    return _level_column(SecurityEventRecord.event_type, _SEC_LEVEL, _SEC_LEVEL_OTHER)


def _audit_source(action: Any, resource_type: Any) -> str:
    """A row's one source: its action's, else its resource type's, else ``api``."""
    return _ACTION_SOURCE.get(action) or _RESOURCE_SOURCE.get(resource_type) or "api"


def _audit_source_column() -> Any:
    """``_audit_source`` as SQL, so that a filter finds the rows shown with a source."""
    named = [
        (column.in_([value for value, of in sources.items() if of == source]), source)
        for column, sources in (
            (AuditLogRecord.action, _ACTION_SOURCE),
            (AuditLogRecord.resource_type, _RESOURCE_SOURCE),
        )
        for source in dict.fromkeys(sources.values())
    ]
    return case(*named, else_="api")


def _source_for_audit(row: AuditLogRecord) -> str:
    """Derive log source from an audit record."""
    return _audit_source(row.action, row.resource_type)


def _message_for_audit(row: AuditLogRecord) -> str:
    """Build a human-readable message from an audit record."""
    action = (row.action or "").replace("_", " ").title()
    resource = (row.resource_type or "").replace("_", " ").title()
    name = row.resource_name or (row.resource_id[:8] if row.resource_id else "")
    actor = row.actor_name or row.actor_email or (row.actor_id[:8] if row.actor_id else "system")
    status_suffix = f" — {row.error_message}" if row.error_message else ""
    return f"{actor} · {action} {resource}{' ' + name if name else ''}{status_suffix}"


def _audit_to_log(row: AuditLogRecord) -> LogEntry:
    """Convert an AuditLogRecord to a unified LogEntry."""
    details: dict[str, Any] = {}
    if row.changes:
        details["changes"] = row.changes
    if row.request_method:
        details["method"] = row.request_method
    if row.request_path:
        details["path"] = row.request_path
    if row.response_code:
        details["status_code"] = row.response_code
    if row.extra_metadata:
        details.update(row.extra_metadata)

    return LogEntry(
        id=str(row.id),
        timestamp=row.timestamp.isoformat() if row.timestamp else "",
        level=_level_for_audit(row),
        source=_source_for_audit(row),
        message=_message_for_audit(row),
        details=details or None,
        user_id=row.actor_id,
        user_email=row.actor_email,
        ip_address=row.ip_address,
        request_id=row.request_id,
        duration_ms=row.response_time_ms,
        site_id=str(row.site_id) if row.site_id else None,
        device_id=row.resource_id
        if row.resource_type in ("device", "controller", "camera", "nvr")
        else None,
        device_name=row.resource_name
        if row.resource_type in ("device", "controller", "camera", "nvr")
        else None,
        stack_trace=row.error_message
        if row.status == "error" and row.error_message and len(row.error_message) > 80
        else None,
    )


def _security_to_log(row: SecurityEventRecord) -> LogEntry:
    """Convert a SecurityEventRecord to a unified LogEntry."""
    etype = row.event_type or ""
    level = _SEC_LEVEL.get(etype, _SEC_LEVEL_OTHER)
    label = etype.replace("_", " ").title()
    details = row.details if row.details else None

    user = row.user_email or (str(row.user_id)[:8] if row.user_id else "unknown")
    msg = f"{user} · {label}"
    if not row.success:
        msg += " (failed)"

    return LogEntry(
        id=str(row.id),
        timestamp=row.timestamp.isoformat() if row.timestamp else "",
        level=level,
        source="auth",
        message=msg,
        details=details,
        user_id=str(row.user_id) if row.user_id else None,
        user_email=row.user_email,
        ip_address=row.ip_address,
    )


# ═══════════════════════════════════════════════════════════════════════════════
# The two tables as one list
# ═══════════════════════════════════════════════════════════════════════════════


def _log_filters(
    current_user: User,
    *,
    level: str | None,
    source: str | None,
    search: str | None,
    start_date: datetime | None,
    end_date: datetime | None,
    site_id: str | None,
) -> tuple[Any, Any]:
    """The WHERE clauses for the audit logs and for the security events."""
    # scope-aware platform decision — a scoped super_admin key (without
    # org_filter=None (platform-wide) is allowed ONLY for an UNSCOPED
    # super_admin. A scoped key or org user is confined to its own org; a
    # non-unscoped caller with no org fails closed (org_scope_or_platform raises).
    # This prevents a scoped super_admin key (organization_id None) from falling
    # through to an unfiltered cross-tenant audit/security/log query.
    org_filter = org_scope_or_platform(current_user)
    # An unknown level added no condition, so a typo listed every row (lab,
    # 2026-12-10: level=bogus answered all 3271).
    if level is not None and level not in _LEVELS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"level must be one of: {', '.join(_LEVELS)}",
        )

    # ── Build audit query ────────────────────────────────────
    audit_conditions: list[Any] = []
    if org_filter:
        audit_conditions.append(AuditLogRecord.organization_id == org_filter)
    if start_date:
        audit_conditions.append(AuditLogRecord.timestamp >= start_date)
    if end_date:
        audit_conditions.append(AuditLogRecord.timestamp <= end_date)
    # the site selector was a no-op on the log list. AuditLogRecord
    # has site_id, so narrow audit rows to the selected site.
    if site_id:
        audit_conditions.append(AuditLogRecord.site_id == site_id)
    if search:
        escaped = escape_like(search)
        pattern = f"%{escaped}%"
        audit_conditions.append(
            or_(
                AuditLogRecord.action.ilike(pattern, escape="\\"),
                AuditLogRecord.resource_type.ilike(pattern, escape="\\"),
                AuditLogRecord.resource_name.ilike(pattern, escape="\\"),
                AuditLogRecord.actor_name.ilike(pattern, escape="\\"),
                AuditLogRecord.actor_email.ilike(pattern, escape="\\"),
                AuditLogRecord.ip_address.ilike(pattern, escape="\\"),
                AuditLogRecord.request_path.ilike(pattern, escape="\\"),
                AuditLogRecord.error_message.ilike(pattern, escape="\\"),
            )
        )

    # Source filter: the source each row is shown with. "api" missed the rows that are API
    # only because nothing else fits, and a login by a user was found under "user" too.
    if source:
        audit_conditions.append(_audit_source_column() == source)

    # Level filter: the level each row is shown with. "warning" found only failures,
    # though deletes and reboots are shown as warnings, and "info" filtered nothing.
    if level:
        audit_conditions.append(_audit_level_column() == level)

    audit_where = and_(*audit_conditions) if audit_conditions else True

    # ── Build security query ─────────────────────────────────
    sec_conditions: list[Any] = []
    # Cross-tenant isolation: SecurityEventRecord HAS organization_id
    # but logs.py never filtered by it — an org_admin saw security
    # events (failed logins, suspicious activity, MFA failures) from
    # ALL organizations. Mirror the audit filter.
    if org_filter:
        sec_conditions.append(SecurityEventRecord.organization_id == org_filter)
    if start_date:
        sec_conditions.append(SecurityEventRecord.timestamp >= start_date)
    if end_date:
        sec_conditions.append(SecurityEventRecord.timestamp <= end_date)
    if search:
        escaped = escape_like(search)
        pattern = f"%{escaped}%"
        sec_conditions.append(
            or_(
                SecurityEventRecord.event_type.ilike(pattern, escape="\\"),
                SecurityEventRecord.user_email.ilike(pattern, escape="\\"),
                SecurityEventRecord.ip_address.ilike(pattern, escape="\\"),
            )
        )
    # Source filter — security events are always "auth"
    if source and source != "auth":
        sec_conditions.append(literal(False))
    # SecurityEventRecord has no site_id, so when a site is
    # selected exclude security events entirely rather than showing org-wide
    # ones alongside site-scoped audit rows.
    if site_id:
        sec_conditions.append(literal(False))
    # Level filter for security
    if level:
        sec_conditions.append(_security_level_column() == level)

    sec_where = and_(*sec_conditions) if sec_conditions else True
    return audit_where, sec_where


async def _places(
    session: AsyncSession,
    audit_where: Any,
    sec_where: Any,
    *,
    limit: int,
    offset: int = 0,
    after: Any = None,
) -> Sequence[Any]:
    """Where the rows of one page are: ``(timestamp, kind, id)``, newest first.

    One query over both tables. The page's offset used to be applied to each table on
    its own, so from the second page on rows were missing and others came twice.
    ``kind`` is 0 for an audit log and 1 for a security event; with the id it gives rows
    of the same moment one order, and ``after`` (a place) continues behind it.
    """
    parts = []
    for kind, model, where in (
        (0, AuditLogRecord, audit_where),
        (1, SecurityEventRecord, sec_where),
    ):
        part = select(
            model.timestamp.label("at"), literal(kind).label("kind"), model.id.label("row_id")
        ).where(where)
        if after is not None:
            # Each of these starts at its place in the index on the timestamp. The same
            # written with OR read the table from its newest row for every batch.
            at = literal(after.at, model.timestamp.type)
            if kind == after.kind:
                row_id = literal(after.row_id, model.id.type)
                part = part.where(tuple_(model.timestamp, model.id) < tuple_(at, row_id))
            else:
                part = part.where(
                    model.timestamp <= at if kind < after.kind else model.timestamp < at
                )
        # No page needs more of one table than all rows up to its own end.
        parts.append(part.order_by(model.timestamp.desc(), model.id.desc()).limit(offset + limit))
    both = union_all(*parts).subquery()
    result = await session.execute(
        select(both.c.at, both.c.kind, both.c.row_id)
        .order_by(both.c.at.desc(), both.c.kind.desc(), both.c.row_id.desc())
        .offset(offset)
        .limit(limit)
    )
    return result.all()


async def _entries_at(session: AsyncSession, places: Sequence[Any]) -> list[LogEntry]:
    """The log entries at these places, in their order."""
    rows: dict[tuple[int, UUID], Any] = {}
    for kind, model in ((0, AuditLogRecord), (1, SecurityEventRecord)):
        ids = [place.row_id for place in places if place.kind == kind]
        if ids:
            found = await session.execute(select(model).where(model.id.in_(ids)))
            rows.update({(kind, row.id): row for row in found.scalars()})

    # Resolve site names for the audit rows in a single query (no N+1).
    # Only audit rows carry a site_id; security events are not site-scoped.
    site_name_map: dict[str, str] = {}
    site_ids = {str(row.site_id) for (kind, _), row in rows.items() if kind == 0 and row.site_id}
    if site_ids:
        site_name_rows = (
            await session.execute(select(Site.id, Site.name).where(Site.id.in_(site_ids)))
        ).all()
        site_name_map = {str(sid): name for sid, name in site_name_rows}

    entries: list[LogEntry] = []
    for place in places:
        row = rows.get((place.kind, place.row_id))
        if row is None:  # deleted by the retention between the two queries
            continue
        entry = _audit_to_log(row) if place.kind == 0 else _security_to_log(row)
        if entry.site_id:
            entry.site_name = site_name_map.get(entry.site_id)
        entries.append(entry)
    return entries


# ═══════════════════════════════════════════════════════════════════════════════
# GET /logs: paginated, filtered log list
# ═══════════════════════════════════════════════════════════════════════════════


@router.get("/", response_model=LogListResponse)
async def list_logs(
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=200),
    # All filter params capped so a 5 KB ``search`` doesn't reach
    # the LIKE builder and a 5 KB ``level``/``source`` doesn't sit
    # in the request middleware logs uselessly.
    level: str | None = Query(
        None,
        max_length=32,
        description="Filter by level: debug|info|warning|error|critical|success",
    ),
    source: str | None = Query(
        None,
        max_length=32,
        description="Filter by source: api|auth|device|database|system|user|network|scheduler",
    ),
    search: str | None = Query(None, max_length=256, description="Full-text search in messages"),
    start_date: datetime | None = Query(None, description="Start of time window (ISO 8601)"),
    end_date: datetime | None = Query(None, description="End of time window (ISO 8601)"),
    site_id: str | None = Query(
        None,
        max_length=64,
        description="Filter by site (audit logs only; security events are not site-scoped)",
    ),
) -> Any:
    """
    Unified log viewer: merges audit logs and security events into a single
    chronological stream with level/source/search filtering.

    Requires admin privileges.
    """
    if not is_unscoped_org_admin(current_user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Admin privileges required"
        )

    audit_where, sec_where = _log_filters(
        current_user,
        level=level,
        source=source,
        search=search,
        start_date=start_date,
        end_date=end_date,
        site_id=site_id,
    )

    # ── Count totals ─────────────────────────────────────────
    audit_count_q = select(func.count(AuditLogRecord.id)).where(audit_where)
    sec_count_q = select(func.count(SecurityEventRecord.id)).where(sec_where)

    audit_total = (await session.scalar(audit_count_q)) or 0
    sec_total = (await session.scalar(sec_count_q)) or 0
    total = audit_total + sec_total

    pages = max(1, (total + per_page - 1) // per_page)
    offset = (page - 1) * per_page

    places = await _places(session, audit_where, sec_where, limit=per_page, offset=offset)

    return LogListResponse(
        items=await _entries_at(session, places),
        total=total,
        page=page,
        per_page=per_page,
        pages=pages,
    )


# ═══════════════════════════════════════════════════════════════════════════════
# GET /logs/stats  — aggregate statistics + hourly histogram
# ═══════════════════════════════════════════════════════════════════════════════


@router.get("/stats", response_model=LogStatsResponse)
async def get_log_stats(
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
    hours: int = Query(24, ge=1, le=720, description="Look-back window in hours"),
    site_id: str | None = Query(None, description="Filter by site"),
) -> Any:
    """
    Return aggregate stats for the log viewer dashboard:
    totals, level distribution, source distribution, hourly histogram.
    """
    if not is_unscoped_org_admin(current_user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Admin privileges required"
        )

    cutoff = datetime.now(UTC) - timedelta(hours=hours)
    # scope-aware platform decision — a scoped super_admin key (without
    # org_filter=None (platform-wide) is allowed ONLY for an UNSCOPED
    # super_admin. A scoped key or org user is confined to its own org; a
    # non-unscoped caller with no org fails closed (org_scope_or_platform raises).
    # This prevents a scoped super_admin key (organization_id None) from falling
    # through to an unfiltered cross-tenant audit/security/log query.
    org_filter = org_scope_or_platform(current_user)

    # ── Audit stats ──────────────────────────────────────────
    audit_conds = [AuditLogRecord.timestamp >= cutoff]
    if org_filter:
        audit_conds.append(AuditLogRecord.organization_id == org_filter)
    if site_id:
        audit_conds.append(AuditLogRecord.site_id == site_id)
    audit_where = and_(*audit_conds)

    # Total + avg duration
    agg = await session.execute(
        select(
            func.count(AuditLogRecord.id).label("cnt"),
            func.avg(AuditLogRecord.response_time_ms).label("avg_ms"),
        ).where(audit_where)
    )
    agg_row = agg.one()
    audit_total = agg_row.cnt or 0
    avg_ms = float(agg_row.avg_ms) if agg_row.avg_ms else None

    # By the level each row shows in the list
    level_rows = (
        await session.execute(
            select(_audit_level_column().label("lvl"), func.count(AuditLogRecord.id))
            .where(audit_where)
            .group_by("lvl")
        )
    ).all()

    # By action and resource type, for the source each row shows in the list
    source_rows = (
        await session.execute(
            select(
                AuditLogRecord.action,
                AuditLogRecord.resource_type,
                func.count(AuditLogRecord.id),
            )
            .where(audit_where)
            .group_by(AuditLogRecord.action, AuditLogRecord.resource_type)
        )
    ).all()

    # Hourly audit histogram
    audit_hourly = (
        await session.execute(
            select(
                func.date_trunc("hour", AuditLogRecord.timestamp).label("h"),
                func.count(AuditLogRecord.id).label("cnt"),
                func.count(
                    case(
                        (
                            or_(
                                AuditLogRecord.status == "error",
                                AuditLogRecord.error_message.isnot(None),
                            ),
                            1,
                        ),
                    )
                ).label("errs"),
            )
            .where(audit_where)
            .group_by("h")
            .order_by("h")
        )
    ).all()

    # ── Security stats ───────────────────────────────────────
    # Cross-tenant isolation: apply same org_filter used for audit
    # rows. Without this, org_admin stats counted security events
    # platform-wide.
    sec_conds: list[Any] = [SecurityEventRecord.timestamp >= cutoff]
    if org_filter:
        sec_conds.append(SecurityEventRecord.organization_id == org_filter)
    # A security event belongs to no site: the list leaves them out when one is selected,
    # and these numbers stand above that list.
    if site_id:
        sec_conds.append(literal(False))
    sec_where = and_(*sec_conds)

    sec_total_val = (
        await session.scalar(select(func.count(SecurityEventRecord.id)).where(sec_where))
    ) or 0

    sec_type_rows = (
        await session.execute(
            select(SecurityEventRecord.event_type, func.count(SecurityEventRecord.id))
            .where(sec_where)
            .group_by(SecurityEventRecord.event_type)
        )
    ).all()

    sec_hourly = (
        await session.execute(
            select(
                func.date_trunc("hour", SecurityEventRecord.timestamp).label("h"),
                func.count(SecurityEventRecord.id).label("cnt"),
                func.count(
                    case(
                        (SecurityEventRecord.success == False, 1),  # noqa: E712
                    )
                ).label("errs"),
            )
            .where(sec_where)
            .group_by("h")
            .order_by("h")
        )
    ).all()

    # ── Aggregate ────────────────────────────────────────────
    total = audit_total + sec_total_val

    # Level distribution
    by_level: dict[str, int] = {
        "debug": 0,
        "info": 0,
        "warning": 0,
        "error": 0,
        "critical": 0,
        "success": 0,
    }
    for lvl, cnt in level_rows:
        by_level[lvl] = by_level.get(lvl, 0) + cnt
    for etype, cnt in sec_type_rows:
        lvl = _SEC_LEVEL.get(etype, _SEC_LEVEL_OTHER)
        by_level[lvl] = by_level.get(lvl, 0) + cnt

    # Source distribution
    # Each row once, under the source the list shows for it. Counting every row
    # by its action and again by its resource type doubled the audit rows: on the
    # lab ``api`` alone (967) exceeded the total (966).
    by_source: dict[str, int] = {}
    for action, rtype, cnt in source_rows:
        src = _audit_source(action, rtype)
        by_source[src] = by_source.get(src, 0) + cnt
    for _etype, cnt in sec_type_rows:
        by_source["auth"] = by_source.get("auth", 0) + cnt

    # Hourly histogram: merge audit + security buckets by the hour itself. By its clock
    # time, 14:00 of every day in the window was one bar, and the last 24 hours began at
    # midnight, today's hours before yesterday's (E631).
    hourly_map: dict[datetime, dict[str, int]] = {}
    for h, cnt, errs in (*audit_hourly, *sec_hourly):
        bucket = hourly_map.setdefault(h.astimezone(UTC), {"count": 0, "errors": 0})
        bucket["count"] += cnt
        bucket["errors"] += errs

    by_hour = [
        HourlyBucket(
            hour=start.strftime("%H:%M"), start=start, count=v["count"], errors=v["errors"]
        )
        for start, v in sorted(hourly_map.items())
    ]

    error_count = by_level.get("error", 0) + by_level.get("critical", 0)
    error_rate = round(error_count / total * 100, 2) if total else 0.0

    return LogStatsResponse(
        total=total,
        by_level=by_level,
        by_source=by_source,
        by_hour=by_hour,
        error_rate=error_rate,
        avg_duration_ms=round(avg_ms, 1) if avg_ms else None,
    )


# ═══════════════════════════════════════════════════════════════════════════════
# GET /logs/export/{format}  — streaming export
# ═══════════════════════════════════════════════════════════════════════════════


@router.get("/export/{fmt}")
async def export_logs(
    fmt: str,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
    level: str | None = Query(None, max_length=32),
    source: str | None = Query(None, max_length=32),
    search: str | None = Query(None, max_length=256),
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    site_id: str | None = Query(None, max_length=64),
) -> Any:
    """
    Export logs as JSON or CSV: the rows the list's filters match, each once, newest first.

    An export that reaches one of its limits ends there, a complete file of the newest
    rows, and the answer has the header ``X-Export-Truncated: true``. Narrow the filters or
    export the time before its last row for the rest.

    Path params:
      fmt: "json" | "csv"
    """
    if fmt not in ("json", "csv"):
        raise HTTPException(status_code=400, detail="Format must be json or csv")

    if not is_unscoped_org_admin(current_user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Admin privileges required"
        )

    audit_where, sec_where = _log_filters(
        current_user,
        level=level,
        source=source,
        search=search,
        start_date=start_date,
        end_date=end_date,
        site_id=site_id,
    )
    # Written in full before the answer starts: a failure halfway is then an error and not
    # a file that ends early, and a slow download holds no database connection. The limits
    # keep it off the memory the server needs, and its start within a proxy's 60 seconds.
    file: IO[bytes] = SpooledTemporaryFile(max_size=_EXPORT_IN_MEMORY)  # noqa: SIM115
    started = time.monotonic()
    truncated = False

    async def batches() -> AsyncIterator[list[LogEntry]]:
        nonlocal truncated
        rows = 0
        async for batch in _export_batches(session, audit_where, sec_where):
            if (
                rows >= _EXPORT_MAX_ROWS
                or file.tell() >= _EXPORT_MAX_BYTES
                or time.monotonic() - started >= _EXPORT_MAX_SECONDS
            ):
                truncated = True
                return
            rows += len(batch)
            yield batch

    parts = _csv_parts if fmt == "csv" else _json_parts
    try:
        async for part in parts(batches()):
            file.write(part)
    except BaseException:
        file.close()
        raise

    now_str = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    headers = {"Content-Disposition": f"attachment; filename=freesdn_logs_{now_str}.{fmt}"}
    if truncated:
        headers["X-Export-Truncated"] = "true"
    return StreamingResponse(
        _file_parts(file),
        media_type="text/csv" if fmt == "csv" else "application/json",
        headers=headers,
    )


# Rows read from the database at a time for an export.
_EXPORT_BATCH = 1000
# An export larger than this goes to a file in /tmp while it is written. In the shipped
# containers that is memory too, counted against the server's limit (768 MB in lite).
_EXPORT_IN_MEMORY = 8 * 1024 * 1024
# Where an export ends, looked at after every batch.
_EXPORT_MAX_ROWS = 50_000
_EXPORT_MAX_BYTES = 32 * 1024 * 1024
_EXPORT_MAX_SECONDS = 40

_CSV_FIELDS = (
    "timestamp",
    "level",
    "source",
    "message",
    "user_email",
    "ip_address",
    "request_id",
    "duration_ms",
    "site_name",
    "device_name",
)


async def _export_batches(
    session: AsyncSession, audit_where: Any, sec_where: Any
) -> AsyncIterator[list[LogEntry]]:
    """Every matching row, each batch starting after the last row of the one before."""
    after: Any = None
    while True:
        places = await _places(session, audit_where, sec_where, limit=_EXPORT_BATCH, after=after)
        if not places:
            return
        yield await _entries_at(session, places)
        after = places[-1]


def _file_parts(file: IO[bytes]) -> Iterator[bytes]:
    with file:
        file.seek(0)
        while part := file.read(64 * 1024):
            yield part


async def _csv_parts(batches: AsyncIterator[list[LogEntry]]) -> AsyncIterator[bytes]:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=_CSV_FIELDS)
    writer.writeheader()
    yield buf.getvalue().encode()
    async for batch in batches:
        buf.seek(0)
        buf.truncate()
        for entry in batch:
            # neutralize CSV formula injection on every cell.
            writer.writerow({k: csv_safe(getattr(entry, k) or "") for k in _CSV_FIELDS})
        yield buf.getvalue().encode()


async def _json_parts(batches: AsyncIterator[list[LogEntry]]) -> AsyncIterator[bytes]:
    empty = True
    async for batch in batches:
        for entry in batch:
            text = json.dumps(entry.model_dump(exclude_none=True), indent=2)
            yield (("[\n  " if empty else ",\n  ") + text.replace("\n", "\n  ")).encode()
            empty = False
    yield b"[]" if empty else b"\n]"


# ═══════════════════════════════════════════════════════════════════════════════
# GET /logs/health  — bird-eye system overview
# ═══════════════════════════════════════════════════════════════════════════════


@router.get("/health", response_model=SystemHealthResponse)
async def get_system_health(
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    """
    Bird-eye-view dashboard: top-level system health across all log sources.
    Shows 24h/7d metrics, trends, security posture, and items needing attention.
    """
    if not is_unscoped_org_admin(current_user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Admin privileges required"
        )

    now = datetime.now(UTC)
    cutoff_24h = now - timedelta(hours=24)
    cutoff_7d = now - timedelta(days=7)
    cutoff_prior_24h = cutoff_24h - timedelta(hours=24)  # for trend

    # scope-aware platform decision — a scoped super_admin key (without
    # org_filter=None (platform-wide) is allowed ONLY for an UNSCOPED
    # super_admin. A scoped key or org user is confined to its own org; a
    # non-unscoped caller with no org fails closed (org_scope_or_platform raises).
    # This prevents a scoped super_admin key (organization_id None) from falling
    # through to an unfiltered cross-tenant audit/security/log query.
    org_filter = org_scope_or_platform(current_user)

    # ── 24h audit counts ──
    audit_24h_conds = [AuditLogRecord.timestamp >= cutoff_24h]
    if org_filter:
        audit_24h_conds.append(AuditLogRecord.organization_id == org_filter)

    audit_24h_q = select(
        func.count(AuditLogRecord.id).label("total"),
        func.count(
            case(
                (or_(AuditLogRecord.status == "error", AuditLogRecord.error_message.isnot(None)), 1)
            )
        ).label("errors"),
        func.count(case((AuditLogRecord.status == "failure", 1))).label("warnings"),
        func.avg(AuditLogRecord.response_time_ms).label("avg_ms"),
        func.percentile_cont(0.95).within_group(AuditLogRecord.response_time_ms).label("p95_ms"),
    ).where(and_(*audit_24h_conds))
    a24 = (await session.execute(audit_24h_q)).one()

    # ── 7d audit count ──
    audit_7d_total = (
        await session.scalar(
            select(func.count(AuditLogRecord.id)).where(
                and_(AuditLogRecord.timestamp >= cutoff_7d, *(audit_24h_conds[1:]))
            )
        )
    ) or 0

    # ── Prior 24h audit count for trend ──
    audit_prior_conds = [
        AuditLogRecord.timestamp >= cutoff_prior_24h,
        AuditLogRecord.timestamp < cutoff_24h,
    ]
    if org_filter:
        audit_prior_conds.append(AuditLogRecord.organization_id == org_filter)
    prior_24h_total = (
        await session.scalar(select(func.count(AuditLogRecord.id)).where(and_(*audit_prior_conds)))
    ) or 0
    prior_24h_errors = (
        await session.scalar(
            select(func.count(AuditLogRecord.id)).where(
                and_(
                    *audit_prior_conds,
                    or_(AuditLogRecord.status == "error", AuditLogRecord.error_message.isnot(None)),
                )
            )
        )
    ) or 0

    # ── Security event counts: 24h, the 24h before, 7d ──
    # Apply same org filter as audit. Without it, org_admin's
    # health dashboard counted platform-wide critical events.
    sec_24h_conds = [SecurityEventRecord.timestamp >= cutoff_24h]
    if org_filter:
        sec_24h_conds.append(SecurityEventRecord.organization_id == org_filter)
    # The same periods as for the audit logs. The seven days had the security events of
    # one, and the trend compared a day with them to a day without.
    sec_totals = (
        await session.execute(
            select(
                func.count(case((SecurityEventRecord.timestamp >= cutoff_24h, 1))).label("day"),
                func.count(
                    case(
                        (
                            and_(
                                SecurityEventRecord.timestamp >= cutoff_prior_24h,
                                SecurityEventRecord.timestamp < cutoff_24h,
                            ),
                            1,
                        )
                    )
                ).label("day_before"),
                func.count(SecurityEventRecord.id).label("week"),
            ).where(SecurityEventRecord.timestamp >= cutoff_7d, *sec_24h_conds[1:])
        )
    ).one()
    sec_24h_critical = (
        await session.scalar(
            select(func.count(SecurityEventRecord.id)).where(
                and_(
                    *sec_24h_conds,
                    SecurityEventRecord.event_type.in_(
                        [k for k, v in _SEC_LEVEL.items() if v == "critical"]
                    ),
                )
            )
        )
    ) or 0

    total_24h = (a24.total or 0) + sec_totals.day
    error_24h = a24.errors or 0
    warning_24h = a24.warnings or 0
    critical_24h = sec_24h_critical

    # Trends
    prior_total = prior_24h_total + sec_totals.day_before
    event_trend = round(((total_24h - prior_total) / max(prior_total, 1)) * 100, 1)
    error_trend = round(((error_24h - prior_24h_errors) / max(prior_24h_errors, 1)) * 100, 1)

    success_rate = round(((total_24h - error_24h - critical_24h) / max(total_24h, 1)) * 100, 1)

    # ── Security posture ──
    # org_admin callers must NOT see platform-wide security
    # data. FailedLoginRecord / IPBlockRecord carry no tenant key (pre-auth /
    # platform-level), so they stay null for non-super-admins; the rest are
    # org-scoped via org_filter.
    failed_logins_24h: int | None = None
    active_blocks: int | None = None
    if not org_filter:
        failed_logins_24h = await counted(
            session,
            select(func.count(FailedLoginRecord.id)).where(
                FailedLoginRecord.timestamp >= cutoff_24h
            ),
        )
        active_blocks = await counted(
            session,
            select(func.count(IPBlockRecord.id)).where(IPBlockRecord.is_active.is_(True)),
        )

    anomaly_conds = [SecurityAnomalyRecord.resolved == False]  # noqa: E712
    if org_filter:
        anomaly_conds.append(SecurityAnomalyRecord.organization_id == org_filter)
    unresolved_anomalies = (
        await session.scalar(select(func.count(SecurityAnomalyRecord.id)).where(*anomaly_conds))
    ) or 0

    incident_conds = [Incident.status.in_(["open", "investigating", "mitigating"])]
    if org_filter:
        incident_conds.append(Incident.organization_id == org_filter)
    open_incidents = (
        await session.scalar(select(func.count(Incident.id)).where(*incident_conds))
    ) or 0

    # ── Needs attention: critical/unresolved items ──
    needs_attention: list[dict[str, Any]] = []

    # Recent critical security events
    critical_sec = (
        (
            await session.execute(
                select(SecurityEventRecord)
                .where(
                    and_(
                        SecurityEventRecord.timestamp >= cutoff_24h,
                        SecurityEventRecord.event_type.in_(
                            [k for k, v in _SEC_LEVEL.items() if v == "critical"]
                        ),
                        # org-scope for non-super-admin callers
                        *(
                            [SecurityEventRecord.organization_id == org_filter]
                            if org_filter
                            else []
                        ),
                    )
                )
                .order_by(desc(SecurityEventRecord.timestamp))
                .limit(5)
            )
        )
        .scalars()
        .all()
    )
    for s in critical_sec:
        needs_attention.append(
            {
                "type": "security",
                "id": str(s.id),
                "title": f"{(s.event_type or '').replace('_', ' ').title()} — {s.user_email or s.ip_address or 'Unknown'}",
                "severity": "critical",
                "timestamp": s.timestamp.isoformat() if s.timestamp else "",
            }
        )

    # Recent error audit logs
    error_audits = (
        (
            await session.execute(
                select(AuditLogRecord)
                .where(
                    and_(
                        AuditLogRecord.timestamp >= cutoff_24h,
                        or_(
                            AuditLogRecord.status == "error",
                            AuditLogRecord.error_message.isnot(None),
                        ),
                        *(audit_24h_conds[1:]),
                    )
                )
                .order_by(desc(AuditLogRecord.timestamp))
                .limit(5)
            )
        )
        .scalars()
        .all()
    )
    for a in error_audits:
        needs_attention.append(
            {
                "type": "error",
                "id": str(a.id),
                "title": _message_for_audit(a),
                "severity": "error",
                "timestamp": a.timestamp.isoformat() if a.timestamp else "",
            }
        )

    # Unresolved anomalies
    anomaly_rows = (
        (
            await session.execute(
                select(SecurityAnomalyRecord)
                .where(
                    SecurityAnomalyRecord.resolved == False,  # noqa: E712
                    # org-scope for non-super-admin callers
                    *([SecurityAnomalyRecord.organization_id == org_filter] if org_filter else []),
                )
                .order_by(desc(SecurityAnomalyRecord.detected_at))
                .limit(5)
            )
        )
        .scalars()
        .all()
    )
    for an in anomaly_rows:
        needs_attention.append(
            {
                "type": "anomaly",
                "id": str(an.id),
                "title": an.title
                or f"{(an.anomaly_type or '').replace('_', ' ').title()} detected",
                "severity": an.severity or "medium",
                "timestamp": an.detected_at.isoformat() if an.detected_at else "",
            }
        )

    # Open incidents
    # scope the recent-incident rows to the caller's org, mirroring the
    # open_incidents COUNT above (which already uses org_filter). Without this the
    # newest open incidents were selected platform-wide and their id/title/severity
    # leaked across organizations. org_filter is None only for an unscoped
    # super_admin (platform-wide, by design).
    _recent_incident_conds = [Incident.status.in_(["open", "investigating", "mitigating"])]
    if org_filter:
        _recent_incident_conds.append(Incident.organization_id == org_filter)
    incident_rows = (
        (
            await session.execute(
                select(Incident)
                .where(*_recent_incident_conds)
                .order_by(desc(Incident.opened_at))
                .limit(5)
            )
        )
        .scalars()
        .all()
    )
    for inc in incident_rows:
        needs_attention.append(
            {
                "type": "incident",
                "id": str(inc.id),
                "title": inc.title,
                "severity": inc.severity,
                "timestamp": inc.opened_at.isoformat() if inc.opened_at else "",
            }
        )

    # Sort by timestamp desc
    needs_attention.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
    needs_attention = needs_attention[:10]

    # ── Daily histogram (7 days) ──
    daily_audit = (
        await session.execute(
            select(
                func.date_trunc("day", AuditLogRecord.timestamp).label("d"),
                func.count(AuditLogRecord.id).label("total"),
                func.count(
                    case(
                        (
                            or_(
                                AuditLogRecord.status == "error",
                                AuditLogRecord.error_message.isnot(None),
                            ),
                            1,
                        )
                    )
                ).label("errors"),
                func.count(case((AuditLogRecord.status == "failure", 1))).label("warnings"),
            )
            .where(and_(AuditLogRecord.timestamp >= cutoff_7d, *(audit_24h_conds[1:])))
            .group_by("d")
            .order_by("d")
        )
    ).all()

    daily_sec = (
        await session.execute(
            select(
                func.date_trunc("day", SecurityEventRecord.timestamp).label("d"),
                func.count(SecurityEventRecord.id).label("total"),
                func.count(case((SecurityEventRecord.success == False, 1))).label("errors"),  # noqa: E712
            )
            .where(
                SecurityEventRecord.timestamp >= cutoff_7d,
                # org-scope the security histogram for org_admin
                *([SecurityEventRecord.organization_id == org_filter] if org_filter else []),
            )
            .group_by("d")
            .order_by("d")
        )
    ).all()

    daily_map: dict[str, dict[str, Any]] = {}
    for d, total, errors, warnings in daily_audit:
        key = d.strftime("%Y-%m-%d") if d else "unknown"
        daily_map.setdefault(key, {"date": key, "total": 0, "errors": 0, "warnings": 0})
        daily_map[key]["total"] += total
        daily_map[key]["errors"] += errors
        daily_map[key]["warnings"] += warnings
    for d, total, errors in daily_sec:
        key = d.strftime("%Y-%m-%d") if d else "unknown"
        daily_map.setdefault(key, {"date": key, "total": 0, "errors": 0, "warnings": 0})
        daily_map[key]["total"] += total
        daily_map[key]["errors"] += errors

    daily_histogram = list(daily_map.values())
    daily_histogram.sort(key=lambda x: x["date"])

    return SystemHealthResponse(
        total_events_24h=total_24h,
        total_events_7d=audit_7d_total + sec_totals.week,
        error_count_24h=error_24h,
        warning_count_24h=warning_24h,
        critical_count_24h=critical_24h,
        success_rate=success_rate,
        failed_logins_24h=failed_logins_24h,
        active_ip_blocks=active_blocks,
        unresolved_anomalies=unresolved_anomalies,
        open_incidents=open_incidents,
        event_trend=event_trend,
        error_trend=error_trend,
        needs_attention=needs_attention,
        avg_response_ms=round(float(a24.avg_ms), 1) if a24.avg_ms else None,
        p95_response_ms=round(float(a24.p95_ms), 1) if a24.p95_ms else None,
        daily_histogram=daily_histogram,
    )
