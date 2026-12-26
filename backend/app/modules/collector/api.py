# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Collector Module API
=====================================

REST endpoints for log search, NetFlow queries, top-talker reports,
collector configuration, and service status.
"""

from __future__ import annotations

import ipaddress
import logging
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import (
    CurrentUser,
    get_current_active_user,
    is_unscoped_superuser,
)
from app.core.redaction import REDACTED_MARK
from app.core.security_utils import escape_like
from app.core.site_access import assert_can_access_site, site_scope_filter
from app.db import get_session
from app.models.core import Site
from app.models.devices import Device
from app.modules.collector.models import CollectorConfig, CollectorLog, FlowRecord

logger = logging.getLogger(__name__)
router = APIRouter()

# ─────────────────────────────────────────────────────────────────────────────
# Schemas
# ─────────────────────────────────────────────────────────────────────────────


class CollectorConfigSchema(BaseModel):
    snmp_enabled: bool = False
    snmp_port: int = 162
    snmp_community: str = "public"
    syslog_enabled: bool = False
    syslog_port: int = 514
    netflow_enabled: bool = False
    netflow_port: int = 2055
    # Bounded, because these two drive a DELETE. The nightly prune builds
    # `NOW() - make_interval(days => :days)`; a NEGATIVE value makes that a
    # FUTURE timestamp, so `timestamp < ...` matches every row the org has and
    # the prune becomes a delete-everything sweep. Zero is equally fatal
    # (everything up to now). Neither field was constrained.
    log_retention_days: int = Field(default=30, ge=1, le=3650)
    flow_retention_days: int = Field(default=7, ge=1, le=3650)
    # NOTE(C3): CIDRs from which collector packets are accepted.
    # Empty list = block all (secure default).
    allowed_source_ips: list[str] = []

    class Config:
        from_attributes = True


class CollectorConfigUpdate(BaseModel):
    snmp_enabled: bool | None = None
    snmp_port: int | None = Field(default=None, ge=1, le=65535)
    snmp_community: str | None = None
    syslog_enabled: bool | None = None
    syslog_port: int | None = Field(default=None, ge=1, le=65535)
    netflow_enabled: bool | None = None
    netflow_port: int | None = Field(default=None, ge=1, le=65535)
    log_retention_days: int | None = Field(default=None, ge=1, le=3650)
    flow_retention_days: int | None = Field(default=None, ge=1, le=3650)
    allowed_source_ips: list[str] | None = None

    @field_validator("allowed_source_ips")
    @classmethod
    def _networks_only(cls, value: list[str] | None) -> list[str] | None:
        """Refuse an entry the receivers cannot read (E474).

        It was stored, and skipped with one log line when they started: nothing from that
        network arrived, and the page showed it as allowed.
        """
        if value is None:
            return None
        networks = [entry.strip() for entry in value]
        for network in networks:
            try:
                ipaddress.ip_network(network, strict=False)
            except ValueError:
                raise ValueError(
                    f"{network!r} is not an IP address or a network such as 192.168.1.0/24."
                ) from None
        return networks


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────


def _require_permission(user: CurrentUser, perm: str) -> None:
    # gate on the permission ONLY — has_permission already grants an
    # UNSCOPED org_admin/admin (which hold collector.* in the role catalog) and
    # super_admin (via the is_superuser shortcut), while honoring the API-key
    # scope ceiling for a SCOPED key. The previous raw ``is_org_admin or
    # is_superuser`` fallback bypassed that ceiling (a scoped admin key without a
    # collector scope still read logs/flows + mutated collector config).
    if not user.has_permission(perm):
        raise HTTPException(status_code=403, detail=f"Requires {perm} permission")


def _config_reply(config: CollectorConfig | None) -> dict[str, Any]:
    """The settings as a reader sees them, or the defaults when none are saved.

    The SNMP community is a device credential and is masked like one everywhere else; it
    was sent in clear (E473). ``snmp_community_set`` is false when a trap needs none.
    """
    settings = CollectorConfigSchema.model_validate(config) if config else CollectorConfigSchema()
    reply = settings.model_dump()
    reply["snmp_community_set"] = bool(settings.snmp_community)
    if settings.snmp_community:
        reply["snmp_community"] = REDACTED_MARK
    return reply


def _varbinds_map(varbinds: Any) -> Any:
    """A trap's varbinds as the ``{oid: value}`` map the Log Explorer reads.

    The edge agent always stored that map; the built-in receiver stored a list of
    ``{"oid", "value"}`` rows until 27.01, which the page showed as
    ``0 = [object Object]``. Rows stored before then are mapped here.
    """
    if isinstance(varbinds, list) and all(
        isinstance(v, dict) and isinstance(v.get("oid"), str) for v in varbinds
    ):
        return {v["oid"]: v.get("value") for v in varbinds}
    return varbinds


def _parse_time(value: str | None, default: datetime) -> datetime:
    """Parse ISO-8601 datetime string, return default on failure."""
    if not value:
        return default
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return default


# ── Mutable field whitelist (prevent mass-assignment attacks) ───────────────
_CONFIG_MUTABLE_FIELDS = frozenset(
    {
        "snmp_enabled",
        "snmp_port",
        "snmp_community",
        "syslog_enabled",
        "syslog_port",
        "netflow_enabled",
        "netflow_port",
        "log_retention_days",
        "flow_retention_days",
        "allowed_source_ips",
    }
)


# ── Severity vocabulary ─────────────────────────────────────────────────────
#
# SyslogReceiver stores the RFC 5424 name from SEVERITY_NAMES, and severity 6
# is spelled "informational" there. The Log Explorer's dropdown, this
# endpoint's own OpenAPI description, and the conventional syslog shorthand all
# say "info" -- which, against an exact-equality predicate, matched no stored
# row ever. Filtering to Info returned an empty table and a total of 0 over a
# store that may hold millions of informational rows, and looked exactly like
# "no informational logs were received".
#
# Normalising here rather than only renaming the dropdown value keeps existing
# saved filters, bookmarked URLs and any API client that read the old
# description working. Maps alias -> stored value; anything not listed is
# passed through unchanged so an unknown severity still returns nothing rather
# than silently widening the filter.
_SEVERITY_ALIASES = {
    "info": "informational",
    "warn": "warning",
    "err": "error",
    "crit": "critical",
    "emerg": "emergency",
    "panic": "emergency",  # BSD spelling of severity 0
}


def _canonical_severity(value: str) -> str:
    """Map a caller-supplied severity onto the name the receivers store."""
    return _SEVERITY_ALIASES.get(value.strip().lower(), value)


def _org_id(user: CurrentUser) -> UUID:
    """Extract organization_id, raising 400 if missing."""
    oid: UUID | None = getattr(user, "organization_id", None)
    if not oid:
        raise HTTPException(status_code=400, detail="Organization context required")
    return oid


def _accessible_device_subquery(current_user: CurrentUser) -> Any:
    """Subquery of device IDs the caller may see, scoped to per-user site grants.

    (sibling-site read)``/logs`` and ``/flows`` only
    filtered by ``organization_id``, so a SITE-LIMITED caller could read logs and
    flow records produced by devices in sibling sites of the same org. This
    returns ``Device.id`` for devices whose site the caller may access — a no-op
    (all org devices) for super_admin / org_admin / grant-less users via
    ``site_scope_filter``, and only granted-site devices for site-limited users.

    Callers AND ``<Model>.device_id.in_(subq)`` (paired with an
    ``<Model>.device_id.is_(None)`` allowance for org-level rows with no device)
    into their WHERE clause.
    """
    # What a device sent before it was deleted is still found (freesdn:include-deleted).
    return (
        select(Device.id)
        .join(Site, Device.site_id == Site.id)
        .where(
            Site.organization_id == _org_id(current_user),
            site_scope_filter(current_user, Device.site_id),
        )
    )


# ─────────────────────────────────────────────────────────────────────────────
# Log endpoints
# ─────────────────────────────────────────────────────────────────────────────


@router.get("/logs")
async def search_logs(
    current_user: Annotated[CurrentUser, Depends(get_current_active_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
    source_type: str | None = Query(None, description="snmp_trap | syslog"),
    severity: str | None = Query(
        None,
        description=(
            "emergency|alert|critical|error|warning|notice|informational|debug "
            "(the RFC 5424 names the receivers store; the shorthands info/warn/"
            "err/crit/emerg/panic are accepted as aliases)"
        ),
    ),
    device_id: UUID | None = Query(None),
    start_time: str | None = Query(None, description="ISO-8601 start time"),
    end_time: str | None = Query(None, description="ISO-8601 end time"),
    q: str | None = Query(None, description="Full-text search in message"),
    page: int = Query(1, ge=1),
    size: int = Query(50, ge=1, le=500),
) -> dict[str, Any]:
    """Search and filter collected log entries."""
    _require_permission(current_user, "collector.logs.read")

    now = datetime.now(UTC)
    t_start = _parse_time(start_time, now - timedelta(hours=1))
    t_end = _parse_time(end_time, now)

    conditions = [
        CollectorLog.organization_id == _org_id(current_user),
        CollectorLog.timestamp >= t_start,
        CollectorLog.timestamp <= t_end,
    ]
    if source_type:
        conditions.append(CollectorLog.source_type == source_type)
    if severity:
        conditions.append(CollectorLog.severity == _canonical_severity(severity))
    if device_id:
        conditions.append(CollectorLog.device_id == device_id)
    if q:
        conditions.append(CollectorLog.message.ilike(f"%{escape_like(q)}%", escape="\\"))

    # per-user site grant — site-limited callers only see logs from
    # devices in granted sites. Org-level logs (no device_id) remain visible.
    conditions.append(
        or_(
            CollectorLog.device_id.is_(None),
            CollectorLog.device_id.in_(_accessible_device_subquery(current_user)),
        )
    )

    base_q = select(CollectorLog).where(and_(*conditions))

    total_result = await session.execute(select(func.count()).select_from(base_q.subquery()))
    total = total_result.scalar() or 0

    result = await session.execute(
        base_q.order_by(CollectorLog.timestamp.desc()).offset((page - 1) * size).limit(size)
    )
    logs = result.scalars().all()

    def _serialize(log: CollectorLog) -> dict[str, Any]:
        return {
            "id": str(log.id),
            "source_type": log.source_type,
            "source_ip": log.source_ip,
            "device_id": str(log.device_id) if log.device_id else None,
            "severity": log.severity,
            "facility": log.facility,
            "hostname": log.hostname,
            "app_name": log.app_name,
            "message": log.message,
            "enterprise_oid": log.enterprise_oid,
            "trap_type": log.trap_type,
            "varbinds": _varbinds_map(log.varbinds),
            "timestamp": log.timestamp.isoformat(),
        }

    return {
        "logs": [_serialize(l) for l in logs],
        "total": total,
        "page": page,
        "size": size,
        "pages": (total + size - 1) // size,
    }


# NOTE(M1): ``/logs/stats`` MUST be declared BEFORE the
# ``/logs/{log_id}`` catch-all — FastAPI matches routes in declaration
# order, and ``stats`` would otherwise be eaten by the UUID path
# converter on ``log_id`` and return 422.
@router.get("/logs/stats")
async def log_stats(
    current_user: Annotated[CurrentUser, Depends(get_current_active_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
    hours: int = Query(24, ge=1, le=168, description="Look-back window in hours"),
) -> dict[str, Any]:
    """Aggregate statistics: counts by severity, source type, and hour."""
    _require_permission(current_user, "collector.logs.read")

    org_id = _org_id(current_user)
    since = datetime.now(UTC) - timedelta(hours=hours)
    # scope log aggregates to the caller's accessible devices so a
    # site-limited user can't get org-wide stats spanning sibling sites. Org-level
    # logs (no device_id) stay visible. No-op for super_admin / org_admin.
    _log_site_pred = or_(
        CollectorLog.device_id.is_(None),
        CollectorLog.device_id.in_(_accessible_device_subquery(current_user)),
    )

    # Count by severity
    sev_result = await session.execute(
        select(CollectorLog.severity, func.count(CollectorLog.id).label("count"))
        .where(
            CollectorLog.organization_id == org_id, CollectorLog.timestamp >= since, _log_site_pred
        )
        .group_by(CollectorLog.severity)
        .order_by(func.count(CollectorLog.id).desc())
    )
    by_severity = [{"severity": r[0] or "unknown", "count": r[1]} for r in sev_result.all()]

    # Count by source type
    src_result = await session.execute(
        select(CollectorLog.source_type, func.count(CollectorLog.id).label("count"))
        .where(
            CollectorLog.organization_id == org_id, CollectorLog.timestamp >= since, _log_site_pred
        )
        .group_by(CollectorLog.source_type)
    )
    by_source = [{"source_type": r[0], "count": r[1]} for r in src_result.all()]

    # Count by source IP (top 10)
    ip_result = await session.execute(
        select(CollectorLog.source_ip, func.count(CollectorLog.id).label("count"))
        .where(
            CollectorLog.organization_id == org_id, CollectorLog.timestamp >= since, _log_site_pred
        )
        .group_by(CollectorLog.source_ip)
        .order_by(func.count(CollectorLog.id).desc())
        .limit(10)
    )
    top_sources = [{"source_ip": r[0], "count": r[1]} for r in ip_result.all()]

    # Total
    total_result = await session.execute(
        select(func.count(CollectorLog.id)).where(
            CollectorLog.organization_id == org_id, CollectorLog.timestamp >= since, _log_site_pred
        )
    )
    total = total_result.scalar() or 0

    return {
        "total": total,
        "hours": hours,
        "by_severity": by_severity,
        "by_source_type": by_source,
        "top_sources": top_sources,
    }


@router.get("/logs/{log_id}")
async def get_log_detail(
    log_id: UUID,
    current_user: Annotated[CurrentUser, Depends(get_current_active_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> dict[str, Any]:
    """Get full detail of a single log entry, including raw_data."""
    _require_permission(current_user, "collector.logs.read")

    result = await session.execute(
        select(CollectorLog).where(
            CollectorLog.id == log_id,
            CollectorLog.organization_id == _org_id(current_user),
        )
    )
    log = result.scalar_one_or_none()
    if not log:
        raise HTTPException(status_code=404, detail="Log entry not found")

    # per-user site grant — a site-limited caller may only read a log
    # whose device belongs to a granted site. Resolve the device's site and
    # enforce the grant (404 to avoid an existence oracle). Org-level logs
    # (no device_id) are unaffected.
    if log.device_id is not None:
        device_site_result = await session.execute(
            select(Device.site_id)
            .join(Site, Device.site_id == Site.id)
            .where(
                Device.id == log.device_id,
                Site.organization_id == _org_id(current_user),
            )
        )
        device_site_id = device_site_result.scalar_one_or_none()
        if device_site_id is not None:
            assert_can_access_site(current_user, device_site_id, detail="Log entry not found")

    return {
        "id": str(log.id),
        "source_type": log.source_type,
        "source_ip": log.source_ip,
        "device_id": str(log.device_id) if log.device_id else None,
        "organization_id": str(log.organization_id) if log.organization_id else None,
        "severity": log.severity,
        "facility": log.facility,
        "hostname": log.hostname,
        "app_name": log.app_name,
        "message": log.message,
        "enterprise_oid": log.enterprise_oid,
        "trap_type": log.trap_type,
        "varbinds": _varbinds_map(log.varbinds),
        "timestamp": log.timestamp.isoformat(),
        "raw_data": log.raw_data,
    }


# ─────────────────────────────────────────────────────────────────────────────
# Flow endpoints
# ─────────────────────────────────────────────────────────────────────────────


@router.get("/flows")
async def search_flows(
    current_user: Annotated[CurrentUser, Depends(get_current_active_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
    device_id: UUID | None = Query(None),
    source_ip: str | None = Query(None),
    dest_ip: str | None = Query(None),
    protocol: int | None = Query(None, description="IP protocol number, e.g. 6=TCP 17=UDP"),
    start_time: str | None = Query(None),
    end_time: str | None = Query(None),
    page: int = Query(1, ge=1),
    size: int = Query(50, ge=1, le=500),
) -> dict[str, Any]:
    """Search and filter NetFlow records."""
    _require_permission(current_user, "collector.flows.read")

    now = datetime.now(UTC)
    t_start = _parse_time(start_time, now - timedelta(hours=1))
    t_end = _parse_time(end_time, now)

    conditions = [
        FlowRecord.organization_id == _org_id(current_user),
        FlowRecord.bucket_time >= t_start,
        FlowRecord.bucket_time <= t_end,
    ]
    if device_id:
        conditions.append(FlowRecord.device_id == device_id)
    if source_ip:
        conditions.append(FlowRecord.source_ip == source_ip)
    if dest_ip:
        conditions.append(FlowRecord.dest_ip == dest_ip)
    if protocol is not None:
        conditions.append(FlowRecord.protocol == protocol)

    # per-user site grant — site-limited callers only see flow records
    # from devices in granted sites. Org-level records (no device_id) remain
    # visible.
    conditions.append(
        or_(
            FlowRecord.device_id.is_(None),
            FlowRecord.device_id.in_(_accessible_device_subquery(current_user)),
        )
    )

    base_q = select(FlowRecord).where(and_(*conditions))

    total_result = await session.execute(select(func.count()).select_from(base_q.subquery()))
    total = total_result.scalar() or 0

    result = await session.execute(
        base_q.order_by(FlowRecord.bucket_time.desc()).offset((page - 1) * size).limit(size)
    )
    flows = result.scalars().all()

    def _serialize_flow(f: FlowRecord) -> dict[str, Any]:
        return {
            "id": str(f.id),
            "device_id": str(f.device_id) if f.device_id else None,
            "source_ip": f.source_ip,
            "dest_ip": f.dest_ip,
            "source_port": f.source_port,
            "dest_port": f.dest_port,
            "protocol": f.protocol,
            "bytes_in": f.bytes_in,
            "bytes_out": f.bytes_out,
            "packets": f.packets,
            "bucket_time": f.bucket_time.isoformat(),
        }

    return {
        "flows": [_serialize_flow(f) for f in flows],
        "total": total,
        "page": page,
        "size": size,
        "pages": (total + size - 1) // size,
    }


@router.get("/flows/top-talkers")
async def top_talkers(
    current_user: Annotated[CurrentUser, Depends(get_current_active_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
    hours: int = Query(1, ge=1, le=168),
    limit: int = Query(10, ge=1, le=50),
    sort_by: str = Query("bytes", enum=["bytes", "packets"]),
    site_id: UUID | None = Query(
        None, description="Restrict to flows whose device is at this site"
    ),
) -> dict[str, Any]:
    """Top N source IPs by bytes or packets within a time window.

    NOTE(H5): Optional ``site_id`` narrows the aggregation to devices
    belonging to a single site — without this, group_by ran across the
    whole org which made the result useless in multi-site deployments.
    """
    _require_permission(current_user, "collector.flows.read")

    since = datetime.now(UTC) - timedelta(hours=hours)

    sort_col = (
        func.sum(FlowRecord.bytes_in + FlowRecord.bytes_out)
        if sort_by == "bytes"
        else func.sum(FlowRecord.packets)
    )

    conditions = [
        FlowRecord.organization_id == _org_id(current_user),
        FlowRecord.bucket_time >= since,
    ]
    if site_id is not None:
        # TI-16: the org filter alone lets a SITE-LIMITED caller read a sibling
        # site's flow aggregation (sibling-site read). Enforce the
        # per-user grant: admins / grant-less users pass; a site-limited user may
        # only request a site they hold a grant for.
        if not current_user.can_access_site(site_id):
            # 404 (not 403) matches the canonical assert_can_access_site
            # convention and avoids a site-existence oracle.
            raise HTTPException(status_code=404, detail="Site not found")
        # Subquery: devices at the requested site for this org. The
        # org filter above + the org scope on FlowRecord protect
        # against cross-tenant leakage if site_id were spoofed.
        from app.models.core import Site
        from app.models.devices import Device

        device_subq = (
            select(Device.id)
            .join(Site, Device.site_id == Site.id)
            .where(
                Site.id == site_id,
                Site.organization_id == _org_id(current_user),
            )
        )
        conditions.append(FlowRecord.device_id.in_(device_subq))
    else:
        # with NO site_id the org filter alone let a SITE-LIMITED caller
        # obtain org-wide top-talker aggregates (sibling-site leak by omission).
        # Constrain to flows from devices in granted sites; org-level rows with
        # no device (device_id IS NULL) remain visible. No-op (all org devices)
        # for super_admin / org_admin / grant-less users via site_scope_filter.
        conditions.append(
            or_(
                FlowRecord.device_id.is_(None),
                FlowRecord.device_id.in_(_accessible_device_subquery(current_user)),
            )
        )

    result = await session.execute(
        select(
            FlowRecord.source_ip,
            func.sum(FlowRecord.bytes_in).label("bytes_in"),
            func.sum(FlowRecord.bytes_out).label("bytes_out"),
            func.sum(FlowRecord.packets).label("packets"),
            func.count(FlowRecord.id).label("flow_count"),
        )
        .where(and_(*conditions))
        .group_by(FlowRecord.source_ip)
        .order_by(sort_col.desc())
        .limit(limit)
    )

    # SUM() over bigint comes back from Postgres as numeric (Decimal), which the
    # JSON reply wrote as a string: "56695" beside a plain 0 (lab, 2026-12-10).
    talkers = [
        {
            "source_ip": r[0],
            "bytes_in": int(r[1] or 0),
            "bytes_out": int(r[2] or 0),
            "total_bytes": int((r[1] or 0) + (r[2] or 0)),
            "packets": int(r[3] or 0),
            "flow_count": int(r[4] or 0),
        }
        for r in result.all()
    ]
    return {"top_talkers": talkers, "hours": hours, "site_id": str(site_id) if site_id else None}


@router.get("/flows/protocol-breakdown")
async def protocol_breakdown(
    current_user: Annotated[CurrentUser, Depends(get_current_active_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
    hours: int = Query(1, ge=1, le=168),
) -> dict[str, Any]:
    """Traffic breakdown by IP protocol number."""
    _require_permission(current_user, "collector.flows.read")

    since = datetime.now(UTC) - timedelta(hours=hours)

    # protocol breakdown was org/time only, so a SITE-LIMITED caller got
    # org-wide aggregates spanning sibling sites. Constrain to
    # flows from devices in granted sites; org-level rows with no device
    # (device_id IS NULL) remain visible. No-op for super_admin / org_admin /
    # grant-less users via site_scope_filter inside _accessible_device_subquery.
    result = await session.execute(
        select(
            FlowRecord.protocol,
            func.sum(FlowRecord.bytes_in + FlowRecord.bytes_out).label("total_bytes"),
            func.sum(FlowRecord.packets).label("total_packets"),
            func.count(FlowRecord.id).label("flow_count"),
        )
        .where(
            FlowRecord.organization_id == _org_id(current_user),
            FlowRecord.bucket_time >= since,
            or_(
                FlowRecord.device_id.is_(None),
                FlowRecord.device_id.in_(_accessible_device_subquery(current_user)),
            ),
        )
        .group_by(FlowRecord.protocol)
        .order_by(func.sum(FlowRecord.bytes_in + FlowRecord.bytes_out).desc())
    )

    _PROTO_NAMES = {6: "TCP", 17: "UDP", 1: "ICMP", 47: "GRE", 50: "ESP", 89: "OSPF"}

    breakdown = [
        {
            "protocol": r[0],
            "protocol_name": _PROTO_NAMES.get(r[0], str(r[0])),
            "total_bytes": int(r[1] or 0),
            "total_packets": int(r[2] or 0),
            "flow_count": int(r[3] or 0),
        }
        for r in result.all()
    ]
    return {"breakdown": breakdown, "hours": hours}


# ─────────────────────────────────────────────────────────────────────────────
# Configuration endpoints
# ─────────────────────────────────────────────────────────────────────────────


@router.get("/config")
async def get_config(
    current_user: Annotated[CurrentUser, Depends(get_current_active_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> dict[str, Any]:
    """Get collector configuration for the current user's organization."""
    _require_permission(current_user, "collector.config")

    if not current_user.organization_id:
        raise HTTPException(status_code=400, detail="No organization context")

    result = await session.execute(
        select(CollectorConfig).where(
            CollectorConfig.organization_id == current_user.organization_id
        )
    )
    return _config_reply(result.scalar_one_or_none())


@router.put("/config")
async def update_config(
    body: CollectorConfigUpdate,
    current_user: Annotated[CurrentUser, Depends(get_current_active_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> dict[str, Any]:
    """Update collector configuration and reload active services."""
    _require_permission(current_user, "collector.config")

    if not current_user.organization_id:
        raise HTTPException(status_code=400, detail="No organization context")

    result = await session.execute(
        select(CollectorConfig).where(
            CollectorConfig.organization_id == current_user.organization_id
        )
    )
    config = result.scalar_one_or_none()

    if not config:
        config = CollectorConfig(organization_id=current_user.organization_id)
        session.add(config)

    # Apply only provided fields (whitelist prevents mass-assignment)
    for field, value in body.model_dump(exclude_none=True).items():
        if field == "snmp_community" and value == REDACTED_MARK:
            continue  # the mask of _config_reply sent back: the stored one stays
        if field in _CONFIG_MUTABLE_FIELDS:
            setattr(config, field, value)

    # A row not stored yet has no port of its own: it gets the default.
    ports = [
        getattr(config, f"{kind}_port")
        or CollectorConfigSchema.model_fields[f"{kind}_port"].default
        for kind in ("snmp", "syslog", "netflow")
        if getattr(config, f"{kind}_enabled")
    ]
    if len(set(ports)) < len(ports):
        await session.rollback()
        raise HTTPException(
            status_code=400,
            detail="Two of the receivers have the same port; each needs its own.",
        )

    await session.commit()
    await session.refresh(config)

    # reload_config() stop()s + start()s the PROCESS-WIDE collector
    # receivers (a single shared SNMP/syslog/NetFlow listener serving ALL tenants in
    # this process) with THIS caller's org config — so a tenant admin triggering it
    # would disable / replace other tenants' collectors (cross-tenant DoS). The
    # per-org config row is saved above regardless; the process-wide listener reload
    # is restricted to a platform super_admin. (A fully tenant-aware collector
    # runtime — per-org dispatch on shared listeners — is tracked as follow-up.)
    if is_unscoped_superuser(current_user):
        try:
            # NOTE(C1): use the lazy accessor so the manager is built with
            # the real AsyncSessionLocal session_factory.
            from app.modules.collector.services.manager import get_collector_manager

            await get_collector_manager().reload_config(config)
        except Exception as exc:
            logger.warning("Failed to reload collector services: %s", exc)
    else:
        logger.info(
            "Collector config saved for org %s; process-wide listener reload "
            "deferred (requires platform super_admin)",
            current_user.organization_id,
        )

    return {
        "message": "Configuration updated",
        "config": _config_reply(config),
    }


@router.get("/status")
async def collector_status(
    current_user: Annotated[CurrentUser, Depends(get_current_active_user)],
) -> dict[str, Any]:
    """Return running status of each collector service.

    ``events`` carries the event-publisher counters. Without them a
    collector-triggered automation rule that never fires is indistinguishable
    from a device that never spoke: the severity floor (default ``warning``)
    and the per-source rate cap both drop messages, and only the rate cap logs
    anything, at INFO, inside the collector container.
    """
    _require_permission(current_user, "collector.config")

    published = await _runner_status()
    if published is not None:
        return published

    from app.modules.collector.services.manager import get_collector_manager

    manager = get_collector_manager()
    return {"services": manager.status(), "events": manager.event_stats()}


async def _runner_status() -> dict[str, Any] | None:
    """The dedicated collector process's receivers, as it last published them.

    In the deployment that receives external traffic, the ``collector`` container
    listens and the API process does not, so the API's own manager said every
    receiver was stopped while data arrived (lab, 2026-12-10). None when nothing
    fresh is published (no collector container, or it stopped): the API's own
    receivers are then the only ones there are.
    """
    import json

    from app.core.redis_client import get_async_redis
    from app.modules.collector.run import STATUS_KEY

    try:
        valkey = get_async_redis(decode_responses=True)
        try:
            raw = await valkey.get(STATUS_KEY)
        finally:
            await valkey.aclose()
    except Exception:
        logger.warning("collector status: the runner's published state is unreadable")
        return None
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("services"), dict):
        return None
    return {"services": data["services"], "events": data.get("events") or {}}
