# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""FreeSDN — Agent scheduled scans (CRUD + WS push).

Backend-managed scan schedules. The agent already has a SchedulerService
+ cron parser; this module adds the storage and the push-via-WS so
operators can manage schedules from the control plane.

`agent_id=None` on a row means "all agents at this site". The push
helper filters per-agent so each connection only receives schedules
that target it (or are site-wide).
"""

import asyncio
import logging
from datetime import UTC, datetime
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, ValidationInfo, field_validator, model_validator
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.channel_secrets import channels_for_storage, stored_channels_held
from app.core.dependencies import CurrentUser, is_unscoped_superuser, require_permissions
from app.core.site_access import assert_can_access_site, reachable_site_ids
from app.core.tenancy import tenant_filter
from app.core.url_secrets import reply_text
from app.db import get_session
from app.models.agents import AgentSchedule, AgentScheduleRun, RemoteAgent
from app.models.core import Site
from app.schemas.discovery import (
    MAX_SCAN_HOSTS_TOTAL,
    _estimate_target_hosts,
    _validate_agent_scan_target,
    _validate_scan_target,
)
from app.services.agent_schedule_contract import (
    MAX_SCHEDULE_ENTRIES,
    cron_problem,
    worst_agent_load,
)
from app.services.author_access import mark_lost_authors

logger = logging.getLogger(__name__)

router = APIRouter()


# ---------------------------------------------------------------------------
# Pydantic schemas
# ---------------------------------------------------------------------------


class AgentScheduleIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    scan_type: str = Field(default="quick", max_length=32)
    cron: str = Field(min_length=1, max_length=64)
    enabled: bool = True  # before the targets: their check asks for it
    targets: list[str] = Field(default_factory=list, max_length=64)
    interface: str | None = Field(None, max_length=64)
    agent_id: UUID | None = None
    # Notification config — same JSONB shape as AlertRule:
    #   {"email": {"to": [...]}, "slack": {"channel": "..."}, ...}
    notification_channels: dict[str, Any] = Field(default_factory=dict)
    notify_on_failure: bool = False
    notify_on_new_devices: int = Field(default=0, ge=0, le=10000)

    @field_validator("scan_type")
    @classmethod
    def _validate_scan_type(cls, v: str) -> str:
        allowed = {"quick", "camera", "voip", "iot", "port", "windows", "full"}
        if v not in allowed:
            raise ValueError(f"scan_type must be one of {sorted(allowed)}")
        return v

    @field_validator("cron")
    @classmethod
    def _validate_cron_shape(cls, v: str) -> str:
        # The agent's own rules (B33): a cron it cannot parse, one firing more often
        # than every five minutes, or one naming no real date was saved and never ran.
        problem = cron_problem(v)
        if problem is not None:
            raise ValueError(problem)
        return v.strip()

    @field_validator("targets")
    @classmethod
    def _cap_target_length(cls, v: list[str], info: ValidationInfo) -> list[str]:
        # run each target through the shared SSRF-reject + CIDR-size
        # validator so scheduled scans are subject to the same guards as
        # on-demand scans in discovery.py AgentScanRequest._validate_agent_targets.
        # One that is switched off asks nothing: a schedule of before E1552 whose network
        # holds a cloud-metadata address could not even be switched off.
        on = info.data.get("enabled", True)
        return [_validate_agent_scan_target(t) if on else _validate_scan_target(t) for t in v]

    @model_validator(mode="after")
    def _check_total_host_count(self) -> "AgentScheduleIn":
        # enforce the aggregate host-count cap across all targets so
        # that N × /16 targets cannot DoS the scanner worker.
        total = 0
        for target in self.targets:
            total += _estimate_target_hosts(target)
            if total > MAX_SCAN_HOSTS_TOTAL:
                raise ValueError(
                    f"total hosts across targets exceeds {MAX_SCAN_HOSTS_TOTAL} "
                    f"(currently: {total}). Break your scan into smaller batches."
                )
        return self


class AgentScheduleResponse(BaseModel):
    id: UUID
    organization_id: UUID
    site_id: UUID
    agent_id: UUID | None
    name: str
    scan_type: str
    cron: str
    targets: list[str]
    interface: str | None
    enabled: bool
    last_fired_at: datetime | None
    notification_channels: dict[str, Any] = Field(default_factory=dict)
    notify_on_failure: bool = False
    notify_on_new_devices: int = 0
    created_at: datetime
    updated_at: datetime
    #: Whoever last saved it can no longer change it. It goes on all the same (E1374).
    author_lost_access: bool = False

    @field_validator("notification_channels", mode="after")
    @classmethod
    def _channel_secrets_hidden(
        cls, v: dict[str, Any] | None, info: ValidationInfo
    ) -> dict[str, Any] | None:
        # Webhook URLs, secrets and headers are shown as a mask an edit sends back to
        # keep them (S9b, as alert rules: app/core/channel_secrets.py). Stored sealed
        # (R22): masked as written, so a mask keeps meaning the same value.
        from app.core.channel_secrets import mask_channels, open_channels

        if v is None:
            return None
        masked: dict[str, Any] = mask_channels(
            open_channels(v), context=str(info.data.get("id", ""))
        )
        return masked


# ---------------------------------------------------------------------------
# WS push helper
# ---------------------------------------------------------------------------


async def push_schedules_to_agents(
    session: AsyncSession,
    *,
    site_id: UUID,
    agent_id: UUID | None = None,
) -> None:
    """Push current schedules to one or all agents at a site via WS.

    Called after create/update/delete so connected agents hot-reload via
    SchedulerService.update_schedules(). Best-effort: failures here do
    not fail the API call that triggered the push.
    """
    from app.api.v1.endpoints.agents import get_agent_registry

    try:
        registry = await get_agent_registry(session)
    except Exception:
        return

    # The agents' sockets may live in other API processes (pro and max run
    # several), so the push goes to every enabled agent of the site that its row
    # says is online, by relay where needed (lab, 2026-12-10: 12 of 12 pushes went
    # nowhere). find_connection refuses a socket whose site differs (H2).
    agent_q = select(RemoteAgent.id, RemoteAgent.status).where(
        RemoteAgent.site_id == site_id,
        RemoteAgent.deleted_at.is_(None),
        RemoteAgent.is_enabled.is_(True),
    )
    if agent_id:
        agent_q = agent_q.where(RemoteAgent.id == agent_id)
    target_pairs: list[tuple[UUID, Any]] = []
    for row_id, row_status in (await session.execute(agent_q)).all():
        c = registry.find_connection(str(row_id), site_id, db_status=row_status)
        if c is not None:
            target_pairs.append((row_id, c))

    for target, connection in target_pairs:
        if not connection:
            continue
        # Not awaited by the request: the agent's answer (what it loaded, what it
        # skipped and why) is read in the background and a skipped schedule is logged.
        # Sent without waiting, the answer went unread, and a schedule the agent skipped
        # looked saved and running (B33).
        turn = _NEWEST_PUSH[str(target)] = object()
        task = asyncio.create_task(_push_and_read_answer(target, site_id, connection, turn))
        _ANSWER_READS.add(task)
        task.add_done_callback(_ANSWER_READS.discard)


#: Pushes whose answer is still being read (held so they are not collected).
_ANSWER_READS: set[asyncio.Task[None]] = set()
#: Per agent: one push at a time, and the newest one queued for it. Sent from the
#: background, two quick edits could otherwise reach the agent in the wrong order and
#: leave it running the older set.
_PUSH_TURNS: dict[str, asyncio.Lock] = {}
_NEWEST_PUSH: dict[str, object] = {}


async def _current_schedules(site_id: UUID, agent_id: UUID) -> list[dict[str, Any]]:
    """What the agent is to run, as it is saved now: its own and those of the whole site."""
    from app.db import async_session_factory

    q = (
        select(AgentSchedule)
        .where(
            AgentSchedule.site_id == site_id,
            AgentSchedule.deleted_at.is_(None),
            AgentSchedule.enabled.is_(True),
            or_(AgentSchedule.agent_id.is_(None), AgentSchedule.agent_id == agent_id),
        )
        .order_by(AgentSchedule.created_at, AgentSchedule.id)
    )
    async with async_session_factory() as session:
        rows = (await session.execute(q)).scalars().all()
    return [
        {
            # The schedule's stable id: a run reports it, so a rename or a reused name
            # cannot move the run to another schedule (B34).
            "id": str(r.id),
            "name": r.name,
            "scan_type": r.scan_type,
            "cron": r.cron,
            "targets": r.targets or [],
            "interface": r.interface or "",
            "enabled": r.enabled,
            "agent_id": str(r.agent_id) if r.agent_id else None,
        }
        for r in rows
    ]


async def _push_and_read_answer(
    agent_id: UUID, site_id: UUID, connection: Any, turn: object
) -> None:
    """Send an agent its schedules and log what it did not load.

    They are read when it is this push's turn: read by the request, an older set could
    queue behind a newer one. Another API process sends its own and knows nothing of the
    turns here, so they are read once more after the answer, and sent again if they
    changed: whoever sends last has sent what is saved (E1236).
    """
    from app.services.remote_agent import AgentCommand, AgentCommandType

    aid = str(agent_id)
    async with _PUSH_TURNS.setdefault(aid, asyncio.Lock()):
        if _NEWEST_PUSH.get(aid) is not turn:
            return  # a newer push to this agent is queued behind this one
        try:
            schedules = await _current_schedules(site_id, agent_id)
            while True:
                command = AgentCommand(
                    type=AgentCommandType.UPDATE_SCHEDULE,
                    payload={"schedules": schedules},
                )
                result = await connection.send_command(command, wait_result=True)
                sent = len(schedules)
                if _NEWEST_PUSH.get(aid) is not turn:
                    break  # the push behind this one reads them
                now = await _current_schedules(site_id, agent_id)
                if now == schedules:
                    break
                schedules = now
        except Exception:
            logger.exception("Failed to push schedules to agent %s", aid)
            return
        finally:
            if _NEWEST_PUSH.get(aid) is turn:
                del _NEWEST_PUSH[aid]
    # The agent answers {"status": ..., "result": <its handler's answer>}.
    answer = getattr(result, "result", None)
    if isinstance(answer, dict) and isinstance(answer.get("result"), dict):
        answer = answer["result"]
    if (
        result is None
        or not getattr(result, "success", False)
        or not isinstance(answer, dict)
        or answer.get("error")
    ):
        logger.warning(
            "Agent %s did not confirm its %d schedule(s): %s",
            aid,
            sent,
            getattr(result, "error", None)
            or (answer.get("error") if isinstance(answer, dict) else None)
            or "no answer",
        )
        return
    skipped = answer.get("skipped")
    if isinstance(skipped, list) and skipped:
        named = [
            f"{str(entry.get('name'))[:128]!r}: {str(entry.get('reason'))[:200]!r}"
            for entry in skipped[:10]
            if isinstance(entry, dict)
        ]
        logger.warning(
            "Agent %s skipped %d of %d schedule(s): %s",
            aid,
            len(skipped),
            sent,
            "; ".join(named),
        )


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.get(
    "/schedules",
    response_model=list[AgentScheduleResponse],
    summary="List scheduled scans at a site",
)
async def list_schedules(
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:run"))],
    site_id: UUID | None = Query(None),
    agent_id: UUID | None = Query(None),
) -> Any:
    q = select(AgentSchedule).where(AgentSchedule.deleted_at.is_(None))
    # Canonical tenant scoping: org filter (+ per-user site grant) in one call.
    q = q.where(tenant_filter(AgentSchedule, current_user))
    if site_id:
        q = q.where(AgentSchedule.site_id == site_id)
    if agent_id:
        q = q.where(AgentSchedule.agent_id == agent_id)
    q = q.order_by(AgentSchedule.created_at.desc())
    rows = (await session.execute(q)).scalars().all()
    await mark_lost_authors(session, rows, "discovery:write", _may_change)
    return [AgentScheduleResponse.model_validate(r, from_attributes=True) for r in rows]


async def _may_change(author: CurrentUser, schedule: AgentSchedule) -> bool:
    sites = reachable_site_ids(author, need="write")
    return sites is None or schedule.site_id in sites


async def _validate_schedule_agent(
    session: AsyncSession,
    agent_id: UUID | None,
    site_id: UUID,
    scan_type: str,
) -> None:
    """Validate that ``agent_id`` belongs to ``site_id`` and supports ``scan_type``.

    Shared by create_schedule and update_schedule_endpoint. Validating
    ``ag.site_id == site_id`` transitively enforces org isolation because the
    caller has already been confirmed to own ``site_id`` (the schedule's own
    site is org-checked before this is called), and an agent's site_id is
    org-bound. Without this on the PATCH path an org-A operator could repoint a
    schedule's agent_id at another tenant's online agent, turning the
    subsequent push into a cross-tenant scan-command injection.
    """
    if not agent_id:
        return
    ag_q = await session.execute(
        select(RemoteAgent).where(
            RemoteAgent.id == agent_id,
            RemoteAgent.deleted_at.is_(None),
        )
    )
    ag = ag_q.scalar_one_or_none()
    if not ag or ag.site_id != site_id:
        raise HTTPException(
            status_code=400,
            detail="This agent was deleted or belongs to another site. Choose another one.",
        )

    # Chapter B: if the agent has reported capabilities, validate
    # the requested scan_type is one it actually supports. Empty
    # `scan_types` is treated as "agent hasn't reported yet" —
    # accept everything until first heartbeat.
    # Same defence as the interactive-scan gate: a non-object capabilities
    # blob must read as "hasn't reported yet", not 500 the schedule form.
    caps = ag.capabilities if isinstance(ag.capabilities, dict) else {}
    supported = caps.get("scan_types") or []
    if not isinstance(supported, list):
        supported = []
    if supported and scan_type not in supported:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Agent {ag.name} does not support scan_type "
                f"'{scan_type}'. Supported: {sorted(supported)}"
            ),
        )


_NAME_IN_USE = "Schedule name already in use for this site"


async def _check_agent_capacity(
    session: AsyncSession, site_id: UUID, agent_id: UUID | None, exclude_id: UUID | None
) -> None:
    """Refuse an enabled schedule that would give an agent of the site more schedules
    than an agent loads: it skipped every one past the 50th, and the skipped schedule
    looked saved and running (B33)."""
    q = select(AgentSchedule.agent_id).where(
        AgentSchedule.site_id == site_id,
        AgentSchedule.deleted_at.is_(None),
        AgentSchedule.enabled.is_(True),
    )
    if exclude_id is not None:
        q = q.where(AgentSchedule.id != exclude_id)
    site_wide = 0
    per_agent: dict[object, int] = {}
    for (owner,) in (await session.execute(q)).all():
        if owner is None:
            site_wide += 1
        else:
            per_agent[owner] = per_agent.get(owner, 0) + 1
    load = worst_agent_load(site_wide, per_agent, agent_id)
    if load > MAX_SCHEDULE_ENTRIES:
        raise HTTPException(
            status_code=409,
            detail=(
                f"An agent runs at most {MAX_SCHEDULE_ENTRIES} schedules; with this one an "
                f"agent of this site would get {load}. Turn another off first."
            ),
        )


@router.post(
    "/schedules",
    response_model=AgentScheduleResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a scheduled scan",
)
async def create_schedule(
    payload: AgentScheduleIn,
    site_id: Annotated[UUID, Query(...)],
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:write"))],
) -> Any:
    site_q = await session.execute(
        select(Site).where(Site.id == site_id, Site.deleted_at.is_(None))
    )
    site = site_q.scalar_one_or_none()
    if not site:
        raise HTTPException(status_code=404, detail="Site not found")
    if not is_unscoped_superuser(current_user):
        if site.organization_id != current_user.organization_id:
            raise HTTPException(status_code=404, detail="Site not found")
    # per-user site-grant check (no-op for non-site-limited users).
    assert_can_access_site(current_user, site_id, detail="Site not found")

    await _validate_schedule_agent(session, payload.agent_id, site_id, payload.scan_type)
    if payload.enabled:
        await _check_agent_capacity(session, site_id, payload.agent_id, None)

    row = AgentSchedule(
        organization_id=site.organization_id,
        site_id=site_id,
        agent_id=payload.agent_id,
        name=payload.name,
        scan_type=payload.scan_type,
        cron=payload.cron,
        targets=payload.targets,
        interface=payload.interface,
        enabled=payload.enabled,
        notification_channels=channels_for_storage(payload.notification_channels or {}, None),
        notify_on_failure=payload.notify_on_failure,
        notify_on_new_devices=payload.notify_on_new_devices,
        created_by=current_user.id,
    )
    session.add(row)
    try:
        await session.commit()
    except IntegrityError:
        # Never the database's own text: it carried the SQL statement to the
        # caller.
        await session.rollback()
        raise HTTPException(status_code=409, detail=_NAME_IN_USE) from None
    await session.refresh(row)

    try:
        await push_schedules_to_agents(
            session,
            site_id=site_id,
            agent_id=payload.agent_id,
        )
    except Exception:
        logger.exception("Schedule push failed (schedule still persisted)")

    return AgentScheduleResponse.model_validate(row, from_attributes=True)


@router.patch(
    "/schedules/{schedule_id}",
    response_model=AgentScheduleResponse,
    summary="Update a scheduled scan",
)
async def update_schedule_endpoint(
    schedule_id: UUID,
    payload: AgentScheduleIn,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:write"))],
) -> Any:
    q = await session.execute(
        select(AgentSchedule).where(
            AgentSchedule.id == schedule_id,
            AgentSchedule.deleted_at.is_(None),
        )
    )
    row = q.scalar_one_or_none()
    if not row:
        raise HTTPException(status_code=404, detail="Schedule not found")
    if not is_unscoped_superuser(current_user):
        if row.organization_id != current_user.organization_id:
            raise HTTPException(status_code=404, detail="Schedule not found")
    # per-user site-grant check (no-op for non-site-limited users).
    assert_can_access_site(current_user, row.site_id, detail="Schedule not found")

    # the create path validates agent_id against the site; the
    # PATCH path previously did not, letting a caller repoint agent_id at
    # another tenant's online agent (cross-tenant scan-command injection on the
    # subsequent push). Validate against the schedule's own (org-owned) site.
    # Only what the caller sent changes. Every field was overwritten, and the
    # page's enable/disable toggle sends the schedule without its notification
    # settings, so switching a schedule off and on cleared its notification
    # channels and thresholds (agent walk on the lab, 2026-12-10).
    sent = payload.model_fields_set
    agent_id = payload.agent_id if "agent_id" in sent else row.agent_id
    scan_type = payload.scan_type if "scan_type" in sent else row.scan_type
    enabled = payload.enabled if "enabled" in sent else row.enabled
    if enabled or agent_id != row.agent_id:
        # Not of one that is or stays off: with its agent deleted it could not be switched
        # off (E1236). Switched on again, it is asked.
        await _validate_schedule_agent(session, agent_id, row.site_id, scan_type)
    if enabled and not row.enabled and "targets" not in sent:
        # Switched off, it may hold a network that no agent is to scan.
        try:
            for target in row.targets or []:
                _validate_agent_scan_target(target)
        except ValueError as exc:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, detail=reply_text(exc)
            ) from None
    if enabled and (not row.enabled or agent_id != row.agent_id):
        await _check_agent_capacity(session, row.site_id, agent_id, row.id)

    for name in (
        "name",
        "scan_type",
        "cron",
        "targets",
        "interface",
        "enabled",
        "agent_id",
        "notify_on_failure",
        "notify_on_new_devices",
    ):
        if name in sent:
            setattr(row, name, getattr(payload, name))
    if "notification_channels" in sent:
        # A setting the reply hid comes back as its mask: the stored value is kept.
        row.notification_channels = channels_for_storage(
            payload.notification_channels or {},
            await stored_channels_held(session, AgentSchedule, row.id) or {},
            context=str(row.id),
        )
    row.updated_at = datetime.now(UTC)
    row.updated_by = current_user.id
    try:
        await session.commit()
    except IntegrityError:
        # A rename onto another schedule's name answered 500.
        await session.rollback()
        raise HTTPException(status_code=409, detail=_NAME_IN_USE) from None
    await session.refresh(row)

    try:
        # The whole site: a schedule moved from one agent to another must leave
        # the first one too.
        await push_schedules_to_agents(session, site_id=row.site_id)
    except Exception:
        logger.exception("Schedule push failed (schedule still updated)")

    return AgentScheduleResponse.model_validate(row, from_attributes=True)


@router.delete(
    "/schedules/{schedule_id}",
    summary="Soft-delete a scheduled scan",
)
async def delete_schedule(
    schedule_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:write"))],
) -> Any:
    q = await session.execute(
        select(AgentSchedule).where(
            AgentSchedule.id == schedule_id,
            AgentSchedule.deleted_at.is_(None),
        )
    )
    row = q.scalar_one_or_none()
    if not row:
        raise HTTPException(status_code=404, detail="Schedule not found")
    if not is_unscoped_superuser(current_user):
        if row.organization_id != current_user.organization_id:
            raise HTTPException(status_code=404, detail="Schedule not found")
    # per-user site-grant check (no-op for non-site-limited users).
    assert_can_access_site(current_user, row.site_id, detail="Schedule not found")

    row.deleted_at = datetime.now(UTC)
    site_id = row.site_id
    agent_id = row.agent_id
    await session.commit()

    try:
        await push_schedules_to_agents(session, site_id=site_id, agent_id=agent_id)
    except Exception:
        logger.exception("Schedule push failed after delete")

    return {"message": "Schedule deleted"}


# ---------------------------------------------------------------------------
# Run history — list past executions of a schedule
# ---------------------------------------------------------------------------


class AgentScheduleRunResponse(BaseModel):
    id: UUID
    schedule_id: UUID
    agent_id: UUID | None
    status: str
    device_count: int
    duration_seconds: float | None
    error_message: str | None
    started_at: datetime
    completed_at: datetime | None


class AgentRunWithScheduleName(BaseModel):
    """Run row plus the parent schedule's name for the agent-detail view."""

    id: UUID
    schedule_id: UUID
    schedule_name: str | None
    agent_id: UUID | None
    status: str
    device_count: int
    duration_seconds: float | None
    error_message: str | None
    started_at: datetime
    completed_at: datetime | None


@router.get(
    "/schedules/{schedule_id}/runs",
    response_model=list[AgentScheduleRunResponse],
    summary="Recent execution history for a schedule",
)
async def list_schedule_runs(
    schedule_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:run"))],
    limit: int = Query(50, ge=1, le=500),
) -> Any:
    """Return last N execution records for a scheduled scan.

    Org-scoped via the parent schedule. Each row reports status, device
    count, and (when known) duration + error message. Inserted by the
    backend's WS scan_result handler whenever the agent reports a fired
    scheduled scan.
    """
    sched_q = await session.execute(
        select(AgentSchedule).where(
            AgentSchedule.id == schedule_id,
            AgentSchedule.deleted_at.is_(None),
        )
    )
    schedule = sched_q.scalar_one_or_none()
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    if not is_unscoped_superuser(current_user):
        if schedule.organization_id != current_user.organization_id:
            raise HTTPException(status_code=404, detail="Schedule not found")
    # per-user site-grant check on the parent schedule's site.
    assert_can_access_site(current_user, schedule.site_id, detail="Schedule not found")

    q = (
        select(AgentScheduleRun)
        .where(AgentScheduleRun.schedule_id == schedule_id)
        .order_by(AgentScheduleRun.started_at.desc())
        .limit(limit)
    )
    rows = (await session.execute(q)).scalars().all()
    return [AgentScheduleRunResponse.model_validate(r, from_attributes=True) for r in rows]
