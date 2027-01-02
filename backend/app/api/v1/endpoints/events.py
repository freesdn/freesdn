# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Event History API Endpoints
=========================================

REST API for querying event history and managing subscriptions.
"""

import logging
from datetime import UTC, datetime, timedelta
from typing import Any, NoReturn
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import (
    CurrentUser,
    get_current_active_user,
    is_unscoped_superuser,
    org_scope_or_platform,
    require_permissions,
)
from app.core.events import EventCategory
from app.core.site_access import assert_can_access_site, site_ids_for_request
from app.db import get_logdb_session
from app.schemas.core import PaginatedResponse
from app.services.event_service import EventService


def _grant_for(current_user: CurrentUser) -> set[UUID] | None:
    """Granted site-id set for a site-limited caller, else ``None``.

    site-grantevents carry a site dimension but were
    filtered by ``organization_id`` only, so a site-limited operator could read,
    replay, list, create, retarget, or delete events/subscriptions for SIBLING
    sites of the same org. ``None`` for super / org admin (guards no-op).
    """
    return site_ids_for_request(current_user)


router = APIRouter(tags=["events"])
logger = logging.getLogger(__name__)


# ===========================================
# Request/Response Schemas
# ===========================================


class EventResponse(BaseModel):
    """Event history record response."""

    id: str
    event_type: str
    category: str
    priority: str
    payload: dict
    metadata: dict
    source: str
    correlation_id: str | None
    causation_id: str | None
    organization_id: str | None
    site_id: str | None
    user_id: str | None
    timestamp: datetime


class EventStatsResponse(BaseModel):
    """Event statistics response."""

    total: int
    by_category: dict[str, int]
    by_type: dict[str, int]


class ReplayRequest(BaseModel):
    """Event replay request."""

    start_time: datetime
    end_time: datetime | None = None
    # Cap event_types list to keep the IN(...) build bounded; each
    # type follows the same dot-delimited form as a routing key.
    event_types: list[str] | None = Field(None, max_length=64)
    delay_ms: int = Field(default=100, ge=0, le=10000)

    @field_validator("start_time", "end_time")
    @classmethod
    def _utc_without_a_zone(cls, v: datetime | None) -> datetime | None:
        """A time without a zone is UTC, as the events' own are: it cannot be compared
        with one that has a zone, and the replay answered 500 (E975)."""
        return v.replace(tzinfo=UTC) if v is not None and v.tzinfo is None else v

    @field_validator("event_types")
    @classmethod
    def _cap_types(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return v
        for t in v:
            if not isinstance(t, str) or len(t) > 128:
                raise ValueError("each event_type must be a string <= 128 chars")
        return v


class ReplayResponse(BaseModel):
    """Event replay response."""

    replayed_count: int
    start_time: datetime
    end_time: datetime


# ===========================================
# Event History Endpoints
# ===========================================


@router.get("/", response_model=PaginatedResponse[EventResponse])
async def list_events(
    # Wildcard ``*`` is substituted with SQL ``%`` below, so a
    # ``"%%%%"*1000`` query would build an expensive LIKE pattern.
    # Cap at 128 chars (well above any real event_type).
    event_type: str | None = Query(
        None, max_length=128, description="Filter by event type (supports wildcards with *)"
    ),
    category: EventCategory | None = Query(None, description="Filter by category"),
    correlation_id: UUID | None = Query(None, description="Filter by correlation ID"),
    site_id: UUID | None = Query(None, description="Filter by site"),
    start_time: datetime | None = Query(None, description="Events after this time"),
    end_time: datetime | None = Query(None, description="Events before this time"),
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=200),
    # EventRecord lives in the LogDB (it's a LogBase model); this endpoint
    # previously used the main session and 500'd "relation events.event_records
    # does not exist".
    session: AsyncSession = Depends(get_logdb_session),
    current_user: CurrentUser = Depends(get_current_active_user),
) -> dict[str, Any]:
    """
    List event history with filtering.

    Supports filtering by:
    - **event_type**: Exact match or wildcard with * (e.g., "device.*")
    - **category**: Event category (system, device, network, etc.)
    - **correlation_id**: Get all events in a correlation chain
    - **site_id**: Filter to specific site
    - **start_time/end_time**: Time range
    """
    service = EventService(session)

    # an explicitly-requested site must be one the caller can access
    # (no-op for super / org admin and None). The grant set below additionally
    # scopes the un-pinned case for a site-limited caller.
    assert_can_access_site(current_user, site_id, detail="Event not found")

    return await service.get_events(
        organization_id=org_scope_or_platform(current_user),
        site_id=site_id,
        event_type=event_type.replace("*", "%") if event_type else None,
        category=category,
        correlation_id=correlation_id,
        start_time=start_time,
        end_time=end_time,
        page=page,
        per_page=per_page,
        accessible_site_ids=_grant_for(current_user),
    )


@router.get("/stats", response_model=EventStatsResponse)
async def get_event_stats(
    start_time: datetime | None = Query(None, description="Stats from this time"),
    end_time: datetime | None = Query(None, description="Stats until this time"),
    session: AsyncSession = Depends(get_logdb_session),  # EventRecord → LogDB
    current_user: CurrentUser = Depends(get_current_active_user),
) -> dict[str, Any]:
    """
    Get event statistics.

    Returns counts by category and top event types.
    """
    service = EventService(session)

    return await service.get_event_stats(
        organization_id=org_scope_or_platform(current_user),
        start_time=start_time,
        end_time=end_time,
        accessible_site_ids=_grant_for(current_user),
    )


@router.get("/correlation/{correlation_id}", response_model=list[EventResponse])
async def get_correlation_chain(
    correlation_id: UUID,
    session: AsyncSession = Depends(get_logdb_session),  # EventRecord → LogDB
    current_user: CurrentUser = Depends(get_current_active_user),
) -> dict[str, Any]:
    """
    Get all events in a correlation chain.

    Returns events ordered by timestamp, useful for tracing
    related events across the system.
    """
    service = EventService(session)
    return await service.get_correlation_chain(
        correlation_id,
        organization_id=org_scope_or_platform(current_user),
        accessible_site_ids=_grant_for(current_user),
    )


# ===========================================
# Event Replay Endpoints
# ===========================================


@router.post("/replay", response_model=ReplayResponse)
async def replay_events(
    request: ReplayRequest,
    session: AsyncSession = Depends(get_logdb_session),  # EventRecord -> LogDB
    current_user: CurrentUser = Depends(require_permissions("events:replay")),
) -> dict[str, Any]:
    """
    Replay historical events.

    Re-publishes events from the specified time range to the event bus.
    Useful for:
    - Rebuilding derived state
    - Re-triggering automation rules
    - Testing event handlers

    **Requires permission:** events:replay
    """
    service = EventService(session)

    end_time = request.end_time or datetime.now(UTC)

    # /events/replay re-publishes each historical event through the
    # FULL event-bus pipeline (automation eval + webhook + WS broadcast + Redis
    # pub-sub). Unbounded, an org_admin could replay the org's entire history
    # (millions of rows) and saturate the cluster-wide WS/Redis fan-out. Bound
    # the window, cap the event count, and single-flight per org.
    _MAX_REPLAY_WINDOW = timedelta(days=7)
    _MAX_REPLAY_EVENTS = 10_000
    if end_time < request.start_time:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, detail="end_time precedes start_time")
    if end_time - request.start_time > _MAX_REPLAY_WINDOW:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            detail=f"replay window exceeds {_MAX_REPLAY_WINDOW.days} days: narrow the range",
        )

    from app.core.celery_app import acquire_solo_lock, release_solo_lock

    lock_name = f"event_replay:{current_user.organization_id}"
    lock_token = acquire_solo_lock(lock_name, ttl_seconds=600)
    if not lock_token:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail="A replay is already running for this organization. Try again shortly.",
        )
    try:
        count = await service.replay_and_publish(
            start_time=request.start_time,
            end_time=end_time,
            event_types=request.event_types,
            organization_id=org_scope_or_platform(current_user),
            delay_ms=request.delay_ms,
            max_events=_MAX_REPLAY_EVENTS,
            # only super / org admin hold events:replay today (guard
            # no-ops for them), but keep the grant threaded so a future
            # site-limited grant of events:replay can only replay its own
            # sites' events into the cluster-wide fan-out.
            accessible_site_ids=_grant_for(current_user),
        )
    finally:
        release_solo_lock(lock_name, lock_token)

    return ReplayResponse(
        replayed_count=count,
        start_time=request.start_time,
        end_time=end_time,
    )


# ===========================================
# Event subscriptions: retired in 27.01 (project decision D2, 2026-12-11)
# Saved with a target URL that nothing ever delivered to. Each route answers
# 410 Gone and names what to use; the routes are removed in 27.02.
# (Defined BEFORE /{event_id} catch-all to avoid "subscriptions" failing UUID parse)
# ===========================================

_SUBSCRIPTIONS_GONE: dict[int | str, dict[str, Any]] = {
    status.HTTP_410_GONE: {"description": "Retired in 27.01; the detail names what to use."}
}


def _subscriptions_gone() -> NoReturn:
    raise HTTPException(
        status_code=status.HTTP_410_GONE,
        detail=(
            "Event subscriptions were retired in 27.01 and are removed in 27.02: nothing "
            "delivered to them. Use webhooks (/api/v1/webhooks/) or alert rules (/api/v1/alert-rules/rules)."
        ),
    )


@router.get(
    "/subscriptions",
    deprecated=True,
    status_code=status.HTTP_410_GONE,
    responses=_SUBSCRIPTIONS_GONE,
)
async def list_subscriptions(
    current_user: CurrentUser = Depends(get_current_active_user),
) -> None:
    """Retired: use webhooks (/api/v1/webhooks/) or alert rules (/api/v1/alert-rules/rules)."""
    _subscriptions_gone()


@router.post(
    "/subscriptions",
    deprecated=True,
    status_code=status.HTTP_410_GONE,
    responses=_SUBSCRIPTIONS_GONE,
)
async def create_subscription(
    current_user: CurrentUser = Depends(require_permissions("events:subscribe")),
) -> None:
    """Retired: use webhooks (/api/v1/webhooks/) or alert rules (/api/v1/alert-rules/rules)."""
    _subscriptions_gone()


@router.patch(
    "/subscriptions/{subscription_id}",
    deprecated=True,
    status_code=status.HTTP_410_GONE,
    responses=_SUBSCRIPTIONS_GONE,
)
async def update_subscription(
    subscription_id: str,
    current_user: CurrentUser = Depends(require_permissions("events:subscribe")),
) -> None:
    """Retired: use webhooks (/api/v1/webhooks/) or alert rules (/api/v1/alert-rules/rules)."""
    _subscriptions_gone()


@router.delete(
    "/subscriptions/{subscription_id}",
    deprecated=True,
    status_code=status.HTTP_410_GONE,
    responses=_SUBSCRIPTIONS_GONE,
)
async def delete_subscription(
    subscription_id: str,
    current_user: CurrentUser = Depends(require_permissions("events:subscribe")),
) -> None:
    """Retired: use webhooks (/api/v1/webhooks/) or alert rules (/api/v1/alert-rules/rules)."""
    _subscriptions_gone()


# ===========================================
# Single Event (catch-all — must be LAST)
# ===========================================


@router.get("/{event_id}", response_model=EventResponse)
async def get_event(
    event_id: UUID,
    session: AsyncSession = Depends(get_logdb_session),  # EventRecord → LogDB
    current_user: CurrentUser = Depends(get_current_active_user),
) -> dict[str, Any]:
    """Get a single event by ID."""
    service = EventService(session)
    event = await service.get_event_by_id(event_id)

    if not event:
        raise HTTPException(status_code=404, detail="Event not found")

    # Check organization access
    if event.organization_id and event.organization_id != current_user.organization_id:
        if not is_unscoped_superuser(current_user):
            raise HTTPException(status_code=403, detail="Access denied")

    # get_event_by_id filters by id only — a site-limited operator could
    # read a sibling-site event by guessing/enumerating its UUID. Enforce the
    # per-user site grant (no-op for super / org admin and NULL site_id =
    # org-level event). 404 shape, no existence oracle.
    assert_can_access_site(current_user, event.site_id, detail="Event not found")

    return event.to_dict()
