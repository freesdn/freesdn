# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Remote Agent API Endpoints
=========================================

REST API for managing remote site agents.
Includes agent registration, approval, CRUD, heartbeats,
task management, WebSocket connections, and cleanup utilities.
"""

import asyncio
import contextlib
import hashlib
import json
import logging
import time
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    Header,
    HTTPException,
    Query,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import Integer, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.channel_secrets import channels_for_storage, stored_channels_held
from app.core.config import settings
from app.core.dependencies import (
    CurrentUser,
    is_unscoped_superuser,
    require_permissions,
)
from app.core.known_caller import first_message, signed_in
from app.core.redaction import REDACTED_MARK, mask_config
from app.core.site_access import assert_can_access_site, reachable_site_ids, site_scope_filter
from app.core.tenancy import tenant_filter
from app.core.url_secrets import exception_text, reply_text
from app.db import get_session
from app.db.session import get_logdb_session
from app.models.agents import AgentSchedule, AgentScheduleRun, AgentTaskType, RemoteAgent
from app.models.core import Site
from app.models.devices import DiscoveredHost
from app.schemas.agents import (
    AgentAuthRequest,
    AgentAuthResponse,
    AgentFingerprintRequest,
    AgentRegisterRequest,
    AgentRegisterResponse,
    AgentResponse,
    AgentStatsResponse,
    AgentSummary,
    AgentUpdateRequest,
    HeartbeatCreate,
    HeartbeatResponse,
    InteractiveScanRequest,
    InteractiveScanResponse,
    TaskCreate,
    TaskResponse,
    TaskUpdate,
)
from app.schemas.core import MessageResponse, PaginatedResponse
from app.services.adapter_preflight_common import confirmation_required, payload_confirmed
from app.services.adapter_staging import AdapterStagingService
from app.services.release_signing_async import agent_release_operation
from app.services.remote_agent import (
    DEVICE_WRITE_TASK_TYPES,
    REQUESTED_BY_KEY,
    AgentCommand,
    AgentCommandType,
    AgentNotFoundError,
    AgentRegistryService,
    AgentReportType,
    PersistentAgentService,
    log_agent_update,
    scan_for_agent,
)

logger = logging.getLogger(__name__)

#: How long the agent may take on a task dispatched through this endpoint.
#: Bounded because the value reaches asyncio.wait_for on the agent side.
_TASK_DISPATCH_TIMEOUT_SECONDS = 300

router = APIRouter()


# =============================================================================
# Helpers
# =============================================================================


def _org_id(user: Any) -> UUID:
    """Extract organization_id from the current user; raise if missing."""
    oid = getattr(user, "organization_id", None)
    if not oid:
        raise HTTPException(400, detail="Organization context required")
    return oid


def _org_site_filter(organization_id: UUID) -> Any:
    """Return a scalar subquery of site IDs belonging to the organization."""
    return (
        select(Site.id)
        .where(Site.organization_id == organization_id, Site.deleted_at.is_(None))
        .scalar_subquery()
    )


async def _verify_agent_org(
    agent_id: UUID,
    organization_id: UUID,
    session: AsyncSession,
    current_user: "CurrentUser | None" = None,
) -> "RemoteAgent":
    """
    Fetch an agent by ID and verify it belongs to the given organization
    AND that a site-limited caller is granted the agent's
    site — without this, a site-limited user could read or dispatch commands to
    agents in sibling sites of the same org. Raises 404 otherwise.
    """
    svc = PersistentAgentService(session)
    agent = await svc.get_agent(agent_id)
    if not agent or agent.organization_id != organization_id:
        raise HTTPException(status_code=404, detail="Agent not found")
    if current_user is not None:
        assert_can_access_site(current_user, agent.site_id, detail="Agent not found")
    return agent


def _with_stored(sent: Any, stored: Any, shown: Any) -> Any:
    """What the reply showed and gets back unchanged keeps its stored value, hidden or not.

    A mask in a list that was changed has no value of its own: it is refused, where it
    would have been saved as the login itself.
    """
    if sent == shown:
        return stored
    if isinstance(sent, dict):
        old, seen = ({**v} if isinstance(v, dict) else {} for v in (stored, shown))
        return {
            key: _with_stored(value, old.get(key), seen.get(key)) for key, value in sent.items()
        }
    if isinstance(sent, list):
        return [_with_stored(value, None, None) for value in sent]
    if sent == REDACTED_MARK:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "A hidden value of these settings cannot be kept where the list around it was "
            "changed. Enter it again.",
        )
    return sent


def _agent_to_response(agent: Any) -> AgentResponse:
    """Convert DB model to response schema."""
    return AgentResponse(
        id=agent.id,
        name=agent.name,
        description=agent.description,
        agent_type=agent.agent_type,
        version=agent.version,
        platform=agent.platform,
        capabilities=agent.capabilities if isinstance(agent.capabilities, dict) else {},
        supported_vendors=agent.supported_vendors or [],
        # Whatever a person put there, and every reader of agents is shown it (E1680).
        config=mask_config(agent.config or {}, REDACTED_MARK),
        last_ip=agent.last_ip,
        last_hostname=agent.last_hostname,
        status=agent.status,
        last_seen=agent.last_seen,
        last_heartbeat=agent.last_heartbeat,
        uptime_seconds=agent.uptime_seconds or 0,
        connected_at=agent.connected_at,
        disconnected_at=agent.disconnected_at,
        total_connections=agent.total_connections or 0,
        total_tasks_executed=agent.total_tasks_executed or 0,
        failed_tasks=agent.failed_tasks or 0,
        poll_interval=agent.poll_interval or 30,
        is_approved=agent.is_approved,
        approved_at=agent.approved_at,
        is_enabled=agent.is_enabled,
        site_id=agent.site_id,
        organization_id=agent.organization_id,
        site_name=agent.site.name if agent.site else None,
        organization_name=agent.organization.name if agent.organization else None,
        approved_by_name=(agent.approved_by.username if agent.approved_by else None),
        notification_channels=agent.notification_channels or {},
        offline_threshold_seconds=agent.offline_threshold_seconds or 180,
        offline_notified_at=agent.offline_notified_at,
        created_at=agent.created_at,
        updated_at=agent.updated_at,
    )


def _agent_to_summary(agent: Any) -> AgentSummary:
    """Convert DB model to summary schema."""
    said = agent.capabilities if isinstance(agent.capabilities, dict) else {}
    return AgentSummary(
        id=agent.id,
        name=agent.name,
        agent_type=agent.agent_type,
        status=agent.status,
        last_ip=agent.last_ip,
        last_heartbeat=agent.last_heartbeat,
        site_id=agent.site_id,
        site_name=agent.site.name if agent.site else None,
        is_approved=agent.is_approved,
        is_enabled=agent.is_enabled,
        needs_attention=bool(said.get("listeners_down") or said.get("clock_offset_seconds")),
    )


async def _authenticate_agent(
    session: AsyncSession,
    agent_id: UUID,
    agent_key: str,
) -> RemoteAgent:
    """Authenticate an agent using its plaintext key against the stored hash."""
    svc = PersistentAgentService(session)
    agent = await svc.verify_credentials(agent_id, agent_key)
    # reject unapproved agents the same way disabled ones are rejected.
    # Previously only is_enabled was checked, allowing an unapproved agent to
    # authenticate and receive commands through _authenticate_agent callers.
    if not agent or not agent.is_enabled or not agent.is_approved:
        raise HTTPException(status_code=401, detail="Invalid agent key")
    return agent


# =============================================================================
# Agent Registration
# =============================================================================


@router.post("/register", response_model=AgentRegisterResponse)
@agent_release_operation
async def register_agent(
    data: AgentRegisterRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("agent:create"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """
    Register a new remote agent for a site. This needs a signed-in session: an API
    key cannot register one.

    Returns a one-time API key that must be stored securely.
    The key is never shown again after this response.
    """
    # The agent's own key never expires, so an API key that ends tomorrow, or is about
    # to be revoked, left a login behind, as it did by making another key (E504).
    if current_user.is_scoped or current_user.token_claims.get("auth_method") == "api_key":
        raise HTTPException(
            status_code=403,
            detail="Sign in to register an agent; an API key cannot register one",
        )

    svc = PersistentAgentService(session)

    org_id = _org_id(current_user)

    # Verify site belongs to caller's org BEFORE registering — without
    # this, an org_admin could mint an agent attached to a foreign org's
    # site, and the FK constraint would only bubble a 500 (instead of a
    # clean 404) since core.sites is a global table.
    site_check = await session.execute(
        select(Site.id).where(
            Site.id == data.site_id,
            Site.organization_id == org_id,
            Site.deleted_at.is_(None),
        )
    )
    if site_check.scalar_one_or_none() is None:
        raise HTTPException(status_code=404, detail="Site not found")
    # a site-limited user may only register agents at granted sites.
    assert_can_access_site(current_user, data.site_id, detail="Site not found")

    # Resolve a separately trusted identity before minting an agent credential.
    # A public-key read must never initialize a key, and a missing pin must not
    # turn an otherwise successful registration into an unpinned installation.
    from app.services.agent_signing_identity import (
        persist_enrollment_pin,
        read_trusted_signing_identity,
    )
    from app.services.release_signing import SigningKeyError

    try:
        identity = await read_trusted_signing_identity()
    except SigningKeyError:
        # Say what to do: a fresh install has no signing identity, and the agent
        # walk on the lab (2026-12-10) found nothing in the product that creates it.
        raise HTTPException(
            503,
            "Agent enrolment is not set up on this server yet: an administrator must first "
            "create its agent signing identity (POST /api/v1/auth/agent-signing/preflight, "
            "then POST /api/v1/auth/agent-signing/execute-local)",
        ) from None
    try:
        agent, api_key = await svc.register_agent(
            name=data.name,
            site_id=data.site_id,
            organization_id=org_id,
            description=data.description,
            agent_type=data.agent_type,
        )
        await persist_enrollment_pin(
            session, agent_id=agent.id, actor_id=current_user.id, identity=identity
        )
        await session.commit()
    except SigningKeyError:
        await session.rollback()
        raise HTTPException(
            503, "Signing identity changed; agent registration was not confirmed"
        ) from None
    except Exception:
        await session.rollback()
        raise
    _release_key_fp = identity.public_key_sha256

    # NOTE: audit agent registration. Previously this endpoint
    # minted a long-lived API key without any audit trail — an attacker
    # who briefly compromised an org_admin could register a back-door
    # agent and leave no record. We log the registration with the agent
    # ID + site, but explicitly DO NOT include ``api_key`` in metadata
    # (the key would otherwise persist in the audit log forever).
    try:
        from app.services.audit import AuditService

        audit = AuditService(session)
        await audit.log(
            action="agent.register",
            resource_type="agent",
            resource_id=agent.id,
            resource_name=data.name,
            actor_id=current_user.id,
            actor_name=getattr(current_user, "full_name", None)
            or getattr(current_user, "email", None),
            actor_email=getattr(current_user, "email", None),
            organization_id=org_id,
            site_id=data.site_id,
            extra_metadata={
                "agent_type": data.agent_type,
                "agent_id": str(agent.id),
                # NOTE: do NOT include api_key here — it must never
                # land in the audit trail.
            },
            tags=["agent", "registration"],
        )
        await session.commit()
    except Exception:
        # Audit-log failure must never break the registration response;
        # the key has already been minted and the operator needs it back.
        logger.warning(
            "Failed to create audit log for agent registration %s",
            agent.id,
            exc_info=True,
        )

    # Build WebSocket URL from PUBLIC_BASE_URL
    base = settings.PUBLIC_BASE_URL.rstrip("/")
    ws_base = base.replace("https://", "wss://").replace("http://", "ws://")
    ws_url = f"{ws_base}{settings.API_V1_PREFIX}/agents/ws/{agent.id}"

    # Return exactly the immutable pin committed alongside this credential.
    # No later filesystem lookup or empty-fingerprint fallback is permitted.
    return AgentRegisterResponse(
        agent_id=str(agent.id),
        agent_key=api_key,
        websocket_url=ws_url,
        release_key_sha256=_release_key_fp,
        # The agent's ``register`` command makes this call and keeps the answer itself. This
        # text is for whoever made it by hand: nothing of the agent takes an id and a key.
        instructions=(
            f"The FreeSDN agent registers itself and gets its own id and key; it cannot take "
            f"the ones above. Delete this agent, then run on the agent's machine:\n"
            f"  freesdn-agent register --server {base} --site-id {data.site_id}\n"
            f"The Downloads page has the full command for each system; on Linux it has to run "
            f"as the service's account. Then approve the agent under Agents."
        ),
    )


# =============================================================================
# Agent CRUD
# =============================================================================


@router.get("/", response_model=PaginatedResponse[AgentSummary])
async def list_agents(
    current_user: Annotated[CurrentUser, Depends(require_permissions("agent:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    site_id: UUID | None = None,
    agent_status: str | None = Query(None, alias="status"),
    agent_type: str | None = None,
    is_approved: bool | None = None,
    page: int = Query(1, ge=1),
    per_page: int = Query(25, ge=1, le=200),
) -> Any:
    """List agents with optional filtering and pagination."""
    svc = PersistentAgentService(session)

    org_id = _org_id(current_user)
    offset = (page - 1) * per_page

    agents, total = await svc.list_agents(
        organization_id=org_id,
        site_id=site_id,
        status=agent_status,
        agent_type=agent_type,
        is_approved=is_approved,
        limit=per_page,
        offset=offset,
        accessible_site_ids=reachable_site_ids(current_user),
    )

    items = [_agent_to_summary(a) for a in agents]
    return PaginatedResponse.create(items, total, page, per_page)


@router.get("/stats", response_model=AgentStatsResponse)
async def get_agent_stats(
    current_user: Annotated[CurrentUser, Depends(require_permissions("agent:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get aggregate agent statistics."""
    org_id = _org_id(current_user)

    # A site-limited caller must only see aggregate counts for agents in their
    # granted sites: the org-wide aggregate would otherwise leak sibling-site
    # agent totals. The canonical site_scope_filter narrows the one query.
    scope = (
        site_scope_filter(current_user, RemoteAgent.site_id)
        if current_user.is_site_limited
        else None
    )
    svc = PersistentAgentService(session)
    stats = await svc.get_agent_stats(organization_id=org_id, scope=scope)
    return AgentStatsResponse(**stats)


@router.get("/site/{site_id}", response_model=list[AgentSummary])
async def get_agents_for_site(
    site_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("agent:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get all agents for a specific site."""
    org_id = _org_id(current_user)

    # Verify the site belongs to the caller's organization
    site_result = await session.execute(
        select(Site).where(
            Site.id == site_id, Site.organization_id == org_id, Site.deleted_at.is_(None)
        )
    )
    if not site_result.scalar_one_or_none():
        raise HTTPException(status_code=404, detail="Site not found")

    # Enforce per-user site grant: a site-limited user must
    # not be able to probe sibling sites within the same org.
    assert_can_access_site(current_user, site_id, detail="Site not found")

    svc = PersistentAgentService(session)
    agents = await svc.get_agents_for_site(site_id)
    return [_agent_to_summary(a) for a in agents]


@router.get("/{agent_id}", response_model=AgentResponse)
async def get_agent(
    agent_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("agent:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get a single agent by ID."""
    org_id = _org_id(current_user)
    agent = await _verify_agent_org(agent_id, org_id, session, current_user)
    return _agent_to_response(agent)


async def _drop_live_agent_socket(agent_id: UUID, kind: str) -> None:
    """Close the live socket of an agent whose access just ended (deleted or disabled).

    A socket is authenticated once, at connect, so commands for the site could still
    be routed to it after its key stopped working. The registry is per process, so the
    other API processes are told to drop theirs too (websocket_pubsub, ``kind``).
    """
    if _agent_registry is not None:
        try:
            await _agent_registry.unregister_connection(str(agent_id))
        except Exception:
            logger.warning("Could not drop the live socket of agent %s (%s)", agent_id, kind)
    try:
        from app.services.websocket_pubsub import get_ws_pubsub

        await get_ws_pubsub().publish_control({"kind": kind, "agent_id": str(agent_id)})
    except Exception:
        logger.warning("Could not tell the other processes to drop agent %s (%s)", agent_id, kind)


#: How often a connected agent's access is read again, and how often the hold loop
#: wakes up to see whether its connection has ended.
_AGENT_RECHECK_SECONDS = 30.0
_AGENT_HOLD_POLL_SECONDS = 1.0
#: How long a socket is kept while its agent's access cannot be read, counted from the
#: last read that allowed it.
_AGENT_RECHECK_GRACE_SECONDS = 60.0


async def _agent_may_stay_connected(agent_id: UUID) -> bool:
    """Whether the agent is still enabled, approved and not deleted (a fresh session)."""
    from app.db import async_session_factory

    async with async_session_factory() as check:
        row = (
            await check.execute(
                select(
                    RemoteAgent.is_enabled, RemoteAgent.is_approved, RemoteAgent.deleted_at
                ).where(RemoteAgent.id == agent_id)
            )
        ).first()
    return row is not None and bool(row[0]) and bool(row[1]) and row[2] is None


#: Access reads, and steps of a socket's cleanup, given up on: each was cancelled and
#: finishes on its own, held here until it has (a task no one references can be
#: collected mid-run).
_ABANDONED_RECHECKS: set[asyncio.Task[Any]] = set()


def _recheck_ended(task: asyncio.Task[Any]) -> None:
    _ABANDONED_RECHECKS.discard(task)
    if not task.cancelled():
        task.exception()  # retrieved: a read given up on has no one to answer


def _abandon_recheck(task: asyncio.Task[Any]) -> None:
    if task.done():
        _recheck_ended(task)
        return
    task.cancel()
    _ABANDONED_RECHECKS.add(task)
    task.add_done_callback(_recheck_ended)


async def _agent_access_within(agent_id: UUID, seconds: float) -> bool:
    """The agent's access (:func:`_agent_may_stay_connected`) read within ``seconds``;
    TimeoutError when it did not answer.

    ``asyncio.wait_for`` ran the read in the caller's task and, at its timeout, waited
    for the read to finish cancelling; a read stuck on a frozen database takes as long
    to cancel as to answer (see the readiness engine in ``db/session.py``), so the grace
    period did not bound the socket (12-18 recheck). The read is its own task, given up
    on unawaited: cancelled and left to end on its own, as is one whose caller is
    cancelled."""
    task = asyncio.ensure_future(_agent_may_stay_connected(agent_id))
    try:
        done, _ = await asyncio.wait({task}, timeout=max(seconds, 0.0))
    except asyncio.CancelledError:
        _abandon_recheck(task)
        raise
    if task in done:
        return task.result()
    _abandon_recheck(task)
    raise TimeoutError("the agent's access could not be read in time")


async def _hold_agent_connection(connection: Any, agent_id: UUID) -> None:
    """Keep the agent's socket until it disconnects or the agent loses its access.

    A disable or a delete drops the socket at once through the registry, here and in
    the other API processes (``_drop_live_agent_socket``). This recheck is the second
    guard, for a process that missed that message (Valkey down): a disabled agent
    keeps its channel for at most one recheck interval. A failed read keeps the socket
    only within a grace period from the last read that allowed it; after that the
    socket is closed and the agent is checked again at its next connect. A failed read
    kept the socket for good, so a disable whose message was lost left its channel
    open while the database could not be read (12-17 evening security review, Medium).
    """
    next_check = time.monotonic() + _AGENT_RECHECK_SECONDS
    last_allowed = time.monotonic()
    while connection._running:
        await asyncio.sleep(_AGENT_HOLD_POLL_SECONDS)
        if time.monotonic() < next_check:
            continue
        next_check = time.monotonic() + _AGENT_RECHECK_SECONDS
        # The read within what is left of the grace period: one that never answered
        # kept the socket for good, the grace checked only once a read failed (12-18
        # review). A read cut off counts as a failed one. It has at least one poll
        # interval, so a read made as the grace ends still has a moment to answer: the
        # socket is kept past the grace by that interval at most.
        left = last_allowed + _AGENT_RECHECK_GRACE_SECONDS - time.monotonic()
        try:
            allowed = await _agent_access_within(agent_id, max(left, _AGENT_HOLD_POLL_SECONDS))
        except Exception:
            if time.monotonic() - last_allowed < _AGENT_RECHECK_GRACE_SECONDS:
                logger.warning("Agent %s access recheck failed; keeping its socket", agent_id)
                continue
            logger.warning(
                "Agent %s access could not be read within the grace period; closing its socket",
                agent_id,
            )
            return
        if not allowed:
            logger.info("Agent %s lost its access; closing its socket", agent_id)
            return
        last_allowed = time.monotonic()


@router.patch("/{agent_id}", response_model=AgentResponse)
async def update_agent(
    agent_id: UUID,
    data: AgentUpdateRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("agent:write"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Update agent configuration."""
    org_id = _org_id(current_user)
    stored = await _verify_agent_org(agent_id, org_id, session, current_user)

    svc = PersistentAgentService(session)

    update_data = data.model_dump(exclude_unset=True)
    # Never trust user-supplied organization_id
    update_data.pop("organization_id", None)
    if update_data.get("notification_channels") is not None:
        # A setting the reply hid comes back as its mask: the stored value is kept. The
        # masks are checked against the row as committed, held until this edit commits.
        update_data["notification_channels"] = channels_for_storage(
            update_data["notification_channels"],
            await stored_channels_held(session, RemoteAgent, stored.id) or {},
            context=str(stored.id),
        )
    if update_data.get("config") is not None:
        kept = stored.config or {}
        update_data["config"] = _with_stored(
            update_data["config"], kept, mask_config(kept, REDACTED_MARK)
        )
    agent = await svc.update_agent(agent_id, **update_data)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    await session.commit()
    if update_data.get("is_enabled") is False:
        # A disabled agent's key is refused from here on, but the socket it holds was
        # authenticated at connect and kept taking commands for its site (security
        # review 2026-12-12): drop it, as a deletion does.
        await _drop_live_agent_socket(agent_id, "agent_disabled")
    return _agent_to_response(agent)


@router.post("/{agent_id}/approve", response_model=AgentResponse)
async def approve_agent(
    agent_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("agent:admin"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Approve an agent to allow task execution."""
    org_id = _org_id(current_user)
    await _verify_agent_org(agent_id, org_id, session, current_user)

    svc = PersistentAgentService(session)
    agent = await svc.approve_agent(agent_id, approved_by_id=current_user.id)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    await session.commit()
    return _agent_to_response(agent)


@router.delete("/{agent_id}", response_model=MessageResponse)
async def delete_agent(
    agent_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("agent:delete"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    logdb: Annotated[AsyncSession, Depends(get_logdb_session)],
) -> Any:
    """Soft-delete an agent and purge its heartbeats from LogDB."""
    org_id = _org_id(current_user)
    await _verify_agent_org(agent_id, org_id, session, current_user)

    svc = PersistentAgentService(session)
    deleted = await svc.soft_delete_agent(agent_id, logdb_session=logdb)
    if not deleted:
        raise HTTPException(status_code=404, detail="Agent not found")

    await logdb.commit()
    await session.commit()

    # Its key is dead from here on, but a socket it already holds was
    # authenticated once at connect and never again, so commands for the site
    # could still be routed to it. Drop it, here and in the other processes.
    await _drop_live_agent_socket(agent_id, "agent_deleted")
    return MessageResponse(message="Agent deleted successfully")


# =============================================================================
# Heartbeats
# =============================================================================


@router.post("/{agent_id}/heartbeat", response_model=HeartbeatResponse)
async def record_heartbeat(
    agent_id: UUID,
    data: HeartbeatCreate,
    session: Annotated[AsyncSession, Depends(get_session)],
    logdb: Annotated[AsyncSession, Depends(get_logdb_session)],
    x_agent_key: str = Header(..., alias="X-Agent-Key"),
) -> Any:
    """
    Record agent heartbeat.

    Called by the agent process to report health status.
    Requires X-Agent-Key header for authentication.
    """
    svc = PersistentAgentService(session)
    await _authenticate_agent(session, agent_id, x_agent_key)

    heartbeat = await svc.record_heartbeat(
        agent_id=agent_id,
        cpu_percent=data.cpu_percent,
        memory_percent=data.memory_percent,
        disk_percent=data.disk_percent,
        status=data.status,
        latency_ms=data.latency_ms,
        managed_devices=data.managed_devices,
        active_tasks=data.active_tasks,
        logdb_session=logdb,
    )

    await logdb.commit()
    await session.commit()
    return HeartbeatResponse(
        id=heartbeat.id,
        agent_id=heartbeat.agent_id,
        timestamp=heartbeat.timestamp,
        cpu_percent=heartbeat.cpu_percent,
        memory_percent=heartbeat.memory_percent,
        disk_percent=heartbeat.disk_percent,
        status=heartbeat.status,
        latency_ms=heartbeat.latency_ms,
        managed_devices=heartbeat.managed_devices,
        active_tasks=heartbeat.active_tasks,
    )


@router.get("/{agent_id}/heartbeats", response_model=list[HeartbeatResponse])
async def get_heartbeats(
    agent_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("agent:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    logdb: Annotated[AsyncSession, Depends(get_logdb_session)],
    limit: int = Query(100, ge=1, le=1000),
    since_hours: int = Query(24, ge=1, le=168),
) -> Any:
    """Get heartbeat history for an agent (default last 24 hours)."""
    org_id = _org_id(current_user)
    await _verify_agent_org(agent_id, org_id, session, current_user)

    svc = PersistentAgentService(session)
    since = datetime.now(UTC) - timedelta(hours=since_hours)
    heartbeats = await svc.get_heartbeats(agent_id, limit=limit, since=since, logdb_session=logdb)

    return [
        HeartbeatResponse(
            id=hb.id,
            agent_id=hb.agent_id,
            timestamp=hb.timestamp,
            cpu_percent=hb.cpu_percent,
            memory_percent=hb.memory_percent,
            disk_percent=hb.disk_percent,
            status=hb.status,
            latency_ms=hb.latency_ms,
            managed_devices=hb.managed_devices,
            active_tasks=hb.active_tasks,
        )
        for hb in heartbeats
    ]


# =============================================================================
# Tasks
# =============================================================================


# Catastrophic / device-mutating task types. Queueing one of these tells the
# remote agent to change live device state (run an action, push config, rotate
# credentials) or to self-update — none are reversible from FreeSDN's side once
# the agent picks them up. Like the staged-write catastrophic gate
# (adapter_proxmox_preflight.gate), these require an explicit
# ``task_data["confirmed"] = true`` so a stray automation or a single
# agent:write toggle can't silently dispatch a destructive op. Read-only task
# types (scan_network, fingerprint_device, probe_api, backup_config,
# collect_metrics, get_device_status) are intentionally NOT gated.
_CONFIRM_REQUIRED_TASK_TYPES: frozenset[str] = frozenset(
    {
        AgentTaskType.EXECUTE_ACTION.value,
        AgentTaskType.PUSH_CONFIG.value,
        AgentTaskType.UPDATE_CREDENTIALS.value,
        AgentTaskType.UPDATE_AGENT.value,
    }
)


def _shown_task(task: Any) -> TaskResponse:
    """A task as a person reads it. What it carries for the agent can hold a login
    (``update_credentials``, ``push_config``), and reading tasks is an operator's; the agent
    itself gets it whole from ``/tasks/pending``."""
    shown = TaskResponse.model_validate(task)
    shown.task_data = mask_config(shown.task_data, "***")
    return shown


@router.post("/{agent_id}/tasks", response_model=TaskResponse)
async def create_task(
    agent_id: UUID,
    data: TaskCreate,
    current_user: Annotated[CurrentUser, Depends(require_permissions("agent:write"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Create a task for an agent to execute."""
    org_id = _org_id(current_user)
    agent = await _verify_agent_org(agent_id, org_id, session, current_user)
    # A read-only grant on the agent's site sees the agent but may not send it
    # work: the same ceiling the pending hand-out applies.
    if not current_user.has_site_permission("agent:write", agent.site_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your access to this site is read-only: tasks for its agent are refused.",
        )

    svc = PersistentAgentService(session)

    if not agent.is_approved:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Agent must be approved before assigning tasks",
        )

    # Catastrophic-op gate: device/config-mutating task types must carry an
    # explicit confirmation token, mirroring the staged-write confirmed=true
    # idiom. Without this a single agent:write call queues a live config push
    # / credential rotation / agent self-update with no second factor.
    #
    # payload_confirmed(), NOT bool(): every non-empty string is truthy in
    # Python, so bool("false") is True. task_data is an untyped dict[str, Any],
    # so an automation or integration layer that stringifies booleans sent an
    # explicit DECLINE as {"confirmed": "false"} and this gate PASSED it --
    # the task was created, committed and dispatched over the agent socket with
    # no second check downstream. "no", "off", "0" and "FALSE" did the same.
    if str(data.task_type) in _CONFIRM_REQUIRED_TASK_TYPES and not payload_confirmed(
        data.task_data
    ):
        raise confirmation_required(
            f"Task type {str(data.task_type)!r} mutates live device/agent state; "
            "re-submit with task_data.confirmed=true to proceed"
        )

    device_write = str(data.task_type) in DEVICE_WRITE_TASK_TYPES
    # A device change from an edge agent is refused while read-only mode is on,
    # like every other device write (the same effective flag as staging);
    # ``confirmed`` does not lift it. It is checked again when a queued task is
    # handed out (PersistentAgentService.refusal_at_dispatch).
    if device_write and await asyncio.to_thread(AdapterStagingService.is_read_only):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Read-only mode is on: device writes are refused.",
        )
    # The shipped agent receives work only over its socket, when it is sent, and
    # nothing sends a task when its time comes. A task scheduled for later was
    # once sent straight away; it is refused rather than recorded and never run.
    scheduled_at = data.scheduled_at
    if scheduled_at is not None:
        if scheduled_at.tzinfo is None:
            scheduled_at = scheduled_at.replace(tzinfo=UTC)
        if scheduled_at > datetime.now(UTC):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "Scheduling an agent task for later is not supported: the agent "
                    "receives a task only when it is sent. Send it when it should run."
                ),
            )

    task = await svc.create_task(
        agent_id=agent_id,
        task_type=data.task_type,
        # Who asked, so a task handed out later is re-authorized then. The
        # command sent below carries the caller's own task_data only.
        task_data={**(data.task_data or {}), REQUESTED_BY_KEY: str(current_user.id)},
        priority=data.priority,
        scheduled_at=data.scheduled_at,
        max_retries=data.max_retries,
    )

    await session.commit()

    # DISPATCH IT. This endpoint used to INSERT the row and stop, which is the
    # same bug POST /discovery/agent-scan had and had fixed: the only consumer
    # of a PENDING AgentTask is GET /agents/{id}/tasks/pending, documented as
    # "called by the agent process to poll for work" -- and the shipped agent
    # never calls it. It wires ws_client.on_command straight to its
    # TaskExecutor and receives work exclusively over the socket. There is no
    # poller and there never was.
    #
    # So a task created here sat at PENDING for ever. Confirmed against a live
    # daemon: POST /agents/{id}/tasks -> 200, and the task was still "pending"
    # thirty-six seconds later with the agent connected and heartbeating.
    from app.models.agents import AgentTask, AgentTaskStatus
    from app.services.remote_agent import (
        AgentCommand,
        AgentCommandType,
        record_device_task_handout,
    )

    registry = await get_agent_registry(session)
    connection = registry.find_connection(str(agent.id), agent.site_id, db_status=agent.status)
    if connection is None:
        # Left PENDING deliberately rather than failed: the agent may reconnect,
        # and a scheduled_at task is not late yet. The caller is told plainly
        # rather than being handed a task id that will never move.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Agent has no active WebSocket connection (DB status: {agent.status}); "
                "the task was recorded but cannot be delivered"
            ),
        )

    try:
        command_type = AgentCommandType(str(task.task_type))
    except ValueError:
        # An AgentTaskType with no AgentCommandType twin. The two vocabularies
        # overlap but are not identical, and sending a name the agent has no
        # handler for only earns an "Unknown command type" report.
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Task type {str(task.task_type)!r} cannot be dispatched to an agent",
        )

    # Register BEFORE sending. This is what makes the agent's action_result and
    # scan_progress reports mirror back into the agent_tasks row -- without it
    # the command runs on the agent and the task sits at PENDING for ever, which
    # is indistinguishable from never having been dispatched at all.
    if device_write and await asyncio.to_thread(AdapterStagingService.is_read_only):
        # Switched on while the task was being recorded.
        task.status = AgentTaskStatus.FAILED
        task.error_message = "Read-only mode is on: the device change was not sent."
        await session.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Read-only mode is on: device writes are refused.",
        )
    if device_write:
        # Recorded before it is sent: without a committed audit record the
        # device change does not leave.
        task_id = task.id
        try:
            await record_device_task_handout(session, task, agent, current_user.id, "websocket")
            await session.commit()
        except Exception:
            logger.error("Agent task %s withheld: its audit record could not be written", task_id)
            with contextlib.suppress(Exception):
                await session.rollback()
            with contextlib.suppress(Exception):
                await session.execute(
                    update(AgentTask)
                    .where(AgentTask.id == task_id)
                    .values(
                        status=AgentTaskStatus.FAILED,
                        error_message="The audit record could not be written; not sent.",
                    )
                )
                await session.commit()
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=(
                    "The device change could not be recorded in the audit log, so it "
                    "was not sent; try again."
                ),
            ) from None
        # The audit write can wait (on the audit chain's lock) past a switch to
        # read-only, so the switch is read again here (Postgres included: RO-1),
        # with nothing awaited between this check and the send.
        from app.core.runtime_flags import refresh_adapter_read_only

        await refresh_adapter_read_only()
        if AdapterStagingService.is_read_only():
            task.status = AgentTaskStatus.FAILED
            task.error_message = "Read-only mode is on: the device change was not sent."
            await session.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Read-only mode is on: device writes are refused.",
            )
    registry.register_interactive_task(str(task.id))
    try:
        await connection.send_command(
            AgentCommand(
                id=str(task.id),
                type=command_type,
                payload=data.task_data or {},
                priority=data.priority,
                timeout_seconds=float(_TASK_DISPATCH_TIMEOUT_SECONDS),
            ),
            wait_result=False,
        )
    except Exception as exc:
        registry.unregister_interactive_task(str(task.id))
        task.status = AgentTaskStatus.FAILED
        task.error_message = reply_text(f"Could not deliver to agent: {exception_text(exc)}")
        await session.commit()
        logger.warning("Task %s could not be delivered to agent %s: %s", task.id, agent_id, exc)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=reply_text(f"Could not deliver the task to the agent: {exception_text(exc)}"),
        ) from exc

    return _shown_task(task)


@router.get("/{agent_id}/tasks", response_model=list[TaskResponse])
async def list_agent_tasks(
    agent_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("agent:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    task_status: str | None = Query(None, alias="status"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> Any:
    """List tasks for a specific agent."""
    org_id = _org_id(current_user)
    await _verify_agent_org(agent_id, org_id, session, current_user)

    svc = PersistentAgentService(session)
    tasks = await svc.get_agent_tasks(
        agent_id,
        status=task_status,
        limit=limit,
        offset=offset,
    )
    return [_shown_task(t) for t in tasks]


@router.get("/{agent_id}/tasks/pending", response_model=list[TaskResponse])
async def get_pending_tasks(
    agent_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    x_agent_key: str = Header(..., alias="X-Agent-Key"),
) -> Any:
    """
    Get pending tasks for an agent.

    Called by the agent process to poll for work.
    Tasks are returned in priority order (1 = highest).
    Requires X-Agent-Key header for authentication.
    """
    svc = PersistentAgentService(session)
    await _authenticate_agent(session, agent_id, x_agent_key)
    tasks = await svc.get_pending_tasks(agent_id)
    return [TaskResponse.model_validate(t) for t in tasks]


@router.patch("/tasks/{task_id}", response_model=TaskResponse)
async def update_task(
    task_id: UUID,
    data: TaskUpdate,
    session: Annotated[AsyncSession, Depends(get_session)],
    x_agent_key: str = Header(..., alias="X-Agent-Key"),
) -> Any:
    """
    Update task status/progress.

    Called by the agent to report progress and results.
    Requires X-Agent-Key header for authentication.
    """
    svc = PersistentAgentService(session)

    # Verify the task belongs to an agent that matches the key
    from app.models.agents import AgentTask

    result = await session.execute(select(AgentTask).where(AgentTask.id == task_id))
    task = result.scalar_one_or_none()
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    await _authenticate_agent(session, task.agent_id, x_agent_key)

    update_data = data.model_dump(exclude_unset=True)
    task = await svc.update_task(task_id, **update_data)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")

    await session.commit()
    return TaskResponse.model_validate(task)


@router.delete("/tasks/{task_id}", response_model=MessageResponse)
async def cancel_task(
    task_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("agent:write"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Cancel a pending or running task."""
    org_id = _org_id(current_user)

    # Verify the task's agent belongs to the caller's organization
    from app.models.agents import AgentTask

    result = await session.execute(select(AgentTask).where(AgentTask.id == task_id))
    task = result.scalar_one_or_none()
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    await _verify_agent_org(task.agent_id, org_id, session, current_user)

    svc = PersistentAgentService(session)
    cancelled = await svc.cancel_task(task_id)
    if not cancelled:
        raise HTTPException(
            status_code=409, detail="This task has already finished; there is nothing to cancel"
        )

    await session.commit()
    return MessageResponse(message="Task cancelled")


# =============================================================================
# Interactive scan (operator-triggered, WS push)
# =============================================================================


@router.post(
    "/{agent_id}/scan",
    response_model=InteractiveScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def run_interactive_scan(
    agent_id: UUID,
    data: InteractiveScanRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("agent:write"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Dispatch a network scan to the agent via the live WebSocket.

    Unlike the legacy ``POST /discovery/agent-scan`` (which creates a
    pending DB task that the agent later polls for), this endpoint
    pushes the command immediately. The agent's ``scan_progress`` /
    ``scan_result`` reports are mirrored into the ``agent_tasks`` row
    so the web UI can poll ``GET /agents/{id}/scan/{task_id}`` to
    render a live progress card.

    Returns 409 if the agent is offline (no WS connection) since
    queueing a command we can't deliver would leave the task pinned
    in ``running`` forever.
    """
    org_id = _org_id(current_user)
    agent = await _verify_agent_org(agent_id, org_id, session, current_user)

    if not agent.is_approved or not agent.is_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Agent must be approved and enabled before running scans",
        )

    # Capability gate — matches the schedule-create validation so the
    # operator gets the same 400 they'd see when scheduling a scan_type
    # the agent can't run.
    # ``capabilities`` is agent-reported JSONB. The heartbeat path now refuses
    # a non-object, but a row written by an older build (or by a foreign agent
    # against an older backend) can still hold a list or a string, and ``.get``
    # on one of those is a 500 rather than a graceful "nothing reported yet".
    caps = agent.capabilities if isinstance(agent.capabilities, dict) else {}
    supported_types = caps.get("scan_types") or []
    if not isinstance(supported_types, list):
        supported_types = []
    if supported_types and data.scan_type not in supported_types:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"Agent does not support scan_type={data.scan_type!r}; supported: {supported_types}"
            ),
        )

    # Live WS in the registry is the ground truth, not the DB status column.
    # (The lag this used to work around is gone -- WS heartbeats do persist
    # ``last_heartbeat`` now -- but the registry is still the better source:
    # it knows whether the socket is up this instant, while the row knows only
    # when the last frame arrived.)
    registry = await get_agent_registry(session)
    connection = registry.find_connection(str(agent.id), agent.site_id, db_status=agent.status)
    if connection is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(f"Agent has no active WebSocket connection (DB status: {agent.status})"),
        )

    scan_type, note = scan_for_agent(agent, data.scan_type)
    svc = PersistentAgentService(session)
    task = await svc.create_task(
        agent_id=agent.id,
        task_type=AgentCommandType.SCAN_NETWORK.value,
        task_data={
            "scan_type": scan_type,
            "targets": data.targets or [],
            "requested_by": str(current_user.id),
            "interactive": True,
        },
        priority=3,
    )
    # Mark running immediately — the agent's first scan_progress tick
    # may not arrive for a few seconds, and we don't want the UI to
    # show "pending" against a command we've already wired.
    task.status = "running"
    task.started_at = datetime.now(UTC)
    if note:
        task.result = {"note": note}
    await session.commit()
    await session.refresh(task)

    command = AgentCommand(
        id=str(task.id),
        type=AgentCommandType.SCAN_NETWORK,
        payload={
            "scan_type": scan_type,
            "targets": data.targets or [],
        },
        priority=3,
        timeout_seconds=float(data.timeout_seconds),
    )

    registry.register_interactive_task(str(task.id))
    try:
        await connection.send_command(command, wait_result=False)
    except AgentNotFoundError as exc:
        registry.unregister_interactive_task(str(task.id))
        task.status = "failed"
        task.error_message = reply_text(exc)
        task.completed_at = datetime.now(UTC)
        await session.commit()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Agent disconnected before scan could be dispatched",
        ) from exc
    except Exception as exc:
        registry.unregister_interactive_task(str(task.id))
        task.status = "failed"
        task.error_message = reply_text(f"Dispatch failed: {exception_text(exc)}")
        task.completed_at = datetime.now(UTC)
        await session.commit()
        logger.exception("Interactive scan dispatch failed for agent %s", agent.id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to dispatch scan command",
        ) from exc

    return InteractiveScanResponse(
        task_id=task.id,
        agent_id=agent.id,
        scan_type=scan_type,
        status=task.status,
        dispatched_at=task.started_at or datetime.now(UTC),
        message=f"Scan dispatched to agent {agent.name!r}" + (f". {note}" if note else ""),
    )


@router.post(
    "/{agent_id}/fingerprint",
    response_model=InteractiveScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def run_fingerprint(
    agent_id: UUID,
    data: AgentFingerprintRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("agent:write"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Deep-probe a single device via the agent's FINGERPRINT_DEVICE command.

    Body must include ``ip_address`` (a single routable IP — CIDRs and
    ranges are rejected). The fingerprint runs every available scanner
    against the host (ICMP + port + HTTP banner + SNMP + mDNS + SSDP)
    and returns the merged result. Mirrors the interactive-scan dispatch
    pattern so progress + result land in the agent_tasks row and the same
    polling endpoint works.
    """
    # ip_address is now validated by AgentFingerprintRequest (single
    # routable IP, SSRF-safe) — no manual extraction or empty-check needed.
    ip = data.ip_address

    org_id = _org_id(current_user)
    agent = await _verify_agent_org(agent_id, org_id, session, current_user)

    if not agent.is_approved or not agent.is_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Agent must be approved and enabled before fingerprinting",
        )

    registry = await get_agent_registry(session)
    connection = registry.find_connection(str(agent.id), agent.site_id, db_status=agent.status)
    if connection is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(f"Agent has no active WebSocket connection (DB status: {agent.status})"),
        )

    svc = PersistentAgentService(session)
    task = await svc.create_task(
        agent_id=agent.id,
        task_type=AgentCommandType.FINGERPRINT_DEVICE.value,
        task_data={
            "ip_address": ip,
            "requested_by": str(current_user.id),
            "interactive": True,
        },
        priority=3,
    )
    task.status = "running"
    task.started_at = datetime.now(UTC)
    await session.commit()
    await session.refresh(task)

    command = AgentCommand(
        id=str(task.id),
        type=AgentCommandType.FINGERPRINT_DEVICE,
        payload={"ip_address": ip},
        priority=3,
        timeout_seconds=120.0,
    )

    registry.register_interactive_task(str(task.id))
    try:
        await connection.send_command(command, wait_result=False)
    except AgentNotFoundError as exc:
        # As for a scan: the agent's row said online, and no process has its socket (E1680).
        registry.unregister_interactive_task(str(task.id))
        task.status = "failed"
        task.error_message = reply_text(exc)
        task.completed_at = datetime.now(UTC)
        await session.commit()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Agent disconnected before the fingerprint could be dispatched",
        ) from exc
    except Exception as exc:
        registry.unregister_interactive_task(str(task.id))
        task.status = "failed"
        task.error_message = reply_text(f"Dispatch failed: {exception_text(exc)}")
        task.completed_at = datetime.now(UTC)
        await session.commit()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to dispatch fingerprint command",
        ) from exc

    return InteractiveScanResponse(
        task_id=task.id,
        agent_id=agent.id,
        scan_type="fingerprint",
        status=task.status,
        dispatched_at=task.started_at or datetime.now(UTC),
        message=f"Fingerprint dispatched to agent {agent.name!r} for {ip}",
    )


@router.get("/{agent_id}/scan/{task_id}", response_model=TaskResponse)
async def get_interactive_scan_status(
    agent_id: UUID,
    task_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("agent:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Return current state of an interactive scan task.

    Frontend polls this every ~1.5s while a scan is running. Status
    transitions from ``running`` → ``completed`` (devices in
    ``result``) or ``failed`` (reason in ``error_message``).
    """
    org_id = _org_id(current_user)
    await _verify_agent_org(agent_id, org_id, session, current_user)

    from app.models.agents import AgentTask

    result = await session.execute(
        select(AgentTask).where(
            AgentTask.id == task_id,
            AgentTask.agent_id == agent_id,
        )
    )
    task = result.scalar_one_or_none()
    if not task:
        raise HTTPException(status_code=404, detail="Scan task not found")

    return _shown_task(task)


# =============================================================================
# Agent Authentication
# =============================================================================


@router.post("/auth/verify", response_model=AgentAuthResponse)
async def verify_agent_auth(
    data: AgentAuthRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Verify agent credentials (agent_id + agent_key).

    NOTE: previously this endpoint returned three distinct
    failure shapes — bad UUID format, valid creds but ``is_enabled=False``,
    not-approved, and invalid creds. An attacker holding only a leaked
    agent_id could probe to learn whether the agent existed and whether it
    was enabled, which is useful intel for targeted social-engineering of
    the site operator (e.g. "your agent X is offline — please enable it").
    All failure cases now collapse to a single
    ``{"valid": false, "message": "Invalid credentials"}`` response and the
    real reason is logged server-side at WARNING for ops triage.
    """
    svc = PersistentAgentService(session)

    invalid_response = AgentAuthResponse(valid=False, message="Invalid credentials")

    try:
        agent_uuid = UUID(data.agent_id)
    except ValueError:
        logger.warning(
            "agent verify failed: agent_id=%r reason=invalid_uuid_format",
            data.agent_id,
        )
        return invalid_response

    agent = await svc.verify_credentials(agent_uuid, data.agent_key)
    if not agent:
        logger.warning(
            "agent verify failed: agent_id=%s reason=no_match_or_bad_key",
            agent_uuid,
        )
        return invalid_response

    # Collapse the disabled/not-approved branches into the same generic
    # failure so the caller learns nothing more than they would from a
    # plain bad-key response.
    if not agent.is_enabled:
        logger.warning(
            "agent verify failed: agent_id=%s reason=disabled",
            agent.id,
        )
        return invalid_response

    if not agent.is_approved:
        logger.warning(
            "agent verify failed: agent_id=%s reason=not_approved",
            agent.id,
        )
        return invalid_response

    return AgentAuthResponse(
        valid=True,
        agent_id=str(agent.id),
        site_id=str(agent.site_id) if agent.site_id else None,
        message="Authentication successful",
    )


# =============================================================================
# Maintenance Utilities
# =============================================================================


@router.post("/cleanup/stale", response_model=MessageResponse)
async def cleanup_stale_agents(
    current_user: Annotated[CurrentUser, Depends(require_permissions("agent:admin"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    timeout_seconds: int = Query(120, ge=60, le=3600),
) -> Any:
    """Mark agents as offline if they haven't sent a heartbeat recently."""
    from sqlalchemy import update as sa_update

    org_id = _org_id(current_user)
    cutoff = datetime.now(UTC) - timedelta(seconds=timeout_seconds)

    # a site-limited operator must only flip agents OFFLINE in their
    # granted sites. Without site_scope_filter this org-scoped UPDATE would
    # mutate sibling-site agent rows (status/disconnected_at). No-op for
    # org-admins / grant-less users.
    result = await session.execute(
        sa_update(RemoteAgent)
        .where(
            RemoteAgent.organization_id == org_id,
            RemoteAgent.status == "online",
            RemoteAgent.last_heartbeat < cutoff,
            RemoteAgent.deleted_at.is_(None),
            site_scope_filter(current_user, RemoteAgent.site_id),
        )
        .values(
            status="offline",
            disconnected_at=datetime.now(UTC),
        )
    )
    count = result.rowcount or 0
    await session.commit()
    return MessageResponse(
        message=f"Marked {count} stale agent(s) as offline",
        details={"count": count},
    )


@router.delete("/heartbeats/old", response_model=MessageResponse)
async def purge_old_heartbeats(
    current_user: Annotated[CurrentUser, Depends(require_permissions("agent:admin"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    logdb: Annotated[AsyncSession, Depends(get_logdb_session)],
    days: int = Query(7, ge=1, le=365),
) -> Any:
    """Purge heartbeat records older than N days."""
    from sqlalchemy import delete as sa_delete

    from app.models.agents import AgentHeartbeat

    _org_id(current_user)  # 400 if the caller has no organization context
    cutoff = datetime.now(UTC) - timedelta(days=days)

    # Resolve agent IDs from primary DB first (LogDB has no remote_agents table)
    # scope the agent-ID set to the caller's granted sites so a
    # site-limited operator can't DELETE sibling-site agents' heartbeat
    # history. The LogDB DELETE below is bounded by this id set, so this is
    # the only enforcement point. tenant_filter applies org + per-user site
    # grant; no-op for unscoped super, own-org for org-admins / grant-less users.
    # A deleted agent's go as well (freesdn:include-deleted).
    org_agent_result = await session.execute(
        select(RemoteAgent.id).where(tenant_filter(RemoteAgent, current_user))
    )
    org_agent_ids = [row[0] for row in org_agent_result.all()]

    if not org_agent_ids:
        return MessageResponse(
            message="Purged 0 old heartbeat record(s)",
            details={"count": 0, "older_than_days": days},
        )

    # Delete heartbeats from LogDB (time-series database)
    result = await logdb.execute(
        sa_delete(AgentHeartbeat).where(
            AgentHeartbeat.timestamp < cutoff,
            AgentHeartbeat.agent_id.in_(org_agent_ids),
        )
    )
    count = result.rowcount or 0
    await logdb.commit()
    return MessageResponse(
        message=f"Purged {count} old heartbeat record(s)",
        details={"count": count, "older_than_days": days},
    )


# =============================================================================
# WebSocket Endpoint (Agent Connection)
# =============================================================================

# Global in-memory registry for WebSocket connections
_agent_registry: AgentRegistryService | None = None
_agent_registry_lock: asyncio.Lock | None = None


async def get_agent_registry(db: AsyncSession) -> AgentRegistryService:
    """Get or create the global agent registry singleton (thread-safe)."""
    global _agent_registry, _agent_registry_lock
    if _agent_registry is not None:
        return _agent_registry
    if _agent_registry_lock is None:
        _agent_registry_lock = asyncio.Lock()
    async with _agent_registry_lock:
        if _agent_registry is None:
            _agent_registry = AgentRegistryService(db)
        return _agent_registry


# =============================================================================
# Listener reports (syslog / SNMP trap / DHCP)
# =============================================================================
#
# The agent's SNMP-trap, syslog and DHCP listeners report over this socket as
# ``device_event`` and ``log`` (freesdn_agent/listeners/{snmp_trap,syslog,
# dhcp_watcher}.py), and nothing was ever subscribed to either type.
# ``AgentConnection._handle_report`` looked up
# ``self._report_handlers[report.type]``, got an empty list, and returned --
# after the agent had already parsed the datagram and counted it as reported.
# So enabling enable_snmp_traps / enable_syslog / enable_dhcp_watcher bound
# privileged UDP 162/514 on the edge, produced a healthy-looking "reported"
# counter on the agent, and stored nothing at all. This is the same drop-on-
# the-floor bug already fixed for SCAN_RESULT and TOPOLOGY_UPDATE in
# ``AgentRegistryService.register_connection``; two of the seven report types
# were missed.
#
# Syslog and SNMP traps land in the collector's log store, which is the surface
# the Log Explorer already reads. DHCP sightings land in devices.discovered_hosts
# via the same ``upsert_batch`` the agent's scan results use.
#
# One row per report, one session per row -- the same shape the collector's own
# UDP receivers use. The connection's 10 messages a second bound this: what an
# agent sends past them is dropped before it gets here (remote_agent.py,
# _LinesOverTheRate). If that is ever raised, batch here first.

#: Per-line bound on an agent-forwarded log message. ``CollectorLog.message`` is
#: Text, so this is an abuse bound rather than a column limit; it matches the
#: 8 KB RFC 5424 ceiling the agent itself enforces before reporting.
_MAX_AGENT_LOG_MESSAGE = 8192

#: The agent's parser spells RFC 5424 severity 6 "info"
#: (freesdn_agent/listeners/syslog.py::SEVERITIES); the collector's own
#: receiver stores "informational" (SEVERITY_NAMES in
#: app/modules/collector/services/syslog.py) and ``GET /collector/logs``
#: filters with exact equality. Storing the agent's spelling verbatim would
#: put agent-forwarded lines in a bucket no severity filter can select.
_AGENT_SEVERITY_TO_STORED = {"info": "informational"}

#: Shared source-IP → device resolver (the collector's, with its own TTL cache),
#: built lazily so importing this module does not need a DB.
_agent_source_resolver: Any = None


def _clip(value: Any, limit: int) -> str | None:
    """A wire value as a string that fits its column, or None if empty."""
    if value is None:
        return None
    text = str(value).strip()
    return text[:limit] if text else None


async def _resolve_report_device(
    source_ip: str | None,
    organization_id: UUID | None,
    site_id: UUID | None = None,
) -> UUID | None:
    """Best-effort ``source_ip`` → ``Device.id`` for an agent-forwarded record. ``site_id``
    is the agent's: only a device of that site is named (E1576)."""
    global _agent_source_resolver
    if not source_ip or organization_id is None:
        return None
    try:
        from app.db import async_session_factory
        from app.modules.collector.services.manager import SourceResolver

        if _agent_source_resolver is None:
            _agent_source_resolver = SourceResolver(async_session_factory)
        resolved = await _agent_source_resolver.resolve(source_ip, organization_id, site_id)
    except Exception:
        logger.debug("Device resolution failed for %s", source_ip, exc_info=True)
        return None
    if resolved is None:
        return None
    resolved_org, device_id = resolved
    # Only stamp the device when it belongs to the reporting agent's own org.
    # An agent forwards whatever any host on its LAN sends it, and RFC1918
    # addresses collide freely across orgs on a multi-org install.
    return device_id if resolved_org == organization_id else None


def _unmapped(payload: dict[str, Any], mapped: set[str]) -> str | None:
    """The payload fields we did not give a column, as compact JSON."""
    extra = {k: v for k, v in payload.items() if k not in mapped}
    if not extra:
        return None
    try:
        return json.dumps(extra, default=str)[:2000]
    except (TypeError, ValueError):
        return None


def _make_log_report_handler(organization_id: UUID | None, site_id: UUID | None = None) -> Any:
    """Persist agent ``log`` reports (syslog) into collector.collector_logs."""

    async def _handle(report: Any) -> None:
        from app.services.discovered_hosts import plain_from_agent

        # A zero byte a device sent (the agent cleans the message, not the names) cost the line.
        payload = plain_from_agent(report.payload or {})
        if organization_id is None:
            # ``GET /collector/logs`` filters on
            # ``CollectorLog.organization_id == caller org``, so an org-less row
            # is a write no operator can ever read back. Drop it loudly rather
            # than growing an invisible table. (Same policy as the collector's
            # own receivers, which drop sources they cannot tenant-tag.)
            logger.warning(
                "Agent %s log report has no resolvable organization — dropping",
                report.agent_id,
            )
            return
        source_ip = _clip(payload.get("source_ip"), 45)
        message = _clip(payload.get("message"), _MAX_AGENT_LOG_MESSAGE)
        if not source_ip or not message:
            # Both columns are NOT NULL, and a record with no source cannot be
            # correlated to a device either. The shipped agent always sets both.
            logger.warning(
                "Agent %s log report has no source_ip/message — dropping",
                report.agent_id,
            )
            return

        severity = (_clip(payload.get("severity"), 20) or "").lower() or None
        severity = _AGENT_SEVERITY_TO_STORED.get(severity, severity)
        device_id = await _resolve_report_device(source_ip, organization_id, site_id)

        from app.db import async_session_factory
        from app.modules.collector.models import CollectorLog

        async with async_session_factory() as db:
            db.add(
                CollectorLog(
                    source_type="syslog",
                    source_ip=source_ip,
                    organization_id=organization_id,
                    device_id=device_id,
                    facility=_clip(payload.get("facility"), 20),
                    severity=severity,
                    hostname=_clip(payload.get("hostname"), 255),
                    app_name=_clip(payload.get("app_name"), 100),
                    message=message,
                    # Receive time, not the agent's clock: the Log Explorer
                    # defaults to the last hour, and a skewed edge clock would
                    # file the line outside every default time window. The
                    # agent's own stamp is preserved in raw_data.
                    timestamp=datetime.now(UTC),
                    raw_data=_unmapped(
                        payload,
                        {"source_ip", "message", "severity", "facility", "hostname", "app_name"},
                    ),
                )
            )
            await db.commit()

    return _handle


def _make_device_event_handler(
    site_id: UUID,
    organization_id: UUID | None,
    agent_uuid: UUID,
) -> Any:
    """Persist agent ``device_event`` reports (SNMP traps, DHCP sightings)."""

    async def _handle(report: Any) -> None:
        from app.services.discovered_hosts import plain_from_agent

        payload = plain_from_agent(report.payload or {})
        event_type = str(payload.get("event_type") or "")

        if event_type == "snmp_trap":
            await _store_snmp_trap(payload, organization_id, report.agent_id, site_id)
        elif event_type == "dhcp_discovery":
            await _store_dhcp_sighting(payload, site_id, organization_id, agent_uuid)
        elif event_type == "agent_update":
            log_agent_update(report.agent_id, payload)
        else:
            # Named rather than silently dropped: a new agent listener that
            # invents a device_event shape should show up in the log, not
            # vanish the way the whole report type used to.
            logger.warning(
                "Agent %s sent device_event of unknown type %r — dropping",
                report.agent_id,
                event_type,
            )

    return _handle


async def _store_snmp_trap(
    payload: dict[str, Any],
    organization_id: UUID | None,
    agent_id: str | None,
    site_id: UUID | None = None,
) -> None:
    if organization_id is None:
        # Unreadable once stored — see the note in _make_log_report_handler.
        logger.warning("Agent %s SNMP trap has no resolvable organization — dropping", agent_id)
        return

    source_ip = _clip(payload.get("source_ip"), 45)
    if not source_ip:
        logger.warning("Agent %s SNMP trap has no source_ip — dropping", agent_id)
        return

    version = _clip(payload.get("snmp_version"), 8) or "?"
    # v2c carries the trap identity in snmpTrapOID.0; v1 splits it across the
    # generic/specific pair.
    trap_type = _clip(payload.get("trap_oid"), 50)
    if not trap_type and payload.get("generic_trap") is not None:
        trap_type = _clip(
            f"generic:{payload.get('generic_trap')}/specific:{payload.get('specific_trap')}",
            50,
        )

    from app.modules.collector.services.snmp_trap import kept_variables

    variables, note = kept_variables(payload.get("variables"))
    device_id = await _resolve_report_device(source_ip, organization_id, site_id)

    from app.db import async_session_factory
    from app.modules.collector.models import CollectorLog

    async with async_session_factory() as db:
        db.add(
            CollectorLog(
                source_type="snmp_trap",
                source_ip=source_ip,
                organization_id=organization_id,
                device_id=device_id,
                enterprise_oid=_clip(payload.get("enterprise"), 200),
                trap_type=trap_type,
                varbinds=variables,
                # The community string is a device credential and /collector/logs
                # returns this message to any collector.logs.read holder. The
                # agent never sends it (only its length), and this must not start
                # reconstructing it.
                message=f"SNMP {version} trap from {source_ip} (community=<redacted>){note}",
                timestamp=datetime.now(UTC),
                raw_data=_unmapped(
                    payload,
                    {"source_ip", "variables", "enterprise", "trap_oid", "event_type"},
                ),
            )
        )
        await db.commit()


async def _store_dhcp_sighting(
    payload: dict[str, Any],
    site_id: UUID,
    organization_id: UUID | None,
    agent_uuid: UUID,
) -> None:
    if organization_id is None:
        logger.warning("DHCP sighting for site %s has no organization — dropping", site_id)
        return

    ip_address = _clip(payload.get("requested_ip"), 45)
    if not ip_address:
        # upsert_batch skips rows without an IP anyway; a DHCPDISCOVER before
        # the server has offered an address genuinely has none yet.
        return

    host = {
        "ip_address": ip_address,
        "mac_address": _clip(payload.get("mac_address"), 32),
        "hostname": _clip(payload.get("hostname"), 255),
        "discovered_via": ["dhcp"],
    }

    from app.db import async_session_factory
    from app.services.discovered_hosts import (
        announce_found_again,
        in_one_transaction,
        upsert_batch,
    )

    async with async_session_factory() as db:
        summary = await in_one_transaction(
            db,
            lambda: upsert_batch(
                db,
                site_id=site_id,
                organization_id=organization_id,
                discovered_by_agent_id=agent_uuid,
                hosts=[host],
            ),
        )
        await announce_found_again(db)
        logger.debug("DHCP sighting %s persisted: %s", ip_address, summary)


def _connection_values(agent: RemoteAgent, websocket: WebSocket) -> dict[str, Any]:
    """What a successful agent handshake records on the agent row.

    ``last_ip`` was in every agent response and written nowhere, so it was always
    empty. The address is ``websocket.client``, which uvicorn's proxy-headers
    middleware has already resolved against FORWARDED_ALLOW_IPS (the rule auth and
    setup follow), never a raw X-Forwarded-For header.
    """
    now = datetime.now(UTC)
    values: dict[str, Any] = {
        "status": "online",
        "connected_at": now,
        "last_seen": now,
        "total_connections": (agent.total_connections or 0) + 1,
    }
    client = websocket.client
    if client is not None and client.host:
        values["last_ip"] = client.host[:45]
    return values


async def _record_connect(
    session: AsyncSession,
    svc: PersistentAgentService,
    agent: RemoteAgent,
    websocket: WebSocket,
    registered_at: datetime,
) -> None:
    """Record this handshake's connect on the agent row, at ``registered_at`` (when its
    connection was registered), unless a later connect is recorded there.

    A handshake that stalled after registering (reading the site's organization) wrote
    a connect time later than that of a socket that connected meanwhile, and its
    cleanup then marked that live agent offline (12-18). The row is locked
    before the comparison, so of two handshakes the later one's time stays, whichever
    commits first, in this process or another.
    """
    # freesdn:include-deleted -- the lock is taken on this agent's own row by its id, so
    # that two handshakes compare in turn; a removed agent's row is locked the same way.
    recorded = await session.scalar(
        select(RemoteAgent.connected_at).where(RemoteAgent.id == agent.id).with_for_update()
    )
    if recorded is not None and recorded > registered_at:
        logger.info("Agent %s connected again meanwhile; its newer connect is kept", agent.id)
        return
    values = _connection_values(agent, websocket)
    values["connected_at"] = registered_at
    await svc.update_agent(agent.id, **values)


def _connect_time(agent: RemoteAgent) -> datetime:
    """This handshake's connect time: now, or just after the connect recorded on the
    agent's row when that is later. After the clock was set back, a reconnect's time
    was earlier than its gone predecessor's: it was never recorded (the row kept the
    predecessor's, often offline) and could not mark the agent offline when it ended
    (SORT F16)."""
    now = datetime.now(UTC)
    recorded = agent.connected_at
    if recorded is not None and recorded.tzinfo is None:
        recorded = recorded.replace(tzinfo=UTC)
    if recorded is not None and recorded >= now:
        return recorded + timedelta(microseconds=1)
    return now


#: How long each step of a socket's cleanup is given before it is left to end alone.
_AGENT_END_SECONDS = 10.0


async def _within(work: Any, what: str, agent_key: str) -> None:
    """Run one cleanup step for at most ``_AGENT_END_SECONDS``; one that does not end in
    time is cancelled and left to end on its own (``_abandon_recheck``)."""
    task = asyncio.ensure_future(work)
    try:
        done, _ = await asyncio.wait({task}, timeout=_AGENT_END_SECONDS)
    except asyncio.CancelledError:
        _abandon_recheck(task)
        raise
    if task not in done:
        _abandon_recheck(task)
        logger.warning("Could not %s %s in time", what, agent_key)
    elif not task.cancelled() and task.exception() is not None:
        logger.warning("Could not %s %s", what, agent_key)


async def _close_agent_socket(websocket: Any) -> None:
    """Close the socket unless either side already has."""
    from starlette.websockets import WebSocketState

    states = (
        getattr(websocket, "client_state", None),
        getattr(websocket, "application_state", None),
    )
    if WebSocketState.DISCONNECTED in states:
        return
    try:
        await websocket.close(code=1000)
    except Exception:
        logger.debug("The agent socket was already closed", exc_info=True)


def _detach_agent_connection(agent_key: str, connection: Any) -> None:
    if _agent_registry is not None:
        _agent_registry.detach_connection(agent_key, connection)


async def _unregister_agent_connection(agent_key: str, connection: Any) -> None:
    if _agent_registry is not None:
        await _agent_registry.unregister_connection(agent_key, connection=connection)


async def _mark_agent_offline(agent_key: str, connected_at: datetime) -> None:
    """Mark the agent offline unless a newer connect is recorded (another socket's, in
    this process or another). A session of its own: one left to end alone holds no
    one else's."""
    from app.db import async_session_factory

    async with async_session_factory() as db:
        await db.execute(
            update(RemoteAgent)
            .where(
                RemoteAgent.id == UUID(agent_key),
                RemoteAgent.deleted_at.is_(None),
                or_(
                    RemoteAgent.connected_at.is_(None),
                    RemoteAgent.connected_at <= connected_at,
                ),
            )
            .values(status="offline", disconnected_at=datetime.now(UTC))
        )
        await db.commit()


async def _end_agent_connection(opened: list[Any] | None, websocket: Any) -> None:
    """End what this socket's handshake opened, and only that.

    ``opened``: the agent's id, the connection the handshake registered and the connect
    time it recorded; None when the handshake registered nothing. The cleanup removed
    whatever connection held the agent's id and marked the agent offline: a socket that
    ended after its agent connected again dropped the newer connection, and so did a
    handshake refused for a wrong key, before any authentication (12-18 recheck). The
    agent is marked offline only while no newer connect is recorded (another process's
    included).

    The socket is closed first, and each step is bounded: stopping the connection's
    tasks and marking the agent offline may wait on a frozen database, and the socket of
    an agent whose access read was given up on stayed open while they did (12-18 round
    3, High). Before the close, the connection leaves the registry, with nothing awaited:
    while a slow close ran, a command still found it, was queued to the closing socket
    and was reported running, never delivered.
    """
    if opened is None:
        return
    agent_key, connection, connected_at = opened
    _detach_agent_connection(agent_key, connection)
    await _within(_close_agent_socket(websocket), "close the socket of agent", agent_key)
    await _within(
        _unregister_agent_connection(agent_key, connection),
        "end the connection of agent",
        agent_key,
    )
    await _within(_mark_agent_offline(agent_key, connected_at), "mark offline agent", agent_key)


@router.websocket("/ws/{agent_id}")
async def agent_websocket(
    websocket: WebSocket,
    agent_id: str,
    session: AsyncSession = Depends(get_session),
) -> None:
    """
    WebSocket endpoint for agent connections.

    Protocol:
    1. Agent connects and sends auth message: {"agent_key": "...", "site_id": "..."}
    2. Server verifies credentials
    3. Bidirectional message exchange begins
    4. Agent sends heartbeats and reports
    5. Server sends commands
    """
    # CSWSH protection: if an Origin header is present (browser client),
    # require it to be in the CORS allowlist. Non-browser agents typically
    # omit the Origin header and are allowed through.
    from app.api.v1.endpoints.websocket import _validate_ws_origin_optional

    if not await _validate_ws_origin_optional(websocket):
        return

    # What the handshake registered, for the cleanup: the agent's id, its connection and
    # the connect time recorded (see _end_agent_connection).
    opened: list[Any] | None = None
    try:
        # Step 1: Receive authentication message. How long it may take, and how many may
        # wait for one, is limited (E1945).
        try:
            auth_data = await first_message(websocket)
        except (TimeoutError, json.JSONDecodeError):
            await websocket.close(code=4001)
            return
        agent_key = auth_data.get("agent_key", "")
        site_id_str = auth_data.get("site_id", "")

        if not agent_key or not site_id_str:
            await websocket.send_json(
                {
                    "type": "auth_error",
                    "message": "Missing agent_key or site_id",
                }
            )
            await websocket.close(code=4001)
            return

        # Step 2: Verify credentials via DB
        svc = PersistentAgentService(session)
        try:
            agent_uuid = UUID(agent_id)
        except ValueError:
            await websocket.send_json(
                {
                    "type": "auth_error",
                    "message": "Invalid agent ID",
                }
            )
            await websocket.close(code=4001)
            return

        agent = await svc.verify_credentials(agent_uuid, agent_key)
        if not agent:
            await websocket.send_json(
                {
                    "type": "auth_error",
                    "message": "Invalid credentials",
                }
            )
            await websocket.close(code=4003)
            return

        if not agent.is_enabled:
            await websocket.send_json(
                {
                    "type": "auth_error",
                    "message": "Agent is disabled",
                }
            )
            await websocket.close(code=4003)
            return

        # mirror the is_enabled gate for unapproved agents so a
        # pending-approval agent cannot establish a WS channel and receive
        # commands. Matches the invariant enforced at /auth/verify and create_task.
        if not agent.is_approved:
            await websocket.send_json(
                {
                    "type": "auth_error",
                    "message": "Agent is not approved",
                }
            )
            await websocket.close(code=4003)
            return

        # Step 3: Verify site_id matches agent's assigned site (prevent spoofing)
        site_id = UUID(site_id_str)
        if site_id != agent.site_id:
            await websocket.send_json(
                {
                    "type": "auth_error",
                    "message": "Site mismatch",
                }
            )
            await websocket.close(code=4003)
            return
        signed_in(websocket)

        registry = await get_agent_registry(session)

        registered_at = _connect_time(agent)
        connection = await registry.register_connection(
            agent_id=str(agent.id),
            site_id=site_id,
            site_name=agent.site.name if agent.site else agent.name,
            websocket=websocket,
        )
        opened = [str(agent.id), connection, registered_at]

        # Subscribe the two report types that had no handler at all — see the
        # "Listener reports" section above. Resolved once per connection so a
        # chatty syslog stream does not re-query the site for every line.
        # alive() matters here: an agent whose site has been soft-deleted must
        # not resolve an organization for report ingestion, or its syslog and
        # SNMP-trap lines would keep landing under a site the operator removed.
        report_org_id = await session.scalar(
            select(Site.organization_id).where(Site.id == agent.site_id, Site.alive())
        )
        connection.add_report_handler(
            AgentReportType.LOG,
            _make_log_report_handler(report_org_id, agent.site_id),
        )
        connection.add_report_handler(
            AgentReportType.DEVICE_EVENT,
            _make_device_event_handler(agent.site_id, report_org_id, agent.id),
        )

        await _record_connect(session, svc, agent, websocket, registered_at)
        # Clear offline_notified_at so the next online→offline transition
        # fires a fresh alert. Direct attribute set because update_agent
        # skips None values (it's defensive against accidental clears).
        agent.offline_notified_at = None
        await session.commit()

        # Send auth success
        await websocket.send_json(
            {
                "type": "auth_success",
                "message": f"Connected as {agent.name}",
                "agent_id": str(agent.id),
                # Each handled report naming its id is acknowledged (R15): the
                # agent keeps one until then and sends it again after a reconnect.
                # Without this an agent drops a report once its send completed.
                "acks_reports": True,
            }
        )

        logger.info("Agent WebSocket connected: %s (%s)", agent.name, agent.id)

        # Bootstrap-push: send the current schedule set so a fresh
        # daemon doesn't have to wait for the next CRUD mutation to
        # learn about its existing schedules. Best-effort — failure
        # here doesn't drop the WS.
        #
        # SECURITY (HIGH #4 from audit): the WS handshake's `session`
        # gets reused across the lifetime of the connection, so calling
        # push_schedules_to_agents(session, ...) here couples the long-
        # lived WS session to a committed transaction. Use a fresh
        # async_session_factory() the same way _persist_scan_result does.
        try:
            from app.api.v1.endpoints.agent_schedules import (
                push_schedules_to_agents,
            )
            from app.db import async_session_factory

            async with async_session_factory() as bootstrap_session:
                await push_schedules_to_agents(
                    bootstrap_session,
                    site_id=site_id,
                    agent_id=agent.id,
                )
        except Exception:
            logger.exception(
                "Schedule bootstrap-push failed for agent %s",
                agent.id,
            )

        # Step 4: Keep connection alive (receiver loop handles messages)
        # Wait until connection tasks finish (they run until disconnection), or
        # until the agent loses its access (disabled, unapproved, deleted).
        await _hold_agent_connection(connection, agent.id)

    except WebSocketDisconnect:
        logger.info("Agent WebSocket disconnected: %s", agent_id)
    except Exception as e:
        logger.error("Agent WebSocket error: %s", e)
    finally:
        await _end_agent_connection(opened, websocket)


# =============================================================================
# Agent subnet report — auto-populate Site.subnets from agent discovery
# =============================================================================


class _ReportedSubnet(BaseModel):
    """A single subnet reported by an agent."""

    cidr: str = Field(max_length=43)
    name: str = Field(default="auto-discovered", max_length=100)
    vlan_id: int | None = Field(None, ge=1, le=4094)

    @field_validator("cidr")
    @classmethod
    def validate_cidr(cls, v: str) -> str:
        import ipaddress as _ip

        from app.schemas.core import assert_safe_site_cidr

        try:
            network = _ip.ip_network(v.strip(), strict=False)
        except ValueError:
            raise ValueError(f"Invalid CIDR: {v}")
        # an agent-reported subnet feeds Site.subnets, which gates
        # unauthenticated VoIP provisioning — reject default-route / special-use /
        # overbroad-public so a compromised agent can't open MAC-only provisioning.
        assert_safe_site_cidr(network)
        return str(network)


class _ReportSubnetsRequest(BaseModel):
    """Payload for agent subnet discovery reports."""

    subnets: list[_ReportedSubnet] = Field(max_length=500)


MAX_TOTAL_SUBNETS = 2000


@router.post(
    "/site/{site_id}/report-subnets",
    response_model=MessageResponse,
    summary="Agent reports discovered subnets for auto-population",
)
async def report_discovered_subnets(
    site_id: UUID,
    payload: _ReportSubnetsRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
    x_agent_key: str = Header(..., alias="X-Agent-Key"),
) -> Any:
    """
    Called by agents after scanning. Merges discovered subnets into
    Site.subnets (adds new ones, doesn't remove user-defined ones).

    Input validated via Pydantic: CIDR format, bounded arrays, typed fields.
    """
    # Verify agent via key hash + site_id match
    # filter is_enabled + is_approved in the SELECT
    # so a disabled/unapproved agent's key hash doesn't even hit a row.
    # Saves a roundtrip on the rejection path; prevents an operator
    # from inadvertently leaking row-existence via timing.
    agent_key_hash = hashlib.sha256(x_agent_key.encode()).hexdigest()
    agent = (
        await session.execute(
            select(RemoteAgent).where(
                RemoteAgent.agent_key == agent_key_hash,
                RemoteAgent.site_id == site_id,
                RemoteAgent.deleted_at.is_(None),
                RemoteAgent.is_approved.is_(True),
                RemoteAgent.is_enabled.is_(True),
            )
        )
    ).scalar_one_or_none()
    if not agent:
        raise HTTPException(403, detail="Invalid agent key or site mismatch")

    # Fetch site with row lock to prevent concurrent merge race condition (TOCTOU)
    site = (
        await session.execute(
            select(Site)
            .where(
                Site.id == site_id,
                Site.organization_id == agent.organization_id,
                Site.deleted_at.is_(None),
            )
            .with_for_update()
        )
    ).scalar_one_or_none()
    if not site:
        raise HTTPException(404, detail="Site not found")

    # Merge: keep existing (user-defined), add new discovered CIDRs
    existing_cidrs = {s.get("cidr") for s in (site.subnets or []) if isinstance(s, dict)}
    merged = list(site.subnets or [])
    added = 0
    for entry in payload.subnets:
        if entry.cidr not in existing_cidrs:
            merged.append(
                {
                    "cidr": entry.cidr,
                    "name": entry.name[:100],
                    "vlan_id": entry.vlan_id,
                    "description": f"Discovered by agent {agent.name}",
                }
            )
            existing_cidrs.add(entry.cidr)
            added += 1

    if len(merged) > MAX_TOTAL_SUBNETS:
        raise HTTPException(400, detail=f"Site subnet limit ({MAX_TOTAL_SUBNETS}) exceeded")

    if added > 0:
        site.subnets = merged
        await session.flush()

    return {"message": f"Merged {added} new subnet(s), total {len(merged)}"}


# ===========================================================================
# Fleet overview — aggregated activity across all agents for the dashboard
# ===========================================================================


class FleetOverviewResponse(BaseModel):
    """Aggregated counters + recent activity for the fleet dashboard.

    Returned by GET /agents/fleet/overview. Single round-trip so the
    dashboard doesn't have to fan out four separate queries.
    """

    agents_total: int
    agents_online: int
    agents_offline: int
    schedules_total: int
    schedules_enabled: int
    runs_24h: int
    runs_24h_failed: int
    discovered_hosts_total: int
    discovered_hosts_unadopted: int
    last_run_at: datetime | None


class FleetRunResponse(BaseModel):
    """Cross-fleet run row for the activity panel."""

    id: UUID
    schedule_id: UUID
    schedule_name: str | None
    agent_id: UUID | None
    agent_name: str | None
    site_id: UUID
    site_name: str | None
    status: str
    device_count: int
    duration_seconds: float | None
    error_message: str | None
    started_at: datetime
    completed_at: datetime | None


@router.get("/fleet/overview", response_model=FleetOverviewResponse)
async def get_fleet_overview(
    current_user: Annotated[CurrentUser, Depends(require_permissions("agent:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Aggregated fleet metrics for the Agents page dashboard.

    Org-scoped automatically. All counters are bounded by deleted_at
    soft-delete + (when applicable) the discovered_hosts.ignored flag.
    """
    from sqlalchemy import func as _func

    org_id = _org_id(current_user)
    is_super = is_unscoped_superuser(current_user)

    # every counter below must be bounded by the caller's granted
    # sites — otherwise a site-limited operator's fleet dashboard leaks
    # sibling-site aggregates (agent / schedule / discovered-host totals).
    # site_scope_filter is a no-op for org-admins / grant-less users.
    # Agents — total / online / offline
    a_q = select(
        _func.count(RemoteAgent.id),
        _func.sum(_func.cast(RemoteAgent.status == "online", Integer)),
    ).where(RemoteAgent.deleted_at.is_(None))
    if not is_super and org_id:
        a_q = a_q.join(Site, RemoteAgent.site_id == Site.id).where(Site.organization_id == org_id)
    a_q = a_q.where(site_scope_filter(current_user, RemoteAgent.site_id))
    a_row = (await session.execute(a_q)).one()
    agents_total = int(a_row[0] or 0)
    agents_online = int(a_row[1] or 0)
    agents_offline = max(0, agents_total - agents_online)

    # Schedules — total / enabled
    s_q = select(
        _func.count(AgentSchedule.id),
        _func.sum(_func.cast(AgentSchedule.enabled, Integer)),
    ).where(AgentSchedule.deleted_at.is_(None))
    if not is_super and org_id:
        s_q = s_q.where(AgentSchedule.organization_id == org_id)
    s_q = s_q.where(site_scope_filter(current_user, AgentSchedule.site_id))
    s_row = (await session.execute(s_q)).one()
    schedules_total = int(s_row[0] or 0)
    schedules_enabled = int(s_row[1] or 0)

    # Runs in last 24h
    cutoff = datetime.now(UTC) - timedelta(hours=24)
    r_q = (
        select(
            _func.count(AgentScheduleRun.id),
            _func.sum(_func.cast(AgentScheduleRun.status == "failed", Integer)),
            _func.max(AgentScheduleRun.started_at),
        )
        .join(AgentSchedule, AgentScheduleRun.schedule_id == AgentSchedule.id)
        .where(AgentScheduleRun.started_at >= cutoff)
    )
    if not is_super and org_id:
        r_q = r_q.where(AgentSchedule.organization_id == org_id)
    # scope the run aggregate to the caller's granted sites too (no-op for
    # org-admins) so a site-limited user's overview reflects only their sites.
    r_q = r_q.where(site_scope_filter(current_user, AgentSchedule.site_id))
    r_row = (await session.execute(r_q)).one()
    runs_24h = int(r_row[0] or 0)
    runs_24h_failed = int(r_row[1] or 0)
    last_run_at = r_row[2]

    # Discovered hosts — total / unadopted
    h_q = select(
        _func.count(DiscoveredHost.id),
        _func.sum(_func.cast(DiscoveredHost.is_adopted.is_(False), Integer)),
    ).where(
        DiscoveredHost.deleted_at.is_(None),
        DiscoveredHost.ignored.is_(False),
    )
    if not is_super and org_id:
        h_q = h_q.where(DiscoveredHost.organization_id == org_id)
    h_q = h_q.where(site_scope_filter(current_user, DiscoveredHost.site_id))
    h_row = (await session.execute(h_q)).one()
    discovered_hosts_total = int(h_row[0] or 0)
    discovered_hosts_unadopted = int(h_row[1] or 0)

    return FleetOverviewResponse(
        agents_total=agents_total,
        agents_online=agents_online,
        agents_offline=agents_offline,
        schedules_total=schedules_total,
        schedules_enabled=schedules_enabled,
        runs_24h=runs_24h,
        runs_24h_failed=runs_24h_failed,
        discovered_hosts_total=discovered_hosts_total,
        discovered_hosts_unadopted=discovered_hosts_unadopted,
        last_run_at=last_run_at,
    )


@router.get("/fleet/runs", response_model=list[FleetRunResponse])
async def get_fleet_runs(
    current_user: Annotated[CurrentUser, Depends(require_permissions("agent:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    limit: int = Query(20, ge=1, le=200),
    status_filter: str | None = Query(None, alias="status", max_length=16),
) -> Any:
    """Recent scheduled-scan runs across the whole fleet.

    Joins schedule + site + agent so the dashboard panel can render
    schedule/agent/site labels in a single payload without follow-up
    queries. Org-scoped via the parent schedule's organization_id.
    """
    _org_id(current_user)  # 400 if the caller has no organization context

    q = (
        select(
            AgentScheduleRun,
            AgentSchedule.name.label("schedule_name"),
            AgentSchedule.site_id.label("schedule_site_id"),
            Site.name.label("site_name"),
            RemoteAgent.name.label("agent_name"),
        )
        .join(AgentSchedule, AgentScheduleRun.schedule_id == AgentSchedule.id)
        .join(Site, AgentSchedule.site_id == Site.id)
        .outerjoin(RemoteAgent, AgentScheduleRun.agent_id == RemoteAgent.id)
        .where(AgentSchedule.deleted_at.is_(None))
    )
    # Org + per-user site grant via the parent schedule (AgentScheduleRun is a
    # viaparent child reached through AgentSchedule). (sibling list path):
    # a site-limited user must not enumerate sibling-site scheduled-scan run history
    # (site/agent names, failure messages) across the whole org. No-op for unscoped
    # super; own-org + granted-sites for everyone else.
    q = q.where(tenant_filter(AgentSchedule, current_user))
    if status_filter:
        q = q.where(AgentScheduleRun.status == status_filter)
    q = q.order_by(AgentScheduleRun.started_at.desc()).limit(limit)

    rows = (await session.execute(q)).all()
    return [
        FleetRunResponse(
            id=r[0].id,
            schedule_id=r[0].schedule_id,
            schedule_name=r[1],
            agent_id=r[0].agent_id,
            agent_name=r[4],
            site_id=r[2],
            site_name=r[3],
            status=r[0].status,
            device_count=r[0].device_count,
            duration_seconds=r[0].duration_seconds,
            error_message=reply_text(r[0].error_message),
            started_at=r[0].started_at,
            completed_at=r[0].completed_at,
        )
        for r in rows
    ]
