# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Agent Management Tasks
=====================================

Celery tasks for remote agent lifecycle:
- Stale agent detection and cleanup
- Heartbeat data pruning
- Agent health monitoring and alerting
"""

import asyncio
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, delete, func, or_, select, update

from app.core.celery_app import celery_app
from app.db.session import CelerySessionLocal as AsyncSessionLocal
from app.db.session import get_logdb_celery_factory
from app.tasks.base import FreeSDNTask

logger = logging.getLogger(__name__)

# LogDB session factory for time-series writes (mandatory — requires LOGDB_URL)
# Lazy: defers RuntimeError to task execution, not module import
_logdb_factory = None


def _get_logdb():
    global _logdb_factory
    if _logdb_factory is None:
        _logdb_factory = get_logdb_celery_factory()
    return _logdb_factory


# =============================================================================
# Stale Agent Cleanup
# =============================================================================

#: How far back a closed connection is still alerted on. Older ones are not news: the
#: agents that were gone before this check existed would all alert after an upgrade.
#: Longer than the longest ``offline_threshold_seconds`` (one day), or that agent's
#: connection was too old by the time it counted as missing.
_OFFLINE_ALERT_WINDOW = timedelta(days=2)

#: How long a task waits for an agent that fetches its tasks over HTTP.
_PENDING_TASK_LIFETIME = timedelta(days=1)

#: What a scan has beyond its own limit, to reach the agent and to be reported.
_SCAN_REPORT_MINUTES = 10


def _api_uptime() -> Any:
    """Since when agents can connect (``ApiUptime``); None while the API is down, or when
    Valkey does not say (without it there is no broker to queue an alert either)."""
    from app.core.api_uptime import read_api_uptime
    from app.core.redis_client import get_sync_redis

    try:
        redis = get_sync_redis()
        try:
            return read_api_uptime(redis)
        finally:
            redis.close()
    except Exception:
        logger.warning("Could not read since when the API is up")
        return None


def _claim_offline_alert(agent_id: str, disconnected_at_iso: str) -> bool:
    """Whether the alert for this offline period is still to be queued, once.

    The agent's row says so only when the alert was delivered (``offline_notified_at``).
    Until then every sweep finds the agent again, and with one failing channel the others
    would get the alert every two minutes. Without Valkey there is no broker to queue the
    alert either, so a later sweep tries again.

    One key per agent names the period. It outlasts any window: with an end of its own the
    same period was alerted again after a long downtime of FreeSDN.
    """
    from app.core.redis_client import get_sync_redis

    try:
        redis = get_sync_redis()
        try:
            key = f"agents:offline_alert:{agent_id}"
            told = redis.set(key, disconnected_at_iso, ex=timedelta(days=365), get=True)
            return told not in (disconnected_at_iso, disconnected_at_iso.encode())
        finally:
            redis.close()
    except Exception:
        logger.warning("Could not claim the offline alert of agent %s", agent_id)
        return False


def _release_offline_alert(agent_id: str) -> None:
    """Undo the claim of an alert that could not be queued; the next sweep tries again."""
    from app.core.redis_client import get_sync_redis

    try:
        redis = get_sync_redis()
        try:
            redis.delete(f"agents:offline_alert:{agent_id}")
        finally:
            redis.close()
    except Exception:
        logger.warning("Could not release the offline alert of agent %s", agent_id)


@celery_app.task(
    bind=True, base=FreeSDNTask, name="agents.cleanup_stale", soft_time_limit=120, time_limit=180
)  # type: ignore[misc,untyped-decorator]
def cleanup_stale_agents(
    self: Any,
    timeout_seconds: int = 120,
) -> dict[str, Any]:
    """Mark agents offline + dispatch notifications.

    Uses per-agent ``offline_threshold_seconds`` (default 180s = 3×
    default heartbeat interval) rather than a single global timeout.
    The ``timeout_seconds`` parameter is kept for backward compatibility
    with the prior signature; it's used as the fallback when an agent
    has the default threshold and the operator wants to override.

    When an agent transitions online → offline:
    - status flips to "offline", disconnected_at = now
    - notification_channels on the agent gets a dispatch (if set), handed to
      ``agents.notify_offline`` so this task never blocks on SMTP/Slack
    - offline_notified_at = now, set by that task once the send succeeds

    An agent whose socket closed is offline already (``_mark_agent_offline``), which
    is how most agents go: it gets the same alert once it has been gone for its
    threshold. One an administrator disabled or did not approve gets none.

    FreeSDN's own downtime is not an agent's: while the API is down no alert is queued,
    the last downtime does not count towards the threshold, and an agent that has not been
    back since the API came up is given the time to return. One that does not is alerted
    then, however long the downtime was.

    Runs on Celery Beat (every 60s recommended).
    """

    async def _run() -> dict[str, Any]:
        from app.core.api_uptime import AGENT_RETURN_TIME
        from app.models.agents import RemoteAgent

        now = datetime.now(UTC)
        api_up = _api_uptime()
        oldest = now - _OFFLINE_ALERT_WINDOW - (api_up.downtime if api_up else timedelta(0))

        async with AsyncSessionLocal() as session:
            # Pull every online agent whose last_heartbeat is older than
            # the per-agent threshold. We do this in Python (instead of
            # one SQL UPDATE) because we need the row data for the
            # notification dispatch + to bump offline_notified_at.
            # And every agent whose socket closed lately and that nobody was told about.
            q = await session.execute(
                select(RemoteAgent).where(
                    RemoteAgent.deleted_at.is_(None),
                    RemoteAgent.last_heartbeat.isnot(None),
                    or_(
                        RemoteAgent.status == "online",
                        and_(
                            RemoteAgent.status == "offline",
                            RemoteAgent.offline_notified_at.is_(None),
                            RemoteAgent.disconnected_at >= oldest,
                            RemoteAgent.is_enabled.is_(True),
                            RemoteAgent.is_approved.is_(True),
                        ),
                    ),
                )
            )
            agents = q.scalars().all()

            count_offline = 0
            # Collected during the scan, dispatched only AFTER the commit below:
            # notify_offline_agent writes offline_notified_at on the same row, so
            # handing it the id while the transaction is still open races the
            # worker against our own uncommitted UPDATE.
            pending_alerts: list[list[Any]] = []
            for agent in agents:
                threshold = agent.offline_threshold_seconds or timeout_seconds
                if agent.last_heartbeat is None:
                    continue
                already_offline = agent.status == "offline"
                # A reconnect is a sign of life too. After an outage the last
                # heartbeat is old until the first new one arrives.
                last_sign = max(agent.last_heartbeat, agent.connected_at or agent.last_heartbeat)
                seen = agent.disconnected_at if already_offline else last_sign
                age = (now - seen).total_seconds()
                ours = api_up.downtime_after(seen).total_seconds() if api_up else 0
                if age - ours < threshold:
                    continue
                if not already_offline:
                    # Transition to offline
                    agent.status = "offline"
                    agent.disconnected_at = now
                    count_offline += 1

                # An agent that was not back since the API came up may still be waiting
                # for its next try. A later sweep finds it offline and alerts then.
                if api_up is None:
                    continue
                if last_sign < api_up.since and now - api_up.since < AGENT_RETURN_TIME:
                    continue

                # Queue the alert if channels configured + not already
                # notified for THIS offline transition
                if agent.notification_channels and agent.offline_notified_at is None:
                    # A transition made just now is new, claimed or not.
                    since = agent.disconnected_at.isoformat()
                    if not _claim_offline_alert(str(agent.id), since) and already_offline:
                        continue
                    pending_alerts.append(
                        [
                            str(agent.id),
                            agent.name,
                            str(agent.site_id),
                            agent.last_heartbeat.isoformat(),
                            int(age),
                            agent.notification_channels,
                            since,
                        ]
                    )

            await session.commit()

            # Audit MEDIUM #9, the second half: notify_offline_agent was written
            # and registered to take the SMTP/Slack round-trip out of this
            # periodic slot, and then nothing ever sent it -- the inline
            # dispatch it was extracted from stayed. One hung notification
            # provider could eat the whole soft_time_limit=120 budget and stall
            # offline detection for the rest of the fleet. Enqueue instead.
            # No explicit queue=: an explicit queue on apply_async overrides
            # task_routes, and "agents.notify_offline" matches no route, so it
            # lands on task_default_queue ("default") -- which every tier
            # consumes -- by the same path as every other agents.* task.
            count_queued = 0
            for args in pending_alerts:
                try:
                    notify_offline_agent.apply_async(args=args)
                    count_queued += 1
                except Exception:
                    # A broker outage must not cost us the offline transition,
                    # which is already committed. With the claim gone, a later
                    # sweep finds the agent offline and queues its alert.
                    _release_offline_alert(args[0])
                    logger.warning("Failed to enqueue offline alert for agent %s", args[0])

            if count_offline > 0:
                logger.warning(
                    "Marked %d agent(s) as offline; queued %d alert(s)",
                    count_offline,
                    count_queued,
                )

            return {
                "success": True,
                "marked_offline": count_offline,
                # Kept under the original key: this is the count of alerts that
                # left this task, which is now "queued" rather than "delivered".
                "notifications_dispatched": count_queued,
                "checked_at": now.isoformat(),
            }

    return asyncio.run(_run())


# =============================================================================
# Heartbeat History Pruning
# =============================================================================


@celery_app.task(
    bind=True, base=FreeSDNTask, name="agents.purge_heartbeats", soft_time_limit=300, time_limit=360
)  # type: ignore[misc,untyped-decorator]
def purge_old_heartbeats(
    self: Any,
    retention_days: int = 7,
) -> dict[str, Any]:
    """
    Delete heartbeat records older than retention period.

    Runs on Celery Beat schedule (default: daily at 3 AM).

    Args:
        retention_days: Days to retain heartbeat records
    """

    async def _run() -> dict[str, Any]:
        from app.models.agents import AgentHeartbeat

        cutoff = datetime.now(UTC) - timedelta(days=retention_days)

        async with _get_logdb()() as logdb:
            # Count before delete
            count_result = await logdb.execute(
                select(func.count(AgentHeartbeat.id)).where(AgentHeartbeat.timestamp < cutoff)
            )
            count = count_result.scalar() or 0

            if count == 0:
                return {
                    "success": True,
                    "message": f"No heartbeats older than {retention_days} days",
                    "deleted": 0,
                }

            self.update_progress(0, 1, f"Deleting {count} old heartbeat records...")

            # Delete in batches to avoid lock contention
            deleted = 0
            batch_size = 5000
            max_iterations = 100

            while max_iterations > 0:
                max_iterations -= 1
                result = await logdb.execute(
                    delete(AgentHeartbeat)
                    .where(AgentHeartbeat.timestamp < cutoff)
                    .execution_options(synchronize_session=False)
                )
                batch_deleted = result.rowcount or 0  # type: ignore[attr-defined]
                deleted += batch_deleted
                await logdb.commit()

                if batch_deleted < batch_size:
                    break

            self.update_progress(1, 1, f"Deleted {deleted} heartbeat records")

            logger.info(f"Purged {deleted} heartbeat records older than {retention_days} days")

            return {
                "success": True,
                "deleted": deleted,
                "retention_days": retention_days,
            }

    return asyncio.run(_run())


# =============================================================================
# Orphan Heartbeat Cleanup
# =============================================================================


@celery_app.task(
    bind=True,
    base=FreeSDNTask,
    name="agents.purge_orphan_heartbeats",
    soft_time_limit=300,
    time_limit=360,
)  # type: ignore[misc,untyped-decorator]
def purge_orphan_heartbeats(self: Any) -> dict[str, Any]:
    """
    Delete heartbeat records in LogDB whose agent no longer exists
    in the primary database (hard-deleted or org-cascade).

    This is a safety net for cross-database consistency.  The primary
    deletion path (soft_delete_agent) purges heartbeats immediately,
    but DB-level CASCADE (e.g. organization deletion) cannot reach
    across to LogDB.

    Runs on Celery Beat schedule (default: daily).
    """

    async def _run() -> dict[str, Any]:
        from app.models.agents import AgentHeartbeat, RemoteAgent

        # 1. Collect all agent_ids that have heartbeats in LogDB
        async with _get_logdb()() as logdb:
            hb_result = await logdb.execute(select(AgentHeartbeat.agent_id).distinct())
            logdb_agent_ids = {row[0] for row in hb_result.all()}

        if not logdb_agent_ids:
            return {"success": True, "orphan_agent_ids": 0, "deleted": 0}

        # 2. Check which of those agent_ids still exist in primary DB
        #    (include soft-deleted agents — their heartbeats were purged
        #    at soft-delete time; only truly missing IDs are orphans)
        async with AsyncSessionLocal() as session:
            existing_result = await session.execute(
                select(RemoteAgent.id).where(RemoteAgent.id.in_(logdb_agent_ids))
            )
            existing_agent_ids = {row[0] for row in existing_result.all()}

        orphan_ids = logdb_agent_ids - existing_agent_ids
        if not orphan_ids:
            return {"success": True, "orphan_agent_ids": 0, "deleted": 0}

        # 3. Purge heartbeats for orphaned agent_ids from LogDB
        async with _get_logdb()() as logdb:
            result = await logdb.execute(
                delete(AgentHeartbeat).where(AgentHeartbeat.agent_id.in_(list(orphan_ids)))
            )
            deleted = result.rowcount or 0
            await logdb.commit()

        logger.info(
            "Purged %d orphan heartbeat records for %d missing agent(s)",
            deleted,
            len(orphan_ids),
        )

        return {
            "success": True,
            "orphan_agent_ids": len(orphan_ids),
            "deleted": deleted,
        }

    return asyncio.run(_run())


# =============================================================================
# Agent Health Monitoring
# =============================================================================


@celery_app.task(
    bind=True, base=FreeSDNTask, name="agents.health_check", soft_time_limit=120, time_limit=180
)  # type: ignore[misc,untyped-decorator]
def check_agent_health(self: Any) -> dict[str, Any]:
    """
    Check all online agents' health metrics and raise alerts
    if thresholds are exceeded.

    Runs on Celery Beat schedule (default: every 5 minutes).

    Thresholds:
    - CPU > 90% sustained
    - Memory > 90%
    - Disk > 85%
    - No heartbeat in 60 seconds
    """

    async def _run() -> dict[str, Any]:
        from app.models.agents import AgentHeartbeat, RemoteAgent

        alerts: list[dict[str, Any]] = []
        now = datetime.now(UTC)

        # Read agent list from primary DB
        async with AsyncSessionLocal() as session:
            result = await session.execute(
                select(RemoteAgent).where(
                    RemoteAgent.status == "online",
                    RemoteAgent.deleted_at.is_(None),
                )
            )
            # Pull organization_id alongside identity so the alert
            # event can carry Event.organization_id for cross-tenant
            # WS routing. Without it, agent.health.*
            # events would be dropped by the fail-closed WS router.
            agents = [
                (a.id, a.name, a.last_heartbeat, a.organization_id) for a in result.scalars().all()
            ]

        # Query latest heartbeat metrics from LogDB (time-series database)
        async with _get_logdb()() as logdb:
            for agent_id, agent_name, last_heartbeat, agent_org_id in agents:
                # Check heartbeat freshness (from primary DB timestamp)
                if last_heartbeat:
                    elapsed = (now - last_heartbeat).total_seconds()
                    if elapsed > 60:
                        alerts.append(
                            {
                                "agent_id": str(agent_id),
                                "agent_name": agent_name,
                                "organization_id": (str(agent_org_id) if agent_org_id else None),
                                "type": "heartbeat_stale",
                                "message": f"No heartbeat for {int(elapsed)}s",
                            }
                        )

                # Get latest heartbeat metrics from LogDB
                hb_result = await logdb.execute(
                    select(AgentHeartbeat)
                    .where(AgentHeartbeat.agent_id == agent_id)
                    .order_by(AgentHeartbeat.timestamp.desc())
                    .limit(1)
                )
                latest_hb = hb_result.scalar_one_or_none()

                if latest_hb:
                    org_str = str(agent_org_id) if agent_org_id else None
                    if latest_hb.cpu_percent > 90:
                        alerts.append(
                            {
                                "agent_id": str(agent_id),
                                "agent_name": agent_name,
                                "organization_id": org_str,
                                "type": "high_cpu",
                                "value": latest_hb.cpu_percent,
                                "message": f"CPU at {latest_hb.cpu_percent:.1f}%",
                            }
                        )

                    if latest_hb.memory_percent > 90:
                        alerts.append(
                            {
                                "agent_id": str(agent_id),
                                "agent_name": agent_name,
                                "organization_id": org_str,
                                "type": "high_memory",
                                "value": latest_hb.memory_percent,
                                "message": f"Memory at {latest_hb.memory_percent:.1f}%",
                            }
                        )

                    if latest_hb.disk_percent > 85:
                        alerts.append(
                            {
                                "agent_id": str(agent_id),
                                "agent_name": agent_name,
                                "organization_id": org_str,
                                "type": "high_disk",
                                "value": latest_hb.disk_percent,
                                "message": f"Disk at {latest_hb.disk_percent:.1f}%",
                            }
                        )

        if alerts:
            logger.warning(
                "Agent health check: %d alert(s) for %d agent(s)",
                len(alerts),
                len({a["agent_id"] for a in alerts}),
            )
            # Publish each alert to the event bus. ``organization_id``
            # on the Event is required for cross-tenant WS routing —
            # the fail-closed router drops events without it.
            from app.core.events import Event, EventCategory, EventPriority, get_event_bus

            bus = get_event_bus()
            for alert in alerts:
                await bus.publish(
                    Event(
                        event_type=f"agent.health.{alert['type']}",
                        category=EventCategory.DEVICE,
                        priority=EventPriority.HIGH,
                        organization_id=alert.get("organization_id"),
                        payload=alert,
                    )
                )

        return {
            "success": True,
            "agents_checked": len(agents),
            "alerts": alerts,
            "alert_count": len(alerts),
        }

    return asyncio.run(_run())


# =============================================================================
# Task Timeout Cleanup
# =============================================================================


@celery_app.task(
    bind=True,
    base=FreeSDNTask,
    name="agents.cleanup_stuck_tasks",
    soft_time_limit=120,
    time_limit=180,
)  # type: ignore[misc,untyped-decorator]
def cleanup_stuck_tasks(
    self: Any,
    timeout_minutes: int = 30,
) -> dict[str, Any]:
    """
    Mark running tasks as failed if they have been running
    longer than the timeout period, and pending ones that nobody
    fetched for a day. A scan has the longest time a scan may take,
    and some more to reach the agent and to be reported.

    Runs on Celery Beat schedule (default: every 10 minutes).

    Args:
        timeout_minutes: Minutes before a running task is considered stuck
    """

    async def _run() -> dict[str, Any]:
        from app.models.agents import AgentTask, AgentTaskType
        from app.schemas.agents import SCAN_LONGEST_SECONDS

        now = datetime.now(UTC)
        is_scan = AgentTask.task_type == AgentTaskType.SCAN_NETWORK.value
        scan_minutes = max(timeout_minutes, SCAN_LONGEST_SECONDS // 60 + _SCAN_REPORT_MINUTES)
        count = 0

        async with AsyncSessionLocal() as session:
            for tasks, minutes in ((~is_scan, timeout_minutes), (is_scan, scan_minutes)):
                result = await session.execute(
                    update(AgentTask)
                    .where(
                        tasks,
                        AgentTask.status == "running",
                        AgentTask.started_at < now - timedelta(minutes=minutes),
                    )
                    .values(
                        status="failed",
                        error_message=f"Task timed out after {minutes} minutes",
                        completed_at=now,
                    )
                )
                count += result.rowcount or 0  # type: ignore[attr-defined]
            # A task refused because its agent was not connected, or lost with the agent,
            # stayed "pending" for good: nothing sends it later.
            result = await session.execute(
                update(AgentTask)
                .where(
                    AgentTask.status == "pending",
                    func.coalesce(AgentTask.scheduled_at, AgentTask.created_at)
                    < now - _PENDING_TASK_LIFETIME,
                )
                .values(
                    status="failed",
                    error_message="The agent did not take or answer this task within a day.",
                    completed_at=now,
                )
            )
            count += result.rowcount or 0  # type: ignore[attr-defined]
            await session.commit()

            if count > 0:
                logger.warning("Marked %s stuck task(s) as failed", count)

            return {
                "success": True,
                "failed_tasks": count,
                "timeout_minutes": timeout_minutes,
            }

    return asyncio.run(_run())


@celery_app.task(
    bind=True, base=FreeSDNTask, name="agents.notify_offline", soft_time_limit=60, time_limit=90
)  # type: ignore[misc,untyped-decorator]
def notify_offline_agent(
    self: Any,
    agent_id: str,
    agent_name: str,
    site_id: str,
    last_heartbeat_iso: str,
    stale_seconds: int,
    channels: dict[str, Any],
    disconnected_at_iso: str | None = None,
) -> dict[str, Any]:
    """Dispatch only a still-current, tenant-scoped offline transition.

    cleanup_stale_agents previously did all
    dispatches inline, holding the periodic-task slot for as long as
    the slowest SMTP / Slack RTT. Push the dispatch + the
    offline_notified_at flag update out to this task so the periodic
    loop returns quickly + concurrent agents alert in parallel.
    """
    from uuid import UUID

    from sqlalchemy import or_
    from sqlalchemy import update as _update

    from app.models.agents import RemoteAgent
    from app.models.core import Organization, Site
    from app.services.notification import DeliveryStatus
    from app.services.notification_helpers import dispatch_notifications

    async def _run() -> dict[str, Any]:
        try:
            identity = UUID(agent_id)
            expected_site = UUID(site_id)
            heartbeat = datetime.fromisoformat(last_heartbeat_iso)
            disconnected = datetime.fromisoformat(disconnected_at_iso or "")
            if heartbeat.utcoffset() is None or disconnected.utcoffset() is None:
                raise ValueError("Timezone is required")
        except (TypeError, ValueError, AttributeError):
            return {"success": False, "error": "invalid_offline_transition"}

        # The queue snapshot selects a transition, never its authority or content.
        # Legacy queued tasks without an exact disconnect epoch fail closed.
        transition = (
            RemoteAgent.id == identity,
            RemoteAgent.site_id == expected_site,
            RemoteAgent.status == "offline",
            RemoteAgent.is_enabled.is_(True),
            RemoteAgent.is_approved.is_(True),
            RemoteAgent.deleted_at.is_(None),
            RemoteAgent.last_heartbeat == heartbeat,
            RemoteAgent.disconnected_at == disconnected,
            RemoteAgent.offline_notified_at.is_(None),
        )
        active_site = (
            Site.id == expected_site,
            Site.is_active.is_(True),
            Site.deleted_at.is_(None),
            Organization.id == Site.organization_id,
            Organization.is_active.is_(True),
            Organization.deleted_at.is_(None),
        )
        try:
            async with AsyncSessionLocal() as session:
                row = (
                    await session.execute(
                        select(RemoteAgent, Site.organization_id)
                        .join(Site, Site.id == RemoteAgent.site_id)
                        .join(Organization, Organization.id == Site.organization_id)
                        .where(
                            *transition,
                            *active_site,
                            or_(
                                RemoteAgent.organization_id.is_(None),
                                RemoteAgent.organization_id == Site.organization_id,
                            ),
                        )
                    )
                ).one_or_none()
                if row is None:
                    return {"success": False, "error": "offline_transition_unavailable"}
                agent, organization_id = row
                current_channels = agent.notification_channels
                if not current_channels:
                    return {"success": False, "error": "offline_channels_disabled"}

                # Do not use stale or edited channel targets, names or ages from
                # the task payload. The current site determines tenant scope.
                age = max(0, int((datetime.now(UTC) - heartbeat).total_seconds()))
                title = f"[FreeSDN] Agent OFFLINE: {agent.name}"
                body = "\n".join(
                    [
                        f"Agent: {agent.name}",
                        f"Agent ID: {identity}",
                        f"Site: {expected_site}",
                        f"Last heartbeat: {heartbeat.isoformat()}",
                        f"Stale for: {age} seconds",
                    ]
                )
                outcomes = await dispatch_notifications(
                    session,
                    channels_config=current_channels,
                    title=title,
                    body=body,
                    organization_id=organization_id,
                    site_id=expected_site,
                    severity="critical",
                )
                completed = {DeliveryStatus.SENT, DeliveryStatus.DELIVERED}
                accepted = completed | {DeliveryStatus.SKIPPED}
                delivered = sum(item.success and item.status in completed for item in outcomes)
                all_accepted = bool(outcomes) and all(
                    item.success and item.status in accepted for item in outcomes
                )
                if not all_accepted or not delivered:
                    # Preserve tracking rows, but a failure, pending result,
                    # empty batch or all-skipped batch is not a delivered alert.
                    await session.commit()
                    return {"success": False, "error": "offline_notification_not_delivered"}

                # A reconnect, new offline transition, policy edit, deletion or
                # tenant move during delivery must not mark the new state sent.
                valid_site = (
                    select(Site.id)
                    .join(Organization, Organization.id == Site.organization_id)
                    .where(*active_site, Site.organization_id == organization_id)
                )
                changed = await session.execute(
                    _update(RemoteAgent)
                    .where(
                        *transition,
                        RemoteAgent.site_id.in_(valid_site),
                        or_(
                            RemoteAgent.organization_id.is_(None),
                            RemoteAgent.organization_id == organization_id,
                        ),
                        RemoteAgent.notification_channels == current_channels,
                    )
                    .values(offline_notified_at=datetime.now(UTC))
                    .execution_options(synchronize_session=False)
                )
                await session.commit()
                if changed.rowcount != 1:
                    return {"success": False, "error": "offline_transition_changed"}
                return {"success": True, "delivered": delivered}
        except Exception:
            # Database/provider failures can include credentials or payloads.
            # Uncertain external effects are not reported as committed success.
            logger.warning("Agent offline notification state unavailable")
            return {"success": False, "error": "offline_notification_unavailable"}

    return asyncio.run(_run())
