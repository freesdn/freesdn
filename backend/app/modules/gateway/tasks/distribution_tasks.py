# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
Gateway Orchestration — Distribution Tasks
============================================

Celery tasks for async VLAN distribution and lock cleanup.
"""

import asyncio
import logging
from typing import Any
from uuid import UUID

from fastapi import HTTPException

from app.core.celery_app import celery_app
from app.core.url_secrets import reply_text
from app.db.session import CelerySessionLocal as AsyncSessionLocal

logger = logging.getLogger(__name__)


# ── Async helpers ────────────────────────────────────────────────────────


async def _no_longer_allowed(
    session: Any, organization_id: UUID, site_id: UUID, by: UUID | None
) -> str | None:
    """Why a queued distribution is not started any more. The request checked its user and
    the module's switch; the message may have waited since (E1339)."""
    from app.core.site_access import assert_can_access_site
    from app.modules.poll_gate import orgs_with_module_disabled
    from app.tasks.bulk_operations import _load_user_for_authz

    if await orgs_with_module_disabled(session, "firewall", [organization_id]):
        return "The Firewall module was switched off before this distribution started."
    if by is None:
        return None
    user = await _load_user_for_authz(session, by)
    if user is None:
        return "The account that asked for this distribution is no longer active."
    try:
        assert_can_access_site(user, site_id, need="write")
        allowed = user.has_permission("gateway.distribute")
    except HTTPException:
        allowed = False
    if not allowed:
        return "The account that asked for this distribution may no longer start one here."
    return None


async def _execute_distribution(
    vlan_id: str,
    site_id: str,
    triggered_by: str,
    operation_key: str | None = None,
    confirmed: bool = False,
) -> dict[str, Any]:
    from sqlalchemy import select

    from app.models.staging import AdapterChangeGroup, AdapterPendingChange
    from app.modules.gateway.services.canonical_service import CanonicalService
    from app.modules.gateway.services.distribution_service import (
        DistributionError,
        DistributionLockError,
        DistributionService,
        RepeatedDistributionError,
    )
    from app.modules.gateway.services.role_map_service import RoleMapService

    async with AsyncSessionLocal() as session:
        if operation_key is not None:
            earlier = (
                await session.execute(
                    select(AdapterChangeGroup.id, AdapterChangeGroup.phase).where(
                        AdapterChangeGroup.operation_key == operation_key
                    )
                )
            ).first()
            if earlier is not None:
                # A redelivery or a retry of a run that already reached the devices:
                # report that run, and record no new distribution. Its group is "finished"
                # too when nothing of it was applied.
                not_applied = await session.scalar(
                    select(AdapterPendingChange.id)
                    .where(
                        AdapterPendingChange.group_id == earlier.id,
                        AdapterPendingChange.status != "applied",
                    )
                    .limit(1)
                )
                return {
                    "status": "already_ran",
                    "change_group_id": str(earlier.id),
                    "phase": earlier.phase,
                    "all_applied": earlier.phase == "finished" and not_applied is None,
                }
        canon = CanonicalService(session)
        roles = RoleMapService(session)

        vlan = await canon.get_vlan(UUID(vlan_id))
        role_map = await roles.get_role_map(UUID(site_id))
        if role_map is None:
            return {"status": "error", "message": f"No role map for site {site_id}"}

        svc = DistributionService(session)
        # A retry or a redelivery of this task carries the same key, and the staging
        # chokepoint refuses a second change group for it: the writes the first run
        # made are never made again.
        svc.operation_key = operation_key
        by = UUID(triggered_by) if triggered_by else None
        refused = await _no_longer_allowed(session, vlan.organization_id, vlan.site_id, by)
        try:
            if refused is not None:
                raise DistributionError(refused)
            record = await svc.distribute_vlan(
                vlan=vlan, role_map=role_map, triggered_by=by, confirmed=confirmed
            )
        except RepeatedDistributionError as exc:
            # The first run made its change group meanwhile: this run records nothing.
            await session.rollback()
            if exc.record_id is not None:
                # Its record was committed before it found that (G10-3).
                await svc.discard_unrun(exc.record_id)
                await session.commit()
            return {"status": "already_ran", "message": reply_text(exc)}
        except DistributionLockError:
            raise  # another distribution of the site runs: tried once more
        except DistributionError as exc:
            # Refused before anything was recorded, and no second try changes that.
            record = await svc.record_refused(vlan, str(exc), triggered_by=by)
        await session.commit()
        return {
            "id": str(record.id),
            "status": record.status.value
            if hasattr(record.status, "value")
            else str(record.status),
        }


async def _reopen_drift_event(event_id: str) -> None:
    from app.modules.gateway.services.drift_service import DriftService

    async with AsyncSessionLocal() as session:
        await DriftService(session).reopen_event(UUID(event_id))
        await session.commit()


def _nothing_put_back(event_id: str) -> None:
    """The run a drift event asked for did not end well, so the event is open again. What
    goes wrong here changes nothing about the run: the next check finds the drift again."""
    try:
        asyncio.run(_reopen_drift_event(event_id))
    except Exception:
        logger.exception("drift event %s could not be opened again", event_id)


async def _cleanup_locks() -> dict[str, Any]:
    from app.modules.gateway.services.distribution_service import DistributionService

    async with AsyncSessionLocal() as session:
        svc = DistributionService(session)
        cleaned = await svc.cleanup_expired_locks()
        await session.commit()
        # A run whose request stopped before it recorded how it ended (G10-3).
        recovered = await svc.recover_interrupted()
        await session.commit()
        await svc.publish_recovered()
        # The lifecycle events still owed: a publish that reached no other process,
        # or a worker that stopped before it (SORT row 144).
        announced = await svc.announce_owed()
        return {"cleaned": cleaned, "recovered": recovered, "announced": announced}


# ── Celery tasks ─────────────────────────────────────────────────────────


@celery_app.task(
    bind=True,
    max_retries=1,
    name="gateway.execute_distribution",
    soft_time_limit=300,
    # Room for an OPNsense load that began right before the soft limit, which waits for it:
    # the load, the look whether FreeSDN still gets in, and the put-back.
    time_limit=660,
)
def execute_distribution(
    self,
    vlan_id: str,
    site_id: str,
    triggered_by: str,
    confirmed: bool = False,
    drift_event_id: str | None = None,
) -> dict[str, Any]:
    """Execute a VLAN distribution asynchronously. ``confirmed``: the operator's answer
    where it may cut FreeSDN off from a router. ``drift_event_id``: the drift event whose
    "reapply" asked for it, opened again when the run does not end well."""
    task_id = getattr(self.request, "id", None)
    key = f"gateway.execute_distribution:{task_id}" if task_id else None
    try:
        ended = asyncio.run(_execute_distribution(vlan_id, site_id, triggered_by, key, confirmed))
    except Exception as exc:
        logger.exception("execute_distribution failed")
        if drift_event_id and self.request.retries >= self.max_retries:
            _nothing_put_back(drift_event_id)
        self.retry(exc=exc, countdown=60)
    # A run beside this one that made the change group first tells of itself: no "all_applied".
    ran = ended.get("status") == "completed" or (
        ended.get("status") == "already_ran" and ended.get("all_applied") is not False
    )
    if drift_event_id and not ran:
        _nothing_put_back(drift_event_id)
    return ended


@celery_app.task(
    name="gateway.cleanup_distribution_locks",
    soft_time_limit=60,
    time_limit=90,
)
def cleanup_distribution_locks() -> dict[str, Any]:
    """Periodic: clean up expired distribution locks, finish the record of each run
    whose request stopped before it recorded how it ended, and publish the runs'
    lifecycle events still owed."""
    try:
        return asyncio.run(_cleanup_locks())
    except Exception:
        logger.exception("cleanup_distribution_locks failed")
        return {"success": False, "error": "see logs"}
