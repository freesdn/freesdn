# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - RADIUS / 802.1X Celery Tasks
==========================================

Background tasks for RADIUS integration:
- sync_dot1x_events:  Pull 802.1X auth events from all controllers
                       that have at least one Dot1xPortConfig.
- check_radius_health: ask every RadiusServerProfile for its status
                       (Status-Server over UDP) and update its
                       ``is_healthy`` / ``last_health_check`` fields.
"""

import asyncio
import logging
import time
from datetime import UTC, datetime
from typing import Any

from app.core.celery_app import celery_app
from app.db.session import CelerySessionLocal as AsyncSessionLocal
from app.tasks.base import FreeSDNTask

logger = logging.getLogger(__name__)

# The health check starts a probe only when the probe's whole timeout still
# ends within this many seconds of the task's start, well inside its 120 s soft
# limit, so what it measured is committed. The profiles it did not reach are
# the oldest-checked ones next cycle, so every profile gets its turn.
_HEALTH_CHECK_BUDGET_SECONDS = 90.0
_clock = time.monotonic  # the tests replace it, not the event loop's clock


# ─────────────────────────────────────────────────────────────────────────────
# Sync 802.1X auth events (every 5 min)
# ─────────────────────────────────────────────────────────────────────────────


def _controllers_with_pushed_configs() -> Any:
    """The ids of controllers with at least one live, pushed 802.1X config, minus the
    deleted ones and those of a deleted site.

    ``select(distinct(col))`` is a column-level unary DISTINCT outside an
    aggregate, which SQLAlchemy warns about on every run (the workers logged
    it every five minutes); ``select(col).distinct()`` is the supported form
    and the same SQL.
    """
    from sqlalchemy import select

    from app.models.core import Controller
    from app.models.radius import Dot1xPortConfig
    from app.modules.poll_gate import site_not_deleted

    return (
        select(Dot1xPortConfig.controller_id)
        .join(Controller, Dot1xPortConfig.controller_id == Controller.id)
        .where(
            Dot1xPortConfig.push_status == "pushed",
            Dot1xPortConfig.deleted_at.is_(None),
            Controller.deleted_at.is_(None),
            site_not_deleted(Controller.site_id),
        )
        .distinct()
    )


async def _sync_one(session: Any, ctrl_id: Any) -> dict[str, Any]:
    """Sync one controller's 802.1X events in its own savepoint: a controller whose rows
    fail to write is rolled back alone, and the next ones and the commit still run
    (OM-2)."""
    from app.services.radius import RadiusProfileService

    async with session.begin_nested():
        return await RadiusProfileService(session).sync_auth_events(ctrl_id)


@celery_app.task(
    bind=True,
    base=FreeSDNTask,
    name="radius.sync_dot1x_events",
    soft_time_limit=120,
    time_limit=180,
)
def sync_dot1x_events(self) -> dict[str, Any]:
    """
    Pull recent 802.1X auth events from every controller that has at
    least one Dot1xPortConfig.  Designed to run on a 5-minute schedule.
    """

    async def _run() -> dict[str, Any]:
        from sqlalchemy import select

        synced_total = 0
        errors = 0
        skipped = 0

        async with AsyncSessionLocal() as session:
            try:
                # Find distinct controller IDs that have 802.1X configs
                result = await session.execute(_controllers_with_pushed_configs())
                controller_ids = [row[0] for row in result.all()]
                from app.core.device_breaker import CLOSED, controller_breaker, controller_key
                from app.core.device_poll import device_poll
                from app.core.device_slot import controller_slot_key
                from app.models.core import Controller

                controllers = {
                    c.id: c
                    for c in (
                        await session.execute(
                            select(Controller).where(
                                Controller.id.in_(controller_ids),
                                Controller.deleted_at.is_(None),
                            )
                        )
                    ).scalars()
                }

                for ctrl_id in controller_ids:
                    ctrl = controllers.get(ctrl_id)
                    # A controller the health check found unreachable is left to
                    # it (this sync only peeks the breaker), and one that another
                    # poller is talking to is read on the next cycle.
                    if controller_breaker.peek(controller_key(ctrl_id)) != CLOSED:
                        skipped += 1
                        continue
                    async with device_poll(
                        slot_key=controller_slot_key(ctrl) if ctrl else f"controller:{ctrl_id}",
                        breaker=None,
                        breaker_key=None,
                        holder="802.1X event sync",
                    ) as turn:
                        if turn.skipped:
                            skipped += 1
                            logger.info(
                                "sync_dot1x_events: controller %s skipped: %s", ctrl_id, turn.reason
                            )
                            continue
                        try:
                            outcome = await _sync_one(session, ctrl_id)
                            synced_total += outcome.get("synced", 0)
                            if not outcome.get("success"):
                                errors += 1
                        except Exception as exc:
                            logger.warning(
                                "sync_dot1x_events failed for controller %s: %s",
                                ctrl_id,
                                exc,
                            )
                            errors += 1

                await session.commit()
                logger.info(
                    "sync_dot1x_events complete: %d events synced from %d controllers, %d errors",
                    synced_total,
                    len(controller_ids),
                    errors,
                )
            except Exception as exc:
                logger.error("sync_dot1x_events task failed: %s", exc)
                await session.rollback()
                errors += 1

        return {
            "synced": synced_total,
            "errors": errors,
            "skipped": skipped,
            "timestamp": datetime.now(UTC).isoformat(),
        }

    return asyncio.run(_run())


# ─────────────────────────────────────────────────────────────────────────────
# RADIUS health check (every 2 min)
# ─────────────────────────────────────────────────────────────────────────────


@celery_app.task(
    bind=True, base=FreeSDNTask, name="radius.check_health", soft_time_limit=120, time_limit=180
)
def check_radius_health(self) -> dict[str, Any]:
    """
    Ask every active RadiusServerProfile for its status (Status-Server over
    UDP, RFC 5997) and update its health. Designed to run on a 2-minute schedule.
    """

    started = _clock()

    async def _run() -> dict[str, Any]:
        from sqlalchemy import select

        from app.models.radius import RadiusServerProfile
        from app.services.radius import RadiusProfileService
        from app.services.radius_probe import probe_timeout

        checked = 0
        healthy = 0
        errors = 0
        skipped = 0
        deferred = 0

        async with AsyncSessionLocal() as session:
            try:
                result = await session.execute(
                    select(RadiusServerProfile)
                    .where(RadiusServerProfile.deleted_at.is_(None))
                    .order_by(RadiusServerProfile.last_health_check.asc().nulls_first())
                )
                profiles = result.scalars().all()

                from app.core.device_poll import device_poll
                from app.core.device_slot import host_slot_key

                svc = RadiusProfileService(session)
                for position, profile in enumerate(profiles):
                    finish = _clock() - started + probe_timeout(profile)
                    if finish > _HEALTH_CHECK_BUDGET_SECONDS:
                        deferred = len(profiles) - position
                        break
                    # A RADIUS server is often a managed box (a firewall's
                    # FreeRADIUS): the probe takes its turn like every poller,
                    # and a server another poller has is checked next cycle.
                    async with device_poll(
                        slot_key=host_slot_key(profile.host, fallback=f"radius:{profile.id}"),
                        breaker=None,
                        breaker_key=None,
                        holder="RADIUS health check",
                    ) as turn:
                        if turn.skipped:
                            skipped += 1
                            continue
                        try:
                            outcome = await svc.health_check_profile(profile)
                            checked += 1
                            if outcome.get("is_healthy"):
                                healthy += 1
                        except Exception as exc:
                            logger.warning(
                                "Health check failed for RADIUS profile %s: %s",
                                profile.id,
                                exc,
                            )
                            errors += 1

                await session.commit()
                logger.info(
                    "check_radius_health complete: %d checked, %d healthy, %d errors, "
                    "%d left for the next cycle",
                    checked,
                    healthy,
                    errors,
                    deferred,
                )
            except Exception as exc:
                logger.error("check_radius_health task failed: %s", exc)
                await session.rollback()
                errors += 1

        return {
            "checked": checked,
            "healthy": healthy,
            "errors": errors,
            "skipped": skipped,
            "deferred": deferred,
            "timestamp": datetime.now(UTC).isoformat(),
        }

    return asyncio.run(_run())
