# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Enterprise Reconciliation Tasks
===============================================

Periodic Celery tasks for:
  - Config reconciliation loop (desired vs running drift detection)
  - Health score recomputation
"""

import asyncio
import logging
from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import selectinload

from app.core.celery_app import celery_app
from app.core.url_secrets import reply_text
from app.db.session import CelerySessionLocal as AsyncSessionLocal
from app.models.devices import Device
from app.models.enterprise import (
    DeviceConfig,
    DeviceHealth,
    HealthDailySnapshot,
    HealthStatus,
    LifecycleState,
)
from app.services.enterprise import HealthService, TemplateResolver, set_drift
from app.services.managed_devices import why_not_managed

logger = logging.getLogger("freesdn.tasks.reconciliation")


# ==========================================================================
# Config Reconciliation
# ==========================================================================


def _why_not_reconciled(device: Device) -> str | None:
    """A drift check reads records only, so a device being updated is checked as well."""
    if device.lifecycle_state == LifecycleState.UPDATING:
        return None
    return why_not_managed(device)


def _drift(dc: DeviceConfig) -> tuple[str, Any] | None:
    """The kind of drift between the stored configurations, and the values that differ."""
    if dc.pushed_config and dc.pushed_config != dc.desired_config:
        return "desired_ahead_of_pushed", _differing(dc.desired_config, dc.pushed_config)
    if dc.running_config and dc.running_config != dc.pushed_config:
        return "running_drifted_from_pushed", _differing(dc.running_config, dc.pushed_config)
    return None


def _differing(one: Any, other: Any) -> Any:
    if not isinstance(one, dict) or not isinstance(other, dict):
        return one, other
    return {
        key: _differing(one.get(key), other.get(key))
        for key in one.keys() | other.keys()
        if one.get(key) != other.get(key)
    }


async def _reconcile_device(device_id: str) -> dict[str, Any]:
    """Reconcile a single device's config (desired vs running)."""
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(Device)
            .options(
                selectinload(Device.controller),
                selectinload(Device.site),
            )
            .where(Device.id == device_id, Device.deleted_at.is_(None))
        )
        device = result.scalar_one_or_none()

        if not device:
            return {"success": False, "error": f"Device {device_id} not found"}

        why = _why_not_reconciled(device)
        if why:
            return {"success": True, "skipped": True, "reason": f"Skipping the device: {why}"}

        # Get or create device config
        dc_result = await session.execute(
            select(DeviceConfig).where(DeviceConfig.device_id == device.id)
        )
        dc = dc_result.scalar_one_or_none()

        if not dc:
            return {
                "success": True,
                "skipped": True,
                "reason": "No device config record — not yet provisioned",
            }

        try:
            # Resolve desired config from template hierarchy
            resolver = TemplateResolver(session)
            desired = await resolver.resolve(device)

            # Update desired_config on the record
            known = _drift(dc)
            dc.desired_config = desired

            # For now, we can't read the actual running config without an
            # adapter connection, so compare desired vs pushed.
            # Full adapter-based reconciliation happens in reconcile_site.
            drift = _drift(dc)
            details = drift and {"type": drift[0], "detected_at": datetime.now(UTC).isoformat()}
            set_drift(dc, details, known=drift == known)

            await session.commit()

            if not dc.pushed_config and not dc.running_config:
                return {
                    "success": True,
                    "skipped": True,
                    "reason": "Not checked: no pushed or running configuration to compare with",
                }
            return {
                "success": True,
                "device_id": str(device.id),
                "has_drift": dc.has_drift,
            }

        except Exception as exc:
            logger.exception("Reconciliation error for device %s", device_id)
            await session.rollback()
            return {"success": False, "error": reply_text(exc)}


@celery_app.task(
    name="app.tasks.reconciliation.reconcile_device",
    bind=True,
    max_retries=2,
    soft_time_limit=60,
)
def reconcile_device(self: Any, device_id: str) -> dict[str, Any]:
    """Celery task: reconcile a single device."""
    return asyncio.run(_reconcile_device(device_id))


async def _reconcile_all_devices() -> dict[str, Any]:
    """Fan-out reconciliation for all managed devices."""
    async with AsyncSessionLocal() as session:
        result = await session.execute(select(Device).where(Device.deleted_at.is_(None)))
        device_ids = [str(d.id) for d in result.scalars().all() if not _why_not_reconciled(d)]

    dispatched = 0
    for device_id in device_ids:
        reconcile_device.apply_async(
            args=[device_id],
            queue="sync",
        )
        dispatched += 1

    logger.info("Reconciliation fan-out: dispatched %d device tasks", dispatched)
    return {"dispatched": dispatched}


@celery_app.task(
    name="app.tasks.reconciliation.reconcile_all_devices",
    bind=True,
    soft_time_limit=120,
    time_limit=180,
)
def reconcile_all_devices(self: Any) -> dict[str, Any]:
    """Celery task: fan-out reconciliation to all managed devices."""
    from app.core.celery_app import acquire_solo_lock, release_solo_lock

    lock_token = acquire_solo_lock("reconcile_all_devices", ttl_seconds=180)
    if not lock_token:
        return {"skipped": True, "reason": "already_running"}
    try:
        return asyncio.run(_reconcile_all_devices())
    finally:
        release_solo_lock("reconcile_all_devices", lock_token)


# ==========================================================================
# Health Score Recomputation
# ==========================================================================


async def _recompute_device_health(device_id: str) -> dict[str, Any]:
    """Recompute health score for a single device."""
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(Device)
            .options(selectinload(Device.site))
            .where(Device.id == device_id, Device.deleted_at.is_(None))
        )
        device = result.scalar_one_or_none()

        if not device:
            return {"success": False, "error": f"Device {device_id} not found"}

        why = _why_not_reconciled(device)
        if why:
            return {"success": True, "skipped": True, "reason": f"Skipping the device: {why}"}

        # Get device config for drift info
        dc_result = await session.execute(
            select(DeviceConfig).where(DeviceConfig.device_id == device.id)
        )
        dc = dc_result.scalar_one_or_none()

        try:
            health_svc = HealthService(session)

            # Only observed status/configuration contributes. Firmware currency
            # and error rates have no collector here and must not be fabricated.
            scores = {
                "reachability_score": (
                    HealthService.score_reachability(device.status == "online")
                    if device.status in {"online", "offline"}
                    else None
                ),
                "drift_score": (
                    HealthService.score_drift(dc.has_drift)
                    if dc is not None and dc.running_synced_at is not None
                    else None
                ),
            }
            health = await health_svc.compute_device_health(
                device, **scores, replace_components=True
            )
            await session.commit()

            return {
                "success": True,
                "device_id": str(device.id),
                "health_score": health.measured_score,
                "health_status": health.health_status,
            }

        except Exception as exc:
            logger.exception("Health computation error for device %s", device_id)
            await session.rollback()
            return {"success": False, "error": reply_text(exc)}


@celery_app.task(
    name="app.tasks.reconciliation.recompute_device_health",
    bind=True,
    max_retries=2,
    soft_time_limit=30,
)
def recompute_device_health(self: Any, device_id: str) -> dict[str, Any]:
    """Celery task: recompute health score for a single device."""
    return asyncio.run(_recompute_device_health(device_id))


async def _recompute_all_health() -> dict[str, Any]:
    """Fan-out health recomputation for all managed devices."""
    async with AsyncSessionLocal() as session:
        # The devices the reconciliation takes. By the lifecycle state alone, a site its
        # controller filled had no health at all (E584).
        devices = await session.execute(select(Device).where(Device.deleted_at.is_(None)))
        managed = {d.id for d in devices.scalars().all() if _why_not_reconciled(d) is None}
        # A device that was deleted, or that FreeSDN no longer manages (E598), keeps no
        # health row. Every health read (organization, site, device list, top issues,
        # modules, WAN, ranking, SLA, daily snapshots) counted its last score (lab,
        # 2026-12-10: a deleted lab-openwrt at 0 pulled the average down).
        kept = await session.execute(select(DeviceHealth.device_id))
        gone = set(kept.scalars().all()) - managed
        if gone:
            await session.execute(delete(DeviceHealth).where(DeviceHealth.device_id.in_(gone)))
            await session.commit()
        device_ids = [str(device_id) for device_id in managed]

    dispatched = 0
    for device_id in device_ids:
        recompute_device_health.apply_async(
            args=[device_id],
            queue="metrics",
        )
        dispatched += 1

    logger.info(
        "Health recomputation fan-out: dispatched %d tasks, removed the health of %d devices "
        "that are deleted or no longer managed",
        dispatched,
        len(gone),
    )
    return {"dispatched": dispatched, "removed": len(gone)}


@celery_app.task(
    name="app.tasks.reconciliation.recompute_all_health",
    bind=True,
    soft_time_limit=120,
    time_limit=180,
)
def recompute_all_health(self: Any) -> dict[str, Any]:
    """Celery task: fan-out health recomputation to all managed devices."""
    from app.core.celery_app import acquire_solo_lock, release_solo_lock

    lock_token = acquire_solo_lock("recompute_all_health", ttl_seconds=180)
    if not lock_token:
        return {"skipped": True, "reason": "already_running"}
    try:
        return asyncio.run(_recompute_all_health())
    finally:
        release_solo_lock("recompute_all_health", lock_token)


# ==========================================================================
# Health Daily Snapshots (nightly aggregation)
# ==========================================================================


async def _snapshot_daily_health() -> dict[str, Any]:
    """Aggregate current DeviceHealth into daily snapshots per (org, site)."""
    today = date.today()

    async with AsyncSessionLocal() as session:
        # Group by (organization_id, site_id) and compute aggregates
        result = await session.execute(
            select(
                DeviceHealth.organization_id,
                DeviceHealth.site_id,
                func.avg(DeviceHealth.measured_score).label("avg_score"),
                func.count(DeviceHealth.device_id).label("device_count"),
                func.count()
                .filter(DeviceHealth.health_status == HealthStatus.HEALTHY)
                .label("healthy_count"),
                func.count()
                .filter(DeviceHealth.health_status == HealthStatus.WARNING)
                .label("warning_count"),
                func.count()
                .filter(DeviceHealth.health_status == HealthStatus.DEGRADED)
                .label("degraded_count"),
                func.count()
                .filter(DeviceHealth.health_status == HealthStatus.CRITICAL)
                .label("critical_count"),
            ).group_by(DeviceHealth.organization_id, DeviceHealth.site_id)
        )
        rows = result.all()

        upserted = 0
        for row in rows:
            # Skip rows with NULL site_id — org-wide aggregates can be
            # computed at query time from per-site rows.  NULL != NULL in
            # unique indexes, so these would duplicate on every run.
            if row.site_id is None:
                continue

            values = {
                "organization_id": row.organization_id,
                "site_id": row.site_id,
                "snapshot_date": today,
                "avg_health_score": round(float(row.avg_score or 0), 1),
                "device_count": row.device_count,
                "healthy_count": row.healthy_count,
                "warning_count": row.warning_count,
                "degraded_count": row.degraded_count,
                "critical_count": row.critical_count,
            }
            stmt = pg_insert(HealthDailySnapshot).values(**values)
            stmt = stmt.on_conflict_do_update(
                index_elements=["organization_id", "site_id", "snapshot_date"],
                set_={
                    "avg_health_score": stmt.excluded.avg_health_score,
                    "device_count": stmt.excluded.device_count,
                    "healthy_count": stmt.excluded.healthy_count,
                    "warning_count": stmt.excluded.warning_count,
                    "degraded_count": stmt.excluded.degraded_count,
                    "critical_count": stmt.excluded.critical_count,
                },
            )
            await session.execute(stmt)
            upserted += 1

        await session.commit()

    logger.info("Health daily snapshot: upserted %d rows for %s", upserted, today)
    return {"upserted": upserted, "date": str(today)}


@celery_app.task(
    name="app.tasks.reconciliation.snapshot_daily_health",
    bind=True,
    soft_time_limit=300,
    time_limit=360,
)
def snapshot_daily_health(self: Any) -> dict[str, Any]:
    """Celery task: nightly health snapshot aggregation."""
    from app.core.celery_app import acquire_solo_lock, release_solo_lock

    lock_token = acquire_solo_lock("snapshot_daily_health", ttl_seconds=360)
    if not lock_token:
        return {"skipped": True, "reason": "already_running"}
    try:
        return asyncio.run(_snapshot_daily_health())
    finally:
        release_solo_lock("snapshot_daily_health", lock_token)
