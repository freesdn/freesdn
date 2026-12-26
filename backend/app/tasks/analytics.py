# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Analytics Celery Tasks
=====================================

Background tasks for the analytics module:
- collect_device_metrics: Periodic metric collection from all devices
- aggregate_metrics: Downsample raw data into time buckets
- purge_old_metrics: Delete data past retention
- check_metric_thresholds: Evaluate alert rules
- resolve_stale_alerts: Auto-resolve old alerts
"""

import asyncio
import contextlib
import logging
import math
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select, text, update
from sqlalchemy.exc import SQLAlchemyError

from app.core.celery_app import celery_app
from app.db.session import CelerySessionLocal as AsyncSessionLocal
from app.db.session import get_logdb_celery_factory
from app.schemas.analytics import THRESHOLD_OPERATORS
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


# A device row's resource columns are a snapshot from the last controller sync
# or discovery, each with the time it was measured. Only figures measured within
# this window get resource points, so a value the controller stopped reporting is
# not recorded as current again while the device still answers status requests.
_FRESH_FOR = timedelta(minutes=15)

# metric name -> Device column. Units: percent, percent, seconds, Celsius.
_RESOURCE_COLUMNS = (
    ("device.cpu_usage", "cpu_usage_percent"),
    ("device.memory_usage", "memory_usage_percent"),
    ("device.uptime", "uptime_seconds"),
    ("device.temperature", "temperature_celsius"),
)

# Every metric name this collector writes. Readers must use one of these or a
# name explicitly recorded as not yet collected (tests/tasks/test_metric_names_agree.py).
COLLECTED_METRICS = frozenset(
    {"device.status", "device.clients", *(name for name, _ in _RESOURCE_COLUMNS)}
)

# Device types whose client count means something (APs, switches, gateways).
_CLIENT_SERVING_TYPES = frozenset({"access_point", "switch", "router", "gateway", "firewall"})


async def _resource_points(
    session: Any, online_ids: list[Any], online_rows: list[Any]
) -> list[dict[str, Any]]:
    """Build resource metric points for online devices from their synced rows."""
    if not online_ids:
        return []
    from sqlalchemy import Float, and_, any_, case, cast, func, literal
    from sqlalchemy.dialects.postgresql import ARRAY
    from sqlalchemy.dialects.postgresql import UUID as PG_UUID

    from app.core.config import settings
    from app.models.core import Controller
    from app.models.devices import RESOURCE_MEASURED_AT, Device, DeviceClient
    from app.services.alert_rules import SYNC_LOOK_SECONDS, AlertRuleService

    def online(column: Any) -> Any:
        # One array parameter, however many devices are online: one parameter per
        # device passed the 32,767 a query may carry on a large installation.
        return column == any_(literal(list(online_ids), ARRAY(PG_UUID(as_uuid=True))))

    now = datetime.now(UTC)
    fresh_after = now - _FRESH_FOR
    org_by_device = {row[0]: (row[1], row[2]) for row in online_rows}

    devices = (
        await session.execute(
            select(
                Device.id,
                Device.device_type,
                Device.last_seen,
                *(getattr(Device, column) for _, column in _RESOURCE_COLUMNS),
                *(getattr(Device, RESOURCE_MEASURED_AT[column]) for _, column in _RESOURCE_COLUMNS),
            ).where(online(Device.id), Device.deleted_at.is_(None))
        )
    ).all()
    # A client's last_seen moves when the sync of its controller reads the clients, and one
    # that left is marked by the same sync: the list stands until the next one. Read
    # through 15 minutes, an access point with 20 clients had 0 for most of each hour when
    # its controller is synced once an hour, and a rule on few clients fired (E1400).
    every = func.greatest(
        settings.CONTROLLER_SYNC_MIN_INTERVAL_SECONDS, Controller.sync_interval_seconds
    )
    lasts = case(
        (Controller.id.is_(None), int(_FRESH_FOR.total_seconds())),
        else_=func.least(
            every + 2 * SYNC_LOOK_SECONDS + 60, AlertRuleService._READING_GAP_MAX_SECONDS
        ),
    )
    current = DeviceClient.last_seen >= now - func.make_interval(
        0, 0, 0, 0, 0, 0, cast(lasts, Float)
    )
    # Per device: the clients of the last read, and those of older ones.
    clients = {
        device_id: (read, older)
        for device_id, read, older in (
            await session.execute(
                select(
                    DeviceClient.device_id,
                    func.count(DeviceClient.id).filter(current),
                    func.count(DeviceClient.id).filter(~current),
                )
                .join(Device, Device.id == DeviceClient.device_id)
                .outerjoin(
                    Controller,
                    and_(
                        Controller.id == Device.controller_id,
                        Controller.is_active.is_(True),
                        Controller.sync_enabled.is_(True),
                    ),
                )
                .where(online(DeviceClient.device_id), DeviceClient.is_online.is_(True))
                .group_by(DeviceClient.device_id)
            )
        ).all()
    }

    points: list[dict[str, Any]] = []
    width = len(_RESOURCE_COLUMNS)
    for row in devices:
        device_id, device_type, last_seen = row[0], row[1], row[2]
        if last_seen is None or last_seen < fresh_after:
            continue
        figures, measured = row[3 : 3 + width], row[3 + width : 3 + 2 * width]
        site_id, organization_id = org_by_device[device_id]
        base = {
            "labels": {"device_id": str(device_id), "site_id": str(site_id)},
            "organization_id": organization_id,
            "site_id": site_id,
            "device_id": device_id,
            # When the controller last reported the device: its figures are that
            # reading. Stamped with the collector's time, one reading was recorded
            # afresh every run for up to ``_FRESH_FOR`` after the device stopped
            # reporting.
            "timestamp": last_seen,
        }
        for (metric_name, _column), value, at in zip(
            _RESOURCE_COLUMNS, figures, measured, strict=True
        ):
            # Each figure at the time it was measured (Device.*_measured_at): a status
            # refresh moves last_seen without a new reading, and the figure was recorded
            # again at the new last_seen, an old spike kept alive for as long as the
            # device answered (baseline review B14). Not measured within the freshness
            # window, or with no measured time: no reading.
            if value is not None and at is not None and at >= fresh_after:
                points.append(
                    {**base, "metric_name": metric_name, "value": float(value), "timestamp": at}
                )
        read, older = clients.get(device_id, (0, 0))
        # Only clients of an old read: nobody knows how many there are now. Not 0.
        if str(getattr(device_type, "value", device_type)) in _CLIENT_SERVING_TYPES and (
            read or not older
        ):
            points.append({**base, "metric_name": "device.clients", "value": float(read)})
    return points


@celery_app.task(
    bind=True,
    base=FreeSDNTask,
    name="analytics.collect_device_metrics",
    soft_time_limit=120,
    time_limit=180,
)
def collect_device_metrics(self) -> dict[str, Any]:
    """
    Record device status and resource metrics in the analytics.metric_data hypertable.

    Every device: ``device.status`` (1 online or degraded, 0 offline). Every device that
    is online or degraded and was seen in the last ``_FRESH_FOR``:
    ``device.cpu_usage``, ``device.memory_usage``,
    ``device.uptime`` and ``device.temperature`` where the controller reports
    them, and ``device.clients`` for devices that serve clients.

    The values come from the device rows that controller sync and discovery
    keep current. Nothing here contacts a device: the earlier per-device
    collector (``app.tasks.metrics.collect_all_device_metrics``) logged into a
    device's controller once per device every five minutes and then discarded
    what it fetched, while the health score, device detail and anomaly rules
    read ``device.cpu_usage`` / ``device.memory_usage`` / ``device.uptime``
    that nothing ever wrote. One series per device per metric.
    """

    async def _run() -> dict[str, Any]:
        from app.models.devices import Device, DeviceStatus
        from app.services.analytics import PersistentAnalyticsService as svc

        collected = 0
        errors = 0

        from app.models.core import Site

        # Read device list from primary DB, joined to Site for the organization.
        #
        # ORGANIZATION_ID IS THE POINT OF THIS JOIN. Metrics were written with
        # site_id and device_id but organization_id NULL, and the analytics
        # query endpoint hard-codes ``filters["organization_id"] = str(org)``
        # for tenant isolation. So the filter was correct and matched nothing:
        # 25,720 rows in the hypertable and ``/analytics/metrics/query``
        # returned ``data_points: []`` for every operator, always. Confirmed
        # against the live instance before this was changed. Device carries no
        # organization_id of its own; it reaches one through its Site.
        #
        # The soft-delete filters are the same class of bug one level down: a
        # deleted device kept producing status points forever, and a deleted
        # site's devices were still collected under an organization that no
        # longer lists them.
        def _devices_with(*statuses: Any) -> Any:
            return (
                select(Device.id, Device.site_id, Site.organization_id)
                .join(Site, Device.site_id == Site.id)
                .where(
                    Device.status.in_(statuses),
                    Device.alive(),
                    Site.alive(),
                )
            )

        async with AsyncSessionLocal() as session:
            # One collection at a time: a run that read a
            # device's reading before a sync corrected it must not write it after a
            # later run recorded the corrected one. The turn is held in this read
            # transaction until the readings are written; a run that finds it taken
            # records nothing, and the next run collects.
            turn = await session.execute(
                text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": _COLLECT_LOCK_KEY}
            )
            if not turn.scalar():
                logger.info("Device metrics: another collection is running, this one skipped")
                return {
                    "collected": 0,
                    "errors": 0,
                    "skipped": True,
                    "timestamp": datetime.now(UTC).isoformat(),
                }
            # A degraded device answered: without a reading of its own, the alert that it
            # was offline stayed open until it was wholly well again (E1447).
            result = await session.execute(
                _devices_with(DeviceStatus.ONLINE, DeviceStatus.DEGRADED)
            )
            online_devices = list(result.all())
            result_offline = await session.execute(_devices_with(DeviceStatus.OFFLINE))
            offline_devices = list(result_offline.all())
            resource_points = await _resource_points(
                session, [row[0] for row in online_devices], online_devices
            )

            # Write metrics to LogDB (time-series database)
            async with _get_logdb()() as logdb:
                for device_id, site_id, organization_id in online_devices:
                    try:
                        await svc.record_metric(
                            logdb,
                            metric_name="device.status",
                            value=1.0,
                            labels={"device_id": str(device_id), "site_id": str(site_id)},
                            organization_id=organization_id,
                            site_id=site_id,
                            device_id=device_id,
                        )
                        collected += 1
                    except Exception as e:
                        logger.debug("Error collecting metrics for device %s: %s", device_id, e)
                        errors += 1

                for device_id, site_id, organization_id in offline_devices:
                    with contextlib.suppress(SQLAlchemyError):
                        await svc.record_metric(
                            logdb,
                            metric_name="device.status",
                            value=0.0,
                            labels={"device_id": str(device_id), "site_id": str(site_id)},
                            organization_id=organization_id,
                            site_id=site_id,
                            device_id=device_id,
                        )

                await logdb.commit()

                # Separate transaction: a failed resource batch must not take the
                # status points above down with it.
                if resource_points:
                    try:
                        # A reading already recorded (the device not reported since the
                        # last run) is not written again.
                        collected += await svc.record_metrics_batch(
                            logdb, resource_points, skip_recorded=True
                        )
                        await logdb.commit()
                    except SQLAlchemyError as e:
                        await logdb.rollback()
                        logger.warning("Could not record device resource metrics: %s", e)
                        errors += len(resource_points)

        return {
            "collected": collected,
            "errors": errors,
            "timestamp": datetime.now(UTC).isoformat(),
        }

    return asyncio.run(_run())


async def _definition_retention() -> dict[str, int]:
    """Each defined metric's own retention in hours, by name. The purge read none and
    kept every metric 7 days whatever its definition asked for (baseline review B30)."""
    from app.models.analytics import MetricDefinitionRecord

    async with AsyncSessionLocal() as session:
        rows = await session.execute(
            select(MetricDefinitionRecord.name, MetricDefinitionRecord.retention_hours)
        )
        return {str(name): int(hours) for name, hours in rows.all() if hours}


@celery_app.task(
    bind=True,
    base=FreeSDNTask,
    name="analytics.purge_old_metrics",
    soft_time_limit=300,
    time_limit=360,
)
def purge_old_metrics(self, retention_hours: int = 168) -> dict[str, Any]:
    """Delete metric data past its retention: a defined metric keeps its definition's
    retention, every other metric ``retention_hours`` (default 7 days)."""

    async def _run() -> dict[str, Any]:
        from app.services.analytics import PersistentAnalyticsService as svc

        kept_for = await _definition_retention()
        async with _get_logdb()() as logdb:
            deleted = await svc.purge_old_metrics(
                logdb, retention_hours=retention_hours, kept_for=kept_for
            )
            await logdb.commit()

        return {
            "deleted_rows": deleted,
            "retention_hours": retention_hours,
            "defined_metrics": len(kept_for),
            "timestamp": datetime.now(UTC).isoformat(),
        }

    return asyncio.run(_run())


# A series is checked on its newest reading from this window. One with no reading
# in it has no current value to check (a device that stopped reporting is the health
# checks' concern), and the window keeps the read on the (name, time) index.
THRESHOLD_SERIES_WINDOW = timedelta(hours=1)
# An acknowledged alert is over once every reading of its series this long was within the
# threshold again: three collections, so a value going to and fro keeps its one alert.
THRESHOLD_RECOVERED_FOR = timedelta(minutes=15)
# pg_advisory_xact_lock key serialising threshold checks.
_THRESHOLD_CHECK_LOCK_KEY = 779_001_461
# Most new threshold alerts one run opens for a metric. More series newly over a
# threshold at once (a storm across a large fleet) are logged and alerted by the next
# runs, which skip the series already alerted, so a run stays inside its time limit.
_THRESHOLD_ALERTS_PER_RUN = 200
_THRESHOLD_OPERATORS = THRESHOLD_OPERATORS
# pg_try_advisory_xact_lock key: one device metrics collection at a time.
_COLLECT_LOCK_KEY = 779_001_462


def _series_key(latest: dict[str, Any]) -> tuple[Any, Any, Any, Any]:
    """A series as an open alert names it: organization, site, device and series."""
    return (
        latest.get("organization_id"),
        latest.get("site_id"),
        latest.get("device_id"),
        latest["series"],
    )


async def _open_threshold_series(session: Any, metric_name: str) -> set[tuple[Any, ...]]:
    """The series of the metric that already have an open (active or acknowledged)
    threshold alert, read in one query (gate 07 follow-up 7: one query per breaching
    series made a storm's run outlast its time limit)."""
    from app.models.analytics import AlertStatus, AnalyticsAlert

    series = AnalyticsAlert.metric_value["series"].astext
    rows = await session.execute(
        select(
            AnalyticsAlert.organization_id,
            AnalyticsAlert.site_id,
            AnalyticsAlert.device_id,
            series,
        ).where(
            AnalyticsAlert.alert_type == "threshold",
            AnalyticsAlert.metric_name == metric_name,
            AnalyticsAlert.status.in_([AlertStatus.ACTIVE, AlertStatus.ACKNOWLEDGED]),
            # An alert opened before gate 07 names no series and matches none: it cannot
            # say which of a device's series it was for, and standing for all of them
            # would hide another series' breach for as long as it stays open.
            series.is_not(None),
        )
    )
    return {tuple(row) for row in rows.all()}


async def _resolve_recovered(
    session: Any, logdb: Any, metric_name: str, over: tuple[str, float], now: datetime
) -> int:
    """Resolve the metric's acknowledged alerts whose series is back within its threshold.

    An open alert keeps its series from opening another, and an acknowledged one stayed
    open for three days whatever its series did: one that recovered and breached again
    was alerted by nobody (E137). One nobody has acknowledged is still on the page as
    active, and is left to the operator."""
    from app.models.analytics import AlertStatus, AnalyticsAlert
    from app.services.analytics import PersistentAnalyticsService as svc

    series = AnalyticsAlert.metric_value["series"].astext
    acknowledged = (
        await session.execute(
            select(
                AnalyticsAlert.id,
                AnalyticsAlert.organization_id,
                AnalyticsAlert.site_id,
                AnalyticsAlert.device_id,
                series.label("series"),
            ).where(
                AnalyticsAlert.alert_type == "threshold",
                AnalyticsAlert.metric_name == metric_name,
                AnalyticsAlert.status == AlertStatus.ACKNOWLEDGED,
                series.is_not(None),
            )
        )
    ).all()
    if not acknowledged:
        return 0
    recovered = {
        _series_key(found)
        for found in await svc.recovered_series(
            logdb,
            metric_name,
            now - THRESHOLD_RECOVERED_FOR,
            now,
            over=over,
            series=sorted({row.series for row in acknowledged}),
        )
    }
    over_now = [row.id for row in acknowledged if tuple(row[1:]) in recovered]
    if over_now:
        await session.execute(
            update(AnalyticsAlert)
            .where(
                AnalyticsAlert.id.in_(over_now),
                AnalyticsAlert.status == AlertStatus.ACKNOWLEDGED,
            )
            .values(status=AlertStatus.RESOLVED, resolved_at=now)
            .execution_options(synchronize_session=False)
        )
        await session.commit()
    return len(over_now)


@celery_app.task(
    bind=True,
    base=FreeSDNTask,
    name="analytics.check_metric_thresholds",
    soft_time_limit=120,
    time_limit=180,
)
def check_metric_thresholds(self) -> dict[str, Any]:
    """
    Evaluate alert rules by checking each series' latest value against the
    thresholds defined in metric_definitions.

    Release gate 07: one fleet-wide latest reading per metric was checked, so a
    device over its threshold went unseen whenever another device had reported
    after it. Every series with a reading in ``THRESHOLD_SERIES_WINDOW`` is checked
    on its own newest reading, and a series that already has an open alert for the
    metric is not alerted again (each run opened one more; an alert from before names
    no series, so a series still breaching gets one new alert). Runs are serialised,
    and an alert that cannot be written loses only itself.

    Gate 07 follow-up 7, bounded work: the database returns only the breaching series,
    the open alerts of a metric are read in one query, a run opens at most
    ``_THRESHOLD_ALERTS_PER_RUN`` alerts per metric (the next runs take the rest), and
    each metric commits on its own, so a run stopped by its time limit keeps the
    alerts of the metrics it finished.

    An acknowledged alert whose series has recovered is resolved first
    (:func:`_resolve_recovered`), so the next breach is alerted (E137).
    """

    async def _run() -> dict[str, Any]:
        from app.models.analytics import MetricDefinitionRecord
        from app.services.analytics import PersistentAnalyticsService as svc

        alerts_created = 0
        now = datetime.now(UTC)
        since = now - THRESHOLD_SERIES_WINDOW

        # Read metric definitions from primary DB
        async with AsyncSessionLocal() as session:
            result = await session.execute(
                select(MetricDefinitionRecord).where(
                    MetricDefinitionRecord.is_active,
                    MetricDefinitionRecord.critical_threshold.isnot(None),
                )
            )
            definitions = result.scalars().all()

        # Read latest metric values from LogDB, write alerts to primary
        async with _get_logdb()() as logdb:
            async with AsyncSessionLocal() as session:
                for defn in definitions:
                    threshold = defn.critical_threshold
                    if not isinstance(threshold, dict) or "value" not in threshold:
                        continue
                    operator = threshold.get("operator", ">")
                    threshold_val = threshold["value"]
                    try:
                        limit = float(threshold_val)
                    except (TypeError, ValueError):
                        limit = math.nan
                    if operator not in _THRESHOLD_OPERATORS or not math.isfinite(limit):
                        logger.warning(
                            "Threshold of %s is not a comparison with a number; not checked",
                            defn.name,
                        )
                        continue
                    try:
                        await _resolve_recovered(session, logdb, defn.name, (operator, limit), now)
                        breaching = await svc.latest_metric_per_series(
                            logdb, defn.name, since, now, over=(operator, limit)
                        )
                        # A reading no organization owns makes an alert nobody can see
                        # (every reader filters on the organization), and it stayed open
                        # for good (gate 07 follow-up 6). Counted in the log instead.
                        unowned = [s for s in breaching if s.get("organization_id") is None]
                        if unowned:
                            logger.warning(
                                "Threshold check for %s: %d breaching series name no "
                                "organization; no alert made for them",
                                defn.name,
                                len(unowned),
                            )
                            breaching = [s for s in breaching if s.get("organization_id")]
                    except Exception as e:
                        await logdb.rollback()
                        await session.rollback()
                        logger.warning(
                            "Threshold check for %s failed: %s", defn.name, type(e).__name__
                        )
                        continue

                    if not breaching:
                        continue
                    # One check at a time: two runs (a redelivered task, an overlapping
                    # beat) would both find no open alert for a series and both open one.
                    # Taken again for each metric, whose alerts commit on their own.
                    await session.execute(
                        text("SELECT pg_advisory_xact_lock(:k)"),
                        {"k": _THRESHOLD_CHECK_LOCK_KEY},
                    )
                    already = await _open_threshold_series(session, defn.name)
                    fresh = [s for s in breaching if _series_key(s) not in already]
                    if len(fresh) > _THRESHOLD_ALERTS_PER_RUN:
                        logger.warning(
                            "Threshold check for %s: %d series newly over the threshold; "
                            "%d alerted now, the rest by the next runs",
                            defn.name,
                            len(fresh),
                            _THRESHOLD_ALERTS_PER_RUN,
                        )
                        fresh = fresh[:_THRESHOLD_ALERTS_PER_RUN]
                    for latest in fresh:
                        value = latest["value"]
                        try:
                            # A write that fails loses this alert only, not the run's others.
                            async with session.begin_nested():
                                await svc.create_alert(
                                    session,
                                    {
                                        "severity": "critical",
                                        "alert_type": "threshold",
                                        "title": f"{defn.display_name} threshold exceeded: {value:.1f} {operator} {threshold_val}",
                                        "metric_name": defn.name,
                                        "metric_value": {
                                            "value": value,
                                            "threshold": threshold_val,
                                            "series": latest["series"],
                                        },
                                        # Attribute the alert to the tenant whose
                                        # reading breached. Omitting these left
                                        # organization_id NULL, and every reader
                                        # filters on it, so the alert was created
                                        # and then invisible to everyone.
                                        "organization_id": latest.get("organization_id"),
                                        "site_id": latest.get("site_id"),
                                        "device_id": latest.get("device_id"),
                                    },
                                )
                        except Exception as e:
                            logger.warning(
                                "Threshold alert for %s could not be written: %s",
                                defn.name,
                                type(e).__name__,
                            )
                            continue
                        alerts_created += 1
                    await session.commit()

        return {
            "definitions_checked": len(definitions),
            "alerts_created": alerts_created,
            "timestamp": datetime.now(UTC).isoformat(),
        }

    return asyncio.run(_run())


@celery_app.task(
    bind=True,
    base=FreeSDNTask,
    name="analytics.resolve_stale_alerts",
    soft_time_limit=120,
    time_limit=180,
)
def resolve_stale_alerts(self, hours: int = 72) -> dict[str, Any]:
    """Auto-resolve alerts older than the specified hours."""

    async def _run() -> dict[str, Any]:
        from app.services.analytics import PersistentAnalyticsService as svc

        async with AsyncSessionLocal() as session:
            resolved = await svc.resolve_stale_alerts(session, hours=hours)
            await session.commit()

        return {
            "resolved": resolved,
            "threshold_hours": hours,
            "timestamp": datetime.now(UTC).isoformat(),
        }

    return asyncio.run(_run())
