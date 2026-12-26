# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Synced device metrics land in analytics.metric_data, and the readers find them.

Two collectors ran every five minutes and neither stored what the product reads:

* ``app.tasks.metrics.collect_all_device_metrics`` logged into each online
  device's controller, fetched its metrics and returned them to a Celery result
  nobody read;
* ``analytics.collect_device_metrics`` stored only ``device.status``.

Meanwhile the device health score, the device metrics view and anomaly rules
read ``device.cpu_usage`` / ``device.memory_usage`` / ``device.uptime`` from the
LogDB, which nothing wrote. On the soak VM every metric row was device.status.

This runs the real Celery task body against the real database: device rows as
controller sync leaves them -> collector -> rows in analytics.metric_data ->
``PersistentAnalyticsService.get_device_health`` reading them back.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import delete, select, text, update

from app.db.base import LogBase
from app.db.session import CelerySessionLocal, get_logdb_celery_factory
from app.models.analytics import MetricDataPoint
from app.models.core import Controller, Organization, Site
from app.models.devices import Device, DeviceClient, DeviceStatus
from app.services.analytics import PersistentAnalyticsService
from app.tasks import analytics as analytics_tasks


async def _ensure_metric_table() -> None:
    """Plain-Postgres test databases have no LogDB migration; create the table."""
    factory = get_logdb_celery_factory()
    async with factory() as logdb:
        await logdb.execute(text("CREATE SCHEMA IF NOT EXISTS analytics"))
        await logdb.commit()
        conn = await logdb.connection()
        await conn.run_sync(
            lambda sync: LogBase.metadata.create_all(sync, tables=[MetricDataPoint.__table__])
        )
        await logdb.commit()


@pytest.fixture
def estate():
    org, site = uuid4(), uuid4()
    ap, switch, stale, offline = uuid4(), uuid4(), uuid4(), uuid4()
    now = datetime.now(UTC)

    async def _create() -> None:
        await _ensure_metric_table()
        async with CelerySessionLocal() as db:
            db.add(Organization(id=org, name="Metrics fixture", slug="met-" + org.hex))
            await db.flush()
            db.add(Site(id=site, name="Metrics site", slug="met-" + site.hex, organization_id=org))
            await db.flush()
            db.add_all(
                [
                    Device(
                        id=ap,
                        site_id=site,
                        name="ap-1",
                        device_type="access_point",
                        status=DeviceStatus.ONLINE,
                        last_seen=now,
                        cpu_usage_percent=95.0,
                        memory_usage_percent=40.0,
                        uptime_seconds=86400,
                        temperature_celsius=51.5,
                    ),
                    Device(
                        id=switch,
                        site_id=site,
                        name="sw-1",
                        device_type="switch",
                        status=DeviceStatus.ONLINE,
                        last_seen=now,
                        cpu_usage_percent=12.0,
                    ),
                    # Online on paper, but its controller has not reported it for
                    # hours: its CPU figure is not a current reading.
                    Device(
                        id=stale,
                        site_id=site,
                        name="stale",
                        device_type="switch",
                        status=DeviceStatus.ONLINE,
                        last_seen=now - timedelta(hours=3),
                        cpu_usage_percent=99.0,
                    ),
                    Device(
                        id=offline,
                        site_id=site,
                        name="gone",
                        device_type="access_point",
                        status=DeviceStatus.OFFLINE,
                        last_seen=now - timedelta(hours=3),
                        cpu_usage_percent=5.0,
                    ),
                ]
            )
            await db.flush()
            db.add_all(
                [
                    DeviceClient(
                        device_id=ap,
                        mac_address=f"02:00:00:00:00:0{i}",
                        is_online=True,
                        last_seen=now,
                    )
                    for i in range(2)
                ]
                + [
                    # Left over from an old sync: not a current client.
                    DeviceClient(
                        device_id=ap,
                        mac_address="02:00:00:00:00:09",
                        is_online=True,
                        last_seen=now - timedelta(days=1),
                    )
                ]
            )
            await db.commit()

    async def _drop() -> None:
        ids = [ap, switch, stale, offline]
        async with get_logdb_celery_factory()() as logdb:
            await logdb.execute(delete(MetricDataPoint).where(MetricDataPoint.device_id.in_(ids)))
            await logdb.commit()
        async with CelerySessionLocal() as db:
            await db.execute(delete(DeviceClient).where(DeviceClient.device_id.in_(ids)))
            await db.execute(delete(Device).where(Device.id.in_(ids)))
            await db.execute(delete(Site).where(Site.id == site))
            await db.execute(delete(Organization).where(Organization.id == org))
            await db.commit()

    asyncio.run(_create())
    try:
        yield {
            "org": org,
            "site": site,
            "ap": ap,
            "switch": switch,
            "stale": stale,
            "offline": offline,
        }
    finally:
        asyncio.run(_drop())


def _landed(device_ids) -> list[MetricDataPoint]:
    async def _read():
        async with get_logdb_celery_factory()() as logdb:
            rows = await logdb.execute(
                select(MetricDataPoint).where(MetricDataPoint.device_id.in_(device_ids))
            )
            return list(rows.scalars().all())

    return asyncio.run(_read())


def test_synced_device_metrics_land_with_tenant_and_one_series_per_metric(estate):
    analytics_tasks.collect_device_metrics.run()

    rows = _landed([estate[k] for k in ("ap", "switch", "stale", "offline")])
    by_device: dict = {}
    for row in rows:
        by_device.setdefault(row.device_id, {})[row.metric_name] = row.value
        # Every point is attributable: the analytics query filters on org.
        assert row.organization_id == estate["org"]
        assert row.site_id == estate["site"]
        assert row.labels == {"device_id": str(row.device_id), "site_id": str(estate["site"])}

    assert by_device[estate["ap"]] == {
        "device.status": 1.0,
        "device.cpu_usage": 95.0,
        "device.memory_usage": 40.0,
        "device.uptime": 86400.0,
        "device.temperature": 51.5,
        # Two current clients; the day-old row is not counted.
        "device.clients": 2.0,
    }
    # Only what the controller reported; a switch serving no client reports 0.
    assert by_device[estate["switch"]] == {
        "device.status": 1.0,
        "device.cpu_usage": 12.0,
        "device.clients": 0.0,
    }
    # A stale snapshot is not re-stamped as a current reading.
    assert by_device[estate["stale"]] == {"device.status": 1.0}
    assert by_device[estate["offline"]] == {"device.status": 0.0}
    # One point per series per run (sane cardinality).
    assert len(rows) == sum(len(m) for m in by_device.values())


@pytest.mark.parametrize(
    ("interval", "enabled", "read_ago", "counted"),
    [
        (3600, True, 40, 2.0),  # the next read is due in 20 minutes: these are the clients
        (3600, True, 90, None),  # the read is overdue: nobody knows
        (300, True, 18, 2.0),  # the floor between two syncs is ten minutes
        (300, True, 40, None),
        (86400, True, 180, None),  # once a day says nothing about now
        (3600, False, 40, None),  # synced by hand only
    ],
)
def test_the_clients_of_the_last_read_count_until_the_next(
    estate, interval, enabled, read_ago, counted
):
    """E1400: a controller synced once an hour: its clients were counted for 15 minutes, and
    the access point had 0 for the other 45."""
    controller = uuid4()

    async def _pair() -> None:
        async with CelerySessionLocal() as db:
            db.add(
                Controller(
                    id=controller,
                    site_id=estate["site"],
                    name="Hourly",
                    controller_type="omada",
                    host="192.0.2.31",
                    port=8043,
                    config={},
                    sync_interval_seconds=interval,
                    sync_enabled=enabled,
                    is_active=True,
                )
            )
            await db.flush()
            await db.execute(
                update(Device).where(Device.id == estate["ap"]).values(controller_id=controller)
            )
            await db.execute(
                update(DeviceClient)
                .where(
                    DeviceClient.device_id == estate["ap"],
                    DeviceClient.mac_address != "02:00:00:00:00:09",
                )
                .values(last_seen=datetime.now(UTC) - timedelta(minutes=read_ago))
            )
            await db.commit()

    async def _unpair() -> None:
        async with CelerySessionLocal() as db:
            await db.execute(
                update(Device).where(Device.id == estate["ap"]).values(controller_id=None)
            )
            await db.execute(delete(Controller).where(Controller.id == controller))
            await db.commit()

    asyncio.run(_pair())
    try:
        analytics_tasks.collect_device_metrics.run()
        points = [r.value for r in _landed([estate["ap"]]) if r.metric_name == "device.clients"]
    finally:
        asyncio.run(_unpair())
    assert points == ([] if counted is None else [counted])


def test_a_degraded_device_answers_and_is_read(estate):
    """E1447: one that came back with a warning had no status and no figures, so the alert
    that it was offline stayed open."""

    async def _warn() -> None:
        async with CelerySessionLocal() as db:
            await db.execute(
                update(Device)
                .where(Device.id == estate["switch"])
                .values(status=DeviceStatus.DEGRADED)
            )
            await db.commit()

    asyncio.run(_warn())
    analytics_tasks.collect_device_metrics.run()

    figures = {row.metric_name: row.value for row in _landed([estate["switch"]])}
    assert (figures.get("device.status"), figures.get("device.cpu_usage")) == (1.0, 12.0)


def test_the_health_score_reads_what_the_collector_stored(estate):
    analytics_tasks.collect_device_metrics.run()

    async def _health():
        async with CelerySessionLocal() as db, get_logdb_celery_factory()() as logdb:
            return await PersistentAnalyticsService.get_device_health(db, logdb, estate["ap"])

    health = asyncio.run(_health())
    assert health is not None
    assert "CPU over 90%" in health["health_issues"], health
    assert health["cpu_usage"] == 95.0


def test_the_health_list_answers_what_each_device_answers_alone(estate):
    """The list reads every device's readings in one grouped query (baseline review B38);
    on the real database it answers, device by device, what each device's own read
    answers: the AP's CPU, the switch's, and no current figure for the stale ones."""
    analytics_tasks.collect_device_metrics.run()

    async def _both():
        async with CelerySessionLocal() as db, get_logdb_celery_factory()() as logdb:
            listed = await PersistentAnalyticsService.get_devices_health(
                db, logdb, site_id=estate["site"], organization_id=estate["org"], limit=200
            )
            alone = {
                str(device_id): await PersistentAnalyticsService.get_device_health(
                    db, logdb, device_id
                )
                for device_id in (estate[k] for k in ("ap", "switch", "stale", "offline"))
            }
            return listed, alone

    listed, alone = asyncio.run(_both())
    assert {h["device_id"]: h for h in listed} == alone
    assert alone[str(estate["ap"])]["cpu_usage"] == 95.0
    assert alone[str(estate["ap"])]["memory_usage"] == 40.0
    assert alone[str(estate["switch"])]["cpu_usage"] == 12.0
    assert alone[str(estate["stale"])]["cpu_usage"] is None


# ── a reading is recorded once, at the time the controller reported it (G05-2) ──


def _set_seen(device_id, last_seen, cpu) -> None:
    async def _set() -> None:
        async with CelerySessionLocal() as db:
            device = await db.get(Device, device_id)
            device.last_seen = last_seen
            device.cpu_usage_percent = cpu
            # The controller measured it when it reported the device.
            device.cpu_measured_at = last_seen
            await db.commit()

    asyncio.run(_set())


def _cpu_readings(device_id) -> list[tuple[datetime, float]]:
    rows = _landed([device_id])
    return sorted((r.time, r.value) for r in rows if r.metric_name == "device.cpu_usage")


def test_a_reading_is_stamped_when_reported_and_recorded_once(estate):
    """The switch's controller reported it ten minutes ago and not since: each run
    recorded that reading afresh, stamped with the run's time, for up to fifteen
    minutes."""
    seen = datetime.now(UTC) - timedelta(minutes=10)
    _set_seen(estate["switch"], seen, 12.0)

    analytics_tasks.collect_device_metrics.run()
    analytics_tasks.collect_device_metrics.run()

    assert _cpu_readings(estate["switch"]) == [(seen, 12.0)]


def test_a_device_reported_again_gets_its_new_reading(estate):
    first = datetime.now(UTC) - timedelta(minutes=2)
    _set_seen(estate["switch"], first, 12.0)
    analytics_tasks.collect_device_metrics.run()

    again = datetime.now(UTC)
    _set_seen(estate["switch"], again, 30.0)
    analytics_tasks.collect_device_metrics.run()

    assert _cpu_readings(estate["switch"]) == [(first, 12.0), (again, 30.0)]


def test_a_reading_written_after_its_time_keeps_its_value(estate):
    """A sync commits the device's last_seen before its readings: a run between the two
    recorded the old value at the new time, and the reading that followed was left out
    as the same one."""
    seen = datetime.now(UTC) - timedelta(minutes=1)
    _set_seen(estate["switch"], seen, 12.0)
    analytics_tasks.collect_device_metrics.run()

    _set_seen(estate["switch"], seen, 41.0)
    analytics_tasks.collect_device_metrics.run()

    assert _cpu_readings(estate["switch"]) == [(seen, 41.0)]


def test_a_collection_while_another_runs_records_nothing(estate):
    """Two collections at once (an overlapping beat, a redelivered task): the one that
    read a reading before a sync corrected it could write it after the other recorded
    the corrected one. One runs at a time; the other records nothing,
    and the next run collects."""
    seen = datetime.now(UTC) - timedelta(minutes=1)
    _set_seen(estate["switch"], seen, 12.0)

    async def _while_another_runs() -> dict:
        async with CelerySessionLocal() as other:
            await other.execute(
                text("SELECT pg_advisory_xact_lock(:k)"),
                {"k": analytics_tasks._COLLECT_LOCK_KEY},
            )
            try:
                return await asyncio.to_thread(analytics_tasks.collect_device_metrics.run)
            finally:
                await other.rollback()

    skipped = asyncio.run(_while_another_runs())

    assert skipped["skipped"] is True and skipped["collected"] == 0
    assert _landed([estate["switch"]]) == []
    analytics_tasks.collect_device_metrics.run()
    assert _cpu_readings(estate["switch"]) == [(seen, 12.0)]


# ── a status refresh records no reading again (baseline review B14) ──


def _status_refresh(device_id, seen) -> None:
    """What a status-only reply writes (app/tasks/sync.py): last seen and the uptime it
    reports; no CPU, memory or temperature."""

    async def _set() -> None:
        async with CelerySessionLocal() as db:
            device = await db.get(Device, device_id)
            device.last_seen = seen
            device.uptime_seconds = (device.uptime_seconds or 0) + 60
            await db.commit()

    asyncio.run(_set())


def _age(device_id, by: timedelta) -> None:
    """The device's reading, and all that was recorded of it, taken ``by`` earlier."""

    async def _move() -> None:
        async with get_logdb_celery_factory()() as logdb:
            await logdb.execute(
                update(MetricDataPoint)
                .where(MetricDataPoint.device_id == device_id)
                .values(time=MetricDataPoint.time - by)
            )
            await logdb.commit()
        async with CelerySessionLocal() as db:
            device = await db.get(Device, device_id)
            device.last_seen -= by
            device.cpu_measured_at -= by
            await db.commit()

    asyncio.run(_move())


def _health_of(device_id) -> dict:
    async def _health():
        async with CelerySessionLocal() as db, get_logdb_celery_factory()() as logdb:
            return await PersistentAnalyticsService.get_device_health(db, logdb, device_id)

    return asyncio.run(_health())


def test_a_figure_written_records_when_it_was_measured():
    device = Device(name="probe", last_seen=datetime.now(UTC) - timedelta(hours=1))
    assert device.cpu_measured_at is None
    before = datetime.now(UTC)
    device.cpu_usage_percent = 40.0
    device.uptime_seconds = 10
    assert device.cpu_measured_at >= before and device.uptime_measured_at >= before
    device.last_seen = datetime.now(UTC)
    assert device.memory_measured_at is None and device.temperature_measured_at is None


def test_status_refreshes_keep_a_reading_at_its_own_time(estate):
    """One high CPU reading, then status-only replies: each moved last_seen, and the
    collector recorded the old figure again at the new time, so one spike lived on for
    as long as the device answered."""
    measured = datetime.now(UTC) - timedelta(minutes=5)
    _set_seen(estate["switch"], measured, 97.0)
    analytics_tasks.collect_device_metrics.run()
    for minute in range(1, 5):
        _status_refresh(estate["switch"], measured + timedelta(minutes=minute))
        analytics_tasks.collect_device_metrics.run()

    assert _cpu_readings(estate["switch"]) == [(measured, 97.0)]


def test_an_hour_of_status_replies_leaves_the_reading_stale(estate):
    """One high CPU reading, then an hour of status-only replies: the reading keeps its
    time, nothing records it again, and the health reply shows no current CPU figure and
    dates itself by its readings (it said the time it was asked)."""
    measured = datetime.now(UTC) - timedelta(minutes=1)
    _set_seen(estate["switch"], measured, 97.0)
    analytics_tasks.collect_device_metrics.run()
    _age(estate["switch"], timedelta(hours=1))
    _status_refresh(estate["switch"], datetime.now(UTC))
    analytics_tasks.collect_device_metrics.run()

    assert _cpu_readings(estate["switch"]) == [(measured - timedelta(hours=1), 97.0)]
    health = _health_of(estate["switch"])
    assert health["cpu_usage"] is None, health
    assert "CPU over 90%" not in health["health_issues"]
    uptime = [r.time for r in _landed([estate["switch"]]) if r.metric_name == "device.uptime"]
    assert len(uptime) == 1, "the refresh measured the uptime"
    assert datetime.fromisoformat(health["last_updated"]) == uptime[0]
