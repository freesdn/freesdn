# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A metric threshold is checked against every series' newest reading.

Release gate 07: ``analytics.check_metric_thresholds`` read the one newest reading
of each metric across the fleet, so a device over its threshold went unseen
whenever another device had reported after it, and a breaching series opened one
more alert on every five-minute run.

Runs the real task body against the real databases: a metric definition with a
critical threshold -> readings of two devices in analytics.metric_data -> the task
-> analytics.alerts.
"""

from __future__ import annotations

import asyncio
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import delete, select, text, update

from app.db.base import LogBase
from app.db.session import CelerySessionLocal, get_logdb_celery_factory
from app.models.analytics import AnalyticsAlert, MetricDataPoint, MetricDefinitionRecord
from app.services.analytics import PersistentAnalyticsService
from app.tasks import analytics as analytics_tasks


async def _ensure_metric_table() -> None:
    """Plain-Postgres test databases have no LogDB migration; create the table."""
    async with get_logdb_celery_factory()() as logdb:
        await logdb.execute(text("CREATE SCHEMA IF NOT EXISTS analytics"))
        await logdb.commit()
        conn = await logdb.connection()
        await conn.run_sync(
            lambda sync: LogBase.metadata.create_all(sync, tables=[MetricDataPoint.__table__])
        )
        await logdb.commit()


@pytest.fixture
def metric():
    name = "test.cpu." + uuid4().hex
    org, site = uuid4(), uuid4()

    async def _create() -> None:
        await _ensure_metric_table()
        async with CelerySessionLocal() as db:
            db.add(
                MetricDefinitionRecord(
                    name=name,
                    display_name="CPU",
                    critical_threshold={"operator": ">", "value": 90},
                )
            )
            await db.commit()

    async def _drop() -> None:
        async with get_logdb_celery_factory()() as logdb:
            await logdb.execute(delete(MetricDataPoint).where(MetricDataPoint.metric_name == name))
            await logdb.commit()
        async with CelerySessionLocal() as db:
            await db.execute(delete(AnalyticsAlert).where(AnalyticsAlert.metric_name == name))
            await db.execute(
                delete(MetricDefinitionRecord).where(MetricDefinitionRecord.name == name)
            )
            await db.commit()

    asyncio.run(_create())
    try:
        yield {"name": name, "org": org, "site": site}
    finally:
        asyncio.run(_drop())


def _reading(metric, device, value, ago):
    async def _go() -> None:
        async with get_logdb_celery_factory()() as logdb:
            logdb.add(
                MetricDataPoint(
                    time=datetime.now(UTC) - ago,
                    metric_name=metric["name"],
                    labels_hash=device.hex,
                    value=value,
                    labels={"device_id": str(device)},
                    organization_id=metric["org"],
                    site_id=metric["site"],
                    device_id=device,
                )
            )
            await logdb.commit()

    asyncio.run(_go())


def _alerts(metric) -> list[AnalyticsAlert]:
    async def _go():
        async with CelerySessionLocal() as db:
            rows = await db.execute(
                select(AnalyticsAlert).where(AnalyticsAlert.metric_name == metric["name"])
            )
            return list(rows.scalars().all())

    return asyncio.run(_go())


def test_a_device_over_its_threshold_is_alerted_when_another_reported_later(metric):
    hot, cool = uuid4(), uuid4()
    _reading(metric, hot, 97.0, timedelta(minutes=10))
    _reading(metric, cool, 12.0, timedelta(minutes=1))  # the fleet-wide newest reading

    analytics_tasks.check_metric_thresholds.run()

    alerts = _alerts(metric)
    assert [(a.device_id, a.organization_id, a.site_id) for a in alerts] == [
        (hot, metric["org"], metric["site"])
    ]
    assert alerts[0].metric_value["value"] == 97.0


def test_a_series_is_checked_on_its_own_newest_reading(metric):
    recovered = uuid4()
    _reading(metric, recovered, 98.0, timedelta(minutes=20))
    _reading(metric, recovered, 40.0, timedelta(minutes=5))

    analytics_tasks.check_metric_thresholds.run()

    assert _alerts(metric) == []


def test_a_breaching_series_opens_one_alert_not_one_per_run(metric):
    hot = uuid4()
    _reading(metric, hot, 95.0, timedelta(minutes=3))

    for _ in range(3):
        analytics_tasks.check_metric_thresholds.run()

    assert len(_alerts(metric)) == 1


def _acknowledge(metric) -> None:
    async def _go() -> None:
        async with CelerySessionLocal() as db:
            await db.execute(
                update(AnalyticsAlert)
                .where(AnalyticsAlert.metric_name == metric["name"])
                .values(status="acknowledged", acknowledged_at=datetime.now(UTC))
            )
            await db.commit()

    asyncio.run(_go())


def test_an_acknowledged_alert_is_over_once_its_series_recovered(metric):
    """E137: it kept its series from opening another alert for three days after the
    acknowledgement, also when the metric had recovered and breached again."""
    hot = uuid4()
    _reading(metric, hot, 95.0, timedelta(minutes=40))
    analytics_tasks.check_metric_thresholds.run()
    _acknowledge(metric)
    _reading(metric, hot, 30.0, timedelta(minutes=10))
    analytics_tasks.check_metric_thresholds.run()
    (over,) = _alerts(metric)
    assert over.status == "resolved" and over.resolved_at is not None

    _reading(metric, hot, 97.0, timedelta(seconds=1))
    analytics_tasks.check_metric_thresholds.run()

    assert sorted(a.status for a in _alerts(metric)) == ["active", "resolved"]


def test_an_acknowledged_alert_outlasts_a_short_dip(metric):
    """A value going to and fro over its threshold keeps its one alert."""
    hot = uuid4()
    _reading(metric, hot, 95.0, timedelta(minutes=12))
    analytics_tasks.check_metric_thresholds.run()
    _acknowledge(metric)
    _reading(metric, hot, 30.0, timedelta(minutes=2))

    analytics_tasks.check_metric_thresholds.run()

    assert [a.status for a in _alerts(metric)] == ["acknowledged"]


def test_a_series_that_went_silent_has_not_recovered(metric):
    hot = uuid4()
    _reading(metric, hot, 95.0, timedelta(minutes=40))
    analytics_tasks.check_metric_thresholds.run()
    _acknowledge(metric)

    analytics_tasks.check_metric_thresholds.run()

    assert [a.status for a in _alerts(metric)] == ["acknowledged"]


def test_a_series_with_no_recent_reading_is_not_checked(metric):
    silent = uuid4()
    _reading(metric, silent, 99.0, analytics_tasks.THRESHOLD_SERIES_WINDOW + timedelta(minutes=5))

    analytics_tasks.check_metric_thresholds.run()

    assert _alerts(metric) == []


def _recorded(metric, device, value, ago, labels):
    """A reading as the product writes it (``record_metric`` hashes the labels)."""

    async def _go() -> None:
        async with get_logdb_celery_factory()() as logdb:
            await PersistentAnalyticsService.record_metric(
                logdb,
                metric["name"],
                value,
                labels=labels,
                timestamp=datetime.now(UTC) - ago,
                organization_id=metric["org"],
                site_id=metric["site"],
                device_id=device,
            )
            await logdb.commit()

    asyncio.run(_go())


def test_two_labelled_series_of_one_device_are_checked_apart(metric):
    device = uuid4()
    _recorded(metric, device, 96.0, timedelta(minutes=8), {"interface": "eth0"})
    _recorded(metric, device, 10.0, timedelta(minutes=1), {"interface": "eth1"})

    analytics_tasks.check_metric_thresholds.run()

    alerts = _alerts(metric)
    assert [a.metric_value["value"] for a in alerts] == [96.0]


def test_a_reading_stamped_in_the_future_does_not_hide_a_current_one(metric):
    """of gate 07: a skewed clock's reading a day ahead won every check."""
    hot = uuid4()
    _reading(metric, hot, 15.0, -timedelta(days=1))
    _reading(metric, hot, 98.0, timedelta(minutes=2))

    analytics_tasks.check_metric_thresholds.run()

    assert [a.device_id for a in _alerts(metric)] == [hot]


def test_a_non_finite_reading_is_no_reading_and_spoils_no_other_alert(metric):
    """of gate 07: infinity breached ``>`` and could not be stored in the alert,
    and the failed write lost every other alert of the run."""
    first = UUID("00000000-0000-4000-8000-000000000001")  # checked first
    hot = UUID("00000000-0000-4000-8000-000000000002")
    _reading(metric, first, 40.0, timedelta(minutes=9))
    _reading(metric, first, float("inf"), timedelta(minutes=1))
    _reading(metric, hot, 99.0, timedelta(minutes=1))

    analytics_tasks.check_metric_thresholds.run()

    assert [a.device_id for a in _alerts(metric)] == [hot]


def test_an_alert_opened_before_the_change_hides_no_other_series(metric):
    """of gate 07: an alert from before names no series; matched to every
    series of its device, it hid another interface's breach while it stayed open."""
    hot = uuid4()
    _recorded(metric, hot, 95.0, timedelta(minutes=3), {"interface": "eth1"})

    async def _legacy() -> None:
        async with CelerySessionLocal() as db:
            await PersistentAnalyticsService.create_alert(
                db,
                {
                    "severity": "critical",
                    "alert_type": "threshold",
                    "title": "CPU threshold exceeded",
                    "metric_name": metric["name"],
                    "metric_value": {"value": 95.0, "threshold": 90},
                    "organization_id": metric["org"],
                    "site_id": metric["site"],
                    "device_id": hot,
                },
            )
            await db.commit()

    asyncio.run(_legacy())
    analytics_tasks.check_metric_thresholds.run()

    assert sorted("series" in a.metric_value for a in _alerts(metric)) == [False, True]


def test_two_breaching_series_of_one_device_get_one_alert_each(metric):
    device = uuid4()
    _recorded(metric, device, 96.0, timedelta(minutes=4), {"interface": "eth0"})
    _recorded(metric, device, 97.0, timedelta(minutes=2), {"interface": "eth1"})

    analytics_tasks.check_metric_thresholds.run()
    analytics_tasks.check_metric_thresholds.run()

    alerts = _alerts(metric)
    assert len(alerts) == 2
    assert len({a.metric_value["series"] for a in alerts}) == 2


def test_an_alert_that_cannot_be_written_loses_only_itself(metric, monkeypatch):
    """of gate 07: a write the database refuses must leave the run's other
    alerts standing."""
    first = UUID("00000000-0000-4000-8000-000000000003")  # checked first
    hot = UUID("00000000-0000-4000-8000-000000000004")
    _reading(metric, first, 95.0, timedelta(minutes=2))
    _reading(metric, hot, 96.0, timedelta(minutes=2))
    real = PersistentAnalyticsService.create_alert

    async def _refused_once(session, data, created_by=None):
        if data.get("device_id") == first:
            # Not JSON: PostgreSQL refuses the row when it is flushed.
            data = {**data, "metric_value": {**data["metric_value"], "value": float("inf")}}
        return await real(session, data, created_by)

    monkeypatch.setattr(PersistentAnalyticsService, "create_alert", staticmethod(_refused_once))
    analytics_tasks.check_metric_thresholds.run()

    assert [a.device_id for a in _alerts(metric)] == [hot]


def test_two_runs_at_once_open_one_alert(metric, monkeypatch):
    """of gate 07: two runs (a redelivered task) both found no open alert and
    both opened one. Each run here waits after its check for the other's, which only
    runs that are not serialised both reach."""
    hot = uuid4()
    _reading(metric, hot, 95.0, timedelta(minutes=3))
    checked = threading.Barrier(2)
    real = analytics_tasks._open_threshold_series

    async def _check_then_wait(session, metric_name):
        found = await real(session, metric_name)
        if metric_name == metric["name"]:
            try:
                checked.wait(timeout=3)
            except threading.BrokenBarrierError:
                pass
        return found

    monkeypatch.setattr(analytics_tasks, "_open_threshold_series", _check_then_wait)
    with ThreadPoolExecutor(2) as pool:
        for run in [pool.submit(analytics_tasks.check_metric_thresholds.run) for _ in range(2)]:
            run.result(timeout=60)

    assert len(_alerts(metric)) == 1


def test_a_reading_no_organization_owns_makes_no_alert(metric, caplog):
    """Gate 07 follow-up 6: a breaching reading recorded without an organization opened
    an alert every reader filters out, open for good. It is logged instead; an owned
    series of the same metric is still alerted."""
    stray, owned = uuid4(), uuid4()

    async def _go() -> None:
        async with get_logdb_celery_factory()() as logdb:
            logdb.add(
                MetricDataPoint(
                    time=datetime.now(UTC) - timedelta(minutes=3),
                    metric_name=metric["name"],
                    labels_hash=stray.hex[:16],
                    value=99.0,
                    labels={"device_id": str(stray)},
                    organization_id=None,
                    site_id=None,
                    device_id=stray,
                )
            )
            await logdb.commit()

    asyncio.run(_go())
    _reading(metric, owned, 95.0, timedelta(minutes=2))

    with caplog.at_level("WARNING", logger=analytics_tasks.logger.name):
        analytics_tasks.check_metric_thresholds.run()

    assert [a.device_id for a in _alerts(metric)] == [owned]
    assert "1 breaching series name no organization" in caplog.text


def test_a_storm_is_alerted_a_bounded_number_at_a_time(metric, monkeypatch, caplog):
    """Gate 07 follow-up 7: every breaching series cost a query and an alert in one run
    and one transaction, so a storm across a large fleet outlasted the run's time limit
    and kept nothing. A run now opens at most the cap per metric and logs the rest; the
    next runs take them, and no series is alerted twice."""
    devices = [UUID(f"00000000-0000-4000-8000-00000000010{n}") for n in range(3)]
    for device in devices:
        _reading(metric, device, 97.0, timedelta(minutes=2))
    monkeypatch.setattr(analytics_tasks, "_THRESHOLD_ALERTS_PER_RUN", 2, raising=False)

    with caplog.at_level("WARNING", logger=analytics_tasks.logger.name):
        analytics_tasks.check_metric_thresholds.run()
    assert sorted(a.device_id for a in _alerts(metric)) == devices[:2]
    assert "3 series newly over the threshold; 2 alerted now" in caplog.text

    analytics_tasks.check_metric_thresholds.run()
    analytics_tasks.check_metric_thresholds.run()
    assert sorted(a.device_id for a in _alerts(metric)) == devices


class _Stopped(BaseException):
    """A run stopped from outside (its hard time limit)."""


def test_a_run_stopped_midway_keeps_the_alerts_of_the_metrics_it_finished(
    metric, monkeypatch
):
    """Gate 07 follow-up 7: the alerts of every metric committed together at the end, so
    a run stopped by its time limit kept none. Each metric now commits on its own."""
    other = {"name": "test.mem." + uuid4().hex, "org": metric["org"], "site": metric["site"]}
    hot = uuid4()

    async def _define() -> None:
        async with CelerySessionLocal() as db:
            db.add(
                MetricDefinitionRecord(
                    name=other["name"],
                    display_name="Memory",
                    critical_threshold={"operator": ">", "value": 90},
                )
            )
            await db.commit()

    async def _drop() -> None:
        async with get_logdb_celery_factory()() as logdb:
            await logdb.execute(
                delete(MetricDataPoint).where(MetricDataPoint.metric_name == other["name"])
            )
            await logdb.commit()
        async with CelerySessionLocal() as db:
            await db.execute(
                delete(AnalyticsAlert).where(AnalyticsAlert.metric_name == other["name"])
            )
            await db.execute(
                delete(MetricDefinitionRecord).where(MetricDefinitionRecord.name == other["name"])
            )
            await db.commit()

    asyncio.run(_define())
    try:
        _reading(metric, hot, 95.0, timedelta(minutes=2))
        _reading(other, hot, 96.0, timedelta(minutes=2))
        mine = {metric["name"], other["name"]}
        seen: list[str] = []
        real = PersistentAnalyticsService.latest_metric_per_series

        async def _stop_at_the_second(logdb, metric_name, since, until, **kw):
            if metric_name in mine:
                if seen:
                    raise _Stopped()
                seen.append(metric_name)
            return await real(logdb, metric_name, since, until, **kw)

        monkeypatch.setattr(
            PersistentAnalyticsService,
            "latest_metric_per_series",
            staticmethod(_stop_at_the_second),
        )
        with pytest.raises(_Stopped):
            analytics_tasks.check_metric_thresholds.run()

        [finished] = seen
        done = metric if finished == metric["name"] else other
        assert [a.device_id for a in _alerts(done)] == [hot]
    finally:
        asyncio.run(_drop())
