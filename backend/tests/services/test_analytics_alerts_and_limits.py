# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An acknowledged threshold alert does not silence its series for good (E137), and a
metric query over its limit keeps the newest points (E139).

Real PostgreSQL.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest_asyncio
from sqlalchemy import delete, text

from app.db.session import get_logdb_celery_factory
from app.models.analytics import AlertStatus, AnalyticsAlert, MetricDataPoint
from app.models.core import Organization
from app.services.analytics import PersistentAnalyticsService
from app.tasks.analytics import _open_threshold_series
from tests.tasks.test_metric_thresholds_per_series import _ensure_metric_table


def _alert(name: str, status: AlertStatus, *, triggered: float, acknowledged: float | None = None):
    now = datetime.now(UTC)
    return AnalyticsAlert(
        severity="critical",
        status=status.value,
        alert_type="threshold",
        title="CPU above 90",
        metric_name=name,
        metric_value={"series": "s1", "value": 95},
        triggered_at=now - timedelta(hours=triggered),
        acknowledged_at=(now - timedelta(hours=acknowledged)) if acknowledged else None,
    )


async def test_an_acknowledged_alert_gives_way_after_a_while(db_session):
    """E137: the check opens no alert for a series that has an open one, acknowledged
    included, and only an active one was ever closed."""
    name = "test.ack." + uuid4().hex
    old = _alert(name, AlertStatus.ACKNOWLEDGED, triggered=200, acknowledged=100)
    db_session.add(old)
    await db_session.flush()
    assert len(await _open_threshold_series(db_session, name)) == 1

    assert await PersistentAnalyticsService.resolve_stale_alerts(db_session, hours=72) >= 1

    await db_session.refresh(old)
    assert old.status == "resolved" and old.resolved_at is not None
    assert await _open_threshold_series(db_session, name) == set()


async def test_an_alert_acknowledged_lately_stays(db_session):
    """However long ago it fired: somebody has just taken it."""
    name = "test.ack." + uuid4().hex
    kept = _alert(name, AlertStatus.ACKNOWLEDGED, triggered=200, acknowledged=1)
    db_session.add(kept)
    await db_session.flush()

    await PersistentAnalyticsService.resolve_stale_alerts(db_session, hours=72)

    await db_session.refresh(kept)
    assert kept.status == "acknowledged"


@pytest_asyncio.fixture
async def readings():
    """Ten readings of one metric, a minute apart, the newest last (values 0 to 9)."""
    await _ensure_metric_table()
    name, org = "test.limit." + uuid4().hex, uuid4()
    now = datetime.now(UTC).replace(second=0, microsecond=0)
    async with get_logdb_celery_factory()() as logdb:
        for n in range(10):
            logdb.add(
                MetricDataPoint(
                    time=now - timedelta(minutes=10 - n),
                    metric_name=name,
                    labels_hash="s1",
                    value=float(n),
                    organization_id=org,
                )
            )
        await logdb.commit()
    yield name
    async with get_logdb_celery_factory()() as logdb:
        await logdb.execute(delete(MetricDataPoint).where(MetricDataPoint.metric_name == name))
        await logdb.commit()


async def test_a_query_over_its_limit_keeps_the_newest_points(readings):
    """E139: it kept the oldest, so a long chart ended hours ago and its "last" value was
    an old one."""
    async with get_logdb_celery_factory()() as logdb:
        rows: list[dict[str, Any]] = await PersistentAnalyticsService.query_metrics(
            logdb, readings, granularity="raw", limit=3
        )

    assert [row["value"]["value"] for row in rows] == [7.0, 8.0, 9.0]
    assert [row["timestamp"] for row in rows] == sorted(row["timestamp"] for row in rows)


async def test_a_percentile_is_not_the_average(readings):
    """E1162: the API offers p50 to p99 and answered each of them with the average."""
    asked = {}
    async with get_logdb_celery_factory()() as logdb:
        # TimescaleDB's, which the test database does not have; never committed. All ten
        # readings fall into one bucket.
        await logdb.execute(
            text(
                "CREATE FUNCTION time_bucket(interval, timestamptz) RETURNS timestamptz "
                "LANGUAGE sql AS $$ SELECT TIMESTAMPTZ '2000-01-01' $$"
            )
        )
        for name in ("avg", "p50", "p90", "p95", "p99", "max"):
            [row] = await PersistentAnalyticsService.query_metrics(
                logdb, readings, granularity="1h", aggregation=name
            )
            asked[name] = round(row["value"]["value"], 2)
        await logdb.rollback()

    assert asked == {"avg": 4.5, "p50": 4.5, "p90": 8.1, "p95": 8.55, "p99": 8.91, "max": 9.0}


async def test_a_critical_alert_is_the_first_of_the_top_issues(db_session):
    """E1163: ordered by the word, "warning" came first and "critical" last: five warnings
    were the five top issues, and the critical alert was not among them."""
    org = Organization(name="Top issues", slug="top-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    for n, severity in enumerate(["critical", *["warning"] * 6, "info"]):
        alert = _alert("cpu", AlertStatus.ACTIVE, triggered=10 - n)  # the critical one is oldest
        alert.severity, alert.title, alert.organization_id = severity, f"{severity} {n}", org.id
        db_session.add(alert)
    await db_session.flush()

    summary = await PersistentAnalyticsService.get_dashboard_summary(
        db_session, organization_id=org.id
    )

    first, second = [issue["severity"] for issue in summary["top_issues"]][:2]
    assert (first, second) == ("critical", "warning")


async def test_the_bucketed_query_asks_for_the_newest_too():
    """``time_bucket`` is TimescaleDB's, which the test database does not have: the
    statement as sent, and the order of what it returns."""
    now = datetime.now(UTC)
    asked: list[str] = []

    class _Row:
        def __init__(self, minutes_ago: int) -> None:
            self.bucket = now - timedelta(minutes=minutes_ago)
            self.agg_value = minutes_ago

    class _Session:
        async def execute(self, statement: Any, _params: Any) -> Any:
            asked.append(" ".join(str(statement).split()))

            class _Result:
                @staticmethod
                def fetchall() -> list[_Row]:
                    return [_Row(5), _Row(10)]  # newest first, as asked

            return _Result()

    session: Any = _Session()
    rows = await PersistentAnalyticsService.query_metrics(session, "cpu", granularity="5m")

    assert "ORDER BY bucket DESC LIMIT :limit" in asked[0]
    assert [row["value"]["value"] for row in rows] == [10, 5]
