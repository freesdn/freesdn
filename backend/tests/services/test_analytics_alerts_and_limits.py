# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An acknowledged threshold alert does not silence its series for good (E137), and a
metric query over its limit keeps the newest points (E139).

Real PostgreSQL.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import delete, event, text
from sqlalchemy.exc import DBAPIError

from app.api.v1.endpoints import analytics as analytics_api
from app.db.session import get_logdb_celery_factory
from app.models.alert_rules import Alert, AlertRule
from app.models.analytics import AlertStatus, AnalyticsAlert, MetricDataPoint
from app.models.core import Organization, Site
from app.schemas.analytics import MetricQueryRequest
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
        for name in ("avg", "p50", "p90", "p95", "p99", "max", "last"):
            [row] = await PersistentAnalyticsService.query_metrics(
                logdb, readings, granularity="1h", aggregation=name
            )
            asked[name] = round(row["value"]["value"], 2)
        await logdb.rollback()

    assert asked == {
        "avg": 4.5,
        "p50": 4.5,
        "p90": 8.1,
        "p95": 8.55,
        "p99": 8.91,
        "max": 9.0,
        # E1407: the newest of each step; it answered all ten readings.
        "last": 9.0,
    }


async def test_the_totals_of_a_window_are_of_its_readings(readings):
    """E1407: they were taken of the chart's points, so a chart of one step said one reading,
    and the average was one of averages."""
    async with get_logdb_celery_factory()() as logdb:
        totals = PersistentAnalyticsService.metric_window_totals
        assert await totals(logdb, readings) == {
            "min": 0.0,
            "max": 9.0,
            "avg": 4.5,
            "count": 10,
            "sum": 45.0,
            "last": 9.0,
        }
        assert await totals(logdb, readings, filters={"site_id_in": []}) is None


async def test_the_last_reading_is_of_the_same_window_and_site(readings):
    """E1566: it is looked up by itself, so it needs every condition the totals have. And no
    query gathers all readings for it."""
    here, there, org = uuid4(), uuid4(), uuid4()
    now = datetime.now(UTC)
    asked: list[str] = []
    async with get_logdb_celery_factory()() as logdb:
        for n, (site, minutes, value) in enumerate(
            [(here, 30, 1.0), (here, 20, 2.0), (there, 10, 3.0), (here, 5, 4.0)]
        ):
            logdb.add(
                MetricDataPoint(
                    time=now - timedelta(minutes=minutes),
                    metric_name=readings,
                    labels_hash=f"last{n}",
                    value=value,
                    organization_id=org,
                    site_id=site,
                )
            )
        await logdb.flush()
        connection = (await logdb.connection()).sync_connection
        event.listen(connection, "before_cursor_execute", lambda *call: asked.append(call[2]))
        window = {"start_time": now - timedelta(hours=1), "end_time": now - timedelta(minutes=7)}
        filters = {"organization_id": str(org)}
        totals = PersistentAnalyticsService.metric_window_totals
        everywhere = await totals(logdb, readings, **window, filters=filters)
        only_here = await totals(
            logdb, readings, **window, filters=filters | {"site_id_in": [str(here)]}
        )
        await logdb.rollback()

    assert everywhere is not None and only_here is not None
    assert (everywhere["count"], everywhere["last"]) == (3, 3.0)
    assert (only_here["count"], only_here["last"]) == (2, 2.0)
    assert len(asked) == 2 and not any("ARRAY_AGG" in query.upper() for query in asked)


async def test_a_chart_that_takes_too_long_is_ended_and_says_so(
    db_session, readings, monkeypatch: pytest.MonkeyPatch
):
    """E1566: the database went on with it after the web server had given up."""
    monkeypatch.setattr(analytics_api, "_QUERY_TIMEOUT", "300ms", raising=False)
    user = SimpleNamespace(organization_id=uuid4(), is_superuser=False)
    monkeypatch.setattr(analytics_api, "site_ids_for_request", lambda _user: None)
    asked = MetricQueryRequest(metric_name=readings, granularity="raw")
    async with get_logdb_celery_factory()() as holder, get_logdb_celery_factory()() as logdb:
        await holder.execute(text("LOCK TABLE analytics.metric_data IN ACCESS EXCLUSIVE MODE"))
        with pytest.raises(HTTPException) as ended:
            async with asyncio.timeout(10):
                await analytics_api.query_metrics(asked, db_session, logdb, user)
        await holder.rollback()

        assert ended.value.status_code == 422
        assert "choose a shorter one" in ended.value.detail
        # The connection is good for the next chart.
        answer = await analytics_api.query_metrics(asked, db_session, logdb, user)
        assert answer.data_points == [] and answer.aggregations is None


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


async def _rule_alerts(db_session, *alerts: dict[str, Any]) -> tuple[Any, Any, Any]:
    """An organization with two sites, a rule, and its alerts."""
    org = Organization(name="Rule alerts", slug="ra-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    here, there = (
        Site(name=name, slug=f"{name}-" + uuid4().hex, organization_id=org.id)
        for name in ("here", "there")
    )
    rule = AlertRule(
        organization_id=org.id,
        name="Devices offline",
        rule_type="device_offline",
        severity="warning",
        conditions={},
    )
    db_session.add_all([here, there, rule])
    await db_session.flush()
    now = datetime.now(UTC)
    for given in alerts:
        at = {"here": here.id, "there": there.id, None: None}[given.get("site")]
        db_session.add(
            Alert(
                organization_id=org.id,
                rule_id=rule.id,
                site_id=at,
                severity=given.get("severity", "warning"),
                title=given["title"],
                message="offline",
                details={},
                status=given.get("status", "firing"),
                suppressed=given.get("suppressed", False),
                fired_at=now - timedelta(hours=given.get("ago", 1)),
                fingerprint=uuid4().hex,
            )
        )
    await db_session.flush()
    return org, here, there


async def test_the_summary_knows_the_alerts_of_rules(db_session):
    """E1402: "Recent activity" and the counts read the metric alerts only."""
    org, _here, _there = await _rule_alerts(
        db_session,
        {"title": "core switch is offline", "severity": "critical", "ago": 9, "site": "here"},
        *({"title": f"ap {n} is offline", "ago": n, "site": "here"} for n in range(1, 6)),
        {"title": "back again", "status": "resolved", "ago": 0},
        {"title": "told to be quiet", "suppressed": True, "ago": 0},
    )
    metric = _alert("cpu", AlertStatus.ACTIVE, triggered=2.5)
    metric.organization_id, metric.severity = org.id, "warning"
    db_session.add(metric)
    await db_session.flush()

    summary = await PersistentAnalyticsService.get_dashboard_summary(
        db_session, organization_id=org.id
    )

    assert (summary["active_alerts"], summary["critical_alerts"]) == (7, 1)
    assert [a["title"] for a in summary["recent_alerts"]] == [
        "ap 1 is offline",
        "ap 2 is offline",
        "CPU above 90",
        "ap 3 is offline",
        "ap 4 is offline",
    ]
    assert summary["top_issues"][0]["title"] == "core switch is offline"
    assert len(summary["top_issues"]) == 5


async def test_a_figure_that_was_not_read_is_no_zero(db_session, monkeypatch):
    """E1460: a refused query was passed over, and with it every later one of the same
    transaction: no alerts, no clients, no traffic, as if they had been counted."""
    org, _here, _there = await _rule_alerts(db_session, {"title": "ours", "site": "here"})
    execute = db_session.execute

    async def _refused(statement: Any, *args: Any, **kwargs: Any) -> Any:
        if "FROM events.alerts" in str(statement):
            statement = text("SELECT 1/0")
        return await execute(statement, *args, **kwargs)

    monkeypatch.setattr(db_session, "execute", _refused)
    with pytest.raises(DBAPIError):
        await PersistentAnalyticsService.get_dashboard_summary(db_session, organization_id=org.id)


async def test_a_person_limited_to_a_site_gets_its_alerts_only(db_session):
    org, here, there = await _rule_alerts(
        db_session,
        {"title": "ours", "site": "here"},
        {"title": "theirs", "site": "there"},
        {"title": "of no site", "site": None},
    )

    async def _titles(**scope: Any) -> list[str]:
        summary = await PersistentAnalyticsService.get_dashboard_summary(
            db_session, organization_id=org.id, **scope
        )
        assert summary["active_alerts"] == len(summary["recent_alerts"])
        return sorted(a["title"] for a in summary["recent_alerts"])

    assert await _titles() == ["of no site", "ours", "theirs"]
    assert await _titles(accessible_site_ids={here.id}) == ["ours"]
    assert await _titles(site_id=there.id) == ["theirs"]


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
