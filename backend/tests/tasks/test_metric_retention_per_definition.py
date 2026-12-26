"""A metric keeps its points as long as its definition says (baseline review B30).

A definition could ask for up to 8,760 hours, but the nightly purge took no retention
from it and deleted every metric point past 7 days, and the LogDB's own policy dropped
chunks at 90 days: a 30-day trend lost everything before day eight, and a shorter
retention was never applied.
"""

from __future__ import annotations

import ast
import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import delete, select, text

from app.db.base import LogBase
from app.db.session import CelerySessionLocal, get_logdb_celery_factory
from app.models.analytics import MetricDataPoint, MetricDefinitionRecord
from app.schemas.analytics import (
    METRIC_RETENTION_MAX_HOURS,
    MetricDefinitionCreate,
    MetricDefinitionUpdate,
)
from app.services.analytics import PersistentAnalyticsService
from app.tasks import analytics as analytics_tasks

BACKEND = Path(__file__).resolve().parents[2]


class _Recorder:
    """Keeps the deletes; the question for the oldest reading gets ``oldest``."""

    def __init__(self, oldest: datetime | None = datetime(2026, 1, 1, tzinfo=UTC)) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.oldest = oldest

    async def execute(self, statement: Any, params: dict[str, Any]) -> Any:
        if str(statement).startswith("DELETE"):
            self.calls.append((str(statement), params))
        oldest = self.oldest

        class _Result:
            rowcount = 1

            def scalar(self) -> datetime | None:
                return oldest

        return _Result()


async def test_each_defined_metric_is_purged_at_its_own_retention() -> None:
    session = _Recorder()
    began = datetime.now(UTC)

    deleted = await PersistentAnalyticsService.purge_old_metrics(
        session,  # type: ignore[arg-type]
        retention_hours=168,
        kept_for={"trend.30d": 720, "noisy.1d": 24, "kept.long": 8760, "also.1d": 24},
    )

    assert deleted == 4
    (default_sql, default), *own = session.calls
    assert "<> ALL(:names)" in default_sql
    assert default["names"] == ["also.1d", "kept.long", "noisy.1d", "trend.30d"]
    assert abs(began - timedelta(hours=168) - default["cutoff"]) < timedelta(minutes=1)
    assert [
        (params["names"], round((began - params["cutoff"]) / timedelta(hours=1)))
        for _, params in own
    ] == [
        (["also.1d", "noisy.1d"], 24),
        (["trend.30d"], 720),
        (["kept.long"], METRIC_RETENTION_MAX_HOURS),
    ]
    assert all("= ANY(:names)" in sql for sql, _ in own)


async def test_no_definitions_purges_every_metric_at_the_default() -> None:
    session = _Recorder()

    await PersistentAnalyticsService.purge_old_metrics(session, retention_hours=168)  # type: ignore[arg-type]

    assert len(session.calls) == 1
    assert session.calls[0][1]["names"] == []


async def test_a_purge_starts_at_the_oldest_reading_it_takes() -> None:
    """TimescaleDB unpacks every reading in the range of a delete, kept ones too (E1412)."""
    session: Any = _Recorder()
    await PersistentAnalyticsService.purge_old_metrics(session, kept_for={"trend.30d": 720})
    assert len(session.calls) == 2
    for sql, params in session.calls:
        assert "time >= :oldest AND time < :cutoff" in sql
        assert params["oldest"] == session.oldest

    nothing_old: Any = _Recorder(oldest=None)
    assert await PersistentAnalyticsService.purge_old_metrics(nothing_old) == 0
    assert nothing_old.calls == []


def test_a_definition_asks_for_at_most_the_logdb_retention() -> None:
    base = {"name": "m", "display_name": "M"}
    assert MetricDefinitionCreate(**base, retention_hours=METRIC_RETENTION_MAX_HOURS)
    with pytest.raises(ValidationError):
        MetricDefinitionCreate(**base, retention_hours=METRIC_RETENTION_MAX_HOURS + 1)
    with pytest.raises(ValidationError):
        MetricDefinitionUpdate(retention_hours=8760)


def test_the_cap_is_the_logdb_policy_for_metric_data() -> None:
    """The LogDB drops metric_data chunks past its retention policy; a definition
    cannot keep points longer than that."""
    tree = ast.parse((BACKEND / "scripts" / "migrate_logdb.py").read_text(encoding="utf-8"))
    policies = [
        node.elts[2].value
        for node in ast.walk(tree)
        if isinstance(node, ast.Tuple)
        and len(node.elts) == 3
        and all(isinstance(e, ast.Constant) for e in node.elts)
        and node.elts[0].value == "analytics"
        and node.elts[1].value == "metric_data"
        and str(node.elts[2].value).endswith(" days")
    ]
    assert f"{METRIC_RETENTION_MAX_HOURS // 24} days" in policies


async def _ensure_metric_table() -> None:
    factory = get_logdb_celery_factory()
    async with factory() as logdb:
        await logdb.execute(text("CREATE SCHEMA IF NOT EXISTS analytics"))
        await logdb.commit()
        conn = await logdb.connection()
        await conn.run_sync(
            lambda sync: LogBase.metadata.create_all(sync, tables=[MetricDataPoint.__table__])
        )
        await logdb.commit()


def test_at_day_eight_a_one_day_and_a_thirty_day_series_keep_what_they_asked_for() -> None:
    tag = uuid4().hex[:8]
    short, trend, plain = f"b30.short.{tag}", f"b30.trend.{tag}", f"b30.plain.{tag}"
    names = [short, trend, plain]
    now = datetime.now(UTC)
    ages = {
        "2h": timedelta(hours=2),
        "2d": timedelta(days=2),
        "8d": timedelta(days=8),
        "40d": timedelta(days=40),
    }

    async def _create() -> None:
        await _ensure_metric_table()
        async with CelerySessionLocal() as db:
            db.add(MetricDefinitionRecord(name=short, display_name="Short", retention_hours=24))
            db.add(MetricDefinitionRecord(name=trend, display_name="Trend", retention_hours=720))
            await db.commit()
        async with get_logdb_celery_factory()() as logdb:
            for name in names:
                for label, age in ages.items():
                    logdb.add(
                        MetricDataPoint(
                            time=now - age, metric_name=name, labels_hash=label, value=1.0
                        )
                    )
            await logdb.commit()

    async def _left() -> dict[str, set[str]]:
        async with get_logdb_celery_factory()() as logdb:
            rows = await logdb.execute(
                select(MetricDataPoint.metric_name, MetricDataPoint.labels_hash).where(
                    MetricDataPoint.metric_name.in_(names)
                )
            )
            left: dict[str, set[str]] = {name: set() for name in names}
            for name, label in rows.all():
                left[name].add(label)
            return left

    async def _drop() -> None:
        async with get_logdb_celery_factory()() as logdb:
            await logdb.execute(
                delete(MetricDataPoint).where(MetricDataPoint.metric_name.in_(names))
            )
            await logdb.commit()
        async with CelerySessionLocal() as db:
            await db.execute(
                delete(MetricDefinitionRecord).where(MetricDefinitionRecord.name.in_(names))
            )
            await db.commit()

    asyncio.run(_create())
    try:
        result = analytics_tasks.purge_old_metrics.run()
        left = asyncio.run(_left())
    finally:
        asyncio.run(_drop())

    assert result["defined_metrics"] >= 2
    assert left[short] == {"2h"}
    assert left[trend] == {"2h", "2d", "8d"}
    assert left[plain] == {"2h", "2d"}
