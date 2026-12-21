# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A plugin's bucketed series covers the window it asked for (baseline review B40).

``series`` ordered its buckets oldest first and kept 5,000 of them: a week at one
minute is 10,080 buckets, so the series ended days before now and nothing said
so. The bucket is widened to fit the window, the newest buckets are the ones kept
under the cap, and each point names the width it used.
"""

from __future__ import annotations

import asyncio
import math
import random
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from sqlalchemy import delete, text
from sqlalchemy.dialects import postgresql

from app.plugins.sdk import MetricsSDK

ORG = UUID("11111111-1111-1111-1111-111111111111")
SITE = UUID("aaaaaaaa-0000-0000-0000-000000000001")


class _Rows:
    def __init__(self, rows):
        self._rows = rows

    def all(self):
        return self._rows


class _LogDB:
    def __init__(self, rows=()):
        self.rows = list(rows)
        self.statements = []

    async def execute(self, statement):
        self.statements.append(statement)
        return _Rows(self.rows)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


def _sdk(monkeypatch, factory) -> MetricsSDK:
    sdk = MetricsSDK("probe", ["metrics.read"], ORG, None)  # type: ignore[arg-type]

    async def _sites():
        return [SITE]

    monkeypatch.setattr(sdk, "_visible_site_ids", _sites)
    monkeypatch.setattr(type(sdk), "_logdb_factory", staticmethod(lambda: factory))
    return sdk


@pytest.mark.parametrize("hours", [0, 0.5, 1, 24, 83.3, 168, 720, 2160])
@pytest.mark.parametrize("asked", [1, 5, 60, 1440, 5000])
def test_the_bucket_is_widened_only_as_far_as_the_window_needs(hours, asked):
    from app.plugins.sdk import series_bucket_minutes

    cap = MetricsSDK.MAX_POINTS
    width = series_bucket_minutes(hours, asked, cap)
    window = hours * 60
    assert math.floor(window / width) + 1 <= cap
    clamped = max(1, min(asked, 1440))
    assert width >= clamped
    if width > clamped:
        assert math.floor(window / (width - 1)) + 1 > cap, "widened more than needed"


async def test_a_week_at_one_minute_keeps_its_newest_buckets_and_names_the_width(monkeypatch):
    now = datetime.now(UTC)
    # The database answers newest first under the cap.
    newest_first = [
        SimpleNamespace(bucket=now - timedelta(minutes=3 * i), value=float(i), samples=3)
        for i in range(4)
    ]
    logdb = _LogDB(newest_first)
    sdk = _sdk(monkeypatch, lambda: logdb)

    points = await sdk.series("device.status", hours=168, bucket_minutes=1)

    compiled = logdb.statements[0].compile(dialect=postgresql.dialect())
    assert "ORDER BY bucket DESC" in str(compiled), "the oldest buckets are the ones kept"
    assert timedelta(minutes=3) in compiled.params.values(), "a week at one minute was not widened"
    assert [p["time"] for p in points] == [r.bucket.isoformat() for r in reversed(newest_first)]
    assert {p.get("bucket_minutes") for p in points} == {3}


async def test_a_width_that_fits_is_kept(monkeypatch):
    logdb = _LogDB()
    sdk = _sdk(monkeypatch, lambda: logdb)

    await sdk.series("device.status", hours=24, bucket_minutes=5)

    params = logdb.statements[0].compile(dialect=postgresql.dialect()).params
    assert timedelta(minutes=5) in params.values()


async def _ensure_metric_table(factory) -> None:
    from app.db.base import LogBase
    from app.models.analytics import MetricDataPoint

    async with factory() as logdb:
        await logdb.execute(text("CREATE SCHEMA IF NOT EXISTS analytics"))
        await logdb.commit()
        conn = await logdb.connection()
        await conn.run_sync(
            lambda sync: LogBase.metadata.create_all(sync, tables=[MetricDataPoint.__table__])
        )
        await logdb.commit()


def test_a_week_of_minute_points_reaches_now_on_the_logdb(monkeypatch):
    """The platform side of the fixture: a week of one-minute points, inserted out of
    order, comes back whole up to now (it ended 3.5 days early)."""
    from app.db.session import get_logdb_celery_factory
    from app.models.analytics import MetricDataPoint

    factory = get_logdb_celery_factory()
    name = f"b40.week.{uuid4().hex[:8]}"
    now = datetime.now(UTC)
    times = [now - timedelta(minutes=2 + i) for i in range(7 * 24 * 60 - 2)]
    random.Random(40).shuffle(times)

    async def _seed() -> None:
        await _ensure_metric_table(factory)
        async with factory() as logdb:
            logdb.add_all(
                MetricDataPoint(time=t, metric_name=name, labels_hash="", value=1.0, site_id=SITE)
                for t in times
            )
            await logdb.commit()

    async def _drop() -> None:
        async with factory() as logdb:
            await logdb.execute(delete(MetricDataPoint).where(MetricDataPoint.metric_name == name))
            await logdb.commit()

    asyncio.run(_seed())
    try:
        sdk = _sdk(monkeypatch, factory)
        points = asyncio.run(sdk.series(name, hours=168, bucket_minutes=1))
    finally:
        asyncio.run(_drop())

    assert len(points) <= MetricsSDK.MAX_POINTS
    assert sum(p["samples"] for p in points) == len(times), "points were left out"
    width = points[-1]["bucket_minutes"]
    last_start = datetime.fromisoformat(points[-1]["time"])
    assert last_start + timedelta(minutes=width) > max(times), "the series ends before now"
    assert [p["time"] for p in points] == sorted(p["time"] for p in points)
