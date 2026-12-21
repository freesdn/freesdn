# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Two label sets are never one metric series (gate 07 follow-up 8).

A series is named and hashed by its labels joined as ``k=v,k=v``. Joined plainly, a
value holding a comma or equals sign read as more labels: ``{"a": "1,b=2"}`` and
``{"a": "1", "b": "2"}`` shared one ``labels_hash``, so their readings were one series
(the threshold check saw one of them) and a batch writing both at one time collided
on the series key. A key or value with a separator is escaped now; a label set without
one keeps the hash it always had, so the series already stored carry on.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import delete, select, text

from app.db.base import LogBase
from app.db.session import get_logdb_celery_factory
from app.models.analytics import MetricDataPoint
from app.services.analytics import (
    MetricsCollector,
    PersistentAnalyticsService,
    labels_hash,
    labels_text,
)

#: Label sets that joined alike before.
_ALIKE = [
    ({"a": "1,b=2"}, {"a": "1", "b": "2"}),
    ({"a=b": "c"}, {"a": "b=c"}),
    ({"a": "x\\", "b": "y"}, {"a": "x\\,b=y"}),
    ({"a": "1", "b": "2,c=3"}, {"a": "1", "b": "2", "c": "3"}),
]


@pytest.mark.parametrize(("one", "other"), _ALIKE)
def test_label_sets_that_joined_alike_are_two_series(
    one: dict[str, str], other: dict[str, str]
) -> None:
    assert labels_text(one) != labels_text(other)
    assert labels_hash(one) != labels_hash(other)


@pytest.mark.parametrize(
    "labels",
    [
        {},
        {"device_id": "0d5c2f7e-6b1a-4c3e-9f2d-1a2b3c4d5e6f", "site_id": "s1"},
        {"interface": "eth0.20", "direction": "rx", "host": "10.0.0.1:443"},
    ],
)
def test_a_label_set_without_separators_keeps_its_stored_hash(labels: dict[str, str]) -> None:
    before = ",".join(f"{k}={v}" for k, v in sorted(labels.items()))
    assert labels_text(labels) == before
    assert labels_hash(labels) == hashlib.md5(before.encode()).hexdigest()[:16]


def test_the_in_memory_series_are_two_as_well() -> None:
    collector = MetricsCollector()
    one, other = _ALIKE[0]
    assert collector._series_key("m", one) != collector._series_key("m", other)


async def test_a_batch_with_both_at_one_time_keeps_both() -> None:
    """Before, the second reading of the batch hit the first's series key: PostgreSQL
    refused the statement (one row changed twice) and neither was kept."""
    async with get_logdb_celery_factory()() as logdb:
        await logdb.execute(text("CREATE SCHEMA IF NOT EXISTS analytics"))
        await logdb.commit()
        conn = await logdb.connection()
        await conn.run_sync(
            lambda sync: LogBase.metadata.create_all(sync, tables=[MetricDataPoint.__table__])
        )
        await logdb.commit()
    name = f"test.labels_{uuid4().hex[:12]}"
    at = datetime.now(UTC).replace(microsecond=0)
    one, other = _ALIKE[0]
    try:
        async with get_logdb_celery_factory()() as logdb:
            written = await PersistentAnalyticsService.record_metrics_batch(
                logdb,
                [
                    {"metric_name": name, "value": 1.0, "labels": one, "timestamp": at},
                    {"metric_name": name, "value": 2.0, "labels": other, "timestamp": at},
                ],
                skip_recorded=True,
            )
            await logdb.commit()
        assert written == 2
        async with get_logdb_celery_factory()() as logdb:
            rows = (
                await logdb.execute(
                    select(MetricDataPoint.value, MetricDataPoint.labels).where(
                        MetricDataPoint.metric_name == name
                    )
                )
            ).all()
        assert sorted((row.value, tuple(sorted(row.labels.items()))) for row in rows) == [
            (1.0, (("a", "1,b=2"),)),
            (2.0, (("a", "1"), ("b", "2"))),
        ]
    finally:
        async with get_logdb_celery_factory()() as logdb:
            await logdb.execute(delete(MetricDataPoint).where(MetricDataPoint.metric_name == name))
            await logdb.commit()
