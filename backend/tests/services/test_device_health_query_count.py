# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The device health list costs the same few statements for 1 device or 200 (B38).

GET /analytics/devices/health read its devices, then read each one again and asked
for its CPU, memory and uptime one query at a time: 1 + 4 statements a device, 801 at
the route's maximum of 200, on every dashboard refresh. The single-device route read
its device twice.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy.dialects import postgresql

from app.services.analytics import PersistentAnalyticsService


class _Result:
    def __init__(self, rows):
        self._rows = rows

    def scalars(self):
        return SimpleNamespace(all=lambda: list(self._rows))

    def scalar_one_or_none(self):
        return self._rows[0] if self._rows else None

    def all(self):
        return list(self._rows)

    def fetchone(self):
        return None


class _Session:
    """Counts the statements it is sent and answers each with ``rows``."""

    def __init__(self, rows):
        self.rows = rows
        self.statements: list = []

    async def execute(self, stmt, *_args, **_kwargs):
        self.statements.append(stmt)
        return _Result(self.rows)


def _row(dev, metric_name: str, at: datetime, value: float) -> SimpleNamespace:
    return SimpleNamespace(device_id=dev.id, metric_name=metric_name, time=at, value=value)


def _fleet(count: int):
    now = datetime.now(UTC)
    devices = [SimpleNamespace(id=uuid4(), name=f"dev-{n}", status="online") for n in range(count)]
    rows = []
    for n, dev in enumerate(devices):
        # Some devices report CPU and memory, some only CPU, some nothing at all.
        if n % 3 != 2:
            rows.append(_row(dev, "device.cpu_usage", now - timedelta(minutes=2), 95.0))
        if n % 3 == 0:
            rows.append(_row(dev, "device.memory_usage", now - timedelta(minutes=1), 40.0))
    return devices, rows


@pytest.mark.parametrize("count", [1, 50, 200])
async def test_the_health_list_reads_its_devices_and_their_readings_once(count):
    devices, rows = _fleet(count)
    session, logdb = _Session(devices), _Session(rows)

    out = await PersistentAnalyticsService.get_devices_health(session, logdb, limit=count)

    assert len(session.statements) == 1, "the devices are read once, never one by one"
    assert len(logdb.statements) == 1, "every device's readings come in one query"
    assert [h["device_id"] for h in out] == [str(d.id) for d in devices]
    for n, health in enumerate(out):
        assert health["cpu_usage"] == (95.0 if n % 3 != 2 else None)
        assert health["memory_usage"] == (40.0 if n % 3 == 0 else None)
        assert health["uptime_seconds"] is None
        assert ("CPU over 90%" in health["health_issues"]) is (n % 3 != 2)
        assert (health["last_updated"] is None) is (n % 3 == 2)


async def test_an_empty_list_asks_the_logdb_nothing():
    session, logdb = _Session([]), _Session([])

    assert await PersistentAnalyticsService.get_devices_health(session, logdb) == []
    assert logdb.statements == []


async def test_the_device_route_passes_the_row_it_read():
    devices, rows = _fleet(1)
    session, logdb = _Session([]), _Session(rows)

    health = await PersistentAnalyticsService.get_device_health(
        session, logdb, devices[0].id, device=devices[0]
    )

    assert session.statements == [], "the route read the device already"
    assert len(logdb.statements) == 1
    assert health["cpu_usage"] == 95.0 and health["memory_usage"] == 40.0


async def test_the_readings_query_stops_at_the_freshness_window():
    """One statement per device and metric, newest first, nothing older than the window
    the reply would drop anyway (B14): the scan stays within half an hour of rows."""
    devices, _ = _fleet(2)
    logdb = _Session([])

    await PersistentAnalyticsService._latest_device_health_readings(logdb, [d.id for d in devices])

    (stmt,) = logdb.statements
    sql = str(stmt.compile(dialect=postgresql.dialect()))
    assert "DISTINCT ON (analytics.metric_data.device_id, analytics.metric_data.metric_name)" in sql
    assert "analytics.metric_data.time >= " in sql
    assert (
        "ORDER BY analytics.metric_data.device_id, analytics.metric_data.metric_name, "
        "analytics.metric_data.time DESC"
    ) in sql
