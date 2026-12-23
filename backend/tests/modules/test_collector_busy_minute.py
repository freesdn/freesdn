# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E335: a busy minute of NetFlow is stored, and lost flows show in the status.

A minute's flows went to PostgreSQL as one INSERT. Above some 2,700 rows it had more
bind parameters than the protocol allows, so every attempt failed and the whole minute
was dropped with a log line as the only trace. Real PostgreSQL.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import func, select

from app.modules.collector.models import FlowRecord
from app.modules.collector.services.manager import CollectorManager
from app.modules.collector.services.netflow import NetFlowReceiver, _FlowBatch


def _flows(org_id, count: int) -> list[dict]:
    now = datetime.now(UTC).replace(second=0, microsecond=0)
    flows = [
        {
            "organization_id": org_id,
            "device_id": None,
            "source_ip": "192.0.2.1",
            "dest_ip": "198.51.100.1",
            "source_port": n % 60_000,
            "dest_port": 443,
            "protocol": 6,
            "bytes_in": n,
            "bytes_out": 0,
            "packets": 1,
            "bucket_time": now,
        }
        for n in range(count)
    ]
    flows[-1].update(app_name="https", app_category="web")
    return flows


async def test_a_busy_minute_is_stored_whole(db_session) -> None:
    """E335: 6,000 flows in one minute, 100 a second."""

    @asynccontextmanager
    async def factory():
        yield db_session

    org_id = uuid4()
    receiver = NetFlowReceiver(session_factory=factory)
    batch = _FlowBatch(flows=_flows(org_id, 6_000), attempts=0)

    await receiver._persist_batch(batch)

    stored = (
        await db_session.execute(
            select(
                func.count(), func.sum(FlowRecord.bytes_in), func.count(FlowRecord.app_name)
            ).where(FlowRecord.organization_id == org_id)
        )
    ).one()
    assert tuple(stored) == (6_000, sum(range(6_000)), 1)
    assert receiver._pending_retry == [] and receiver._dropped_packets == 0


async def test_flows_given_up_on_are_counted_in_the_status() -> None:
    """E335: a minute lost for good is in the "dropped" number of the Collector page."""

    def broken():
        raise OSError("database is away")

    receiver = NetFlowReceiver(session_factory=broken)
    receiver._pending = _flows(uuid4(), 40)
    for _ in range(receiver._MAX_BATCH_ATTEMPTS):
        await receiver._flush()

    assert receiver._pending_retry == []
    manager = CollectorManager.__new__(CollectorManager)
    manager._snmp_receiver = manager._syslog_receiver = None
    manager._netflow_receiver = receiver
    assert manager.status()["netflow"]["dropped"] == 40
