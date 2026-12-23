# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E338: the collector tables are pruned also for an organization without settings.

The settings row exists only once somebody saves the Collector page, while edge agents
store their logs without it. The nightly prune went through the settings rows, so those
logs were kept forever. Real PostgreSQL.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sqlalchemy import delete, select

from app.db.session import CelerySessionLocal
from app.modules.collector.models import CollectorConfig, CollectorLog, FlowRecord
from app.tasks.maintenance import prune_collector_logs


def test_logs_of_an_organization_without_settings_are_pruned() -> None:
    """E338: 30 days of logs and 7 of flows without settings; the settings' own with."""
    unset, saved = uuid4(), uuid4()
    now = datetime.now(UTC)

    async def fill() -> None:
        async with CelerySessionLocal() as db:
            db.add(
                CollectorConfig(
                    organization_id=saved, log_retention_days=90, flow_retention_days=60
                )
            )
            for org in (unset, saved):
                for days in (1, 20, 40, 100):
                    at = now - timedelta(days=days)
                    db.add(
                        CollectorLog(
                            organization_id=org,
                            source_type="syslog",
                            source_ip="192.0.2.1",
                            message=str(days),
                            timestamp=at,
                        )
                    )
                    db.add(
                        FlowRecord(
                            organization_id=org,
                            source_ip="192.0.2.1",
                            dest_ip="192.0.2.2",
                            protocol=6,
                            packets=days,
                            bucket_time=at,
                        )
                    )
            await db.commit()

    async def left() -> dict:
        async with CelerySessionLocal() as db:
            found = {}
            for org in (unset, saved):
                logs = await db.scalars(
                    select(CollectorLog.message).where(CollectorLog.organization_id == org)
                )
                flows = await db.scalars(
                    select(FlowRecord.packets).where(FlowRecord.organization_id == org)
                )
                found[org] = (sorted(int(m) for m in logs), sorted(flows))
            return found

    async def clean() -> None:
        async with CelerySessionLocal() as db:
            for model in (CollectorConfig, CollectorLog, FlowRecord):
                await db.execute(delete(model).where(model.organization_id.in_([unset, saved])))
            await db.commit()

    asyncio.run(fill())
    try:
        result = prune_collector_logs.run()
        assert result["success"] is True
        assert asyncio.run(left()) == {
            unset: ([1, 20], [1]),
            saved: ([1, 20, 40], [1, 20, 40]),
        }
    finally:
        asyncio.run(clean())
