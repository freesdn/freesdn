# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The nightly cleanup of the collector tables. Real PostgreSQL.

E338: they are pruned also for an organization without settings. The settings row exists
only once somebody saves the Collector page, while edge agents store their logs without it.
The nightly prune went through the settings rows, so those logs were kept forever.

E1154: a large backlog did not fit into the one transaction of a night, and neither table
has an index on the organization, so whoever looks for one organization's rows reads all.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy import delete, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.config import settings
from app.db.session import CelerySessionLocal
from app.models.core import Organization
from app.modules.collector.models import CollectorConfig, CollectorLog, FlowRecord
from app.modules.collector.services import retention
from app.tasks.maintenance import prune_collector_logs

ADDRESS = "192.0.2.111"


class _Records:
    """Organizations, and a log line and a flow of theirs for each age in full days."""

    def __init__(self) -> None:
        self.orgs: dict[str, UUID | None] = {}

    async def add(
        self,
        name: str,
        ages: list[int],
        *,
        keeps: tuple[int, int] | None = None,
        exists: bool = True,
        flows: bool = True,
    ) -> None:
        now = datetime.now(UTC)
        async with CelerySessionLocal() as db:
            self.orgs[name] = None
            if exists:
                org = Organization(name=name, slug=f"{name}-{uuid4().hex}")
                db.add(org)
                await db.flush()
                self.orgs[name] = org.id
            if keeps:
                db.add(
                    CollectorConfig(
                        organization_id=self.orgs[name],
                        log_retention_days=keeps[0],
                        flow_retention_days=keeps[1],
                    )
                )
            for age in ages:
                at = now - timedelta(days=age, hours=12)
                whose = {"organization_id": self.orgs[name], "source_ip": ADDRESS}
                db.add(CollectorLog(source_type="syslog", message=str(age), timestamp=at, **whose))
                if flows:
                    db.add(
                        FlowRecord(
                            dest_ip="192.0.2.2", protocol=6, packets=age, bucket_time=at, **whose
                        )
                    )
            await db.commit()

    async def left(self, name: str) -> tuple[list[int], list[int]]:
        """The ages of the log lines and flows that are still there."""
        org = self.orgs[name]
        async with CelerySessionLocal() as db:
            logs = await db.scalars(
                select(CollectorLog.message).where(
                    CollectorLog.organization_id.is_not_distinct_from(org),
                    CollectorLog.source_ip == ADDRESS,
                )
            )
            flows = await db.scalars(
                select(FlowRecord.packets).where(
                    FlowRecord.organization_id.is_not_distinct_from(org),
                    FlowRecord.source_ip == ADDRESS,
                )
            )
            return sorted(int(message) for message in logs), sorted(flows)

    async def clean(self) -> None:
        orgs = [org for org in self.orgs.values() if org]
        async with CelerySessionLocal() as db:
            for model in (CollectorLog, FlowRecord):
                await db.execute(delete(model).where(model.source_ip == ADDRESS))
            await db.execute(
                delete(CollectorConfig).where(CollectorConfig.organization_id.in_(orgs))
            )
            await db.execute(delete(Organization).where(Organization.id.in_(orgs)))
            await db.commit()


@pytest.fixture
def records() -> Iterator[_Records]:
    made = _Records()
    yield made
    asyncio.run(made.clean())


def test_logs_of_an_organization_without_settings_are_pruned(records: _Records) -> None:
    """E338: 30 days of logs and 7 of flows without settings; the settings' own with."""
    asyncio.run(records.add("unset", [1, 20, 40, 100]))
    asyncio.run(records.add("saved", [1, 20, 40, 100], keeps=(90, 60)))

    result = prune_collector_logs.run()

    assert (result["success"], result["complete"]) == (True, True)
    assert asyncio.run(records.left("unset")) == ([1, 20], [1])
    assert asyncio.run(records.left("saved")) == ([1, 20, 40], [1, 20, 40])


@pytest.mark.parametrize("beside", [None, (365, 365)], ids=["alone", "beside-a-longer-one"])
def test_a_retention_raised_during_the_run_keeps_the_rows(
    records: _Records, beside: tuple[int, int] | None
) -> None:
    """E1271: the run went on with the settings it had read at its start, so what somebody
    had just chosen to keep was deleted."""
    asyncio.run(records.add("raised", [1, 8, 20, 40], keeps=(7, 7)))
    asyncio.run(records.add("same", [1, 8, 20, 40], keeps=beside or (7, 7)))
    raised = False

    class _Raising(AsyncSession):
        async def commit(self) -> None:
            nonlocal raised
            await super().commit()
            if not raised:  # the settings are read, nothing is deleted yet
                raised = True
                async with CelerySessionLocal() as db:
                    await db.execute(
                        update(CollectorConfig)
                        .where(CollectorConfig.organization_id == records.orgs["raised"])
                        .values(log_retention_days=30, flow_retention_days=30)
                    )
                    await db.commit()

    async def run() -> dict[str, Any]:
        engine = create_async_engine(str(settings.DATABASE_URL), poolclass=NullPool)
        try:
            return await retention.prune_collector_history(
                async_sessionmaker(engine, class_=_Raising, expire_on_commit=False)
            )
        finally:
            await engine.dispose()

    assert asyncio.run(run())["success"] is True
    logs, flows = asyncio.run(records.left("raised"))
    assert (logs[:3], flows[:3]) == ([1, 8, 20], [1, 8, 20])

    # What is past the new one goes the next night at the latest.
    prune_collector_logs.run()
    assert asyncio.run(records.left("raised")) == ([1, 8, 20], [1, 8, 20])
    left = [1, 8, 20, 40] if beside else [1]
    assert asyncio.run(records.left("same")) == (left, left)


def test_rows_of_no_organization_go_with_the_longest_retention(records: _Records) -> None:
    """E1154: they are too few to read a year of rows for every night."""
    asyncio.run(records.add("year", [100], keeps=(365, 365)))
    asyncio.run(records.add("nobody", [100, 4000], exists=False))

    assert prune_collector_logs.run()["success"] is True

    assert asyncio.run(records.left("nobody")) == ([100], [100])
    assert asyncio.run(records.left("year")) == ([100], [100])


async def _refresh_statistics() -> None:
    async with CelerySessionLocal() as db:
        await db.execute(text("ANALYZE collector.collector_logs"))
        await db.commit()


def test_no_statement_reads_more_than_a_day_for_nothing(records: _Records) -> None:
    """E1154: with one organization that keeps its logs for a year, the search for those of
    organizations without settings read 335 days of them to find none, ran into its time
    limit and failed, every night. What was read is PostgreSQL's own count."""
    per_day = 4
    asyncio.run(records.add("year", sorted([*range(31, 71)] * per_day), keeps=(365, 365)))
    asyncio.run(records.add("unset", []))
    asyncio.run(_refresh_statistics())
    read: list[int] = []

    class _Counting(AsyncSession):
        async def commit(self) -> None:
            counted = await self.scalar(
                text(
                    "SELECT seq_tup_read + idx_tup_fetch FROM pg_stat_xact_user_tables "
                    "WHERE schemaname = 'collector' AND relname = 'collector_logs'"
                )
            )
            read.append(int(counted or 0))
            await super().commit()

    async def run() -> dict[str, Any]:
        # A table this small is read whole even with an index; a real one is not.
        engine = create_async_engine(
            str(settings.DATABASE_URL),
            poolclass=NullPool,
            connect_args={"server_settings": {"enable_seqscan": "off"}},
        )
        try:
            return await retention.prune_collector_history(
                async_sessionmaker(engine, class_=_Counting, expire_on_commit=False)
            )
        finally:
            await engine.dispose()

    result = asyncio.run(run())

    assert (result["success"], result["logs_deleted"]) == (True, 0)
    assert sum(read) >= 40 * per_day  # it did look
    # Two more at most: with fresh statistics the count holds two rows the statement does
    # not ask for, whatever the day. PostgreSQL refreshes them on its own about once a minute.
    assert max(read) <= per_day + 2


def test_a_cleanup_that_runs_out_of_time_has_done_the_newest_day(
    records: _Records, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1154: one transaction for everything under the task's time limit: a backlog that
    did not fit in it was rolled back, night after night. What a run did stays now, and it
    begins with the day that ran out last: the days before it are read again every night."""
    ages = list(range(7, 16))
    asyncio.run(records.add("week", ages, keeps=(7, 7), flows=False))
    asyncio.run(records.add("year", ages, keeps=(365, 365), flows=False))
    clock = iter(range(1000))
    monkeypatch.setattr(retention, "monotonic", lambda: next(clock))
    # The start, and a look at the clock before each of three statements.
    monkeypatch.setattr(retention, "RUN_BUDGET_SECONDS", 4)

    first = prune_collector_logs.run()
    after_one = asyncio.run(records.left("week"))[0]
    monkeypatch.setattr(retention, "RUN_BUDGET_SECONDS", 900)
    second = prune_collector_logs.run()

    assert (first["success"], first["complete"]) == (True, False)
    assert after_one == ages[3:]
    assert second["complete"] is True
    assert asyncio.run(records.left("week"))[0] == []
    assert asyncio.run(records.left("year"))[0] == ages


def test_a_large_day_goes_in_steps(records: _Records, monkeypatch: pytest.MonkeyPatch) -> None:
    """E1154: more rows than fit in one statement, for one organization and for everyone."""
    monkeypatch.setattr(retention, "BATCH_SIZE", 2)
    asyncio.run(records.add("week", [6, *[8] * 5, *[4000] * 5], keeps=(7, 7)))
    asyncio.run(records.add("year", [8], keeps=(365, 365)))

    result = prune_collector_logs.run()

    assert result["complete"] is True
    assert asyncio.run(records.left("week")) == ([6], [6])
    assert asyncio.run(records.left("year")) == ([8], [8])


def test_a_day_that_cannot_be_cleaned_stops_nothing_else(records: _Records) -> None:
    """E1154: any error took back what had been deleted for all organizations. The task
    does not fail for it either: that would run the whole cleanup three times more."""
    asyncio.run(records.add("week", [7, 8, 9, 10, 11], keeps=(7, 7)))
    asyncio.run(records.add("month", [7, 31, 32], keeps=(30, 30)))
    asyncio.run(records.add("year", [9], keeps=(365, 365)))

    async def run(*statements: str) -> None:
        async with CelerySessionLocal() as db:
            for statement in statements:
                await db.execute(text(statement))
            await db.commit()

    asyncio.run(
        run(
            "CREATE FUNCTION collector.e1154() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
            f"IF OLD.organization_id = '{records.orgs['week']}' AND OLD.message = '9' THEN "
            "RAISE EXCEPTION 'a damaged row'; END IF; RETURN OLD; END $$",
            "CREATE TRIGGER e1154 BEFORE DELETE ON collector.collector_logs "
            "FOR EACH ROW EXECUTE FUNCTION collector.e1154()",
        )
    )
    try:
        result = prune_collector_logs.run()
    finally:
        asyncio.run(run("DROP FUNCTION collector.e1154() CASCADE"))

    assert (result["success"], result["complete"], len(result["failed"])) == (False, False, 1)
    assert asyncio.run(records.left("week")) == ([9], [])
    assert asyncio.run(records.left("month")) == ([7], [7])
    assert asyncio.run(records.left("year")) == ([9], [9])


@pytest.fixture
def damaged() -> Iterator[Callable[[str], None]]:
    """Makes the delete of the log rows that match the condition fail."""

    async def run(*statements: str) -> None:
        async with CelerySessionLocal() as db:
            for statement in statements:
                await db.execute(text(statement))
            await db.commit()

    def make(condition: str) -> None:
        asyncio.run(
            run(
                "CREATE FUNCTION collector.damaged() RETURNS trigger LANGUAGE plpgsql AS $$ "
                f"BEGIN IF {condition} THEN RAISE EXCEPTION 'a damaged row'; END IF; "
                "RETURN OLD; END $$",
                "CREATE TRIGGER damaged BEFORE DELETE ON collector.collector_logs "
                "FOR EACH ROW EXECUTE FUNCTION collector.damaged()",
            )
        )

    yield make
    asyncio.run(run("DROP FUNCTION IF EXISTS collector.damaged() CASCADE"))


def test_one_damaged_row_does_not_keep_everyones_rows(
    records: _Records, damaged: Callable[[str], None]
) -> None:
    """The oldest row fails every night, and with one organization its part is the whole
    cleanup: it was left at the first error, so the table never shrank again."""
    asyncio.run(records.add("week", [6, 8, 20, 40, 60], keeps=(7, 7)))
    damaged("OLD.message = '60'")

    result = prune_collector_logs.run()

    assert (result["success"], result["complete"]) == (False, False)
    assert asyncio.run(records.left("week")) == ([6, 60], [6])


def test_a_cleanup_that_gets_nowhere_is_a_failed_task(
    records: _Records, damaged: Callable[[str], None]
) -> None:
    """It was recorded as completed, and only a line in the worker's log knew better."""
    asyncio.run(records.add("week", [6, 8, 20, 40, 60], keeps=(7, 7)))
    damaged("true")

    with pytest.raises(RuntimeError, match="gave up on logs of everyone"):
        prune_collector_logs.run()

    # The other table had its turn all the same.
    assert asyncio.run(records.left("week")) == ([6, 8, 20, 40, 60], [6])


def test_everyones_rows_are_not_held_up_by_days_that_are_clean(
    records: _Records, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each batch waited for one day of every shorter retention, and those read hundreds of
    clean days every night. More rows a day than the batches in between, and it grew."""
    asyncio.run(records.add("year", list(range(4000, 4012)), keeps=(365, 365), flows=False))
    asyncio.run(records.add("week", [], keeps=(7, 7)))
    monkeypatch.setattr(retention, "BATCH_SIZE", 1)
    clock = iter(range(1000))
    monkeypatch.setattr(retention, "monotonic", lambda: next(clock))
    # The start, and a look at the clock before each of twelve statements.
    monkeypatch.setattr(retention, "RUN_BUDGET_SECONDS", 13)

    prune_collector_logs.run()

    assert len(asyncio.run(records.left("year"))[0]) <= 2
