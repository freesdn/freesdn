# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The collector's nightly cleanup, in small steps that stay deleted.

All organizations' deletes ran in one transaction under the task's time limit. A large
backlog (a retention lowered from a year to a week, or a first run after months) that did
not fit in it was rolled back whole, and the next night had more to delete: the tables
never shrank again (E1154).

Neither table has an index on the organization: whoever looks for the rows of one reads
those of all. So the work is cut in two.

- What is older than the longest retention of all goes without a look at whose it is, the
  oldest first. Every row that is read is deleted. With one organization this is all.
- An organization that keeps its rows for less time has them among rows the others still
  keep. They are looked for a day at a time, so no statement reads more than one day of the
  table. The newest day goes first: that is the one that ran out since last night, and it
  must not wait behind days that were cleaned long ago.

Rows of no organization (from before the receivers named it, or of one that is gone) go
with the longest retention: a search for them would read the whole table every night.

Each statement asks the settings again: a retention that was raised since the run began
keeps its rows from then on (E1271).
"""

from __future__ import annotations

import logging
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from time import monotonic
from typing import Any
from uuid import UUID

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.models.core import Organization
from app.modules.collector.models import CollectorConfig

logger = logging.getLogger(__name__)

BATCH_SIZE = 5000
#: When the last batch may start: the task's soft limit is 600 s and a batch takes at
#: most ``_BATCH_TIMEOUT``.
RUN_BUDGET_SECONDS = 480
_BATCH_TIMEOUT = "60s"
_DAY = timedelta(days=1)
#: A part is left for the next night after so many statements that failed.
_MAX_FAILURES = 3
#: How many batches of everyone's rows go before the next part has its turn. That part has
#: the most to delete, and each of the others may read hundreds of days that are clean.
_EVERYONE_STEPS = 10

#: Of an organization without a settings row: it exists only once somebody saves the
#: collector settings, while edge agents store their logs without it (E338).
DEFAULT_LOG_DAYS = 30
DEFAULT_FLOW_DAYS = 7
#: The longest the settings allow.
_MAX_DAYS = 3650

_TABLES = {
    "logs": ("collector.collector_logs", "timestamp", "log_retention_days"),
    "flows": ("collector.flow_records", "bucket_time", "flow_retention_days"),
}


@dataclass
class _Part:
    """The rows of one table from ``since`` to ``until`` that are past their time."""

    kind: str  # "logs" | "flows"
    orgs: list[UUID] | None  # None: everyone's
    since: datetime
    until: datetime
    days: int  #: the retention the run began with
    #: The time of the last row deleted: the next batch starts there.
    reached: datetime | None = None
    failures: int = 0
    batch: int = field(default_factory=lambda: BATCH_SIZE)
    steps: int = 0

    def __str__(self) -> str:
        whose = "everyone" if self.orgs is None else f"{len(self.orgs)} organization(s)"
        return f"{self.kind} of {whose}"

    def statement(self) -> tuple[str, dict[str, Any]]:
        table, column, setting = _TABLES[self.kind]
        start = self.since if self.orgs is None else max(self.since, self.until - _DAY)
        params: dict[str, Any] = {
            "start": self.reached or start,
            "until": self.until,
            "batch": self.batch,
            "days": self.days,
            "most": _MAX_DAYS,
        }
        raised = f"""
            SELECT c.organization_id FROM collector.collector_configs c
            JOIN core.organizations o ON o.id = c.organization_id
            WHERE LEAST(c.{setting}, :most) > :days
        """
        if self.orgs is None:
            # Whose rows these are is not looked at, so they all wait for the next night.
            kept = f"AND NOT EXISTS ({raised})"
        else:
            params["orgs"] = self.orgs
            kept = f"AND organization_id = ANY(:orgs) AND organization_id NOT IN ({raised})"
        # The names are the literals above; every value is a bind parameter.
        sql = f"""
            WITH expired AS MATERIALIZED (
                SELECT id FROM {table}
                WHERE {column} >= :start AND {column} < :until
                  {kept}
                ORDER BY {column}
                LIMIT :batch
                FOR UPDATE SKIP LOCKED
            ), gone AS (
                DELETE FROM {table} WHERE id IN (SELECT id FROM expired) RETURNING {column}
            )
            SELECT count(*) AS deleted, max({column}) AS reached FROM gone
        """
        return sql, params

    def day_before(self) -> bool:
        """On to the day before. False when there is none."""
        self.reached = None
        self.until -= _DAY
        return self.orgs is not None and self.until > self.since

    def after_a_failure(self) -> bool:
        """Where to go on after a statement that failed. False: not tonight.

        Everyone's rows are tried once more with fewer at a time, and then a day later: one
        row that cannot be deleted would keep all the others, every night.
        """
        self.failures += 1
        if self.failures >= _MAX_FAILURES:
            return False
        if self.orgs is not None:
            return self.day_before()
        if self.failures == 1:
            self.batch = max(1, self.batch // 10)
            return True
        self.reached = (self.reached or self.since) + _DAY
        return self.reached < self.until


async def _parts(session: AsyncSession) -> list[_Part]:
    now: datetime = (await session.execute(select(func.now()))).scalar_one()
    # freesdn:include-deleted: a deleted organization's rows go by its own retention too.
    organizations = (
        await session.scalars(
            select(Organization.id)
            .order_by(Organization.id)
            .execution_options(include_deleted=True)
        )
    ).all()
    configs = (await session.scalars(select(CollectorConfig))).all()
    parts: list[_Part] = []
    for kind, default, kept in (
        ("logs", DEFAULT_LOG_DAYS, {c.organization_id: c.log_retention_days for c in configs}),
        ("flows", DEFAULT_FLOW_DAYS, {c.organization_id: c.flow_retention_days for c in configs}),
    ):
        table, column, _ = _TABLES[kind]
        oldest = (await session.execute(text(f"SELECT min({column}) FROM {table}"))).scalar_one()
        if oldest is None:
            continue
        orgs_by_days: dict[int, list[UUID]] = defaultdict(list)
        for org in organizations:
            # At least one day. The schema rejects less, but a row written before it did
            # would still be read here, and a negative number is a cutoff in the future: it
            # matches every row the organization has, those written seconds ago included.
            days = min(max(1, int(kept.get(org) or default)), _MAX_DAYS)
            orgs_by_days[days].append(org)
        longest = max(orgs_by_days, default=default)
        orgs_by_days.pop(longest, None)
        nobody_keeps = now - timedelta(days=longest)
        parts.append(_Part(kind, None, oldest, nobody_keeps, longest))
        parts += [
            _Part(kind, orgs, max(oldest, nobody_keeps), now - timedelta(days=days), days)
            for days, orgs in sorted(orgs_by_days.items())
        ]
    parts = [part for part in parts if part.since < part.until]
    # Another one is first each night: the time may run out before the last has had a turn.
    first = now.toordinal() % len(parts) if parts else 0
    return parts[first:] + parts[:first]


async def prune_collector_history(factory: async_sessionmaker[AsyncSession]) -> dict[str, Any]:
    """Delete what is past its organization's retention.

    Each batch is committed by itself, so a run that ends early keeps what it did. The
    parts take turns, a batch at a time: a large backlog does not use up the others' night.
    A batch that fails is written to the log and leaves out its day. That does not fail the
    task, which would run the whole cleanup three times more. It fails when everyone's rows
    could not be gone through: the table would grow without a word.
    """
    deadline = monotonic() + RUN_BUDGET_SECONDS
    deleted = {"logs": 0, "flows": 0}
    failed: list[str] = []
    given_up: list[str] = []
    async with factory() as session:
        waiting = await _parts(session)
        await session.commit()
        while waiting and monotonic() < deadline:
            part = waiting.pop(0)
            sql, params = part.statement()
            try:
                await session.execute(text(f"SET LOCAL statement_timeout = '{_BATCH_TIMEOUT}'"))
                await session.execute(text("SET LOCAL lock_timeout = '5s'"))
                done = (await session.execute(text(sql), params)).one()
                await session.commit()
            except Exception as exc:
                await session.rollback()
                logger.error(
                    "Collector cleanup: %s before %s failed: %s", part, part.until.date(), exc
                )
                failed.append(f"{part} before {part.until.date()}")
                if part.after_a_failure():
                    waiting.append(part)
                elif part.orgs is None:
                    given_up.append(str(part))
                continue
            # Counted once they are committed.
            deleted[part.kind] += done.deleted
            if done.deleted == part.batch:
                part.reached = done.reached
                part.steps += 1
                if part.orgs is None and part.steps % _EVERYONE_STEPS:
                    waiting.insert(0, part)
                else:
                    waiting.append(part)
            elif part.day_before():
                waiting.append(part)

    if waiting:
        logger.warning(
            "Collector cleanup: out of time before the end of %s",
            ", ".join(str(part) for part in waiting),
        )
    if given_up:
        raise RuntimeError(f"Collector cleanup: gave up on {', '.join(given_up)}")
    return {
        "success": not failed,
        "complete": not waiting and not failed,
        "logs_deleted": deleted["logs"],
        "flows_deleted": deleted["flows"],
        "failed": failed,
    }
