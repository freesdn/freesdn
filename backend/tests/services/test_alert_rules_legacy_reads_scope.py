"""Reads of an old alert's events and a range owed, without a database.

F52: each read of an old alert's (before 27.01) events resolved the rule's
scope again, outside the reads' shared budget: a device or group rule queried its
inventory once per site while it held the rule's lock, and went on after the budget was
spent. F83: a range owed was read again for every site of the rule.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

from sqlalchemy.dialects import postgresql

from app.models.events import EventRecord
from app.services.alert_rules import AlertRuleService


class _Answer:
    def one(self):
        return (3, True)

    def all(self):
        return []


class _LogDB:
    def __init__(self, reads: list) -> None:
        self.reads = reads

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        return False

    async def execute(self, stmt):
        self.reads.append(stmt)
        return _Answer()


def _rule():
    return SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        scope="device_group",
        scope_ids=[uuid4()],
        conditions={"event_type": "device.flap.%", "min_count": 3, "time_window_seconds": 300},
        check_interval_seconds=60,
    )


def _service(monkeypatch, lookups: list, reads: list) -> AlertRuleService:
    async def _resolve(self, rule):
        lookups.append(rule.id)
        return [uuid4()]

    monkeypatch.setattr(AlertRuleService, "_resolve_scope_site_ids", _resolve)
    monkeypatch.setattr(
        AlertRuleService, "_logdb_factory", staticmethod(lambda: lambda: _LogDB(reads))
    )
    return AlertRuleService(MagicMock())


async def test_the_scope_of_an_old_alerts_reads_is_resolved_once_per_check(monkeypatch):
    """Fails on the old code: five reads, five inventory lookups."""
    lookups: list = []
    reads: list = []
    service = _service(monkeypatch, lookups, reads)
    rule = _rule()
    now = datetime.now(UTC)
    run = (now - timedelta(minutes=5), now - timedelta(minutes=4), 3)

    with service._bounded_legacy_reads():
        for _ in range(3):
            told = await service._told_read(rule, uuid4(), now - timedelta(minutes=10), now, run)
            assert told == (3, True)
        for _ in range(2):
            assert await service._counted_runs(rule, uuid4(), now) == []

    assert len(reads) == 5
    assert lookups == [rule.id]


async def test_no_scope_lookup_once_the_reads_budget_is_spent(monkeypatch):
    """Fails on the old code: the lookup ran past the budget."""
    lookups: list = []
    reads: list = []
    service = _service(monkeypatch, lookups, reads)
    rule = _rule()
    now = datetime.now(UTC)
    run = (now - timedelta(minutes=5), now - timedelta(minutes=4), 3)

    with service._bounded_legacy_reads():
        service._legacy_read_deadline = asyncio.get_running_loop().time() - 1
        assert (
            await service._told_read(rule, uuid4(), now - timedelta(minutes=10), now, run) is None
        )
        assert await service._counted_runs(rule, uuid4(), now) is None

    assert lookups == []
    assert reads == []


async def test_a_new_edit_or_check_resolves_the_scope_again(monkeypatch):
    """Resolved once per edit or check, not once for good: a scope edited since is read."""
    lookups: list = []
    reads: list = []
    service = _service(monkeypatch, lookups, reads)
    rule = _rule()
    now = datetime.now(UTC)

    for _ in range(2):
        with service._bounded_legacy_reads():
            await service._counted_runs(rule, uuid4(), now)
            await service._counted_runs(rule, uuid4(), now)

    assert lookups == [rule.id, rule.id]


def test_a_range_owed_is_read_from_its_own_start_at_the_owing_site_only():
    """F83: the windows a check counts start at the range owed for the site that owes it,
    at the check's own range for every other site. Fails on the old code: one start for
    every site."""
    now = datetime(2026, 12, 19, 12, tzinfo=UTC)
    since = now - timedelta(days=1)
    owed_from = now - timedelta(days=2, hours=12)
    owing = uuid4()
    at = EventRecord.__table__.c.timestamp
    stmt = AlertRuleService._runs_statement(
        [at >= owed_from - timedelta(minutes=5), at <= now],
        300.0,
        3,
        since,
        inclusive=False,
        sites_from={owing: (owed_from, True)},
    )
    compiled = stmt.compile(dialect=postgresql.dialect())
    sql = str(compiled)
    params = set(compiled.params.values())

    assert "IS DISTINCT FROM" in sql and "IS NOT DISTINCT FROM" in sql
    assert {since, owed_from, owing} <= params
    # The other sites' windows end after the check's own start; the owing site's at its
    # range's start too (``inclusive`` for it only).
    assert "> %(" in sql and ">= %(" in sql


def test_without_a_range_owed_every_site_shares_the_checks_start():
    now = datetime(2026, 12, 19, 12, tzinfo=UTC)
    since = now - timedelta(days=1)
    at = EventRecord.__table__.c.timestamp
    stmt = AlertRuleService._runs_statement(
        [at >= since - timedelta(minutes=5), at <= now], 300.0, 3, since, inclusive=False
    )
    sql = str(stmt.compile(dialect=postgresql.dialect()))
    assert "DISTINCT FROM" not in sql
