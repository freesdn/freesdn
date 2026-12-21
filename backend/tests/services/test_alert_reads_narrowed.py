# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Three alert reads return only the rows their checks keep (row 23).

The sustained read returned every series with a breach under way, one row each, and the
check dropped all but the held ones; the read of an event type's other spellings
returned every fingerprint of the rule at the site (a former threshold rule's, one a
device); the pattern window's subjects were every open alert of the rule. Each now
leaves the database with the rows the check keeps, by the same tests, which stay. What
the checks fire and clear is unchanged (the alert suites); a cap on any of these reads
would change it, so none is capped.

The database-free tests read the statements; the last test counts the rows on a real
database. Each fails on the old code.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

from sqlalchemy.dialects import postgresql

from app.db.session import CelerySessionLocal, get_logdb_celery_factory
from app.models.analytics import MetricDataPoint
from app.services.alert_rules import AlertRuleService
from tests.services.test_alert_rules_cadence_and_duration import _rule as _stored_rule
from tests.services.test_threshold_rules_read_metrics import fleet  # noqa: F401

NOW = datetime(2026, 12, 19, 12, tzinfo=UTC)


class _Rows:
    def __init__(self, rows) -> None:
        self._rows = rows

    def all(self):
        return list(self._rows)


class _Reader:
    """A session that records each statement and answers ``rows``."""

    def __init__(self, rows=()) -> None:
        self.statements: list = []
        self.rows = list(rows)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        return False

    async def execute(self, stmt):
        self.statements.append(stmt)
        return _Rows(self.rows)


def _compiled(stmt):
    return stmt.compile(dialect=postgresql.dialect())


def _metric_rule(**fields):
    return SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        rule_type="threshold",
        conditions={"metric": "device.cpu_usage", "operator": ">", "value": 90},
        for_duration_seconds=fields.get("for_duration_seconds", 300),
        created_at=NOW - timedelta(days=1),
    )


async def test_the_sustained_read_returns_only_the_held_series():
    service = AlertRuleService(MagicMock())
    rule = _metric_rule()
    gap = service._SUSTAINED_GAP_SECONDS
    reader = _Reader(
        [
            ("held", NOW - timedelta(seconds=400), NOW - timedelta(seconds=60)),
            # What a database without the bound would answer: kept out below too.
            ("short", NOW - timedelta(seconds=100), NOW - timedelta(seconds=60)),
            ("stopped", NOW - timedelta(seconds=2000), NOW - timedelta(seconds=gap + 1)),
        ]
    )

    held = await service._sustained_series(
        lambda: reader, rule, "device.cpu_usage", ">", 90, None, now=NOW
    )

    assert held == {"held"}
    compiled = _compiled(reader.statements[0])
    sql = str(compiled)
    assert "HAVING" in sql, "every series with a breach under way leaves the database"
    having = sql.split("HAVING", 1)[1]
    assert "max(" in having and "min(" in having
    params = list(compiled.params.values())
    assert timedelta(seconds=300) in params and NOW - timedelta(seconds=gap) in params


async def test_the_other_spellings_read_skips_alerts_without_another_event_type():
    db = MagicMock()
    reader = _Reader()
    db.execute = reader.execute
    service = AlertRuleService(db)
    rule = SimpleNamespace(id=uuid4(), last_evaluated_at=None)

    await service._gather_spellings(
        rule, uuid4(), "f" * 32, "device.flap.%", NOW, 300.0, keep_from=None
    )

    compiled = _compiled(reader.statements[0])
    sql = str(compiled)
    assert "device.flap.%" in compiled.params.values(), "every fingerprint at the site was read"
    assert "IS NOT NULL" in sql


async def test_the_pattern_windows_subjects_are_its_fingerprints_in_scope():
    db = MagicMock()
    reader = _Reader()
    db.execute = reader.execute
    service = AlertRuleService(db)
    rule = SimpleNamespace(
        id=uuid4(), rule_type="pattern", created_at=NOW - timedelta(days=1), enabled_at=None
    )
    sites = [uuid4(), uuid4()]

    await service._see_pattern_window(None, rule, "camera.motion", 3, 300.0, sites, NOW)

    params = list(_compiled(reader.statements[0]).params.values())
    wanted = sorted(
        service._generate_fingerprint(rule, {"site_id": s, "event_type": "camera.motion"})
        for s in sites
    )
    assert wanted in params, "every open alert of the rule was read"


async def test_an_org_wide_patterns_subjects_are_not_narrowed_by_site():
    db = MagicMock()
    reader = _Reader()
    db.execute = reader.execute
    service = AlertRuleService(db)
    rule = SimpleNamespace(id=uuid4(), rule_type="pattern", created_at=None, enabled_at=None)

    await service._see_pattern_window(None, rule, "camera.motion", 3, 300.0, None, NOW)

    params = list(_compiled(reader.statements[0]).params.values())
    fingerprints = [
        p for p in params if isinstance(p, list) and p and all(len(str(x)) == 32 for x in p)
    ]
    assert fingerprints == []


class _Counting:
    """The service's LogDB session, counting the rows each statement returns."""

    def __init__(self, factory, counts: list[int]) -> None:
        self._session = factory()
        self._counts = counts

    async def __aenter__(self):
        self._open = await self._session.__aenter__()
        return self

    async def __aexit__(self, *exc):
        return await self._session.__aexit__(*exc)

    async def execute(self, stmt):
        rows = (await self._open.execute(stmt)).all()
        self._counts.append(len(rows))
        return _Rows(rows)


async def test_thirty_breaches_under_way_leave_one_held_row(fleet):  # noqa: F811
    """On a real database: one series held for the duration and thirty that breach only
    now. The read returned 31 rows; it returns the one held."""
    now = datetime.now(UTC)
    async with get_logdb_celery_factory()() as logdb:
        for n, agos in [(0, (400, 100)), *((n, (100,)) for n in range(1, 31))]:
            for ago in agos:
                logdb.add(
                    MetricDataPoint(
                        time=now - timedelta(seconds=ago),
                        metric_name="device.cpu_usage",
                        labels_hash=f"{n:016x}",
                        value=95.0,
                        labels={"port": str(n)},
                        organization_id=fleet["org"],
                        site_id=fleet["site"],
                        device_id=fleet["hot"],
                    )
                )
        await logdb.commit()
    rule = await _stored_rule(fleet, for_duration_seconds=300)
    counts: list[int] = []
    async with CelerySessionLocal() as db:
        service = AlertRuleService(db)
        factory = service._logdb_factory()
        held = await service._sustained_series(
            lambda: _Counting(factory, counts), rule, "device.cpu_usage", ">", 90, None, now=now
        )

    assert len(held) == 1 and next(iter(held)).endswith(f"{0:016x}")
    assert counts == [1], "every series with a breach under way left the database"
