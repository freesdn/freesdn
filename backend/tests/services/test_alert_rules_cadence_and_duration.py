# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Alert rules honour their check interval, sustained duration and pattern window.

Release gate 05: every active rule was evaluated every three
minutes whatever its interval; a threshold rule asking for ten minutes above the limit
fired on one high sample; a pattern rule counted over its check interval, not its own
window, so a five-minute window checked every minute left events unexamined. Now the
scheduled pass runs every minute and evaluates a rule once its interval has passed; a
threshold with a duration fires only when every sample over that duration breaches,
with no gap wider than ten minutes; a pattern counts every window of its own length
that ends after the previous check.
"""

from __future__ import annotations

import asyncio
import math
import random
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from types import SimpleNamespace
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import delete, func, select, text, update

import app.tasks.alert_rules as alert_tasks
from app.db.base import LogBase
from app.db.session import CelerySessionLocal, get_logdb_celery_factory
from app.models.alert_rules import (
    BREACH_AT_KEY,
    BREACH_SERIES_KEY,
    CLEAR_BASIS_KEY,
    CLEAR_SEEN_KEY,
    FIRED_ANNOUNCE_KEY,
    JUDGED_AT_KEY,
    RESOLUTION_ANNOUNCE_KEY,
    Alert,
    AlertRule,
    AlertRuleStatus,
    AlertStatus,
)
from app.models.analytics import MetricDataPoint
from app.models.devices import Device, DeviceStatus
from app.models.events import EventRecord
from app.schemas.alert_rules import AlertResponse, AlertRuleCreate, AlertRuleUpdate
from app.services.alert_rules import (
    METRIC_SOURCE,
    AlertReadError,
    AlertRuleService,
    evidence_basis,
)
from tests.services.test_threshold_rules_read_metrics import _points, fleet  # noqa: F401

# The service's own LogDB factory, before the shared fixture swaps in the NullPool one.
REAL_LOGDB_FACTORY = AlertRuleService.__dict__["_logdb_factory"]

CPU = {"metric": "device.cpu_usage", "operator": ">", "value": 90}


async def _rule(fleet, **fields) -> AlertRule:  # noqa: F811
    async with CelerySessionLocal() as db:
        rule = AlertRule(
            organization_id=fleet["org"],
            name=f"rule-{uuid4().hex[:6]}",
            rule_type=fields.pop("rule_type", "threshold"),
            severity="critical",
            conditions=fields.pop("conditions", CPU),
            check_interval_seconds=fields.pop("check_interval_seconds", 300),
            # A rule counts nothing from before it was made: made a day ago unless a
            # test says otherwise.
            created_at=fields.pop("created_at", datetime.now(UTC) - timedelta(days=1)),
            **fields,
        )
        db.add(rule)
        await db.commit()
        await db.refresh(rule)
        return rule


async def _evaluate(fleet, *, due_only: bool = False) -> dict:  # noqa: F811
    async with CelerySessionLocal() as db:
        result = await AlertRuleService(db).evaluate_all_rules(fleet["org"], due_only=due_only)
        await db.commit()
    return result


async def _alerts(fleet) -> list[Alert]:  # noqa: F811
    async with CelerySessionLocal() as db:
        return list(
            (await db.execute(select(Alert).where(Alert.organization_id == fleet["org"])))
            .scalars()
            .all()
        )


# ── sustained duration ──────────────────────────────────────────────────────


async def test_one_high_sample_does_not_fire_a_rule_that_asks_for_ten_minutes(fleet):  # noqa: F811
    await _points(
        fleet, ("hot", 40.0, 900), ("hot", 45.0, 600), ("hot", 41.0, 300), ("hot", 97.0, 10)
    )
    await _rule(fleet, for_duration_seconds=600)

    assert (await _evaluate(fleet))["alerts_fired"] == 0
    assert await _alerts(fleet) == []


async def test_a_breach_held_for_the_whole_duration_fires(fleet):  # noqa: F811
    await _points(
        fleet,
        ("hot", 40.0, 1200),
        ("hot", 95.0, 900),
        ("hot", 96.0, 600),
        ("hot", 97.0, 300),
        ("hot", 98.0, 10),
        # High for as long as "hot", but it dipped two minutes ago: the run that
        # counts began after the dip.
        ("cool", 95.0, 900),
        ("cool", 96.0, 600),
        ("cool", 95.0, 300),
        ("cool", 20.0, 120),
        ("cool", 96.0, 10),
    )
    await _rule(fleet, for_duration_seconds=600)

    assert (await _evaluate(fleet))["alerts_fired"] == 1
    assert [a.device_id for a in await _alerts(fleet)] == [fleet["hot"]]


async def test_a_gap_in_the_samples_ends_the_breach(fleet):  # noqa: F811
    # High throughout, from a quarter of an hour ago, but nothing was collected for
    # eleven minutes in between.
    await _points(
        fleet, ("hot", 95.0, 1000), ("hot", 96.0, 900), ("hot", 97.0, 250), ("hot", 98.0, 10)
    )
    await _rule(fleet, for_duration_seconds=600)

    assert (await _evaluate(fleet))["alerts_fired"] == 0


async def test_a_breach_that_has_stopped_reporting_does_not_fire(fleet):  # noqa: F811
    # Every sample breached, but the last one is twelve minutes old (a fifteen-minute
    # interval still reads it as the latest value).
    await _points(fleet, ("hot", 96.0, 1200), ("hot", 97.0, 900), ("hot", 98.0, 720))
    await _rule(fleet, for_duration_seconds=300, check_interval_seconds=900)

    assert (await _evaluate(fleet))["alerts_fired"] == 0


# ── cadence ─────────────────────────────────────────────────────────────────


async def test_the_scheduled_pass_waits_for_each_rules_interval(fleet):  # noqa: F811
    await _points(fleet, ("hot", 97.0, 10))
    rule = await _rule(fleet, check_interval_seconds=900)
    async with CelerySessionLocal() as db:
        stored = await db.get(AlertRule, rule.id)
        stored.last_evaluated_at = datetime.now(UTC) - timedelta(seconds=300)
        await db.commit()

    assert (await _evaluate(fleet, due_only=True))["rules_evaluated"] == 0
    # Asked for by a user, every rule is evaluated.
    assert (await _evaluate(fleet))["rules_evaluated"] == 1

    async with CelerySessionLocal() as db:
        stored = await db.get(AlertRule, rule.id)
        stored.last_evaluated_at = datetime.now(UTC) - timedelta(seconds=890)
        await db.commit()
    assert (await _evaluate(fleet, due_only=True))["rules_evaluated"] == 1


# ── pattern window ──────────────────────────────────────────────────────────


@pytest.fixture(autouse=True)
def _any_event_counts(monkeypatch):
    """These tests store events under names of their own, which nothing in the product
    records: a rule over them would be paused (E548, test_pattern_rule_recorded_events)."""
    for where in ("app.services.alert_rules", "app.api.v1.endpoints.alert_rules"):
        monkeypatch.setattr(f"{where}.never_counted", lambda _conditions: None)


@pytest_asyncio.fixture
async def events_table():
    async with get_logdb_celery_factory()() as logdb:
        await logdb.execute(text("CREATE SCHEMA IF NOT EXISTS events"))
        await logdb.commit()
        conn = await logdb.connection()
        await conn.run_sync(
            lambda sync: LogBase.metadata.create_all(sync, tables=[EventRecord.__table__])
        )
        await logdb.commit()


async def _events(fleet, event_type: str, *seconds_ago: float) -> None:  # noqa: F811
    now = datetime.now(UTC)
    async with get_logdb_celery_factory()() as logdb:
        for ago in seconds_ago:
            logdb.add(
                EventRecord(
                    event_type=event_type,
                    organization_id=fleet["org"],
                    site_id=fleet["site"],
                    timestamp=now - timedelta(seconds=ago),
                    payload={},
                )
            )
        await logdb.commit()


async def _drop_events(fleet) -> None:  # noqa: F811
    async with get_logdb_celery_factory()() as logdb:
        await logdb.execute(delete(EventRecord).where(EventRecord.organization_id == fleet["org"]))
        await logdb.commit()


async def test_a_burst_between_two_checks_is_counted(fleet, events_table):  # noqa: F811
    """A one-minute window checked every five minutes: three events two to three
    minutes ago fell between the checks. The window that ended after the last check
    holds all three."""
    kind = f"device.flap.{uuid4().hex[:8]}"
    try:
        await _events(fleet, kind, 200, 190, 180, 30)
        rule = await _rule(
            fleet,
            rule_type="pattern",
            conditions={"event_type": kind, "min_count": 3, "time_window_seconds": 60},
            check_interval_seconds=300,
        )
        async with CelerySessionLocal() as db:
            stored = await db.get(AlertRule, rule.id)
            stored.last_evaluated_at = datetime.now(UTC) - timedelta(seconds=300)
            await db.commit()

        assert (await _evaluate(fleet))["alerts_fired"] == 1
        (alert,) = await _alerts(fleet)
        assert alert.details["event_count"] == 3
    finally:
        await _drop_events(fleet)


async def test_events_spread_wider_than_the_window_do_not_fire(fleet, events_table):  # noqa: F811
    kind = f"device.flap.{uuid4().hex[:8]}"
    try:
        await _events(fleet, kind, 280, 200, 120, 40)
        rule = await _rule(
            fleet,
            rule_type="pattern",
            conditions={"event_type": kind, "min_count": 3, "time_window_seconds": 60},
            check_interval_seconds=300,
        )
        async with CelerySessionLocal() as db:
            stored = await db.get(AlertRule, rule.id)
            stored.last_evaluated_at = datetime.now(UTC) - timedelta(seconds=300)
            await db.commit()

        assert (await _evaluate(fleet))["alerts_fired"] == 0
    finally:
        await _drop_events(fleet)


async def test_a_pattern_counts_over_its_own_window_not_its_interval(fleet, events_table):  # noqa: F811
    """A five-minute window checked every minute: four events over the last four
    minutes are in one window although each check interval holds one."""
    kind = f"device.flap.{uuid4().hex[:8]}"
    try:
        await _events(fleet, kind, 230, 170, 110, 50)
        rule = await _rule(
            fleet,
            rule_type="pattern",
            conditions={"event_type": kind, "min_count": 4, "time_window_seconds": 300},
            check_interval_seconds=60,
        )
        async with CelerySessionLocal() as db:
            stored = await db.get(AlertRule, rule.id)
            stored.last_evaluated_at = datetime.now(UTC) - timedelta(seconds=60)
            await db.commit()

        assert (await _evaluate(fleet))["alerts_fired"] == 1
    finally:
        await _drop_events(fleet)


# ── release gate 05, ────────────────────────────────────────


async def test_one_old_high_sample_does_not_fire_a_held_rule(fleet):  # noqa: F811
    """Six minutes old, alone, against a five-minute duration: it began long enough
    ago and is recent enough, but one sample spans no time at all."""
    await _points(fleet, ("hot", 97.0, 360))
    await _rule(fleet, for_duration_seconds=300)

    assert (await _evaluate(fleet))["alerts_fired"] == 0


async def test_a_sample_stamped_in_the_future_is_not_the_latest_reading(fleet):  # noqa: F811
    await _points(fleet, ("hot", 20.0, 10), ("hot", 99.0, -120))
    await _rule(fleet)

    assert (await _evaluate(fleet))["alerts_fired"] == 0


async def test_a_read_that_fails_leaves_the_rule_due(fleet, monkeypatch):  # noqa: F811
    """A failed metric read is not "nothing breached": the rule is not marked
    evaluated, so the next pass reads it again instead of skipping its interval."""
    await _points(fleet, ("hot", 97.0, 10))
    rule = await _rule(fleet, check_interval_seconds=3600)

    class _Broken:
        async def __aenter__(self):
            raise ConnectionError("logdb down")

        async def __aexit__(self, *_exc):
            return False

    monkeypatch.setattr(AlertRuleService, "_logdb_factory", staticmethod(lambda: _Broken))
    assert (await _evaluate(fleet, due_only=True))["rules_evaluated"] == 0
    async with CelerySessionLocal() as db:
        assert (await db.get(AlertRule, rule.id)).last_evaluated_at is None

    monkeypatch.setattr(AlertRuleService, "_logdb_factory", staticmethod(get_logdb_celery_factory))
    assert (await _evaluate(fleet, due_only=True))["alerts_fired"] == 1


async def test_the_worker_reads_metrics_on_every_task_loop(fleet, monkeypatch):  # noqa: F811
    """Celery runs each task on an event loop of its own. With the service's own
    factory (not the fixture's), two passes on two loops both read the metric: a
    pooled connection from the first loop failed every read of the second."""
    monkeypatch.setattr(AlertRuleService, "_logdb_factory", REAL_LOGDB_FACTORY)
    monkeypatch.setattr(alert_tasks, "AsyncSessionLocal", CelerySessionLocal)

    async def _publish(_event):
        return None

    monkeypatch.setattr(
        "app.services.alert_rules.get_event_bus", lambda: SimpleNamespace(publish=_publish)
    )
    await _points(fleet, ("hot", 97.0, 10))
    rule = await _rule(fleet)

    for _ in range(2):
        async with CelerySessionLocal() as db:
            (await db.get(AlertRule, rule.id)).last_evaluated_at = None
            await db.commit()
        answer = await asyncio.to_thread(
            asyncio.run, alert_tasks._evaluate_alerts_for_org(str(fleet["org"]))
        )
        assert answer.get("rules_evaluated") == 1, answer

    (alert,) = await _alerts(fleet)
    assert alert.occurrence_count == 2, "the second loop read the metric too"


async def test_a_two_hour_rule_counts_a_burst_from_ninety_minutes_ago(fleet, events_table):  # noqa: F811
    kind = f"device.flap.{uuid4().hex[:8]}"
    try:
        await _events(fleet, kind, 5400, 5390, 5380)
        rule = await _rule(
            fleet,
            rule_type="pattern",
            conditions={"event_type": kind, "min_count": 3, "time_window_seconds": 60},
            check_interval_seconds=7200,
        )
        async with CelerySessionLocal() as db:
            (await db.get(AlertRule, rule.id)).last_evaluated_at = datetime.now(UTC) - timedelta(
                seconds=7200
            )
            await db.commit()

        assert (await _evaluate(fleet, due_only=True))["alerts_fired"] == 1
    finally:
        await _drop_events(fleet)


async def test_a_burst_committed_after_the_check_is_counted_once(fleet, events_table):  # noqa: F811
    """Stamped before the last check, committed after it (camera alarms are committed
    a batch at a time): the next check counts it. Later checks see the same events
    again and neither fire nor count them again, also once the alert is resolved."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        rule = await _rule(
            fleet,
            rule_type="pattern",
            conditions={"event_type": kind, "min_count": 3, "time_window_seconds": 60},
            check_interval_seconds=60,
            cooldown_seconds=0,
        )
        async with CelerySessionLocal() as db:
            (await db.get(AlertRule, rule.id)).last_evaluated_at = datetime.now(UTC) - timedelta(
                seconds=30
            )
            await db.commit()
        await _events(fleet, kind, 120, 115, 110)

        assert (await _evaluate(fleet))["alerts_fired"] == 1
        assert (await _evaluate(fleet))["alerts_fired"] == 0
        (alert,) = await _alerts(fleet)
        assert alert.occurrence_count == 1

        async with CelerySessionLocal() as db:
            (await db.get(Alert, alert.id)).status = AlertStatus.RESOLVED
            await db.commit()
        assert (await _evaluate(fleet))["alerts_fired"] == 0
        assert len(await _alerts(fleet)) == 1

        # New events after those: a new run, reported.
        await _events(fleet, kind, 20, 15, 10)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        assert len(await _alerts(fleet)) == 2
    finally:
        await _drop_events(fleet)


@pytest.mark.parametrize(
    ("stored", "ago", "due"),
    [
        pytest.param(90, 70, False, id="90 s is two minutes: not after 70 s"),
        pytest.param(90, 100, True, id="90 s is two minutes: due after 100 s"),
        pytest.param(80, 50, False, id="80 s is two minutes: not after 50 s"),
        pytest.param(120, 100, True, id="two minutes, the pass a few seconds early"),
        pytest.param(120, 95, False, id="two minutes: not after 95 s"),
    ],
)
def test_an_interval_is_counted_in_whole_minutes(stored, ago, due):
    now = datetime.now(UTC)
    rule = SimpleNamespace(
        last_evaluated_at=now - timedelta(seconds=ago), check_interval_seconds=stored
    )
    assert AlertRuleService._due(rule, now) is due


def test_the_api_takes_whole_minutes_and_a_duration_on_thresholds_only():
    base = {"name": "r", "conditions": {"metric": "device.cpu_usage", "operator": ">"}}
    with pytest.raises(ValidationError):
        AlertRuleCreate(**base, check_interval_seconds=90)
    with pytest.raises(ValidationError):
        AlertRuleUpdate(check_interval_seconds=150)
    assert AlertRuleCreate(**base, check_interval_seconds=120).check_interval_seconds == 120
    for kind in ("pattern", "anomaly"):
        with pytest.raises(ValidationError):
            AlertRuleCreate(**base, rule_type=kind, for_duration_seconds=300)
        assert AlertRuleCreate(**base, rule_type=kind).for_duration_seconds == 0
    assert AlertRuleCreate(**base, for_duration_seconds=300).for_duration_seconds == 300


async def test_an_update_keeps_a_duration_on_thresholds_only(fleet):  # noqa: F811
    from app.api.v1.endpoints import alert_rules as ep

    rule = await _rule(
        fleet,
        rule_type="pattern",
        conditions={"event_type": "device.flap", "min_count": 3},
        for_duration_seconds=300,  # stored before the API refused it
    )
    user = SimpleNamespace(id=None, organization_id=fleet["org"], is_site_limited=False)

    async with CelerySessionLocal() as db:
        with pytest.raises(HTTPException) as refused:
            await ep.update_alert_rule(
                rule.id, AlertRuleUpdate(for_duration_seconds=600), db=db, user=user
            )
        assert refused.value.status_code == 422

    # a rename cleared the stored duration; only a change of
    # the rule's type clears it.
    async with CelerySessionLocal() as db:
        await ep.update_alert_rule(rule.id, AlertRuleUpdate(name="renamed"), db=db, user=user)
    async with CelerySessionLocal() as db:
        stored = await db.get(AlertRule, rule.id)
        assert stored.name == "renamed" and stored.for_duration_seconds == 300

    async with CelerySessionLocal() as db:
        await ep.update_alert_rule(
            rule.id,
            AlertRuleUpdate(rule_type="anomaly", conditions={"metric": "device.cpu_usage"}),
            db=db,
            user=user,
        )
    async with CelerySessionLocal() as db:
        assert (await db.get(AlertRule, rule.id)).for_duration_seconds == 0

    async with CelerySessionLocal() as db:
        await ep.update_alert_rule(
            rule.id,
            AlertRuleUpdate(
                rule_type="threshold",
                conditions={"metric": "device.cpu_usage", "operator": ">", "value": 90},
                for_duration_seconds=600,
            ),
            db=db,
            user=user,
        )
    async with CelerySessionLocal() as db:
        assert (await db.get(AlertRule, rule.id)).for_duration_seconds == 600


# ── gate 05 ─────────────────────────────────────────────────────────


async def _pattern(fleet, kind: str, **fields) -> AlertRule:  # noqa: F811
    rule = await _rule(
        fleet,
        rule_type="pattern",
        conditions={"event_type": kind, "min_count": 3, "time_window_seconds": 60},
        check_interval_seconds=60,
        cooldown_seconds=fields.pop("cooldown_seconds", 0),
        **fields,
    )
    async with CelerySessionLocal() as db:
        (await db.get(AlertRule, rule.id)).last_evaluated_at = datetime.now(UTC) - timedelta(
            seconds=30
        )
        await db.commit()
    return rule


async def _set_alert(alert_id, **values) -> None:
    async with CelerySessionLocal() as db:
        row = await db.get(Alert, alert_id)
        for key, value in values.items():
            setattr(row, key, value)
        await db.commit()


async def test_a_held_breach_proved_by_a_sample_a_gap_before_the_duration_fires(fleet):  # noqa: F811
    """two high samples 930 and 350 seconds ago span 580 s, their gap
    is under ten minutes and the latest is fresh, but only 900 s of history was read,
    so the first was never seen."""
    await _points(fleet, ("hot", 95.0, 930), ("hot", 96.0, 350))
    await _rule(fleet, for_duration_seconds=300)

    assert (await _evaluate(fleet))["alerts_fired"] == 1


async def test_an_older_stretch_behind_a_long_gap_does_not_end_a_held_breach(fleet):  # noqa: F811
    """With the longer history, a high sample behind a gap wider than ten minutes is
    another run: the run that counts starts after the gap, and it is long enough."""
    await _points(
        fleet,
        ("hot", 95.0, 1750),
        ("hot", 95.0, 1050),
        ("hot", 96.0, 750),
        ("hot", 97.0, 450),
        ("hot", 98.0, 150),
    )
    await _rule(fleet, for_duration_seconds=600)

    assert (await _evaluate(fleet))["alerts_fired"] == 1


async def test_a_held_breach_past_the_first_thousand_series_fires(fleet, monkeypatch):  # noqa: F811
    """The latest-sample read stops at 1000 series; a held series past them was dropped.
    Here the first read stands for a cut-off list that misses the held series."""
    await _points(
        fleet,
        ("hot", 95.0, 700),
        ("hot", 96.0, 400),
        ("hot", 97.0, 100),
        ("cool", 20.0, 100),
    )
    await _rule(fleet, for_duration_seconds=500)
    real = AlertRuleService._latest_metric_series

    async def _cut_off(self, factory, rule, metric, scope, *, only=None, now=None):
        rows = await real(self, factory, rule, metric, scope, only=only, now=now)
        return rows if only is not None else [r for r in rows if r[3] == fleet["cool"]]

    monkeypatch.setattr(AlertRuleService, "_latest_metric_series", _cut_off)

    assert (await _evaluate(fleet))["alerts_fired"] == 1
    assert [a.device_id for a in await _alerts(fleet)] == [fleet["hot"]]


async def test_an_older_burst_committed_late_is_still_reported(fleet, events_table):  # noqa: F811
    """a burst ending at 12:08 was reported; a separate burst ending at
    12:03 was committed at 12:09. One watermark (the newest window's end) skipped it."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        await _pattern(fleet, kind)
        await _events(fleet, kind, 40, 35, 30)
        assert (await _evaluate(fleet))["alerts_fired"] == 1

        await _events(fleet, kind, 300, 295, 290)  # older, committed now
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        assert (await _evaluate(fleet))["alerts_fired"] == 0
        (alert,) = await _alerts(fleet)
        assert alert.occurrence_count == 2
    finally:
        await _drop_events(fleet)


async def test_the_count_told_is_the_new_bursts(fleet, events_table):  # noqa: F811
    """A ten-event burst was reported; a later three-event burst is told as three, not
    the ten still in the history."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        await _pattern(fleet, kind)
        await _events(fleet, kind, *range(400, 390, -1))
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        (first,) = await _alerts(fleet)
        assert first.details["event_count"] == 10
        await _set_alert(first.id, status=AlertStatus.RESOLVED)

        await _events(fleet, kind, 20, 15, 10)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        (second,) = [a for a in await _alerts(fleet) if a.id != first.id]
        assert second.details["event_count"] == 3
    finally:
        await _drop_events(fleet)


async def test_a_new_rule_does_not_report_a_burst_from_before_it(fleet, events_table):  # noqa: F811
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        await _events(fleet, kind, 600, 595, 590)
        await _pattern(fleet, kind, created_at=datetime.now(UTC) - timedelta(seconds=60))
        assert (await _evaluate(fleet))["alerts_fired"] == 0

        await _events(fleet, kind, 20, 15, 10)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
    finally:
        await _drop_events(fleet)


async def test_an_alert_from_before_runs_were_kept_is_not_reported_again(fleet, events_table):  # noqa: F811
    """An upgrade: the open alert has no reported runs; what it reported reached its
    last occurrence, so a burst before that is not counted again."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        rule = await _pattern(fleet, kind)
        await _events(fleet, kind, 300, 295, 290)
        async with CelerySessionLocal() as db:
            svc = AlertRuleService(db)
            stored = await db.get(AlertRule, rule.id)
            fingerprint = svc._generate_fingerprint(
                stored, {"site_id": fleet["site"], "event_type": kind}
            )
            # Its check counted the minute up to it (before 27.01 a pattern counted
            # its check interval), where the burst lies (12-18 a run of the
            # count told wholly before that window is not the alert's own).
            seen = datetime.now(UTC) - timedelta(seconds=250)
            db.add(
                Alert(
                    organization_id=fleet["org"],
                    rule_id=rule.id,
                    site_id=fleet["site"],
                    severity="critical",
                    title="before the upgrade",
                    message="3 events",
                    # As released alerts tell it (12-18 review): a run committed within
                    # the lateness allowance is taken as reported only with its count.
                    details={"event_type": kind, "event_count": 3, "min_count": 3},
                    fingerprint=fingerprint,
                    source="alert_engine",
                    fired_at=seen,
                    last_occurrence_at=seen,
                )
            )
            await db.commit()

        assert (await _evaluate(fleet))["alerts_fired"] == 0
        (alert,) = await _alerts(fleet)
        assert alert.occurrence_count == 1
    finally:
        await _drop_events(fleet)


async def test_a_burst_held_back_by_cooldown_is_not_reported_when_it_ends(fleet, events_table):  # noqa: F811
    """the run held back by the cooldown is marked on the alert that set
    it; once the cooldown is over it is not reported late, and a new burst is."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        await _pattern(fleet, kind, cooldown_seconds=300)
        await _events(fleet, kind, 100, 95, 90)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        (alert,) = await _alerts(fleet)
        await _set_alert(alert.id, status=AlertStatus.RESOLVED)

        await _events(fleet, kind, 40, 35, 30)
        assert (await _evaluate(fleet))["alerts_fired"] == 0, "held back by the cooldown"
        await _reported_before(alert.id, 25)  # the burst below comes after that check

        # The cooldown is over.
        await _set_alert(alert.id, fired_at=datetime.now(UTC) - timedelta(seconds=400))
        assert (await _evaluate(fleet))["alerts_fired"] == 0
        await _events(fleet, kind, 15, 10, 5)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
    finally:
        await _drop_events(fleet)


async def test_each_rule_is_due_by_the_clock_when_its_turn_comes(fleet, monkeypatch):  # noqa: F811
    """the due check used the pass's start, while each rule records its
    own check time: a one-minute rule behind slow rules ran every two minutes."""
    await _rule(fleet, check_interval_seconds=60)
    await _rule(fleet, check_interval_seconds=60)
    clocks: list[datetime] = []
    real_due = AlertRuleService._due.__func__

    def _due(cls, rule, now):
        clocks.append(now)
        return real_due(cls, rule, now)

    async def _slow(self, rule):
        await asyncio.sleep(0.3)
        return []

    monkeypatch.setattr(AlertRuleService, "_due", classmethod(_due))
    monkeypatch.setattr(AlertRuleService, "evaluate_rule", _slow)

    await _evaluate(fleet, due_only=True)

    # Each rule is checked when its turn comes, then again under its lock.
    assert len(clocks) == 4
    assert (clocks[2] - clocks[1]).total_seconds() >= 0.3


async def test_an_event_stamped_in_the_future_is_not_a_reading(fleet, events_table):  # noqa: F811
    """The threshold rule's event fallback (a metric nobody records) read events with
    no upper time bound."""
    kind = f"probe.latencyms.{uuid4().hex[:8]}"
    rule_conditions = {
        "metric": kind.replace("latencyms", "latency_ms"),
        "operator": ">",
        "value": 50,
    }
    try:
        now = datetime.now(UTC)
        async with get_logdb_celery_factory()() as logdb:
            logdb.add(
                EventRecord(
                    event_type=kind,
                    organization_id=fleet["org"],
                    site_id=fleet["site"],
                    timestamp=now + timedelta(seconds=300),
                    payload={"value": 99},
                )
            )
            await logdb.commit()
        await _rule(fleet, conditions=rule_conditions)
        assert (await _evaluate(fleet))["alerts_fired"] == 0
    finally:
        await _drop_events(fleet)


async def test_an_anomaly_does_not_read_a_sample_stamped_in_the_future(fleet):  # noqa: F811
    await _points(
        fleet,
        ("hot", 10.0, 600),
        ("hot", 12.0, 500),
        ("hot", 11.0, 400),
        ("hot", 10.0, 300),
        ("hot", 12.0, 200),
        ("hot", 11.0, 100),
        ("hot", 500.0, -300),
        ("hot", 500.0, -400),  # two in a row are an anomaly, were they read (E963)
    )
    await _rule(
        fleet,
        rule_type="anomaly",
        conditions={"metric": "device.cpu_usage", "std_dev_threshold": 3},
    )
    assert (await _evaluate(fleet))["alerts_fired"] == 0


# ── gate 11 ─────────────────────────────────────────────────────────


async def test_runs_marked_on_an_alert_keep_what_another_session_wrote(
    fleet,  # noqa: F811
    events_table,
    monkeypatch,
):
    """The runs a pattern reported were written over the alert's whole metadata from
    what the evaluator had read: a resolution committed meanwhile lost its pending
    announcement (never made), or one already made came back (made twice)."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        await _pattern(fleet, kind, cooldown_seconds=3600)
        await _events(fleet, kind, 100, 95, 90)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        (alert,) = await _alerts(fleet)
        await _reported_before(alert.id, 85)  # the burst below comes after that check

        real = AlertRuleService._fire_alert

        async def _resolved_meanwhile(self, rule, context):
            async with CelerySessionLocal() as other:
                await AlertRuleService(other).resolve_alert(alert.id, None)
                await other.commit()
            return await real(self, rule, context)

        monkeypatch.setattr(AlertRuleService, "_fire_alert", _resolved_meanwhile)
        await _events(fleet, kind, 40, 35, 30)
        assert (await _evaluate(fleet))["alerts_fired"] == 0  # cooldown: marked on it

        async with CelerySessionLocal() as db:
            row = await db.get(Alert, alert.id)
        assert row is not None and row.status == AlertStatus.RESOLVED
        assert row.extra_metadata[RESOLUTION_ANNOUNCE_KEY] == 0
        # Both checks' runs are written beside the resolution (one run where they
        # overlap, with the later check's time:).
        runs = [
            [datetime.fromisoformat(value) for value in run]
            for run in row.extra_metadata["pattern_runs"]
        ]
        assert max(run[1] for run in runs) - min(run[0] for run in runs) >= timedelta(seconds=50)
        assert max(run[2] for run in runs) > datetime.now(UTC) - timedelta(seconds=60)
    finally:
        await _drop_events(fleet)


# ── gate 05, ────────────────────────────────────────────────────────


async def test_a_new_rule_does_not_count_events_from_before_it(fleet, events_table):  # noqa: F811
    """a window ending after the rule was made reached back a window, so
    two events before it and one after it reached a count of three."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        await _events(fleet, kind, 50, 45)
        await _pattern(fleet, kind, created_at=datetime.now(UTC) - timedelta(seconds=40))
        await _events(fleet, kind, 20)
        assert (await _evaluate(fleet))["alerts_fired"] == 0
    finally:
        await _drop_events(fleet)


async def test_a_late_burst_is_reported_after_a_hundred_runs(fleet, events_table):  # noqa: F811
    """past 100 reported runs the oldest became a floor, and a separate
    burst older than that floor, committed later inside the lateness allowance, was
    taken as reported. Runs are kept for as long as a check reads them again."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        rule = await _rule(
            fleet,
            rule_type="pattern",
            conditions={"event_type": kind, "min_count": 1, "time_window_seconds": 1},
            check_interval_seconds=60,
            cooldown_seconds=0,
        )
        async with CelerySessionLocal() as db:
            (await db.get(AlertRule, rule.id)).last_evaluated_at = datetime.now(UTC) - timedelta(
                seconds=30
            )
            await db.commit()
        await _events(fleet, kind, *range(10, 212, 2))  # 101 runs, two seconds apart
        assert (await _evaluate(fleet))["alerts_fired"] == 1

        await _events(fleet, kind, 300)  # older, committed now
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        assert (await _evaluate(fleet))["alerts_fired"] == 0
        (alert,) = await _alerts(fleet)
        assert alert.occurrence_count == 2
    finally:
        await _drop_events(fleet)


def test_overlapping_runs_of_different_checks_take_the_check_of_the_one_ending_last():
    """Gate 05 merged with the later check's time, a window
    continuing the earlier run looked already reported, so runs of different checks
    were kept apart. kept apart, they filled the record and
    its floor. Overlapping runs are one run with the time of the check that reported
    the one ending last (``_run_reported`` answers alike:
    ``test_merged_runs_answer_as_the_runs_kept_apart``)."""
    now = datetime.now(UTC)

    def at(seconds):
        return now - timedelta(seconds=seconds)

    record = AlertRuleService._runs_record(
        (None, [(at(100), at(80), at(70)), (at(90), at(60), at(50))]),
        [(at(10), at(5), 3)],
        at(900),
        now,
        1.0,
    )

    assert record["pattern_runs"] == [
        [at(100).isoformat(), at(60).isoformat(), at(50).isoformat()],
        [at(10).isoformat(), at(5).isoformat(), now.isoformat()],
    ]


async def _unlabelled(fleet, *readings) -> None:  # noqa: F811
    """readings: (device key, value, seconds ago), recorded without labels (one hash)."""
    now = datetime.now(UTC)
    async with get_logdb_celery_factory()() as logdb:
        for key, value, ago in readings:
            logdb.add(
                MetricDataPoint(
                    time=now - timedelta(seconds=ago),
                    metric_name="device.cpu_usage",
                    labels_hash="0" * 16,
                    value=value,
                    labels={},
                    organization_id=fleet["org"],
                    site_id=fleet["site"],
                    device_id=fleet[key],
                )
            )
        await logdb.commit()


async def test_two_devices_without_labels_do_not_hold_a_breach_together(fleet):  # noqa: F811
    """two devices recorded without labels shared one labels hash, so
    a high sample of one 400 s ago and of the other 100 s ago held 300 s for neither."""
    await _unlabelled(fleet, ("hot", 95.0, 400), ("cool", 96.0, 100))
    await _rule(fleet, for_duration_seconds=300)

    assert (await _evaluate(fleet))["alerts_fired"] == 0

    await _unlabelled(fleet, ("cool", 97.0, 420))
    assert (await _evaluate(fleet))["alerts_fired"] == 1
    assert [a.device_id for a in await _alerts(fleet)] == [fleet["cool"]]


async def test_every_held_series_is_read_past_a_thousand(fleet):  # noqa: F811
    """the held series' latest samples were read with LIMIT 1000, so
    the 1001st held breach never fired."""
    now = datetime.now(UTC)
    async with get_logdb_celery_factory()() as logdb:
        for n in range(1001):
            for ago in (400, 100):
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
    rule = await _rule(fleet, for_duration_seconds=300)
    async with CelerySessionLocal() as db:
        svc = AlertRuleService(db)
        factory = svc._logdb_factory()
        held = await svc._sustained_series(factory, rule, "device.cpu_usage", ">", 90, None)
        rows = await svc._latest_metric_series(factory, rule, "device.cpu_usage", None, only=held)

    assert len(held) == 1001
    assert len({row[0] for row in rows}) == 1001


async def _slowed(monkeypatch, seconds: float) -> None:
    real = AlertRuleService.evaluate_rule

    async def _slow(self, rule):
        await asyncio.sleep(seconds)
        return await real(self, rule)

    monkeypatch.setattr(AlertRuleService, "evaluate_rule", _slow)


async def test_two_evaluations_at_once_report_a_burst_once(fleet, events_table, monkeypatch):  # noqa: F811
    """two passes over one rule at once (a slow scheduled pass and the
    next, or a user's evaluation) read the same check time and reported runs, and both
    reported the burst."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        await _pattern(fleet, kind)
        await _events(fleet, kind, 20, 15, 10)
        await _slowed(monkeypatch, 0.5)

        first, second = await asyncio.gather(_evaluate(fleet), _evaluate(fleet))

        assert first["alerts_fired"] + second["alerts_fired"] == 1
        (alert,) = await _alerts(fleet)
        assert alert.occurrence_count == 1
    finally:
        await _drop_events(fleet)


async def test_a_rule_checked_by_another_pass_meanwhile_is_not_checked_again(fleet, monkeypatch):  # noqa: F811
    """A scheduled pass that listed the rule before another pass committed its check
    reads the check time again under the rule's lock: not due, it is left."""
    await _rule(fleet, check_interval_seconds=300)
    real = AlertRuleService._take_rule
    calls = 0

    async def _late(self, rule, *, due_only, filters, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            await asyncio.sleep(1.0)  # the first pass has committed by now
        return await real(self, rule, due_only=due_only, filters=filters, **kwargs)

    monkeypatch.setattr(AlertRuleService, "_take_rule", _late)
    await _slowed(monkeypatch, 0.3)

    first, second = await asyncio.gather(
        _evaluate(fleet, due_only=True), _evaluate(fleet, due_only=True)
    )

    assert sorted([first["rules_evaluated"], second["rules_evaluated"]]) == [0, 1]


# ── gate 05, ────────────────────────────────────────────────────────


async def test_a_burst_counted_on_an_older_open_alert_is_not_reported_again(
    fleet,  # noqa: F811
    events_table,
):
    """a burst counted as an occurrence of an older open alert had its
    coverage written there, while the next check read the site's newest alert (a newer
    one, resolved): the burst was reported again. Coverage goes where it is read."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        rule = await _pattern(fleet, kind)
        async with CelerySessionLocal() as db:
            stored = await db.get(AlertRule, rule.id)
            stored.dedupe_window_seconds = 4 * 3600
            await db.commit()
            fingerprint = AlertRuleService(db)._generate_fingerprint(
                stored, {"site_id": fleet["site"], "event_type": kind}
            )
            now = datetime.now(UTC)
            for title, ago, state in (
                ("older, open", 7200, AlertStatus.FIRING),
                ("newer, resolved", 3600, AlertStatus.RESOLVED),
            ):
                db.add(
                    Alert(
                        organization_id=fleet["org"],
                        rule_id=rule.id,
                        site_id=fleet["site"],
                        severity="critical",
                        title=title,
                        message="3 events",
                        details={},
                        fingerprint=fingerprint,
                        source="alert_engine",
                        status=state,
                        fired_at=now - timedelta(seconds=ago),
                        last_occurrence_at=now - timedelta(seconds=ago),
                    )
                )
            await db.commit()
        await _events(fleet, kind, 20, 15, 10)

        await _evaluate(fleet)
        counts = {a.title: a.occurrence_count for a in await _alerts(fleet)}
        await _evaluate(fleet)

        assert {a.title: a.occurrence_count for a in await _alerts(fleet)} == counts
        assert len(await _alerts(fleet)) == 2, "no alert for a burst already counted"
    finally:
        await _drop_events(fleet)


async def test_the_coverage_kept_and_the_check_time_are_one_clock(
    fleet,  # noqa: F811
    events_table,
    monkeypatch,
):
    """the saved check time and the coverage cutoff were two clock
    readings; a burst ending between them was dropped from coverage and read again."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        rule = await _pattern(fleet, kind)
        await _events(fleet, kind, 20, 15, 10)
        kept_after: list[datetime] = []
        seen_at: list[datetime] = []
        real = AlertRuleService._runs_record

        def _spy(reported, new, keep_after, seen, window, extended=None, **kept):
            kept_after.append(keep_after)
            seen_at.append(seen)
            return real(reported, new, keep_after, seen, window, extended, **kept)

        monkeypatch.setattr(AlertRuleService, "_runs_record", staticmethod(_spy))
        await _evaluate(fleet)

        async with CelerySessionLocal() as db:
            checked = (await db.get(AlertRule, rule.id)).last_evaluated_at
        assert kept_after == [checked - timedelta(seconds=AlertRuleService._PATTERN_LATE_SECONDS)]
        assert seen_at == [checked]
    finally:
        await _drop_events(fleet)


@pytest.mark.parametrize(
    "change",
    [{"status": AlertRuleStatus.DISABLED}, {"for_duration_seconds": 600}],
    ids=["disabled meanwhile", "duration raised meanwhile"],
)
async def test_a_pass_evaluates_the_rule_as_it_is_when_its_turn_comes(
    fleet,  # noqa: F811
    monkeypatch,
    change,
):
    """a pass loaded the rule, waited behind other rules, and evaluated
    the conditions it had loaded after an operator disabled the rule or raised its
    duration. Under its lock the whole rule is read again."""
    await _points(fleet, ("hot", 40.0, 900), ("hot", 97.0, 10))
    rule = await _rule(fleet)
    real = AlertRuleService._take_rule

    async def _edited_meanwhile(self, listed, *, due_only, filters, **kwargs):
        async with CelerySessionLocal() as db:
            stored = await db.get(AlertRule, rule.id)
            for key, value in change.items():
                setattr(stored, key, value)
            await db.commit()
        return await real(self, listed, due_only=due_only, filters=filters, **kwargs)

    monkeypatch.setattr(AlertRuleService, "_take_rule", _edited_meanwhile)

    assert (await _evaluate(fleet))["alerts_fired"] == 0
    assert await _alerts(fleet) == []


@pytest.mark.parametrize("window", [86401, 172800, 0, -60, 600.5, True, "600"])
def test_a_pattern_window_the_worker_does_not_count_over_is_refused(window):
    """the API took a two-day window and the worker counted one day."""
    conditions = {"event_type": "camera.motion", "min_count": 2, "time_window_seconds": window}
    with pytest.raises(ValidationError, match="time_window_seconds"):
        AlertRuleCreate(name="r", rule_type="pattern", conditions=conditions)
    with pytest.raises(ValidationError, match="time_window_seconds"):
        AlertRuleUpdate(conditions=conditions)


def test_a_pattern_window_up_to_a_day_is_taken():
    conditions = {"event_type": "camera.motion", "min_count": 2, "time_window_seconds": 86400}
    assert AlertRuleCreate(name="r", rule_type="pattern", conditions=conditions).conditions == (
        conditions
    )
    assert AlertRuleUpdate(conditions={"event_type": "x"}).conditions == {"event_type": "x"}


# ── gate 05, ─────────────────────────────────────────


async def test_a_burst_grown_backwards_by_a_late_event_is_not_reported_again(
    fleet,  # noqa: F811
    events_table,
):
    """Three events in a minute fired the rule; the alert was resolved. An event
    stamped before them, committed late, made earlier windows of the same burst reach
    the count: the run grew backwards, nothing ended after what was reported, and it
    was reported again."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        await _pattern(fleet, kind)
        await _events(fleet, kind, 30, 20, 10)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        (alert,) = await _alerts(fleet)
        await _set_alert(alert.id, status=AlertStatus.RESOLVED, resolved_at=datetime.now(UTC))

        await _events(fleet, kind, 40)  # stamped before the burst, committed now

        assert (await _evaluate(fleet))["alerts_fired"] == 0
        (still,) = await _alerts(fleet)
        assert still.occurrence_count == alert.occurrence_count
    finally:
        await _drop_events(fleet)


async def test_a_rule_whose_interval_is_shortened_while_the_pass_runs_is_checked(
    fleet,  # noqa: F811
    monkeypatch,
):
    """The pass listed a five-minute rule checked two minutes ago; while earlier rules
    were checked an operator made it every minute. The listed copy said not due, and
    the rule waited out the old interval."""
    await _points(fleet, ("hot", 97.0, 10))
    target = await _rule(fleet, check_interval_seconds=300)
    async with CelerySessionLocal() as db:
        (await db.get(AlertRule, target.id)).last_evaluated_at = datetime.now(UTC) - timedelta(
            seconds=120
        )
        await db.commit()
    first = await _rule(fleet, created_at=datetime.now(UTC))  # listed first, never checked
    real = AlertRuleService.evaluate_rule

    async def _shortened_meanwhile(self, rule, *args, **kwargs):
        if rule.id == first.id:
            async with CelerySessionLocal() as db:
                (await db.get(AlertRule, target.id)).check_interval_seconds = 60
                await db.commit()
        return await real(self, rule, *args, **kwargs)

    monkeypatch.setattr(AlertRuleService, "evaluate_rule", _shortened_meanwhile)

    assert (await _evaluate(fleet, due_only=True))["rules_evaluated"] == 2


async def test_a_rule_whose_first_checks_failed_counts_from_when_it_was_made(
    fleet,  # noqa: F811
    events_table,
):
    """Made half an hour ago with a one-hour window; its first checks failed (the
    LogDB was down) and three events came twenty minutes ago. Taken as checked one
    cadence ago, the qualifying window was dropped and it never fired."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        await _rule(
            fleet,
            rule_type="pattern",
            conditions={"event_type": kind, "min_count": 3, "time_window_seconds": 3600},
            check_interval_seconds=60,
            created_at=datetime.now(UTC) - timedelta(seconds=1800),
        )
        await _events(fleet, kind, 1200, 1190, 1180)

        assert (await _evaluate(fleet))["alerts_fired"] == 1
    finally:
        await _drop_events(fleet)


@pytest.mark.parametrize("count", [3.5, 0, -1, True, "3", 2.0, None, 1_000_001, 2**53 + 1])
def test_a_pattern_count_that_is_not_a_whole_number_from_one_is_refused(count):
    """The worker took 3.5 as 3, one event fewer than asked, and anything unreadable
    as 1. A null on an edit is the route's to refuse, unless the stored rule holds
    that very null (``tests/services/test_alert_rule_kept_null_pattern_fields.py``)."""
    conditions = {"event_type": "camera.motion", "min_count": count}
    with pytest.raises(ValidationError, match="min_count"):
        AlertRuleCreate(name="r", rule_type="pattern", conditions=conditions)
    if count is None:
        AlertRuleUpdate(conditions=conditions)
        return
    with pytest.raises(ValidationError, match="min_count"):
        AlertRuleUpdate(conditions=conditions)


def test_a_pattern_count_from_one_is_taken():
    for conditions in (
        {"event_type": "x", "min_count": 1},
        {"event_type": "x"},
        {"event_type": "x", "min_count": 1_000_000},
    ):
        assert AlertRuleCreate(name="r", rule_type="pattern", conditions=conditions)
        assert AlertRuleUpdate(conditions=conditions)


@pytest.mark.parametrize(
    ("conditions", "counted"),
    [
        ({}, 1),
        ({"min_count": 3}, 3),
        ({"min_count": 3.5}, 4),
        ({"min_count": "3"}, 3),
        ({"min_count": 0}, 1),
        ({"min_count": None}, None),
        ({"min_count": "x"}, None),
        ({"min_count": True}, None),
        ({"min_count": float("nan")}, None),
    ],
)
def test_a_stored_count_is_never_read_lower_than_it_says(conditions, counted):
    """No count is 1; a stored null, like anything else that is no number, is not
    counted (it fired on one)."""
    assert AlertRuleService._pattern_min_count(conditions) == counted


@pytest.mark.parametrize(
    ("stored", "window"),
    [
        ("absent", 120.0),
        # a stored null read as no window, the interval.
        (None, None),
        (60, 60.0),
        (60.5, 60.5),
        # under a second, the runs kept outgrew their bound;
        # counted over a second, it fired on events farther apart. Not counted.
        (0.5, None),
        (0.999, None),
        (1, 1.0),
        # written to six places, 59.9999999 s was
        # counted over 60 s. Rounded down to whole microseconds, never up.
        (59.9999999, 59.999999),
        (60.1, 60.1),
        (1.0000009, 1.0),
        (0.9999999, None),
        ("90", 90.0),
        (0, None),
        (-5, None),
        ("x", None),
        (True, None),
        (float("nan"), None),
        (200000, 86400.0),
    ],
)
def test_a_stored_window_is_counted_as_it_says(stored, window):
    """60.5 s was counted as 60 (a burst over 60.25 s
    missed) and 0.5 s as the whole interval (a slow burst fired)."""
    conditions = {"event_type": "x"} if stored == "absent" else {"time_window_seconds": stored}
    rule = AlertRule(conditions=conditions, check_interval_seconds=120)
    assert AlertRuleService._pattern_window_seconds(rule) == window


def test_a_pattern_window_given_as_null_is_left_to_the_route():
    """An edit may keep a stored null (gate 05): the update model lets a null
    through and the route refuses it unless the stored rule holds that very null
    (``tests/services/test_alert_rule_kept_null_pattern_fields.py``). Any other value
    that is no window is still refused here."""
    conditions = {"event_type": "camera.motion", "time_window_seconds": None}
    AlertRuleUpdate(conditions=conditions)
    with pytest.raises(ValidationError, match="time_window_seconds"):
        AlertRuleUpdate(conditions={**conditions, "time_window_seconds": 0.5})


async def test_a_stored_fractional_window_counts_a_burst_inside_it(
    fleet,  # noqa: F811
    events_table,
):
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        await _rule(
            fleet,
            rule_type="pattern",
            conditions={"event_type": kind, "min_count": 3, "time_window_seconds": 60.5},
            check_interval_seconds=300,
        )
        await _events(fleet, kind, 80.25, 50, 20)

        assert (await _evaluate(fleet))["alerts_fired"] == 1
    finally:
        await _drop_events(fleet)


async def test_a_stored_fractional_count_does_not_fire_one_event_early(
    fleet,  # noqa: F811
    events_table,
):
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        await _rule(
            fleet,
            rule_type="pattern",
            conditions={"event_type": kind, "min_count": 3.5, "time_window_seconds": 60},
            check_interval_seconds=60,
        )
        await _events(fleet, kind, 30, 20, 10)

        assert (await _evaluate(fleet))["alerts_fired"] == 0
    finally:
        await _drop_events(fleet)


# ── gate 05, what a sample is, what a scope names, when an alert fired ──


async def test_a_sample_that_is_no_number_does_not_hold_a_breach(fleet):  # noqa: F811
    """PostgreSQL orders NaN above every number: 95, NaN and 97, each 450 s apart,
    held a 900 s breach above 90 that the two readings, 900 s apart, do not."""
    await _points(fleet, ("hot", 95.0, 1000), ("hot", float("nan"), 550), ("hot", 97.0, 100))
    await _rule(fleet, for_duration_seconds=900)

    assert (await _evaluate(fleet))["alerts_fired"] == 0


async def test_the_latest_reading_is_the_latest_number(fleet):  # noqa: F811
    await _points(fleet, ("hot", 97.0, 60), ("hot", float("nan"), 10))
    await _rule(fleet)

    assert (await _evaluate(fleet))["alerts_fired"] == 1


@pytest_asyncio.fixture
async def groups(fleet):  # noqa: F811
    """Device groups made by a test, removed after it (the fleet's site goes after)."""
    from app.models.enterprise import DeviceGroup

    made: list = []
    yield made
    async with CelerySessionLocal() as db:
        await db.execute(delete(DeviceGroup).where(DeviceGroup.id.in_(made)))
        await db.commit()


async def _group(fleet, groups, *keys: str, name: str = "g"):  # noqa: F811
    from app.models.enterprise import DeviceGroup, DeviceGroupMembership

    async with CelerySessionLocal() as db:
        group = DeviceGroup(organization_id=fleet["org"], site_id=fleet["site"], name=name)
        db.add(group)
        await db.flush()
        for key in keys:
            db.add(DeviceGroupMembership(device_id=fleet[key], group_id=group.id))
        await db.commit()
        groups.append(group.id)
        return group.id


async def test_a_device_group_rule_reads_only_its_members(fleet, groups):  # noqa: F811
    """Its sites alone let a rule for one device fire on another at the same site."""
    group = await _group(fleet, groups, "cool")
    await _points(fleet, ("hot", 97.0, 30), ("cool", 40.0, 30))
    await _rule(fleet, scope="device_group", scope_ids=[str(group)])

    assert (await _evaluate(fleet))["alerts_fired"] == 0

    await _points(fleet, ("cool", 98.0, 5))
    assert (await _evaluate(fleet))["alerts_fired"] == 1
    assert [a.device_id for a in await _alerts(fleet)] == [fleet["cool"]]


async def test_a_group_rule_ignores_another_group_at_the_same_site(fleet, groups):  # noqa: F811
    """Release gate 12: a group was once read as its site, so a threshold crossed only by
    a device of another group at that site raised the rule's incident."""
    watched = await _group(fleet, groups, "cool", name="watched")
    await _group(fleet, groups, "hot", name="other")
    await _rule(fleet, scope="device_group", scope_ids=[str(watched)])
    await _points(fleet, ("hot", 97.0, 30), ("cool", 40.0, 30))

    assert (await _evaluate(fleet))["alerts_fired"] == 0
    assert await _alerts(fleet) == []


async def _device_events(fleet, event_type: str, key: str, *seconds_ago: float) -> None:  # noqa: F811
    now = datetime.now(UTC)
    async with get_logdb_celery_factory()() as logdb:
        for ago in seconds_ago:
            logdb.add(
                EventRecord(
                    event_type=event_type,
                    organization_id=fleet["org"],
                    site_id=fleet["site"],
                    timestamp=now - timedelta(seconds=ago),
                    payload={"device_id": str(fleet[key])},
                )
            )
        await logdb.commit()


@pytest.mark.parametrize("scope", ["device", "device_group"])
async def test_a_device_pattern_rule_counts_only_its_devices_events(
    fleet,  # noqa: F811
    events_table,
    groups,
    scope,
):
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        ids = (
            [str(fleet["cool"])]
            if scope == "device"
            else [str(await _group(fleet, groups, "cool"))]
        )
        await _rule(
            fleet,
            rule_type="pattern",
            conditions={"event_type": kind, "min_count": 3, "time_window_seconds": 60},
            check_interval_seconds=60,
            scope=scope,
            scope_ids=ids,
        )
        await _device_events(fleet, kind, "hot", 30, 20, 10)
        assert (await _evaluate(fleet))["alerts_fired"] == 0

        await _device_events(fleet, kind, "cool", 9, 8, 7)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
    finally:
        await _drop_events(fleet)


async def test_an_alert_fired_is_as_old_as_the_check_that_fired_it(fleet):  # noqa: F811
    """``fired_at`` was the transaction's start: an alert fired 45 s into a pass was
    45 s old at once, and dedupe and cooldown measure from it."""
    await _points(fleet, ("hot", 97.0, 30))
    await _rule(fleet)
    async with CelerySessionLocal() as db:
        await db.execute(text("SELECT 1"))  # the transaction begins here
        await asyncio.sleep(0.3)
        assert (await AlertRuleService(db).evaluate_all_rules(fleet["org"]))["alerts_fired"] == 1
        await db.commit()

    (alert,) = await _alerts(fleet)
    assert alert.fired_at == alert.last_occurrence_at


# ── gate 11, what a check saw clear ────────────────────────────────


async def _open_alert(
    fleet,  # noqa: F811
    rule,
    context: dict,
    quiet_for: float = 1000,
    *,
    born: str = "metric",
    series: list[str] | None = None,
) -> Alert:
    """An open alert of ``rule`` last seen ``quiet_for`` seconds ago, with the
    fingerprint the evaluator gives ``context``, as the path that fired it (``born``)
    left it: the metric path's or an anomaly's with the series that breached recorded
    (``series``; by default its device's own, as ``_points`` writes it), the event
    path's with none."""
    now = datetime.now(UTC)
    device, site = context.get("device_id"), context.get("site_id")
    if series is None:
        series = [
            f"{device or ''}|{site or ''}|{str(device).replace('-', '')[:16] if device else ''}"
        ]
    details = {
        "metric": {"source": METRIC_SOURCE},
        "anomaly": {"z_score": 5.0},
        "event": {"event_id": str(uuid4())},
    }[born]
    async with CelerySessionLocal() as db:
        alert = Alert(
            organization_id=fleet["org"],
            rule_id=rule.id,
            site_id=context.get("site_id"),
            device_id=context.get("device_id"),
            severity="warning",
            title=f"[WARNING] {rule.name}",
            message="seen",
            fingerprint=AlertRuleService(db)._generate_fingerprint(rule, context),
            status=AlertStatus.FIRING,
            fired_at=now - timedelta(seconds=quiet_for + 60),
            last_occurrence_at=now - timedelta(seconds=quiet_for),
            details=details,
            extra_metadata={} if born == "event" else {BREACH_SERIES_KEY: series},
        )
        db.add(alert)
        await db.commit()
        return alert


async def _meta(alert: Alert) -> dict:
    async with CelerySessionLocal() as db:
        return (await db.get(Alert, alert.id)).extra_metadata or {}


async def _auto_resolve(fleet) -> int:  # noqa: F811
    async with CelerySessionLocal() as db:
        resolved = await AlertRuleService(db).auto_resolve_alerts(fleet["org"])
        await db.commit()
    return resolved


def _cpu(fleet, key) -> dict:  # noqa: F811
    return {
        "site_id": fleet["site"],
        "device_id": fleet[key] if key else None,
        "metric": "device.cpu_usage",
    }


async def test_a_check_sees_clear_only_a_subject_it_read_clear(fleet):  # noqa: F811
    """a rule-wide check time stood for every alert, so a check that
    never read an alert's device (cut off, not reporting) resolved it. A device is seen
    clear when every series of it read clear; one with no sample is not."""
    await _points(fleet, ("cool", 20.0, 60), ("hot", 95.0, 60))
    async with get_logdb_celery_factory()() as logdb:  # hot's second series: clear
        logdb.add(
            MetricDataPoint(
                time=datetime.now(UTC) - timedelta(seconds=60),
                metric_name="device.cpu_usage",
                labels_hash="f" * 16,
                value=20.0,
                labels={"core": "1"},
                organization_id=fleet["org"],
                site_id=fleet["site"],
                device_id=fleet["hot"],
            )
        )
        await logdb.commit()
    # Held for ten minutes: hot's breach does not fire (no new occurrence on it).
    rule = await _rule(fleet, for_duration_seconds=600)
    cool = await _open_alert(fleet, rule, _cpu(fleet, "cool"))
    hot = await _open_alert(fleet, rule, _cpu(fleet, "hot"))
    unread = await _open_alert(fleet, rule, _cpu(fleet, None))

    assert (await _evaluate(fleet))["alerts_fired"] == 0

    assert CLEAR_SEEN_KEY in await _meta(cool)
    assert CLEAR_SEEN_KEY not in await _meta(hot)
    assert CLEAR_SEEN_KEY not in await _meta(unread)
    assert await _auto_resolve(fleet) == 1


async def test_a_check_with_no_logdb_is_no_evidence(fleet, monkeypatch):  # noqa: F811
    await _points(fleet, ("cool", 20.0, 60))
    rule = await _rule(fleet)
    cool = await _open_alert(fleet, rule, _cpu(fleet, "cool"))
    monkeypatch.setattr(AlertRuleService, "_logdb_factory", staticmethod(lambda: None))

    await _evaluate(fleet)

    assert CLEAR_SEEN_KEY not in await _meta(cool)
    assert await _auto_resolve(fleet) == 0


async def test_the_check_that_fires_an_alert_is_not_its_recovery(fleet):  # noqa: F811
    """a new alert's occurrence was the database's now(), the start of
    the evaluator's transaction, before the check began; the check that fired it then
    stood as a later clean check."""
    await _points(fleet, ("hot", 95.0, 60))
    rule = await _rule(fleet)

    assert (await _evaluate(fleet))["alerts_fired"] == 1

    (alert,) = await _alerts(fleet)
    async with CelerySessionLocal() as db:
        checked = (await db.get(AlertRule, rule.id)).last_evaluated_at
    assert alert.last_occurrence_at >= checked
    assert CLEAR_SEEN_KEY not in (alert.extra_metadata or {})


async def test_a_pattern_alert_is_seen_clear_only_without_a_qualifying_window(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        await _pattern(fleet, kind)
        await _events(fleet, kind, 20, 15, 10)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        (alert,) = await _alerts(fleet)

        # Checked again: the burst is reported (no new occurrence), still in range.
        assert (await _evaluate(fleet))["alerts_fired"] == 0
        assert CLEAR_SEEN_KEY not in await _meta(alert)

        await _drop_events(fleet)
        await _evaluate(fleet)
        assert CLEAR_SEEN_KEY in await _meta(alert)
    finally:
        await _drop_events(fleet)


async def test_an_anomaly_alert_is_seen_clear_on_a_normal_latest_sample(fleet):  # noqa: F811
    await _points(
        fleet,
        ("hot", 10.0, 600),
        ("hot", 12.0, 500),
        ("hot", 11.0, 400),
        ("hot", 13.0, 300),
        ("hot", 12.0, 60),
    )
    rule = await _rule(
        fleet,
        rule_type="anomaly",
        conditions={"metric": "device.cpu_usage", "std_dev_threshold": 3},
    )
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        born="anomaly",
        series=[_series(fleet, "hot", _own_hash(fleet, "hot"))],
    )

    assert (await _evaluate(fleet))["alerts_fired"] == 0
    assert CLEAR_SEEN_KEY in await _meta(alert)


async def test_a_threshold_read_from_events_sees_a_subject_clear(fleet, events_table):  # noqa: F811
    """A threshold on a name that is not a recorded metric reads events with a value:
    a subject whose events in the window are all clear was seen clear."""
    rule = await _rule(fleet, conditions={"metric": "probe.rtt", "operator": ">", "value": 90})
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "device_id": None, "metric": "probe.rtt"},
        born="event",
    )
    try:
        async with get_logdb_celery_factory()() as logdb:
            logdb.add(
                EventRecord(
                    event_type="probe.rtt",
                    organization_id=fleet["org"],
                    site_id=fleet["site"],
                    timestamp=datetime.now(UTC) - timedelta(seconds=30),
                    payload={"value": 20},
                )
            )
            await logdb.commit()

        assert (await _evaluate(fleet))["alerts_fired"] == 0
        assert CLEAR_SEEN_KEY in await _meta(alert)
    finally:
        await _drop_events(fleet)


async def test_an_occurrence_after_the_check_began_is_not_seen_clear(fleet, monkeypatch):  # noqa: F811
    """Something else records an occurrence while the check runs (a plugin's own alert
    path takes no rule lock): the check began before it, so its clear reading says
    nothing about that occurrence."""
    await _points(fleet, ("cool", 20.0, 60))
    rule = await _rule(fleet)
    cool = await _open_alert(fleet, rule, _cpu(fleet, "cool"))
    real = AlertRuleService._see_clear_metrics

    async def _seen_meanwhile(self, *args, **kwargs):
        await real(self, *args, **kwargs)
        await _set_alert(cool.id, last_occurrence_at=datetime.now(UTC))

    monkeypatch.setattr(AlertRuleService, "_see_clear_metrics", _seen_meanwhile)
    await _evaluate(fleet)

    assert CLEAR_SEEN_KEY not in await _meta(cool)


# ── gate 11, a breach seen, a series gone, a site of its own ─────────


def _series(fleet, key: str, labels_hash: str) -> str:  # noqa: F811
    """The evaluator's key of one series (``_series_key``)."""
    return f"{fleet[key]}|{fleet['site']}|{labels_hash}"


def _own_hash(fleet, key: str) -> str:  # noqa: F811
    """The labels hash ``_points`` gives a device's samples."""
    return str(fleet[key]).replace("-", "")[:16]


async def _series_point(fleet, key: str, labels_hash: str, value: float, ago: float) -> None:  # noqa: F811
    async with get_logdb_celery_factory()() as logdb:
        logdb.add(
            MetricDataPoint(
                time=datetime.now(UTC) - timedelta(seconds=ago),
                metric_name="device.cpu_usage",
                labels_hash=labels_hash,
                value=value,
                labels={"core": labels_hash[:1]},
                organization_id=fleet["org"],
                site_id=fleet["site"],
                device_id=fleet[key],
            )
        )
        await logdb.commit()


async def _went_off(
    fleet,  # noqa: F811
    value: float,
    ago: float,
    labels_hash: str | None = None,
) -> None:
    """A series of ``hot`` that read as the others do until its two newest readings: both
    ``value``, the newest ``ago`` seconds old. One that has read so since its first has a
    level of its own, and a single one is judged by the next (E963)."""
    own = labels_hash or _own_hash(fleet, "hot")
    for reading, earlier in ((12.0, 60), (13.0, 40), (value, 2), (value, 0)):
        await _series_point(fleet, "hot", own, reading, ago + earlier)


#: Another device's ordinary readings: one device's jump is three deviations off only
#: among enough of them.
_ORDINARY = [("cool", 10.0 + i % 4, 300 + i * 20) for i in range(32)]


async def test_a_normal_anomaly_sample_clears_only_its_own_sites_alert(fleet):  # noqa: F811
    """the latest sample's site was known, and every open
    alert of the rule was marked clear: a normal sample at one site resolved another
    site's anomaly, one that had stopped reporting."""
    await _points(
        fleet,
        ("hot", 10.0, 600),
        ("hot", 12.0, 500),
        ("hot", 11.0, 400),
        ("hot", 13.0, 300),
        ("hot", 12.0, 60),
    )
    rule = await _rule(
        fleet,
        rule_type="anomaly",
        conditions={"metric": "device.cpu_usage", "std_dev_threshold": 3},
    )
    here = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        born="anomaly",
        series=[_series(fleet, "hot", _own_hash(fleet, "hot"))],
    )
    elsewhere = await _open_alert(
        fleet,
        rule,
        {"site_id": None, "metric": "device.cpu_usage"},
        born="anomaly",
        series=[f"{uuid4()}||{'b' * 16}"],
    )

    assert (await _evaluate(fleet))["alerts_fired"] == 0

    assert CLEAR_SEEN_KEY in await _meta(here)
    assert CLEAR_SEEN_KEY not in await _meta(elsewhere)


async def test_a_breach_that_has_not_fired_yet_takes_back_an_earlier_clear_mark(fleet):  # noqa: F811
    """an alert seen clear five minutes ago, then a breach not
    yet held for the rule's ten minutes: nothing fired, the old mark stayed recent,
    and the alert resolved with its subject breaching. (An alert fired without its
    series recorded is not judged since it resolves by hand.)"""
    rule = await _rule(fleet, for_duration_seconds=600)
    hot = await _open_alert(fleet, rule, _cpu(fleet, "hot"))
    earlier = (datetime.now(UTC) - timedelta(seconds=300)).timestamp()
    await _set_alert(
        hot.id,
        extra_metadata={
            **await _meta(hot),
            CLEAR_SEEN_KEY: earlier,
            CLEAR_BASIS_KEY: evidence_basis(rule),
        },
    )
    await _points(fleet, ("hot", 95.0, 60))

    assert (await _evaluate(fleet))["alerts_fired"] == 0

    meta = await _meta(hot)
    assert CLEAR_SEEN_KEY not in meta
    assert meta[BREACH_SERIES_KEY] == [_series(fleet, "hot", _own_hash(fleet, "hot"))]
    assert await _auto_resolve(fleet) == 0


async def test_a_series_that_breached_and_stopped_reporting_is_not_seen_clear(fleet):  # noqa: F811
    """one core breached and stopped reporting while another
    kept reporting normal values; the device's alert resolved on the other core. Its
    alert resolves once the series that breached reads clear again."""
    gone = "a" * 16
    rule = await _rule(fleet)
    hot = await _open_alert(fleet, rule, _cpu(fleet, "hot"))
    await _set_alert(hot.id, extra_metadata={BREACH_SERIES_KEY: [_series(fleet, "hot", gone)]})
    await _points(fleet, ("hot", 20.0, 60))  # another series of the device, clear

    await _evaluate(fleet)

    assert CLEAR_SEEN_KEY not in await _meta(hot)
    assert await _auto_resolve(fleet) == 0

    await _series_point(fleet, "hot", gone, 20.0, 30)  # the one that breached, clear
    await _evaluate(fleet)

    assert CLEAR_SEEN_KEY in await _meta(hot)
    assert await _auto_resolve(fleet) == 1


async def test_an_alert_fired_records_the_series_that_breached(fleet):  # noqa: F811
    await _points(fleet, ("hot", 95.0, 60))
    await _rule(fleet)

    assert (await _evaluate(fleet))["alerts_fired"] == 1

    (alert,) = await _alerts(fleet)
    assert alert.extra_metadata[BREACH_SERIES_KEY] == [
        _series(fleet, "hot", _own_hash(fleet, "hot"))
    ]


async def test_a_pattern_alert_is_not_clear_while_its_window_still_qualifies(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """three events within the rule's hour, 30 minutes ago,
    still qualify; their windows had left the range a check replays, and the alert
    was seen clear. The window ending now decides."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        rule = await _rule(
            fleet,
            rule_type="pattern",
            conditions={"event_type": kind, "min_count": 3, "time_window_seconds": 3600},
        )
        await _set_rule(rule.id, last_evaluated_at=datetime.now(UTC) - timedelta(seconds=30))
        alert = await _open_alert(fleet, rule, {"site_id": fleet["site"], "event_type": kind})
        await _events(fleet, kind, 1800, 1790, 1780)

        assert (await _evaluate(fleet))["alerts_fired"] == 0
        assert CLEAR_SEEN_KEY not in await _meta(alert)

        await _drop_events(fleet)
        await _events(fleet, kind, 1800, 1790)  # two: short of the count
        await _evaluate(fleet)
        assert CLEAR_SEEN_KEY in await _meta(alert)
    finally:
        await _drop_events(fleet)


async def test_a_pattern_window_counts_nothing_from_before_the_rule(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """Gate 11 the window ending now starts no earlier than the rule: events
    from before it was made neither fire it nor hold its alert open."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        rule = await _rule(
            fleet,
            rule_type="pattern",
            conditions={"event_type": kind, "min_count": 3, "time_window_seconds": 3600},
        )
        now = datetime.now(UTC)
        await _set_rule(
            rule.id,
            created_at=now - timedelta(seconds=600),
            last_evaluated_at=now - timedelta(seconds=30),
        )
        alert = await _open_alert(fleet, rule, {"site_id": fleet["site"], "event_type": kind})
        await _events(fleet, kind, 1800, 1790, 1780)  # in the hour, before the rule

        assert (await _evaluate(fleet))["alerts_fired"] == 0
        assert CLEAR_SEEN_KEY in await _meta(alert)
    finally:
        await _drop_events(fleet)


async def _reported_before(alert_id, seconds: int) -> None:
    """The runs kept on ``alert_id`` as reported by a check ``seconds`` ago. A test's
    events are stamped a few seconds before now: after a check, they would read as late
    events of the burst it reported, not as a new burst."""
    async with CelerySessionLocal() as db:
        alert = await db.get(Alert, alert_id)
        meta = dict(alert.extra_metadata or {})
        at = (datetime.now(UTC) - timedelta(seconds=seconds)).isoformat()
        meta["pattern_runs"] = [[run[0], run[1], at] for run in meta.get("pattern_runs") or []]
        alert.extra_metadata = meta
        await db.commit()


async def _set_rule(rule_id, **values) -> None:
    async with CelerySessionLocal() as db:
        row = await db.get(AlertRule, rule_id)
        for key, value in values.items():
            setattr(row, key, value)
        await db.commit()


# ── gate 05, ────────────────────────────────────────


def _runs_at(now):
    def at(seconds):
        return now - timedelta(seconds=seconds)

    return at


def test_a_late_event_that_extends_a_reported_burst_is_not_reported_again():
    """Events at 0, 10 and 20 s reported by the check at 30 s; an event stamped 25 s
    committed late made the same burst's windows end at 25 s. It was reported again."""
    now = datetime.now(UTC)
    at = _runs_at(now)
    reported = (None, [(at(80), at(80), at(70))])  # windows ending at 20 s, seen at 30 s

    assert AlertRuleService._run_reported((at(80), at(75), 4), reported, 60)
    # A run that goes on after the check that reported it is new.
    assert not AlertRuleService._run_reported((at(80), at(65), 4), reported, 60)
    # A burst of its own, more than a window after the reported one, is new.
    assert not AlertRuleService._run_reported((at(73), at(72), 3), reported, 5)


def test_a_run_kept_without_its_check_time_is_taken_as_seen_at_its_end():
    now = datetime.now(UTC)
    at = _runs_at(now)
    alert = Alert(extra_metadata={"pattern_runs": [[at(80).isoformat(), at(80).isoformat()]]})

    floor, runs = AlertRuleService._reported_runs(alert)

    assert runs == [(at(80), at(80), at(80))]
    assert not AlertRuleService._run_reported((at(80), at(75), 4), (floor, runs), 60)


def test_a_later_check_s_run_ending_last_gives_the_merged_run_its_check_time():
    """a run this check reports over an earlier check's run, ending later,
    is merged with it, with this check's time (kept them apart)."""
    now = datetime.now(UTC)
    at = _runs_at(now)

    record = AlertRuleService._runs_record(
        (None, [(at(100), at(80), at(70))]), [(at(85), at(40), 5)], at(900), at(30), 1.0
    )

    assert record["pattern_runs"] == [
        [at(100).isoformat(), at(40).isoformat(), at(30).isoformat()],
    ]


async def test_a_pattern_turned_on_again_counts_nothing_from_while_it_was_off(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """disabled for ten minutes and enabled again, the rule
    reported a burst from while it was off."""
    from app.api.v1.endpoints import alert_rules as ep

    kind = f"camera.motion.{uuid4().hex[:8]}"
    user = SimpleNamespace(id=None, organization_id=fleet["org"], is_site_limited=False)
    try:
        rule = await _pattern(fleet, kind, status="disabled")
        await _events(fleet, kind, 300, 290, 280)  # while it was off

        async with CelerySessionLocal() as db:
            await ep.update_alert_rule(rule.id, AlertRuleUpdate(status="active"), db=db, user=user)
        async with CelerySessionLocal() as db:
            stored = await db.get(AlertRule, rule.id)
            assert stored.enabled_at is not None
            assert datetime.now(UTC) - stored.enabled_at < timedelta(seconds=60)
        # Turned on a minute ago: the events stamped below come after.
        await _set_rule(rule.id, enabled_at=datetime.now(UTC) - timedelta(seconds=60))

        assert (await _evaluate(fleet))["alerts_fired"] == 0

        await _events(fleet, kind, 30, 20, 10)  # after it was turned on
        assert (await _evaluate(fleet))["alerts_fired"] == 1
    finally:
        await _drop_events(fleet)


async def test_an_open_pattern_alert_is_judged_on_the_events_since_it_was_turned_on(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """A pattern turned on again judges its open alert on the events since: a burst from
    while it was off does not keep the alert breaching."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        rule = await _pattern(fleet, kind)
        await _set_rule(rule.id, created_at=datetime.now(UTC) - timedelta(seconds=600))
        alert = await _open_alert(fleet, rule, {"site_id": fleet["site"], "event_type": kind})
        await _events(fleet, kind, 50, 45, 40)  # while it was off
        await _set_rule(rule.id, enabled_at=datetime.now(UTC) - timedelta(seconds=30))

        assert (await _evaluate(fleet))["alerts_fired"] == 0
        assert CLEAR_SEEN_KEY in await _meta(alert)
    finally:
        await _drop_events(fleet)


async def test_a_rule_saved_while_on_keeps_when_it_was_turned_on(fleet):  # noqa: F811
    from app.api.v1.endpoints import alert_rules as ep

    rule = await _rule(fleet)
    user = SimpleNamespace(id=None, organization_id=fleet["org"], is_site_limited=False)

    async with CelerySessionLocal() as db:
        await ep.update_alert_rule(
            rule.id, AlertRuleUpdate(status="active", name="still on"), db=db, user=user
        )
    async with CelerySessionLocal() as db:
        assert (await db.get(AlertRule, rule.id)).enabled_at is None


@pytest.mark.parametrize(
    ("types", "fires"),
    [
        (None, True),
        (["switch"], True),
        (["Switch ", "ap"], True),
        (["access_point"], False),
        (["ap"], False),
        (["no such type"], False),
    ],
)
async def test_a_rule_reads_only_the_device_types_it_names(fleet, types, fires):  # noqa: F811
    """an organization-wide rule for switches fired on an
    access point: ``device_types`` was never read."""
    await _rule(fleet, device_types=types)
    await _points(fleet, ("hot", 95.0, 60))  # a switch

    assert (await _evaluate(fleet))["alerts_fired"] == (1 if fires else 0)


@pytest.mark.parametrize("scope", ["site", "device", "device_group", "no such scope"])
async def test_a_targeted_scope_that_names_nothing_reads_nothing(fleet, scope):  # noqa: F811
    """a site rule naming no site evaluated organization-wide."""
    await _rule(fleet, scope=scope, scope_ids=[])
    await _points(fleet, ("hot", 95.0, 60))

    assert (await _evaluate(fleet))["alerts_fired"] == 0


async def test_an_organization_rule_reads_the_organization(fleet):  # noqa: F811
    await _rule(fleet, scope="organization", scope_ids=[])
    await _points(fleet, ("hot", 95.0, 60))

    assert (await _evaluate(fleet))["alerts_fired"] == 1


# ── the update endpoint: compare-and-set, targets ──


async def test_an_edit_made_over_a_change_saved_meanwhile_is_refused(fleet):  # noqa: F811
    from app.api.v1.endpoints import alert_rules as ep
    from app.schemas.alert_rules import RULE_CHANGED

    rule = await _rule(
        fleet,
        notification_channels={"email": {"to": ["ops@example.invalid"]}},
    )
    user = SimpleNamespace(id=None, organization_id=fleet["org"], is_site_limited=False)
    # Another operator added a recipient while this form was open.
    async with CelerySessionLocal() as db:
        await ep.update_alert_rule(
            rule.id,
            AlertRuleUpdate(
                notification_channels={
                    "email": {"to": ["ops@example.invalid", "noc@example.invalid"]}
                }
            ),
            db=db,
            user=user,
        )

    async with CelerySessionLocal() as db:
        with pytest.raises(HTTPException) as refused:
            await ep.update_alert_rule(
                rule.id,
                AlertRuleUpdate(
                    notification_channels={"email": {"to": ["ops@example.invalid"]}, "slack": {}},
                    expected={"notification_channels": {"email": {"to": ["ops@example.invalid"]}}},
                ),
                db=db,
                user=user,
            )
    assert refused.value.status_code == 409 and refused.value.detail == RULE_CHANGED
    async with CelerySessionLocal() as db:
        stored = await db.get(AlertRule, rule.id)
        # Saved under the editor's key (gate 04 follow-up: `to` is read as it).
        assert stored.notification_channels["email"] == {
            "recipients": ["ops@example.invalid", "noc@example.invalid"]
        }


@pytest.mark.parametrize(
    "opened",
    [
        pytest.param({"name": "{name}", "cooldown_seconds": 300}, id="as stored"),
        pytest.param({"cooldown_seconds": 300.0}, id="a number written otherwise"),
        pytest.param({"scope_ids": None, "description": None}, id="nulls"),
    ],
)
async def test_an_edit_of_what_is_still_as_opened_is_made(fleet, opened):  # noqa: F811
    from app.api.v1.endpoints import alert_rules as ep

    rule = await _rule(fleet, cooldown_seconds=300)
    expected = {k: (rule.name if v == "{name}" else v) for k, v in opened.items()}
    user = SimpleNamespace(id=None, organization_id=fleet["org"], is_site_limited=False)

    async with CelerySessionLocal() as db:
        await ep.update_alert_rule(
            rule.id,
            AlertRuleUpdate(cooldown_seconds=60, expected=expected),
            db=db,
            user=user,
        )
    async with CelerySessionLocal() as db:
        assert (await db.get(AlertRule, rule.id)).cooldown_seconds == 60


@pytest.mark.parametrize("scope", ["site", "device", "device_group"])
async def test_a_targeted_scope_needs_its_targets(fleet, scope):  # noqa: F811
    """the editor made device and group rules with no target,
    which were saved and never fired."""
    from app.api.v1.endpoints import alert_rules as ep
    from app.schemas.alert_rules import TARGETS_REQUIRED

    with pytest.raises(ValidationError, match="scope_ids"):
        AlertRuleCreate(name="x", rule_type="threshold", conditions=CPU, scope=scope)

    rule = await _rule(fleet)
    user = SimpleNamespace(id=None, organization_id=fleet["org"], is_site_limited=False)
    async with CelerySessionLocal() as db:
        with pytest.raises(HTTPException) as refused:
            await ep.update_alert_rule(
                rule.id, AlertRuleUpdate(scope=scope, scope_ids=[]), db=db, user=user
            )
    assert refused.value.status_code == 422 and refused.value.detail == TARGETS_REQUIRED


@pytest.mark.parametrize("scope", ["site", "device", "device_group"])
async def test_a_stored_targeted_rule_naming_nothing_is_not_turned_on(fleet, scope):  # noqa: F811
    """Gate 05 a targeted rule stored with no target (before targets were
    required) watches nothing, yet it could be turned on and looked active. Turning it
    on is refused; it can still be renamed, and one already on keeps saving."""
    from app.api.v1.endpoints import alert_rules as ep
    from app.schemas.alert_rules import TARGETS_REQUIRED

    off = await _rule(fleet, scope=scope, scope_ids=[], status="disabled")
    on = await _rule(fleet, scope=scope, scope_ids=None, status="active")
    user = SimpleNamespace(id=None, organization_id=fleet["org"], is_site_limited=False)

    async with CelerySessionLocal() as db:
        with pytest.raises(HTTPException) as refused:
            await ep.update_alert_rule(off.id, AlertRuleUpdate(status="active"), db=db, user=user)
    assert refused.value.status_code == 422 and refused.value.detail == TARGETS_REQUIRED
    async with CelerySessionLocal() as db:
        await ep.update_alert_rule(off.id, AlertRuleUpdate(name="renamed"), db=db, user=user)
    async with CelerySessionLocal() as db:
        await ep.update_alert_rule(
            on.id, AlertRuleUpdate(name="kept on", status="active"), db=db, user=user
        )
    async with CelerySessionLocal() as db:
        stored = await db.get(AlertRule, off.id)
        assert (stored.name, str(stored.status)) == ("renamed", "disabled")
        assert (await db.get(AlertRule, on.id)).name == "kept on"


async def test_an_edit_holds_its_rule_until_it_commits(fleet):  # noqa: F811
    """The comparison with what the editor opened, and the write, are one step: the
    rule is held from the read to the commit."""
    from sqlalchemy.exc import DBAPIError

    rule = await _rule(fleet)
    async with CelerySessionLocal() as editing, CelerySessionLocal() as other:
        assert await AlertRuleService(editing).get_rule(rule.id, for_update=True) is not None
        with pytest.raises(DBAPIError):
            await other.execute(
                select(AlertRule.id).where(AlertRule.id == rule.id).with_for_update(nowait=True)
            )
        await other.rollback()
        await editing.rollback()


# ── gate 11 ─────────────────────────────────────────────────────────


async def test_a_check_that_fails_after_a_breach_leaves_no_clear_mark(fleet, monkeypatch):  # noqa: F811
    """a check read a breach, then failed reading whether it was
    held; the clear mark an earlier check made stayed, and resolved the alert."""
    rule = await _rule(fleet, for_duration_seconds=600)
    hot = await _open_alert(fleet, rule, _cpu(fleet, "hot"))
    earlier = (datetime.now(UTC) - timedelta(seconds=300)).timestamp()
    await _set_alert(
        hot.id,
        extra_metadata={
            **await _meta(hot),
            CLEAR_SEEN_KEY: earlier,
            CLEAR_BASIS_KEY: evidence_basis(rule),
        },
    )
    await _points(fleet, ("hot", 95.0, 60))

    async def _fails(*_args, **_kwargs):
        raise AlertReadError("metric read failed (OSError)")

    monkeypatch.setattr(AlertRuleService, "_sustained_series", _fails)
    assert (await _evaluate(fleet))["alerts_fired"] == 0

    assert CLEAR_SEEN_KEY not in await _meta(hot)
    assert await _auto_resolve(fleet) == 0


async def test_an_alert_fired_before_its_series_were_recorded_resolves_by_hand(fleet):  # noqa: F811
    """an alert fired before the series that breached were
    recorded had none, and its device's other series reading clear resolved it while
    the one that breached had stopped reporting. found its series in the samples
    since it fired;'s review (High 6): a part found (one aged out of the LogDB,
    one past 1,000) was taken for all. Its history is unknown: nothing is found or
    added, no reading of its device is evidence, and it resolves by hand."""
    gone = "a" * 16
    rule = await _rule(fleet)
    hot = await _open_alert(fleet, rule, _cpu(fleet, "hot"), quiet_for=2000, series=[])
    await _series_point(fleet, "hot", gone, 95.0, 2030)  # then it stopped reporting
    await _points(fleet, ("hot", 20.0, 60))  # its other series reads clear

    assert (await _evaluate(fleet))["alerts_fired"] == 0
    meta = await _meta(hot)
    assert CLEAR_SEEN_KEY not in meta and meta[BREACH_SERIES_KEY] == []

    await _series_point(fleet, "hot", gone, 20.0, 30)  # every series reads clear
    assert (await _evaluate(fleet))["alerts_fired"] == 0
    meta = await _meta(hot)
    assert CLEAR_SEEN_KEY not in meta and meta[BREACH_SERIES_KEY] == []
    assert await _auto_resolve(fleet) == 0


@pytest.mark.parametrize("series", [None, []], ids=["its series recorded", "fired before"])
async def test_events_reading_clear_do_not_clear_an_alert_the_metrics_fired(
    fleet,  # noqa: F811
    events_table,
    series,
):
    """once a metric stopped reporting, the event fallback read
    events of its name clear and resolved an alert the metric path had fired."""
    rule = await _rule(fleet, conditions={"metric": "probe.rtt", "operator": ">", "value": 90})
    fired = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "device_id": None, "metric": "probe.rtt"},
        series=series,
    )
    try:
        async with get_logdb_celery_factory()() as logdb:
            logdb.add(
                EventRecord(
                    event_type="probe.rtt",
                    organization_id=fleet["org"],
                    site_id=fleet["site"],
                    timestamp=datetime.now(UTC) - timedelta(seconds=30),
                    payload={"value": 20},
                )
            )
            await logdb.commit()

        assert (await _evaluate(fleet))["alerts_fired"] == 0
        assert CLEAR_SEEN_KEY not in await _meta(fired)
    finally:
        await _drop_events(fleet)


async def test_another_device_of_the_site_reading_normal_does_not_clear_an_anomaly(fleet):  # noqa: F811
    """an anomaly's alert is its site's, and the latest sample
    of any device there reading normal resolved it, the device that breached silent."""
    await _points(
        fleet,
        ("cool", 10.0, 600),
        ("cool", 12.0, 500),
        ("cool", 11.0, 400),
        ("cool", 13.0, 300),
        ("cool", 12.0, 60),
    )
    rule = await _rule(
        fleet,
        rule_type="anomaly",
        conditions={"metric": "device.cpu_usage", "std_dev_threshold": 3},
    )
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        born="anomaly",
        series=[_series(fleet, "hot", _own_hash(fleet, "hot"))],
    )

    assert (await _evaluate(fleet))["alerts_fired"] == 0
    assert CLEAR_SEEN_KEY not in await _meta(alert)


async def test_the_sample_that_breached_read_again_does_not_clear_an_anomaly(fleet):  # noqa: F811
    """as the baseline moved, the sample that had breached read
    normal, with no newer one: the alert was seen clear on no new reading."""
    await _points(
        fleet,
        ("hot", 10.0, 600),
        ("hot", 12.0, 500),
        ("hot", 11.0, 400),
        ("hot", 13.0, 300),
        ("hot", 12.0, 60),
    )
    rule = await _rule(
        fleet,
        rule_type="anomaly",
        conditions={"metric": "device.cpu_usage", "std_dev_threshold": 3},
    )
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        quiet_for=30,  # last seen after its device's latest sample
        born="anomaly",
        series=[_series(fleet, "hot", _own_hash(fleet, "hot"))],
    )

    assert (await _evaluate(fleet))["alerts_fired"] == 0
    assert CLEAR_SEEN_KEY not in await _meta(alert)


async def test_an_anomaly_records_the_series_that_breached(fleet):  # noqa: F811
    await _points(fleet, *_ORDINARY)
    await _went_off(fleet, 500.0, 60)
    await _rule(
        fleet,
        rule_type="anomaly",
        conditions={"metric": "device.cpu_usage", "std_dev_threshold": 3},
    )
    assert (await _evaluate(fleet))["alerts_fired"] == 1
    (alert,) = await _alerts(fleet)
    assert (await _meta(alert))[BREACH_SERIES_KEY] == [
        _series(fleet, "hot", _own_hash(fleet, "hot"))
    ]


@pytest.mark.parametrize("window", [10**15, 1e300], ids=["10**15 s", "1e300 s"])
async def test_an_anomaly_with_a_baseline_past_any_date_is_still_checked(
    fleet,  # noqa: F811
    window,
):
    """a stored baseline window past what a date can hold
    overflowed the cutoff, so the rule failed on every check (tried again each minute)
    and never fired. It reads as the longest window a plan keeps metrics for."""
    await _points(fleet, *_ORDINARY)
    await _went_off(fleet, 500.0, 60)
    await _rule(
        fleet,
        rule_type="anomaly",
        conditions={
            "metric": "device.cpu_usage",
            "std_dev_threshold": 3,
            "baseline_window_seconds": window,
        },
    )
    assert (await _evaluate(fleet))["alerts_fired"] == 1


async def test_a_newer_sample_still_anomalous_does_not_clear_an_anomaly(fleet):  # noqa: F811
    # The latest sample read is normal, of another device.
    await _points(fleet, *_ORDINARY, ("cool", 12.0, 30))
    # Newer than the alert's last occurrence, still anomalous.
    await _went_off(fleet, 500.0, 60)
    rule = await _rule(
        fleet,
        rule_type="anomaly",
        conditions={"metric": "device.cpu_usage", "std_dev_threshold": 3},
    )
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        born="anomaly",
        series=[_series(fleet, "hot", _own_hash(fleet, "hot"))],
    )

    # Counted on the open alert, whichever device's sample is the newest (E963).
    assert (await _evaluate(fleet))["alerts_fired"] == 1
    assert [a.id for a in await _alerts(fleet)] == [alert.id]
    assert CLEAR_SEEN_KEY not in await _meta(alert)


async def test_an_alert_whose_breaching_samples_are_gone_is_not_seen_clear(fleet):  # noqa: F811
    """Fired before its series were recorded, and none of its breaching samples left to
    find them in: what its device reads now says nothing about the series that breached,
    and it resolves by hand."""
    rule = await _rule(fleet)
    hot = await _open_alert(fleet, rule, _cpu(fleet, "hot"), quiet_for=2000, series=[])
    await _points(fleet, ("hot", 20.0, 60))

    assert (await _evaluate(fleet))["alerts_fired"] == 0
    meta = await _meta(hot)
    assert CLEAR_SEEN_KEY not in meta and meta[BREACH_SERIES_KEY] == []
    assert await _auto_resolve(fleet) == 0


# ── gate 11, ─────────────────────────────────────────────────────────


async def test_a_breach_seen_later_is_not_added_to_an_alert_fired_without_its_series(fleet):  # noqa: F811
    """an anomaly fired before its series were recorded
    took the series of another device of its site that breached later, and became one
    judged by it."""
    await _points(fleet, *_ORDINARY)
    await _went_off(fleet, 500.0, 60)
    rule = await _rule(
        fleet,
        rule_type="anomaly",
        conditions={"metric": "device.cpu_usage", "std_dev_threshold": 3},
    )
    legacy = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        quiet_for=30,
        born="anomaly",
        series=[],
    )

    await _evaluate(fleet)

    meta = await _meta(legacy)
    assert meta[BREACH_SERIES_KEY] == [] and CLEAR_SEEN_KEY not in meta


async def test_a_breach_of_an_alert_fired_without_its_series_records_none(fleet):  # noqa: F811
    """an alert fired before its series were recorded
    took the series of a breach seen later (not held yet) for its own, and resolved once
    that one read clear: a part of its history taken for all of it."""
    rule = await _rule(fleet, for_duration_seconds=600)
    hot = await _open_alert(fleet, rule, _cpu(fleet, "hot"), series=[])
    await _points(fleet, ("hot", 95.0, 60))
    assert (await _evaluate(fleet))["alerts_fired"] == 0
    assert (await _meta(hot))[BREACH_SERIES_KEY] == []

    await _points(fleet, ("hot", 20.0, 30))
    assert (await _evaluate(fleet))["alerts_fired"] == 0
    meta = await _meta(hot)
    assert meta[BREACH_SERIES_KEY] == [] and CLEAR_SEEN_KEY not in meta
    assert await _auto_resolve(fleet) == 0


async def test_a_failed_check_keeps_the_series_it_saw_breach(fleet, monkeypatch):  # noqa: F811
    """a check saw a second series of the alert breach,
    then failed reading whether it was held; the series was forgotten, and once it
    stopped reporting the first reading clear resolved the alert."""
    other = "b" * 16
    rule = await _rule(fleet, for_duration_seconds=600)
    hot = await _open_alert(fleet, rule, _cpu(fleet, "hot"))  # its own series recorded
    await _points(fleet, ("hot", 20.0, 60))  # its own series reads clear
    await _series_point(fleet, "hot", other, 95.0, 60)  # another series of it breaches

    async def _fails(*_args, **_kwargs):
        raise AlertReadError("metric read failed (OSError)")

    monkeypatch.setattr(AlertRuleService, "_sustained_series", _fails)
    assert (await _evaluate(fleet))["alerts_fired"] == 0

    meta = await _meta(hot)
    assert CLEAR_SEEN_KEY not in meta
    assert _series(fleet, "hot", other) in meta[BREACH_SERIES_KEY]


async def test_a_reading_of_the_organization_itself_recovers_its_alert(fleet):  # noqa: F811
    """a reading with neither site nor device fired an
    organization-wide rule, and its alert was never judged: the recovery read named
    devices and sites only."""
    labels = "c" * 16
    rule = await _rule(fleet)
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": None, "device_id": None, "metric": "device.cpu_usage"},
        series=[f"||{labels}"],
    )
    async with get_logdb_celery_factory()() as logdb:
        logdb.add(
            MetricDataPoint(
                time=datetime.now(UTC) - timedelta(seconds=60),
                metric_name="device.cpu_usage",
                labels_hash=labels,
                value=20.0,
                labels={},
                organization_id=fleet["org"],
                site_id=None,
                device_id=None,
            )
        )
        await logdb.commit()

    assert (await _evaluate(fleet))["alerts_fired"] == 0
    assert CLEAR_SEEN_KEY in await _meta(alert)


async def test_an_event_alert_is_judged_by_its_events_once_metrics_arrive(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """an alert the events raised for one device was
    never judged once another device reported the metric: every check took the metric
    branch, and its own clear events were not read."""
    rule = await _rule(fleet)
    alert = await _open_alert(fleet, rule, _cpu(fleet, "hot"), born="event")
    await _points(fleet, ("cool", 20.0, 60))  # another device reports the metric now
    try:
        async with get_logdb_celery_factory()() as logdb:
            logdb.add(
                EventRecord(
                    event_type="device.cpuusage",
                    organization_id=fleet["org"],
                    site_id=fleet["site"],
                    timestamp=datetime.now(UTC) - timedelta(seconds=30),
                    payload={"value": 20, "device_id": str(fleet["hot"])},
                )
            )
            await logdb.commit()

        assert (await _evaluate(fleet))["alerts_fired"] == 0
        assert CLEAR_SEEN_KEY in await _meta(alert)
    finally:
        await _drop_events(fleet)


async def test_a_newer_anomalous_reading_withdraws_an_earlier_clear_mark(fleet):  # noqa: F811
    """the device that breached read anomalous again,
    another device supplied the newest sample of all, reading normal; the earlier clear
    mark stayed and resolved the alert."""
    # The newest sample of all: normal, another device.
    await _points(fleet, *_ORDINARY, ("cool", 12.0, 30))
    await _went_off(fleet, 500.0, 60)  # the device that breached, anomalous again
    rule = await _rule(
        fleet,
        rule_type="anomaly",
        conditions={"metric": "device.cpu_usage", "std_dev_threshold": 3},
    )
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        born="anomaly",
        series=[_series(fleet, "hot", _own_hash(fleet, "hot"))],
    )
    await _set_alert(
        alert.id,
        extra_metadata={
            **await _meta(alert),
            CLEAR_SEEN_KEY: (datetime.now(UTC) - timedelta(seconds=60)).timestamp(),
            CLEAR_BASIS_KEY: evidence_basis(rule),
        },
    )

    # Counted on the open alert, whichever device's sample is the newest (E963).
    assert (await _evaluate(fleet))["alerts_fired"] == 1
    assert [a.id for a in await _alerts(fleet)] == [alert.id]
    assert CLEAR_SEEN_KEY not in await _meta(alert)
    assert await _auto_resolve(fleet) == 0


async def test_an_anomaly_back_at_a_constant_value_is_seen_clear(fleet):  # noqa: F811
    """once the anomalous reading left the window, the
    baseline was flat and the check returned before judging recovery: the alert never
    resolved while the device read the same normal value."""
    await _points(
        fleet,
        ("hot", 12.0, 600),
        ("hot", 12.0, 500),
        ("hot", 12.0, 400),
        ("hot", 12.0, 300),
        ("hot", 12.0, 60),
    )
    rule = await _rule(
        fleet,
        rule_type="anomaly",
        conditions={"metric": "device.cpu_usage", "std_dev_threshold": 3},
    )
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        born="anomaly",
        series=[_series(fleet, "hot", _own_hash(fleet, "hot"))],
    )

    assert (await _evaluate(fleet))["alerts_fired"] == 0
    assert CLEAR_SEEN_KEY in await _meta(alert)


# ── release gates 05 and 04, ─────────────────────────────────────────


async def test_a_late_event_past_the_record_s_reach_is_not_reported_again(
    fleet,  # noqa: F811
    events_table,
):
    """a run was dropped from the alert's record once
    it ended before the next check's reach (the check less the lateness allowance), but
    an event committed late can still extend it past that: the extension read as a new
    burst and was reported again."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        await _pattern(fleet, kind)  # checked 30 s ago: this check reads from 930 s ago
        await _events(fleet, kind, 935, 925, 915)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        # Stamped 895 s ago (within the allowance), committed after the check: its
        # window holds the burst's three events and itself.
        await _events(fleet, kind, 895)

        assert (await _evaluate(fleet))["alerts_fired"] == 0
        (alert,) = await _alerts(fleet)
        assert alert.occurrence_count == 1
    finally:
        await _drop_events(fleet)


def test_a_reported_run_is_kept_while_a_late_event_can_extend_it():
    now = datetime.now(UTC)
    keep_after = now - timedelta(seconds=900)
    run = (now - timedelta(seconds=930), now - timedelta(seconds=910), 3)
    kept = AlertRuleService._runs_record((None, []), [run], keep_after, now, 60.0)
    assert len(kept["pattern_runs"]) == 1
    # Kept for the longest window a rule can have, whatever the window now
    # (dropped under a 10 s window, a wider one reported the burst again).
    narrow = AlertRuleService._runs_record((None, []), [run], keep_after, now, 10.0)
    assert len(narrow["pattern_runs"]) == 1
    day = timedelta(days=1)
    old = (run[0] - day, run[1] - day, 3)
    gone = AlertRuleService._runs_record((None, []), [old], keep_after, now, 10.0)
    assert gone["pattern_runs"] == []


async def _camera(fleet, camera_type: str = "ip_camera"):  # noqa: F811
    from app.modules.cameras.models import Camera

    async with CelerySessionLocal() as db:
        camera = Camera(
            organization_id=fleet["org"],
            site_id=fleet["site"],
            name=f"cam-{uuid4().hex[:6]}",
            ip_address="192.0.2.10",
            camera_type=camera_type,
        )
        db.add(camera)
        await db.commit()
        return camera.id


async def _camera_events(fleet, kind: str, camera_id, *seconds_ago: float) -> None:  # noqa: F811
    now = datetime.now(UTC)
    async with get_logdb_celery_factory()() as logdb:
        for ago in seconds_ago:
            logdb.add(
                EventRecord(
                    event_type=kind,
                    organization_id=fleet["org"],
                    site_id=fleet["site"],
                    timestamp=now - timedelta(seconds=ago),
                    # As the camera task publishes it: its camera, no inventory device.
                    payload={
                        "camera_id": str(camera_id),
                        "nvr_id": "",
                        "site_id": str(fleet["site"]),
                    },
                )
            )
        await logdb.commit()


async def _drop_cameras(fleet) -> None:  # noqa: F811
    from app.modules.cameras.models import Camera

    async with CelerySessionLocal() as db:
        await db.execute(delete(Camera).where(Camera.organization_id == fleet["org"]))
        await db.commit()


@pytest.mark.parametrize(
    ("camera_type", "types", "fires"),
    [
        pytest.param("ip_camera", ["camera"], True, id="a camera, the camera type"),
        pytest.param("ptz_camera", ["Camera "], True, id="a PTZ camera, the camera type"),
        pytest.param("intercom", ["intercom"], True, id="an intercom, the intercom type"),
        pytest.param("intercom", ["camera"], False, id="an intercom is not a camera"),
        pytest.param("ip_camera", ["switch"], False, id="a camera is not a switch"),
        pytest.param("ip_camera", None, True, id="no type named"),
    ],
)
async def test_a_camera_pattern_reads_the_cameras_of_the_types_it_names(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
    camera_type,
    types,
    fires,
):
    """a camera event names its camera, not an
    inventory device, so a camera pattern that named the camera type never fired."""
    kind = f"camera.alert.line_cross.{uuid4().hex[:8]}"
    try:
        camera = await _camera(fleet, camera_type)
        await _pattern(fleet, kind, device_types=types)
        await _camera_events(fleet, kind, camera, 20, 15, 10)

        assert (await _evaluate(fleet))["alerts_fired"] == (1 if fires else 0)
    finally:
        await _drop_events(fleet)
        await _drop_cameras(fleet)


async def test_a_device_scope_never_reads_a_camera_event_by_its_camera(fleet, events_table):  # noqa: F811
    kind = f"camera.alert.line_cross.{uuid4().hex[:8]}"
    try:
        camera = await _camera(fleet)
        await _pattern(
            fleet, kind, scope="device", scope_ids=[str(fleet["hot"])], device_types=["camera"]
        )
        await _camera_events(fleet, kind, camera, 20, 15, 10)

        assert (await _evaluate(fleet))["alerts_fired"] == 0
    finally:
        await _drop_events(fleet)
        await _drop_cameras(fleet)


async def test_a_type_names_only_the_rule_s_own_organization_s_devices(fleet):  # noqa: F811
    """the devices of a type were looked up across
    the installation."""
    from app.models.core import Organization, Site
    from app.models.devices import Device, DeviceStatus

    other_org, other_site, other_device = uuid4(), uuid4(), uuid4()
    async with CelerySessionLocal() as db:
        db.add(Organization(id=other_org, name="Other", slug="oth-" + other_org.hex))
        await db.flush()
        db.add(
            Site(
                id=other_site, name="Other", slug="oth-" + other_site.hex, organization_id=other_org
            )
        )
        await db.flush()
        db.add(
            Device(
                id=other_device,
                site_id=other_site,
                name="other",
                device_type="switch",
                status=DeviceStatus.ONLINE,
            )
        )
        await db.commit()
    try:
        rule = await _rule(fleet, device_types=["switch"])
        async with CelerySessionLocal() as db:
            service = AlertRuleService(db)
            await service._resolve_scope_site_ids(rule)
            assert set(service._scope_devices[rule.id]) == {fleet["hot"], fleet["cool"]}
    finally:
        async with CelerySessionLocal() as db:
            await db.execute(delete(Device).where(Device.id == other_device))
            await db.execute(delete(Site).where(Site.id == other_site))
            await db.execute(delete(Organization).where(Organization.id == other_org))
            await db.commit()


@pytest.mark.parametrize(
    "types", [None, ["switch"]], ids=["the metric read", "the device type lookup"]
)
async def test_a_rule_reads_past_the_driver_s_parameter_limit(fleet, monkeypatch, types):  # noqa: F811
    """each device of the list was a parameter of its
    own, and past 32,767 the read failed: the rule was never evaluated. Without a type,
    the 40,001 devices reach the metric read; with one, the type lookup first."""
    many = [uuid4() for _ in range(40_000)] + [fleet["hot"]]

    async def _named(self, rule):
        return many

    monkeypatch.setattr(AlertRuleService, "_scope_named_devices", _named)
    await _rule(fleet, scope="device", scope_ids=[str(fleet["hot"])], device_types=types)
    await _points(fleet, ("hot", 95.0, 60))

    assert (await _evaluate(fleet))["alerts_fired"] == 1


@pytest.mark.parametrize(
    ("made", "turned_on", "fires"),
    [
        pytest.param(5, None, False, id="made 5 s ago"),
        pytest.param(86_400, 320, False, id="turned on 320 s ago"),
        pytest.param(700, None, True, id="made 700 s ago"),
    ],
)
async def test_a_held_breach_counts_only_readings_since_the_rule_was_on(  # noqa: F811
    fleet,  # noqa: F811
    made,
    turned_on,
    fires,
):
    """a ten-minute rule turned on after readings
    breached for ten minutes fired at once, on no reading since."""
    now = datetime.now(UTC)
    rule = await _rule(fleet, for_duration_seconds=600, created_at=now - timedelta(seconds=made))
    if turned_on is not None:
        await _set_rule(rule.id, enabled_at=now - timedelta(seconds=turned_on))
    await _points(fleet, ("hot", 95.0, 610), ("hot", 96.0, 310), ("hot", 97.0, 10))

    assert (await _evaluate(fleet))["alerts_fired"] == (1 if fires else 0)


# ── the update endpoint ──


@pytest.mark.parametrize(
    ("opened", "status_code"),
    [
        pytest.param({"rule_type": "threshold"}, 409, id="the duration not opened"),
        pytest.param({"rule_type": "threshold", "for_duration_seconds": 0}, 409, id="opened at 0"),
        pytest.param({"rule_type": "threshold", "for_duration_seconds": 600}, 200, id="opened"),
        pytest.param(None, 200, id="no comparison asked"),
    ],
)
async def test_a_type_change_clears_only_a_duration_its_editor_opened(  # noqa: F811
    fleet,  # noqa: F811
    opened,
    status_code,
):
    """Another operator set a ten-minute duration while this form, opened at 0, changed
    the rule's type: the type change cleared it without a 409."""
    from fastapi import HTTPException

    from app.api.v1.endpoints import alert_rules as ep

    rule = await _rule(fleet, for_duration_seconds=600)
    user = SimpleNamespace(id=None, organization_id=fleet["org"], is_site_limited=False)
    body = AlertRuleUpdate(
        rule_type="pattern",
        conditions={"event_type": "camera.motion", "min_count": 3, "time_window_seconds": 60},
        expected=None if opened is None else {**opened, "conditions": CPU},
    )
    async with CelerySessionLocal() as db:
        if status_code == 409:
            with pytest.raises(HTTPException) as refused:
                await ep.update_alert_rule(rule.id, body, db=db, user=user)
            assert refused.value.status_code == 409
        else:
            await ep.update_alert_rule(rule.id, body, db=db, user=user)
    async with CelerySessionLocal() as db:
        stored = await db.get(AlertRule, rule.id)
        assert (stored.rule_type, stored.for_duration_seconds) == (
            ("threshold", 600) if status_code == 409 else ("pattern", 0)
        )


@pytest.mark.parametrize(
    ("stored", "opened", "same"),
    [
        (90, 90.0, True),
        (90.0, 90, True),
        (9007199254740993, 9007199254740992, False),
        # A browser reads it as 2**53: it cannot tell the two apart.
        (9007199254740993, 9007199254740992.0, False),
        # A number a browser reads exactly is the float it read (Medium).
        (10**30, 1e30, True),
        # Two a browser reads as one float: only the
        # one the float is exactly (an edit sending it back is refused: it would be
        # stored as another number).
        (2**100, float(2**100), True),
        (2**100 + 1, float(2**100), False),
        (True, 1, False),
        ({"value": 9007199254740993}, {"value": 9007199254740992}, False),
        ([1, 2.0], [1.0, 2], True),
    ],
)
def test_an_opened_number_is_the_stored_one_only_exactly(stored, opened, same):
    """compared as floats, a large integer a browser
    read rounded matched the stored one, and the edit wrote the rounded value."""
    from app.api.v1.endpoints.alert_rules import _same

    assert _same(stored, opened) is same


# ── release gates 05 and 04, ───────────────────────────────────────


def test_a_burst_held_back_as_extended_is_remembered_as_far_as_it_reaches():
    """a 60 s window, three events, checks a minute
    apart. The first check reported the burst; events stamped before it and committed
    after extended it, and the second check held them back while remembering the burst
    only as first reported; the third read only the extension's last windows (those
    joining it to the burst had fallen out of its reach) and reported it again."""
    now = datetime.now(UTC)
    first, second = now - timedelta(seconds=120), now - timedelta(seconds=60)
    late = AlertRuleService._PATTERN_LATE_SECONDS

    def before_first(seconds: float) -> datetime:
        return first - timedelta(seconds=seconds)

    # First check: events 925, 915 and 905 s before it, windows ending 905 to 866 s.
    burst = (before_first(905), before_first(866), 3)
    record = AlertRuleService._runs_record(
        (None, []), [burst], first - timedelta(seconds=late), first, 60.0
    )
    reported = AlertRuleService._reported_runs(Alert(extra_metadata=record))

    # Second check: events 885 to 825 s before the first, committed after it.
    grown = (before_first(905), before_first(766), 4)
    assert AlertRuleService._run_reported(grown, reported, 60.0)
    extended = AlertRuleService._extended_runs([grown], reported, 60.0)
    assert extended == [(grown[0], grown[1], first)]
    record = AlertRuleService._runs_record(
        reported, [], second - timedelta(seconds=late), second, 60.0, extended
    )
    reported = AlertRuleService._reported_runs(Alert(extra_metadata=record))
    assert reported[1] == [(before_first(905), before_first(766), first)]

    # Third check: only the extension's last windows are within its reach.
    assert AlertRuleService._run_reported((before_first(779), before_first(766), 3), reported, 60.0)


def test_only_a_run_that_continues_a_burst_before_its_check_extends_it():
    now = datetime.now(UTC)
    at = _runs_at(now)
    reported = (None, [(at(100), at(80), at(70))])  # windows ending 100 to 80 s, seen at 70 s

    # Grown backwards (earlier windows committed late): extended from where it now
    # begins, with that check's time (remembered from where it
    # was first reported, a narrower window read the earlier windows as a new burst).
    assert AlertRuleService._extended_runs([(at(110), at(85), 4)], reported, 60.0) == [
        (at(110), at(80), at(70))
    ]
    # Going on past the check that reported it: a new burst, not an extension.
    assert AlertRuleService._extended_runs([(at(100), at(60), 4)], reported, 60.0) == []
    # A burst of its own, more than a window after the reported one.
    assert AlertRuleService._extended_runs([(at(75), at(72), 3)], reported, 2.0) == []
    # Continuing it before that check: extended, with that check's time.
    assert AlertRuleService._extended_runs([(at(100), at(72), 4)], reported, 60.0) == [
        (at(100), at(72), at(70))
    ]


async def test_a_held_back_extension_is_written_to_the_alert(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """The second check fires nothing and still writes how far the burst now reaches,
    keeping the time of the check that reported it."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        await _pattern(fleet, kind)
        await _events(fleet, kind, 925, 915, 905)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        (alert,) = await _alerts(fleet)
        (before,) = alert.extra_metadata["pattern_runs"]
        # Stamped before that check, committed after it.
        await _events(fleet, kind, 895, 885)

        assert (await _evaluate(fleet))["alerts_fired"] == 0
        (alert,) = await _alerts(fleet)
        runs = alert.extra_metadata["pattern_runs"]
        assert len(runs) == 1, (before, runs)
        (after,) = runs
        assert datetime.fromisoformat(after[1]) > datetime.fromisoformat(before[1])
        assert after[0] == before[0] and after[2] == before[2]
        assert alert.occurrence_count == 1
    finally:
        await _drop_events(fleet)


@pytest.mark.parametrize(("stored", "fired"), [(59.9999999, 0), (60, 1)])
async def test_a_fractional_window_is_never_counted_wider(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
    stored,
    fired,
):
    """three events exactly 60 s apart end to end
    fill a 60 s window and not one of 59.9999999 s (it was written as 60.000000)."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    rule = await _rule(
        fleet,
        rule_type="pattern",
        conditions={"event_type": kind, "min_count": 3, "time_window_seconds": stored},
        check_interval_seconds=60,
        cooldown_seconds=0,
    )
    async with CelerySessionLocal() as db:
        (await db.get(AlertRule, rule.id)).last_evaluated_at = datetime.now(UTC) - timedelta(
            seconds=30
        )
        await db.commit()
    try:
        await _events(fleet, kind, 100, 70, 40)

        assert (await _evaluate(fleet))["alerts_fired"] == fired
    finally:
        await _drop_events(fleet)


# ── gate 05, ──────────────────────────────────────


def test_a_run_reported_earlier_keeps_its_check_when_runs_are_joined():
    """a 120 s window, a count of 1, checks at 420,
    720, 1020 and 1320 s. The check at 1020 held back a late run joining the runs the
    checks at 420 and 720 reported, and the record merged them with the later check's
    time: a window at 440 continuing the run reported at 420 was taken for one the
    check at 720 had seen, and the burst going on past its check never fired."""
    origin = datetime.now(UTC) - timedelta(seconds=10_000)
    late = AlertRuleService._PATTERN_LATE_SECONDS

    def at(seconds: float) -> datetime:
        return origin + timedelta(seconds=seconds)

    def record(reported, new, check, extended=None):
        metadata = AlertRuleService._runs_record(
            reported, new, at(check) - timedelta(seconds=late), at(check), 120.0, extended
        )
        return AlertRuleService._reported_runs(Alert(extra_metadata=metadata))

    reported = record((None, []), [(at(220), at(220), 1)], 420)
    older = (at(30), at(30), 1)
    assert not AlertRuleService._run_reported(older, reported, 120.0)
    reported = record(reported, [older], 720)

    joined = (at(30), at(330), 1)  # events at 110 and 330 committed late
    assert AlertRuleService._run_reported(joined, reported, 120.0)
    extended = AlertRuleService._extended_runs([joined], reported, 120.0)
    assert extended == [(at(30), at(330), at(420))]
    reported = record(reported, [], 1020, extended)
    assert (at(30), at(330), at(420)) in reported[1]

    # The check at 1320: the burst from 220 now reaches 440, past the check at 420.
    assert not AlertRuleService._run_reported((at(220), at(440), 1), reported, 120.0)
    # Within what was reported, or continued before that check: held back as before.
    assert AlertRuleService._run_reported((at(220), at(330), 1), reported, 120.0)
    assert AlertRuleService._run_reported((at(220), at(410), 1), reported, 120.0)


def test_runs_reported_by_one_check_are_still_merged():
    now = datetime.now(UTC)
    at = _runs_at(now)
    metadata = AlertRuleService._runs_record(
        (None, [(at(100), at(80), at(70))]),
        [(at(90), at(60), 3), (at(70), at(50), 3)],
        at(500),
        at(40),
        60.0,
    )
    runs = AlertRuleService._reported_runs(Alert(extra_metadata=metadata))[1]
    # The two runs of the check at 40 s overlap and are one; the run of the check at
    # 70 s overlaps them too and is merged, with the time of the check that
    # reported the run ending last (40 s).
    assert runs == [(at(100), at(50), at(40))]


@pytest.mark.parametrize(
    ("stored", "expected"),
    [
        ("59.999999999999999", 59.999999),
        ("60.0000001", 60.0),
        (" 90 ", 90.0),
        (1e22, 86400.0),
        ("1e22", 86400.0),
        ("1E+30", 86400.0),
        (86400.0000001, 86400.0),
        ("0.9999999", None),
        ("NaN", None),
        ("Infinity", None),
        ("-5", None),
        ("sixty", None),
        ([60], None),
        (True, None),
    ],
)
def test_a_stored_window_is_read_exactly(stored, expected):
    """a numeric string went
    through a float before it was rounded down (``"59.999999999999999"`` became 60),
    and a large stored window raised before it was capped, every check."""
    rule = SimpleNamespace(
        id=uuid4(), conditions={"time_window_seconds": stored}, check_interval_seconds=60
    )
    assert AlertRuleService._pattern_window_seconds(rule) == expected


@pytest.mark.parametrize(
    ("stored", "expected"),
    [
        ("3.0000000000000001", 4),
        ("3", 3),
        (3.5, 4),
        ("0", 1),
        ("1e30", 2**31 - 1),
        (10**40, 2**31 - 1),
        ("NaN", None),
        ("-Infinity", None),
        ("three", None),
        ({"n": 3}, None),
        (False, None),
        (None, None),
    ],
)
def test_a_stored_count_is_read_exactly(stored, expected):
    assert AlertRuleService._pattern_min_count({"min_count": stored}) == expected


async def test_a_fractional_window_written_past_a_float_is_never_counted_wider(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """Three events exactly 60 s apart end to end, a window stored as the string
    ``"59.999999999999999"``: it was read as 60.0 and fired."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    rule = await _rule(
        fleet,
        rule_type="pattern",
        conditions={
            "event_type": kind,
            "min_count": 3,
            "time_window_seconds": "59.999999999999999",
        },
        check_interval_seconds=60,
        cooldown_seconds=0,
    )
    await _set_rule(rule.id, last_evaluated_at=datetime.now(UTC) - timedelta(seconds=30))
    try:
        await _events(fleet, kind, 100, 70, 40)

        assert (await _evaluate(fleet))["alerts_fired"] == 0
    finally:
        await _drop_events(fleet)


async def test_a_huge_stored_window_is_counted_over_a_day(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    kind = f"camera.motion.{uuid4().hex[:8]}"
    rule = await _rule(
        fleet,
        rule_type="pattern",
        conditions={"event_type": kind, "min_count": 3, "time_window_seconds": 1e22},
        check_interval_seconds=60,
        cooldown_seconds=0,
    )
    await _set_rule(rule.id, last_evaluated_at=datetime.now(UTC) - timedelta(seconds=30))
    try:
        await _events(fleet, kind, 100, 70, 40)

        assert (await _evaluate(fleet))["alerts_fired"] == 1
        async with CelerySessionLocal() as db:
            stored = await db.get(AlertRule, rule.id)
            assert datetime.now(UTC) - stored.last_evaluated_at < timedelta(seconds=60)
    finally:
        await _drop_events(fleet)


@pytest.mark.parametrize(("checked_under", "fired"), [(7200, 1), (None, 0), (60, 0)])
async def test_a_shortened_interval_still_catches_up_what_the_rule_was_owed(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
    checked_under,
    fired,
):
    """a two-hour rule last checked 110 minutes ago,
    a burst 90 minutes ago, the interval shortened to a minute before the next check:
    the check caught up the new interval's hour and never counted the burst. A rule
    checked under a minute (or before the interval was recorded) catches up as before."""
    kind = f"device.flap.{uuid4().hex[:8]}"
    try:
        await _events(fleet, kind, 5400, 5390, 5380)
        rule = await _rule(
            fleet,
            rule_type="pattern",
            conditions={"event_type": kind, "min_count": 3, "time_window_seconds": 60},
            check_interval_seconds=60,
        )
        await _set_rule(
            rule.id,
            last_evaluated_at=datetime.now(UTC) - timedelta(seconds=6600),
            owed_interval_seconds=checked_under,
        )

        assert (await _evaluate(fleet, due_only=True))["alerts_fired"] == fired
        async with CelerySessionLocal() as db:
            assert (await db.get(AlertRule, rule.id)).owed_interval_seconds == 60
    finally:
        await _drop_events(fleet)


@pytest.mark.parametrize("count", [1, 3])
async def test_a_window_ending_at_the_activation_counts(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
    count,
):
    """events stamped at the very moment the rule was
    turned on were read, but a window had to end after it, and never fired."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    turned_on = datetime.now(UTC) - timedelta(seconds=60)
    rule = await _rule(
        fleet,
        rule_type="pattern",
        conditions={"event_type": kind, "min_count": count, "time_window_seconds": 60},
        check_interval_seconds=60,
        cooldown_seconds=0,
    )
    await _set_rule(
        rule.id, enabled_at=turned_on, last_evaluated_at=datetime.now(UTC) - timedelta(seconds=30)
    )
    try:
        async with get_logdb_celery_factory()() as logdb:
            for _ in range(count):
                logdb.add(
                    EventRecord(
                        event_type=kind,
                        organization_id=fleet["org"],
                        site_id=fleet["site"],
                        timestamp=turned_on,
                        payload={},
                    )
                )
            await logdb.commit()

        assert (await _evaluate(fleet))["alerts_fired"] == 1
    finally:
        await _drop_events(fleet)


async def test_a_window_ending_at_the_last_check_s_range_is_not_counted_again(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """The previous check's boundary stays exclusive: a rule turned on long ago, checked
    30 s ago, does not count a burst whose windows all end before that check's range."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    rule = await _rule(
        fleet,
        rule_type="pattern",
        conditions={"event_type": kind, "min_count": 1, "time_window_seconds": 60},
        check_interval_seconds=60,
        cooldown_seconds=0,
    )
    checked = datetime.now(UTC) - timedelta(seconds=30)
    await _set_rule(rule.id, enabled_at=checked - timedelta(days=1), last_evaluated_at=checked)
    edge = checked - timedelta(seconds=AlertRuleService._PATTERN_LATE_SECONDS)
    try:
        async with get_logdb_celery_factory()() as logdb:
            logdb.add(
                EventRecord(
                    event_type=kind,
                    organization_id=fleet["org"],
                    site_id=fleet["site"],
                    timestamp=edge,
                    payload={},
                )
            )
            await logdb.commit()

        assert (await _evaluate(fleet))["alerts_fired"] == 0
    finally:
        await _drop_events(fleet)


# ── gate 05, ──────────────────────────────────────


def _reported_through(origin, reported, new, check, extended=None):
    """The runs an alert keeps after the check at ``check`` seconds from ``origin``
    (120 s windows), as the next check reads them."""
    when = origin + timedelta(seconds=check)
    metadata = AlertRuleService._runs_record(
        reported,
        new,
        when - timedelta(seconds=AlertRuleService._PATTERN_LATE_SECONDS),
        when,
        120.0,
        extended,
    )
    return AlertRuleService._reported_runs(Alert(extra_metadata=metadata))


def test_a_joined_burst_continues_the_run_it_reaches_furthest():
    """A burst whose late event comes at 130 s instead of 110 s. The check at 1320 s
    reads from 120 s: the run it finds begins at
    130 s, within a window of the run the check at 720 s reported (30 s), and was held
    back up to 720 s, although its windows past 330 s continue the burst the check at
    420 s reported."""
    origin = datetime.now(UTC) - timedelta(seconds=10_000)

    def at(seconds: float) -> datetime:
        return origin + timedelta(seconds=seconds)

    reported = _reported_through(origin, (None, []), [(at(220), at(220), 1)], 420)
    reported = _reported_through(origin, reported, [(at(30), at(30), 1)], 720)
    joined = (at(30), at(330), 1)  # events at 130 and 330 committed late
    assert AlertRuleService._run_reported(joined, reported, 120.0)
    extended = AlertRuleService._extended_runs([joined], reported, 120.0)
    assert extended == [(at(30), at(330), at(420))]
    reported = _reported_through(origin, reported, [], 1020, extended)

    # Wherever the check at 1320 s begins reading, a window past 420 s is new; one
    # before it was continued before that check.
    for first in (30, 130, 220):
        assert not AlertRuleService._run_reported((at(first), at(440), 1), reported, 120.0)
        assert AlertRuleService._run_reported((at(first), at(410), 1), reported, 120.0)
    assert AlertRuleService._extended_runs([(at(130), at(440), 1)], reported, 120.0) == []


def test_a_run_continuing_a_later_report_is_held_back_up_to_that_check():
    """What keeps: a burst reported at 420 s and again at 720 s through 500 s
    (it went on past the first check), then an event committed late at 600 s. The run
    reaches furthest into the report of 720 s, and is held back up to that check."""
    origin = datetime.now(UTC) - timedelta(seconds=10_000)

    def at(seconds: float) -> datetime:
        return origin + timedelta(seconds=seconds)

    reported = _reported_through(origin, (None, []), [(at(220), at(220), 1)], 420)
    grown = (at(220), at(500), 1)
    assert not AlertRuleService._run_reported(grown, reported, 120.0)
    reported = _reported_through(origin, reported, [grown], 720)

    later = (at(220), at(600), 1)
    assert AlertRuleService._run_reported(later, reported, 120.0)
    assert AlertRuleService._extended_runs([later], reported, 120.0) == [
        (at(220), at(600), at(720))
    ]
    assert not AlertRuleService._run_reported((at(220), at(730), 1), reported, 120.0)


@pytest.mark.parametrize(
    ("raw", "read"),
    [
        ("1_", None),
        ("6__0", None),
        ("_5", None),
        ("5_", None),
        ("1_000", Decimal(1000)),
        (" 2.5 ", Decimal("2.5")),
    ],
)
def test_a_stored_number_s_text_is_read_as_python_reads_a_number(raw, read):
    """Decimal drops every underscore, so a stored
    count of "1_" (which the float reader refused: the rule was skipped) read as 1, and
    a window of "6__0" as 60 s."""
    assert AlertRuleService._stored_number(raw) == read
    if read is None:
        assert AlertRuleService._pattern_min_count({"min_count": raw}) is None


@pytest.mark.parametrize(
    ("edits", "fired"), [((7200, 60), 1), ((7200, 120, 60), 1), ((120, 60), 0), ((), 0)]
)
async def test_an_interval_saved_longer_and_shortened_again_is_still_owed(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
    edits,
    fired,
):
    """a one-minute rule checked 110 minutes ago, its
    interval saved as two hours and then as a minute again before its next check, and
    a burst 90 minutes ago: the interval of the last check and the one in force were
    both a minute, the check caught up an hour and never counted the burst."""
    kind = f"device.flap.{uuid4().hex[:8]}"
    try:
        await _events(fleet, kind, 5400, 5390, 5380)
        rule = await _rule(
            fleet,
            rule_type="pattern",
            conditions={"event_type": kind, "min_count": 3, "time_window_seconds": 60},
            check_interval_seconds=60,
        )
        await _set_rule(
            rule.id,
            last_evaluated_at=datetime.now(UTC) - timedelta(seconds=6600),
            owed_interval_seconds=60,
        )
        for interval in edits:
            async with CelerySessionLocal() as db:
                await AlertRuleService(db).update_rule(
                    rule.id, {"check_interval_seconds": interval}
                )
                await db.commit()
        async with CelerySessionLocal() as db:
            owed = (await db.get(AlertRule, rule.id)).owed_interval_seconds
        assert owed == max((60, *edits))

        assert (await _evaluate(fleet, due_only=True))["alerts_fired"] == fired
        async with CelerySessionLocal() as db:
            assert (await db.get(AlertRule, rule.id)).owed_interval_seconds == 60
    finally:
        await _drop_events(fleet)


async def test_a_count_stored_as_true_and_corrected_to_one_is_written(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """a pattern stored with ``min_count: true`` is
    skipped. An edit correcting it to 1 was not written (a JSON value is compared with
    ``==`` to decide whether it changed, and true == 1): the save answered as made, the
    reload gave the stored true back, and the rule stayed skipped."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    rule = await _rule(
        fleet,
        rule_type="pattern",
        conditions={"event_type": kind, "min_count": True, "time_window_seconds": 60},
        check_interval_seconds=60,
        cooldown_seconds=0,
    )
    try:
        await _events(fleet, kind, 20)
        await _set_rule(rule.id, last_evaluated_at=datetime.now(UTC) - timedelta(seconds=30))
        assert (await _evaluate(fleet))["alerts_fired"] == 0

        async with CelerySessionLocal() as db:
            saved = await AlertRuleService(db).update_rule(
                rule.id,
                {"conditions": {"event_type": kind, "min_count": 1, "time_window_seconds": 60}},
            )
            await db.commit()
        assert saved is not None
        async with CelerySessionLocal() as db:
            count = (await db.get(AlertRule, rule.id)).conditions["min_count"]
        assert isinstance(count, int) and not isinstance(count, bool) and count == 1

        # The correction restarts the count: made a minute ago, the event at
        # 20 s counts.
        await _set_rule(
            rule.id,
            enabled_at=datetime.now(UTC) - timedelta(seconds=60),
            last_evaluated_at=datetime.now(UTC) - timedelta(seconds=30),
        )
        assert (await _evaluate(fleet))["alerts_fired"] == 1
    finally:
        await _drop_events(fleet)


# ── gate 05, ──────────────────────────────────────

_EXACT_LIMITS = [
    # 9007199254740993 read through a float is
    # 9007199254740992, and a reading of 9007199254740992 held ">= 9007199254740993".
    (9007199254740992.0, ">=", 9007199254740993, False),
    (9007199254740994.0, ">=", 9007199254740993, True),
    (9007199254740992.0, ">", 9007199254740993, False),
    (9007199254740994.0, ">", 9007199254740993, True),
    (9007199254740992.0, "<=", 9007199254740993, True),
    (9007199254740994.0, "<=", 9007199254740993, False),
    (9007199254740992.0, "<", 9007199254740993, True),
    (9007199254740992.0, "==", 9007199254740993, False),
    (9007199254740992.0, "!=", 9007199254740993, True),
    (-9007199254740992.0, ">=", -9007199254740993, True),
    (-9007199254740992.0, "<=", -9007199254740993, False),
    (9007199254740992.0, ">=", "9007199254740993", False),
    # What a float holds is compared as before.
    (9007199254740992.0, ">=", 9007199254740992, True),
    (9007199254740992.0, "==", 9007199254740992, True),
    (0.1, ">", 0.1, False),
    (0.1, "==", 0.1, True),
    (90.0, ">", 90, False),
    (90.5, ">", 90, True),
    (90.5, ">", "90", True),
    # a negative threshold under every operator.
    (-9007199254740992.0, ">", -9007199254740993, True),
    (-9007199254740994.0, ">", -9007199254740993, False),
    (-9007199254740992.0, "<", -9007199254740993, False),
    (-9007199254740994.0, "<", -9007199254740993, True),
    (-9007199254740992.0, "==", -9007199254740993, False),
    (-9007199254740992.0, "!=", -9007199254740993, True),
    # (High 3): a whole number however the text writes it.
    (9007199254740992.0, ">=", "9007199254740993.0", False),
    (9007199254740992.0, ">=", "9007199254740993e0", False),
    (9007199254740992.0, ">=", " 9007199254740993.000 ", False),
    (9007199254740994.0, ">=", "9.007199254740993E15", True),
    # (High 4): more digits than int(text) reads (Python's limit is 4,300).
    (90.5, ">", "0" * 4301 + "90", True),
    (89.5, ">", "0" * 4301 + "90", False),
    # Text a float writes itself as is that float.
    (1.5, ">=", "1.5", True),
    (1.25, ">=", "1.5", False),
    (0.1, "==", "0.1", True),
    (0.1, ">=", "0.10", True),
    (0.30000000000000004, "==", "0.30000000000000004", True),
    # a fraction a float cannot hold is compared with
    # its own value ("90.000000000000001" read as 90.0 held >= for a reading of 90).
    (90.0, ">=", "90.000000000000001", False),
    (90.0, ">", "90.000000000000001", False),
    (90.0, "<", "90.000000000000001", True),
    (90.0, "<=", "90.000000000000001", True),
    (90.0, "==", "90.000000000000001", False),
    (90.0, "!=", "90.000000000000001", True),
    (90.0, ">", "89.999999999999999", True),
    (90.0, ">=", "89.999999999999999", True),
    (90.0, "<", "89.999999999999999", False),
    (90.0, "<=", "89.999999999999999", False),
    (90.00000000000001, ">=", "90.000000000000001", True),
    (-90.0, "<=", "-90.000000000000001", False),
    (-90.0, ">", "-90.000000000000001", True),
    (0.1, ">=", "0.1000000000000000000001", True),
    (0.1, "<", "0.1000000000000000000001", False),
    (4503599627370496.0, ">=", "4503599627370496.5", False),
    (4503599627370497.0, ">=", "4503599627370496.5", True),
    # Python writes the float 1000000000000000128 as
    # 1.0000000000000001e+18, which is 1000000000000000100: a whole number is never taken
    # for the float its text rounds to.
    (1000000000000000128.0, "==", 1000000000000000100, False),
    (1000000000000000128.0, ">", 1000000000000000100, True),
    (1000000000000000000.0, ">", 1000000000000000100, False),
    (1000000000000000128.0, "==", "1000000000000000100", False),
    (1000000000000000128.0, ">", "1.0000000000000001e+18", True),
    (1000000000000000128.0, "==", 1000000000000000128, True),
    # (Low 6): == and != on the far side of a negative whole number.
    (-9007199254740994.0, "==", -9007199254740993, False),
    (-9007199254740994.0, "!=", -9007199254740993, True),
]


def _THRESHOLD_ID(value):
    return str(value)[:24]


@pytest.mark.parametrize(
    ("reading", "operator", "threshold", "breached"), _EXACT_LIMITS, ids=_THRESHOLD_ID
)
def test_a_threshold_a_float_cannot_hold_is_compared_exactly(
    reading, operator, threshold, breached
):
    assert AlertRuleService._compare(reading, operator, threshold) is breached


async def test_the_sql_breach_compares_a_threshold_exactly():
    """The sustained-duration path compares in SQL (``_breach_sql``): the same answers,
    on PostgreSQL."""
    from sqlalchemy import Float, literal

    async with CelerySessionLocal() as db:
        for reading, operator, threshold, breached in _EXACT_LIMITS:
            hit = AlertRuleService._breach_sql(literal(reading, Float), operator, threshold)
            assert hit is not None
            assert (await db.scalar(select(hit))) is breached, (reading, operator, threshold)
    assert AlertRuleService._breach_sql(literal(1.0, Float), ">=", "x") is None
    # A finite number past the largest float, as an int or as text: above every reading
    # or below every one (taken for no number, a rule ``< 1e400`` never fired).
    async with CelerySessionLocal() as db:
        for operator, threshold, breached in _PAST_THE_LARGEST:
            hit = AlertRuleService._breach_sql(literal(1.0, Float), operator, threshold)
            assert hit is not None
            assert (await db.scalar(select(hit))) is breached, (operator, threshold)


_PAST_THE_LARGEST = [
    (">=", 10**400, False),
    ("<", 10**400, True),
    (">", -(10**400), True),
    ("<", "1e400", True),
    ("<", "1.5e400", True),
    ("<=", "1e400", True),
    (">", "1e400", False),
    (">", "-1e400", True),
    ("<=", "-1e400", False),
    ("==", "1e400", False),
    ("!=", "1e400", True),
    ("<", "1.7976931348623159e308", True),
]


async def test_a_window_narrowed_for_a_while_still_holds_back_what_was_reported(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """a burst reported under a 300 s window; the
    window narrowed to 10 s and a new burst reported (its record dropped the first
    burst's run, out of a 10 s window's reach); the window widened again and an event
    committed late made the first burst reach the count again: it was reported a
    second time."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    wide = {"event_type": kind, "min_count": 3, "time_window_seconds": 300}
    narrow = {**wide, "time_window_seconds": 10}
    rule = await _rule(
        fleet,
        rule_type="pattern",
        conditions=wide,
        check_interval_seconds=60,
        cooldown_seconds=0,
    )

    async def check(conditions: dict) -> int:
        await _set_rule(
            rule.id,
            conditions=conditions,
            last_evaluated_at=datetime.now(UTC) - timedelta(seconds=30),
        )
        return (await _evaluate(fleet))["alerts_fired"]

    try:
        await _events(fleet, kind, 920, 919, 918)
        assert await check(wide) == 1
        await _events(fleet, kind, 20, 19, 18)
        assert await check(narrow) == 1
        # Stamped within the first burst's window, committed only now.
        await _events(fleet, kind, 850)

        assert await check(wide) == 0
        assert sum(a.occurrence_count for a in await _alerts(fleet) if a.rule_id == rule.id) == 2
    finally:
        await _drop_events(fleet)


# ── gate 05, ──────────────────────────────────────


async def test_a_burst_reported_under_a_narrow_window_is_held_back_under_a_wider_one(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """a run was kept for the window in force, so a
    burst reported under a 10 s window was dropped from the record by the check that
    reported it once it ended more than 910 s before (the next check reads windows
    ending up to 930 s back), and a wider window read it again and reported it a second
    time. Runs are kept for the longest window a rule can have."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    narrow = {"event_type": kind, "min_count": 3, "time_window_seconds": 10}
    wide = {**narrow, "time_window_seconds": 300}
    rule = await _rule(
        fleet,
        rule_type="pattern",
        conditions=narrow,
        check_interval_seconds=60,
        cooldown_seconds=0,
    )

    async def check(conditions: dict) -> int:
        await _set_rule(
            rule.id,
            conditions=conditions,
            last_evaluated_at=datetime.now(UTC) - timedelta(seconds=30),
        )
        return (await _evaluate(fleet))["alerts_fired"]

    try:
        # Committed late: its windows end 923 s back, within what the check reads.
        await _events(fleet, kind, 925, 924, 923)
        assert await check(narrow) == 1

        assert await check(wide) == 0
        assert await check(narrow) == 0
        assert sum(a.occurrence_count for a in await _alerts(fleet) if a.rule_id == rule.id) == 1
    finally:
        await _drop_events(fleet)


def test_a_burst_grown_at_its_start_is_remembered_from_there():
    """a burst reported under a 60 s window (events at
    98, 99 and 100 s), then events at 58, 59 and 60 s committed late: one run from 60 to
    100 s, held back as the burst, but recorded only from 100 s. With the window
    narrowed to 10 s, the earlier events alone were read as a new burst."""
    origin = datetime.now(UTC) - timedelta(seconds=10_000)

    def at(seconds: float) -> datetime:
        return origin + timedelta(seconds=seconds)

    def record(reported, new, check, extended=None):
        when = at(check)
        metadata = AlertRuleService._runs_record(
            reported,
            new,
            when - timedelta(seconds=AlertRuleService._PATTERN_LATE_SECONDS),
            when,
            60.0,
            extended,
        )
        return AlertRuleService._reported_runs(Alert(extra_metadata=metadata))

    reported = record((None, []), [(at(100), at(100), 3)], 130)
    grown = (at(60), at(100), 3)
    assert AlertRuleService._run_reported(grown, reported, 60.0)
    extended = AlertRuleService._extended_runs([grown], reported, 60.0)
    assert extended == [(at(60), at(100), at(130))]
    reported = record(reported, [], 190, extended)

    assert reported[1] == [(at(60), at(100), at(130))]
    assert AlertRuleService._run_reported((at(60), at(60), 3), reported, 10.0)
    # A run reaching past the reporting check is still new, as before.
    assert not AlertRuleService._run_reported((at(60), at(200), 3), reported, 10.0)


# ── gate 05, ──────────────────────────────────────


def test_merged_runs_answer_as_the_runs_kept_apart():
    """the record merges overlapping runs of different checks; for any run a
    later check finds, ``_run_reported`` answers as it did with the runs kept apart (a
    merge with the later check's time,'s, answers otherwise)."""
    origin = datetime.now(UTC) - timedelta(seconds=10_000)
    check = origin + timedelta(seconds=200)
    keep_after = origin - timedelta(days=2)  # nothing dropped

    def at(seconds: float) -> datetime:
        return origin + timedelta(seconds=seconds)

    rng = random.Random(15)
    for _ in range(3000):
        window = float(rng.choice([1, 2, 5, 10]))
        apart = []
        for _ in range(rng.randint(1, 5)):
            first = rng.randint(0, 60)
            last = first + rng.randint(0, 15)
            apart.append((at(first), at(last), at(last + rng.randint(0, 20))))
        record = AlertRuleService._runs_record((None, apart), [], keep_after, check, window)
        merged = AlertRuleService._reported_runs(Alert(extra_metadata=record))
        assert len(merged[1]) <= len(set(apart))
        start = rng.randint(-10, 80)
        probe = (at(start), at(start + rng.randint(0, 20)), 1)
        assert AlertRuleService._run_reported(
            probe, (None, apart), window
        ) == AlertRuleService._run_reported(probe, merged, window), (apart, probe)


def test_a_burst_checked_often_is_one_run_and_a_late_burst_before_it_still_fires():
    """a one-second window and a count of one, an
    event every 0.8 s from 100 s and a manual check after each. Each check reported the
    grown burst as a run of its own; after 1,001 checks the first went into the floor
    (100 s), and an event stamped 50 s, committed late within the lateness allowance,
    was held back. The runs overlap and are one."""
    origin = datetime.now(UTC) - timedelta(seconds=10_000)
    late = timedelta(seconds=AlertRuleService._PATTERN_LATE_SECONDS)

    def at(seconds: float) -> datetime:
        return origin + timedelta(seconds=seconds)

    reported: tuple = (None, [])
    for k in range(1001):
        check = at(100 + 0.8 * k + 0.1)
        run = (at(100), at(100 + 0.8 * k), 1)
        new = [] if AlertRuleService._run_reported(run, reported, 1.0) else [run]
        extended = AlertRuleService._extended_runs([run], reported, 1.0)
        metadata = AlertRuleService._runs_record(reported, new, check - late, check, 1.0, extended)
        reported = AlertRuleService._reported_runs(Alert(extra_metadata=metadata))
        assert new, k  # the burst grew past the previous check: reported each time

    assert reported[0] is None
    assert reported[1] == [(at(100), at(900), at(900.1))]
    assert not AlertRuleService._run_reported((at(50), at(50), 1), reported, 1.0)


def test_the_floor_of_dropped_runs_stays_before_the_next_check_s_range():
    """past the bound, the oldest runs are dropped, and they never hold back a
    window a later check reads: those ending within the next check's range (after this
    check's time less the lateness allowance) are let go, and raise no floor."""
    now = datetime.now(UTC)
    keep_after = now - timedelta(seconds=AlertRuleService._PATTERN_LATE_SECONDS)
    kept = AlertRuleService._PATTERN_RUNS_KEPT
    runs = [
        (keep_after + timedelta(seconds=0.5 * i), keep_after + timedelta(seconds=0.5 * i), now)
        for i in range(1, kept + 6)
    ]

    metadata = AlertRuleService._runs_record((None, runs), [], keep_after, now, 0.1)
    floor, left = AlertRuleService._reported_runs(Alert(extra_metadata=metadata))

    assert len(left) == kept
    assert floor is None
    # A run of windows before the runs kept is still new.
    probe = (
        keep_after + timedelta(seconds=0.25),
        keep_after + timedelta(seconds=0.25),
        1,
    )
    assert not AlertRuleService._run_reported(probe, (floor, left[5:]), 0.1)


def test_a_window_before_the_runs_dropped_past_the_cap_is_still_new():
    """(High)a check reading a range owed kept runs from half an hour before its
    range and reported 1,001 one-second runs, two seconds apart, from T+60 s. Past the
    cap the floor rose to the first one's end: an event at T+30 s committed after that
    check, read again for the range owed, was taken for reported and lost. The runs
    dropped become one run in the place of one kept: a window before it is new, theirs
    are not."""
    now = datetime.now(UTC)
    late = timedelta(seconds=AlertRuleService._PATTERN_LATE_SECONDS)
    start = now - timedelta(minutes=60)

    def at(seconds: float) -> datetime:
        return start + timedelta(seconds=seconds)

    new = [(at(60 + 2 * k), at(60 + 2 * k), 1) for k in range(1001)]
    metadata = AlertRuleService._runs_record(
        (None, []), new, start - 2 * late, now, 1.0, floor_before=now - late
    )
    reported = AlertRuleService._reported_runs(Alert(extra_metadata=metadata))

    assert not AlertRuleService._run_reported((at(30), at(30), 1), reported, 1.0)
    assert reported[0] is None
    assert len(reported[1]) == AlertRuleService._PATTERN_RUNS_KEPT
    assert reported[1][0] == (at(60), at(62), now)
    assert all(AlertRuleService._run_reported(run, reported, 1.0) for run in new)


def test_runs_past_the_cap_never_move_an_old_alert_s_floor():
    """(High)an old alert's floor T stood (its events unread) when a check at
    T+60 minutes reported 1,001 one-second runs, two seconds apart, from T+20 minutes at
    its site. Past the cap the floor rose to the first one's end, still the old alerts':
    once their events were read, the lateness allowance was measured from it, every
    window through T+5 minutes counted as reported, and a burst committed late at T-5
    minutes was lost. The floor stays T; a run from before it is let go, not joined to
    the others (the floor holds it, and its runs are counted from the events)."""
    now = datetime.now(UTC)
    late = timedelta(seconds=AlertRuleService._PATTERN_LATE_SECONDS)
    floor = now - timedelta(minutes=60)

    def at(seconds: float) -> datetime:
        return floor + timedelta(seconds=seconds)

    new = [(at(1200 + 2 * k), at(1200 + 2 * k), 1) for k in range(1001)]
    # A run reported before the floor under another spelling (a re-key's merge).
    before = (at(-3600), at(-3600), at(-3600))
    metadata = AlertRuleService._runs_record(
        (floor, [before]), new, floor - 2 * late, now, 1.0, legacy=True, floor_before=now - late
    )
    reported = AlertRuleService._reported_runs(Alert(extra_metadata=metadata))

    assert reported[0] == floor
    assert metadata["pattern_legacy"] is True
    assert len(reported[1]) == AlertRuleService._PATTERN_RUNS_KEPT
    assert all(AlertRuleService._run_reported(run, reported, 1.0) for run in new)
    # The runs kept hold back no window of the lateness allowance before the floor: the
    # count the old alert told judges those once its events are read.
    burst = (at(-300), at(-299.5), 2)
    assert not AlertRuleService._run_reported(burst, (None, reported[1]), 1.0)


async def test_a_rule_s_count_restarts_when_what_it_judges_by_changes(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """a 60 s window reported a burst (events at 200,
    199 and 198 s ago) and held back a late one joined to it (240 to 238 s); narrowed
    to 10 s, a late burst between them (220 to 218 s) was taken for one reported and
    never fired. An edit to what a rule judges by restarts its count, as turning it on
    does: a burst from before the edit is not counted, one after it is."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    wide = {"event_type": kind, "min_count": 3, "time_window_seconds": 60}
    try:
        rule = await _pattern(fleet, kind)
        await _set_rule(rule.id, created_at=datetime.now(UTC) - timedelta(seconds=600))
        await _events(fleet, kind, 200, 199, 198)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        await _events(fleet, kind, 240, 239, 238)
        await _set_rule(rule.id, last_evaluated_at=datetime.now(UTC) - timedelta(seconds=60))
        assert (await _evaluate(fleet))["alerts_fired"] == 0

        async def stored() -> AlertRule:
            async with CelerySessionLocal() as db:
                return await db.get(AlertRule, rule.id)

        before = (await stored()).enabled_at
        async with CelerySessionLocal() as db:
            await AlertRuleService(db).update_rule(rule.id, {"name": "renamed"})
            await AlertRuleService(db).update_rule(rule.id, {"conditions": dict(wide)})
            await db.commit()
        assert (await stored()).enabled_at == before  # nothing it judges by changed

        async with CelerySessionLocal() as db:
            await AlertRuleService(db).update_rule(
                rule.id, {"conditions": {**wide, "time_window_seconds": 10}}
            )
            await db.commit()
        changed = (await stored()).enabled_at
        assert changed is not None and datetime.now(UTC) - changed < timedelta(seconds=60)

        await _events(fleet, kind, 220, 219, 218)  # stamped before the edit
        await _set_rule(rule.id, last_evaluated_at=datetime.now(UTC) - timedelta(seconds=60))
        assert (await _evaluate(fleet))["alerts_fired"] == 0

        # The edit a minute and a half ago: a burst stamped after it fires.
        await _set_rule(
            rule.id,
            enabled_at=datetime.now(UTC) - timedelta(seconds=90),
            last_evaluated_at=datetime.now(UTC) - timedelta(seconds=60),
        )
        await _events(fleet, kind, 50, 49, 48)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
    finally:
        await _drop_events(fleet)


@pytest.mark.parametrize(
    ("edit", "restarts"),
    [
        ({"conditions": {"metric": "device.cpu_usage", "operator": ">", "value": 95}}, True),
        ({"conditions": {"metric": "device.cpu_usage", "operator": ">", "value": 90.0}}, False),
        ({"scope": "organization", "scope_ids": None}, False),
        ({"device_types": ["switch"]}, True),
        ({"rule_type": "anomaly", "conditions": {"metric": "device.cpu_usage"}}, True),
        ({"check_interval_seconds": 120}, False),
        ({"description": "edited"}, False),
        ({"severity": "warning"}, False),
    ],
    ids=[
        "threshold",
        "same-threshold-as-float",
        "same-scope",
        "device-types",
        "rule-type",
        "interval",
        "text",
        "severity",
    ],
)
async def test_an_edit_restarts_the_count_only_when_it_changes_what_is_judged(  # noqa: F811
    fleet,  # noqa: F811
    edit,
    restarts,
):
    """a sustained threshold is timed from an edit of its threshold, as a
    pattern counts from an edit of its window; a name, text, severity or interval edit
    leaves the count running."""
    rule = await _rule(fleet, conditions=dict(CPU), scope="organization")
    async with CelerySessionLocal() as db:
        before = (await db.get(AlertRule, rule.id)).enabled_at
        await AlertRuleService(db).update_rule(rule.id, dict(edit))
        await db.commit()
    async with CelerySessionLocal() as db:
        after = (await db.get(AlertRule, rule.id)).enabled_at
    assert (after != before) is restarts


# ── gate 05, ──────────────────────────────────────


async def _restarted(rule_id, edit) -> bool:
    async with CelerySessionLocal() as db:
        before = (await db.get(AlertRule, rule_id)).enabled_at
        await AlertRuleService(db).update_rule(rule_id, dict(edit))
        await db.commit()
    async with CelerySessionLocal() as db:
        return (await db.get(AlertRule, rule_id)).enabled_at != before


@pytest.mark.parametrize(
    ("conditions", "restarts"),
    [
        pytest.param({"min_count": 3}, True, id="window taken from the interval"),
        pytest.param({"min_count": 3, "time_window_seconds": 60}, False, id="its own window"),
    ],
)
async def test_a_pattern_counting_over_its_interval_restarts_when_it_changes(  # noqa: F811
    fleet,  # noqa: F811
    conditions,
    restarts,
):
    """a pattern without a window counts over its check
    interval; the interval shortened, its record held back a burst no check had seen.
    The count restarts when the window it counts over changes, not when an interval
    beside its own window does."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    rule = await _rule(
        fleet,
        rule_type="pattern",
        conditions={"event_type": kind, **conditions},
        check_interval_seconds=300,
    )

    assert await _restarted(rule.id, {"check_interval_seconds": 60}) is restarts


async def test_the_same_targets_in_another_order_do_not_restart_the_count(  # noqa: F811
    fleet,  # noqa: F811
):
    """targets saved again in another order restarted
    the count, and a burst awaiting its check was lost."""
    first, second = str(uuid4()), str(uuid4())
    rule = await _rule(fleet, conditions=dict(CPU), scope="site", scope_ids=[first, second])

    assert await _restarted(rule.id, {"scope_ids": [second, first]}) is False
    assert await _restarted(rule.id, {"scope_ids": [second, first, first]}) is False
    assert await _restarted(rule.id, {"scope_ids": [second]}) is True


async def test_readings_from_before_a_threshold_edit_do_not_hold_its_breach(  # noqa: F811
    fleet,  # noqa: F811
):
    """(Low 7)a ten-minute rule whose threshold was edited a minute ago does not
    fire on ten minutes of readings over the new one: the duration runs from the edit."""
    rule = await _rule(fleet, for_duration_seconds=600)
    await _points(fleet, ("hot", 95.0, 610), ("hot", 96.0, 310), ("hot", 97.0, 10))
    assert await _restarted(rule.id, {"conditions": {**CPU, "value": 94}}) is True
    await _set_rule(rule.id, enabled_at=datetime.now(UTC) - timedelta(seconds=60))

    assert (await _evaluate(fleet))["alerts_fired"] == 0
    await _set_rule(rule.id, enabled_at=datetime.now(UTC) - timedelta(days=1))
    assert (await _evaluate(fleet))["alerts_fired"] == 1


def test_an_edit_caps_each_tag_and_device_type_as_create_does():
    """PATCH stored a tag or a device type a new
    rule could not hold."""
    with pytest.raises(ValidationError):
        AlertRuleUpdate(tags=["x" * 65])
    with pytest.raises(ValidationError):
        AlertRuleUpdate(device_types=["x" * 65])
    assert AlertRuleUpdate(tags=["x" * 64], device_types=["switch"]).tags == ["x" * 64]


# ── gate 05, ──────────────────────────────────────


@pytest.mark.parametrize(
    ("before", "after", "restarts"),
    [
        pytest.param(2**100, 2**100 + 1, True, id="a float, then one past it"),
        pytest.param(10**30, 10**30 + 1, False, id="no float between them"),
    ],
)
async def test_a_threshold_past_28_digits_restarts_when_the_check_reads_it_otherwise(  # noqa: F811
    fleet,  # noqa: F811
    before,
    after,
    restarts,
):
    """the numbers were compared through a 28-digit
    context, and 2**100 + 1 read as 2**100: the edit left the count running, though a
    reading of 2**100 held ``>=`` the one and not the other. No float lies between
    10**30 and 10**30 + 1: every reading answers both alike, and the count runs on."""
    rule = await _rule(fleet, conditions={**CPU, "operator": ">=", "value": before})
    edit = {"conditions": {**CPU, "operator": ">=", "value": after}}

    assert await _restarted(rule.id, edit) is restarts


@pytest.mark.parametrize(
    ("rule_type", "conditions", "edit", "restarts"),
    [
        pytest.param(
            "pattern",
            {"event_type": "camera.motion"},
            {"event_type": "camera.motion", "time_window_seconds": 300},
            False,
            id="a window written out equal to the interval",
        ),
        pytest.param(
            "pattern",
            {"event_type": "camera.motion", "min_count": 2},
            {"event_type": "camera.motion", "min_count": 1.5},
            False,
            id="a count the check rounds to the same",
        ),
        pytest.param(
            "pattern",
            {"event_type": "camera.motion"},
            {"event_type": "camera.motion", "min_count": 1},
            False,
            id="the default count written out",
        ),
        pytest.param(
            "anomaly",
            {"metric": "device.cpu_usage"},
            {"metric": "device.cpu_usage", "std_dev_threshold": 3.0},
            False,
            id="the default deviation written out",
        ),
        pytest.param(
            "anomaly",
            {"metric": "device.cpu_usage", "baseline_window_seconds": 32_400},
            {"metric": "device.cpu_usage"},
            False,
            id="a baseline equal to the derived one",
        ),
        pytest.param(
            "pattern",
            {"event_type": "camera.motion"},
            {"event_type": "camera.motion", "min_count": 2},
            True,
            id="another count",
        ),
        pytest.param(
            "pattern",
            {"event_type": "camera.motion"},
            {"event_type": "camera.motion", "note": "x"},
            True,
            id="a condition no check reads",
        ),
        pytest.param(
            "threshold",
            dict(CPU),
            {**CPU, "value": "90"},
            True,
            id="a threshold written as text",
        ),
    ],
)
async def test_an_edit_restarts_only_when_the_check_reads_it_otherwise(  # noqa: F811
    fleet,  # noqa: F811
    rule_type,
    conditions,
    edit,
    restarts,
):
    """the stored conditions were compared, and an edit
    the check reads the same (a window written out equal to the interval it took, the
    default count added) restarted the count and lost a burst in progress. What the
    check reads, defaults included, is compared; a condition no check reads, and a
    threshold the event fallback reads as text, still restart."""
    rule = await _rule(fleet, rule_type=rule_type, conditions=conditions)

    assert await _restarted(rule.id, {"conditions": edit}) is restarts


async def test_an_edit_waits_for_a_check_of_the_rule(  # noqa: F811
    fleet,  # noqa: F811
    monkeypatch,
):
    """an edit committed after a check had taken the
    rule and before it judged it; the check fired on the threshold the edit had just
    raised, after the edit. The edit waits for the check's commit."""
    await _points(fleet, ("hot", 95.0, 10))
    rule = await _rule(fleet)
    real = AlertRuleService._take_rule
    seen: dict[str, object] = {}

    async def _edit() -> None:
        async with CelerySessionLocal() as db:
            service = AlertRuleService(db)
            await service.get_rule(rule.id, for_update=True)
            await service.update_rule(rule.id, {"conditions": {**CPU, "value": 99}})
            await db.commit()

    async def _taken_then_edited(self, listed, *, due_only, filters, **kwargs):
        taken = await real(self, listed, due_only=due_only, filters=filters, **kwargs)
        if taken and "edit" not in seen:
            edit = asyncio.ensure_future(_edit())
            done, _ = await asyncio.wait({edit}, timeout=1.0)
            seen["edit"] = edit
            seen["during"] = bool(done)
        return taken

    monkeypatch.setattr(AlertRuleService, "_take_rule", _taken_then_edited)
    fired = (await _evaluate(fleet))["alerts_fired"]
    await asyncio.wait_for(seen["edit"], 15)

    assert seen["during"] is False  # it waited for the check to commit
    assert fired == 1  # judged under what it read, committed before the edit
    async with CelerySessionLocal() as db:
        assert (await db.get(AlertRule, rule.id)).conditions["value"] == 99


@pytest.mark.parametrize("change", ["edit", "delete"])
async def test_an_edit_or_delete_held_past_its_wait_by_a_check_changes_nothing(  # noqa: F811
    fleet,  # noqa: F811
    monkeypatch,
    change,
):
    """An edit or delete that waited its while behind a check answers that the rule is
    being checked, and nothing changed."""
    import app.services.alert_rules as alert_rules_module
    from app.services.alert_rules import RuleBeingChecked

    monkeypatch.setattr(alert_rules_module, "_RULE_EDIT_WAIT_SECONDS", 0.2)
    rule = await _rule(fleet)
    key = _held_rule_key(rule.id)
    async with CelerySessionLocal() as checking:
        await checking.execute(select(func.pg_advisory_xact_lock(key)))
        async with CelerySessionLocal() as db:
            service = AlertRuleService(db)
            with pytest.raises(RuleBeingChecked):
                if change == "edit":
                    await service.get_rule(rule.id, for_update=True)
                else:
                    await service.delete_rule(rule.id)
            await db.rollback()
        await checking.rollback()
    async with CelerySessionLocal() as db:
        stored = await db.get(AlertRule, rule.id)
        assert stored.deleted_at is None and stored.conditions == CPU


def _held_rule_key(rule_id) -> int:
    from app.services.alert_rules import _RULE_LOCK, _lock_key

    return _lock_key(_RULE_LOCK, rule_id)


def _check_mark_key(rule_id) -> int:
    from app.services.alert_rules import _CHECK_MARK, _lock_key

    return _lock_key(_CHECK_MARK, rule_id)


def _edit_mark_key(rule_id) -> int:
    from app.services.alert_rules import _EDIT_MARK, _lock_key

    return _lock_key(_EDIT_MARK, rule_id)


async def _hold_as_a_check(db, rule_id) -> None:
    """``db`` holds ``rule_id`` as a check does: the rule's lock and the check's mark."""
    await db.execute(select(func.pg_advisory_xact_lock(_held_rule_key(rule_id))))
    await db.execute(select(func.pg_advisory_xact_lock_shared(_check_mark_key(rule_id))))


async def test_a_check_waits_out_an_edit_holding_the_rule(fleet):  # noqa: F811
    """an edit held the rule when its check came; the
    check passed it over, and a breach gone by the next pass was never reported. The
    check waits for the edit's commit, then checks the rule as edited."""
    await _points(fleet, ("hot", 95.0, 10))
    rule = await _rule(fleet)
    async with CelerySessionLocal() as editing:
        service = AlertRuleService(editing)
        await service.get_rule(rule.id, for_update=True)
        check = asyncio.ensure_future(_evaluate(fleet))
        await asyncio.sleep(0.5)
        waited = not check.done()
        await service.update_rule(rule.id, {"name": "renamed"})
        await editing.commit()
    result = await asyncio.wait_for(check, 15)

    assert waited  # the check waited for the edit
    assert result["rules_evaluated"] == 1 and result["alerts_fired"] == 1


async def test_a_pass_passes_over_at_once_the_rules_another_pass_holds(  # noqa: F811
    fleet,  # noqa: F811
):
    """Another pass holds its rules to its end: they are passed over at once, and the
    check still waits for a rule an edit holds (the
    wait was the pass's, and one spent on rules another pass held left none for an
    edit's)."""
    await _points(fleet, ("hot", 95.0, 10))
    held = [await _rule(fleet) for _ in range(4)]
    edited = await _rule(fleet)
    loop = asyncio.get_running_loop()
    async with CelerySessionLocal() as other_pass, CelerySessionLocal() as editing:
        for rule in held:
            await _hold_as_a_check(other_pass, rule.id)
        await AlertRuleService(editing).get_rule(edited.id, for_update=True)
        started = loop.time()
        check = asyncio.ensure_future(_evaluate(fleet))
        await asyncio.sleep(1.0)
        await editing.commit()
        result = await asyncio.wait_for(check, 15)
        took = loop.time() - started
        await other_pass.rollback()

    assert result["rules_evaluated"] == 1 and result["alerts_fired"] == 1
    assert took < 3.5  # the edit's second, not a wait for each rule another pass held


async def test_an_edit_over_a_number_no_browser_reads_exactly_is_refused(fleet):  # noqa: F811
    """a browser reads 2**100 as the float nearest it,
    which reads back as another number, and the same float stands for 2**100 + 1; an
    edit opened over it can neither keep it nor tell whether it changed. Stored before
    the API refused such numbers, the edit over it answers 422 and nothing changes."""
    from app.api.v1.endpoints import alert_rules as ep

    rule = await _rule(fleet, conditions={**CPU, "value": 2**100})
    user = SimpleNamespace(id=None, organization_id=fleet["org"], is_site_limited=False)
    # What the editor sends: the conditions it opened, parsed from the browser's JSON.
    body = AlertRuleUpdate.model_validate_json(
        '{"conditions": {"metric": "device.cpu_usage", "operator": ">=", '
        '"value": 1.2676506002282294e+30}, "expected": {"conditions": '
        '{"metric": "device.cpu_usage", "operator": ">", "value": 1.2676506002282294e+30}}}'
    )

    async with CelerySessionLocal() as db:
        with pytest.raises(HTTPException) as refused:
            await ep.update_alert_rule(rule.id, body, db=db, user=user)
        await db.rollback()
    async with CelerySessionLocal() as db:
        stored = (await db.get(AlertRule, rule.id)).conditions

    assert refused.value.status_code == 422 and "conditions.value" in refused.value.detail
    assert stored == {**CPU, "value": 2**100}


async def test_an_edit_is_compared_as_the_database_stores_it(fleet):  # noqa: F811
    """an edit was compared before the database stored
    it; a float written with an exponent is stored as a whole number (``1e+30`` is
    10**30), so the comparison the count was kept or restarted on was not the one the
    check reads. 10**30 sent as the float 1e30 stores 10**30 again: nothing changed."""
    rule = await _rule(fleet, conditions={**CPU, "value": 10**30})

    assert await _restarted(rule.id, {"conditions": {**CPU, "value": 1e30}}) is False
    async with CelerySessionLocal() as db:
        assert (await db.get(AlertRule, rule.id)).conditions["value"] == 10**30


@pytest.mark.parametrize(
    ("conditions", "edit", "duration", "restarts"),
    [
        pytest.param(
            {**CPU, "value": 9007199254740992},
            {**CPU, "value": 9007199254740993},
            300,
            False,
            id="a limit no float lies between",
        ),
        pytest.param(
            {**CPU, "operator": ">", "value": 90},
            {**CPU, "operator": ">=", "value": 90.00000000000001},
            300,
            False,
            id="greater than written as at least the next float",
        ),
        pytest.param(
            {**CPU, "value": 0.0},
            {**CPU, "value": -0.0},
            300,
            False,
            id="minus zero",
        ),
        pytest.param(
            dict(CPU), {**CPU, "value": "90"}, 300, False, id="text on a rule holding a duration"
        ),
        pytest.param(dict(CPU), {**CPU, "value": "90"}, 0, True, id="text the fallback reads"),
        pytest.param(dict(CPU), {**CPU, "value": 91}, 300, True, id="another limit"),
        pytest.param(
            {**CPU, "value": 9007199254740992},
            {**CPU, "operator": ">=", "value": 9007199254740992},
            300,
            True,
            id="the limit itself now held",
        ),
    ],
)
async def test_an_equal_comparison_restarts_nothing(  # noqa: F811
    fleet,  # noqa: F811
    conditions,
    edit,
    duration,
    restarts,
):
    """``> 9007199254740992`` and
    ``> 9007199254740993`` hold for the same readings, and a limit written as text on a
    rule that holds a duration is read as the number (it has no event fallback); each
    restarted a sustained breach in progress. The readings a comparison holds for are
    compared."""
    rule = await _rule(fleet, conditions=conditions, for_duration_seconds=duration)

    assert await _restarted(rule.id, {"conditions": edit}) is restarts


async def test_a_delete_checks_the_rule_it_holds(fleet):  # noqa: F811
    """DELETE checked the rule's scope, then waited for
    the rule; an edit that held it meanwhile made it organization-wide, and the delete
    removed a rule its site-limited caller may not reach. The rule is checked once
    held."""
    from app.api.v1.endpoints import alert_rules as ep
    from tests.security.test_pentest_alert_rule_update_sitegrant import (
        _make_user as _site_user,
    )

    rule = await _rule(fleet, scope="site", scope_ids=[str(fleet["site"])])
    user = _site_user(fleet["org"], grants=[fleet["site"]])

    async def _delete() -> None:
        async with CelerySessionLocal() as db:
            await ep.delete_alert_rule(rule.id, db=db, user=user)

    async with CelerySessionLocal() as editing:
        service = AlertRuleService(editing)
        await service.get_rule(rule.id, for_update=True)
        deleting = asyncio.ensure_future(_delete())
        await asyncio.sleep(0.5)
        await service.update_rule(rule.id, {"scope": "organization", "scope_ids": None})
        await editing.commit()
    with pytest.raises(HTTPException) as refused:
        await asyncio.wait_for(deleting, 15)

    assert refused.value.status_code == 404
    async with CelerySessionLocal() as db:
        assert (await db.get(AlertRule, rule.id)).deleted_at is None


@pytest.mark.parametrize("change", ["edit", "delete"])
async def test_an_edit_or_delete_held_past_its_wait_answers_409(  # noqa: F811
    fleet,  # noqa: F811
    monkeypatch,
    change,
):
    """through the routes, a check holding the rule past
    the wait answers 409, and the request's transaction is left usable."""
    import app.services.alert_rules as alert_rules_module
    from app.api.v1.endpoints import alert_rules as ep

    monkeypatch.setattr(alert_rules_module, "_RULE_EDIT_WAIT_SECONDS", 0.2)
    rule = await _rule(fleet)
    user = SimpleNamespace(id=None, organization_id=fleet["org"], is_site_limited=False)
    async with CelerySessionLocal() as checking:
        await checking.execute(select(func.pg_advisory_xact_lock(_held_rule_key(rule.id))))
        async with CelerySessionLocal() as db:
            with pytest.raises(HTTPException) as refused:
                if change == "edit":
                    await ep.update_alert_rule(
                        rule.id, AlertRuleUpdate(name="renamed"), db=db, user=user
                    )
                else:
                    await ep.delete_alert_rule(rule.id, db=db, user=user)
            await db.rollback()
            assert (await db.execute(text("SELECT 1"))).scalar_one() == 1
        await checking.rollback()

    assert refused.value.status_code == 409
    async with CelerySessionLocal() as db:
        stored = await db.get(AlertRule, rule.id)
        assert stored.deleted_at is None and stored.name == rule.name


async def test_a_wait_set_before_the_edit_is_kept(fleet):  # noqa: F811
    """the edit's own lock wait was put back to the
    default, not to the one the transaction had set before it."""
    rule = await _rule(fleet)
    async with CelerySessionLocal() as db:
        await db.execute(text("SET LOCAL lock_timeout = '3s'"))
        await AlertRuleService(db).get_rule(rule.id, for_update=True)
        assert (await db.execute(text("SHOW lock_timeout"))).scalar_one() == "3s"
        await db.rollback()


@pytest.mark.parametrize(
    ("deviation", "expected"),
    [
        pytest.param(10**400, float("inf"), id="an integer past the largest float"),
        pytest.param(-(10**400), 3.0, id="a negative one"),
        pytest.param(4, 4.0, id="an ordinary one"),
        pytest.param("x", 3.0, id="no number"),
    ],
)
def test_an_anomaly_deviation_past_the_largest_float_is_never_reached(deviation, expected):
    """``10**400`` deviations read as the default 3,
    and an ordinary deviation of four fired."""
    assert AlertRuleService._anomaly_deviation({"std_dev_threshold": deviation}) == expected


# ── release gate 05, ───────────


async def test_a_check_keeps_its_turn_before_an_edit_that_came_after_it(fleet):  # noqa: F811
    """a check polled for a rule an edit held, and an
    edit that came after it took the rule first; edits one after another kept the check
    from it. The check waits in turn: the next edit finds the check's alert committed."""
    await _points(fleet, ("hot", 95.0, 10))
    rule = await _rule(fleet)

    async def _next_edit() -> int:
        async with CelerySessionLocal() as db:
            await AlertRuleService(db).get_rule(rule.id, for_update=True)
            fired = (
                await db.execute(
                    select(func.count())
                    .select_from(Alert)
                    .where(Alert.organization_id == fleet["org"])
                )
            ).scalar_one()
            await db.rollback()
        return int(fired)

    async with CelerySessionLocal() as editing:
        await AlertRuleService(editing).get_rule(rule.id, for_update=True)
        check = asyncio.ensure_future(_evaluate(fleet))
        await asyncio.sleep(0.5)
        following = asyncio.ensure_future(_next_edit())
        await asyncio.sleep(0.5)
        await editing.commit()
    result = await asyncio.wait_for(check, 15)

    assert await asyncio.wait_for(following, 15) == 1  # the check came first
    assert result["rules_evaluated"] == 1 and result["alerts_fired"] == 1


@pytest.mark.parametrize("change", ["edit", "delete"])
async def test_a_caller_who_may_not_reach_a_rule_holds_nothing_of_it(  # noqa: F811
    fleet,  # noqa: F811
    change,
):
    """PATCH and DELETE took the rule's locks
    before the organization and grant checks, so a site-limited caller could keep a
    sibling site's rule from its checks. A caller refused holds no lock."""
    from app.api.v1.endpoints import alert_rules as ep
    from tests.security.test_pentest_alert_rule_update_sitegrant import (
        _make_user as _site_user,
    )

    rule = await _rule(fleet, scope="site", scope_ids=[str(fleet["site"])])
    user = _site_user(fleet["org"], grants=[uuid4()])
    async with CelerySessionLocal() as db:
        with pytest.raises(HTTPException):
            if change == "edit":
                await ep.update_alert_rule(
                    rule.id, AlertRuleUpdate(name="renamed"), db=db, user=user
                )
            else:
                await ep.delete_alert_rule(rule.id, db=db, user=user)
        locks = (
            await db.execute(
                text(
                    "SELECT count(*) FROM pg_locks"
                    " WHERE locktype = 'advisory' AND pid = pg_backend_pid()"
                )
            )
        ).scalar_one()
        await db.rollback()

    assert locks == 0


async def test_a_held_breach_is_read_from_one_snapshot(fleet, monkeypatch):  # noqa: F811
    """the series held for the duration and their
    latest samples were two reads; a batch committed between them changed what the
    second saw, and a breach held when the check began fired nothing."""
    await _points(
        fleet, ("hot", 95.0, 900), ("hot", 96.0, 600), ("hot", 97.0, 300), ("hot", 98.0, 10)
    )
    await _rule(fleet, for_duration_seconds=600)
    held_series = AlertRuleService._sustained_series

    async def _then_a_batch(self, *args, **kwargs):
        held = await held_series(self, *args, **kwargs)
        await _points(fleet, ("hot", 20.0, 1))  # committed between the reads
        return held

    monkeypatch.setattr(AlertRuleService, "_sustained_series", _then_a_batch)

    assert (await _evaluate(fleet))["alerts_fired"] == 1


@pytest.mark.parametrize(
    ("scope", "edit", "restarts"),
    [
        pytest.param("organization", [], False, id="cleared on an organization-wide rule"),
        pytest.param("organization", None, False, id="set to none on one"),
        pytest.param("site", [str(uuid4())], True, id="another site on a site rule"),
    ],
)
async def test_targets_a_rule_never_reads_restart_nothing(  # noqa: F811
    fleet,  # noqa: F811
    scope,
    edit,
    restarts,
):
    """an organization-wide rule kept the targets of
    the scope it had before; clearing them restarted it, and a sustained breach lost its
    readings. Only a scope that reads its targets is restarted by them."""
    rule = await _rule(fleet, scope=scope, scope_ids=[str(fleet["site"])], for_duration_seconds=300)

    assert await _restarted(rule.id, {"scope_ids": edit}) is restarts


async def test_a_float_sent_without_what_was_opened_is_the_edit_s(fleet):  # noqa: F811
    """``1e23`` sent on purpose over
    99999999999999991611392 (the same float) is a new limit, 10**23 as stored."""
    assert float(99999999999999991611392) == 1e23
    rule = await _rule(fleet, conditions={**CPU, "value": 99999999999999991611392})
    async with CelerySessionLocal() as db:
        await AlertRuleService(db).update_rule(
            rule.id, {"conditions": {**CPU, "operator": ">=", "value": 1e23}}
        )
        await db.commit()
    async with CelerySessionLocal() as db:
        conditions = (await db.get(AlertRule, rule.id)).conditions

    assert conditions["value"] == 10**23 and type(conditions["value"]) is int


async def test_an_unchanged_large_limit_is_no_conflict(fleet):  # noqa: F811
    """an editor that opened 10**30 reads 1e30 and
    sends that as what it opened; an interval edit answered 409 though nothing had
    changed. The limit stays as stored."""
    from app.api.v1.endpoints import alert_rules as ep

    rule = await _rule(fleet, conditions={**CPU, "value": 10**30})
    user = SimpleNamespace(id=None, organization_id=fleet["org"], is_site_limited=False)
    body = AlertRuleUpdate(
        check_interval_seconds=60,
        expected={
            "rule_type": "threshold",
            "conditions": {**CPU, "value": 1e30},
            "check_interval_seconds": 300,
        },
    )
    async with CelerySessionLocal() as db:
        await ep.update_alert_rule(rule.id, body, db=db, user=user)
    async with CelerySessionLocal() as db:
        stored = await db.get(AlertRule, rule.id)

    assert stored.check_interval_seconds == 60
    assert stored.conditions["value"] == 10**30 and type(stored.conditions["value"]) is int


async def test_an_edit_waits_its_while_once_for_all_its_locks(fleet, monkeypatch):  # noqa: F811
    """each lock an edit takes had its own ten
    seconds. The while is the edit's, for its locks together."""
    import app.services.alert_rules as alert_rules_module
    from app.services.alert_rules import RuleBeingChecked

    monkeypatch.setattr(alert_rules_module, "_RULE_EDIT_WAIT_SECONDS", 1.0)
    rule = await _rule(fleet)
    key = _held_rule_key(rule.id)
    loop = asyncio.get_running_loop()
    async with CelerySessionLocal() as checking, CelerySessionLocal() as other_edit:
        await checking.execute(select(func.pg_advisory_xact_lock(key)))
        await other_edit.execute(select(func.pg_advisory_xact_lock(_edit_mark_key(rule.id))))

        async def _done_later() -> None:
            await asyncio.sleep(0.8)
            await other_edit.rollback()

        releasing = asyncio.ensure_future(_done_later())
        async with CelerySessionLocal() as db:
            started = loop.time()
            with pytest.raises(RuleBeingChecked):
                await AlertRuleService(db).get_rule(rule.id, for_update=True)
            took = loop.time() - started
            await db.rollback()
        await releasing
        await checking.rollback()

    assert took < 1.5  # one second in all, not one for each lock


# ── release gate 05, ─────────────────────────────


@pytest.mark.parametrize(
    ("number", "exact"),
    [
        (90, True),
        (2**53, True),
        (-(2**53), True),
        (2**53 + 1, False),
        (10**30, True),
        (2**100, False),
        (2**60, False),
        (1152921504606847000, True),
        (10**400, False),
        (-(2**100), False),
    ],
)
def test_a_number_a_browser_reads_exactly(number, exact):
    """A browser writes back the shortest decimal of the float it read: that is the
    number again for 10**30, not for 2**100 or 2**60."""
    from app.schemas.alert_rules import browser_exact

    assert browser_exact(number) is exact


@pytest.mark.parametrize(
    "field",
    [
        {"conditions": {**CPU, "value": 2**100}},
        {"conditions": {"metric": "m", "operator": ">", "value": 1, "ids": [1, 2**53 + 1]}},
        {"notification_channels": {"webhook": {"retries": 2**60}}},
        {"extra_metadata": {"n": -(2**100)}},
    ],
    ids=["a limit", "in a list", "a channel", "metadata"],
)
def test_a_number_a_browser_cannot_read_exactly_is_never_stored(field):
    """two stored numbers a browser reads as
    one let a stale edit write over a change, and one in a list grown by an edit was
    rewritten. The API refuses them on create and edit."""
    base = {"name": "big", "conditions": CPU}
    with pytest.raises(ValidationError, match="past 2\\^53"):
        AlertRuleCreate(**{**base, **field})
    with pytest.raises(ValidationError, match="past 2\\^53"):
        AlertRuleUpdate(**field)
    # What an editor opened is compared, never refused.
    assert AlertRuleUpdate(expected=field).expected == field
    # Numbers a browser reads exactly are kept as they are.
    assert AlertRuleCreate(**base, extra_metadata={"n": 10**30}).extra_metadata == {"n": 10**30}


async def test_a_check_looks_again_when_the_rule_changed_hands(fleet, monkeypatch):  # noqa: F811
    """the check tried the rule, the edit holding it
    committed before the check looked who held it, and another edit took it before the
    check tried again; the check passed it over. The check looks again until it knows
    who holds the rule, and waits for an edit."""
    await _points(fleet, ("hot", 95.0, 10))
    rule = await _rule(fleet)
    looks: list[str | None] = []
    holder = AlertRuleService._holder

    async def _first_look_stale(self, key):
        found = await holder(self, key)
        looks.append(found)
        return None if len(looks) == 1 else found  # the first look saw no one

    monkeypatch.setattr(AlertRuleService, "_holder", _first_look_stale)
    async with CelerySessionLocal() as editing:
        await AlertRuleService(editing).get_rule(rule.id, for_update=True)
        check = asyncio.ensure_future(_evaluate(fleet))
        await asyncio.sleep(1.0)
        await editing.commit()
    result = await asyncio.wait_for(check, 15)

    assert looks[:2] == ["edit", "edit"]  # looked again, and waited for the edit
    assert result["rules_evaluated"] == 1 and result["alerts_fired"] == 1


async def test_each_rule_s_check_is_let_go_when_it_is_done(fleet, monkeypatch):  # noqa: F811
    """a pass held every rule it checked to its end,
    so a rule checked at its start was still held when its next check came, and that
    check passed it over. Each rule's check commits on its own."""
    first = await _rule(fleet, created_at=datetime.now(UTC) - timedelta(hours=1))
    second = await _rule(fleet, created_at=datetime.now(UTC) - timedelta(hours=2))
    seen: dict[str, object] = {}
    evaluate = AlertRuleService.evaluate_rule

    async def _look_while_checking(self, rule):
        if rule.id == second.id:
            async with CelerySessionLocal() as other:
                seen["free"] = await other.scalar(
                    select(func.pg_try_advisory_xact_lock(_held_rule_key(first.id)))
                )
                seen["checked"] = (await other.get(AlertRule, first.id)).last_evaluated_at
                await other.rollback()
        return await evaluate(self, rule)

    monkeypatch.setattr(AlertRuleService, "evaluate_rule", _look_while_checking)
    result = await _evaluate(fleet)

    assert result["rules_evaluated"] == 2
    assert seen["free"] is True  # the first rule was let go
    assert seen["checked"] is not None  # and its check committed


async def test_a_rule_held_past_the_wait_leaves_the_rest_of_the_pass_whole(  # noqa: F811
    fleet,  # noqa: F811
    monkeypatch,
):
    """a rule an edit held past the check's wait is
    passed over, and the next rule is checked and fires in the same pass."""
    import app.services.alert_rules as alert_rules_module

    monkeypatch.setattr(alert_rules_module, "_TAKE_WAIT_SECONDS", 0.3)
    await _points(fleet, ("hot", 95.0, 10))
    held = await _rule(fleet, created_at=datetime.now(UTC) - timedelta(hours=1))
    await _rule(fleet, created_at=datetime.now(UTC) - timedelta(hours=2))
    async with CelerySessionLocal() as editing:
        await AlertRuleService(editing).get_rule(held.id, for_update=True)
        result = await asyncio.wait_for(_evaluate(fleet), 15)
        await editing.rollback()

    assert result["rules_evaluated"] == 1 and result["alerts_fired"] == 1


async def test_a_held_breach_is_read_on_one_clock(fleet, monkeypatch):  # noqa: F811
    """the two reads of a held breach took their own
    time, and a sample that left the second read's window while the first ran was held
    and never fired. Both read at one time."""
    await _points(
        fleet, ("hot", 95.0, 900), ("hot", 96.0, 600), ("hot", 97.0, 300), ("hot", 98.0, 10)
    )
    await _rule(fleet, for_duration_seconds=600)
    clocks: dict[str, object] = {}
    held_series = AlertRuleService._sustained_series
    latest = AlertRuleService._latest_metric_series

    async def _held(self, *args, **kwargs):
        clocks["held"] = kwargs.get("now")
        return await held_series(self, *args, **kwargs)

    async def _latest(self, *args, **kwargs):
        if kwargs.get("only"):
            clocks["latest"] = kwargs.get("now")
        return await latest(self, *args, **kwargs)

    monkeypatch.setattr(AlertRuleService, "_sustained_series", _held)
    monkeypatch.setattr(AlertRuleService, "_latest_metric_series", _latest)

    assert (await _evaluate(fleet))["alerts_fired"] == 1
    assert clocks["held"] is not None and clocks["held"] == clocks["latest"]


# ── release gate 05, ─────────────────────────────


@pytest.mark.parametrize(
    ("marks", "holder"),
    [
        pytest.param((), None, id="no mark"),
        pytest.param(("edit",), "edit", id="an edit"),
        pytest.param(("check",), "check", id="a check"),
    ],
)
async def test_a_rule_s_holder_is_told_by_its_mark(fleet, marks, holder):  # noqa: F811
    """an edit letting its locks go was taken for a
    check, and the rule passed over. A holder is a check only by the check's own mark;
    one with neither mark is no one the check can name."""
    rule = await _rule(fleet)
    async with CelerySessionLocal() as holding, CelerySessionLocal() as looking:
        await holding.execute(select(func.pg_advisory_xact_lock(_held_rule_key(rule.id))))
        for mark in marks:
            key = _edit_mark_key(rule.id) if mark == "edit" else _check_mark_key(rule.id)
            await holding.execute(select(func.pg_advisory_xact_lock(key)))
        found = await AlertRuleService(looking)._holder(rule.id)
        await looking.rollback()
        await holding.rollback()

    assert found == holder


async def test_a_rule_held_without_a_mark_is_checked_once_let_go(fleet):  # noqa: F811
    """the rule's holder shows no mark (an edit letting
    its locks go); the check looks again, and checks the rule once it is let go."""
    await _points(fleet, ("hot", 95.0, 10))
    rule = await _rule(fleet)
    async with CelerySessionLocal() as holding:
        await holding.execute(select(func.pg_advisory_xact_lock(_held_rule_key(rule.id))))
        check = asyncio.ensure_future(_evaluate(fleet))
        await asyncio.sleep(0.5)
        waited = not check.done()
        await holding.rollback()
    result = await asyncio.wait_for(check, 15)

    assert waited
    assert result["rules_evaluated"] == 1 and result["alerts_fired"] == 1


async def test_rules_whose_ids_begin_alike_are_held_apart(fleet):  # noqa: F811
    """a rule's lock was keyed by the first four bytes
    of its id; another rule's check, or edit, beginning with them held it too, and its
    check passed it over."""
    from uuid import UUID

    await _points(fleet, ("hot", 95.0, 10))
    head = uuid4().bytes[:12]
    first = await _rule(
        fleet,
        id=UUID(bytes=head + b"\x00\x00\x00\x01"),
        created_at=datetime.now(UTC) - timedelta(hours=1),
    )
    second = await _rule(
        fleet,
        id=UUID(bytes=head + b"\x00\x00\x00\x02"),
        created_at=datetime.now(UTC) - timedelta(hours=2),
    )
    async with CelerySessionLocal() as other_pass, CelerySessionLocal() as editing:
        await _hold_as_a_check(other_pass, first.id)
        loop = asyncio.get_running_loop()
        started = loop.time()
        assert await AlertRuleService(editing).get_rule(second.id, for_update=True) is not None
        took = loop.time() - started
        await editing.rollback()
        result = await asyncio.wait_for(_evaluate(fleet), 15)
        await other_pass.rollback()

    assert took < 2  # the edit of the second rule did not wait for the first's check
    assert result["rules_evaluated"] == 1 and result["alerts_fired"] == 1
    assert [a.rule_id for a in await _alerts(fleet)] == [second.id]


async def test_a_check_that_does_not_end_commits_nothing_of_it(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
    monkeypatch,
):
    """a check cancelled after its alert was written,
    before the runs it reported were, committed the alert without them, and the next
    check took a burst committed late for reported. A check that does not end commits
    nothing; the rules checked before it in the pass stay committed."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        await _points(fleet, ("hot", 95.0, 10))
        threshold = await _rule(fleet, created_at=datetime.now(UTC) - timedelta(hours=1))
        pattern = await _pattern(fleet, kind, created_at=datetime.now(UTC) - timedelta(hours=2))
        async with CelerySessionLocal() as db:
            checked_before = (await db.get(AlertRule, pattern.id)).last_evaluated_at
        await _events(fleet, kind, 40, 35, 30)

        # Cancelled once its alert is written (its event went out there before G05-8,
        # and the cancellation came with it).
        fire = AlertRuleService._fire_alert

        async def _cancelled(self, rule, context):
            alert = await fire(self, rule, context)
            if rule.id == pattern.id:
                raise asyncio.CancelledError
            return alert

        monkeypatch.setattr(AlertRuleService, "_fire_alert", _cancelled)
        with pytest.raises(asyncio.CancelledError):
            await _evaluate(fleet)

        assert [a.rule_id for a in await _alerts(fleet)] == [threshold.id]
        async with CelerySessionLocal() as db:
            assert (await db.get(AlertRule, pattern.id)).last_evaluated_at == checked_before

        monkeypatch.setattr(AlertRuleService, "_fire_alert", fire)
        await _evaluate(fleet)
        (reported,) = [a for a in await _alerts(fleet) if a.rule_id == pattern.id]
        assert "pattern_runs" in (await _meta(reported))
    finally:
        await _drop_events(fleet)


@pytest.mark.parametrize("first_turn", ["checked", "passed over"])
async def test_a_commit_that_fails_ends_the_pass_with_its_error(  # noqa: F811
    fleet,  # noqa: F811
    monkeypatch,
    first_turn,
):
    """a pass counted a check whose commit failed, and
    one that passed a rule over went on past the failure. The error ends the pass, and
    what the turn held is rolled back."""
    from sqlalchemy.ext.asyncio import AsyncSession

    await _points(fleet, ("hot", 95.0, 10))
    first = await _rule(fleet, created_at=datetime.now(UTC) - timedelta(hours=1))
    await _rule(fleet, created_at=datetime.now(UTC) - timedelta(hours=2))
    checked: list[object] = []
    evaluate = AlertRuleService.evaluate_rule
    commit = AsyncSession.commit
    failed: list[bool] = []

    async def _counted(self, rule):
        checked.append(rule.id)
        return await evaluate(self, rule)

    async def _fails_once(self):
        if not failed:
            failed.append(True)
            raise RuntimeError("commit failed")
        return await commit(self)

    monkeypatch.setattr(AlertRuleService, "evaluate_rule", _counted)
    async with CelerySessionLocal() as other_pass:
        if first_turn == "passed over":
            await _hold_as_a_check(other_pass, first.id)
        monkeypatch.setattr(AsyncSession, "commit", _fails_once)
        async with CelerySessionLocal() as db:
            with pytest.raises(RuntimeError, match="commit failed"):
                await AlertRuleService(db).evaluate_all_rules(fleet["org"])
            await db.rollback()
        monkeypatch.setattr(AsyncSession, "commit", commit)
        await other_pass.rollback()

    assert checked == ([first.id] if first_turn == "checked" else [])
    assert await _alerts(fleet) == []


@pytest.mark.parametrize(
    ("stored", "sent", "restarts"),
    [
        pytest.param({"weight": 1.0}, {"weight": 1}, False, id="1.0 sent back as 1"),
        pytest.param(
            {"extra": {"weights": [1.0, 2.5]}},
            {"extra": {"weights": [1, 2.5]}},
            False,
            id="nested",
        ),
        pytest.param({"weight": 1.0}, {"weight": 2}, True, id="another number"),
        pytest.param({"flag": True}, {"flag": 1}, True, id="a true is not 1"),
    ],
)
async def test_a_number_sent_back_as_a_browser_writes_it_keeps_the_count(  # noqa: F811
    fleet,  # noqa: F811
    stored,
    sent,
    restarts,
):
    """a condition no check reads, stored as ``1.0``,
    came back from the browser as ``1`` with a window written out equal to the one the
    pattern took from its interval; the count restarted, and a burst building towards
    the next window was lost. A number is counted as its value."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    rule = await _rule(
        fleet,
        rule_type="pattern",
        conditions={"event_type": kind, "min_count": 3, **stored},
        check_interval_seconds=300,
    )
    edit = {"conditions": {"event_type": kind, "min_count": 3, "time_window_seconds": 300, **sent}}

    assert await _restarted(rule.id, edit) is restarts


async def test_a_large_limit_is_replaced_through_the_route_only_exactly(fleet):  # noqa: F811
    """through the route, ``1e23`` sent over
    99999999999999991611392 (a number stored before the API refused it, which a browser
    reads as that float) answers 422 and changes nothing; 10**23 written out is taken."""
    from app.api.v1.endpoints import alert_rules as ep

    rule = await _rule(fleet, conditions={**CPU, "value": 99999999999999991611392})
    user = SimpleNamespace(id=None, organization_id=fleet["org"], is_site_limited=False)
    as_float = AlertRuleUpdate.model_validate_json(
        '{"conditions": {"metric": "device.cpu_usage", "operator": ">=", "value": 1e23}}'
    )
    async with CelerySessionLocal() as db:
        with pytest.raises(HTTPException) as refused:
            await ep.update_alert_rule(rule.id, as_float, db=db, user=user)
        await db.rollback()
    async with CelerySessionLocal() as db:
        kept = (await db.get(AlertRule, rule.id)).conditions

    exact = AlertRuleUpdate(conditions={**CPU, "operator": ">=", "value": 10**23})
    async with CelerySessionLocal() as db:
        await ep.update_alert_rule(rule.id, exact, db=db, user=user)
    async with CelerySessionLocal() as db:
        replaced = (await db.get(AlertRule, rule.id)).conditions

    assert refused.value.status_code == 422 and "conditions.value" in refused.value.detail
    assert kept == {**CPU, "value": 99999999999999991611392}
    assert replaced["value"] == 10**23 and type(replaced["value"]) is int
    assert replaced["operator"] == ">="


async def test_a_check_that_fails_after_its_alert_commits_nothing_of_it(  # noqa: F811
    fleet,  # noqa: F811
    monkeypatch,
):
    """each rule's check commits on its own; one that
    fails after writing its alert commits none of what it wrote, and the next rule's
    check is committed."""
    await _points(fleet, ("hot", 95.0, 10))
    failing = await _rule(fleet, created_at=datetime.now(UTC) - timedelta(hours=1))
    other = await _rule(fleet, created_at=datetime.now(UTC) - timedelta(hours=2))
    fire = AlertRuleService._fire_alert

    async def _fails_after(self, rule, context):
        alert = await fire(self, rule, context)
        if rule.id == failing.id:
            raise RuntimeError("failed after its alert")
        return alert

    monkeypatch.setattr(AlertRuleService, "_fire_alert", _fails_after)
    result = await _evaluate(fleet)

    assert result["rules_evaluated"] == 1 and result["alerts_fired"] == 1
    assert [a.rule_id for a in await _alerts(fleet)] == [other.id]
    async with CelerySessionLocal() as db:
        assert (await db.get(AlertRule, failing.id)).fire_count == 0


async def test_a_check_shows_its_mark_while_it_holds_the_rule(fleet, monkeypatch):  # noqa: F811
    """a check holds its own mark with the rule's
    lock, so another pass tells it from an edit, and from one letting the rule go."""
    rule = await _rule(fleet)
    seen: list[str | None] = []
    evaluate = AlertRuleService.evaluate_rule

    async def _look_while_checking(self, checked):
        async with CelerySessionLocal() as other:
            seen.append(await AlertRuleService(other)._holder(checked.id))
            await other.rollback()
        return await evaluate(self, checked)

    monkeypatch.setattr(AlertRuleService, "evaluate_rule", _look_while_checking)
    await _evaluate(fleet)

    assert seen == ["check"]
    async with CelerySessionLocal() as db:
        assert await AlertRuleService(db)._holder(rule.id) is None  # let go when done


# ── release gate 05, ─────────────────────────────


async def test_a_check_marks_a_rule_only_once_it_will_check_it(fleet, monkeypatch):  # noqa: F811
    """a pass took its mark before it read the rule
    again under its lock; the rule no longer matched the pass (moved out of a user's
    site, turned off, not due), so the pass did not check it, and another pass that
    found the mark passed it over too. The mark is taken once the rule will be checked;
    until then another pass sees no mark and looks again."""
    from sqlalchemy.ext.asyncio import AsyncSession

    rule = await _rule(fleet)
    seen: list[str | None] = []
    scalar = AsyncSession.scalar

    async def _read_again(self, statement, *args, **kwargs):
        if statement.get_execution_options().get("populate_existing") and not seen:
            async with CelerySessionLocal() as other:
                seen.append(await AlertRuleService(other)._holder(rule.id))
                (await other.get(AlertRule, rule.id)).status = AlertRuleStatus.DISABLED
                await other.commit()
        return await scalar(self, statement, *args, **kwargs)

    monkeypatch.setattr(AsyncSession, "scalar", _read_again)
    result = await _evaluate(fleet)

    assert seen == [None]  # held, and not yet marked as a check
    assert result["rules_evaluated"] == 0


@pytest.mark.parametrize("where", ["the check", "the event", "a read", "the cleanup"])
async def test_the_worker_s_time_limit_ends_the_pass(fleet, monkeypatch, where):  # noqa: F811
    """Celery's soft time limit is an ``Exception``;
    raised in a check, in its event or in a read that wraps it, it was taken for a
    failed check or notification and the pass went on. It ends the pass, and the check
    it stopped commits nothing. Raised while a failed check's clear marks are dropped,
    it was logged and the pass went on (Medium 2)."""
    from celery.exceptions import SoftTimeLimitExceeded

    await _points(fleet, ("hot", 95.0, 10))
    first = await _rule(fleet, created_at=datetime.now(UTC) - timedelta(hours=1))
    await _rule(fleet, created_at=datetime.now(UTC) - timedelta(hours=2))
    checked: list[object] = []
    evaluate = AlertRuleService.evaluate_rule

    async def _counted(self, rule):
        checked.append(rule.id)
        if where == "the check":
            raise SoftTimeLimitExceeded()
        if where == "the cleanup":
            raise RuntimeError("an ordinary failed check")
        return await evaluate(self, rule)

    async def _dropping(self, rule_id):
        raise SoftTimeLimitExceeded()

    async def _published(_event, **_kw):
        raise SoftTimeLimitExceeded()

    async def _read(self, *args, **kwargs):
        try:
            raise SoftTimeLimitExceeded()
        except SoftTimeLimitExceeded as exc:
            raise AlertReadError("metric read failed (SoftTimeLimitExceeded)") from exc

    monkeypatch.setattr(AlertRuleService, "evaluate_rule", _counted)
    if where == "the event":
        monkeypatch.setattr(
            "app.services.alert_rules.get_event_bus", lambda: SimpleNamespace(publish=_published)
        )
    if where == "a read":
        monkeypatch.setattr(AlertRuleService, "_latest_metric_series", _read)
    if where == "the cleanup":
        monkeypatch.setattr(AlertRuleService, "_drop_clear_marks", _dropping)

    with pytest.raises((SoftTimeLimitExceeded, AlertReadError)):
        await _evaluate(fleet)

    if where == "the event":
        # Announced once the pass's checks are committed (G05-8): both rules were
        # checked and their alerts kept; the time limit ended the announcing, and what
        # it did not make waits for the sweep.
        alerts = await _alerts(fleet)
        assert len(checked) == 2 and len(alerts) == 2
        metas = [await _meta(alert) for alert in alerts]
        assert all(FIRED_ANNOUNCE_KEY in meta for meta in metas)
        return
    assert checked == [first.id]  # the pass ended there
    assert await _alerts(fleet) == []


# ── release gate 05, ─────────────────────────────


async def test_a_failed_check_lets_another_pass_check_the_rule(fleet, monkeypatch):  # noqa: F811
    """a check that failed kept its mark while it
    dropped its clear marks; another pass that came then found the mark and passed the
    rule over, and neither checked it. The mark goes with the failed check: the other
    pass waits for the rule and checks it."""
    await _points(fleet, ("hot", 95.0, 10))
    rule = await _rule(fleet)
    calls: list[object] = []
    seen: list[str | None] = []
    other: list[asyncio.Future] = []
    evaluate = AlertRuleService.evaluate_rule
    drop = AlertRuleService._drop_clear_marks

    async def _first_fails(self, checked):
        calls.append(checked.id)
        if len(calls) == 1:
            raise RuntimeError("the first check fails")
        return await evaluate(self, checked)

    async def _while_cleaning_up(self, rule_id):
        async with CelerySessionLocal() as looking:
            seen.append(await AlertRuleService(looking)._holder(rule_id))
            await looking.rollback()
        other.append(asyncio.ensure_future(_evaluate(fleet)))
        await asyncio.sleep(0.5)
        seen.append("waiting" if not other[0].done() else "done")
        return await drop(self, rule_id)

    monkeypatch.setattr(AlertRuleService, "evaluate_rule", _first_fails)
    monkeypatch.setattr(AlertRuleService, "_drop_clear_marks", _while_cleaning_up)
    failed = await _evaluate(fleet)
    checked = await asyncio.wait_for(other[0], 15)

    assert failed["rules_evaluated"] == 0
    assert seen == [None, "waiting"]  # no mark while cleaning up; the other pass waited
    assert checked["rules_evaluated"] == 1 and checked["alerts_fired"] == 1
    assert calls == [rule.id, rule.id]


async def test_a_check_whose_savepoint_fails_to_close_is_not_counted(fleet, monkeypatch):  # noqa: F811
    """a check that returned its alerts and then
    failed as its savepoint closed (its writes undone) is counted as no check, and none
    of its alerts is kept."""
    await _points(fleet, ("hot", 95.0, 10))
    await _rule(fleet)
    evaluate = AlertRuleService.evaluate_rule
    returned: list[int] = []

    async def _then_unsavable(self, checked):
        fired = await evaluate(self, checked)
        returned.append(len(fired))
        self.db.add(Alert())  # refused by the database as the savepoint closes
        return fired

    monkeypatch.setattr(AlertRuleService, "evaluate_rule", _then_unsavable)
    result = await _evaluate(fleet)

    assert returned == [1]  # it returned its alert
    assert result["rules_evaluated"] == 0 and result["alerts_fired"] == 0
    assert await _alerts(fleet) == []


# ── gate 05, ──────────────────────────────────────


async def test_a_target_saved_again_as_patch_spells_it_does_not_restart_the_count(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """an older rule kept its site as ``"ABC..."``;
    saved again unchanged through PATCH, stored as ``"abc..."``, the target read as
    changed, the count restarted, and a burst awaiting its check was lost. The same
    target spelled otherwise is no change; another target still is."""
    from app.api.v1.endpoints import alert_rules as ep

    kind = f"device.flap.{uuid4().hex[:8]}"
    try:
        await _events(fleet, kind, 50, 40, 30)
        rule = await _rule(
            fleet,
            rule_type="pattern",
            conditions={"event_type": kind, "min_count": 3, "time_window_seconds": 300},
            check_interval_seconds=60,
            scope="site",
            scope_ids=[str(fleet["site"]).upper()],
        )
        await _set_rule(rule.id, last_evaluated_at=datetime.now(UTC) - timedelta(seconds=60))
        async with CelerySessionLocal() as db:
            before = (await db.get(AlertRule, rule.id)).enabled_at
        user = SimpleNamespace(
            id=None,
            organization_id=fleet["org"],
            is_site_limited=False,
            can_access_site=lambda _site: True,
        )
        async with CelerySessionLocal() as db:
            await ep.update_alert_rule(
                rule.id, AlertRuleUpdate(scope_ids=[fleet["site"]]), db=db, user=user
            )
        async with CelerySessionLocal() as db:
            stored = await db.get(AlertRule, rule.id)
            assert stored.scope_ids == [str(fleet["site"])]
            assert stored.enabled_at == before

        assert (await _evaluate(fleet))["alerts_fired"] == 1
        assert await _restarted(rule.id, {"scope_ids": [str(uuid4())]}) is True
    finally:
        await _drop_events(fleet)


# ── gate 05, ──────────────────────────────────────


async def test_a_pattern_s_wildcard_written_the_other_way_does_not_restart_it(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """``*`` and ``%`` in a pattern's event type are
    the one wildcard the worker reads both as; an edit from ``x.*`` to ``x.%`` read as a
    change, the count restarted, and a burst awaiting its check was lost. Another event
    type still restarts it."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    try:
        await _events(fleet, f"{prefix}.up", 50, 40, 30)
        rule = await _rule(
            fleet,
            rule_type="pattern",
            conditions={"event_type": f"{prefix}.*", "min_count": 3, "time_window_seconds": 300},
            check_interval_seconds=60,
        )
        await _set_rule(rule.id, last_evaluated_at=datetime.now(UTC) - timedelta(seconds=60))
        same = {"event_type": f"{prefix}.%", "min_count": 3, "time_window_seconds": 300}
        assert await _restarted(rule.id, {"conditions": same}) is False

        assert (await _evaluate(fleet))["alerts_fired"] == 1
        other = {"event_type": f"{prefix}.u%", "min_count": 3, "time_window_seconds": 300}
        assert await _restarted(rule.id, {"conditions": other}) is True
    finally:
        await _drop_events(fleet)


async def test_a_burst_reported_is_not_reported_again_after_its_wildcard_is_rewritten(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """the alerts a pattern fired went under a
    fingerprint of its event type as written; rewritten from ``x.*`` to ``x.%``, the
    burst it had reported was found under no alert and reported again. The edit moves
    its alerts to the new spelling's fingerprint."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    try:
        await _events(fleet, f"{prefix}.up", 50, 40, 30)
        rule = await _rule(
            fleet,
            rule_type="pattern",
            conditions={"event_type": f"{prefix}.*", "min_count": 3, "time_window_seconds": 300},
            check_interval_seconds=60,
        )
        await _set_rule(rule.id, last_evaluated_at=datetime.now(UTC) - timedelta(seconds=60))
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        same = {"event_type": f"{prefix}.%", "min_count": 3, "time_window_seconds": 300}
        assert await _restarted(rule.id, {"conditions": same}) is False
        await _set_rule(rule.id, last_evaluated_at=datetime.now(UTC) - timedelta(seconds=60))

        assert (await _evaluate(fleet))["alerts_fired"] == 0
    finally:
        await _drop_events(fleet)


# ── gate 05, ──────────────────────────────────────


@pytest.mark.parametrize(
    ("one", "other", "same"),
    [
        ("camera.alert.*", "camera.alert.%", True),
        ("camera.alert.*", "camera.alert.**", True),
        ("camera.alert.*", "camera.alert.*%", True),
        ("camera.alert.%", "camera.alert.%%%", True),
        ("camera.*.alert", "camera.%*.alert", True),
        # A backslash takes the next character as itself: ``\*`` is a ``%`` (the worker
        # makes ``*`` a ``%``), so a literal percent sign either way.
        ("camera.\\*", "camera.\\%", True),
        ("camera.\\*", "camera.*", False),
        ("camera.a*", "camera.a", False),
        # ``_`` is literal to the worker; ``\_`` is a backslash and any one character.
        ("camera_alert", "camera\\_alert", False),
        ("camera_alert.*", "camera_alert.*", True),
        ("camera.alert", "camera.alert\\", False),
    ],
)
def test_a_pattern_s_event_type_is_keyed_as_postgresql_reads_it(one, other, same):
    """PostgreSQL reads a run of ``%`` as one, and the
    key kept their number: ``x.*`` rewritten as ``x.**`` or ``x.*%`` restarted the
    count."""
    from app.services.alert_rules import _event_key

    assert (_event_key(one) == _event_key(other)) is same
    # A pattern written as the editor suggests it is its own key.
    assert _event_key("camera_alert.*") == "camera_alert.*"


@pytest.mark.parametrize("spelling", ["**", "*%", "%%"])
async def test_a_pattern_s_wildcard_run_written_otherwise_does_not_restart_it(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
    spelling,
):
    """a burst awaiting its check is kept through an
    edit of ``x.*`` to a longer run of wildcards, and reported once."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    try:
        await _events(fleet, f"{prefix}.up", 50, 40, 30)
        rule = await _rule(
            fleet,
            rule_type="pattern",
            conditions={"event_type": f"{prefix}.*", "min_count": 3, "time_window_seconds": 300},
            check_interval_seconds=60,
        )
        await _set_rule(rule.id, last_evaluated_at=datetime.now(UTC) - timedelta(seconds=60))
        same = {
            "event_type": f"{prefix}.{spelling}",
            "min_count": 3,
            "time_window_seconds": 300,
        }
        assert await _restarted(rule.id, {"conditions": same}) is False

        assert (await _evaluate(fleet))["alerts_fired"] == 1
        await _set_rule(rule.id, last_evaluated_at=datetime.now(UTC) - timedelta(seconds=60))
        assert (await _evaluate(fleet))["alerts_fired"] == 0
    finally:
        await _drop_events(fleet)


async def test_a_percent_pattern_s_burst_reported_before_the_upgrade_is_not_reported_again(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """keyed by its events (``*``), a rule stored with
    ``%`` found none of the alerts it fired before the upgrade, and the next check
    reported its burst again. A pattern's alerts are keyed by its event type as written,
    as before 27.01: the fingerprint here is computed the way it was then, not with the
    service's helper."""
    import hashlib

    prefix = f"device.flap.{uuid4().hex[:8]}"
    try:
        await _events(fleet, f"{prefix}.up", 50, 40, 30)
        rule = await _rule(
            fleet,
            rule_type="pattern",
            conditions={"event_type": f"{prefix}.%", "min_count": 3, "time_window_seconds": 300},
            check_interval_seconds=60,
        )
        await _set_rule(rule.id, last_evaluated_at=datetime.now(UTC) - timedelta(seconds=60))
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        (alert,) = await _alerts(fleet)
        raw = "|".join([str(rule.id), "pattern", str(alert.site_id), "", "", f"{prefix}.%"])
        assert alert.fingerprint == hashlib.sha256(raw.encode()).hexdigest()[:32]

        await _set_rule(rule.id, last_evaluated_at=datetime.now(UTC) - timedelta(seconds=60))
        assert (await _evaluate(fleet))["alerts_fired"] == 0
    finally:
        await _drop_events(fleet)


@pytest.mark.parametrize(
    ("one", "other", "same"),
    [
        (("<", "Infinity"), ("<=", "Infinity"), True),
        (("<", "Infinity"), ("!=", "Infinity"), True),
        ((">", "-Infinity"), (">=", "-Infinity"), True),
        ((">", "-Infinity"), ("<", "Infinity"), True),
        ((">", "Infinity"), (">=", "Infinity"), True),
        ((">", "Infinity"), ("==", "Infinity"), True),
        (("<", "-Infinity"), ("==", "-Infinity"), True),
        (("<", "Infinity"), (">", "Infinity"), False),
        (("<", "Infinity"), ("<", "1e308"), False),
        ((">", "1e308"), (">", "Infinity"), False),
    ],
)
def test_a_comparison_with_an_infinite_limit_is_keyed_by_the_readings_it_holds_for(
    one, other, same
):
    """the worker reads no infinite reading, so
    ``< Infinity`` and ``<= Infinity`` hold for the same readings (every one); keyed
    apart, an edit from one to the other restarted a sustained breach."""
    from app.services.alert_rules import _qualifying

    def key(pair):
        return _qualifying(AlertRuleService._float_limit(*pair))

    assert (key(one) == key(other)) is same


async def test_a_held_breach_at_an_infinite_limit_is_not_restarted_by_its_other_spelling(  # noqa: F811
    fleet,  # noqa: F811
):
    """``<`` to ``<=`` against ``"Infinity"`` is no
    change for a rule holding a duration; ``>`` is."""
    rule = await _rule(
        fleet,
        conditions={"metric": "cpu_percent", "operator": "<", "value": "Infinity"},
        for_duration_seconds=600,
    )
    same = {"metric": "cpu_percent", "operator": "<=", "value": "Infinity"}
    assert await _restarted(rule.id, {"conditions": same}) is False
    other = {"metric": "cpu_percent", "operator": ">", "value": "Infinity"}
    assert await _restarted(rule.id, {"conditions": other}) is True


# ── gate 05, ──────────────────────────────────────


@pytest.mark.parametrize(
    ("one", "other", "same"),
    [
        ("a" * 255, "a" * 255 + "*", True),
        ("a" * 255, "a" * 255 + "%%", True),
        ("a" * 255, "a" * 128 + "*" + "a" * 127, True),
        ("a" * 254, "a" * 254 + "*", False),
        ("a" * 254 + "*", "a" * 254 + "%", True),
        ("a" * 256, "b" * 300 + "*", True),
        ("a" * 256, "a" * 255, False),
    ],
)
def test_a_pattern_at_the_event_column_s_length_is_keyed_by_what_it_can_match(one, other, same):
    """an event type is at most 255 characters, so 255
    literals and the same followed by ``*`` name the same events (the wildcard matches
    nothing more), and an edit from one to the other restarted the count. A pattern
    longer than any event type matches nothing, however written."""
    from app.services.alert_rules import _MATCHES_NOTHING, _event_key

    assert (_event_key(one) == _event_key(other)) is same
    assert _event_key("a" * 256 + "*") == _MATCHES_NOTHING


# The largest finite float, written exactly (its shortest spelling,
# ``1.7976931348623157e308``, is a little below it).
_LARGEST = str(Decimal(1.7976931348623157e308))


@pytest.mark.parametrize(
    ("one", "other", "same"),
    [
        (("<=", _LARGEST), ("<", "Infinity"), True),
        # Above the largest float, and nearer it than the next: read as it.
        (("<=", "1.7976931348623158e308"), ("<", "Infinity"), True),
        ((">=", "-" + _LARGEST), ("<", "Infinity"), True),
        ((">", _LARGEST), (">", "Infinity"), True),
        (("<", "-" + _LARGEST), ("==", "Infinity"), True),
        ((">=", _LARGEST), ("==", _LARGEST), True),
        (("<=", "-" + _LARGEST), ("==", "-" + _LARGEST), True),
        (("<", _LARGEST), ("!=", _LARGEST), True),
        ((">", "-" + _LARGEST), ("!=", "-" + _LARGEST), True),
        # Below the largest float: every reading but it.
        (("<=", "1.7976931348623157e308"), ("<", _LARGEST), True),
        (("<=", _LARGEST), ("<", _LARGEST), False),
        ((">=", _LARGEST), (">", _LARGEST), False),
        (("<", "1e308"), ("!=", _LARGEST), False),
    ],
)
def test_a_comparison_at_the_end_of_the_finite_range_is_keyed_by_the_readings_it_holds_for(
    one, other, same
):
    """every reading lies between the largest finite
    float and its negative, so ``<=`` the largest holds for every reading, as ``<
    Infinity`` does; keyed apart, an edit from one to the other restarted a sustained
    breach. So for the other end, and for a comparison that holds for one end alone or
    for all but it."""
    from app.services.alert_rules import _qualifying

    def key(pair):
        return _qualifying(AlertRuleService._float_limit(*pair))

    assert (key(one) == key(other)) is same


async def test_a_held_breach_at_the_largest_reading_is_not_restarted_by_its_other_spelling(  # noqa: F811
    fleet,  # noqa: F811
):
    """``<=`` the largest float (written exactly)
    to ``< Infinity`` is no change for a rule holding a duration."""
    rule = await _rule(
        fleet,
        conditions={"metric": "cpu_percent", "operator": "<=", "value": _LARGEST},
        for_duration_seconds=600,
    )
    same = {"metric": "cpu_percent", "operator": "<", "value": "Infinity"}
    assert await _restarted(rule.id, {"conditions": same}) is False


async def test_two_spellings_that_meet_keep_the_runs_either_reported(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """a burst counted on the ``x.%`` alert, and a
    newer alert of the ``x.*`` spelling (written so before the upgrade) that reported
    none of it. Rewritten as ``x.*``, the rule's next check read the newer alert and
    reported the burst again. The alert it reads carries the runs both reported. The
    fingerprints are computed as before 27.01, not with the service's helper."""
    import hashlib

    from sqlalchemy import update

    prefix = f"device.flap.{uuid4().hex[:8]}"
    try:
        await _events(fleet, f"{prefix}.up", 50, 40, 30)
        rule = await _rule(
            fleet,
            rule_type="pattern",
            conditions={"event_type": f"{prefix}.%", "min_count": 3, "time_window_seconds": 300},
            check_interval_seconds=60,
            cooldown_seconds=0,
        )
        await _set_rule(rule.id, last_evaluated_at=datetime.now(UTC) - timedelta(seconds=60))
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        (counted,) = await _alerts(fleet)
        raw = "|".join([str(rule.id), "pattern", str(counted.site_id), "", "", f"{prefix}.*"])
        async with CelerySessionLocal() as db:
            # Both in the past (an alert fired in the future holds the next one back
            # until then, cooldown or not), the other spelling's the newer.
            await db.execute(
                update(Alert)
                .where(Alert.id == counted.id)
                .values(
                    status="resolved",
                    resolved_at=datetime.now(UTC),
                    fired_at=counted.fired_at - timedelta(seconds=10),
                )
            )
            db.add(
                Alert(
                    organization_id=fleet["org"],
                    rule_id=rule.id,
                    site_id=counted.site_id,
                    severity="critical",
                    title="older spelling",
                    message="older spelling",
                    details={},
                    status="resolved",
                    resolved_at=datetime.now(UTC),
                    fired_at=counted.fired_at - timedelta(seconds=5),
                    fingerprint=hashlib.sha256(raw.encode()).hexdigest()[:32],
                    extra_metadata={"pattern_runs": [], "pattern_floor": None},
                )
            )
            await db.commit()

        same = {"event_type": f"{prefix}.*", "min_count": 3, "time_window_seconds": 300}
        assert await _restarted(rule.id, {"conditions": same}) is False

        await _set_rule(rule.id, last_evaluated_at=datetime.now(UTC) - timedelta(seconds=60))
        assert (await _evaluate(fleet))["alerts_fired"] == 0
    finally:
        await _drop_events(fleet)


# ── gate 05, ──────────────────────────────────────


@pytest.mark.parametrize(("operator", "threshold", "breached"), _PAST_THE_LARGEST)
def test_a_finite_limit_past_the_largest_float_holds_for_every_reading_or_none(
    operator, threshold, breached
):
    """the API takes ``< "1e400"``, which every reading
    meets; read as no number, the rule never fired. So in the worker's comparison."""
    assert AlertRuleService._compare(1.0, operator, threshold) is breached
    assert AlertRuleService._compare(-1.7976931348623157e308, operator, threshold) is breached


@pytest.mark.parametrize(
    ("one", "other"),
    [
        (("<", "1e400"), ("<", "Infinity")),
        (("<", 10**400), ("<=", _LARGEST)),
        ((">", "1e400"), (">", "Infinity")),
        ((">", "-1e400"), ("<", "Infinity")),
    ],
)
def test_a_finite_limit_past_the_largest_float_is_keyed_as_the_readings_it_holds_for(one, other):
    from app.services.alert_rules import _qualifying

    def key(pair):
        return _qualifying(AlertRuleService._float_limit(*pair))

    assert key(one) == key(other)


def _fingerprint_written(rule, site_id, event_type) -> str:
    """A pattern alert's fingerprint as written before 27.01 (and again since):
    by the event type as the rule writes it."""
    import hashlib

    raw = "|".join([str(rule.id), "pattern", str(site_id), "", "", event_type])
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


async def _alert_of(  # noqa: F811
    fleet,  # noqa: F811
    rule,
    event_type,
    *,
    fired_at,
    metadata,
    site=None,
    alert_id=None,
    details=None,
):
    site = site or fleet["site"]
    async with CelerySessionLocal() as db:
        alert = Alert(
            organization_id=fleet["org"],
            rule_id=rule.id,
            site_id=site,
            severity="critical",
            title=event_type,
            message=event_type,
            details=details or {},
            status="resolved",
            resolved_at=fired_at,
            fired_at=fired_at,
            last_occurrence_at=fired_at,
            fingerprint=_fingerprint_written(rule, site, event_type),
            extra_metadata=metadata,
        )
        if alert_id is not None:
            alert.id = alert_id
        db.add(alert)
        await db.commit()
        return alert.id


async def _pattern_rule(fleet, event_type):  # noqa: F811
    return await _rule(
        fleet,
        rule_type="pattern",
        conditions={"event_type": event_type, "min_count": 3, "time_window_seconds": 300},
        check_interval_seconds=60,
        cooldown_seconds=0,
    )


async def test_a_re_key_keeps_the_runs_the_next_check_can_still_continue(  # noqa: F811
    fleet,  # noqa: F811
):
    """the histories merged at a re-key were pruned from
    the edit's time, but the next check reads from the previous one's: a run it could
    still continue was dropped, and a late event extending it reported the burst again.
    The previous check was 23 hours ago; its run ended two hours before it."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    checked = now - timedelta(hours=23)
    await _set_rule(rule.id, last_evaluated_at=checked)
    run = [
        (checked - timedelta(hours=3)).isoformat(),
        (checked - timedelta(hours=2)).isoformat(),
        checked.isoformat(),
    ]
    moved = await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=checked,
        metadata={"pattern_runs": [run], "pattern_floor": None},
    )
    there = await _alert_of(
        fleet,
        rule,
        f"{prefix}.*",
        fired_at=checked - timedelta(hours=1),
        metadata={"pattern_runs": [], "pattern_floor": None},
    )

    same = {"event_type": f"{prefix}.*", "min_count": 3, "time_window_seconds": 300}
    assert await _restarted(rule.id, {"conditions": same}) is False

    async with CelerySessionLocal() as db:
        for alert_id in (moved, there):
            assert (await db.get(Alert, alert_id)).extra_metadata["pattern_runs"] == [run]


async def test_a_re_key_takes_no_floor_from_an_alert_older_than_the_runs_kept(  # noqa: F811
    fleet,  # noqa: F811
):
    """an alert of the ``x.*`` spelling from before
    27.01 (no runs: its last occurrence is its floor) met the ``x.%`` alert's runs; the
    merge took its floor, and a burst committed late that ended before it, which
    neither spelling reported, was held back for good. Its floor is not taken."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    await _set_rule(rule.id, last_evaluated_at=now - timedelta(minutes=1))
    run = [
        (now - timedelta(minutes=4)).isoformat(),
        (now - timedelta(minutes=3)).isoformat(),
        (now - timedelta(minutes=2)).isoformat(),
    ]
    moved = await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=now - timedelta(minutes=2),
        metadata={"pattern_runs": [run], "pattern_floor": None},
    )
    older = await _alert_of(
        fleet, rule, f"{prefix}.*", fired_at=now - timedelta(minutes=5), metadata={}
    )

    same = {"event_type": f"{prefix}.*", "min_count": 3, "time_window_seconds": 300}
    assert await _restarted(rule.id, {"conditions": same}) is False

    async with CelerySessionLocal() as db:
        for alert_id in (moved, older):
            meta = (await db.get(Alert, alert_id)).extra_metadata
            assert meta["pattern_runs"] == [run]
            assert meta["pattern_floor"] is None


async def test_the_newest_of_two_alerts_fired_at_once_is_always_the_same_one(  # noqa: F811
    fleet,  # noqa: F811
):
    """of two alerts fired at the same time, the check
    read either; a run recorded on one was read from the other and reported again. The
    one with the greater id is read every time (here the one written second)."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.*")
    at = datetime.now(UTC) - timedelta(minutes=5)
    first, second = sorted([uuid4(), uuid4()])
    for alert_id in (first, second):
        await _alert_of(fleet, rule, f"{prefix}.*", fired_at=at, metadata={}, alert_id=alert_id)
    async with CelerySessionLocal() as db:
        newest = await AlertRuleService(db)._newest_alert(
            rule, _fingerprint_written(rule, fleet["site"], f"{prefix}.*")
        )
    assert newest is not None and newest.id == second


async def test_a_re_key_moves_every_site_s_alerts_in_batches(  # noqa: F811
    fleet,  # noqa: F811
    monkeypatch,
):
    """one statement for every site passed the
    driver's 32,767 parameters at 10,923 sites. The moves go a batch of sites at a time
    (here one): every site's alerts move."""
    from sqlalchemy import delete

    from app.models.core import Site

    monkeypatch.setattr(AlertRuleService, "_REKEY_BATCH", 1)
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    other = uuid4()
    async with CelerySessionLocal() as db:
        db.add(
            Site(id=other, name="Other site", slug="thr-" + other.hex, organization_id=fleet["org"])
        )
        await db.commit()
    try:
        at = datetime.now(UTC) - timedelta(minutes=5)
        alerts = {
            site: await _alert_of(fleet, rule, f"{prefix}.%", fired_at=at, metadata={}, site=site)
            for site in (fleet["site"], other)
        }
        same = {"event_type": f"{prefix}.*", "min_count": 3, "time_window_seconds": 300}
        assert await _restarted(rule.id, {"conditions": same}) is False
        async with CelerySessionLocal() as db:
            for site, alert_id in alerts.items():
                assert (await db.get(Alert, alert_id)).fingerprint == _fingerprint_written(
                    rule, site, f"{prefix}.*"
                )
    finally:
        async with CelerySessionLocal() as db:
            await db.execute(delete(Alert).where(Alert.site_id == other))
            await db.execute(delete(Site).where(Site.id == other))
            await db.commit()


# ── gate 05, tracked items G05-12 and G05-13 ───────────────


async def test_a_second_re_key_keeps_the_floor_of_the_spelling_it_meets(  # noqa: F811
    fleet,  # noqa: F811
    events_table,  # noqa: F811
):
    """G05-12: three spellings of one pattern each had
    an alert from before 27.01. The first edit merged two of them and wrote their
    history with runs (none); the second took that history for one a check kept and
    dropped the third alert's newer floor, and the next check reported the burst that
    alert had reported. The merged history is marked as the old alerts' until a check
    keeps it: the burst stays reported."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=now - timedelta(minutes=1),
    )
    for spelling, minutes in ((f"{prefix}.%", 12), (f"{prefix}.*", 9), (f"{prefix}.**", 4)):
        # Each tells its count, as released alerts do (12-18 review: a run within the
        # lateness allowance is taken as reported only with the count it told).
        await _alert_of(
            fleet,
            rule,
            spelling,
            fired_at=now - timedelta(minutes=minutes),
            metadata={},
            details={"event_type": spelling, "event_count": 3, "min_count": 3},
        )
    try:
        # The burst the newest alert reported: three events ending before it fired, in
        # the minute its check counted (before 27.01 a check counted its interval only).
        await _events(fleet, f"{prefix}.up", 290, 270, 250)
        for spelling in (f"{prefix}.*", f"{prefix}.**"):
            edit = {"event_type": spelling, "min_count": 3, "time_window_seconds": 300}
            assert await _restarted(rule.id, {"conditions": edit}) is False

        assert (await _evaluate(fleet))["alerts_fired"] == 0
    finally:
        await _drop_events(fleet)


async def test_a_history_a_re_key_made_from_old_alerts_is_marked_where_events_are_unread(
    fleet,  # noqa: F811
    monkeypatch,
):
    """G05-12: the history merged from two alerts written before 27.01 is marked as
    theirs. Since G05-14 an old alert's runs are counted from its events first: the mark
    stays only where they cannot be read, and there their floor stands beside a history a
    check kept too (12-18 recheck: it was dropped, and the mark with it)."""
    monkeypatch.setattr(AlertRuleService, "_logdb_factory", staticmethod(lambda: None))
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    old = await _alert_of(
        fleet, rule, f"{prefix}.%", fired_at=now - timedelta(minutes=9), metadata={}
    )
    there = await _alert_of(
        fleet, rule, f"{prefix}.*", fired_at=now - timedelta(minutes=4), metadata={}
    )
    edit = {"event_type": f"{prefix}.*", "min_count": 3, "time_window_seconds": 300}
    assert await _restarted(rule.id, {"conditions": edit}) is False
    async with CelerySessionLocal() as db:
        for alert_id in (old, there):
            meta = (await db.get(Alert, alert_id)).extra_metadata
            assert (meta["pattern_runs"], meta["pattern_legacy"]) == ([], True)
            assert meta["pattern_floor"] == (now - timedelta(minutes=4)).isoformat()

    kept = await _alert_of(
        fleet,
        rule,
        f"{prefix}.**",
        fired_at=now - timedelta(minutes=2),
        metadata={"pattern_runs": [], "pattern_floor": None},
    )
    edit = {"event_type": f"{prefix}.**", "min_count": 3, "time_window_seconds": 300}
    assert await _restarted(rule.id, {"conditions": edit}) is False
    async with CelerySessionLocal() as db:
        meta = (await db.get(Alert, kept)).extra_metadata
        assert meta["pattern_floor"] == (now - timedelta(minutes=4)).isoformat()
        assert meta["pattern_legacy"] is True


async def test_old_alerts_a_re_key_meets_have_their_runs_counted_from_their_events(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
):
    """G05-14: an alert written before 27.01 says only how far it reported (a floor).
    Where two meet at a re-key, each has its runs counted from the stored events up to
    its floor, and the history is read as one the checks kept: no floor, no mark."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    told = {"event_count": 3, "min_count": 3}
    old = await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=now - timedelta(minutes=9),
        metadata={},
        details={"event_type": f"{prefix}.%", **told},
    )
    there = await _alert_of(
        fleet,
        rule,
        f"{prefix}.*",
        fired_at=now - timedelta(minutes=4),
        metadata={},
        details={"event_type": f"{prefix}.*", **told},
    )
    try:
        # A burst ending before both alerts' last occurrences, and one after them.
        await _events(fleet, f"{prefix}.up", 600, 580, 560, 90, 80, 70)
        edit = {"event_type": f"{prefix}.*", "min_count": 3, "time_window_seconds": 300}
        assert await _restarted(rule.id, {"conditions": edit}) is False
        async with CelerySessionLocal() as db:
            for alert_id in (old, there):
                meta = (await db.get(Alert, alert_id)).extra_metadata
                assert (meta["pattern_floor"], meta["pattern_legacy"]) == (None, False)
                ((first, last, seen),) = meta["pattern_runs"]
                assert first == last
                assert now - timedelta(seconds=565) < datetime.fromisoformat(last)
                assert datetime.fromisoformat(last) < now - timedelta(seconds=555)
        # The burst after them was not reported by either: the next check reports it.
        assert (await _evaluate(fleet))["alerts_fired"] == 1
    finally:
        await _drop_events(fleet)


async def test_a_burst_committed_after_an_old_alerts_check_is_not_taken_for_reported(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
):
    """12-18 review (High): an alert from before 27.01 fired 10 minutes ago, reporting a
    burst of 5. A burst of 3 stamped just before it was committed after its check: the
    alert never saw it, but the count from the events took it for reported."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=now - timedelta(minutes=1),
    )
    await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=now - timedelta(minutes=10),
        metadata={},
        details={"event_type": f"{prefix}.%", "event_count": 5, "min_count": 3},
    )
    try:
        await _events(fleet, f"{prefix}.up", 660, 640, 620)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
    finally:
        await _drop_events(fleet)


async def test_an_old_daily_alerts_burst_is_kept_as_far_back_as_the_next_check_reads(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
):
    """12-18 review (High): a daily rule last checked 30 hours ago, its alert from before
    27.01 fired then. Its runs were kept only as far back as a check made now reads, and
    the next check, catching up two days, reported its burst again."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=3),
        enabled_at=now - timedelta(days=3),
        last_evaluated_at=now - timedelta(hours=30),
        check_interval_seconds=86400,
        owed_interval_seconds=86400,
    )
    await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=now - timedelta(hours=30),
        metadata={},
        details={"event_type": f"{prefix}.%", "event_count": 3, "min_count": 3},
    )
    try:
        ago = 30 * 3600 + 300
        await _events(fleet, f"{prefix}.up", ago + 40, ago + 20, ago)
        assert (await _evaluate(fleet))["alerts_fired"] == 0
    finally:
        await _drop_events(fleet)


async def test_a_check_between_two_edits_holds_the_third_spellings_burst(  # noqa: F811
    fleet,  # noqa: F811
    events_table,  # noqa: F811
):
    """G05-14 (owner 2026-12-17: fixed for
    27.01): three spellings of one pattern each had an alert from before 27.01, the
    newest of the third. An edit merged the first two; a check before the next edit read
    their history only, and reported again the burst the third alert had reported. The
    check gathers the alerts of every spelling at the site first."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=now - timedelta(minutes=1),
    )
    for spelling, minutes in ((f"{prefix}.%", 12), (f"{prefix}.*", 9), (f"{prefix}.**", 4)):
        await _alert_of(
            fleet,
            rule,
            spelling,
            fired_at=now - timedelta(minutes=minutes),
            metadata={},
            details={"event_type": spelling, "event_count": 3, "min_count": 3},
        )
    try:
        # The burst the newest alert reported: three events ending before it fired, in
        # the minute its check counted (before 27.01 a check counted its interval only).
        await _events(fleet, f"{prefix}.up", 290, 270, 250)
        edit = {"event_type": f"{prefix}.*", "min_count": 3, "time_window_seconds": 300}
        assert await _restarted(rule.id, {"conditions": edit}) is False

        assert (await _evaluate(fleet))["alerts_fired"] == 0

        edit = {"event_type": f"{prefix}.**", "min_count": 3, "time_window_seconds": 300}
        assert await _restarted(rule.id, {"conditions": edit}) is False
        assert (await _evaluate(fleet))["alerts_fired"] == 0
        async with CelerySessionLocal() as db:
            prints = {
                alert.fingerprint
                for alert in (
                    await db.execute(select(Alert).where(Alert.rule_id == rule.id))
                ).scalars()
            }
        assert prints == {_fingerprint_written(rule, fleet["site"], f"{prefix}.**")}
    finally:
        await _drop_events(fleet)


async def test_a_check_gathers_an_old_spelling_with_no_edit_since_the_upgrade(  # noqa: F811
    fleet,  # noqa: F811
    events_table,  # noqa: F811
):
    """G05-14: an edit to an equivalent spelling made before the upgrade moved nothing,
    and the first check after it reads back the lateness allowance: the burst reported
    under the earlier spelling just before was reported again."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=now - timedelta(minutes=1),
    )
    await _alert_of(
        fleet,
        rule,
        f"{prefix}.*",
        fired_at=now - timedelta(minutes=4),
        metadata={},
        details={"event_type": f"{prefix}.*", "event_count": 3, "min_count": 3},
    )
    try:
        # The burst the old alert reported, ending before it fired, in the minute its
        # check counted (before 27.01 a check counted its interval only).
        await _events(fleet, f"{prefix}.up", 290, 270, 250)
        assert (await _evaluate(fleet))["alerts_fired"] == 0
    finally:
        await _drop_events(fleet)


async def test_of_two_bursts_of_the_told_count_only_the_one_its_check_counted_is_reported(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
):
    """12-18 recheck (High): an alert from before 27.01 told a burst of 3. Two bursts of 3
    lie within the lateness allowance before it, more than a window apart: both were
    taken for reported, and the one its check never counted (committed after it) was
    lost. Its check counted the window ending at it: only the burst with events there was
    its own. the run taken for its own is the one in that window, and the other
    is reported by this check."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=now - timedelta(minutes=1),
        # Before 27.01 a pattern counted its check interval's events: five minutes.
        check_interval_seconds=300,
    )
    fired_at = now - timedelta(minutes=2)
    old = await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=fired_at,
        metadata={},
        details={"event_type": f"{prefix}.%", "event_count": 3, "min_count": 3},
    )
    try:
        # Its own burst a minute before it fired, inside the 5-minute window its check
        # counted; the other 13 minutes before it, outside that window.
        await _events(fleet, f"{prefix}.up", 900, 890, 880, 200, 190, 180)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        async with CelerySessionLocal() as db:
            own = (await db.get(Alert, old)).extra_metadata["pattern_runs"]
            (fired,) = (
                (await db.execute(select(Alert).where(Alert.rule_id == rule.id, Alert.id != old)))
                .scalars()
                .all()
            )
        # The run taken for the old check's: its own burst, with the old check's time.
        ((_, last, seen),) = own
        assert datetime.fromisoformat(seen) == fired_at
        assert now - timedelta(seconds=181) < datetime.fromisoformat(last)
        assert datetime.fromisoformat(last) < now - timedelta(seconds=170)
        # The other is reported by this check, with its time.
        reported = {
            datetime.fromisoformat(run[1]): datetime.fromisoformat(run[2])
            for run in fired.extra_metadata["pattern_runs"]
        }
        (late,) = [at for at in reported if at < now - timedelta(seconds=600)]
        assert now - timedelta(seconds=881) < late < now - timedelta(seconds=870)
        assert reported[late] > now
    finally:
        await _drop_events(fleet)


async def test_a_lone_burst_of_the_told_count_before_its_checks_window_is_not_its_own(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
):
    """12-18 (High): an alert from before 27.01 told a burst of 3, counted over
    its five-minute check. An event committed late just before that window made the
    burst it counted reach 4; a burst of 3 committed late, wholly before the window, was
    then the only run of the count told, taken for its own, and lost. A run of the count
    told is its own only with events in the window its check counted."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=now - timedelta(minutes=1),
        check_interval_seconds=300,
    )
    old = await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=now - timedelta(minutes=2),
        metadata={},
        details={"event_type": f"{prefix}.%", "event_count": 3, "min_count": 3},
    )
    try:
        # The burst its check counted (200 to 180 s ago, in the five minutes up to it),
        # an event committed late 430 s ago, just before that window, that makes it reach
        # 4, and a burst of 3 committed late 900 to 880 s ago, wholly before the window.
        await _events(fleet, f"{prefix}.up", 900, 890, 880, 430, 200, 190, 180)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        async with CelerySessionLocal() as db:
            own = (await db.get(Alert, old)).extra_metadata["pattern_runs"]
            (fired,) = (
                (await db.execute(select(Alert).where(Alert.rule_id == rule.id, Alert.id != old)))
                .scalars()
                .all()
            )
        # No run can be told for the old check's, so none is taken for it...
        assert own == []
        # ...and the late burst is reported by this check.
        lasts = [datetime.fromisoformat(run[1]) for run in fired.extra_metadata["pattern_runs"]]
        assert any(
            now - timedelta(seconds=881) < last < now - timedelta(seconds=870) for last in lasts
        )
    finally:
        await _drop_events(fleet)


async def test_a_check_that_could_not_read_an_old_alerts_events_leaves_its_floor_marked(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
    monkeypatch,
):
    """12-18 (High): a check could not read the events of an alert from before
    27.01 (its read failed, or the budget was spent), so the alert's floor held, and the
    check recorded a new burst on top of it. That record was taken for one the checks
    kept: the floor was trusted from then on, and a burst committed late before it, which
    the old alert never reported, was lost. The record stays marked as the old alert's
    until a check counts its runs."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=now - timedelta(minutes=10),
        check_interval_seconds=300,
    )
    old = await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=now - timedelta(minutes=2),
        metadata={},
        details={"event_type": f"{prefix}.%", "event_count": 3, "min_count": 3},
    )
    real = AlertRuleService._counted_runs
    failing = [True]

    async def _unread_at_first(self, rule, site_id, until):
        if failing[0]:
            return None  # the old alert's events could not be read
        return await real(self, rule, site_id, until)

    monkeypatch.setattr(AlertRuleService, "_counted_runs", _unread_at_first)
    try:
        # The old alert's own burst (200 to 180 s ago), one committed late that it never
        # reported (850 to 830 s ago), both before its floor, and a new one after it.
        await _events(fleet, f"{prefix}.up", 850, 840, 830, 200, 190, 180, 60, 50, 40)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        async with CelerySessionLocal() as db:
            (fired,) = (
                (await db.execute(select(Alert).where(Alert.rule_id == rule.id, Alert.id != old)))
                .scalars()
                .all()
            )
        assert fired.extra_metadata["pattern_legacy"] is True
        await _set_alert(fired.id, status="resolved", resolved_at=datetime.now(UTC))

        failing[0] = False
        # The next check counts the old alert's runs: the late burst is reported.
        assert (await _evaluate(fleet))["alerts_fired"] == 1
    finally:
        await _drop_events(fleet)


async def test_an_old_alerts_floor_stands_where_its_events_were_not_read_beside_a_kept_one(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
    monkeypatch,
):
    """12-18 recheck (Medium): at a re-key, one old alert's events were read and the
    other's were not (its read failed or its budget was spent). The floor of the one not
    read was dropped because the other's history was kept, and the burst only it reported
    was reported again. Its floor stands, marked as the old alerts', and the next check
    that can read its events counts its runs."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=now - timedelta(minutes=1),
    )
    told = {"event_count": 3, "min_count": 3}
    await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=now - timedelta(minutes=9),
        metadata={},
        details={"event_type": f"{prefix}.%", **told},
    )
    unread_at = now - timedelta(minutes=4)
    unread = await _alert_of(
        fleet,
        rule,
        f"{prefix}.*",
        fired_at=unread_at,
        metadata={},
        details={"event_type": f"{prefix}.*", **told},
    )
    real = AlertRuleService._counted_runs
    failing = [True]

    async def _one_unread(self, rule, site_id, until):
        if failing[0] and until == unread_at:
            return None  # this alert's read failed
        return await real(self, rule, site_id, until)

    monkeypatch.setattr(AlertRuleService, "_counted_runs", _one_unread)
    try:
        # The burst the newer alert reported, ending before it fired, in the minute
        # its check counted (before 27.01 a check counted its interval only).
        await _events(fleet, f"{prefix}.up", 290, 270, 250)
        edit = {"event_type": f"{prefix}.*", "min_count": 3, "time_window_seconds": 300}
        assert await _restarted(rule.id, {"conditions": edit}) is False
        async with CelerySessionLocal() as db:
            meta = (await db.get(Alert, unread)).extra_metadata
        assert meta["pattern_floor"] == unread_at.isoformat()
        assert meta["pattern_legacy"] is True

        failing[0] = False
        assert (await _evaluate(fleet))["alerts_fired"] == 0
    finally:
        await _drop_events(fleet)


async def test_a_burst_committed_after_a_longer_check_is_not_taken_for_its_own(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
):
    """(High)a five-minute check from before 27.01 told 3 events of a pattern
    whose window is one minute; the three it counted form no one-minute run. A burst of 3
    committed after it, inside the five minutes it counted, was the only run of the count
    told there, taken for its own, and lost. That window now holds more events than the
    check told: no run is taken for its own, and the burst is reported."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    checked_at = now - timedelta(seconds=60)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=checked_at,
        check_interval_seconds=300,
        conditions={"event_type": f"{prefix}.%", "min_count": 3, "time_window_seconds": 60},
    )
    old = await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=checked_at,
        metadata={},
        details={"event_type": f"{prefix}.%", "event_count": 3, "min_count": 3},
    )
    try:
        # Seconds before the old check: what it counted (290, 110, 10: no one-minute
        # run), a burst committed after it (230 to 200), and another (760 to 700).
        before = (760, 730, 700, 290, 230, 215, 200, 110, 10)
        await _events(fleet, f"{prefix}.up", *(60 + ago for ago in before))
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        async with CelerySessionLocal() as db:
            own = (await db.get(Alert, old)).extra_metadata["pattern_runs"]
            (fired,) = (
                (await db.execute(select(Alert).where(Alert.rule_id == rule.id, Alert.id != old)))
                .scalars()
                .all()
            )
        # No run is taken for the old check's...
        assert own == []
        # ...and the burst committed after it is reported by this check.
        late = checked_at - timedelta(seconds=200)
        lasts = [datetime.fromisoformat(run[1]) for run in fired.extra_metadata["pattern_runs"]]
        assert any(abs((last - late).total_seconds()) < 5 for last in lasts)
    finally:
        await _drop_events(fleet)


async def test_a_range_an_unread_old_floor_held_back_is_read_again_by_the_next_check(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
    monkeypatch,
):
    """(High)a check could not read the events of an alert from before 27.01,
    so its floor held back a burst committed late before it (970 to 950 s ago) that it
    never reported. The next check, with the events readable again, read only from its
    previous check's time less the lateness allowance (900 s), past that burst, and the
    burst was lost. The range held back is read again until a check judges it."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=now - timedelta(minutes=10),
        # Ten minutes; the pattern's window is five.
        check_interval_seconds=600,
    )
    old = await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=now - timedelta(minutes=2),
        metadata={},
        details={"event_type": f"{prefix}.%", "event_count": 3, "min_count": 3},
    )
    real = AlertRuleService._counted_runs
    failing = [True]

    async def _unread_at_first(self, rule, site_id, until):
        if failing[0]:
            return None  # the old alert's events could not be read
        return await real(self, rule, site_id, until)

    monkeypatch.setattr(AlertRuleService, "_counted_runs", _unread_at_first)
    try:
        # One committed late before the old alert's floor that it never reported (970 to
        # 950 s ago), its own (200 to 180 s ago), and a new one after it.
        await _events(fleet, f"{prefix}.up", 970, 960, 950, 200, 190, 180, 60, 50, 40)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        async with CelerySessionLocal() as db:
            (fired,) = (
                (await db.execute(select(Alert).where(Alert.rule_id == rule.id, Alert.id != old)))
                .scalars()
                .all()
            )
        assert fired.extra_metadata["pattern_owed_from"]
        await _set_alert(fired.id, status="resolved", resolved_at=datetime.now(UTC))

        failing[0] = False
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        async with CelerySessionLocal() as db:
            alerts = (
                (await db.execute(select(Alert).where(Alert.rule_id == rule.id))).scalars().all()
            )
        (late,) = [alert for alert in alerts if alert.id not in (old, fired.id)]
        # The burst held back is reported, and only it.
        assert late.details["event_count"] == 3
        lasts = [datetime.fromisoformat(run[1]) for run in late.extra_metadata["pattern_runs"]]
        held = now - timedelta(seconds=950)
        assert any(abs((last - held).total_seconds()) < 5 for last in lasts)
        # Judged, the range is owed no more.
        assert not [alert for alert in alerts if "pattern_owed_from" in alert.extra_metadata]
    finally:
        await _drop_events(fleet)


async def test_an_old_alerts_burst_is_not_reported_again_once_its_floor_is_on_a_newer_alert(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
    monkeypatch,
):
    """(Medium)a check could not read the events of an alert from before 27.01
    (fired five minutes ago, a one-minute window, a five-minute check) and fired for a
    new burst, writing the old floor onto the new alert. Once the events could be read,
    the old alert's own burst was taken for none reported (the floor was not the new
    alert's own) and reported again. The count its check told goes with the floor."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=now - timedelta(minutes=6),
        check_interval_seconds=300,
        conditions={"event_type": f"{prefix}.%", "min_count": 3, "time_window_seconds": 60},
    )
    old = await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=now - timedelta(minutes=5),
        metadata={},
        details={"event_type": f"{prefix}.%", "event_count": 3, "min_count": 3},
    )
    real = AlertRuleService._counted_runs
    failing = [True]

    async def _unread_at_first(self, rule, site_id, until):
        if failing[0]:
            return None  # the old alert's events could not be read
        return await real(self, rule, site_id, until)

    monkeypatch.setattr(AlertRuleService, "_counted_runs", _unread_at_first)
    try:
        # The old alert's own burst (330 to 310 s ago) and a new one now.
        await _events(fleet, f"{prefix}.up", 330, 320, 310, 40, 30, 20)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        async with CelerySessionLocal() as db:
            (fired,) = (
                (await db.execute(select(Alert).where(Alert.rule_id == rule.id, Alert.id != old)))
                .scalars()
                .all()
            )
        assert fired.extra_metadata["pattern_told"][0] == 3
        await _set_alert(fired.id, status="resolved", resolved_at=datetime.now(UTC))

        failing[0] = False
        assert (await _evaluate(fleet))["alerts_fired"] == 0
    finally:
        await _drop_events(fleet)


async def test_a_carried_count_is_judged_over_the_interval_it_was_told_over(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
    monkeypatch,
):
    """(High)a five-minute check from before 27.01 told 3 events of a pattern
    whose window is one minute, three apart (280, 200 and 120 s before it); three more
    came 50 to 30 s before it, committed late. A check that could not read the old
    alert's events fired for a new burst and carried the count onto the new alert. The
    cadence was then shortened to one minute: read over one minute, the late three were
    all that window held, taken for the three told, and their burst was lost. The count
    carries the interval it was told over."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=now - timedelta(minutes=6),
        check_interval_seconds=300,
        conditions={"event_type": f"{prefix}.%", "min_count": 3, "time_window_seconds": 60},
    )
    old = await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=now - timedelta(minutes=5),
        metadata={},
        details={"event_type": f"{prefix}.%", "event_count": 3, "min_count": 3},
    )
    real = AlertRuleService._counted_runs
    failing = [True]

    async def _unread_at_first(self, rule, site_id, until):
        if failing[0]:
            return None  # the old alert's events could not be read
        return await real(self, rule, site_id, until)

    monkeypatch.setattr(AlertRuleService, "_counted_runs", _unread_at_first)
    try:
        # Seconds ago: what the old check counted (580, 500, 420: no one-minute run), the
        # three committed late (350 to 330) and a new burst (40 to 20).
        await _events(fleet, f"{prefix}.up", 580, 500, 420, 350, 340, 330, 40, 30, 20)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        async with CelerySessionLocal() as db:
            (fired,) = (
                (await db.execute(select(Alert).where(Alert.rule_id == rule.id, Alert.id != old)))
                .scalars()
                .all()
            )
        told = fired.extra_metadata["pattern_told"]
        assert (told[0], told[2]) == (3, 300)
        await _set_alert(fired.id, status="resolved", resolved_at=datetime.now(UTC))
        # One minute from now on, with a check since (nothing longer is owed).
        await _set_rule(rule.id, check_interval_seconds=60, owed_interval_seconds=60)

        failing[0] = False
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        async with CelerySessionLocal() as db:
            (late,) = (
                (
                    await db.execute(
                        select(Alert).where(
                            Alert.rule_id == rule.id, Alert.id.not_in([old, fired.id])
                        )
                    )
                )
                .scalars()
                .all()
            )
        # The burst committed late is reported.
        held = now - timedelta(seconds=330)
        lasts = [datetime.fromisoformat(run[1]) for run in late.extra_metadata["pattern_runs"]]
        assert any(abs((last - held).total_seconds()) < 5 for last in lasts)
    finally:
        await _drop_events(fleet)


async def _pattern_check_at(rule_id, now: datetime) -> None:
    """One check of a pattern rule on its own clock ``now``, saved as ``evaluate_rule``
    saves it (its time, and nothing longer owed than its interval, or than the longer
    one the check still owes)."""
    async with CelerySessionLocal() as db:
        rule = await db.get(AlertRule, rule_id)
        service = AlertRuleService(db)
        await service.evaluate_pattern_rule(rule, now=now)
        rule.last_evaluated_at = now
        rule.owed_interval_seconds = max(
            int(rule.check_interval_seconds or 300),
            getattr(service, "_pattern_owed_kept", None) or 0,
        )
        await db.commit()


async def test_a_range_owed_once_is_read_in_full_by_the_next_scheduled_check(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
    monkeypatch,
):
    """(High)an hourly rule's old alert (from before 27.01) reported up to T;
    a burst committed late before it (14 to 12 minutes before T) it never reported. At
    T+65 minutes its events could not be read, and the range from 15 minutes before T
    was owed. The next check, at T+125 minutes, read the events, but from 10 minutes
    before T (its catch-up's edge), past the burst, and dropped the mark: one failed
    read lost the burst. A range owed is read in full."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    floor = now - timedelta(minutes=125)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=floor,
        check_interval_seconds=3600,
        owed_interval_seconds=3600,
    )
    old = await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=floor,
        metadata={},
        details={"event_type": f"{prefix}.%", "event_count": 3, "min_count": 3},
    )
    real = AlertRuleService._counted_runs
    failing = [True]

    async def _unread_at_first(self, rule, site_id, until):
        if failing[0]:
            return None  # the old alert's events could not be read
        return await real(self, rule, site_id, until)

    monkeypatch.setattr(AlertRuleService, "_counted_runs", _unread_at_first)
    try:
        # Minutes before T: the old alert's own burst (40 to 38) and the one committed late
        # (14 to 12).
        before = (40, 39, 38, 14, 13, 12)
        await _events(fleet, f"{prefix}.up", *(60 * (125 + ago) for ago in before))
        await _pattern_check_at(rule.id, floor + timedelta(minutes=65))
        async with CelerySessionLocal() as db:
            marked = await db.get(Alert, old)
            assert marked is not None and marked.extra_metadata["pattern_owed_from"]
            assert not (
                (await db.execute(select(Alert).where(Alert.rule_id == rule.id, Alert.id != old)))
                .scalars()
                .all()
            )

        failing[0] = False
        await _pattern_check_at(rule.id, now)
        async with CelerySessionLocal() as db:
            alerts = (
                (await db.execute(select(Alert).where(Alert.rule_id == rule.id))).scalars().all()
            )
        (late,) = [alert for alert in alerts if alert.id != old]
        # The burst held back is reported, and only it.
        assert late.details["event_count"] == 3
        held = floor - timedelta(minutes=12)
        lasts = [datetime.fromisoformat(run[1]) for run in late.extra_metadata["pattern_runs"]]
        assert any(abs((last - held).total_seconds()) < 5 for last in lasts)
        # Judged, the range is owed no more.
        assert not [alert for alert in alerts if "pattern_owed_from" in alert.extra_metadata]
    finally:
        await _drop_events(fleet)


async def test_the_count_told_is_read_before_a_burst_is_counted_on_its_open_alert(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
    monkeypatch,
):
    """(Medium)an alert from before 27.01 (a ten-minute check, a one-minute
    window) was still open when a check that could not read its events counted a new
    burst on it. Its occurrences rose, so the count read after that was no longer the
    one its check told, and none was kept: once the events could be read, its own burst
    (400 s before its check) was reported again. The count is read before the check
    fires."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    checked_at = now - timedelta(minutes=10)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=checked_at,
        check_interval_seconds=600,
        dedupe_window_seconds=3600,
        conditions={"event_type": f"{prefix}.%", "min_count": 3, "time_window_seconds": 60},
    )
    old = await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=checked_at,
        metadata={},
        details={"event_type": f"{prefix}.%", "event_count": 3, "min_count": 3},
    )
    await _set_alert(old, status=AlertStatus.FIRING.value, resolved_at=None)
    real = AlertRuleService._counted_runs
    failing = [True]

    async def _unread_at_first(self, rule, site_id, until):
        if failing[0]:
            return None  # the old alert's events could not be read
        return await real(self, rule, site_id, until)

    monkeypatch.setattr(AlertRuleService, "_counted_runs", _unread_at_first)
    try:
        # Seconds ago: the old alert's own burst (1020 to 1000, 420 to 400 s before its
        # check) and a new one (40 to 20).
        await _events(fleet, f"{prefix}.up", 1020, 1010, 1000, 40, 30, 20)
        await _evaluate(fleet)
        async with CelerySessionLocal() as db:
            counted = await db.get(Alert, old)
            assert counted is not None
            # The new burst was counted on the open alert...
            assert counted.occurrence_count == 2
            # ...and the count its check told is kept with its floor.
            assert counted.extra_metadata["pattern_told"][0] == 3
        await _set_alert(old, status=AlertStatus.RESOLVED.value, resolved_at=datetime.now(UTC))

        failing[0] = False
        # Its own burst is not reported again.
        assert (await _evaluate(fleet))["alerts_fired"] == 0
    finally:
        await _drop_events(fleet)


async def _check_owed_after(rule_id) -> int | None:
    async with CelerySessionLocal() as db:
        return (await db.get(AlertRule, rule_id)).owed_interval_seconds


async def _old_history_counted(rule_id, old) -> None:
    """The check judged the old alert: its history was counted (no longer the old
    alerts'), the range it owed is owed no more, and it fired nothing."""
    async with CelerySessionLocal() as db:
        alerts = (await db.execute(select(Alert).where(Alert.rule_id == rule_id))).scalars().all()
    assert [alert.id for alert in alerts] == [old]
    meta = alerts[0].extra_metadata
    assert meta["pattern_legacy"] is False
    assert "pattern_owed_from" not in meta


def _unread_until_told(monkeypatch) -> list[bool]:
    """``_counted_runs`` fails (an old alert's events cannot be read) while the flag
    returned is set."""
    real = AlertRuleService._counted_runs
    failing = [True]

    async def _unread(self, rule, site_id, until):
        if failing[0]:
            return None
        return await real(self, rule, site_id, until)

    monkeypatch.setattr(AlertRuleService, "_counted_runs", _unread)
    return failing


async def test_a_count_carried_after_an_empty_check_keeps_the_interval_it_was_told_over(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
    monkeypatch,
):
    """(High)an open alert from before 27.01 at T told 3 events of a
    five-minute check (280, 200 and 120 s before T, no one-minute run). The cadence was
    shortened to a minute and an empty check at T+60 s lowered what was owed to a
    minute. Three events stamped 50 to 30 s before T were committed late, and a new
    burst came at T+80 to T+100 s. At T+120 s the old alert's events could not be read
    and the burst was counted on it; its count was carried over one minute. Once the
    events could be read, the late three were all that minute held, taken for the three
    told, and their burst was lost. The interval stays owed until the old history is
    counted, and the count carries five minutes."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    told_at = now - timedelta(seconds=600)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=told_at,
        check_interval_seconds=300,
        dedupe_window_seconds=3600,
        conditions={"event_type": f"{prefix}.%", "min_count": 3, "time_window_seconds": 60},
    )
    old = await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=told_at,
        metadata={},
        details={"event_type": f"{prefix}.%", "event_count": 3, "min_count": 3},
    )
    await _set_alert(old, status=AlertStatus.FIRING.value, resolved_at=None)
    async with CelerySessionLocal() as db:
        await AlertRuleService(db).update_rule(rule.id, {"check_interval_seconds": 60})
        await db.commit()
    failing = _unread_until_told(monkeypatch)
    try:
        # Seconds ago: what the old check counted (T-280, T-200, T-120).
        await _events(fleet, f"{prefix}.up", 880, 800, 720)
        await _pattern_check_at(rule.id, told_at + timedelta(seconds=60))
        assert await _check_owed_after(rule.id) == 300
        # Committed since: the late three (T-50 to T-30) and a new burst (T+80 to T+100).
        await _events(fleet, f"{prefix}.up", 650, 640, 630, 520, 510, 500)
        await _pattern_check_at(rule.id, told_at + timedelta(seconds=120))
        async with CelerySessionLocal() as db:
            counted = await db.get(Alert, old)
            assert counted is not None and counted.occurrence_count == 2
            assert counted.extra_metadata["pattern_told"][::2] == [3, 300]
        await _set_alert(old, status=AlertStatus.RESOLVED.value, resolved_at=datetime.now(UTC))

        failing[0] = False
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        async with CelerySessionLocal() as db:
            (late,) = (
                (await db.execute(select(Alert).where(Alert.rule_id == rule.id, Alert.id != old)))
                .scalars()
                .all()
            )
        held = now - timedelta(seconds=630)
        lasts = [datetime.fromisoformat(run[1]) for run in late.extra_metadata["pattern_runs"]]
        assert any(abs((last - held).total_seconds()) < 5 for last in lasts)
    finally:
        await _drop_events(fleet)


async def test_a_range_owed_is_read_in_full_after_the_cadence_was_shortened(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
    monkeypatch,
):
    """(High)a two-hour rule (a one-minute window) last checked at T, its
    alert from before 27.01 told then. A burst 12 minutes before T was committed after
    that check. The cadence was shortened to a minute; the check at T+110 minutes caught
    up the two hours owed but could not read the old alert's events, and the range from
    15 minutes before T was owed. It lowered what was owed to a minute, so the check at
    T+111 minutes read only from T+20 minutes, never the burst, and dropped the mark.
    The interval stays owed while the old history is not counted."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    floor = now - timedelta(minutes=111)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=floor,
        check_interval_seconds=7200,
        conditions={"event_type": f"{prefix}.%", "min_count": 3, "time_window_seconds": 60},
    )
    old = await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=floor,
        metadata={},
        details={"event_type": f"{prefix}.%", "event_count": 3, "min_count": 3},
    )
    async with CelerySessionLocal() as db:
        await AlertRuleService(db).update_rule(rule.id, {"check_interval_seconds": 60})
        await db.commit()
    failing = _unread_until_told(monkeypatch)
    try:
        # Seconds before T: the old alert's own burst (40 minutes) and the late one (12).
        before = (2420, 2410, 2400, 740, 730, 720)
        await _events(fleet, f"{prefix}.up", *(111 * 60 + ago for ago in before))
        await _pattern_check_at(rule.id, floor + timedelta(minutes=110))
        async with CelerySessionLocal() as db:
            marked = await db.get(Alert, old)
            assert marked is not None and marked.extra_metadata["pattern_owed_from"]
        assert await _check_owed_after(rule.id) == 7200

        failing[0] = False
        await _pattern_check_at(rule.id, now)
        async with CelerySessionLocal() as db:
            alerts = (
                (await db.execute(select(Alert).where(Alert.rule_id == rule.id))).scalars().all()
            )
        (late,) = [alert for alert in alerts if alert.id != old]
        held = floor - timedelta(minutes=12)
        lasts = [datetime.fromisoformat(run[1]) for run in late.extra_metadata["pattern_runs"]]
        assert any(abs((last - held).total_seconds()) < 5 for last in lasts)
        # Counted, the old history owes nothing longer than the interval.
        assert await _check_owed_after(rule.id) == 60
    finally:
        await _drop_events(fleet)


async def test_an_old_alerts_told_burst_is_kept_while_a_range_owed_for_a_day_is_read(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
    monkeypatch,
):
    """(High)a daily rule's alert from before 27.01 at T reported a burst
    ending five minutes before it. At T+25 hours its events could not be read and the
    range from 15 minutes before T was owed; at T+49 hours they could, and the check
    read that range again. The run the old alert told was counted, but kept only from
    the previous check's time less the lateness allowance, so it was gone before it was
    compared, and the burst was reported a second time. The runs counted are kept as far
    back as the check reads."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    floor = now - timedelta(hours=49)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=3),
        enabled_at=now - timedelta(days=3),
        last_evaluated_at=floor,
        check_interval_seconds=86400,
        owed_interval_seconds=86400,
    )
    old = await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=floor,
        metadata={},
        details={"event_type": f"{prefix}.%", "event_count": 3, "min_count": 3},
    )
    failing = _unread_until_told(monkeypatch)
    try:
        ago = 49 * 3600 + 300
        await _events(fleet, f"{prefix}.up", ago + 40, ago + 20, ago)
        await _pattern_check_at(rule.id, floor + timedelta(hours=25))
        async with CelerySessionLocal() as db:
            marked = await db.get(Alert, old)
            assert marked is not None and marked.extra_metadata["pattern_owed_from"]

        failing[0] = False
        assert await _evaluate(fleet) == {"rules_evaluated": 1, "alerts_fired": 0}
        await _old_history_counted(rule.id, old)
    finally:
        await _drop_events(fleet)


async def test_a_carried_count_is_judged_over_its_own_interval_after_cadence_edits(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
    monkeypatch,
):
    """(Medium)a one-minute check from before 27.01 at T told 3 events (50 to
    30 s before it); one more came 180 s before it, alone. A check that could not read
    the old alert's events carried its count over one minute. The cadence was then
    saved as five minutes and as one again: judged over the five minutes owed, four
    events were stored, the run told was not taken, and the burst was reported a second
    time. A carried count is judged over its own interval."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    told_at = now - timedelta(seconds=600)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=told_at,
        check_interval_seconds=60,
        conditions={"event_type": f"{prefix}.%", "min_count": 3, "time_window_seconds": 60},
    )
    old = await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=told_at,
        metadata={},
        details={"event_type": f"{prefix}.%", "event_count": 3, "min_count": 3},
    )
    failing = _unread_until_told(monkeypatch)
    try:
        # Seconds ago: T-180 alone, then the burst told (T-50 to T-30).
        await _events(fleet, f"{prefix}.up", 780, 650, 640, 630)
        await _pattern_check_at(rule.id, told_at + timedelta(seconds=60))
        async with CelerySessionLocal() as db:
            marked = await db.get(Alert, old)
            assert marked is not None
            assert marked.extra_metadata["pattern_told"][::2] == [3, 60]
        for interval in (300, 60):
            async with CelerySessionLocal() as db:
                await AlertRuleService(db).update_rule(
                    rule.id, {"check_interval_seconds": interval}
                )
                await db.commit()
        assert await _check_owed_after(rule.id) == 300

        failing[0] = False
        assert await _evaluate(fleet) == {"rules_evaluated": 1, "alerts_fired": 0}
        await _old_history_counted(rule.id, old)
    finally:
        await _drop_events(fleet)


async def test_the_longest_interval_stays_owed_while_an_old_alerts_history_is_uncounted(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
):
    """(High)what a check saves. A rule shortened from five minutes to one
    with an alert from before 27.01 whose history no check has counted keeps five
    minutes owed after a check that read nothing; once the history is counted, the
    interval itself."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=now - timedelta(minutes=5),
        check_interval_seconds=300,
    )
    old = await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=now - timedelta(minutes=5),
        metadata={},
        details={"event_type": f"{prefix}.%", "event_count": 3, "min_count": 3},
    )
    async with CelerySessionLocal() as db:
        await AlertRuleService(db).update_rule(rule.id, {"check_interval_seconds": 60})
        await db.commit()

    await _evaluate(fleet)
    assert await _check_owed_after(rule.id) == 300

    await _set_alert(
        old,
        extra_metadata={"pattern_runs": [], "pattern_floor": None, "pattern_legacy": False},
    )
    await _evaluate(fleet)
    assert await _check_owed_after(rule.id) == 60


async def test_a_run_beginning_before_the_interval_told_is_not_taken_for_the_one_told(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
    monkeypatch,
):
    """(High)a one-minute check from before 27.01 at T told 3 events (50, 30
    and 10 s before it) of a pattern whose window is 20 s: no run. A check that could not
    read its events fired for a new burst and carried the count over the minute. Two
    events stamped 66 and 63 s before T, committed late, made a run with the one 50 s
    before it, ending inside the minute: the minute still held three, the run was taken
    for the one told, and the late burst was lost. Counted from the run's first window,
    it holds five."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    told_at = now - timedelta(seconds=600)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=told_at,
        check_interval_seconds=60,
        conditions={"event_type": f"{prefix}.%", "min_count": 3, "time_window_seconds": 20},
    )
    old = await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=told_at,
        metadata={},
        details={"event_type": f"{prefix}.%", "event_count": 3, "min_count": 3},
    )
    failing = _unread_until_told(monkeypatch)
    try:
        # Seconds ago: what the old check counted (T-50, T-30, T-10) and a new burst
        # (T+30 to T+36).
        await _events(fleet, f"{prefix}.up", 650, 630, 610, 570, 567, 564)
        await _pattern_check_at(rule.id, told_at + timedelta(seconds=60))
        async with CelerySessionLocal() as db:
            (fired,) = (
                (await db.execute(select(Alert).where(Alert.rule_id == rule.id, Alert.id != old)))
                .scalars()
                .all()
            )
        assert fired.extra_metadata["pattern_told"][::2] == [3, 60]
        await _set_alert(fired.id, status="resolved", resolved_at=datetime.now(UTC))
        for interval in (300, 60):
            async with CelerySessionLocal() as db:
                await AlertRuleService(db).update_rule(
                    rule.id, {"check_interval_seconds": interval}
                )
                await db.commit()
        # Committed late: T-66 and T-63 (from the clock now, not the test's start).
        since_told = (datetime.now(UTC) - told_at).total_seconds()
        await _events(fleet, f"{prefix}.up", since_told + 66, since_told + 63)

        failing[0] = False
        assert await _evaluate(fleet) == {"rules_evaluated": 1, "alerts_fired": 1}
        async with CelerySessionLocal() as db:
            (late,) = (
                (
                    await db.execute(
                        select(Alert).where(
                            Alert.rule_id == rule.id, Alert.id.not_in([old, fired.id])
                        )
                    )
                )
                .scalars()
                .all()
            )
        held = now - timedelta(seconds=650)
        lasts = [datetime.fromisoformat(run[1]) for run in late.extra_metadata["pattern_runs"]]
        assert any(abs((last - held).total_seconds()) < 5 for last in lasts)
    finally:
        await _drop_events(fleet)


async def test_a_burst_reported_while_a_range_is_owed_is_kept_until_it_is_read_again(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
    monkeypatch,
):
    """(High)a daily rule shortened to a minute (a one-minute window), its
    alert from before 27.01 at T, its events unread. At T+25 hours the check held back
    the old burst five minutes before T, owed the range from 15 minutes before T, and
    reported a new burst five minutes after T. The record kept runs only from its own
    time less the lateness allowance, so that burst, a day old, was dropped as it was
    recorded; the next check, two minutes later, read the range owed again and reported
    the burst a second time. Records keep what a range still owed reads again."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    floor = now - timedelta(hours=25, minutes=2)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=3),
        enabled_at=now - timedelta(days=3),
        last_evaluated_at=floor,
        check_interval_seconds=86400,
        conditions={"event_type": f"{prefix}.%", "min_count": 3, "time_window_seconds": 60},
    )
    old = await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=floor,
        metadata={},
        details={"event_type": f"{prefix}.%", "event_count": 3, "min_count": 3},
    )
    async with CelerySessionLocal() as db:
        await AlertRuleService(db).update_rule(rule.id, {"check_interval_seconds": 60})
        await db.commit()
    _unread_until_told(monkeypatch)
    try:
        at = (now - floor).total_seconds()
        # The old burst (T-5m20s to T-5m) and the new one (T+5m to T+5m20s).
        await _events(fleet, f"{prefix}.up", at + 320, at + 310, at + 300)
        await _events(fleet, f"{prefix}.up", at - 300, at - 310, at - 320)

        async def _others() -> list[Alert]:
            async with CelerySessionLocal() as db:
                return list(
                    (
                        await db.execute(
                            select(Alert).where(Alert.rule_id == rule.id, Alert.id != old)
                        )
                    )
                    .scalars()
                    .all()
                )

        await _pattern_check_at(rule.id, floor + timedelta(hours=25))
        (reported,) = await _others()
        owed_from = reported.extra_metadata["pattern_owed_from"]
        assert owed_from
        assert await _check_owed_after(rule.id) == 86400
        await _pattern_check_at(rule.id, now)
        (again,) = await _others()
        assert again.id == reported.id
        assert again.occurrence_count == 1
        # The second check read the range owed again: it read the old burst before T in
        # it (or it owed the range no more), and the burst after T it held back.
        assert again.extra_metadata["pattern_owed_from"] == owed_from
        assert await _check_owed_after(rule.id) == 86400
        new_burst = floor + timedelta(minutes=5, seconds=20)
        lasts = [datetime.fromisoformat(run[1]) for run in again.extra_metadata["pattern_runs"]]
        assert any(abs((last - new_burst).total_seconds()) < 5 for last in lasts)
    finally:
        await _drop_events(fleet)


@pytest.mark.parametrize("case", ["threshold", "past", "tied"])
async def test_the_interval_stays_owed_only_for_an_old_pattern_alert_a_check_can_read(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
    case,
):
    """(Medium)an alert the rule raised as a threshold rule (no count told),
    an old pattern alert last seen two hours ago with no range owed, or an old one beside
    a counted one fired at the same time with the greater id (the newest, as the checks
    take it) kept the rule's longer interval owed for good. None of them is read by a
    check: after one, only the interval is owed."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=now - timedelta(minutes=5),
        check_interval_seconds=300,
    )
    told = {"event_type": f"{prefix}.%", "event_count": 3, "min_count": 3}
    if case == "threshold":
        await _alert_of(
            fleet,
            rule,
            f"{prefix}.%",
            fired_at=now - timedelta(minutes=2),
            metadata={},
            details={"value": 97},
        )
    elif case == "past":
        await _alert_of(
            fleet, rule, f"{prefix}.%", fired_at=now - timedelta(hours=2), metadata={}, details=told
        )
    else:
        lower, higher = sorted([uuid4(), uuid4()])
        at = now - timedelta(minutes=2)
        await _alert_of(
            fleet, rule, f"{prefix}.%", fired_at=at, metadata={}, details=told, alert_id=lower
        )
        await _alert_of(
            fleet,
            rule,
            f"{prefix}.%",
            fired_at=at,
            metadata={"pattern_runs": [], "pattern_floor": None, "pattern_legacy": False},
            details=told,
            alert_id=higher,
        )
    async with CelerySessionLocal() as db:
        await AlertRuleService(db).update_rule(rule.id, {"check_interval_seconds": 60})
        await db.commit()
    assert await _check_owed_after(rule.id) == 300

    assert (await _evaluate(fleet))["rules_evaluated"] == 1
    assert await _check_owed_after(rule.id) == 60


async def test_a_burst_told_whose_run_reaches_an_earlier_event_is_still_its_own(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
):
    """(Medium)a one-minute check from before 27.01 at T told 3 events (55, 49
    and 38 s before it) of a pattern whose window is 20 s; one more came 63 s before it.
    The windows ending 49 and 38 s before T reach three: one run. Counted from the start
    of its first window, four events were stored, the run was not taken for the one
    told, and the burst was reported again. The three told reach the count on their
    own in a window of the run: it is the one told."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    told_at = now - timedelta(seconds=120)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=told_at,
        check_interval_seconds=60,
        conditions={"event_type": f"{prefix}.%", "min_count": 3, "time_window_seconds": 20},
    )
    old = await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=told_at,
        metadata={},
        details={"event_type": f"{prefix}.%", "event_count": 3, "min_count": 3},
    )
    try:
        # Seconds ago: T-63, then the three told (T-55, T-49, T-38).
        await _events(fleet, f"{prefix}.up", 183, 175, 169, 158)
        assert await _evaluate(fleet) == {"rules_evaluated": 1, "alerts_fired": 0}
        await _old_history_counted(rule.id, old)
    finally:
        await _drop_events(fleet)


async def test_a_run_dropped_past_the_cap_while_a_range_is_owed_is_not_reported_again(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
    monkeypatch,
):
    """(High)a pattern of one event in a one-second window. An old alert at
    another site (from before 27.01, its events unread) owes the range from 15 minutes
    before its floor T. At T+60 minutes this site reported 1,001 events two seconds
    apart from T+60 s: past the 1,000 runs kept, the first was dropped, and the floor
    that covers it was bounded by how far back runs are kept for the range owed (T-30
    minutes), not by the check's own range. The next check read the range owed again
    and reported that first event a second time."""
    from app.models.core import Site

    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    floor = now - timedelta(minutes=61)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=floor,
        check_interval_seconds=60,
        conditions={"event_type": f"{prefix}.%", "min_count": 1, "time_window_seconds": 1},
    )
    other = uuid4()
    async with CelerySessionLocal() as db:
        db.add(
            Site(id=other, name="Owing site", slug="thr-" + other.hex, organization_id=fleet["org"])
        )
        await db.commit()
    _unread_until_told(monkeypatch)

    async def _alert_at(site) -> Alert:
        async with CelerySessionLocal() as db:
            return (
                await db.execute(
                    select(Alert).where(Alert.rule_id == rule.id, Alert.site_id == site)
                )
            ).scalar_one()

    try:
        await _alert_of(
            fleet,
            rule,
            f"{prefix}.%",
            fired_at=floor,
            metadata={},
            site=other,
            details={"event_type": f"{prefix}.%", "event_count": 1, "min_count": 1},
        )
        async with get_logdb_celery_factory()() as logdb:
            logdb.add(
                EventRecord(
                    event_type=f"{prefix}.up",
                    organization_id=fleet["org"],
                    site_id=other,
                    timestamp=floor - timedelta(minutes=5),
                    payload={},
                )
            )
            for k in range(1001):
                logdb.add(
                    EventRecord(
                        event_type=f"{prefix}.up",
                        organization_id=fleet["org"],
                        site_id=fleet["site"],
                        timestamp=floor + timedelta(seconds=60 + 2 * k),
                        payload={},
                    )
                )
            await logdb.commit()

        await _pattern_check_at(rule.id, floor + timedelta(minutes=60))
        reported = await _alert_at(fleet["site"])
        assert len(reported.extra_metadata["pattern_runs"]) == 1000
        assert (await _alert_at(other)).extra_metadata["pattern_owed_from"]

        await _pattern_check_at(rule.id, floor + timedelta(minutes=61))
        again = await _alert_at(fleet["site"])
        assert again.id == reported.id
        assert again.occurrence_count == 1
        # The range was read again: still owed (the old alert's events are unread).
        assert (await _alert_at(other)).extra_metadata["pattern_owed_from"]
    finally:
        await _drop_events(fleet)
        async with CelerySessionLocal() as db:
            await db.execute(delete(Alert).where(Alert.site_id == other))
            await db.execute(delete(Site).where(Site.id == other))
            await db.commit()


async def _events_at(fleet, event_type: str, *ats: datetime) -> None:  # noqa: F811
    """Events of ``event_type`` at the fleet's site, stamped ``ats``."""
    async with get_logdb_celery_factory()() as logdb:
        for at in ats:
            logdb.add(
                EventRecord(
                    event_type=event_type,
                    organization_id=fleet["org"],
                    site_id=fleet["site"],
                    timestamp=at,
                    payload={},
                )
            )
        await logdb.commit()


def _at_the_told_read(monkeypatch, *, after=None, fail: bool = False) -> dict[str, bool]:
    """The first LogDB read after an old alert's runs are counted (``_counted_runs``),
    the read of the run its check told: it fails as a read past its budget (``fail``), or
    ``after`` runs once it ends. The flags returned say whether it was made."""
    import contextlib

    real = AlertRuleService._counted_runs
    sessions = AlertRuleService._logdb_factory
    state = {"armed": False, "done": False}

    async def _counted(self, rule, site_id, until):
        runs = await real(self, rule, site_id, until)
        state["armed"] = not state["done"]
        return runs

    def _factory():
        factory = sessions()
        if factory is None:
            return None

        @contextlib.asynccontextmanager
        async def _session():
            hit, state["armed"] = state["armed"], False
            if hit:
                state["done"] = True
                if fail:
                    raise TimeoutError
            async with factory() as logdb:
                yield logdb
            if hit and after is not None:
                await after()

        return _session

    monkeypatch.setattr(AlertRuleService, "_counted_runs", _counted)
    monkeypatch.setattr(AlertRuleService, "_logdb_factory", staticmethod(_factory))
    return state


async def _told_minute(fleet, told_at: datetime):  # noqa: F811
    """A one-minute pattern of three events in 20 s, checked last at ``told_at``, and its
    old alert (from before 27.01) that told three then."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    await _set_rule(
        rule.id,
        created_at=told_at - timedelta(days=1),
        enabled_at=told_at - timedelta(days=1),
        last_evaluated_at=told_at,
        check_interval_seconds=60,
        conditions={"event_type": f"{prefix}.%", "min_count": 3, "time_window_seconds": 20},
    )
    old = await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=told_at,
        metadata={},
        details={"event_type": f"{prefix}.%", "event_count": 3, "min_count": 3},
    )
    return rule, old, f"{prefix}.up"


async def test_events_committed_between_the_reads_of_a_told_run_do_not_make_it(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
    monkeypatch,
):
    """(High)a one-minute check from before 27.01 at T told 3 events (50, 30
    and 10 s before it) of a pattern whose window is 20 s; two events stamped 66 and 63
    s before T, committed late, made a run with the one 50 s before it. The count over
    the minute (three) and its windows were two reads: two events stamped 58 and 55 s
    before T, committed between them, made a window of three ending 50 s before T, and
    the late burst was taken for the one told and lost. One read judges both."""
    told_at = datetime.now(UTC) - timedelta(seconds=120)
    rule, old, kind = await _told_minute(fleet, told_at)

    async def _committed_between():
        await _events_at(fleet, kind, *(told_at - timedelta(seconds=s) for s in (58, 55)))

    reads = _at_the_told_read(monkeypatch, after=_committed_between)
    try:
        stamps = (told_at - timedelta(seconds=s) for s in (66, 63, 50, 30, 10))
        await _events_at(fleet, kind, *stamps)
        assert await _evaluate(fleet) == {"rules_evaluated": 1, "alerts_fired": 1}
        assert reads["done"]
        async with CelerySessionLocal() as db:
            (late,) = (
                (await db.execute(select(Alert).where(Alert.rule_id == rule.id, Alert.id != old)))
                .scalars()
                .all()
            )
        held = told_at - timedelta(seconds=50)
        lasts = [datetime.fromisoformat(run[1]) for run in late.extra_metadata["pattern_runs"]]
        assert held in lasts
    finally:
        await _drop_events(fleet)


async def test_a_told_run_whose_read_fails_leaves_the_floor_for_the_next_check(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
    monkeypatch,
):
    """(Medium)a one-minute check from before 27.01 at T told 3 events (55, 49
    and 38 s before it) of a pattern whose window is 20 s, the run it reported. The read
    that tells that run ran past its budget and was taken for no run told: the burst was
    reported again, and the old alert's history marked counted. Its floor stands, its
    range is owed, and the next check judges it."""
    told_at = datetime.now(UTC) - timedelta(seconds=120)
    rule, old, kind = await _told_minute(fleet, told_at)
    reads = _at_the_told_read(monkeypatch, fail=True)
    try:
        stamps = (told_at - timedelta(seconds=s) for s in (63, 55, 49, 38))
        await _events_at(fleet, kind, *stamps)
        assert await _evaluate(fleet) == {"rules_evaluated": 1, "alerts_fired": 0}
        assert reads["done"]
        async with CelerySessionLocal() as db:
            meta = (await db.get(Alert, old)).extra_metadata
        assert meta["pattern_legacy"] is True
        assert meta["pattern_owed_from"]

        assert await _evaluate(fleet) == {"rules_evaluated": 1, "alerts_fired": 0}
        await _old_history_counted(rule.id, old)
    finally:
        await _drop_events(fleet)


async def test_an_old_alert_s_floor_stands_past_the_cap_at_its_own_site(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
    monkeypatch,
):
    """(High)an old alert (from before 27.01) told one event, 10 s before its
    check at T; a burst of two (T-5 minutes) was committed after it. At T+60 minutes the
    old alert's events could not be read, and the check reported 1,001 one-second runs,
    two seconds apart, from T+20 minutes at the same site: past the 1,000 runs kept, the
    floor rose to the first one's end, still the old alerts'. Once their events could
    be read, the lateness allowance was measured from it: everything through T+5 minutes
    counted as reported, the burst at T-5 minutes was lost, and the run dropped was
    reported again. The floor stays T: the late burst is reported, and only it."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    floor = now - timedelta(minutes=61)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=floor,
        check_interval_seconds=60,
        conditions={"event_type": f"{prefix}.%", "min_count": 1, "time_window_seconds": 1},
    )
    old = await _alert_of(
        fleet,
        rule,
        f"{prefix}.%",
        fired_at=floor,
        metadata={},
        details={"event_type": f"{prefix}.%", "event_count": 1, "min_count": 1},
    )
    failing = _unread_until_told(monkeypatch)
    try:
        await _events_at(
            fleet,
            f"{prefix}.up",
            floor - timedelta(seconds=10),
            floor - timedelta(seconds=300),
            floor - timedelta(seconds=299.5),
            *(floor + timedelta(seconds=1200 + 2 * k) for k in range(1001)),
        )
        await _pattern_check_at(rule.id, floor + timedelta(minutes=60))
        async with CelerySessionLocal() as db:
            (fired,) = (
                (await db.execute(select(Alert).where(Alert.rule_id == rule.id, Alert.id != old)))
                .scalars()
                .all()
            )
        meta = fired.extra_metadata
        assert datetime.fromisoformat(meta["pattern_floor"]) == floor
        assert meta["pattern_legacy"] is True
        assert len(meta["pattern_runs"]) == 1000
        await _set_alert(fired.id, status="resolved", resolved_at=datetime.now(UTC))

        failing[0] = False
        await _pattern_check_at(rule.id, floor + timedelta(minutes=61))
        async with CelerySessionLocal() as db:
            (late,) = (
                (
                    await db.execute(
                        select(Alert).where(
                            Alert.rule_id == rule.id, Alert.id.not_in([old, fired.id])
                        )
                    )
                )
                .scalars()
                .all()
            )
        # The burst of two committed late before T, never a run of one dropped.
        assert late.details["event_count"] == 2
    finally:
        await _drop_events(fleet)


async def test_a_stalled_logdb_holds_a_check_no_longer_than_one_budget(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
    monkeypatch,
):
    """12-18 recheck (Medium): a check read old alerts' events within a budget of each
    site's own while it gathered their spellings, and read the newest alert's history
    after it with no bound at all: a stalled LogDB held the rule's lock as long as it
    stalled. One budget holds every such read of a check, and the floors stand."""

    class _Stalled:
        async def __aenter__(self):
            await asyncio.sleep(5)  # finite: a cancelled endless stall hangs the old run

        async def __aexit__(self, *_exc):
            return False

    real = AlertRuleService._counted_runs
    budgets: list[float | None] = []

    async def _stalled_read(self, rule, site_id, until):
        budgets.append(self._legacy_read_deadline)
        # Only the reads of old alerts' events stall, not the check's own.
        self._logdb_factory = lambda: _Stalled
        try:
            return await real(self, rule, site_id, until)
        finally:
            del self._logdb_factory

    monkeypatch.setattr(AlertRuleService, "_counted_runs", _stalled_read)
    monkeypatch.setattr(AlertRuleService, "_LEGACY_READ_SECONDS", 0.5)
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=1),
        enabled_at=now - timedelta(days=1),
        last_evaluated_at=now - timedelta(minutes=1),
    )
    for spelling, minutes in ((f"{prefix}.%", 9), (f"{prefix}.*", 4)):
        await _alert_of(
            fleet,
            rule,
            spelling,
            fired_at=now - timedelta(minutes=minutes),
            metadata={},
            details={"event_type": spelling, "event_count": 3, "min_count": 3},
        )
    try:
        await _events(fleet, f"{prefix}.up", 330, 300, 270)
        started = asyncio.get_running_loop().time()
        result = await _evaluate(fleet)
        assert asyncio.get_running_loop().time() - started < 4
        # The two alerts gathered, then the newest one's history: one budget for all.
        assert len(budgets) == 3
        assert None not in budgets and len(set(budgets)) == 1
        assert result["alerts_fired"] == 0
    finally:
        await _drop_events(fleet)


async def test_a_repeat_is_counted_on_the_alert_its_history_is_read_from(  # noqa: F811
    fleet,  # noqa: F811
):
    """G05-13: of two open alerts fired at the same
    time, a repeat was counted on either (the update's rows come in no order) while the
    history is read from the one with the greater id. Counted on that one."""
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.*")
    at = datetime.now(UTC) - timedelta(seconds=30)
    low, high = sorted([uuid4(), uuid4()])
    async with CelerySessionLocal() as db:
        for alert_id in (low, high):  # the lower id written first, returned first
            db.add(
                Alert(
                    id=alert_id,
                    organization_id=fleet["org"],
                    rule_id=rule.id,
                    site_id=fleet["site"],
                    severity="critical",
                    title="flap",
                    message="flap",
                    details={},
                    status="firing",
                    fired_at=at,
                    last_occurrence_at=at,
                    fingerprint=_fingerprint_written(rule, fleet["site"], f"{prefix}.*"),
                    extra_metadata={},
                )
            )
            await db.flush()
        await db.commit()
    async with CelerySessionLocal() as db:
        counted = await AlertRuleService(db)._fire_alert(
            rule, {"site_id": fleet["site"], "event_type": f"{prefix}.*"}
        )
        await db.commit()
    assert counted is not None and counted.id == high
    async with CelerySessionLocal() as db:
        counts = {
            alert_id: (await db.get(Alert, alert_id)).occurrence_count for alert_id in (low, high)
        }
    assert counts[high] == counts[low] + 1


# ── gate 11, ─────────────────────────────────────────────────────────


def _anomaly_rule(fleet):  # noqa: F811
    return _rule(
        fleet,
        rule_type="anomaly",
        conditions={"metric": "device.cpu_usage", "std_dev_threshold": 3},
    )


async def test_an_anomalous_sample_judged_again_later_is_no_recovery(fleet):  # noqa: F811
    """the device that breached stopped reporting; as
    other devices moved the baseline, its last anomalous sample read normal and
    resolved the alert without a new reading from it."""
    # Too few for a baseline of its own: the devices share one.
    await _points(fleet, *_ORDINARY[:20], ("cool", 12.0, 30))
    await _went_off(fleet, 500.0, 60)  # the device that breached, then silent
    rule = await _anomaly_rule(fleet)
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        born="anomaly",
        series=[_series(fleet, "hot", _own_hash(fleet, "hot"))],
    )
    # Counted on the open alert, whichever device's sample is the newest (E963).
    assert (await _evaluate(fleet))["alerts_fired"] == 1
    assert [a.id for a in await _alerts(fleet)] == [alert.id]
    assert BREACH_AT_KEY in await _meta(alert)

    # Other devices move the baseline until 500 reads normal.
    await _points(
        fleet, ("cool", 450.0, 25), ("cool", 550.0, 20), ("cool", 480.0, 15), ("cool", 520.0, 10)
    )
    assert (await _evaluate(fleet))["alerts_fired"] == 0
    assert CLEAR_SEEN_KEY not in await _meta(alert)

    await _points(fleet, ("hot", 505.0, 5))  # a new reading of its own, normal
    assert (await _evaluate(fleet))["alerts_fired"] == 0
    assert CLEAR_SEEN_KEY in await _meta(alert)


async def test_an_anomaly_records_every_series_of_its_site_that_breached(fleet):  # noqa: F811
    """two series of the site read anomalous; the alert
    recorded the one with the newest sample, and resolved once that one recovered."""
    other = "b" * 16
    await _points(fleet, *[("cool", 12.0 + (i % 3), 900 - i * 20) for i in range(32)])
    await _went_off(fleet, 500.0, 60)
    await _went_off(fleet, 500.0, 50, other)
    await _anomaly_rule(fleet)

    assert (await _evaluate(fleet))["alerts_fired"] == 1
    (alert,) = await _alerts(fleet)
    assert (await _meta(alert))[BREACH_SERIES_KEY] == sorted(
        [_series(fleet, "hot", _own_hash(fleet, "hot")), _series(fleet, "hot", other)]
    )


async def test_a_breach_whose_write_failed_is_recorded_after_the_check(fleet, monkeypatch):  # noqa: F811
    """the check saw a second series breach, then the
    write recording it failed; the breaches had already been taken from the check, and
    the pass's failure handling had none to record."""
    other = "b" * 16
    rule = await _rule(fleet, for_duration_seconds=600)
    hot = await _open_alert(fleet, rule, _cpu(fleet, "hot"))
    await _points(fleet, ("hot", 20.0, 60))
    await _series_point(fleet, "hot", other, 95.0, 60)
    record = AlertRuleService._record_breaches
    calls = 0

    async def _first_fails(self, *args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("write failed")
        return await record(self, *args, **kwargs)

    monkeypatch.setattr(AlertRuleService, "_record_breaches", _first_fails)
    assert (await _evaluate(fleet))["alerts_fired"] == 0

    meta = await _meta(hot)
    assert calls == 2
    assert CLEAR_SEEN_KEY not in meta
    assert _series(fleet, "hot", other) in meta[BREACH_SERIES_KEY]


@pytest.mark.parametrize("branch", ["events only", "metrics reported too"])
async def test_an_event_reading_that_is_not_a_number_is_no_recovery(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
    branch,
):
    """``"value": "NaN"`` parsed, compared false and
    marked the event alert clear."""
    rule = await _rule(fleet)
    alert = await _open_alert(fleet, rule, _cpu(fleet, "hot"), born="event")
    if branch == "metrics reported too":
        await _points(fleet, ("cool", 20.0, 60))
    try:
        async with get_logdb_celery_factory()() as logdb:
            logdb.add(
                EventRecord(
                    event_type="device.cpuusage",
                    organization_id=fleet["org"],
                    site_id=fleet["site"],
                    timestamp=datetime.now(UTC) - timedelta(seconds=30),
                    payload={"value": "NaN", "device_id": str(fleet["hot"])},
                )
            )
            await logdb.commit()

        assert (await _evaluate(fleet))["alerts_fired"] == 0
        assert CLEAR_SEEN_KEY not in await _meta(alert)
    finally:
        await _drop_events(fleet)


async def test_an_event_alert_of_a_busy_rule_is_judged_on_all_its_events(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """a read of 500 events or more was taken as cut
    off, so a rule with that many events a check never saw its event alerts clear."""
    rule = await _rule(fleet)
    alert = await _open_alert(fleet, rule, _cpu(fleet, "hot"), born="event")
    now = datetime.now(UTC)
    try:
        async with get_logdb_celery_factory()() as logdb:
            for i in range(600):
                logdb.add(
                    EventRecord(
                        event_type="device.cpuusage",
                        organization_id=fleet["org"],
                        site_id=fleet["site"],
                        timestamp=now - timedelta(seconds=10 + i * 0.25),
                        payload={"value": 20, "device_id": str(fleet["hot"])},
                    )
                )
            await logdb.commit()

        assert (await _evaluate(fleet))["alerts_fired"] == 0
        assert CLEAR_SEEN_KEY in await _meta(alert)
    finally:
        await _drop_events(fleet)


# ── gate 11, ─────────────────────────────────────────────────────────


async def _mark_cleared(alert, rule) -> None:  # noqa: F811
    await _set_alert(
        alert.id,
        extra_metadata={
            **await _meta(alert),
            CLEAR_SEEN_KEY: (datetime.now(UTC) - timedelta(seconds=60)).timestamp(),
            CLEAR_BASIS_KEY: evidence_basis(rule),
        },
    )


async def _cpu_events(fleet, count: int, *, value: float = 20, start: float = 10) -> None:  # noqa: F811
    now = datetime.now(UTC)
    async with get_logdb_celery_factory()() as logdb:
        for i in range(count):
            logdb.add(
                EventRecord(
                    event_type="device.cpuusage",
                    organization_id=fleet["org"],
                    site_id=fleet["site"],
                    timestamp=now - timedelta(seconds=start + i * 0.1),
                    payload={"value": value, "device_id": str(fleet["hot"])},
                )
            )
        await logdb.commit()


async def test_one_series_later_breach_does_not_hide_anothers(fleet):  # noqa: F811
    """one breach time for the alert hid a delayed
    anomalous sample of another series stamped before it; the first series' normal
    reading then resolved the site's alert."""
    other = "b" * 16
    hot = _series(fleet, "hot", _own_hash(fleet, "hot"))
    await _points(fleet, *[("cool", 12.0 + (i % 3), 900 - i * 20) for i in range(32)])
    rule = await _anomaly_rule(fleet)
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        quiet_for=600,
        born="anomaly",
        series=[hot],
    )
    await _set_alert(
        alert.id,
        extra_metadata={
            **await _meta(alert),
            BREACH_AT_KEY: {hot: (datetime.now(UTC) - timedelta(seconds=10)).timestamp()},
        },
    )
    await _went_off(fleet, 500.0, 30, other)  # delayed, before hot's breach
    await _series_point(fleet, "hot", _own_hash(fleet, "hot"), 13.0, 5)  # hot is normal

    # The delayed one is counted on the open alert too (E963).
    assert (await _evaluate(fleet))["alerts_fired"] == 1
    assert [a.id for a in await _alerts(fleet)] == [alert.id]
    meta = await _meta(alert)
    assert CLEAR_SEEN_KEY not in meta
    assert _series(fleet, "hot", other) in meta[BREACH_SERIES_KEY]
    assert set(meta[BREACH_AT_KEY]) == {hot, _series(fleet, "hot", other)}


async def test_the_event_judgement_is_read_in_one_snapshot(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """every read of a check's events in one snapshot
    and one clock: a breach committed after the first read is in none of them."""
    import contextlib

    rule = await _rule(fleet)
    real = get_logdb_celery_factory()
    sessions = []
    try:
        await _cpu_events(fleet, 250, start=20)

        @contextlib.asynccontextmanager
        async def _factory():
            async with real() as logdb:
                sessions.append(logdb)
                execute = logdb.execute

                async def _execute(*args, **kwargs):
                    answer = await execute(*args, **kwargs)
                    if not getattr(logdb, "_late", False):
                        logdb._late = True  # once: a breach commits after the first read
                        await _cpu_events(fleet, 1, value=99, start=5)
                    return answer

                logdb.execute = _execute
                yield logdb

        async with CelerySessionLocal() as db:
            events, evidence, complete = await AlertRuleService(db)._event_evidence(
                _factory, rule, "device.cpu_usage", ">", 90, None, fire=True
            )
        assert (complete, len(events), len(sessions)) == (True, 250, 1)
        assert list(evidence.values()) == [(False, True)]
    finally:
        await _drop_events(fleet)


async def _raw_events(fleet, *values: tuple[str, str | None]) -> None:  # noqa: F811
    """CPU events, one per (device id, value): the value as JSON text, as PostgreSQL
    keeps it (None: no value at all)."""
    from sqlalchemy import Text, cast, insert, literal
    from sqlalchemy.dialects.postgresql import JSONB

    now = datetime.now(UTC)
    async with get_logdb_celery_factory()() as logdb:
        for i, (device, raw) in enumerate(values):
            body = f'{{"device_id": "{device}"' + ("" if raw is None else f', "value": {raw}') + "}"
            await logdb.execute(
                insert(EventRecord).values(
                    event_type="device.cpuusage",
                    organization_id=fleet["org"],
                    site_id=fleet["site"],
                    timestamp=now - timedelta(seconds=10 + i * 0.1),
                    payload=cast(literal(body, Text), JSONB),
                )
            )
        await logdb.commit()


#: Every kind of value an event can carry: numbers at and past the edges of the float
#: range, numbers that round across a threshold, text a float reads and text it does
#: not, true/false, and values that are no reading.
_EVERY_VALUE = [
    "20",
    "95",
    "90",
    "90.00000000000000001",
    "90.0000000000001",
    "1e-400",
    "-1e-400",
    "1e400",
    "1" + "0" * 400,
    "1.7976931348623157e308",
    "1.7976931348623158e308",
    "1.7976931348623159e308",
    "0.1",
    "0.1000000000000000055511151231257827",
    "1e30",
    "1000000000000000000000000000000",
    "1000000000000000019884624838656",
    '"20.5"',
    '"20"',
    '" 1_000 "',
    '"95"',
    '"nan"',
    '"inf"',
    '"-Infinity"',
    '"1e400"',
    '"abc"',
    '""',
    "true",
    "false",
    "null",
    "[1]",
    '{"a": 1}',
    None,
]


@pytest.mark.parametrize(
    ("operator", "threshold"),
    [
        (">", 90),
        ("==", 0.1),
        ("<=", 20),
        ("<", 20),
        ("!=", 1),
        (">=", 1.7976931348623157e308),
        (">", 10**30),
        ("<=", "20.5"),
        ("<", "NaN"),
        ("<=", float("nan")),
    ],
)
async def test_every_kind_of_value_is_judged_as_the_firing_path_judges_it(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
    operator,
    threshold,
):
    """G11-3: the clear judgement counts the numbers in PostgreSQL; each kind of value
    is judged there as the firing path judges it in Python once decoded (breach, clear
    or no reading), at and past the edges of the float range too."""
    rule = await _rule(fleet)
    try:
        await _raw_events(fleet, *[(f"k{i:02d}", raw) for i, raw in enumerate(_EVERY_VALUE)])
        # A subject with a clear number and a value that is no finite reading.
        await _raw_events(fleet, ("mixed", "20"), ("mixed", '"nan"'))
        async with CelerySessionLocal() as db:
            svc = AlertRuleService(db)
            events, evidence, complete = await svc._event_evidence(
                get_logdb_celery_factory(),
                rule,
                "device.cpu_usage",
                operator,
                threshold,
                None,
                fire=True,
            )
            expected: dict[str, tuple[bool, bool]] = {}
            readings = svc._event_readings(rule, events, "device.cpu_usage", operator, threshold)
            for _event, _value, subject, matched in readings:
                breached, clear = expected.get(subject, (False, True))
                expected[subject] = (breached or matched is True, clear and matched is False)
        assert complete
        assert len(events) == len(_EVERY_VALUE) + 2
        assert evidence == expected
        assert len(expected) > 15  # the kinds that are readings, each its own subject
    finally:
        await _drop_events(fleet)


@pytest.mark.parametrize(("operator", "threshold"), [(">", "bad"), ("~", 90)])
async def test_a_rule_with_no_comparison_judges_no_event_clear(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
    operator,
    threshold,
):
    """G11-3 a threshold edited to no number (or an unknown
    operator) compared false, and a device still breaching read clear. Nothing fires
    and nothing is judged; an earlier clear mark goes."""
    rule = await _rule(fleet, conditions={**CPU, "operator": operator, "value": threshold})
    hot = await _open_alert(fleet, rule, _cpu(fleet, "hot"), born="event")
    cool = await _open_alert(fleet, rule, _cpu(fleet, "cool"), born="event")
    await _many_marked(fleet, rule, 1, born="event")
    try:
        await _raw_events(fleet, (str(fleet["hot"]), "99"), (str(fleet["cool"]), '"99"'))
        # Judged, not failed: a check that raised drops the marks and fires nothing too.
        assert await _evaluate(fleet) == {"rules_evaluated": 1, "alerts_fired": 0}
        assert CLEAR_SEEN_KEY not in await _meta(hot)
        assert CLEAR_SEEN_KEY not in await _meta(cool)
        assert await _open_marked(rule) == 0
    finally:
        await _drop_events(fleet)


async def test_a_rule_with_more_events_a_check_than_the_old_cap_recovers(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """G11-3 (gate 11, High 4): past 20,000 events a check the read was cut off
    and the alert never recovered; the judgement is counted in the database now."""
    from sqlalchemy import insert

    rule = await _rule(fleet)
    alert = await _open_alert(fleet, rule, _cpu(fleet, "hot"), born="event")
    breached = await _open_alert(fleet, rule, _cpu(fleet, "cool"), born="event")
    now = datetime.now(UTC)

    def _event(i: int) -> dict:
        # The 24,000th, oldest-first past the old cap, is the cool device's breach; it
        # read clear earlier, so a judgement that missed the breach would mark it.
        key, value = ("cool", 99) if i == 24_000 else ("cool", 20) if i == 10 else ("hot", 20)
        return {
            "event_type": "device.cpuusage",
            "organization_id": fleet["org"],
            "site_id": fleet["site"],
            "timestamp": now - timedelta(seconds=130 - i * 0.005),
            "payload": {"value": value, "device_id": str(fleet[key])},
        }

    try:
        async with get_logdb_celery_factory()() as logdb:
            await logdb.execute(insert(EventRecord), [_event(i) for i in range(25_000)])
            await logdb.commit()
        assert (await _evaluate(fleet))["alerts_fired"] == 0
        assert CLEAR_SEEN_KEY in await _meta(alert)
        assert CLEAR_SEEN_KEY not in await _meta(breached)
    finally:
        await _drop_events(fleet)


async def test_text_values_up_to_their_cap_are_judged(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
    monkeypatch,
):
    """a read of exactly its cap is complete. The one
    cap left is on the distinct values spelled as text (G11-3)."""
    import app.services.alert_rules as alert_rules_module

    monkeypatch.setattr(alert_rules_module, "EVENT_TEXT_VALUES_MAX", 3)
    rule = await _rule(fleet)
    alert = await _open_alert(fleet, rule, _cpu(fleet, "hot"), born="event")
    hot = str(fleet["hot"])
    try:
        await _raw_events(fleet, (hot, '"20"'), (hot, '"21"'), (hot, '"22"'), (hot, "23"))
        assert (await _evaluate(fleet))["alerts_fired"] == 0
        assert CLEAR_SEEN_KEY in await _meta(alert)
    finally:
        await _drop_events(fleet)


async def test_one_text_value_from_many_devices_is_one_value_to_the_cap(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
    monkeypatch,
):
    """G11-3 the cap counted device and value pairs, so as many
    devices reporting the same "20" as the cap cut the judgement off."""
    import app.services.alert_rules as alert_rules_module

    monkeypatch.setattr(alert_rules_module, "EVENT_TEXT_VALUES_MAX", 3)
    rule = await _rule(fleet)
    alert = await _open_alert(fleet, rule, _cpu(fleet, "hot"), born="event")
    others = [str(uuid4()) for _ in range(5)]
    try:
        await _raw_events(fleet, (str(fleet["hot"]), '"20"'), *[(o, '"20"') for o in others])
        assert (await _evaluate(fleet))["alerts_fired"] == 0
        assert CLEAR_SEEN_KEY in await _meta(alert)
    finally:
        await _drop_events(fleet)


async def test_text_values_past_their_cap_void_an_earlier_clear_mark(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
    monkeypatch,
):
    """a judgement cut off left a recent clear mark for
    the resolver, though a reading past the cut may breach."""
    import app.services.alert_rules as alert_rules_module

    monkeypatch.setattr(alert_rules_module, "EVENT_TEXT_VALUES_MAX", 3)
    rule = await _rule(fleet)
    alert = await _open_alert(fleet, rule, _cpu(fleet, "hot"), born="event")
    await _mark_cleared(alert, rule)
    hot = str(fleet["hot"])
    try:
        await _raw_events(fleet, *[(hot, f'"{20 + i}"') for i in range(4)])
        assert (await _evaluate(fleet))["alerts_fired"] == 0
        assert CLEAR_SEEN_KEY not in await _meta(alert)
    finally:
        await _drop_events(fleet)


async def test_every_series_of_a_site_is_judged_past_a_page(fleet, monkeypatch):  # noqa: F811
    """G11-3 the series read stopped at a cap, and a firing
    past it recorded part of its breaches. Every series is read, a page at a time: an
    anomalous series on a later page keeps the alert open."""
    import app.services.alert_rules as alert_rules_module

    monkeypatch.setattr(alert_rules_module, "ANOMALY_SERIES_PAGE", 1)
    await _points(fleet, *[("cool", 12.0 + (i % 3), 900 - i * 20) for i in range(30)])
    # Cool's two newest are anomalous; hot's, the newest of all, is normal.
    await _points(fleet, ("cool", 500.0, 40), ("cool", 500.0, 20), ("hot", 13.0, 5))
    rule = await _anomaly_rule(fleet)
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        born="anomaly",
        series=[_series(fleet, "hot", _own_hash(fleet, "hot"))],
    )
    await _evaluate(fleet)
    meta = await _meta(alert)
    assert CLEAR_SEEN_KEY not in meta
    assert _series(fleet, "cool", _own_hash(fleet, "cool")) in meta[BREACH_SERIES_KEY]


async def test_every_series_read_page_by_page_can_recover(fleet, monkeypatch):  # noqa: F811
    """G11-3 with one series a page, both series of the site are read, and an
    alert that both breached recovers once each reads normal again, whichever page
    each is on."""
    import app.services.alert_rules as alert_rules_module

    monkeypatch.setattr(alert_rules_module, "ANOMALY_SERIES_PAGE", 1)
    await _points(fleet, *[("cool", 12.0 + (i % 3), 900 - i * 20) for i in range(12)])
    await _points(fleet, ("hot", 13.0, 5))
    rule = await _anomaly_rule(fleet)
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        born="anomaly",
        series=[
            _series(fleet, "hot", _own_hash(fleet, "hot")),
            _series(fleet, "cool", _own_hash(fleet, "cool")),
        ],
    )
    assert (await _evaluate(fleet))["alerts_fired"] == 0
    assert CLEAR_SEEN_KEY in await _meta(alert)


@pytest.mark.parametrize(
    "values",
    [
        # Fifteen digits made the three one value: a flat baseline, never fired.
        [1e15, 1e15 + 1, 1e15 + 4],
        # A variance of 1e-401 is no float: its root was 0 and the division failed.
        [0.0, 1e-200, 1e-198],
    ],
)
async def test_an_anomaly_is_judged_on_the_floats_themselves(fleet, values):  # noqa: F811
    """G11-3 each sample is summed as the float it is, and
    the deviation is measured however small or large the spread."""
    # Five readings to measure by, and the last value twice: one alone is no anomaly.
    *usual, last = values
    readings = [*(usual[i % 2] for i in range(5)), last, last]
    await _points(fleet, *[("hot", value, 800 - i * 100) for i, value in enumerate(readings)])
    # No metric counted in whole units: those have a spread of 1 at least.
    async with get_logdb_celery_factory()() as logdb:
        await logdb.execute(
            update(MetricDataPoint)
            .where(MetricDataPoint.organization_id == fleet["org"])
            .values(metric_name="lab.voltage")
        )
        await logdb.commit()
    await _rule(
        fleet,
        rule_type="anomaly",
        conditions={"metric": "lab.voltage", "std_dev_threshold": 3},
    )
    assert (await _evaluate(fleet))["alerts_fired"] == 1


@pytest.mark.parametrize(
    ("steps", "fired"),
    [
        pytest.param((1, 2, 1, 2, 1, 4, 4), 1, id="binary z 4.75 fires"),
        pytest.param((0, 1, 0, 1, 0, 2, 2), 0, id="binary z 2.92 does not"),
    ],
)
async def test_an_anomaly_near_1e18_is_judged_on_the_binary_values(  # noqa: F811
    fleet,  # noqa: F811
    steps,
    fired,
):
    """G11-13: the window was summed through each float's shortest text, up to 64 off
    near 10**18: a deviation of 4.75 was read as 2.92 and never fired, one of 2.92 as
    4.75 and fired."""
    await _points(
        fleet,
        *[("hot", 1e18 + step * 128.0, 800 - i * 100) for i, step in enumerate(steps)],
    )
    await _anomaly_rule(fleet)
    assert (await _evaluate(fleet))["alerts_fired"] == fired


async def test_an_anomaly_rule_with_more_samples_than_the_old_cap_recovers(fleet):  # noqa: F811
    """G11-3 (gate 11, High 4): the read took the oldest 5,000 samples of the
    window, so an alert whose series read normal again past them never recovered; the
    window is summed in the database now."""
    await _points(fleet, *[("cool", 12.0 + (i % 3), 1500 - i * 0.2) for i in range(6000)])
    await _points(fleet, ("hot", 13.0, 5))  # the alert's series reads normal again
    rule = await _anomaly_rule(fleet)
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        born="anomaly",
        series=[_series(fleet, "hot", _own_hash(fleet, "hot"))],
    )
    assert (await _evaluate(fleet))["alerts_fired"] == 0
    assert CLEAR_SEEN_KEY in await _meta(alert)


async def test_the_only_anomaly_past_five_thousand_samples_names_its_device_and_time(  # noqa: F811
    fleet,  # noqa: F811
):
    """Baseline review B13: the read kept the oldest 5,000 samples of the window and
    called the last of them the newest, so the only anomaly, at the newest time past
    them, was never judged. It fires for its device's series, judged at its sample."""
    await _points(fleet, *[("cool", 12.0 + (i % 3), 1500 - i * 0.2) for i in range(6000)])
    await _went_off(fleet, 500.0, 5)
    await _anomaly_rule(fleet)

    assert (await _evaluate(fleet))["alerts_fired"] == 1
    (alert,) = await _alerts(fleet)
    hot = _series(fleet, "hot", _own_hash(fleet, "hot"))
    async with get_logdb_celery_factory()() as logdb:
        sampled = (
            await logdb.execute(
                select(func.max(MetricDataPoint.time)).where(
                    MetricDataPoint.device_id == fleet["hot"]
                )
            )
        ).scalar_one()
    meta = await _meta(alert)
    assert meta[BREACH_SERIES_KEY] == [hot]
    assert meta[JUDGED_AT_KEY][hot] == sampled.timestamp()


def _normal_by_statistics(values: list[float], index: int, threshold: float) -> bool:
    """The judgement the sums replace: the sample against the others, by statistics."""
    import math
    import statistics

    value = values[index]
    others = values[:index] + values[index + 1 :]
    if len(others) < 2:
        return False
    mean, spread = statistics.mean(others), statistics.stdev(others)
    if spread == 0:
        return value == mean
    return abs(value - mean) / spread <= threshold if math.isfinite(threshold) else True


@pytest.mark.parametrize("seed", range(40))
def test_the_window_sums_judge_a_sample_as_the_samples_themselves_do(seed):
    """G11-3: one sample against all the others, from the window's sums alone, agrees
    with statistics over the samples (flat windows, outliers, an infinite threshold,
    too few samples)."""
    import math
    from fractions import Fraction

    from app.services.alert_rules import _Baseline

    rng = random.Random(seed)
    count = rng.choice([1, 2, 3, 4, 12, 200])
    if seed % 5 == 0:
        values = [12.5] * count
    else:
        values = [round(rng.gauss(50, 10), 3) for _ in range(count)]
        if seed % 3 == 0:
            values[rng.randrange(count)] = 500.0
    threshold = math.inf if seed % 7 == 0 else rng.choice([1.0, 2.0, 3.0])
    exact = [Fraction(Decimal(repr(v))) for v in values]
    baseline = _Baseline(count, sum(exact), sum(v * v for v in exact))
    for index in range(count):
        assert baseline.normal(exact[index], threshold) == _normal_by_statistics(
            values, index, threshold
        ), (values, index, threshold)


def _stored_parts(values: list[float]) -> list[tuple[int, int, int, int]]:
    """The window's parts as the database sums them (``_float_parts``): per exponent
    field, the samples, the sum of their signed significands and of their squares."""
    import struct

    parts: dict[int, list[int]] = {}
    for value in values:
        (bits,) = struct.unpack(">q", struct.pack(">d", value))
        field = (bits >> 52) & 2047
        fraction = bits & (2**52 - 1)
        whole = fraction if field == 0 else fraction + 2**52
        row = parts.setdefault(field, [0, 0, 0])
        row[0] += 1
        row[1] += -whole if bits < 0 else whole
        row[2] += whole * whole
    return [(field, *row) for field, row in parts.items()]


@pytest.mark.parametrize("seed", range(20))
def test_the_window_parts_sum_each_sample_as_its_binary_value(seed):
    """G11-13: the window summed from its samples' binary parts is the exact sum of the
    floats themselves (near 10**18, subnormal, negative, zero, far apart)."""
    from fractions import Fraction

    from app.services.alert_rules import _Baseline

    rng = random.Random(seed)
    pools = [
        lambda: 1e18 + rng.randrange(-50, 50) * 128.0,
        lambda: rng.uniform(-1e3, 1e3),
        lambda: rng.choice([0.0, -0.0, 5e-324, -5e-324, 2.2250738585072014e-308]),
        lambda: rng.gauss(0, 1) * 10.0 ** rng.randrange(-300, 299),
    ]
    values = [rng.choice(pools)() for _ in range(rng.randrange(1, 60))]
    baseline = _Baseline.from_parts(_stored_parts(values))
    assert baseline.count == len(values)
    assert baseline.total == sum(Fraction(v) for v in values)
    assert baseline.squares == sum(Fraction(v) ** 2 for v in values)


@pytest.mark.parametrize(
    ("steps", "anomalous"),
    [
        # Binary values: z 3.18, past 3. Their shortest decimals said 2.89: not fired.
        pytest.param((1, 3, 3, 6), True, id="binary z 3.18"),
        # Binary values: z 2.91. Their shortest decimals said 3.16: fired on a normal one.
        pytest.param((0, 5, 3, 10), False, id="binary z 2.91"),
    ],
)
def test_a_sample_near_1e18_is_judged_on_its_binary_value(steps, anomalous):
    """G11-13: four samples near 10**18 (the floats there are 128 apart), the newest
    judged against the other three at 3 deviations, as the floats themselves say."""
    from fractions import Fraction

    from app.services.alert_rules import _Baseline

    values = [1e18 + step * 128.0 for step in steps]
    baseline = _Baseline.from_parts(_stored_parts(values))
    assert baseline.normal(Fraction(values[-1]), 3.0) is not anomalous
    assert _normal_by_statistics(values, len(values) - 1, 3.0) is not anomalous
    # What the shortest decimals said: the other way.
    shortest = [Fraction(Decimal(repr(v))) for v in values]
    told = _Baseline(len(values), sum(shortest), sum(v * v for v in shortest))
    assert told.normal(shortest[-1], 3.0) is anomalous


# ── gate 11, tracked G11-8 and G11-9 ─────────────────────────────────────────


async def _many_marked(  # noqa: F811
    fleet,  # noqa: F811
    rule,
    count: int,
    *,
    born: str,
    marked: bool = True,
) -> None:
    """``count`` open alerts of ``rule`` as the path that fired them (``born``) left
    them, each with a recent clear mark (unless not ``marked``)."""
    now = datetime.now(UTC)
    mark = {
        CLEAR_SEEN_KEY: (now - timedelta(seconds=60)).timestamp(),
        CLEAR_BASIS_KEY: evidence_basis(rule),
    }
    if not marked:
        mark = {}
    series = {} if born == "event" else {BREACH_SERIES_KEY: [f"many|{fleet['site']}|"]}
    details = {
        "metric": {"source": METRIC_SOURCE},
        "anomaly": {"z_score": 5.0},
        "event": {"event_id": str(uuid4())},
    }[born]
    async with CelerySessionLocal() as db:
        db.add_all(
            Alert(
                organization_id=fleet["org"],
                rule_id=rule.id,
                site_id=fleet["site"],
                severity="warning",
                title=f"[WARNING] {rule.name}",
                message="seen",
                fingerprint=f"many-{i:05d}",
                status=AlertStatus.FIRING,
                fired_at=now - timedelta(seconds=1060),
                last_occurrence_at=now - timedelta(seconds=1000),
                details=details,
                extra_metadata={**series, **mark},
            )
            for i in range(count)
        )
        await db.commit()


async def _judged_many(fleet, rule, count: int, *, born: str) -> None:  # noqa: F811
    """``count`` open alerts of ``rule`` as the path ``born`` fires them, each a subject
    of its own the check reads clear: a device of its own reporting 20 in events
    (``event``) or in a sample (``metric``); a site of its own with one series reading
    12 to 14 (``anomaly``) or no event (``pattern``). Every one is marked only if every
    one is judged. The devices and sites go with :func:`_drop_many`."""
    from app.models.core import Site

    now = datetime.now(UTC)
    conditions = rule.conditions or {}
    alerts, points, events = [], [], []
    async with CelerySessionLocal() as db:
        svc = AlertRuleService(db)
        devices = [uuid4() for _ in range(count)] if born in ("event", "metric") else []
        sites = [uuid4() for _ in range(count)] if born in ("anomaly", "pattern") else []
        db.add_all(
            Site(
                id=site_id,
                name=f"many-{i:05d}",
                slug=f"many-{site_id.hex}",
                organization_id=fleet["org"],
            )
            for i, site_id in enumerate(sites)
        )
        db.add_all(
            Device(
                id=device_id,
                site_id=fleet["site"],
                name=f"many-{i:05d}",
                device_type="switch",
                status=DeviceStatus.ONLINE,
            )
            for i, device_id in enumerate(devices)
        )
        await db.flush()
        for i in range(count):
            device = devices[i] if devices else None
            site = sites[i] if sites else fleet["site"]
            labels_hash = str(device).replace("-", "")[:16] if device else f"{i:016x}"
            meta: dict = {}
            if born == "event":
                events.append((str(device), "20"))
                context = {"site_id": site, "device_id": device, "metric": conditions["metric"]}
            elif born == "pattern":
                context = {"site_id": site, "event_type": conditions["event_type"]}
            else:
                points.append(
                    (site, device, labels_hash, 20.0 if born == "metric" else 12.0 + i % 3)
                )
                meta = {BREACH_SERIES_KEY: [f"{device or ''}|{site}|{labels_hash}"]}
                context = {"site_id": site, "device_id": device, "metric": conditions["metric"]}
                if born == "anomaly":
                    context = {"site_id": site, "metric": conditions["metric"]}
            alerts.append(
                Alert(
                    organization_id=fleet["org"],
                    rule_id=rule.id,
                    site_id=site,
                    device_id=device,
                    severity="warning",
                    title=f"[WARNING] {rule.name}",
                    message="seen",
                    fingerprint=svc._generate_fingerprint(rule, context),
                    status=AlertStatus.FIRING,
                    fired_at=now - timedelta(seconds=1060),
                    last_occurrence_at=now - timedelta(seconds=1000),
                    details={
                        "metric": {"source": METRIC_SOURCE},
                        "anomaly": {"z_score": 5.0},
                        "event": {"event_id": str(uuid4())},
                        "pattern": {"event_type": conditions.get("event_type")},
                    }[born],
                    extra_metadata=meta,
                )
            )
        db.add_all(alerts)
        await db.commit()
    if events:
        await _raw_events(fleet, *events)
    if points:
        async with get_logdb_celery_factory()() as logdb:
            logdb.add_all(
                MetricDataPoint(
                    time=now - timedelta(seconds=100 + i * 0.1),
                    metric_name="device.cpu_usage",
                    labels_hash=labels_hash,
                    value=value,
                    labels={},
                    organization_id=fleet["org"],
                    site_id=site,
                    device_id=device,
                )
                for i, (site, device, labels_hash, value) in enumerate(points)
            )
            await logdb.commit()


async def _drop_many(fleet, rule) -> None:  # noqa: F811
    """The alerts of ``rule`` and the devices and sites :func:`_judged_many` made."""
    from app.models.core import Site

    async with CelerySessionLocal() as db:
        await db.execute(delete(Alert).where(Alert.rule_id == rule.id))
        await db.execute(
            delete(Device).where(
                Device.site_id == fleet["site"], Device.id.not_in([fleet["hot"], fleet["cool"]])
            )
        )
        await db.execute(
            delete(Site).where(Site.organization_id == fleet["org"], Site.id != fleet["site"])
        )
        await db.commit()


async def test_an_event_alert_past_a_thousand_open_ones_is_judged(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """G11-12: the rule's open alerts were read 1,000 at
    most, in no order; one past them was never judged and never recovered. Each of
    1,001 reads clear here, and each is marked."""
    rule = await _rule(fleet)
    try:
        await _judged_many(fleet, rule, 1000, born="event")
        await _open_alert(fleet, rule, _cpu(fleet, "hot"), born="event")
        await _raw_events(fleet, (str(fleet["hot"]), "20"))
        await _evaluate(fleet)
        assert await _open_marked(rule) == 1001
    finally:
        await _drop_events(fleet)
        await _drop_many(fleet, rule)


async def test_a_metric_alert_past_a_thousand_open_ones_is_judged(fleet):  # noqa: F811
    """G11-12: the metric path's open alerts, every one of them."""
    await _points(fleet, ("cool", 20.0, 60))
    rule = await _rule(fleet)
    try:
        await _judged_many(fleet, rule, 1000, born="metric")
        await _open_alert(fleet, rule, _cpu(fleet, "cool"))
        await _evaluate(fleet)
        assert await _open_marked(rule) == 1001
    finally:
        await _drop_many(fleet, rule)


async def test_an_anomaly_alert_past_a_thousand_open_ones_is_judged(fleet):  # noqa: F811
    """G11-12: an anomaly rule's open alerts, every one of them."""
    await _points(fleet, *[("cool", 12.0 + (i % 3), 900 - i * 20) for i in range(12)])
    await _points(fleet, ("hot", 13.0, 5))
    rule = await _anomaly_rule(fleet)
    try:
        await _judged_many(fleet, rule, 1000, born="anomaly")
        await _open_alert(
            fleet,
            rule,
            {"site_id": fleet["site"], "metric": "device.cpu_usage"},
            born="anomaly",
            series=[_series(fleet, "hot", _own_hash(fleet, "hot"))],
        )
        assert (await _evaluate(fleet))["alerts_fired"] == 0
        assert await _open_marked(rule) == 1001
    finally:
        await _drop_many(fleet, rule)


async def test_a_pattern_alert_past_a_thousand_open_ones_is_judged(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """G11-12: a pattern rule's open alerts, every one of them (each at the site the
    check reads clear)."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    rule = await _pattern(fleet, kind)
    try:
        await _events(fleet, kind, 20, 15, 10)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        # Made after that check, so each mark is the next check's own.
        await _judged_many(fleet, rule, 1000, born="pattern")
        await _drop_events(fleet)
        await _evaluate(fleet)
        assert await _open_marked(rule) == 1001
    finally:
        await _drop_events(fleet)
        await _drop_many(fleet, rule)


def _with_many_subjects(monkeypatch, *, anomaly: bool = False) -> None:  # noqa: F811
    """Each read of the rule's open alerts also returns 40,000 alerts that exist
    nowhere, each with a site and device of its own: more ids than a query takes
    parameters (32,767)."""

    def fingerprint(self, rule, site, device) -> str:
        # The one the rule's path fires for that subject, so the path judges it.
        conditions = rule.conditions or {}
        kind = str(getattr(rule.rule_type, "value", rule.rule_type))
        context = {
            "pattern": {"site_id": site, "event_type": conditions.get("event_type", "")},
            "anomaly": {"site_id": site, "metric": conditions.get("metric", "")},
        }.get(kind, {"site_id": site, "device_id": device, "metric": conditions.get("metric")})
        return self._generate_fingerprint(rule, context)

    if anomaly:
        real_alerts = AlertRuleService._anomaly_alerts

        async def alerts(self, rule):
            rows = await real_alerts(self, rule)
            sites = [uuid4() for _ in range(40_000)]
            return rows + [
                (
                    fingerprint(self, rule, site, None),
                    [f"|{site}|x"],
                    datetime.now(UTC),
                    site,
                    None,
                    None,
                )
                for site in sites
            ]

        monkeypatch.setattr(AlertRuleService, "_anomaly_alerts", alerts)
        return
    real = AlertRuleService._open_subjects

    async def subjects(self, rule, *where, limit=None):
        rows = await real(self, rule, *where, limit=limit)
        if limit is not None:
            return rows
        fakes = [(uuid4(), uuid4()) for _ in range(40_000)]
        return rows + [(fingerprint(self, rule, s, d), s, d) for s, d in fakes]

    monkeypatch.setattr(AlertRuleService, "_open_subjects", subjects)


async def test_a_metric_check_of_more_subjects_than_parameters_recovers(  # noqa: F811
    fleet,  # noqa: F811
    monkeypatch,
):
    """G11-12 every open alert read, their devices went into
    an IN list, one parameter a value, past asyncpg's 32,767: the check failed, every
    time, and no alert of the rule could recover."""
    await _points(fleet, ("cool", 20.0, 60))
    rule = await _rule(fleet)
    cool = await _open_alert(fleet, rule, _cpu(fleet, "cool"))
    _with_many_subjects(monkeypatch)
    assert (await _evaluate(fleet))["rules_evaluated"] == 1
    assert CLEAR_SEEN_KEY in await _meta(cool)


async def test_a_pattern_check_of_more_subjects_than_parameters_recovers(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
    monkeypatch,
):
    """G11-12 the pattern path's sites, and the 40,000 alerts it then sees
    clear, each go into one array parameter."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        await _pattern(fleet, kind)
        await _events(fleet, kind, 20, 15, 10)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        (alert,) = await _alerts(fleet)
        await _drop_events(fleet)
        _with_many_subjects(monkeypatch)
        assert (await _evaluate(fleet))["rules_evaluated"] == 1
        assert CLEAR_SEEN_KEY in await _meta(alert)
    finally:
        await _drop_events(fleet)


async def test_an_anomaly_check_of_more_sites_than_parameters_recovers(  # noqa: F811
    fleet,  # noqa: F811
    monkeypatch,
):
    """G11-12 the sites of an anomaly rule's open alerts, one array
    parameter."""
    await _points(fleet, *[("cool", 12.0 + (i % 3), 900 - i * 20) for i in range(12)])
    await _points(fleet, ("hot", 13.0, 5))
    rule = await _anomaly_rule(fleet)
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        born="anomaly",
        series=[_series(fleet, "hot", _own_hash(fleet, "hot"))],
    )
    _with_many_subjects(monkeypatch, anomaly=True)
    assert (await _evaluate(fleet))["rules_evaluated"] == 1
    assert CLEAR_SEEN_KEY in await _meta(alert)


async def test_an_anomaly_spread_past_the_largest_float_is_stored(fleet):  # noqa: F811
    """G11-3 a spread past the largest float became
    infinity, which the alert's details cannot hold; the alert never fired."""
    readings = [-1.7e308, 1.7e308, -1.7e308, 1.7e308, -1.7e308, 1.5e308, 1.5e308]
    await _points(fleet, *[("hot", value, 800 - i * 100) for i, value in enumerate(readings)])
    await _rule(
        fleet,
        rule_type="anomaly",
        conditions={"metric": "device.cpu_usage", "std_dev_threshold": 0.5},
    )
    assert (await _evaluate(fleet))["alerts_fired"] == 1
    (alert,) = await _alerts(fleet)
    assert math.isfinite(alert.details["baseline_stddev"])
    assert math.isfinite(alert.details["z_score"])


async def test_metric_evidence_does_not_mark_an_event_alert_of_its_fingerprint(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
    monkeypatch,
):
    """G11-11: an event-born and a metric-born alert of
    one device share a fingerprint. The metric samples read clear; the events were cut
    off, so no event evidence. The metric evidence marked both alerts by fingerprint,
    and the event alert's breach past the cut could resolve on it."""
    import app.services.alert_rules as alert_rules_module

    monkeypatch.setattr(alert_rules_module, "EVENT_TEXT_VALUES_MAX", 3)
    await _points(fleet, ("hot", 20.0, 60))
    rule = await _rule(fleet)
    by_metric = await _open_alert(fleet, rule, _cpu(fleet, "hot"))
    by_events = await _open_alert(fleet, rule, _cpu(fleet, "hot"), born="event")
    assert by_metric.fingerprint == by_events.fingerprint
    try:
        await _raw_events(fleet, *[(str(fleet["hot"]), f'"{20 + i}"') for i in range(4)])
        assert (await _evaluate(fleet))["rules_evaluated"] == 1
        assert CLEAR_SEEN_KEY in await _meta(by_metric)
        assert CLEAR_SEEN_KEY not in await _meta(by_events)
    finally:
        await _drop_events(fleet)


async def test_event_evidence_does_not_mark_a_metric_alert_of_its_fingerprint(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """G11-11: the other way round. The metric alert's own series has no sample since
    it fired, so it is not judged; the events read clear. The event evidence marked the
    metric alert too, and it could resolve without its series recovering."""
    await _points(fleet, ("hot", 20.0, 60))
    rule = await _rule(fleet)
    by_metric = await _open_alert(
        fleet, rule, _cpu(fleet, "hot"), series=[_series(fleet, "hot", "f" * 16)]
    )
    by_events = await _open_alert(fleet, rule, _cpu(fleet, "hot"), born="event")
    try:
        await _raw_events(fleet, (str(fleet["hot"]), "20"))
        assert (await _evaluate(fleet))["rules_evaluated"] == 1
        assert CLEAR_SEEN_KEY in await _meta(by_events)
        assert CLEAR_SEEN_KEY not in await _meta(by_metric)
    finally:
        await _drop_events(fleet)


async def test_a_pattern_window_does_not_clear_an_alert_another_rule_type_fired(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
):
    """G11-3 a threshold rule edited into a pattern rule kept
    its alerts, and an empty pattern window marked a threshold alert clear whatever its
    metric read. Only the alerts the pattern fires are judged by it."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        rule = await _pattern(fleet, kind)
        await _events(fleet, kind, 20, 15, 10)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        (own,) = await _alerts(fleet)
        # One the rule fired before its edit: a device's metric alert at the same site.
        foreign = await _open_alert(fleet, rule, _cpu(fleet, "hot"), born="event")
        await _drop_events(fleet)
        await _evaluate(fleet)
        assert CLEAR_SEEN_KEY in await _meta(own)
        assert CLEAR_SEEN_KEY not in await _meta(foreign)
    finally:
        await _drop_events(fleet)


async def test_an_anomaly_baseline_does_not_clear_an_alert_another_rule_type_fired(  # noqa: F811
    fleet,  # noqa: F811
):
    """G11-3 a CPU > 90 rule edited into an anomaly rule kept
    its alert; readings of 99 made a flat window, normal, and marked it clear while the
    CPU stayed above 90. Only the alerts the baseline fires are judged by it."""
    await _points(fleet, ("hot", 99.0, 300), ("hot", 99.0, 200), ("hot", 99.0, 100))
    rule = await _anomaly_rule(fleet)
    foreign = await _open_alert(fleet, rule, _cpu(fleet, "hot"))
    own = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        born="anomaly",
        series=[_series(fleet, "hot", _own_hash(fleet, "hot"))],
    )
    assert (await _evaluate(fleet))["rules_evaluated"] == 1
    assert CLEAR_SEEN_KEY in await _meta(own)
    assert CLEAR_SEEN_KEY not in await _meta(foreign)


async def _open_marked(rule) -> int:  # noqa: F811
    async with CelerySessionLocal() as db:
        return (
            await db.execute(
                select(func.count())
                .select_from(Alert)
                .where(
                    Alert.rule_id == rule.id,
                    Alert.status == AlertStatus.FIRING,
                    Alert.extra_metadata.has_key(CLEAR_SEEN_KEY),
                )
            )
        ).scalar_one()


async def test_text_values_past_their_cap_void_the_mark_of_every_open_alert(  # noqa: F811
    fleet,  # noqa: F811
    events_table,
    monkeypatch,
):
    """a judgement cut off voided the marks of at most
    1,000 open alerts; one past them could still resolve on its old mark."""
    import app.services.alert_rules as alert_rules_module

    monkeypatch.setattr(alert_rules_module, "EVENT_TEXT_VALUES_MAX", 3)
    rule = await _rule(fleet)
    await _many_marked(fleet, rule, 1001, born="event")
    assert await _open_marked(rule) == 1001
    hot = str(fleet["hot"])
    try:
        await _raw_events(fleet, *[(hot, f'"{20 + i}"') for i in range(4)])
        assert (await _evaluate(fleet))["alerts_fired"] == 0
        assert await _open_marked(rule) == 0
    finally:
        await _drop_events(fleet)


async def test_a_series_firing_again_does_not_hide_anothers_late_sample(fleet):  # noqa: F811
    """firing again moved the alert's last occurrence
    past a sample of another series of its site that came in late, stamped before it;
    each series without a breach of its own was judged from the last occurrence on, so
    the first series reading normal resolved the alert over the late anomaly."""
    late = "c" * 16
    await _points(fleet, *[("cool", 12.0 + (i % 3), 900 - i * 20) for i in range(32)])
    await _went_off(fleet, 500.0, 20)
    rule = await _anomaly_rule(fleet)
    hot = _series(fleet, "hot", _own_hash(fleet, "hot"))
    assert (await _evaluate(fleet))["alerts_fired"] == 1  # born
    async with CelerySessionLocal() as db:
        (born,) = (await db.execute(select(Alert).where(Alert.rule_id == rule.id))).scalars()
    await _points(fleet, ("hot", 500.0, 10))
    await _evaluate(fleet)  # found again: its last occurrence moves on
    async with CelerySessionLocal() as db:
        alert = await db.get(Alert, born.id)
    assert alert.occurrence_count == 2
    # What finding it again read is judged: its newest sample of the series that fired.
    assert alert.extra_metadata[JUDGED_AT_KEY][hot] > born.extra_metadata[JUDGED_AT_KEY][hot]
    assert JUDGED_AT_KEY not in AlertResponse.model_validate(alert).extra_metadata
    stamped = alert.last_occurrence_at - timedelta(seconds=1)
    await _went_off(fleet, 900.0, (datetime.now(UTC) - stamped).total_seconds(), late)
    await _points(fleet, ("hot", 13.0, 0))  # the series that fired reads normal

    # The late one is counted on the open alert too (E963).
    assert (await _evaluate(fleet))["alerts_fired"] == 1
    assert [a.id for a in await _alerts(fleet)] == [alert.id]
    meta = await _meta(alert)
    assert CLEAR_SEEN_KEY not in meta
    assert _series(fleet, "hot", late) in meta[BREACH_SERIES_KEY]


# ── 12-18 review (Medium, blocker): the old alerts' event reads under the rule's lock ──


async def _two_old_spellings(fleet):  # noqa: F811
    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    alerts = [
        await _alert_of(
            fleet, rule, f"{prefix}.%", fired_at=now - timedelta(minutes=9), metadata={}
        ),
        await _alert_of(
            fleet, rule, f"{prefix}.*", fired_at=now - timedelta(minutes=4), metadata={}
        ),
    ]
    edit = {"event_type": f"{prefix}.*", "min_count": 3, "time_window_seconds": 300}
    return rule, alerts, {"conditions": edit}


async def test_a_stalled_logdb_holds_an_edit_no_longer_than_its_budget(
    fleet,  # noqa: F811
    monkeypatch,
):
    """An equivalent-spelling edit holds the rule's lock and the alert rows it moved
    across one read of the stored events per old alert: a stalled LogDB held them as
    long as it stalled, each read in turn. The reads end together within a budget, and
    the alerts not read keep their floor, as where the events cannot be read."""

    class _Stalled:
        async def __aenter__(self):
            await asyncio.sleep(5)  # finite: a cancelled endless stall hangs the old run

        async def __aexit__(self, *_exc):
            return False

    monkeypatch.setattr(AlertRuleService, "_logdb_factory", staticmethod(lambda: _Stalled))
    monkeypatch.setattr(AlertRuleService, "_LEGACY_READ_SECONDS", 0.5)
    rule, alerts, edit = await _two_old_spellings(fleet)

    started = asyncio.get_running_loop().time()
    assert await _restarted(rule.id, edit) is False
    assert asyncio.get_running_loop().time() - started < 4
    async with CelerySessionLocal() as db:
        for alert_id in alerts:
            assert (await db.get(Alert, alert_id)).extra_metadata["pattern_legacy"] is True


async def test_the_worker_time_limit_is_not_taken_for_events_unread(
    fleet,  # noqa: F811
    monkeypatch,
):
    """The read's broad handler took Celery's soft time limit for events it could not
    read, and the edit or check went on to commit the fallback."""
    from celery.exceptions import SoftTimeLimitExceeded

    class _Limit:
        async def __aenter__(self):
            raise SoftTimeLimitExceeded()

        async def __aexit__(self, *_exc):
            return False

    monkeypatch.setattr(AlertRuleService, "_logdb_factory", staticmethod(lambda: _Limit))
    rule, alerts, edit = await _two_old_spellings(fleet)

    with pytest.raises(SoftTimeLimitExceeded):
        await _restarted(rule.id, edit)
    async with CelerySessionLocal() as db:
        for alert_id in alerts:
            assert "pattern_legacy" not in ((await db.get(Alert, alert_id)).extra_metadata or {})


async def test_a_range_owed_at_one_site_is_not_read_again_at_another(  # noqa: F811
    fleet,  # noqa: F811
    events_table,  # noqa: F811
):
    """F83: a daily rule's old alert at another site owes a range from two and a half
    days ago. The fleet's site reported a burst two days ago; its record keeps it no
    longer (a day past its end), only the burst reported 20 hours ago. Read again for
    every site, the range owed reached the fleet site's old burst, and it was reported a
    second time. Fails on the old code: a second alert at the fleet's site."""
    from app.models.core import Site

    prefix = f"device.flap.{uuid4().hex[:8]}"
    rule = await _pattern_rule(fleet, f"{prefix}.%")
    now = datetime.now(UTC)
    await _set_rule(
        rule.id,
        created_at=now - timedelta(days=4),
        enabled_at=now - timedelta(days=4),
        last_evaluated_at=now - timedelta(days=1),
        check_interval_seconds=86400,
        owed_interval_seconds=86400,
    )
    other = uuid4()
    async with CelerySessionLocal() as db:
        db.add(
            Site(id=other, name="Owing site", slug="thr-" + other.hex, organization_id=fleet["org"])
        )
        await db.commit()
    old_floor = now - timedelta(days=2, hours=12)
    recent = now - timedelta(hours=20)
    last_event = recent - timedelta(seconds=60)
    try:
        await _alert_of(
            fleet,
            rule,
            f"{prefix}.%",
            fired_at=old_floor,
            metadata={"pattern_owed_from": (old_floor - timedelta(minutes=15)).isoformat()},
            site=other,
            details={"event_type": f"{prefix}.%", "event_count": 3, "min_count": 3},
        )
        kept = await _alert_of(
            fleet,
            rule,
            f"{prefix}.%",
            fired_at=recent,
            metadata={
                "pattern_runs": [
                    [last_event.isoformat(), last_event.isoformat(), recent.isoformat()]
                ]
            },
            details={"event_type": f"{prefix}.%", "event_count": 3, "min_count": 3},
        )
        two_days = 2 * 86400
        twenty_hours = 20 * 3600
        await _events(
            fleet,
            f"{prefix}.up",
            two_days + 60,
            two_days + 30,
            two_days,
            twenty_hours + 120,
            twenty_hours + 90,
            twenty_hours + 60,
        )

        await _pattern_check_at(rule.id, now)

        async with CelerySessionLocal() as db:
            at_fleet = (
                (
                    await db.execute(
                        select(Alert).where(
                            Alert.rule_id == rule.id, Alert.site_id == fleet["site"]
                        )
                    )
                )
                .scalars()
                .all()
            )
        assert [alert.id for alert in at_fleet] == [kept]
    finally:
        await _drop_events(fleet)
        async with CelerySessionLocal() as db:
            await db.execute(delete(Alert).where(Alert.site_id == other))
            await db.execute(delete(Site).where(Site.id == other))
            await db.commit()


# ── row 17: the peak of a burst that grew after it was reported ───────────────


async def test_a_reported_burst_that_grew_shows_its_peak_and_keeps_its_told_count(
    fleet,  # noqa: F811
    events_table,
):
    """Row 17: three events in a minute fired the rule; two more of the same burst,
    stamped within it and committed after the check, made a window of five. The alert
    went on showing three. It now shows the peak; the count it told stays (the reads
    of old alerts take it for what their check counted)."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        await _pattern(fleet, kind)
        await _events(fleet, kind, 30, 20, 10)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        await _events(fleet, kind, 25, 15)  # the same burst, committed after the check

        await _evaluate(fleet)
        (alert,) = await _alerts(fleet)
        assert alert.details["event_count"] == 3
        assert alert.details["peak_count"] == 5
        assert alert.details["peak_at"]
    finally:
        await _drop_events(fleet)


async def test_a_bigger_burst_counted_on_the_open_alert_shows_its_peak(
    fleet,  # noqa: F811
    events_table,
):
    """Row 17: a second, bigger burst while the first alert is open (an older one,
    committed late) is counted on it as an occurrence; the alert showed the first
    burst's three."""
    kind = f"camera.motion.{uuid4().hex[:8]}"
    try:
        await _pattern(fleet, kind)
        await _events(fleet, kind, 40, 35, 30)
        assert (await _evaluate(fleet))["alerts_fired"] == 1
        await _events(fleet, kind, 300, 295, 290, 285, 280)  # older, committed now

        assert (await _evaluate(fleet))["alerts_fired"] == 1
        (alert,) = await _alerts(fleet)
        assert alert.occurrence_count == 2
        assert alert.details["event_count"] == 3
        assert alert.details["peak_count"] == 5
    finally:
        await _drop_events(fleet)


# ── B13: a baseline per device (owner decision 2026-12-19) ───────────────────


@pytest.mark.parametrize(("quiet_samples", "fired"), [(40, 1), (5, 0)])
async def test_a_quiet_devices_spike_is_judged_on_its_own_samples(
    fleet,  # noqa: F811
    quiet_samples,
    fired,
):
    """B13: every device of an anomaly rule shared one baseline, so a noisy device
    widened it and hid a quiet device's spike. A device with enough samples in the
    window is judged against its own; one with few, against all of them, as before."""
    await _points(
        fleet,
        *[("cool", 50.0 + (i % 2), 900 - i * 20) for i in range(quiet_samples)],
        *[("hot", 100.0 * (i % 2), 890 - i * 20) for i in range(40)],
        ("cool", 70.0, 25),
        ("cool", 70.0, 5),
    )
    await _anomaly_rule(fleet)

    assert (await _evaluate(fleet))["alerts_fired"] == fired
    if fired:
        (alert,) = await _alerts(fleet)
        assert "device baseline" in alert.message
