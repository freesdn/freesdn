"""A breach series that stopped reporting, and the record of them, without a database.

Row 51: an alert recovers only once a check reads each series that breached clear, so
one that stopped reporting (a device or an interface removed or renamed) held its alert
open for good, and the record grew with every series that ever breached. Now a series
the check does not read and that has not breached for a day no longer holds the alert
open, and an alert records at most BREACH_SERIES_KEPT series, the most recently
breached.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from fractions import Fraction
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

from sqlalchemy.dialects import postgresql

import app.services.alert_rules as alert_rules_module
from app.models.alert_rules import BREACH_AT_KEY, BREACH_SERIES_KEY
from app.services.alert_rules import AlertRuleService

# 1,000 before the constant existed too: a test of the cap fails on the old code by
# what it recorded, not at import.
BREACH_SERIES_KEPT = getattr(alert_rules_module, "BREACH_SERIES_KEPT", 1000)

_BY_SERIES = "series"
NOW = datetime.now(UTC)


def _rule() -> Any:
    return SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        rule_type="metric",
        scope="organization",
        scope_ids=[],
        conditions={"metric": "cpu", "operator": ">", "threshold": 90},
        check_interval_seconds=60,
    )


def _ago(hours: float) -> float:
    return (NOW - timedelta(hours=hours)).timestamp()


def _metric_service(
    monkeypatch,
    *,
    recorded: set[str],
    times: dict[str, float],
    last: datetime,
    read: list[tuple[str, float]],
) -> tuple[AlertRuleService, str]:
    """A metric check of one open alert (one device) recording ``recorded``, whose
    samples in the window are ``read`` (series, value)."""
    rule, site, device = _rule(), uuid4(), uuid4()
    service = AlertRuleService(MagicMock())
    fingerprint = service._generate_fingerprint(
        rule, {"site_id": site, "device_id": device, "metric": "cpu"}
    )

    async def _subjects(self, _rule, *_where, limit=None):
        return [(fingerprint, site, device)]

    async def _latest(self, *_args, **_kwargs):
        return [(name, value, site, device, NOW) for name, value in read]

    async def _series(self, _rule):
        return {fingerprint: set(recorded)}

    async def _records(self, _rule):
        return {fingerprint: (set(recorded), dict(times), last)}

    monkeypatch.setattr(AlertRuleService, "_open_subjects", _subjects)
    monkeypatch.setattr(AlertRuleService, "_latest_metric_series", _latest)
    # The reader the check uses before the change, and the one after it.
    monkeypatch.setattr(AlertRuleService, "_breach_series", _series, raising=False)
    monkeypatch.setattr(AlertRuleService, "_breach_records", _records, raising=False)
    service._rule = rule  # type: ignore[attr-defined]
    return service, fingerprint


async def _check(service: AlertRuleService) -> None:
    await service._see_clear_metrics(
        lambda: None,
        service._rule,  # type: ignore[attr-defined]
        "cpu",
        ">",
        90,
        None,
    )


async def test_a_series_not_read_and_not_breaching_for_a_day_no_longer_holds_the_alert(
    monkeypatch,
):
    """eth1 breached 25 h ago and stopped reporting; eth0 reads clear: the alert is seen
    clear. Before, it never was."""
    service, fingerprint = _metric_service(
        monkeypatch,
        recorded={"eth0", "eth1"},
        times={"eth0": _ago(1), "eth1": _ago(25)},
        last=NOW - timedelta(hours=1),
        read=[("eth0", 10.0)],
    )
    await _check(service)
    assert (_BY_SERIES, fingerprint) in service._clear_seen


async def test_a_series_that_breached_within_the_day_still_holds_the_alert(monkeypatch):
    service, fingerprint = _metric_service(
        monkeypatch,
        recorded={"eth0", "eth1"},
        times={"eth0": _ago(1), "eth1": _ago(2)},
        last=NOW - timedelta(hours=1),
        read=[("eth0", 10.0)],
    )
    await _check(service)
    assert (_BY_SERIES, fingerprint) not in service._clear_seen


async def test_an_alert_recorded_without_times_ages_from_its_last_occurrence(monkeypatch):
    """An alert fired before the metric path recorded breach times: its series are as
    old as its last occurrence, a day and more ago here."""
    service, fingerprint = _metric_service(
        monkeypatch,
        recorded={"eth0", "eth1"},
        times={},
        last=NOW - timedelta(hours=25),
        read=[("eth0", 10.0)],
    )
    await _check(service)
    assert (_BY_SERIES, fingerprint) in service._clear_seen


async def test_a_renamed_series_reading_clear_recovers_the_alert(monkeypatch):
    """The one series that breached is gone (renamed a day ago); the device reports
    clear under the new name."""
    service, fingerprint = _metric_service(
        monkeypatch,
        recorded={"eth1"},
        times={"eth1": _ago(25)},
        last=NOW - timedelta(hours=25),
        read=[("lan1", 10.0)],
    )
    await _check(service)
    assert (_BY_SERIES, fingerprint) in service._clear_seen


async def test_a_subject_with_nothing_read_is_never_seen_clear(monkeypatch):
    service, fingerprint = _metric_service(
        monkeypatch,
        recorded={"eth1"},
        times={"eth1": _ago(48)},
        last=NOW - timedelta(hours=48),
        read=[],
    )
    await _check(service)
    assert (_BY_SERIES, fingerprint) not in service._clear_seen


async def test_the_metric_path_records_when_each_series_breached(monkeypatch):
    """The anomaly path recorded each series' breach time; the metric path did not, so
    a metric alert's series had no age to judge."""
    db = MagicMock()
    db.execute = AsyncMock(return_value=[])  # no device of these was deleted (E1432)
    service = AlertRuleService(db)
    rule, site, device = _rule(), uuid4(), uuid4()

    async def _no_fire(self, _rule, _context):
        return None

    monkeypatch.setattr(AlertRuleService, "_fire_alert", _no_fire)
    sampled = NOW - timedelta(minutes=2)
    await service._fire_for_series(rule, "cpu", ">", 90, [("eth0", 95.0, site, device, sampled)])
    fingerprint = service._generate_fingerprint(
        rule, {"site_id": site, "device_id": device, "metric": "cpu"}
    )
    assert service._breach_at.get(fingerprint) == {"eth0": sampled.timestamp()}


class _Session:
    def __init__(self) -> None:
        self.statements: list[Any] = []

    async def execute(self, stmt):
        self.statements.append(stmt)
        return MagicMock()


def _written(session: _Session) -> list[dict[str, Any]]:
    """The breach records the updates wrote (their JSON parameters)."""
    found = []
    for stmt in session.statements:
        params = stmt.compile(dialect=postgresql.dialect()).params
        found.extend(
            value
            for value in params.values()
            if isinstance(value, dict) and BREACH_SERIES_KEY in value
        )
    return found


def _recording_service(
    monkeypatch, recorded: set[str], times: dict[str, float], last: datetime
) -> tuple[AlertRuleService, _Session, str]:
    session = _Session()
    service = AlertRuleService(session)  # type: ignore[arg-type]
    fingerprint = "f" * 32

    async def _series(self, _rule):
        return {fingerprint: set(recorded)}

    async def _times(self, _rule):
        return {fingerprint: dict(times)}

    async def _records(self, _rule):
        return {fingerprint: (set(recorded), dict(times), last)}

    monkeypatch.setattr(AlertRuleService, "_breach_series", _series, raising=False)
    monkeypatch.setattr(AlertRuleService, "_breach_times", _times, raising=False)
    monkeypatch.setattr(AlertRuleService, "_breach_records", _records, raising=False)
    return service, session, fingerprint


async def test_a_series_not_breaching_for_a_day_leaves_the_record(monkeypatch):
    service, session, fingerprint = _recording_service(
        monkeypatch,
        {"eth0", "eth1"},
        {"eth0": _ago(1), "eth1": _ago(25)},
        NOW - timedelta(hours=1),
    )
    await service._record_breaches(
        uuid4(), {fingerprint: {"eth2"}}, {fingerprint: {"eth2": _ago(0)}}
    )
    (record,) = _written(session)
    assert record[BREACH_SERIES_KEY] == ["eth0", "eth2"]
    assert set(record[BREACH_AT_KEY]) == {"eth0", "eth2"}


async def test_the_record_keeps_the_most_recently_breached_series(monkeypatch):
    many = {f"port{n:04d}" for n in range(BREACH_SERIES_KEPT + 500)}
    times = {name: _ago(1 + n / 10_000) for n, name in enumerate(sorted(many))}
    service, session, fingerprint = _recording_service(
        monkeypatch, many, times, NOW - timedelta(hours=1)
    )
    await service._record_breaches(uuid4(), {fingerprint: {"new"}}, {fingerprint: {"new": _ago(0)}})
    (record,) = _written(session)
    kept = record[BREACH_SERIES_KEY]
    assert len(kept) == BREACH_SERIES_KEPT
    assert "new" in kept
    # The newest breached: the lowest numbers here (each later one is older).
    assert "port0000" in kept and f"port{BREACH_SERIES_KEPT + 499:04d}" not in kept


async def test_a_record_of_series_all_stale_is_kept_whole(monkeypatch):
    """The subject is then gone or still breaching: its alert keeps what it recorded
    (an empty record would leave it to be resolved by hand)."""
    service, session, fingerprint = _recording_service(
        monkeypatch, {"eth1"}, {"eth1": _ago(30)}, NOW - timedelta(hours=30)
    )
    await service._record_breaches(uuid4(), {fingerprint: set()}, {})
    (record,) = _written(session)
    assert record[BREACH_SERIES_KEY] == ["eth1"]


class _Normal:
    def judge(self, _series, _recent, _threshold):
        return SimpleNamespace(anomalous=False)


async def test_an_anomaly_series_gone_for_a_day_no_longer_holds_the_alert():
    service = AlertRuleService(MagicMock())
    site = uuid4()
    alerts = [
        (
            "a" * 32,
            ["dev1", "dev2"],
            NOW - timedelta(hours=2),
            site,
            {"dev1": _ago(2), "dev2": _ago(25)},
            None,
        )
    ]
    newest_of = {"dev1": (Fraction(1), site, NOW)}
    await service._see_clear_anomalies(_rule(), alerts, newest_of, _Normal(), 3.0)
    assert (_BY_SERIES, "a" * 32) in service._clear_seen


async def test_an_anomaly_alert_whose_series_are_all_gone_recovers_on_its_sites_samples():
    service = AlertRuleService(MagicMock())
    site = uuid4()
    alerts = [("b" * 32, ["dev2"], NOW - timedelta(hours=25), site, {"dev2": _ago(25)}, None)]
    newest_of = {"dev9": (Fraction(1), site, NOW)}
    await service._see_clear_anomalies(_rule(), alerts, newest_of, _Normal(), 3.0)
    assert (_BY_SERIES, "b" * 32) in service._clear_seen


async def test_an_anomaly_series_unread_within_the_day_still_holds_the_alert():
    service = AlertRuleService(MagicMock())
    site = uuid4()
    alerts = [("c" * 32, ["dev1", "dev2"], NOW - timedelta(hours=2), site, {"dev2": _ago(3)}, None)]
    newest_of = {"dev1": (Fraction(1), site, NOW)}
    await service._see_clear_anomalies(_rule(), alerts, newest_of, _Normal(), 3.0)
    assert (_BY_SERIES, "c" * 32) not in service._clear_seen
