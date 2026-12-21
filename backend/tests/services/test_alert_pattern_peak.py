"""The peak of a reported burst that grew, without a database (row 17).

A pattern alert told the count of the check that fired it; a burst that grew at later
checks (events of it committed later, or a bigger burst counted on the open alert) left
it showing that first count. Each reporting check's alert and told count are kept beside
the runs, and a run held back as one already reported that reached more raises the
alert's ``peak_count``. Its told ``event_count`` never changes.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

from sqlalchemy.dialects import postgresql

from app.models.alert_rules import INTERNAL_ALERT_KEYS
from app.services.alert_rules import AlertRuleService

NOW = datetime.now(UTC)
KEY = "_pattern_run_alerts"


def _at(seconds_ago: float) -> datetime:
    return NOW - timedelta(seconds=seconds_ago)


def test_a_held_run_past_the_count_told_raises_its_alerts_peak():
    alert_id = str(uuid4())
    reported = [(_at(40), _at(40), _at(0))]
    held = [(_at(50), _at(40), 5)]
    peaks = AlertRuleService._grown_peaks(held, reported, 60, {_at(0).isoformat(): (alert_id, 3)})
    assert peaks == {alert_id: 5}


def test_a_held_run_of_the_count_told_raises_nothing():
    reported = [(_at(40), _at(40), _at(0))]
    held = [(_at(50), _at(40), 3)]
    peaks = AlertRuleService._grown_peaks(
        held, reported, 60, {_at(0).isoformat(): (str(uuid4()), 3)}
    )
    assert peaks == {}


def test_a_run_whose_check_left_no_alert_raises_nothing():
    """A cooldown, or a record written before the alerts were kept."""
    reported = [(_at(40), _at(40), _at(0))]
    held = [(_at(50), _at(40), 9)]
    assert AlertRuleService._grown_peaks(held, reported, 60, {}) == {}


def test_the_alerts_of_the_runs_are_read_and_anything_else_is_ignored():
    good = str(uuid4())
    alert = SimpleNamespace(
        extra_metadata={
            KEY: {
                "2026-12-19T09:00:00+00:00": [good, 3],
                "2026-12-19T09:01:00+00:00": ["not an id", 3],
                "2026-12-19T09:02:00+00:00": [good, True],
                "2026-12-19T09:03:00+00:00": [good],
            }
        }
    )
    assert AlertRuleService._run_alerts(alert) == {"2026-12-19T09:00:00+00:00": (good, 3)}
    assert AlertRuleService._run_alerts(None) == {}
    assert AlertRuleService._run_alerts(SimpleNamespace(extra_metadata={KEY: [1]})) == {}


def test_the_alerts_of_the_runs_are_internal():
    """Bookkeeping, as the breach series are: the API reply does not show it."""
    assert KEY in INTERNAL_ALERT_KEYS


class _Session:
    def __init__(self) -> None:
        self.statements: list[Any] = []

    async def execute(self, stmt):
        self.statements.append(stmt)


async def test_the_peak_is_written_beside_the_count_told_on_an_open_alert_only():
    session = _Session()
    service = AlertRuleService(session)  # type: ignore[arg-type]
    await service._raise_peak(str(uuid4()), 7, NOW)
    (stmt,) = session.statements
    compiled = stmt.compile(dialect=postgresql.dialect())
    written = [value for value in compiled.params.values() if isinstance(value, dict)]
    assert written == [{"peak_count": 7, "peak_at": NOW.isoformat()}]
    assert "alerts.status IN" in str(compiled)
    # Only where the alert shows less: its peak, else the count it told.
    keys_read = {value for value in compiled.params.values() if isinstance(value, str)}
    assert {"peak_count", "event_count"} <= keys_read
