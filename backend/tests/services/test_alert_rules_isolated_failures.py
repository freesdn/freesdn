"""One rule's failure stays its own, and two evaluations make one alert (baseline
review B31, B32).

B32: a rule's turn in an evaluation pass (its read under the lock, its author's reach)
was taken outside the check's savepoint, so a database error there ended the pass,
every minute, before the rules after it; and the auto-resolve pass ran every rule's
read and update in one transaction, so one rule's error undid every rule's
resolutions. A failed rule is now passed over (counted as failed in the pass's log)
and the others go on.

B31: two evaluations at once (the minute schedule and a user's run) could both find no
open alert and fire one each, and two occurrences could lose one's count. Each rule is
checked under its own advisory lock, and an occurrence is counted in the database.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import text

import app.tasks.alert_rules as alert_tasks
from app.db.session import CelerySessionLocal
from app.models.alert_rules import AlertRule, AlertStatus
from app.services.alert_rules import AlertRuleService
from tests.services.test_alert_auto_resolve import (  # noqa: F401
    _alert,
    _status,
    announced,
    org,
)
from tests.services.test_alert_auto_resolve import _rule as _resolving_rule
from tests.services.test_alert_rules_cadence_and_duration import (
    _alerts,
    _evaluate,
    _rule,
    _slowed,
)
from tests.services.test_threshold_rules_read_metrics import _points, fleet  # noqa: F401

SEEN = {"metric": "device.cpu_usage", "message": "cpu hot"}


# -- without a database: the pass's control flow ------------------------------------


class _Nested:
    async def __aenter__(self) -> _Nested:
        return self

    async def __aexit__(self, *exc: Any) -> bool:
        return False


class _Rows:
    def __init__(self, items: list[Any]) -> None:
        self.items = items

    def scalars(self) -> _Rows:
        return self

    def all(self) -> list[Any]:
        return self.items

    def scalar_one_or_none(self) -> Any:
        return self.items[0] if self.items else None


class _Db:
    """Answers each statement in turn; savepoints that let an error through."""

    def __init__(self, answers: list[_Rows]) -> None:
        self.answers = list(answers)
        self.savepoints = 0

    def begin_nested(self) -> _Nested:
        self.savepoints += 1
        return _Nested()

    async def execute(self, *_args: Any, **_kwargs: Any) -> _Rows:
        return self.answers.pop(0)


@pytest.mark.parametrize("where", ["_take_rule", "_paused_reason"])
async def test_a_rule_whose_turn_fails_is_passed_over_and_the_pass_goes_on(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, where: str
) -> None:
    rules = [SimpleNamespace(id=uuid4(), scope="organization", scope_ids=None) for _ in range(3)]
    broken = rules[1]
    checked: list[Any] = []
    turns: list[Any] = []

    async def _take(self: Any, rule: Any, **_kw: Any) -> bool:
        if where == "_take_rule" and rule is broken:
            raise RuntimeError("its read under the lock failed")
        return True

    async def _paused(self: Any, rule: Any, _authors: Any) -> None:
        if where == "_paused_reason" and rule is broken:
            raise RuntimeError("its author's reach could not be read")
        return None

    async def _evaluate_rule(self: Any, rule: Any) -> list[Any]:
        checked.append(rule.id)
        return [object()]

    async def _nothing(self: Any, *_args: Any) -> None:
        return None

    async def _turn(self: Any, rule_id: Any) -> None:
        turns.append(rule_id)

    monkeypatch.setattr(AlertRuleService, "_take_rule", _take)
    monkeypatch.setattr(AlertRuleService, "_paused_reason", _paused)
    monkeypatch.setattr(AlertRuleService, "_mark_checking", _nothing)
    monkeypatch.setattr(AlertRuleService, "evaluate_rule", _evaluate_rule)
    monkeypatch.setattr(AlertRuleService, "_commit_turn", _turn)
    monkeypatch.setattr(AlertRuleService, "deliver_fired", _nothing)
    caplog.set_level(logging.INFO, logger="freesdn.enterprise.alert_rules")

    result = await AlertRuleService(_Db([_Rows(rules)])).evaluate_all_rules(uuid4())  # type: ignore[arg-type]

    assert result == {"rules_evaluated": 2, "alerts_fired": 2}
    assert checked == [rules[0].id, rules[2].id]
    assert turns == [rule.id for rule in rules]  # each turn ended, the broken one too
    assert "2 rules evaluated, 1 failed, 2 alerts fired" in caplog.text


async def test_a_rule_whose_auto_resolve_fails_leaves_the_others_resolved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rules = [
        SimpleNamespace(
            id=uuid4(),
            auto_resolve=True,
            check_interval_seconds=300,
            auto_resolve_after_seconds=3600,
            is_system=False,
            rule_type="custom",
            notify_on_resolve=False,
            notification_channels={},
        )
        for _ in range(3)
    ]
    resolved = [uuid4(), uuid4()]

    def _ended(alert_id: Any) -> Any:  # as the resolving statement returns it
        return SimpleNamespace(
            id=alert_id, fingerprint="one", fired_at=datetime.now(UTC), suppressed=False
        )

    db = _Db(
        [
            _Rows(rules),
            _Rows([rules[0]]),
            _Rows([_ended(resolved[0])]),
            _Rows([rules[1]]),
            _Rows([rules[2]]),
            _Rows([_ended(resolved[1])]),
        ]
    )

    async def _locks(self: Any, _rule_id: Any) -> bool:
        return True

    async def _paused(self: Any, rule: Any, _authors: Any) -> None:
        if rule is rules[1]:
            raise RuntimeError("its author's reach could not be read")
        return None

    monkeypatch.setattr(AlertRuleService, "_try_rule_locks", _locks)
    monkeypatch.setattr(AlertRuleService, "_paused_reason", _paused)
    service = AlertRuleService(db)  # type: ignore[arg-type]

    assert await service.auto_resolve_alerts(uuid4()) == 2
    assert service._resolutions == resolved
    assert db.answers == []


# -- with the database -------------------------------------------------------------


@pytest.mark.parametrize("where", ["_take_rule", "_paused_reason"])
async def test_a_database_error_in_one_rules_turn_leaves_the_rest_of_the_pass_checked(  # noqa: F811
    fleet,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    where: str,
) -> None:
    await _points(fleet, ("hot", 95.0, 10))
    now = datetime.now(UTC)
    first = await _rule(fleet, created_at=now - timedelta(hours=1))
    broken = await _rule(fleet, created_at=now - timedelta(hours=2))
    last = await _rule(fleet, created_at=now - timedelta(hours=3))
    real = getattr(AlertRuleService, where)

    async def _fails_for_one(self: Any, rule: Any, *args: Any, **kwargs: Any) -> Any:
        answer = await real(self, rule, *args, **kwargs)
        if rule.id == broken.id:
            await self.db.execute(text("SELECT 1 / 0"))  # aborts the transaction
        return answer

    monkeypatch.setattr(AlertRuleService, where, _fails_for_one)
    result = await _evaluate(fleet)

    assert result == {"rules_evaluated": 2, "alerts_fired": 2}
    assert {alert.rule_id for alert in await _alerts(fleet)} == {first.id, last.id}

    # Its turn left nothing held: the next pass checks it.
    monkeypatch.setattr(AlertRuleService, where, real)
    again = await _evaluate(fleet)
    assert again["rules_evaluated"] == 3
    assert {alert.rule_id for alert in await _alerts(fleet)} == {first.id, broken.id, last.id}


async def test_a_database_error_in_one_rules_auto_resolve_keeps_the_others_resolutions(  # noqa: F811
    org,  # noqa: F811
    announced,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rules = [
        await _resolving_rule(org, check_interval_seconds=180, notify_on_resolve=False)
        for _ in range(3)
    ]
    alerts = [await _alert(org, rule, quiet_for=960) for rule in rules]
    broken = rules[1]
    real = AlertRuleService._paused_reason

    async def _fails_for_one(self: Any, rule: Any, authors: Any) -> Any:
        if rule.id == broken.id:
            await self.db.execute(text("SELECT 1 / 0"))  # aborts the transaction
        return await real(self, rule, authors)

    monkeypatch.setattr(AlertRuleService, "_paused_reason", _fails_for_one)

    assert await alert_tasks._auto_resolve_for_org(str(org)) == {"resolved": 2}
    assert [await _status(alert) for alert in alerts] == [
        AlertStatus.RESOLVED,
        AlertStatus.FIRING,
        AlertStatus.RESOLVED,
    ]
    assert sorted(event["alert_id"] for event in announced.events) == sorted(
        [str(alerts[0].id), str(alerts[2].id)]
    )


async def test_two_passes_at_once_fire_one_threshold_alert_and_announce_it_once(  # noqa: F811
    fleet,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A user's run during the scheduled pass: the rule is checked once, one alert
    fires, and it is announced once."""
    await _points(fleet, ("hot", 95.0, 10))
    await _rule(fleet)
    await _slowed(monkeypatch, 0.5)
    announced_ids: list[Any] = []
    deliver = AlertRuleService.deliver_fired

    async def _counted(self: Any) -> None:
        announced_ids.extend(self._fired)
        await deliver(self)

    monkeypatch.setattr(AlertRuleService, "deliver_fired", _counted)

    first, second = await asyncio.gather(_evaluate(fleet), _evaluate(fleet))

    assert first["alerts_fired"] + second["alerts_fired"] == 1
    (alert,) = await _alerts(fleet)
    assert alert.occurrence_count == 1
    assert announced_ids == [alert.id]


async def test_two_occurrences_at_once_are_both_counted(fleet) -> None:  # noqa: F811
    """Two sessions see the open alert again at once (outside any pass's lock): the
    second waits for the first's row, and both occurrences are counted."""
    rule = await _rule(fleet)
    async with CelerySessionLocal() as db:
        stored = await db.get(AlertRule, rule.id)
        assert stored is not None
        assert await AlertRuleService(db)._fire_alert(stored, SEEN) is not None
        await db.commit()

    async def _occurrence(gate: asyncio.Event | None) -> None:
        async with CelerySessionLocal() as db:
            stored = await db.get(AlertRule, rule.id)
            assert stored is not None
            await AlertRuleService(db)._fire_alert(stored, SEEN)
            if gate is not None:
                await gate.wait()
            await db.commit()

    gate = asyncio.Event()
    first = asyncio.ensure_future(_occurrence(gate))
    await asyncio.sleep(0.5)
    second = asyncio.ensure_future(_occurrence(None))
    await asyncio.sleep(0.5)
    assert not second.done(), "the second occurrence waits for the first's row"
    gate.set()
    await asyncio.wait_for(asyncio.gather(first, second), 15)

    (alert,) = await _alerts(fleet)
    assert alert.occurrence_count == 3
