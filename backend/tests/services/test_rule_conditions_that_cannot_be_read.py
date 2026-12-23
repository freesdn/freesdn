# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Stored conditions nobody can read match no event (E481): automation rules and incident
correlation. Real PostgreSQL; the engine's sessions are the test's.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.api.v1.endpoints.automation import (
    AutomationRuleCreate,
    AutomationRuleUpdate,
    get_automation_rule,
    update_automation_rule,
)
from app.core.dependencies import CurrentUser
from app.models.automation import AutomationRuleRecord
from app.models.core import User
from app.services.automation import AutomationService, ConditionGroup
from app.services.correlation import EventCorrelationService
from tests.services.test_automation_durable_runs import _action, world

__all__ = ["world"]

DEVICE = {"field": "device", "operator": "eq", "value": "sw1"}
#: What a form without any condition sends: no conditions, as before 27.01.
NONE = {"logic": "and", "conditions": []}
UNREADABLE = [
    {"all": [DEVICE]},
    {"logic": "and", "conditions": [{"field": "device", "value": "sw1"}]},
    {"logic": "nor", "conditions": [DEVICE]},
    {"logic": "and", "conditions": [DEVICE, {"logic": "or", "conditions": []}]},
]


async def _rule(db, world, conditions) -> AutomationRuleRecord:
    record = await world.rule(_action(1))
    record.conditions = conditions
    await db.commit()
    return record


@pytest.mark.parametrize("conditions", UNREADABLE)
async def test_such_a_stored_rule_runs_on_no_event(db_session, world, conditions) -> None:
    await _rule(db_session, world, conditions)
    await world.deliver()
    await world.drain()
    assert world.effects == []


@pytest.mark.parametrize("conditions", [None, {}, NONE, {"logic": "and", "conditions": [DEVICE]}])
async def test_a_rule_with_none_or_with_a_match_still_runs(db_session, world, conditions) -> None:
    await _rule(db_session, world, conditions)
    await world.deliver()
    await world.drain()
    assert world.effects == [1]


async def _admin(db, world) -> CurrentUser:
    user = User(
        email=f"{uuid4().hex[:8]}@example.com",
        username=uuid4().hex,
        organization_id=world.org.id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    db.add(user)
    await db.commit()
    return CurrentUser(user=user, permissions=["*"])


@pytest.mark.parametrize(
    ("sent", "stored", "runs"),
    [
        ({"conditions": None}, None, True),
        ({"conditions": NONE}, None, True),
        ({"conditions": {"logic": "and", "conditions": [DEVICE]}}, [DEVICE], True),
        ({"name": "another name"}, UNREADABLE[0], False),
    ],
)
async def test_what_a_save_does_to_such_a_rule(db_session, world, sent, stored, runs) -> None:
    """New conditions or none resume it at once. A save that does not touch them, as the
    page's was, leaves it stopped, and its reply goes on saying why."""
    record = await _rule(db_session, world, UNREADABLE[0])
    shown = await update_automation_rule(
        record.id, AutomationRuleUpdate(**sent), db_session, await _admin(db_session, world)
    )
    assert shown.paused_reason_code == (None if runs else "conditions_unreadable")
    assert (shown.paused_reason is None) is runs
    await db_session.refresh(record)
    kept = record.conditions
    assert (kept["conditions"] if isinstance(stored, list) else kept) == stored
    await world.deliver()
    await world.drain()
    assert world.effects == ([1] if runs else [])


async def test_the_page_says_why_and_the_rule_can_be_disabled(db_session, world) -> None:
    record = await _rule(db_session, world, UNREADABLE[0])
    admin = await _admin(db_session, world)
    shown = await get_automation_rule(record.id, session=db_session, current_user=admin)
    assert shown.paused_reason_code == "conditions_unreadable"
    assert '"conditions": [{"field"' in (shown.paused_reason or "")
    assert shown.conditions == UNREADABLE[0]

    service = AutomationService(db=db_session, engine=world.runtime)
    assert await service.disable_rule(record.id, organization_id=world.org.id)
    await db_session.refresh(record)
    assert (record.status, record.conditions) == ("disabled", UNREADABLE[0])


@pytest.mark.parametrize("conditions", UNREADABLE)
def test_such_conditions_are_refused_when_saved(conditions) -> None:
    create = {
        "name": "r",
        "trigger_type": "event",
        "trigger_config": {"event_pattern": "device.up"},
        "actions": [_action(1)],
        "conditions": conditions,
    }
    with pytest.raises(ValidationError):
        AutomationRuleCreate(**create)
    with pytest.raises(ValidationError):
        AutomationRuleUpdate(conditions=conditions)


def test_an_empty_list_of_conditions_is_saved_as_none() -> None:
    rule = AutomationRuleCreate(
        name="r",
        trigger_type="event",
        trigger_config={"event_pattern": "device.up"},
        actions=[_action(1)],
        conditions=NONE,
    )
    assert rule.conditions is None


@pytest.mark.parametrize("payload", [None, {}, {"severity": "info"}])
def test_an_event_that_does_not_say_it_is_not_correlated(payload) -> None:
    """The same silent match: an event with no payload matched every condition."""
    now = datetime.now(UTC)
    event = SimpleNamespace(event_type="device.down", category=None, payload=payload, timestamp=now)
    engine = EventCorrelationService.__new__(EventCorrelationService)

    def matched(pattern, conditions):
        return engine._match_windows([event], [pattern], conditions, timedelta(minutes=5), now)

    assert matched({"event_type": "device.*", "conditions": {"severity": "critical"}}, None) == []
    assert matched({"event_type": "*"}, {"severity": "critical"}) == []
    assert matched({"event_type": "*"}, {}) == [event]


@pytest.mark.parametrize("operator", ["exists", "not_exists"])
@pytest.mark.parametrize("given", [{}, {"value": None}])
def test_exists_needs_no_value(operator, given) -> None:
    """E520: these two compare with nothing, and a rule without a value was refused."""
    condition = {"field": "device", "operator": operator, **given}
    rule = AutomationRuleCreate(
        name="r",
        trigger_type="event",
        trigger_config={"event_pattern": "device.up"},
        conditions={"logic": "and", "conditions": [condition]},
        actions=[_action(1)],
    )
    stored = rule.conditions.model_dump()
    group = ConditionGroup.from_dict(stored)
    assert group.evaluate({"device": "sw1"}) is (operator == "exists")
    assert group.evaluate({}) is (operator == "not_exists")


def test_another_operator_still_needs_a_value() -> None:
    with pytest.raises(ValidationError) as refused:
        AutomationRuleUpdate(
            conditions={"logic": "and", "conditions": [{"field": "device", "operator": "eq"}]}
        )
    assert "value" in {error["loc"][-1] for error in refused.value.errors()}
