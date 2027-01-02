# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
# ruff: noqa: F811 - the fixtures imported from the tests beside this one
"""A pattern rule can only count events that are recorded (E548).

The event history keeps a device's status changes and the cameras' alerts; every other
event goes to the bus and is gone. A pattern rule on one of those was saved, looked active
and never fired. It is refused when it is saved, and one stored before is shown as paused,
with the reason.

Real PostgreSQL, the metrics database included.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from app.api.v1.endpoints import alert_rules as endpoint
from app.db.session import CelerySessionLocal
from app.models.alert_rules import AlertRule
from app.modules.cameras.event_types import PUSH_ALERT_TYPES
from app.schemas.alert_rules import AlertRuleCreate, AlertRuleUpdate
from tests.services.test_alert_rules_cadence_and_duration import (  # noqa: F401
    _alerts,
    _drop_events,
    _evaluate,
    _events,
    events_table,
    fleet,
)

CAN_COUNT = ["device.status.changed", *sorted(f"camera.alert.{k}" for k in PUSH_ALERT_TYPES)]


def _new(event_type: Any, **fields: Any) -> AlertRuleCreate:
    conditions = {"event_type": event_type, "min_count": 1}
    return AlertRuleCreate(name="p", rule_type="pattern", conditions=conditions, **fields)


async def _stored(fleet, event_type: str, **fields: Any) -> AlertRule:
    async with CelerySessionLocal() as db:
        rule = AlertRule(
            organization_id=fleet["org"],
            name=f"old-{uuid4().hex[:6]}",
            rule_type=fields.pop("rule_type", "pattern"),
            severity="warning",
            conditions={"event_type": event_type, "min_count": 1, "time_window_seconds": 300},
            created_at=datetime.now(UTC) - timedelta(days=1),
            **fields,
        )
        db.add(rule)
        await db.commit()
        await db.refresh(rule)
        return rule


async def _edit(fleet, rule: AlertRule, **fields: Any) -> Any:
    user = SimpleNamespace(id=None, organization_id=fleet["org"], is_site_limited=False)
    async with CelerySessionLocal() as db:
        return await endpoint.update_alert_rule(
            rule.id, AlertRuleUpdate(**fields), db=db, user=user
        )


@pytest.mark.parametrize("named", ["device.offline", "link.down", "camera.motion", "", None])
def test_a_rule_on_an_event_nobody_records_is_refused(named: Any) -> None:
    """E548: it was saved, and never fired. The answer lists what can be used."""
    with pytest.raises(ValidationError) as refused:
        _new(named)
    assert all(name in str(refused.value) for name in CAN_COUNT)


@pytest.mark.parametrize(
    "named", [*CAN_COUNT, "camera.alert.*", "camera.%", "device.*", "*", "device.*.changed"]
)
def test_a_rule_that_can_count_something_is_saved(named: str) -> None:
    assert _new(named).conditions["event_type"] == named


@pytest.mark.parametrize("named", ["camera.alert.line-cross", "device.status", "Device.*"])
def test_the_name_is_matched_as_the_worker_matches_it(named: str) -> None:
    """An underscore is itself, a name is matched whole and with its case."""
    with pytest.raises(ValidationError):
        _new(named)


async def test_an_edit_cannot_name_such_an_event_or_turn_the_rule_on(fleet) -> None:
    good = await _stored(fleet, "device.status.changed")
    with pytest.raises(HTTPException) as refused:
        await _edit(fleet, good, conditions={"event_type": "device.offline", "min_count": 1})
    assert refused.value.status_code == 422
    assert all(name in refused.value.detail for name in CAN_COUNT)

    off = await _stored(fleet, "device.offline", status="disabled")
    with pytest.raises(HTTPException) as refused:
        await _edit(fleet, off, status="active")
    assert refused.value.status_code == 422

    other = await _stored(fleet, "device.offline", rule_type="custom")
    with pytest.raises(HTTPException) as refused:
        await _edit(fleet, other, rule_type="pattern")
    assert refused.value.status_code == 422


async def test_a_stored_one_is_shown_as_paused_and_can_still_be_edited(fleet) -> None:
    """E548: the page showed it as active. It has a code of its own (E1531)."""
    rule = await _stored(fleet, "device.offline")

    shown = await _edit(fleet, rule, name="renamed")

    assert shown.name == "renamed"
    assert '"device.offline"' in shown.paused_reason and CAN_COUNT[0] in shown.paused_reason
    assert (shown.paused_reason_code, shown.paused_site_name) == ("event_never_recorded", None)

    mended = await _edit(
        fleet, rule, conditions={"event_type": "device.status.changed", "min_count": 1}
    )
    assert mended.paused_reason is None


async def test_the_worker_runs_the_rules_that_can_count(fleet, events_table) -> None:
    try:
        await _stored(fleet, "device.offline")
        runs = await _stored(fleet, "device.status.*")
        await _events(fleet, "device.status.changed", 5)

        result = await _evaluate(fleet)

        assert result["alerts_fired"] == 1
        assert [alert.rule_id for alert in await _alerts(fleet)] == [runs.id]
    finally:
        await _drop_events(fleet)


@pytest.mark.parametrize(
    "broken",
    [
        {"time_window_seconds": None},
        {"time_window_seconds": "soon"},
        {"time_window_seconds": 0.5},
        {"min_count": None},
        {"min_count": "many"},
    ],
)
async def test_one_whose_count_or_window_is_no_number_is_shown_as_paused(fleet, broken) -> None:
    """E1819: the worker left it out with a line in its log, and the page showed it as active."""
    user = SimpleNamespace(id=None, organization_id=fleet["org"], is_site_limited=False)
    rule = await _stored(fleet, "device.status.changed")
    good = dict(rule.conditions)
    async with CelerySessionLocal() as db:
        row = await db.get(AlertRule, rule.id)
        row.conditions = {**good, **broken}
        await db.commit()
        shown = await endpoint.get_alert_rule(rule.id, db=db, user=user)
        assert shown.paused_reason_code == "pattern_unreadable"
        assert "number of events or its time window" in shown.paused_reason
    fixed = await _edit(fleet, rule, conditions=good)
    assert fixed.paused_reason_code is None
