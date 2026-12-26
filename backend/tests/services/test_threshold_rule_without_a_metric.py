# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A threshold rule that names no metric watched everything, an anomaly rule nothing.

The events are searched for a threshold rule's metric, and an empty name is found in all of
them: any event with a value past the limit raised an alert. An anomaly rule without one was
passed over at every check, shown as active, and never said so. Such a rule is refused at
the save, and one stored before is left alone and says why.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import update

from app.api.v1.endpoints import alert_rules as ep
from app.db.session import CelerySessionLocal, get_logdb_celery_factory
from app.models.alert_rules import AlertRule, AlertStatus
from app.models.events import EventRecord
from app.schemas.alert_rules import AlertRuleCreate, AlertRuleUpdate
from app.services.alert_rules import AlertRuleService
from tests.services.test_alert_auto_resolve import _alert, _status
from tests.services.test_alert_rule_author_paused import _paused
from tests.services.test_alert_rules_cadence_and_duration import (  # noqa: F401
    CPU,
    _alerts,
    _drop_events,
    _evaluate,
    _rule,
    events_table,
    fleet,
)

NAMELESS = [
    {},
    {"operator": ">", "value": 90},
    {"metric": "", "operator": ">", "value": 90},
    {"metric": " ", "operator": ">", "value": 90},
    {"metric": "%", "operator": ">", "value": 90},
    {"metric": "_", "operator": ">", "value": 90},
    {"metric": None, "operator": ">", "value": 90},
    {"metric": 5, "operator": ">", "value": 90},
]
REFUSED = (
    "A threshold or anomaly rule needs the metric it watches (conditions.metric), "
    "for example device.cpu_usage"
)
TEXT = (
    "its conditions cannot be read, so it raises no alert: a threshold or anomaly rule needs "
    "a metric. Enter one and save the rule"
)
of_a_metric = pytest.mark.parametrize("kind", ["threshold", "anomaly"])


@of_a_metric
@pytest.mark.parametrize("conditions", NAMELESS)
def test_a_new_rule_names_its_metric(kind, conditions) -> None:
    with pytest.raises(ValidationError, match="needs the metric it watches"):
        AlertRuleCreate(name="r", rule_type=kind, conditions=conditions)
    # The other kinds name something else, or nothing.
    AlertRuleCreate(
        name="r", rule_type="pattern", conditions={"event_type": "device.status.changed"}
    )
    assert AlertRuleCreate(name="r", rule_type=kind, conditions=CPU).conditions == CPU


@of_a_metric
@pytest.mark.parametrize("conditions", NAMELESS)
async def test_a_stored_one_raises_no_alert_and_says_why(
    fleet,  # noqa: F811
    events_table,  # noqa: F811
    kind,
    conditions,
) -> None:
    async with get_logdb_celery_factory()() as logdb:
        logdb.add(
            EventRecord(
                event_type="ups.battery",
                organization_id=fleet["org"],
                site_id=fleet["site"],
                timestamp=datetime.now(UTC) - timedelta(seconds=20),
                payload={"value": 95},
            )
        )
        await logdb.commit()
    try:
        rule = await _rule(fleet, rule_type=kind, conditions=conditions)
        result = await _evaluate(fleet)
        assert await _alerts(fleet) == []
        assert (result["rules_evaluated"], result["alerts_fired"]) == (0, 0)
        assert await _paused(rule) == ("conditions_unreadable", None, TEXT)  # E1531
    finally:
        await _drop_events(fleet)


async def test_a_comparison_that_is_none_has_its_code(fleet) -> None:  # noqa: F811
    """E1531: the text alone went out, which no page can translate."""
    rule = await _rule(fleet, conditions={"metric": "cpu", "operator": "~", "value": 90})
    code, site, text = await _paused(rule)
    assert (code, site) == ("comparison_unreadable", None)
    assert "its comparison cannot be read" in text


async def test_its_open_alert_is_not_resolved_by_itself(fleet, events_table) -> None:  # noqa: F811
    rule = await _rule(fleet, conditions={"operator": ">", "value": 90}, auto_resolve=True)
    alert = await _alert(fleet["org"], rule, quiet_for=960)
    async with CelerySessionLocal() as db:
        assert await AlertRuleService(db).auto_resolve_alerts(fleet["org"]) == 0
        await db.commit()
    assert await _status(alert) == AlertStatus.FIRING
    # By hand it is, as any other.
    user = SimpleNamespace(id=None, organization_id=fleet["org"], is_site_limited=False)
    async with CelerySessionLocal() as db:
        await ep.resolve_alert(alert.id, None, db=db, user=user)
    assert await _status(alert) == AlertStatus.RESOLVED


@of_a_metric
async def test_an_edit_has_to_name_one_and_a_rename_does_not(fleet, kind) -> None:  # noqa: F811
    rule = await _rule(fleet, rule_type=kind, conditions={"operator": ">", "value": 90})
    user = SimpleNamespace(id=None, organization_id=fleet["org"], is_site_limited=False)

    async def save(**fields):
        async with CelerySessionLocal() as db:
            return await ep.update_alert_rule(rule.id, AlertRuleUpdate(**fields), db=db, user=user)

    assert (await save(name="renamed")).paused_reason == TEXT
    await save(status="disabled")
    for fields in (
        {"conditions": {"metric": " ", "operator": ">", "value": 80}},
        {"rule_type": kind},
        {"status": "active"},  # a click on the switch
    ):
        with pytest.raises(HTTPException) as refused:
            await save(**fields)
        assert (refused.value.status_code, refused.value.detail) == (422, REFUSED)

    saved = await save(conditions=CPU, status="active")
    assert (saved.name, saved.paused_reason, saved.conditions) == ("renamed", None, CPU)
    assert (await _evaluate(fleet))["rules_evaluated"] == 1

    # A rule of another kind made into one of these as well.
    async with CelerySessionLocal() as db:
        await db.execute(
            update(AlertRule)
            .where(AlertRule.id == rule.id)
            .values(rule_type="pattern", conditions={"event_type": "device.offline"})
        )
        await db.commit()
    with pytest.raises(HTTPException) as refused:
        await save(rule_type=kind)
    assert refused.value.detail == REFUSED


UNREADABLE = [
    {"operator": "=", "value": 90},
    {"operator": "", "value": 90},
    {"operator": None, "value": 90},
    {"operator": ["<"], "value": 90},
    {"operator": ">", "value": "high"},
    {"operator": ">", "value": None},
    {"operator": "!=", "value": "nan"},
]


@pytest.mark.parametrize("written", UNREADABLE)
async def test_a_comparison_nobody_can_make_is_refused(fleet, written) -> None:  # noqa: F811
    """Such a rule was saved, looked active and never fired."""
    conditions = {"metric": CPU["metric"], **written}
    with pytest.raises(ValidationError, match="compares the reading with a number"):
        AlertRuleCreate(name="r", rule_type="threshold", conditions=conditions)

    # One stored before says so, can be renamed, and needs a comparison to be turned on.
    rule = await _rule(fleet, conditions=conditions)
    user = SimpleNamespace(id=None, organization_id=fleet["org"], is_site_limited=False)

    async def save(**fields):
        async with CelerySessionLocal() as db:
            return await ep.update_alert_rule(rule.id, AlertRuleUpdate(**fields), db=db, user=user)

    assert "comparison cannot be read" in (await save(name="renamed")).paused_reason
    assert (await _evaluate(fleet))["rules_evaluated"] == 0
    await save(status="disabled")
    for fields in ({"conditions": conditions}, {"status": "active"}):
        with pytest.raises(HTTPException) as refused:
            await save(**fields)
        assert refused.value.status_code == 422
    assert (await save(conditions=CPU, status="active")).paused_reason is None


@pytest.mark.parametrize("operator", [">", ">=", "<", "<=", "==", "!="])
def test_every_comparison_the_worker_knows_is_taken(operator) -> None:
    for value in (90, 0.5, "90", -3, 10**400):
        conditions = {"metric": CPU["metric"], "operator": operator, "value": str(value)}
        AlertRuleCreate(name="r", rule_type="threshold", conditions=conditions)
    # Left out, they are "above" and zero.
    AlertRuleCreate(name="r", rule_type="threshold", conditions={"metric": CPU["metric"]})
