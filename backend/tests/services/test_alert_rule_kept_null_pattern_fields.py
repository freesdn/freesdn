# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An edit may keep a stored null pattern count or window; it may not make a new one.

Gate 05 (Medium): a pattern rule stored before the API checked its fields may
hold a null ``min_count`` or ``time_window_seconds`` (the worker leaves such a rule
uncounted). The editor sends the whole conditions object back, so changing its event
type answered 422 for the null it kept. The route now refuses a null only when the
stored rule does not hold that very null.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from app.db.session import CelerySessionLocal
from app.models.alert_rules import AlertRule
from app.schemas.alert_rules import (
    PATTERN_COUNT_INVALID,
    PATTERN_WINDOW_INVALID,
    AlertRuleCreate,
    AlertRuleUpdate,
)
from tests.services.test_threshold_rules_read_metrics import fleet  # noqa: F401


async def _stored_pattern(fleet: dict[str, Any], conditions: dict[str, Any]) -> AlertRule:  # noqa: F811
    async with CelerySessionLocal() as db:
        rule = AlertRule(
            organization_id=fleet["org"],
            name=f"g05-{uuid4().hex[:6]}",
            rule_type="pattern",
            severity="warning",
            conditions=conditions,
            created_at=datetime.now(UTC) - timedelta(days=1),
        )
        db.add(rule)
        await db.commit()
        await db.refresh(rule)
        return rule


async def _edit(rule: AlertRule, fleet: dict[str, Any], conditions: dict[str, Any]) -> Any:  # noqa: F811
    from app.api.v1.endpoints import alert_rules as ep

    user = SimpleNamespace(id=None, organization_id=fleet["org"], is_site_limited=False)
    async with CelerySessionLocal() as db:
        return await ep.update_alert_rule(
            rule.id, AlertRuleUpdate(conditions=conditions), db=db, user=user
        )


@pytest.mark.parametrize("key", ["min_count", "time_window_seconds"])
async def test_an_event_type_change_keeps_a_stored_null(fleet, key: str) -> None:  # noqa: F811
    stored = {"event_type": "camera.motion", "min_count": 3, "time_window_seconds": 60}
    stored[key] = None
    rule = await _stored_pattern(fleet, stored)

    await _edit(rule, fleet, {**stored, "event_type": "camera.alert.tamper"})

    async with CelerySessionLocal() as db:
        saved = (await db.get(AlertRule, rule.id)).conditions
    assert saved["event_type"] == "camera.alert.tamper"
    assert key in saved and saved[key] is None


@pytest.mark.parametrize(
    ("key", "problem"),
    [("min_count", PATTERN_COUNT_INVALID), ("time_window_seconds", PATTERN_WINDOW_INVALID)],
)
async def test_an_edit_cannot_make_a_new_null(fleet, key: str, problem: str) -> None:  # noqa: F811
    stored = {"event_type": "camera.motion", "min_count": 3, "time_window_seconds": 60}
    rule = await _stored_pattern(fleet, stored)

    with pytest.raises(HTTPException) as refused:
        await _edit(rule, fleet, {**stored, key: None})
    assert (refused.value.status_code, refused.value.detail) == (422, problem)

    async with CelerySessionLocal() as db:
        assert (await db.get(AlertRule, rule.id)).conditions == stored


@pytest.mark.parametrize("key", ["min_count", "time_window_seconds"])
async def test_a_key_the_rule_did_not_have_cannot_arrive_as_null(fleet, key: str) -> None:  # noqa: F811
    stored = {"event_type": "camera.motion"}
    rule = await _stored_pattern(fleet, stored)

    with pytest.raises(HTTPException) as refused:
        await _edit(rule, fleet, {**stored, key: None})
    assert refused.value.status_code == 422


@pytest.mark.parametrize("key", ["min_count", "time_window_seconds"])
def test_a_new_rule_still_cannot_hold_a_null(key: str) -> None:
    with pytest.raises(ValidationError, match=key):
        AlertRuleCreate(
            name="p",
            rule_type="pattern",
            severity="warning",
            conditions={"event_type": "camera.motion", key: None},
        )
