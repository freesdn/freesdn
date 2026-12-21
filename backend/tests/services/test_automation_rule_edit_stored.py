# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An automation rule edit is stored even when Python reads the values as equal (G03-5).

The ORM compares a JSON column by Python equality, so an action parameter 1 changed to
true, or 0 to false, was never written: the PATCH answered with the new value and this
worker's rules ran it, while the database (and every other worker after a reload) kept
the old one. Read back from a session of its own.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy import delete, select

from app.db.session import CelerySessionLocal
from app.models.automation import AutomationRuleRecord
from app.models.core import Organization
from app.services.automation import AutomationService


def _action(value: Any) -> dict[str, Any]:
    return {
        "action_type": "notify.in_app",
        "params": {"flag": value},
        "delay_seconds": 0,
        "continue_on_error": False,
    }


@pytest.mark.parametrize(
    ("field", "before", "after"),
    [
        ("actions", [_action(1)], [_action(True)]),
        ("actions", [_action(0)], [_action(False)]),
        (
            "trigger_config",
            {"event_pattern": "device.up", "n": 1},
            {"event_pattern": "device.up", "n": True},
        ),
        (
            "trigger_config",
            {"event_pattern": "device.up", "n": 2},
            {"event_pattern": "device.up", "n": 2.0},
        ),
    ],
    ids=["action 1 to true", "action 0 to false", "trigger 1 to true", "trigger 2 to 2.0"],
)
async def test_an_edit_python_reads_as_equal_is_stored(field, before, after) -> None:
    org_id, rule_id = uuid4(), uuid4()
    async with CelerySessionLocal() as db:
        db.add(Organization(id=org_id, name="Rule edits", slug=org_id.hex, is_active=True))
        await db.flush()
        values: dict[str, Any] = {
            "trigger_config": {"event_pattern": "device.up"},
            "actions": [_action("x")],
        }
        values[field] = before
        db.add(
            AutomationRuleRecord(
                id=rule_id,
                organization_id=org_id,
                name="edit",
                trigger_type="event",
                status="active",
                priority=0,
                cooldown_seconds=0,
                max_triggers_per_hour=100,
                **values,
            )
        )
        await db.commit()
    try:
        async with CelerySessionLocal() as db:
            service = AutomationService(db=db, engine=AsyncMock())
            replacement = await service.update_rule(
                rule_id, organization_id=org_id, **{field: after}
            )
            await db.commit()
        assert replacement is not None

        async with CelerySessionLocal() as db:
            stored = (
                await db.execute(
                    select(getattr(AutomationRuleRecord, field)).where(
                        AutomationRuleRecord.id == rule_id
                    )
                )
            ).scalar_one()
        # JSONB keeps its own key order; true, 1 and 2.0 stay apart as text.
        assert json.dumps(stored, sort_keys=True) == json.dumps(after, sort_keys=True)
    finally:
        async with CelerySessionLocal() as db:
            await db.execute(delete(AutomationRuleRecord).where(AutomationRuleRecord.id == rule_id))
            await db.execute(delete(Organization).where(Organization.id == org_id))
            await db.commit()
