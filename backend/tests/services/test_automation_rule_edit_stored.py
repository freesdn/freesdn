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
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import delete, select

from app.api.v1.endpoints import automation as routes
from app.core.dependencies import CurrentUser
from app.db.session import CelerySessionLocal
from app.models.automation import AutomationRuleRecord
from app.models.core import Organization, User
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


# ── a trigger edited in part (E973) ─────────────────────────────────────────


@pytest_asyncio.fixture
async def edited(monkeypatch):
    """A stored rule of the given trigger, and its edit as the page sends it."""
    monkeypatch.setattr(routes.automation_engine, "register_rule", AsyncMock())
    org_id, rule_id = uuid4(), uuid4()
    async with CelerySessionLocal() as db:
        db.add(Organization(id=org_id, name="Rule edits", slug=org_id.hex, is_active=True))
        await db.commit()

    async def store(trigger_type: str, trigger_config: dict[str, Any]) -> None:
        async with CelerySessionLocal() as db:
            db.add(
                AutomationRuleRecord(
                    id=rule_id,
                    organization_id=org_id,
                    name="edit",
                    trigger_type=trigger_type,
                    trigger_config=trigger_config,
                    actions=[_action("x")],
                    status="active",
                    priority=0,
                    cooldown_seconds=0,
                    max_triggers_per_hour=100,
                )
            )
            await db.commit()

    async def edit(**change: Any) -> Any:
        row = User(id=uuid4(), organization_id=org_id, role="org_admin", email="a@example.com")
        user = CurrentUser(user=row, permissions=["*"])
        async with CelerySessionLocal() as db:
            answer = await routes.update_automation_rule(
                rule_id, routes.AutomationRuleUpdate(**change), session=db, current_user=user
            )
            await db.commit()
            return answer

    async def stored() -> AutomationRuleRecord:
        async with CelerySessionLocal() as db:
            return await db.get(AutomationRuleRecord, rule_id)

    try:
        yield SimpleNamespace(id=rule_id, org=org_id, store=store, edit=edit, stored=stored)
    finally:
        async with CelerySessionLocal() as db:
            await db.execute(delete(AutomationRuleRecord).where(AutomationRuleRecord.id == rule_id))
            await db.execute(delete(Organization).where(Organization.id == org_id))
            await db.commit()


@pytest.mark.parametrize(
    ("trigger", "change"),
    [
        (("event", {"event_pattern": "device.up"}), {"trigger_config": {}}),
        (("event", {"event_pattern": "device.up"}), {"trigger_config": {"event_pattern": " "}}),
        (("manual", {}), {"trigger_type": "event"}),
    ],
    ids=["settings only", "blank pattern", "type only"],
)
async def test_an_edit_that_leaves_an_event_rule_without_an_event_is_refused(
    edited, trigger, change
) -> None:
    """E973: each half was checked alone. The edit answered 200, and the rule was shown as
    active and never ran again."""
    await edited.store(*trigger)

    with pytest.raises(HTTPException) as refused:
        await edited.edit(name="new", **change)

    assert refused.value.status_code == 422
    assert "event_pattern" in refused.value.detail
    row = await edited.stored()
    assert (row.name, row.trigger_type, row.trigger_config) == ("edit", *trigger)


async def test_half_a_trigger_that_fits_the_stored_half_is_saved(edited) -> None:
    await edited.store("manual", {"event_pattern": "device.up"})
    await edited.edit(trigger_type="event")
    await edited.edit(trigger_config={"event_pattern": "device.*"})

    row = await edited.stored()
    assert (row.trigger_type, row.trigger_config) == ("event", {"event_pattern": "device.*"})


async def test_a_rule_stored_without_an_event_can_be_changed_and_removed(edited) -> None:
    """E973: one saved broken before is not stuck: renamed, switched off, given an event,
    deleted."""
    await edited.store("event", {})
    await edited.edit(name="renamed")
    await edited.edit(trigger_config={}, cooldown_seconds=5)  # the trigger as it was
    async with CelerySessionLocal() as db:
        service = AutomationService(db=db, engine=AsyncMock())
        assert await service.disable_rule(edited.id, organization_id=edited.org)
        await db.commit()
    row = await edited.stored()
    assert (row.name, row.cooldown_seconds, row.status) == ("renamed", 5, "disabled")

    await edited.edit(trigger_config={"event_pattern": "device.up"})
    assert (await edited.stored()).trigger_config == {"event_pattern": "device.up"}
    async with CelerySessionLocal() as db:
        service = AutomationService(db=db, engine=AsyncMock())
        assert await service.delete_rule(edited.id, organization_id=edited.org)
        await db.commit()
    assert await edited.stored() is None
