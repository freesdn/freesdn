# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The in-app automation action puts a row in the bell (lab, 2026-12-10).

It went through ``NotificationService.send``, which wants a configured provider per
channel; in-app has none, so every run failed with "No provider configured for
channel: in_app", including every rule the Automation page makes (its default
action, with no params). And a run whose failed action let the chain go on kept an
empty error, which is all the Automation page shows.

Real PostgreSQL for the bell rows.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.models.core import Organization, User
from app.models.notification import InAppNotification
from app.services.automation import (
    Action,
    ActionType,
    AutomationEngine,
    AutomationRule,
    RuleStatus,
    TriggerType,
)


@pytest.fixture
async def orgs(db_session, monkeypatch):
    a = Organization(name="automation a", slug=uuid4().hex)
    b = Organization(name="automation b", slug=uuid4().hex)
    db_session.add_all([a, b])
    await db_session.flush()
    users = {}
    for key, org in (("a", a), ("b", b)):
        users[key] = User(
            username=uuid4().hex,
            email=uuid4().hex + "@automation.example.test",
            hashed_password="synthetic",
            role="org_admin",
            organization_id=org.id,
            is_active=True,
        )
    db_session.add_all(list(users.values()))
    await db_session.flush()

    @asynccontextmanager
    async def _session():
        yield db_session

    monkeypatch.setattr("app.db.async_session_factory", _session)
    return {"a": a, "b": b, "user_a": users["a"], "user_b": users["b"]}


def _handler():
    return AutomationEngine()._action_handlers[ActionType.NOTIFY_IN_APP]


async def _bell(db, user_id):
    rows = await db.execute(select(InAppNotification).where(InAppNotification.user_id == user_id))
    return list(rows.scalars())


async def test_the_page_default_with_no_params_notifies_the_rules_author(db_session, orgs):
    result = await _handler()(
        {
            "title": "Rule fired",
            "__context__": {
                "organization_id": str(orgs["a"].id),
                "actor_id": str(orgs["user_a"].id),
                "rule_id": "r1",
            },
        }
    )
    assert result["success"] is True, result
    bell = await _bell(db_session, orgs["user_a"].id)
    assert [(n.title, n.organization_id) for n in bell] == [("Rule fired", orgs["a"].id)]


async def test_a_named_user_gets_it(db_session, orgs):
    result = await _handler()(
        {
            "user_id": str(orgs["user_a"].id),
            "body": "hello",
            "__context__": {"organization_id": str(orgs["a"].id)},
        }
    )
    assert result["success"] is True, result
    assert [n.body for n in await _bell(db_session, orgs["user_a"].id)] == ["hello"]


async def test_a_user_of_another_organization_is_refused(db_session, orgs):
    result = await _handler()(
        {
            "user_id": str(orgs["user_b"].id),
            "__context__": {"organization_id": str(orgs["a"].id)},
        }
    )
    assert result["success"] is False
    assert await _bell(db_session, orgs["user_b"].id) == []


@pytest.mark.parametrize(
    ("params", "error"),
    [
        ({"__context__": {"organization_id": str(uuid4())}}, "no user to notify"),
        ({"user_id": "not-a-uuid", "__context__": {"organization_id": str(uuid4())}}, "user id"),
        ({"user_id": str(uuid4())}, "no organization context"),
    ],
)
async def test_missing_or_bad_targets_fail_with_a_reason(orgs, params, error):
    result = await _handler()(params)
    assert result["success"] is False
    assert error in result["error"]


async def test_a_failed_run_says_why_when_the_chain_went_on(monkeypatch):
    engine = AutomationEngine()
    engine.register_action_handler(
        ActionType.NOTIFY_WEBHOOK, AsyncMock(return_value={"success": False, "error": "refused"})
    )
    engine.register_action_handler(
        ActionType.ALERT_CREATE, AsyncMock(return_value={"success": True})
    )
    session = MagicMock()
    session.__aenter__ = AsyncMock(return_value=session)
    session.__aexit__ = AsyncMock(return_value=False)
    session.commit = AsyncMock()
    session.execute = AsyncMock()
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", MagicMock(return_value=session))
    rule = AutomationRule(
        id=uuid4(),
        name="chain",
        description=None,
        organization_id=uuid4(),
        trigger_type=TriggerType.MANUAL,
        trigger_config={},
        conditions=None,
        status=RuleStatus.ACTIVE,
        actions=[
            Action(action_type=ActionType.NOTIFY_WEBHOOK, params={}, continue_on_error=True),
            Action(action_type=ActionType.ALERT_CREATE, params={}),
        ],
    )
    execution = await engine._execute_rule(rule, {})
    assert execution.success is False
    assert len(execution.actions_executed) == 2
    assert execution.error == "Action notify.webhook failed: refused"
    assert session.add.call_args.args[0].error == execution.error
