# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An inline automation run keeps the record of what it ran (G03-1).

A manual run, or an event without an id, writes its history row and the rule's count
in one commit; a failed commit lost the record of actions that had run, logged only.
The history alone is then written in a second commit, to
the rule only if it still exists; when both fail, the log names what ran.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.exc import OperationalError

import app.db.session as db_module
from app.models.automation import AutomationExecutionRecord, AutomationRuleRecord
from app.services.automation import ActionType, AutomationService
from tests.services.test_automation_durable_runs import _action, world  # noqa: F401


def _closing_sessions(monkeypatch, db_session, history_commits_failing: int) -> None:
    """The world's one session, rolled back when a block fails (as a real session is
    closed), and the next ``history_commits_failing`` commits holding a history row
    fail."""

    @asynccontextmanager
    async def _session():
        try:
            yield db_session
        except BaseException:
            await db_session.rollback()
            raise

    real_commit = db_session.commit
    left = {"n": history_commits_failing}

    async def _commit() -> None:
        if left["n"] and any(isinstance(o, AutomationExecutionRecord) for o in db_session.new):
            left["n"] -= 1
            raise OperationalError("COMMIT", {}, ConnectionResetError("database went away"))
        await real_commit()

    monkeypatch.setattr(db_module, "AsyncSessionLocal", _session)
    monkeypatch.setattr(db_session, "commit", _commit)


async def _history(db_session, org_id) -> list[AutomationExecutionRecord]:
    rows = await db_session.execute(
        select(AutomationExecutionRecord)
        .where(AutomationExecutionRecord.organization_id == org_id)
        .execution_options(populate_existing=True)
    )
    return list(rows.scalars().all())


async def test_a_failed_commit_keeps_the_history_alone(
    db_session,
    world,  # noqa: F811
    monkeypatch,
) -> None:
    record = await world.rule(_action(1))
    rule_id, org_id = record.id, world.org.id
    rule = AutomationService._rule_from_record(record)
    _closing_sessions(monkeypatch, db_session, history_commits_failing=1)

    execution = await world.runtime._execute_rule(rule, {})

    assert execution.success is True and world.effects == [1]
    (kept,) = await _history(db_session, org_id)
    assert (kept.id, kept.rule_id, kept.success) == (execution.id, rule_id, True)
    count = await db_session.scalar(
        select(AutomationRuleRecord.trigger_count).where(AutomationRuleRecord.id == rule_id)
    )
    assert count == 0  # the lesser record


async def test_a_rule_deleted_while_it_ran_keeps_the_history_by_name(
    db_session,
    world,  # noqa: F811
    monkeypatch,
) -> None:
    record = await world.rule(_action(1))
    rule_id, org_id, name = record.id, world.org.id, record.name
    rule = AutomationService._rule_from_record(record)
    _closing_sessions(monkeypatch, db_session, history_commits_failing=0)

    async def _deletes_its_rule(params: dict[str, Any]) -> dict[str, Any]:
        world.effects.append(params["n"])
        await db_session.execute(
            delete(AutomationRuleRecord).where(AutomationRuleRecord.id == rule_id)
        )
        await db_session.commit()
        return {"success": True}

    world.runtime.register_action_handler(ActionType.NOTIFY_IN_APP, _deletes_its_rule)

    execution = await world.runtime._execute_rule(rule, {})

    assert world.effects == [1]
    (kept,) = await _history(db_session, org_id)
    assert (kept.id, kept.rule_id, kept.rule_name) == (execution.id, None, name)


async def test_a_history_never_stored_is_named_in_the_log(
    db_session,
    world,  # noqa: F811
    monkeypatch,
    caplog,
) -> None:
    record = await world.rule(_action(1))
    org_id = world.org.id
    rule = AutomationService._rule_from_record(record)
    _closing_sessions(monkeypatch, db_session, history_commits_failing=3)

    with caplog.at_level(logging.ERROR):
        await world.runtime._execute_rule(rule, {})

    assert await _history(db_session, org_id) == []
    assert "actions [('notify.in_app', True)]" in caplog.text


async def test_a_rule_deleted_between_the_check_and_the_insert_keeps_it_by_name(
    db_session,
    world,  # noqa: F811
    monkeypatch,
) -> None:
    """The second write names the rule only if it still exists; a rule deleted between
    that check and the insert failed it too: the third keeps it by
    name."""
    record = await world.rule(_action(1))
    org_id, name = world.org.id, record.name
    rule = AutomationService._rule_from_record(record)
    _closing_sessions(monkeypatch, db_session, history_commits_failing=2)

    execution = await world.runtime._execute_rule(rule, {})

    (kept,) = await _history(db_session, org_id)
    assert (kept.id, kept.rule_id, kept.rule_name) == (execution.id, None, name)
