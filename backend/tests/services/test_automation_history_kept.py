# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A deleted automation rule's execution history is kept, with its name (G03-2).

The history's key to its rule cascaded: deleting a rule deleted the record of what it
had run, although the model keeps the organization apart so the history outlives the
rule. The key is set null instead, and each row carries the
rule's name; the executions list answers a null ``rule_id`` and that name.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sqlalchemy import delete, select

from app.api.v1.endpoints.automation import _exec_to_dict
from app.models.automation import (
    AutomationExecutionRecord,
    AutomationRuleRecord,
    AutomationRunRecord,
)
from app.services.automation import AutomationService
from tests.services.test_automation_durable_runs import _action, world  # noqa: F401


async def _history(db_session, org_id) -> list[AutomationExecutionRecord]:
    return list(
        (
            await db_session.execute(
                select(AutomationExecutionRecord)
                .where(AutomationExecutionRecord.organization_id == org_id)
                .execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
    )


async def test_a_deleted_rule_keeps_its_history_and_name(db_session, world) -> None:  # noqa: F811
    record = await world.rule(_action(1))
    rule_id, org_id, name = record.id, world.org.id, record.name
    await world.deliver("event-kept")
    await world.drain()
    assert world.effects == [1]
    (ran,) = await _history(db_session, org_id)
    assert (ran.rule_id, ran.rule_name) == (rule_id, name)

    service = AutomationService(db=db_session, engine=world.runtime)
    assert await service.delete_rule(rule_id, organization_id=org_id) is True
    await db_session.commit()

    (kept,) = await _history(db_session, org_id)
    assert (kept.id, kept.rule_id, kept.rule_name) == (ran.id, None, name)
    shown = _exec_to_dict(kept)
    assert (shown["rule_id"], shown["rule_name"]) == (None, name)


async def test_a_run_whose_rule_another_release_deleted_still_writes_its_history(
    db_session,
    world,  # noqa: F811
) -> None:
    """A previous release's worker deletes a rule whatever its runs (this release refuses
    while one is unfinished). The history of a run closed before that, still
    ``recording``, named the deleted rule: its key refused it on every recovery pass and
    the run stayed ``recording`` for good (gate 03, SORT row 140). It is
    written with no rule, and the run moves on."""
    record = await world.rule(_action(1))
    rule_id, org_id = record.id, world.org.id
    digest = world.runtime._digest(AutomationService._rule_from_record(record))
    finished = datetime.now(UTC)
    run = AutomationRunRecord(
        rule_id=rule_id,
        organization_id=org_id,
        event_id=uuid4().hex,
        status="recording",
        definition_digest=digest,
        triggered_at=finished - timedelta(seconds=5),
        trigger_data={"device": "sw1"},
        results=[],
        counted=True,
        finished_at=finished,
    )
    db_session.add(run)
    await db_session.commit()
    run_id = run.id
    # As the previous release deletes a rule: the row alone, nothing asked of its runs.
    await db_session.execute(delete(AutomationRuleRecord).where(AutomationRuleRecord.id == rule_id))
    await db_session.commit()

    written = await world.runtime._record_run(run_id)
    await db_session.rollback()

    assert written is True
    status = await db_session.scalar(
        select(AutomationRunRecord.status)
        .where(AutomationRunRecord.id == run_id)
        .execution_options(populate_existing=True)
    )
    assert status == "finished"
    (kept,) = await _history(db_session, org_id)
    assert (kept.id, kept.rule_id, kept.success) == (run_id, None, True)
