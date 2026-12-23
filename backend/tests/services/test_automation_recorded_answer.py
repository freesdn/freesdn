# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A run stopped after the device answered reads that answer from its record (G03-7).

Once a camera answered an automation action, the shared write helpers still released
the device's hold and turn, wrote the audit record or the ledger's result, refreshed
and published: a stop there left the run's lease to lapse, and recovery closed the
action as unknown (G03-4). The run driver now marks each
action with its run and place, the helpers record the mark (the staging ledger row's
note, the audit record's tag), and recovery reads the device's answer from them before
it calls an action unknown. The audit record is written before the hold and the turn
are let go.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

from sqlalchemy import select

from app.adapters.base import AdapterResult
from app.models.security_audit import AuditLogRecord
from app.models.staging import AdapterPendingChange
from app.services import device_writes
from app.services.automation import ActionType, AutomationService
from app.services.device_writes import automation_action, automation_ledger_note
from tests.services.test_automation_camera_writes_staged import (  # noqa: F401
    _action as _camera_action,
)
from tests.services.test_automation_camera_writes_staged import (  # noqa: F401
    mode,
    rule,
)
from tests.services.test_automation_durable_runs import (  # noqa: F401
    _action,
    _history,
    _runs,
    _stopped_run,
    world,
)


async def _stopped_in_first_action(db_session, world):  # noqa: F811
    record = await world.rule(_action(1), _action(2))
    return await _stopped_run(
        db_session,
        world,
        record,
        next_action=0,
        results=[],
        action_started_at=datetime.now(UTC) - timedelta(minutes=2),
    )


async def _made_for(run, call) -> None:
    marking = automation_action.set((run.id, 0))
    try:
        await call
    finally:
        automation_action.reset(marking)


async def _recover(world) -> None:  # noqa: F811
    await world.runtime.recover_runs()
    await world.drain()


async def test_each_action_runs_marked_with_its_run_and_place(db_session, world) -> None:  # noqa: F811
    seen: list = []

    async def _effect(params):
        seen.append(automation_action.get())
        return {"success": True}

    world.runtime.register_action_handler(ActionType.NOTIFY_IN_APP, _effect)
    await world.rule(_action(1), _action(2))

    await world.deliver()
    await world.drain()

    (run,) = await _runs(db_session)
    assert seen == [(run.id, 0), (run.id, 1)]
    assert automation_action.get() is None


async def test_a_camera_write_the_camera_took_is_read_from_the_ledger(
    db_session,
    world,  # noqa: F811
    rule,  # noqa: F811
    mode,  # noqa: F811
) -> None:
    run = await _stopped_in_first_action(db_session, world)
    await _made_for(
        run,
        rule.engine._execute_action(
            _camera_action(rule, ActionType.CAMERA_MOTION_DETECTION, enabled=False),
            rule.context,
        ),
    )

    await _recover(world)

    assert world.effects == []
    history = await _history(db_session, run.id)
    answered = history.actions_executed[-1]
    assert answered["success"] is True
    assert answered["output"] == {"recorded_in": "staging ledger"}
    assert history.error.startswith(
        "The run stopped during action 1, after the device answered (read from its "
        "staging ledger record)"
    )


async def test_a_camera_write_the_camera_refused_is_read_with_its_reason(
    db_session,
    world,  # noqa: F811
    rule,  # noqa: F811
    mode,  # noqa: F811
) -> None:
    rule.adapter.set_motion_detection.return_value = SimpleNamespace(
        success=False, error="motion grid rejected", data={}
    )
    run = await _stopped_in_first_action(db_session, world)
    await _made_for(
        run,
        rule.engine._execute_action(
            _camera_action(rule, ActionType.CAMERA_MOTION_DETECTION, enabled=False),
            rule.context,
        ),
    )

    await _recover(world)

    answered = (await _history(db_session, run.id)).actions_executed[-1]
    assert answered["success"] is False
    assert answered["error"]
    assert not answered["error"].startswith("outcome unknown")
    assert answered["output"] == {"recorded_in": "staging ledger"}


async def test_a_camera_reboot_the_camera_took_is_read_from_the_audit(
    db_session,
    world,  # noqa: F811
    rule,  # noqa: F811
    mode,  # noqa: F811
) -> None:
    run = await _stopped_in_first_action(db_session, world)
    await _made_for(
        run,
        rule.engine._execute_action(
            _camera_action(rule, ActionType.CAMERA_REBOOT),
            rule.context,
        ),
    )

    await _recover(world)

    answered = (await _history(db_session, run.id)).actions_executed[-1]
    assert answered["success"] is True
    assert answered["output"] == {"recorded_in": "audit"}


async def test_a_reboot_whose_answer_was_lost_is_on_record_and_stays_unknown(
    db_session,
    world,  # noqa: F811
    rule,  # noqa: F811
    mode,  # noqa: F811
) -> None:
    """E397: a restart that may have been made left no trace. It is no answer of the device
    either: a stopped run does not read it as one."""
    rule.adapter.reboot_device.return_value = AdapterResult.fail(
        "no answer", error_code="OUTCOME_UNKNOWN"
    )
    run = await _stopped_in_first_action(db_session, world)
    await _made_for(
        run,
        rule.engine._execute_action(
            _camera_action(rule, ActionType.CAMERA_REBOOT),
            rule.context,
        ),
    )

    await _recover(world)

    [record] = (
        await db_session.execute(
            select(AuditLogRecord).where(AuditLogRecord.action == "device_action:reboot_device")
        )
    ).scalars()
    assert record.new_state["result"]["error_code"] == "OUTCOME_UNKNOWN"
    answered = (await _history(db_session, run.id)).actions_executed[-1]
    assert answered["error"].startswith("outcome unknown")


async def test_a_write_still_applying_stays_unknown(db_session, world) -> None:  # noqa: F811
    run = await _stopped_in_first_action(db_session, world)
    db_session.add(
        AdapterPendingChange(
            organization_id=world.org.id,
            feature="direct.camera.motion_detection.automation",
            operation="update",
            payload={},
            status="applying",
            notes=automation_ledger_note(run.id, 0),
        )
    )
    await db_session.commit()

    await _recover(world)

    history = await _history(db_session, run.id)
    assert history.actions_executed[-1]["error"].startswith("outcome unknown")
    assert history.error.startswith("The run stopped during action 1; its outcome is unknown")


async def test_another_runs_record_is_not_read(db_session, world) -> None:  # noqa: F811
    run = await _stopped_in_first_action(db_session, world)
    db_session.add(
        AdapterPendingChange(
            organization_id=world.org.id,
            feature="direct.camera.motion_detection.automation",
            operation="update",
            payload={},
            status="applied",
            notes=automation_ledger_note(uuid4(), 0),
        )
    )
    await db_session.commit()

    await _recover(world)

    history = await _history(db_session, run.id)
    assert history.actions_executed[-1]["error"].startswith("outcome unknown")


async def test_the_audit_record_is_written_before_the_turn_is_let_go(monkeypatch) -> None:
    order: list[str] = []

    class _Turn:
        async def release(self) -> None:
            order.append("turn released")

    monkeypatch.setattr("app.core.device_slot.acquire_write_turn", AsyncMock(return_value=_Turn()))
    monkeypatch.setattr("app.core.controller_reach.hold_for_write", AsyncMock(return_value=None))
    monkeypatch.setattr("app.core.runtime_flags.refresh_adapter_read_only", AsyncMock())

    async def _record(_db, **record) -> None:
        order.append("recorded")

    monkeypatch.setattr(device_writes, "_record_action", _record)

    result = await device_writes.audited_device_action(
        None,
        action="reboot_device",
        target_type="camera",
        target_id=uuid4(),
        target_name="door",
        organization_id=None,
        actor_id=None,
        perform=AsyncMock(return_value={"success": True}),
        slot_key="camera:door",
    )

    assert result == {"success": True}
    assert order == ["recorded", "turn released"]


def _applied(world, run):  # noqa: F811
    return AdapterPendingChange(
        organization_id=world.org.id,
        feature="direct.camera.motion_detection.automation",
        operation="update",
        payload={},
        status="applied",
        notes=automation_ledger_note(run.id, 0),
    )


async def test_an_answer_that_cannot_be_read_now_is_read_by_a_later_pass(
    db_session,
    world,  # noqa: F811
    monkeypatch,
) -> None:
    run = await _stopped_in_first_action(db_session, world)
    db_session.add(_applied(world, run))
    await db_session.commit()

    def _down(*_args):
        raise ConnectionError("the database did not answer")

    monkeypatch.setattr(device_writes, "automation_ledger_note", _down)
    await _recover(world)
    assert await _history(db_session, run.id) is None
    (row,) = await _runs(db_session)
    assert row.status == "running"
    # Put off, so the next passes take the other runs first.
    assert row.resume_at > datetime.now(UTC)

    # The world's own patches stay: only this one is put back.
    monkeypatch.setattr(device_writes, "automation_ledger_note", automation_ledger_note)
    await _due_now(db_session, row)
    await _recover(world)
    answered = (await _history(db_session, run.id)).actions_executed[-1]
    assert answered["success"] is True
    assert answered["output"] == {"recorded_in": "staging ledger"}


async def _due_now(db_session, row) -> None:
    """The minute it was put off has passed."""
    row.resume_at = datetime.now(UTC) - timedelta(seconds=1)
    await db_session.commit()


async def test_an_answered_last_action_ends_the_run_as_done(db_session, world) -> None:  # noqa: F811
    record = await world.rule(_action(1))
    run = await _stopped_run(
        db_session,
        world,
        record,
        next_action=0,
        results=[],
        action_started_at=datetime.now(UTC) - timedelta(minutes=2),
    )
    db_session.add(_applied(world, run))
    await db_session.commit()

    await _recover(world)

    history = await _history(db_session, run.id)
    assert history.success is True
    assert not history.error


async def test_a_rule_run_inline_inside_an_action_carries_no_mark(
    db_session,
    world,  # noqa: F811
) -> None:
    seen: list = []

    async def _effect(params):
        seen.append(automation_action.get())
        return {"success": True}

    world.runtime.register_action_handler(ActionType.NOTIFY_IN_APP, _effect)
    record = await world.rule(_action(1))
    outer = (uuid4(), 3)
    marking = automation_action.set(outer)
    try:
        await world.runtime._execute_rule(AutomationService._rule_from_record(record), {})
        assert automation_action.get() == outer
    finally:
        automation_action.reset(marking)

    assert seen == [None]


async def test_a_definition_that_cannot_be_read_now_is_read_later(
    db_session,
    world,  # noqa: F811
    monkeypatch,
) -> None:
    """Read without its definition, a done last action was recorded as stopped
: the run waits for a pass that can read it."""
    record = await world.rule(_action(1))
    run = await _stopped_run(
        db_session,
        world,
        record,
        next_action=0,
        results=[],
        action_started_at=datetime.now(UTC) - timedelta(minutes=2),
    )
    db_session.add(_applied(world, run))
    await db_session.commit()
    read_rules = world.runtime._read_rules

    async def _unanswered(**_kw):
        return None

    monkeypatch.setattr(world.runtime, "_read_rules", _unanswered)
    await _recover(world)
    assert await _history(db_session, run.id) is None
    (row,) = await _runs(db_session)
    assert row.status == "running"

    monkeypatch.setattr(world.runtime, "_read_rules", read_rules)
    await _due_now(db_session, row)
    await _recover(world)

    history = await _history(db_session, run.id)
    assert history.success is True
    assert not history.error
