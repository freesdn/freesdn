# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An event's rules run as durable runs, outside the event bus's time limit.

The bus cancels a handler after 10 seconds, and the rules ran inside it: a delay
before an action (capped at 300 s) or a slow action cut the chain short with
nothing recorded, and a restart lost a run in progress (release gate 03). Each rule
an event selects is now a run in ``core.automation_runs``: the handler records it
and returns, a driver runs its actions and records each, a delay is a recorded
``resume_at``, and a run stopped during an action is closed as unknown instead of
repeated. The history row is written when the run finishes, under the run's id.

Real PostgreSQL; the engine's sessions are the test's. Drivers run one after the
other (``_spawn`` queues them), so the test session is never used concurrently.
"""

from __future__ import annotations

import asyncio
import json
import math
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import func, select, update

import app.db.session as db_module
from app.models.automation import (
    AutomationExecutionRecord,
    AutomationRuleRecord,
    AutomationRunRecord,
    AutomationRunResultRecord,
)
from app.models.core import Organization
from app.services.automation import ActionType, AutomationService, automation_engine


def _action(n: int, *, delay: int = 0, keep_going: bool = False) -> dict[str, Any]:
    return {
        "action_type": "notify.in_app",
        "params": {"n": n},
        "delay_seconds": delay,
        "continue_on_error": keep_going,
    }


@pytest_asyncio.fixture
async def world(db_session, monkeypatch):
    org = Organization(name="runs", slug=uuid4().hex, is_active=True)
    db_session.add(org)
    await db_session.flush()

    @asynccontextmanager
    async def _same():
        yield db_session

    monkeypatch.setattr(db_module, "AsyncSessionLocal", _same)
    monkeypatch.setattr(db_module, "run_session_factory", _same)
    monkeypatch.setattr(db_module, "result_session_factory", _same)
    runtime = type(automation_engine)()
    runtime._check_throttle = AsyncMock(return_value=True)  # type: ignore[method-assign]
    effects: list[int] = []

    async def _effect(params: dict[str, Any]) -> dict[str, Any]:
        effects.append(params["n"])
        return {"success": True}

    runtime.register_action_handler(ActionType.NOTIFY_IN_APP, _effect)
    queued: list[Any] = []
    runtime._spawn = queued.append  # type: ignore[method-assign]
    later: list[int] = []

    async def _later(_run_id: Any, seconds: int) -> None:
        later.append(seconds)

    runtime._wake_later = _later  # type: ignore[method-assign]
    # Valkey as the previous release's workers claim an event in it (SET NX).
    claims: dict[str, str] = {}

    class _Valkey:
        async def set(self, key: str, value: str, *, nx: bool = False, ex: int = 0) -> Any:
            if nx and key in claims:
                return None
            claims[key] = value
            return True

    runtime._get_redis = _Valkey  # type: ignore[method-assign]

    async def drain() -> None:
        while queued:
            await queued.pop(0)

    async def rule(*actions: dict[str, Any]) -> AutomationRuleRecord:
        record = AutomationRuleRecord(
            organization_id=org.id,
            name=f"rule-{uuid4().hex[:6]}",
            trigger_type="event",
            trigger_config={"event_pattern": "device.up"},
            actions=list(actions),
            status="active",
            priority=0,
            cooldown_seconds=0,
            max_triggers_per_hour=100,
        )
        db_session.add(record)
        await db_session.commit()
        return record

    async def deliver(event_id: str = "event-1") -> list[Any]:
        return await runtime.process_event(
            "device.up", {"device": "sw1"}, event_id=event_id, event_org_id=str(org.id)
        )

    return type(
        "World",
        (),
        {
            "org": org,
            "runtime": runtime,
            "effects": effects,
            "later": later,
            "claims": claims,
            "drain": staticmethod(drain),
            "rule": staticmethod(rule),
            "deliver": staticmethod(deliver),
        },
    )


async def _runs(db_session) -> list[AutomationRunRecord]:
    return list(
        (
            await db_session.execute(
                select(AutomationRunRecord)
                .order_by(AutomationRunRecord.created_at, AutomationRunRecord.rule_id)
                .execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
    )


async def _history(db_session, run_id) -> AutomationExecutionRecord | None:
    return (
        await db_session.execute(
            select(AutomationExecutionRecord)
            .where(AutomationExecutionRecord.id == run_id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()


async def test_the_handler_records_the_runs_and_returns(db_session, world) -> None:
    """Nothing runs inside the bus's handler; each matching rule gets one run, and a
    second delivery of the same event starts nothing."""
    await world.rule(_action(1))
    await world.rule(_action(2))

    assert await world.deliver() == []
    assert await world.deliver() == []
    assert world.effects == []

    await world.drain()

    assert sorted(world.effects) == [1, 2]
    runs = await _runs(db_session)
    assert [r.status for r in runs] == ["finished", "finished"]
    for run in runs:
        history = await _history(db_session, run.id)
        assert history is not None and history.success is True
        assert [a["action_type"] for a in history.actions_executed] == ["notify.in_app"]


async def test_a_delay_longer_than_the_bus_limit_is_served(db_session, world) -> None:
    """A 600 s delay is a recorded resume time, not a sleep inside the handler."""
    await world.rule(_action(1, delay=600))
    await world.deliver()
    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, world.effects, world.later) == ("waiting", [], [600])
    assert run.resume_at > datetime.now(UTC) + timedelta(seconds=590)

    # The delay passes (a restart meanwhile changes nothing: the time is recorded).
    await db_session.execute(
        update(AutomationRunRecord)
        .where(AutomationRunRecord.id == run.id)
        .values(resume_at=datetime.now(UTC) - timedelta(seconds=1))
    )
    await db_session.commit()
    await world.runtime.recover_runs()
    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, world.effects) == ("finished", [1])
    assert (await _history(db_session, run.id)).success is True


async def _stopped_run(db_session, world, record, **values: Any) -> AutomationRunRecord:
    rule = AutomationService._rule_from_record(record)
    run = AutomationRunRecord(
        rule_id=record.id,
        organization_id=world.org.id,
        event_id=uuid4().hex,
        status="running",
        definition_digest=world.runtime._digest(rule),
        triggered_at=datetime.now(UTC) - timedelta(minutes=5),
        trigger_data={"device": "sw1"},
        lease_token=uuid4(),
        # The database's now() stands still from the start of the test's transaction: a
        # lease one second back was still held when the setup before it took longer.
        lease_until=datetime.now(UTC) - timedelta(minutes=1),
        **values,
    )
    db_session.add(run)
    await db_session.commit()
    return run


async def test_a_restart_between_actions_resumes_without_repeating(db_session, world) -> None:
    record = await world.rule(_action(1), _action(2))
    first = {
        "action_type": "notify.in_app",
        "success": True,
        "error": None,
        "execution_time_ms": 1.0,
        "output": {"success": True},
    }
    run = await _stopped_run(db_session, world, record, next_action=1, results=[first])

    await world.runtime.recover_runs()
    await world.drain()

    assert world.effects == [2]
    history = await _history(db_session, run.id)
    assert history.success is True
    assert len(history.actions_executed) == 2


async def test_a_run_stopped_during_an_action_is_not_repeated(db_session, world) -> None:
    """Its outcome is unknown: the history says so, and the action never runs again."""
    record = await world.rule(_action(1), _action(2))
    run = await _stopped_run(
        db_session,
        world,
        record,
        next_action=0,
        results=[],
        action_started_at=datetime.now(UTC) - timedelta(minutes=2),
    )

    await world.runtime.recover_runs()
    await world.drain()
    await world.runtime.recover_runs()
    await world.drain()

    assert world.effects == []
    history = await _history(db_session, run.id)
    assert history.success is False
    assert history.error.startswith("The run stopped during action 1; its outcome is unknown")
    assert history.actions_executed[-1]["error"].startswith("outcome unknown")
    (run,) = await _runs(db_session)
    assert run.status == "finished"


async def test_a_live_run_is_left_to_its_driver(db_session, world) -> None:
    record = await world.rule(_action(1))
    run = await _stopped_run(db_session, world, record, next_action=0, results=[])
    await db_session.execute(
        update(AutomationRunRecord)
        .where(AutomationRunRecord.id == run.id)
        .values(lease_until=datetime.now(UTC) + timedelta(seconds=60))
    )
    await db_session.commit()

    await world.runtime.recover_runs()
    await world.drain()

    assert world.effects == []
    (run,) = await _runs(db_session)
    assert run.status == "running"


async def test_a_rule_changed_before_its_run_starts_stops_the_run(db_session, world) -> None:
    record = await world.rule(_action(1))
    await world.deliver()
    record.actions = [_action(9)]
    await db_session.commit()

    await world.drain()

    assert world.effects == []
    (run,) = await _runs(db_session)
    history = await _history(db_session, run.id)
    assert history.success is False
    assert history.error == "Automation definition changed or unavailable; the run stopped"
    await db_session.refresh(record)
    assert record.trigger_count == 0  # it never got past its admission


async def test_a_throttled_run_runs_nothing_and_records_no_history(db_session, world) -> None:
    await world.rule(_action(1))
    world.runtime._check_throttle = AsyncMock(return_value=False)
    await world.deliver()
    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, world.effects) == ("finished", [])
    assert await _history(db_session, run.id) is None


async def test_a_failed_action_stops_the_chain_and_the_history_says_why(db_session, world) -> None:
    await world.rule(_action(1), _action(2))

    async def _refuses(params: dict[str, Any]) -> dict[str, Any]:
        world.effects.append(params["n"])
        return {"success": False, "error": "camera said no"}

    world.runtime.register_action_handler(ActionType.NOTIFY_IN_APP, _refuses)
    await world.deliver()
    await world.drain()

    assert world.effects == [1]
    (run,) = await _runs(db_session)
    history = await _history(db_session, run.id)
    assert history.success is False
    assert history.error == "Action notify.in_app failed: camera said no"


async def test_an_event_without_an_id_still_runs_inline(db_session, world) -> None:
    await world.rule(_action(1))
    executions = await world.runtime.process_event("device.up", {}, event_org_id=str(world.org.id))
    assert world.effects == [1] and len(executions) == 1
    assert await _runs(db_session) == []


async def test_a_driver_woken_before_its_delay_leaves_the_run_waiting(db_session, world) -> None:
    await world.rule(_action(1, delay=600))
    await world.deliver()
    await world.drain()
    (run,) = await _runs(db_session)

    await world.runtime._drive(run.id)

    (run,) = await _runs(db_session)
    assert (run.status, world.effects) == ("waiting", [])


async def test_a_resumed_run_is_not_throttled_again(db_session, world) -> None:
    """The throttle counted the firing when its run started; the run resuming after
    its delay is the same firing, not a new one."""
    await world.rule(_action(1, delay=600))
    await world.deliver()
    await world.drain()
    (run,) = await _runs(db_session)
    world.runtime._check_throttle = AsyncMock(return_value=False)
    await db_session.execute(
        update(AutomationRunRecord)
        .where(AutomationRunRecord.id == run.id)
        .values(resume_at=datetime.now(UTC) - timedelta(seconds=1))
    )
    await db_session.commit()

    await world.runtime.recover_runs()
    await world.drain()

    assert world.effects == [1]


async def test_finished_runs_are_kept_for_their_time(db_session, world) -> None:
    """Recovery removes finished runs once they are older than ``RUN_KEEP_FINISHED``
    (three days since gate 03); their history rows stay."""
    import app.services.automation as automation

    await world.rule(_action(1))
    await world.deliver("event-1")
    await world.deliver("event-2")
    await world.drain()
    old, new = await _runs(db_session)
    await db_session.execute(
        update(AutomationRunRecord)
        .where(AutomationRunRecord.id == old.id)
        .values(finished_at=datetime.now(UTC) - automation.RUN_KEEP_FINISHED - timedelta(hours=1))
    )
    await db_session.commit()

    await world.runtime.recover_runs()

    assert [r.id for r in await _runs(db_session)] == [new.id]
    assert await _history(db_session, old.id) is not None


async def test_a_driver_takes_no_run_another_holds_or_that_stopped_mid_action(
    db_session, world
) -> None:
    """A driver started twice, or late, leaves a run whose lease is live to its holder,
    and a run stopped during an action to recovery: neither runs an action again."""
    record = await world.rule(_action(1))
    live = (await _stopped_run(db_session, world, record, next_action=0, results=[])).id
    await db_session.execute(
        update(AutomationRunRecord)
        .where(AutomationRunRecord.id == live)
        .values(lease_until=datetime.now(UTC) + timedelta(seconds=60))
    )
    await db_session.commit()
    stopped = (
        await _stopped_run(
            db_session,
            world,
            record,
            next_action=0,
            results=[],
            action_started_at=datetime.now(UTC) - timedelta(minutes=2),
        )
    ).id

    await world.runtime._drive(live)
    await world.runtime._drive(stopped)

    assert world.effects == []
    assert {r.status for r in await _runs(db_session)} == {"running"}


async def test_two_recoveries_close_a_stopped_run_once(monkeypatch) -> None:
    """Two recoveries on their own database sessions both find the stopped run open and
    both try to close it: one closes it, with one history row. (They shared the test's
    one session before, and one could fail on it unseen and leave the other alone.)"""
    from sqlalchemy import delete

    from app.db.session import CelerySessionLocal

    monkeypatch.setattr(db_module, "AsyncSessionLocal", CelerySessionLocal)
    runtime = type(automation_engine)()
    runtime._spawn = lambda _c: _c.close()  # type: ignore[method-assign]
    org_id, run_id = uuid4(), uuid4()
    async with CelerySessionLocal() as db:
        db.add(Organization(id=org_id, name="runs", slug=uuid4().hex, is_active=True))
        await db.flush()
        record = AutomationRuleRecord(
            organization_id=org_id,
            name=f"rule-{uuid4().hex[:6]}",
            trigger_type="event",
            trigger_config={"event_pattern": "device.up"},
            actions=[_action(1)],
            status="active",
            priority=0,
            cooldown_seconds=0,
            max_triggers_per_hour=100,
        )
        db.add(record)
        await db.flush()
        db.add(
            AutomationRunRecord(
                id=run_id,
                rule_id=record.id,
                organization_id=org_id,
                event_id=uuid4().hex,
                status="running",
                definition_digest=runtime._digest(AutomationService._rule_from_record(record)),
                triggered_at=datetime.now(UTC) - timedelta(minutes=5),
                trigger_data={"device": "sw1"},
                lease_token=uuid4(),
                lease_until=datetime.now(UTC) - timedelta(minutes=1),
                next_action=0,
                results=[],
                action_started_at=datetime.now(UTC) - timedelta(minutes=2),
            )
        )
        await db.commit()
        rule_id = record.id

    finish = runtime._finish_run
    tried: list[Any] = []
    both = asyncio.Event()

    async def _together(run: Any, token: Any, results: Any, **kw: Any) -> bool:
        tried.append(run.id)
        if len(tried) == 2:
            both.set()
        await asyncio.wait_for(both.wait(), 10)
        return await finish(run, token, results, **kw)

    runtime._finish_run = _together  # type: ignore[method-assign]
    try:
        await asyncio.gather(runtime.recover_runs(), runtime.recover_runs())

        assert tried == [run_id, run_id]
        async with CelerySessionLocal() as db:
            rows = (
                (
                    await db.execute(
                        select(AutomationExecutionRecord).where(
                            AutomationExecutionRecord.rule_id == rule_id
                        )
                    )
                )
                .scalars()
                .all()
            )
            assert [(r.id, r.success, len(r.actions_executed)) for r in rows] == [
                (run_id, False, 1)
            ]
    finally:
        async with CelerySessionLocal() as db:
            await db.execute(
                delete(AutomationExecutionRecord).where(
                    AutomationExecutionRecord.rule_id == rule_id
                )
            )
            await db.execute(delete(AutomationRunRecord).where(AutomationRunRecord.id == run_id))
            await db.execute(delete(AutomationRuleRecord).where(AutomationRuleRecord.id == rule_id))
            await db.execute(delete(Organization).where(Organization.id == org_id))
            await db.commit()


async def test_recovery_leaves_a_run_whose_driver_renewed_its_lease(db_session, world) -> None:
    """Recovery read the run with its lease lapsed, but the driver was only slow and
    renewed it before recovery closed the run: the run stays its driver's."""
    record = await world.rule(_action(1))
    run_id = (
        await _stopped_run(
            db_session,
            world,
            record,
            next_action=0,
            results=[],
            action_started_at=datetime.now(UTC) - timedelta(minutes=2),
        )
    ).id
    # Recovery's read of the rule (G03-7 _read_rules, which can say it could
    # not read) is where the driver acts meanwhile.
    rules = world.runtime._read_rules

    async def _driver_renews_meanwhile(**kwargs: Any) -> Any:
        await db_session.execute(
            update(AutomationRunRecord)
            .where(AutomationRunRecord.id == run_id)
            .values(lease_until=datetime.now(UTC) + timedelta(seconds=60))
        )
        await db_session.commit()
        return await rules(**kwargs)

    world.runtime._read_rules = _driver_renews_meanwhile
    await world.runtime.recover_runs()

    assert await _history(db_session, run_id) is None
    (run,) = await _runs(db_session)
    assert run.status == "running"


# ── ─────────────────────────────────────────────────────────────────


async def test_a_chain_ended_by_a_failure_stays_ended_after_a_restart(db_session, world) -> None:
    """The failure that ends the chain is recorded with its result: a process that
    stops before closing the run leaves a run that finishes, never one that goes on."""
    await world.rule(_action(1), _action(2))

    async def _refuses(params: dict[str, Any]) -> dict[str, Any]:
        world.effects.append(params["n"])
        return {"success": False, "error": "camera said no"}

    async def _stops_before_closing(*_args: Any, **_kwargs: Any) -> bool:
        return False

    world.runtime.register_action_handler(ActionType.NOTIFY_IN_APP, _refuses)
    finish = world.runtime._finish_run
    world.runtime._finish_run = _stops_before_closing
    await world.deliver()
    await world.drain()
    world.runtime._finish_run = finish
    await db_session.execute(
        update(AutomationRunRecord).values(lease_until=datetime.now(UTC) - timedelta(minutes=1))
    )
    await db_session.commit()

    await world.runtime.recover_runs()
    await world.drain()

    assert world.effects == [1]
    (run,) = await _runs(db_session)
    history = await _history(db_session, run.id)
    assert history.success is False
    assert history.error == "Action notify.in_app failed: camera said no"


async def test_a_run_claimed_but_never_admitted_is_checked_again(db_session, world) -> None:
    """A driver that took the run and stopped before the throttle check: the run is
    not taken for admitted, so the throttle decides when it resumes."""
    await world.rule(_action(1))
    spawn = world.runtime._spawn
    world.runtime._spawn = lambda work: work.close()  # the process stops: no driver
    await world.deliver()
    world.runtime._spawn = spawn
    (run,) = await _runs(db_session)
    assert await world.runtime._claim_run(run.id, uuid4()) is not None
    await db_session.execute(
        update(AutomationRunRecord).values(lease_until=datetime.now(UTC) - timedelta(minutes=1))
    )
    await db_session.commit()
    world.runtime._check_throttle = AsyncMock(return_value=False)

    await world.runtime.recover_runs()
    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, world.effects) == ("finished", [])
    assert await _history(db_session, run.id) is None


async def test_a_lease_renewal_the_database_missed_is_tried_again(world, monkeypatch) -> None:
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.2)
    answers: list[bool | None] = [None, True, False]
    calls: list[dict[str, Any]] = []

    async def _step(_run_id: Any, _token: Any, **values: Any) -> bool | None:
        calls.append(values)
        return answers.pop(0)

    world.runtime._step_run = _step
    await asyncio.wait_for(world.runtime._keep_lease(uuid4(), uuid4(), [time.monotonic()] * 2), 2)

    assert len(calls) == 3  # missed, tried again and renewed, then lost: stops


async def test_a_keeper_renews_until_its_action_ends_or_the_run_is_another_s(
    world, monkeypatch
) -> None:
    """Renewals the database does not answer may still have been made: the keeper asks
    again past the lease as it heard of it, until its action ends (the task is
    cancelled) or a renewal finds the run no longer this driver's."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.2)
    calls: list[float] = []

    async def _unanswered(_run_id: Any, _token: Any, **_values: Any) -> None:
        calls.append(time.monotonic())

    world.runtime._step_run = _unanswered
    began = time.monotonic()
    keeper = asyncio.create_task(world.runtime._keep_lease(uuid4(), uuid4(), [began] * 2))
    await asyncio.sleep(1.0)
    assert not keeper.done()
    keeper.cancel()
    with pytest.raises(asyncio.CancelledError):
        await keeper
    assert any(at - began > 0.6 for at in calls)

    async def _another_s(_run_id: Any, _token: Any, **_values: Any) -> bool:
        return False

    world.runtime._step_run = _another_s
    await asyncio.wait_for(world.runtime._keep_lease(uuid4(), uuid4(), [time.monotonic()] * 2), 2)


async def test_recovery_leaves_an_action_the_driver_finished_since(db_session, world) -> None:
    """Recovery read an action stopped; meanwhile its driver renewed, finished it,
    went on and lapsed again: that old reading closes nothing."""
    record = await world.rule(_action(1), _action(2))
    run_id = (
        await _stopped_run(
            db_session,
            world,
            record,
            next_action=0,
            results=[],
            action_started_at=datetime.now(UTC) - timedelta(minutes=2),
        )
    ).id
    rules = world.runtime._read_rules  # recovery's read of the rule
    first = {"action_type": "notify.in_app", "success": True, "error": None}

    async def _driver_went_on(**kwargs: Any) -> Any:
        await db_session.execute(
            update(AutomationRunRecord)
            .where(AutomationRunRecord.id == run_id)
            .values(
                next_action=1,
                results=[first],
                action_started_at=datetime.now(UTC),
                lease_token=uuid4(),
                lease_until=datetime.now(UTC) - timedelta(minutes=1),
            )
        )
        await db_session.commit()
        return await rules(**kwargs)

    world.runtime._read_rules = _driver_went_on
    await world.runtime.recover_runs()

    assert await _history(db_session, run_id) is None
    (run,) = await _runs(db_session)
    assert (run.status, run.next_action) == ("running", 1)


async def test_a_run_finishing_late_keeps_the_rules_latest_trigger(db_session, world) -> None:
    record = await world.rule(_action(1))
    latest = datetime.now(UTC) + timedelta(hours=1)
    record.last_triggered = latest
    await db_session.commit()
    rule_id = record.id

    await world.deliver()
    await world.drain()

    stored = (
        await db_session.execute(
            select(AutomationRuleRecord)
            .where(AutomationRuleRecord.id == rule_id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    assert stored.last_triggered == latest
    assert stored.trigger_count == 1


# ── ─────────────────────────────────────────────────────────────────


async def test_an_action_never_starts_on_a_run_recovery_closed(db_session, world) -> None:
    """The driver recorded the action's start, then read the rule; meanwhile its
    lease lapsed and recovery closed the run. The action does not start."""
    await world.rule(_action(1))
    renew = world.runtime._renew_for_action
    closed: list[bool] = []

    async def _recovery_closes_meanwhile(*args: Any) -> Any:
        run = (await _runs(db_session))[0] if await _runs(db_session) else None
        if run is not None and run.action_started_at is not None and not closed:
            await db_session.execute(
                update(AutomationRunRecord).values(
                    status="finished",
                    finished_at=datetime.now(UTC),
                    lease_token=None,
                    lease_until=None,
                )
            )
            await db_session.commit()
            closed.append(True)
        return await renew(*args)

    world.runtime._renew_for_action = _recovery_closes_meanwhile
    await world.deliver()
    await world.drain()

    assert closed == [True]
    assert world.effects == []


async def test_a_renewal_the_database_holds_is_given_up_in_time(world, monkeypatch) -> None:
    """A renewal the database never answers is abandoned within the lease, and the
    next one, answered, keeps the lease."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.3)
    answers: list[Any] = ["held", True, False]
    seen: list[Any] = []

    async def _step(_run_id: Any, _token: Any, **_values: Any) -> bool | None:
        answer = answers.pop(0)
        seen.append(answer)
        if answer == "held":
            await asyncio.Event().wait()  # a database that never answers
        return answer

    world.runtime._step_run = _step
    await asyncio.wait_for(world.runtime._keep_lease(uuid4(), uuid4(), [time.monotonic()] * 2), 2)

    assert seen == ["held", True, False]


async def test_one_rules_conditions_that_fail_leave_the_others(db_session, world) -> None:
    broken = await world.rule(_action(1))
    broken.conditions = {
        "logic": "and",
        "conditions": [{"field": "device", "operator": "gt", "value": 5}],
    }
    broken.priority = 10
    await db_session.commit()
    await world.rule(_action(2))

    await world.deliver()
    await world.drain()

    assert world.effects == [2]


async def test_a_local_events_payload_is_recorded_as_the_bus_publishes_it(
    db_session, world
) -> None:
    await world.rule(_action(1))
    device = uuid4()
    seen = datetime(2026, 12, 12, 10, 0, tzinfo=UTC)

    await world.runtime.process_event(
        "device.up",
        {"device": device, "seen": seen},
        event_id="event-1",
        event_org_id=str(world.org.id),
    )
    await world.drain()

    (run,) = await _runs(db_session)
    assert run.trigger_data == {"device": str(device), "seen": str(seen)}
    assert world.effects == [1]


async def test_an_event_a_previous_release_worker_took_is_left_to_it(db_session, world) -> None:
    record = await world.rule(_action(1))
    world.claims[f"automation:exec:{record.id}:event-1"] = "1"

    await world.deliver()
    await world.drain()

    assert await _runs(db_session) == []
    assert world.effects == []


async def test_valkey_that_cannot_answer_runs_nothing(db_session, world) -> None:
    """An event claim Valkey cannot answer is uncertain: a previous release's worker
    may hold it, so the event does not run here (as the previous release refused
    it), and the rule says why."""
    record = await world.rule(_action(1))
    world.runtime._check_throttle = type(world.runtime)._check_throttle.__get__(world.runtime)

    class _Down:
        def __getattr__(self, _name: str) -> Any:
            async def _fail(*_args: Any, **_kwargs: Any) -> Any:
                raise ConnectionError("valkey down")

            return _fail

    world.runtime._get_redis = _Down

    await world.deliver()
    await world.drain()

    assert await _runs(db_session) == []
    assert world.effects == []
    assert "event claim" in world.runtime._coordination_blocks[record.id]["reason"]


async def test_a_second_delivery_runs_once_on_the_runs_table_alone(db_session, world) -> None:
    """Valkey that grants every claim: the run's row is what keeps a redelivered
    event from running twice."""
    await world.rule(_action(1))

    class _Grants:
        async def set(self, *_args: Any, **_kwargs: Any) -> Any:
            return True

    world.runtime._get_redis = _Grants

    await world.deliver()
    await world.deliver()
    await world.drain()

    assert len(await _runs(db_session)) == 1
    assert world.effects == [1]


@pytest.mark.parametrize("swallows", [False, True], ids=["cancelled", "returns anyway"])
async def test_a_renewal_acknowledged_too_late_starts_no_action(
    db_session, world, monkeypatch, swallows: bool
) -> None:
    """The renewal before an action committed, but its answer came late: the lease
    may have lapsed meanwhile and recovery closed the run, so the action does not
    start. The run is handed back from that action and runs it once later."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.9)
    record = await world.rule(_action(1))
    renew = world.runtime._renew_for_action
    late: list[bool] = []

    async def _late_answer(*args: Any) -> Any:
        answer = await renew(*args)
        if not late:
            late.append(True)
            try:
                await asyncio.sleep(1)  # committed, acknowledged after the lease
            except asyncio.CancelledError:
                if not swallows:
                    raise
                await asyncio.sleep(0.3)  # a database driver that answers regardless
        return answer

    world.runtime._renew_for_action = _late_answer
    await world.deliver()
    await world.drain()

    (run,) = await _runs(db_session)
    assert late == [True]
    assert world.effects == []
    assert (run.status, run.next_action) == ("running", 0)
    assert (run.action_started_at, run.lease_token, run.lease_until) == (None, None, None)

    await world.runtime.recover_runs()
    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, world.effects) == ("finished", [1])
    assert (await _history(db_session, run.id)).success is True
    assert record.id is not None


async def test_a_refusal_the_database_could_not_record_is_not_run_later(
    db_session, world, monkeypatch
) -> None:
    """The throttle refused the run and the database could not record it, asked again
    while the lease lasted. When the lease lapses the run is closed unrun, even though
    the throttle would now allow it; the rule's trigger count is left alone."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.9)
    record = await world.rule(_action(1))
    rule_id = record.id
    world.runtime._check_throttle = AsyncMock(return_value=False)
    step = world.runtime._step_run
    asked: list[bool] = []

    async def _refusal_unrecorded(run_id: Any, token: Any, **values: Any) -> bool | None:
        if values.get("status") == "finished":
            asked.append(True)
            return None
        return await step(run_id, token, **values)

    world.runtime._step_run = _refusal_unrecorded
    await world.deliver()
    await world.drain()
    world.runtime._step_run = step

    (run,) = await _runs(db_session)
    assert run.status == "admitting"
    assert len(asked) > 1
    # Well before the database's now(): the test's transaction holds that at its start.
    await db_session.execute(
        update(AutomationRunRecord).values(lease_until=datetime.now(UTC) - timedelta(hours=1))
    )
    await db_session.commit()
    world.runtime._check_throttle = AsyncMock(return_value=True)

    await world.runtime.recover_runs()
    await world.drain()

    (run,) = await _runs(db_session)
    history = await _history(db_session, run.id)
    stored = (
        await db_session.execute(
            select(AutomationRuleRecord)
            .where(AutomationRuleRecord.id == rule_id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    assert (run.status, world.effects) == ("finished", [])
    assert world.runtime._check_throttle.await_count == 0
    assert history is not None and history.success is False
    assert "being admitted" in history.error
    assert stored.trigger_count == 0


@pytest.mark.parametrize(("operator", "runs"), [("eq", True), ("ne", False)])
async def test_conditions_see_the_payload_as_it_is_recorded(
    db_session, world, operator: str, runs: bool
) -> None:
    """A local event's UUID is compared as the text a bus event carries, so a
    condition decides the same whichever way the event arrived."""
    device = uuid4()
    record = await world.rule(_action(1))
    record.conditions = {
        "logic": "and",
        "conditions": [{"field": "device", "operator": operator, "value": str(device)}],
    }
    await db_session.commit()

    await world.runtime.process_event(
        "device.up", {"device": device}, event_id="event-1", event_org_id=str(world.org.id)
    )
    await world.drain()

    assert world.effects == ([1] if runs else [])


async def test_an_output_jsonb_cannot_hold_is_recorded_as_it_can(db_session, world) -> None:
    """A handler's answer with a NUL character, NaN or an unpaired surrogate (an LLM
    extraction's ``json.loads`` makes one) is still recorded (and the chain goes on):
    text loses the NUL, NaN becomes null, the surrogate becomes U+FFFD."""
    await world.rule(_action(1, keep_going=True), _action(2))
    answers = iter(
        [
            {
                "success": False,
                "error": "refused\x00",
                "body": "a\x00b",
                "rate": float("nan"),
                "text": json.loads('"x\\ud800y"'),
            },
            {"success": True},
        ]
    )

    async def _odd(params: dict[str, Any]) -> dict[str, Any]:
        world.effects.append(params["n"])
        return next(answers)

    world.runtime.register_action_handler(ActionType.NOTIFY_IN_APP, _odd)
    await world.deliver()
    await world.drain()

    (run,) = await _runs(db_session)
    history = await _history(db_session, run.id)
    assert (run.status, world.effects) == ("finished", [1, 2])
    first = history.actions_executed[0]
    assert first["error"] == "refused"
    assert first["output"] == {
        "success": False,
        "error": "refused",
        "body": "ab",
        "rate": None,
        "text": "x\ufffdy",
    }


async def test_an_inline_run_finishing_late_keeps_the_rules_latest_trigger(
    db_session, world
) -> None:
    """An event without an id runs inline, as before; its history keeps the rule's
    latest trigger too."""
    record = await world.rule(_action(1))
    latest = datetime.now(UTC) + timedelta(hours=1)
    record.last_triggered = latest
    await db_session.commit()
    rule_id = record.id

    await world.runtime.process_event(
        "device.up", {"device": "sw1"}, event_id=None, event_org_id=str(world.org.id)
    )

    stored = (
        await db_session.execute(
            select(AutomationRuleRecord)
            .where(AutomationRuleRecord.id == rule_id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    assert world.effects == [1]
    assert (stored.last_triggered, stored.trigger_count) == (latest, 1)


async def test_a_hand_back_the_database_missed_is_asked_again(
    db_session, world, monkeypatch
) -> None:
    """The renewal before the action was not answered in time, and neither was the
    first hand-back: it is asked again while the lease holds, so the action runs once
    later instead of being closed as interrupted."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.9)
    await world.rule(_action(1))
    step = world.runtime._step_run
    renew = world.runtime._renew_for_action
    seen: list[str] = []

    async def _renewal_down(*args: Any) -> Any:
        if "renewal" not in seen:
            seen.append("renewal")
            await asyncio.sleep(1)  # never answered in time
        return await renew(*args)

    async def _database_down(run_id: Any, token: Any, **values: Any) -> bool | None:
        if "action_started_at" in values and values["action_started_at"] is None:
            if "hand-back" not in seen:
                seen.append("hand-back")
                return None  # the database could not record it
        return await step(run_id, token, **values)

    world.runtime._renew_for_action = _renewal_down
    world.runtime._step_run = _database_down
    await world.deliver()
    await world.drain()
    world.runtime._step_run = step
    world.runtime._renew_for_action = renew
    await asyncio.gather(*world.runtime._abandoned, return_exceptions=True)

    (run,) = await _runs(db_session)
    assert seen == ["renewal", "hand-back"]
    assert (run.status, run.action_started_at, run.lease_token, world.effects) == (
        "running",
        None,
        None,
        [],
    )

    await world.runtime.recover_runs()
    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, world.effects) == ("finished", [1])


async def test_a_handed_back_action_does_not_wait_out_its_delay_again(
    db_session, world, monkeypatch
) -> None:
    """The action's delay was served, then its start was missed: the next driver runs
    it without waiting the delay a second time."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.9)
    await world.rule(_action(1, delay=600))
    await world.deliver()
    await world.drain()
    assert world.later == [600]
    await db_session.execute(
        update(AutomationRunRecord).values(resume_at=datetime.now(UTC) - timedelta(seconds=1))
    )
    await db_session.commit()
    renew = world.runtime._renew_for_action
    late: list[bool] = []

    async def _late_answer(*args: Any) -> Any:
        answer = await renew(*args)
        if not late:
            late.append(True)
            await asyncio.sleep(1)
        return answer

    world.runtime._renew_for_action = _late_answer
    await world.runtime.recover_runs()
    await world.drain()
    world.runtime._renew_for_action = renew
    await asyncio.gather(*world.runtime._abandoned, return_exceptions=True)

    (run,) = await _runs(db_session)
    assert (late, world.effects, run.status) == ([True], [], "running")
    assert run.resume_at is not None

    await world.runtime.recover_runs()
    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, world.effects, world.later) == ("finished", [1], [600])


# ── a lost acknowledgement never loses or repeats an action ────────


@pytest.mark.parametrize("recorded", [False, True], ids=["not recorded", "answer lost"])
async def test_a_start_recorded_without_an_answer_is_handed_back(
    db_session, world, monkeypatch, recorded
) -> None:
    """The database recorded the first action's start or not, and its answer was
    lost: the driver knows it never called the action, so it hands the run back,
    admitted, instead of leaving recovery to close it. A later driver runs it once
    without asking the throttle again."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.9)
    await world.rule(_action(1))
    step = world.runtime._step_run
    lost: list[bool] = []
    throttle = world.runtime._check_throttle
    checks: list[bool] = []

    async def _counted(rule: Any) -> bool:
        checks.append(True)
        return await throttle(rule)

    async def _answer_lost(run_id: Any, token: Any, **values: Any) -> bool | None:
        if values.get("action_started_at") is not None and not lost:
            lost.append(True)
            if recorded:
                await step(run_id, token, **values)
            return None  # the answer never came
        return await step(run_id, token, **values)

    world.runtime._check_throttle = _counted
    world.runtime._step_run = _answer_lost
    await world.deliver()
    await world.drain()
    world.runtime._step_run = step

    (run,) = await _runs(db_session)
    assert lost == [True]
    assert (run.status, run.action_started_at, run.lease_token, world.effects) == (
        "running",
        None,
        None,
        [],
    )

    await world.runtime.recover_runs()
    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, run.next_action, world.effects) == ("finished", 1, [1])
    assert checks == [True]


async def test_a_start_whose_answer_stalls_is_handed_back_in_time(
    db_session, world, monkeypatch
) -> None:
    """The database recorded the start, then its answer stalled past the lease. The
    start gets a sixth of the lease and the hand-back the rest: recovery does not
    close as interrupted an action that never ran."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.9)
    await world.rule(_action(1))
    step = world.runtime._step_run
    stalled: list[bool] = []

    async def _stalls(run_id: Any, token: Any, **values: Any) -> bool | None:
        answer = await step(run_id, token, **values)
        if values.get("action_started_at") is not None and not stalled:
            stalled.append(True)
            await asyncio.sleep(5)  # longer than the lease
        return answer

    world.runtime._step_run = _stalls
    await world.deliver()
    await world.drain()
    world.runtime._step_run = step

    (run,) = await _runs(db_session)
    assert stalled == [True]
    assert (run.status, run.action_started_at, run.lease_token, world.effects) == (
        "running",
        None,
        None,
        [],
    )

    await world.runtime.recover_runs()
    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, run.next_action, world.effects) == ("finished", 1, [1])
    assert [entry["success"] for entry in run.results] == [True]


@pytest.mark.parametrize("recorded", [False, True], ids=["not recorded", "answer lost"])
async def test_a_first_delay_the_database_missed_is_recorded_again(
    db_session, world, monkeypatch, recorded
) -> None:
    """The throttle let the run in; recording that its first action waits out a delay
    failed once (not recorded, or recorded with the answer lost). The run waits; it is
    not left admitting for recovery to close unrun."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.9)
    await world.rule(_action(1, delay=600))
    step = world.runtime._step_run
    missed: list[bool] = []

    async def _missed(run_id: Any, token: Any, **values: Any) -> bool | None:
        if values.get("status") == "waiting" and not missed:
            missed.append(True)
            if recorded:
                await step(run_id, token, **values)
            return None
        return await step(run_id, token, **values)

    world.runtime._step_run = _missed
    await world.deliver()
    await world.drain()
    world.runtime._step_run = step

    (run,) = await _runs(db_session)
    assert missed == [True]
    assert (run.status, run.lease_token, world.effects) == ("waiting", None, [])
    assert run.resume_at is not None
    if not recorded:
        assert world.later == [600]


@pytest.mark.parametrize("recorded", [False, True], ids=["not recorded", "answer lost"])
async def test_a_result_the_database_missed_is_recorded_again_not_run_again(
    db_session, world, monkeypatch, recorded
) -> None:
    """The first action ran; writing its result failed once (not recorded, or recorded
    with the answer lost). The result is recorded again, the chain goes on, and the
    first action is not run a second time."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.9)
    await world.rule(_action(1), _action(2))
    step = world.runtime._step_run
    missed: list[bool] = []

    async def _missed(run_id: Any, token: Any, **values: Any) -> bool | None:
        if "results" in values and not missed:
            missed.append(True)
            if recorded:
                await step(run_id, token, **values)
            return None
        return await step(run_id, token, **values)

    world.runtime._step_run = _missed
    await world.deliver()
    await world.drain()
    world.runtime._step_run = step

    (run,) = await _runs(db_session)
    assert missed == [True]
    assert (run.status, run.next_action, world.effects) == ("finished", 2, [1, 2])
    assert [entry["success"] for entry in run.results] == [True, True]


@pytest.mark.parametrize(
    ("next_action", "started"),
    [(1, True), (0, False)],
    ids=["a later action started", "the same action with its start cleared"],
)
async def test_a_late_result_write_does_not_land_over_a_later_step(
    db_session, world, next_action, started
) -> None:
    """A result step only applies while the run still stands at that action,
    started: either condition alone keeps a late one off."""
    await world.rule(_action(1), _action(2))
    await world.deliver()
    await world.drain()
    (run,) = await _runs(db_session)
    token = uuid4()
    await db_session.execute(
        update(AutomationRunRecord).values(
            lease_token=token,
            status="running",
            next_action=next_action,
            action_started_at=datetime.now(UTC) if started else None,
        )
    )
    await db_session.commit()

    stale = await world.runtime._step_run(
        run.id, token, at_action=0, results=[], next_action=1, action_started_at=None
    )

    assert stale is False


async def test_the_lease_deadline_counts_every_acknowledged_renewal(monkeypatch) -> None:
    """The keeper and the renewal right before the action move the lease clock the
    hand-back and the result step measure from."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.6)
    runtime = type(automation_engine)()
    runtime._step_run = AsyncMock(return_value=True)  # type: ignore[method-assign]
    start = time.monotonic() - 0.3
    lease = [start, start]

    keeper = asyncio.create_task(runtime._keep_lease(uuid4(), uuid4(), lease))
    await asyncio.sleep(0.35)
    keeper.cancel()
    assert lease[0] > start + 0.2

    before = lease[0]
    rule = AsyncMock()
    runtime._renew_for_action = AsyncMock(return_value="renewed")  # type: ignore[method-assign]
    authority = runtime._execution_authority.set(rule)
    hold = runtime._run_hold.set((uuid4(), uuid4(), lease))
    try:
        assert await runtime._authorize_action() is True
    finally:
        runtime._run_hold.reset(hold)
        runtime._execution_authority.reset(authority)
    assert lease[0] > before


# ── gate 03 ─────────────────────────────────────────────────────────


async def test_a_start_whose_cancellation_outlasts_the_lease_is_still_handed_back(
    db_session, world, monkeypatch
) -> None:
    """The start was recorded, its answer stalled, and cancelling the stalled call
    took longer than the whole lease. The driver gives up on it without waiting for
    the cancellation, so the hand-back still has the lease left to run in."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.9)
    await world.rule(_action(1))
    step = world.runtime._step_run
    stalled: list[bool] = []

    async def _stalls(run_id: Any, token: Any, **values: Any) -> bool | None:
        answer = await step(run_id, token, **values)
        if values.get("action_started_at") is not None and not stalled:
            stalled.append(True)
            try:
                await asyncio.sleep(30)
            except asyncio.CancelledError:
                await asyncio.sleep(1.5)  # the cleanup outlasts the lease
                raise
        return answer

    world.runtime._step_run = _stalls
    await world.deliver()
    await world.drain()
    world.runtime._step_run = step

    (run,) = await _runs(db_session)
    assert stalled == [True]
    assert (run.status, run.action_started_at, run.lease_token, world.effects) == (
        "running",
        None,
        None,
        [],
    )
    await asyncio.gather(*world.runtime._abandoned, return_exceptions=True)

    await world.runtime.recover_runs()
    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, world.effects) == ("finished", [1])


async def test_a_stop_before_the_handler_hands_the_run_back(db_session, world) -> None:
    """A shutdown cancelled the driver during the last check before the action (the
    rule read and the lease renewal), after the start was recorded. The handler was
    never called: the run is handed back from that action, and runs it once later."""
    await world.rule(_action(1))
    authorize = world.runtime._authorize_action
    reached = asyncio.Event()

    async def _slow_check() -> bool:
        reached.set()
        await asyncio.sleep(30)
        return await authorize()

    world.runtime._authorize_action = _slow_check
    await world.deliver()
    driver = asyncio.create_task(world.drain())
    await asyncio.wait_for(reached.wait(), 10)
    driver.cancel()
    with pytest.raises(asyncio.CancelledError):
        await driver
    world.runtime._authorize_action = authorize

    (run,) = await _runs(db_session)
    assert (run.status, run.action_started_at, run.lease_token, world.effects) == (
        "running",
        None,
        None,
        [],
    )

    await world.runtime.recover_runs()
    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, world.effects) == ("finished", [1])
    assert [entry["success"] for entry in run.results] == [True]


async def test_a_stop_after_the_handler_was_called_is_not_handed_back(db_session, world) -> None:
    """Once the handler is called its effect may be made: a stop then leaves the run
    to recovery, which closes it as unknown and never runs the action again."""
    await world.rule(_action(1))
    reached = asyncio.Event()

    async def _slow_effect(params: dict[str, Any]) -> dict[str, Any]:
        world.effects.append(params["n"])
        reached.set()
        await asyncio.sleep(30)
        return {"success": True}

    world.runtime.register_action_handler(ActionType.NOTIFY_IN_APP, _slow_effect)
    await world.deliver()
    driver = asyncio.create_task(world.drain())
    await asyncio.wait_for(reached.wait(), 10)
    driver.cancel()
    with pytest.raises(asyncio.CancelledError):
        await driver

    (run,) = await _runs(db_session)
    assert run.action_started_at is not None and run.lease_token is not None
    await db_session.execute(
        update(AutomationRunRecord)
        .where(AutomationRunRecord.id == run.id)
        .values(lease_until=datetime.now(UTC) - timedelta(hours=1))
    )
    await db_session.commit()
    await world.runtime.recover_runs()
    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, world.effects) == ("finished", [1])
    assert "outcome unknown" in run.results[-1]["error"]


async def test_a_rule_run_inline_inside_an_action_does_not_touch_its_lease(
    db_session, world
) -> None:
    """An action whose handler runs another rule inline: that rule's own check before
    its action is not the outer action's. A renewal failing in it used to mark the
    outer action missed after its effect was made, and the outer action ran again."""
    inner_record = await world.rule(_action(2))
    inner_record.trigger_config = {"event_pattern": "never.happens"}
    await db_session.commit()
    inner = AutomationService._rule_from_record(inner_record)
    await world.rule(
        {
            "action_type": "notify.email",
            "params": {"n": "outer"},
            "delay_seconds": 0,
            "continue_on_error": False,
        }
    )
    step = world.runtime._step_run
    failing = [False]

    async def _flaky(run_id: Any, token: Any, **values: Any) -> bool | None:
        if failing[0] and not values:
            return None  # a lease renewal the database did not record
        return await step(run_id, token, **values)

    async def _outer(params: dict[str, Any]) -> dict[str, Any]:
        world.effects.append(params["n"])
        failing[0] = True
        try:
            await world.runtime._execute_rule(inner, {})
        finally:
            failing[0] = False
        return {"success": True}

    world.runtime._step_run = _flaky
    world.runtime.register_action_handler(ActionType.NOTIFY_EMAIL, _outer)
    await world.deliver()
    await world.drain()
    await world.runtime.recover_runs()
    await world.drain()

    (run,) = [r for r in await _runs(db_session) if r.rule_id != inner_record.id]
    assert (run.status, world.effects) == ("finished", ["outer", 2])


async def test_recovery_names_the_interrupted_action_from_the_runs_own_rule(
    db_session, world
) -> None:
    """The rule was changed while its run was stopped in action 1: the history does
    not name the replacement as the action whose outcome is unknown."""
    record = await world.rule(_action(1))
    run = await _stopped_run(
        db_session,
        world,
        record,
        next_action=0,
        results=[],
        action_started_at=datetime.now(UTC) - timedelta(minutes=2),
    )
    record.actions = [
        {"action_type": "notify.email", "params": {}, "delay_seconds": 0},
    ]
    await db_session.commit()

    await world.runtime.recover_runs()

    history = await _history(db_session, run.id)
    assert history.success is False
    assert history.actions_executed[-1]["action_type"] == "action"
    assert "outcome unknown" in history.actions_executed[-1]["error"]


# ── ─────────────────────────────────────────────────────────────────


async def test_a_stop_after_a_check_that_outlasted_the_first_lease_hands_the_run_back(
    db_session, world, monkeypatch
) -> None:
    """The last check before the action took longer than the first lease while the
    keeper renewed it; then a shutdown. The hand-back counts from the last renewal
    (it counted from the start, found the lease spent and handed nothing back, and
    recovery closed as interrupted an action that never ran)."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.9)
    await world.rule(_action(1))
    authorize = world.runtime._authorize_action
    reached = asyncio.Event()

    async def _slow_check() -> bool:
        reached.set()
        await asyncio.sleep(30)
        return await authorize()

    world.runtime._authorize_action = _slow_check
    await world.deliver()
    driver = asyncio.create_task(world.drain())
    await asyncio.wait_for(reached.wait(), 10)
    # Past the first lease; the keeper renews meanwhile. The stop comes between two
    # renewals (every third of a lease from the start): this fixture's one session
    # takes no renewal still finishing beside the hand-back.
    await asyncio.sleep(1.65)
    driver.cancel()
    with pytest.raises(asyncio.CancelledError):
        await driver
    world.runtime._authorize_action = authorize
    await asyncio.gather(*world.runtime._abandoned, return_exceptions=True)

    (run,) = await _runs(db_session)
    assert (run.status, run.action_started_at, run.lease_token, world.effects) == (
        "running",
        None,
        None,
        [],
    )

    await world.runtime.recover_runs()
    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, world.effects) == ("finished", [1])


async def test_a_stop_while_a_first_delay_is_asked_again_still_records_it(
    db_session, world
) -> None:
    """The throttle let the run in; recording its first delay failed, and a shutdown
    came while it was asked again. It is asked once more before the driver ends:
    otherwise recovery finds it admitting and closes it unrun."""
    await world.rule(_action(1, delay=30))
    step = world.runtime._step_run
    failing = [True]
    asked = asyncio.Event()

    async def _flaky(run_id: Any, token: Any, **values: Any) -> bool | None:
        if values.get("status") == "waiting" and failing[0]:
            asked.set()
            return None
        return await step(run_id, token, **values)

    world.runtime._step_run = _flaky
    await world.deliver()
    driver = asyncio.create_task(world.drain())
    await asyncio.wait_for(asked.wait(), 10)
    failing[0] = False  # the database is back
    driver.cancel()
    with pytest.raises(asyncio.CancelledError):
        await driver
    world.runtime._step_run = step

    (run,) = await _runs(db_session)
    assert (run.status, run.lease_token, world.effects) == ("waiting", None, [])
    assert run.resume_at is not None


async def test_a_stop_while_a_hand_back_is_asked_again_still_hands_back(db_session, world) -> None:
    """The last renewal was not answered and the first hand-back failed; a shutdown
    came while it was asked again. It is asked once more before the driver ends, so
    the action runs once later instead of being closed as interrupted."""
    await world.rule(_action(1))
    renew = world.runtime._renew_for_action
    step = world.runtime._step_run
    failing = [True]
    asked = asyncio.Event()

    async def _unanswered(*_args: Any) -> Any:
        return None

    async def _flaky(run_id: Any, token: Any, **values: Any) -> bool | None:
        if "action_started_at" in values and values["action_started_at"] is None and failing[0]:
            asked.set()
            return None
        return await step(run_id, token, **values)

    world.runtime._renew_for_action = _unanswered
    world.runtime._step_run = _flaky
    await world.deliver()
    driver = asyncio.create_task(world.drain())
    await asyncio.wait_for(asked.wait(), 10)
    failing[0] = False
    driver.cancel()
    with pytest.raises(asyncio.CancelledError):
        await driver
    world.runtime._step_run = step
    world.runtime._renew_for_action = renew

    (run,) = await _runs(db_session)
    assert (run.status, run.action_started_at, run.lease_token, world.effects) == (
        "running",
        None,
        None,
        [],
    )

    await world.runtime.recover_runs()
    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, world.effects) == ("finished", [1])


async def test_a_result_whose_cancellation_outlasts_the_lease_is_still_recorded(
    db_session, world, monkeypatch
) -> None:
    """The first action's result was written, its answer stalled, and cancelling the
    stalled call took longer than the lease. The driver does not wait for that: it
    checks again, finds the result recorded and goes on to the second action."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.9)
    await world.rule(_action(1), _action(2))
    step = world.runtime._step_run
    stalled: list[bool] = []

    async def _stalls(run_id: Any, token: Any, **values: Any) -> bool | None:
        answer = await step(run_id, token, **values)
        if "at_action" in values and not stalled:
            stalled.append(True)
            try:
                await asyncio.sleep(30)
            except asyncio.CancelledError:
                await asyncio.sleep(1.5)  # the cleanup outlasts the lease
                raise
        return answer

    world.runtime._step_run = _stalls
    await world.deliver()
    await world.drain()
    world.runtime._step_run = step
    await asyncio.gather(*world.runtime._abandoned, return_exceptions=True)

    (run,) = await _runs(db_session)
    assert stalled == [True]
    assert (run.status, world.effects) == ("finished", [1, 2])
    assert [entry["success"] for entry in run.results] == [True, True]


async def test_a_renewal_whose_cancellation_outlasts_the_lease_does_not_end_the_keeping(
    db_session, world, monkeypatch
) -> None:
    """The keeper's first renewal stalled and cancelling it took longer than the
    lease: the keeper gives up on it and renews again, so a handler that runs longer
    than the lease still has its result recorded."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.9)
    await world.rule(_action(1))

    async def _slow_effect(params: dict[str, Any]) -> dict[str, Any]:
        world.effects.append(params["n"])
        await asyncio.sleep(1.5)
        return {"success": True}

    world.runtime.register_action_handler(ActionType.NOTIFY_IN_APP, _slow_effect)
    step = world.runtime._step_run
    stalled: list[bool] = []

    async def _stalls(run_id: Any, token: Any, **values: Any) -> bool | None:
        answer = await step(run_id, token, **values)
        if not values and not stalled:  # the keeper's first renewal
            stalled.append(True)
            try:
                await asyncio.sleep(30)
            except asyncio.CancelledError:
                await asyncio.sleep(1.5)
                raise
        return answer

    world.runtime._step_run = _stalls
    await world.deliver()
    await world.drain()
    world.runtime._step_run = step
    await asyncio.gather(*world.runtime._abandoned, return_exceptions=True)

    (run,) = await _runs(db_session)
    assert stalled == [True]
    assert (run.status, world.effects) == ("finished", [1])
    assert [entry["success"] for entry in run.results] == [True]


async def test_a_step_whose_caller_is_stopped_is_kept_until_it_ends(world) -> None:
    """A stop while a step is waited for leaves the step cancelled and tracked until
    it has ended (it went on untracked, holding its connection)."""
    ended = asyncio.Event()

    async def _step() -> bool:
        try:
            await asyncio.sleep(30)
        except asyncio.CancelledError:
            await asyncio.sleep(0.3)
            ended.set()
            raise
        return True

    caller = asyncio.create_task(world.runtime._within(_step(), 30))
    await asyncio.sleep(0.05)
    caller.cancel()
    with pytest.raises(asyncio.CancelledError):
        await caller

    assert len(world.runtime._abandoned) == 1
    await asyncio.gather(*world.runtime._abandoned, return_exceptions=True)
    assert ended.is_set() and not world.runtime._abandoned


@pytest.mark.parametrize("waits", ["past the change", "as shipped"])
@pytest.mark.parametrize("revoked", ["rule disabled", "organization deactivated"])
async def test_a_rule_disabled_during_the_last_check_runs_nothing(
    monkeypatch, revoked, waits
) -> None:
    """An operator disables the rule, or deactivates its organization, while the driver
    makes its last check before the action (on two real database sessions). Both rows
    are read under a share lock in the same transaction as the lease renewal, so the
    change either comes before the check and is seen, or after it: it can no longer
    commit between the read and the renewal and still have the old handler run.
    The operator's transaction holds the row for half a second: with a lock wait
    longer than that the check sees the change and the run ends; with the shipped one
    (a six-hundredth of the lease) the check gives up first
    and the run is handed back from its action, nothing run."""
    from sqlalchemy import delete, text

    import app.services.automation as automation
    from app.db.session import CelerySessionLocal

    if waits == "past the change":
        monkeypatch.setattr(
            automation, "_lock_wait_sql", lambda: text("SET LOCAL lock_timeout = '5s'")
        )

    monkeypatch.setattr(db_module, "AsyncSessionLocal", CelerySessionLocal)
    runtime = type(automation_engine)()
    runtime._check_throttle = AsyncMock(return_value=True)  # type: ignore[method-assign]
    effects: list[int] = []

    async def _effect(params: dict[str, Any]) -> dict[str, Any]:
        effects.append(params["n"])
        return {"success": True}

    runtime.register_action_handler(ActionType.NOTIFY_IN_APP, _effect)
    queued: list[Any] = []
    runtime._spawn = queued.append  # type: ignore[method-assign]

    class _Valkey:
        async def set(self, *_a: Any, **_k: Any) -> Any:
            return True

    runtime._get_redis = _Valkey  # type: ignore[method-assign]
    org_id = uuid4()
    async with CelerySessionLocal() as db:
        db.add(Organization(id=org_id, name="runs", slug=uuid4().hex, is_active=True))
        await db.flush()
        record = AutomationRuleRecord(
            organization_id=org_id,
            name=f"rule-{uuid4().hex[:6]}",
            trigger_type="event",
            trigger_config={"event_pattern": "device.up"},
            actions=[_action(1)],
            status="active",
            priority=0,
            cooldown_seconds=0,
            max_triggers_per_hour=100,
        )
        db.add(record)
        await db.commit()
        rule_id = record.id

    authorize = runtime._authorize_action
    reached, go = asyncio.Event(), asyncio.Event()

    async def _check() -> bool:
        reached.set()
        await go.wait()
        return await authorize()

    runtime._authorize_action = _check  # type: ignore[method-assign]
    operator = CelerySessionLocal()
    try:
        await runtime.process_event(
            "device.up", {"device": "sw1"}, event_id=uuid4().hex, event_org_id=str(org_id)
        )
        (drive,) = queued
        driver = asyncio.create_task(drive)
        await asyncio.wait_for(reached.wait(), 10)
        # The change is made, not yet committed, when the check reads the rule.
        if revoked == "rule disabled":
            await operator.execute(
                update(AutomationRuleRecord)
                .where(AutomationRuleRecord.id == rule_id)
                .values(status="disabled")
            )
        else:
            await operator.execute(
                update(Organization).where(Organization.id == org_id).values(is_active=False)
            )
        go.set()
        await asyncio.sleep(0.5)
        await operator.commit()
        await asyncio.wait_for(driver, 10)

        assert effects == []
        async with CelerySessionLocal() as db:
            (run,) = (
                (
                    await db.execute(
                        select(AutomationRunRecord).where(AutomationRunRecord.rule_id == rule_id)
                    )
                )
                .scalars()
                .all()
            )
            if waits == "past the change":
                assert run.status == "finished"
                assert [entry["success"] for entry in run.results] == [False]
            else:
                assert (run.status, run.next_action) == ("running", 0)
                assert run.lease_token is None and run.action_started_at is None
    finally:
        await operator.close()
        async with CelerySessionLocal() as db:
            await db.execute(
                delete(AutomationExecutionRecord).where(
                    AutomationExecutionRecord.rule_id == rule_id
                )
            )
            await db.execute(
                delete(AutomationRunRecord).where(AutomationRunRecord.rule_id == rule_id)
            )
            await db.execute(delete(AutomationRuleRecord).where(AutomationRuleRecord.id == rule_id))
            await db.execute(delete(Organization).where(Organization.id == org_id))
            await db.commit()


# ── gate 03 ────────────────────────────────────────────────────────


async def test_a_stop_while_a_result_is_asked_again_still_records_it(
    db_session, world, monkeypatch
) -> None:
    """Action 1 ran; recording its result failed, and a shutdown came while it was
    asked again. It is recorded once more before the driver ends: otherwise recovery
    closes the run as interrupted and action 2 never runs."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.9)
    await world.rule(_action(1), _action(2))
    step = world.runtime._step_run
    failing = [True]
    asked = asyncio.Event()

    async def _flaky(run_id: Any, token: Any, **values: Any) -> bool | None:
        if "at_action" in values and failing[0]:
            asked.set()
            return None
        return await step(run_id, token, **values)

    world.runtime._step_run = _flaky
    await world.deliver()
    driver = asyncio.create_task(world.drain())
    await asyncio.wait_for(asked.wait(), 10)
    failing[0] = False  # the database is back
    driver.cancel()
    with pytest.raises(asyncio.CancelledError):
        await driver
    world.runtime._step_run = step
    await asyncio.gather(*world.runtime._abandoned, return_exceptions=True)

    (run,) = await _runs(db_session)
    assert (run.next_action, run.action_started_at, world.effects) == (1, None, [1])

    # The stopped driver's lease lapses (the test transaction's clock stands still).
    await db_session.execute(
        update(AutomationRunRecord).values(lease_until=func.now() - timedelta(seconds=1))
    )
    await db_session.commit()
    await world.runtime.recover_runs()
    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, world.effects) == ("finished", [1, 2])
    assert [entry["success"] for entry in run.results] == [True, True]


async def test_a_rule_read_that_fails_leaves_the_run_for_a_later_driver(db_session, world) -> None:
    """Action 1 ran and action 2 served its delay; the driver that took the run up
    could not read the rule (the database failed once). The run was closed as if its
    definition had changed, and action 2 never ran."""
    await world.rule(_action(1), _action(2, delay=600))
    await world.deliver()
    await world.drain()
    assert (world.effects, world.later) == ([1], [600])
    await db_session.execute(
        update(AutomationRunRecord).values(resume_at=datetime.now(UTC) - timedelta(seconds=1))
    )
    await db_session.commit()
    read = world.runtime._read_rules
    failed: list[bool] = []

    async def _fails_once(**kw: Any) -> Any:
        if not failed:
            failed.append(True)
            return None
        return await read(**kw)

    world.runtime._read_rules = _fails_once
    await world.runtime.recover_runs()
    await world.drain()

    (run,) = await _runs(db_session)
    assert (failed, run.status, run.lease_token, world.effects) == ([True], "waiting", None, [1])

    await world.runtime.recover_runs()
    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, world.effects) == ("finished", [1, 2])
    assert world.runtime._check_throttle.await_count == 1, "admitted once"


async def test_a_bounded_retry_does_not_sleep_past_its_bound(monkeypatch) -> None:
    """An attempt that used the whole bound is not followed by another sleep."""
    runtime = type(automation_engine)()

    async def _stalls(*_a: Any, **_k: Any) -> None:
        await asyncio.sleep(1)

    runtime._step_run = _stalls  # type: ignore[method-assign]
    began = time.monotonic()
    answer = await runtime._step_until_lapse(
        uuid4(), uuid4(), [time.monotonic()] * 2, until=time.monotonic() + 0.3, status="x"
    )
    took = time.monotonic() - began
    await asyncio.gather(*runtime._abandoned, return_exceptions=True)

    assert answer is None
    assert took < 0.5


# ── gate 03 ────────────────────────────────────────────────────────


async def test_a_result_after_renewals_whose_answers_were_lost_is_recorded(
    db_session, world, monkeypatch
) -> None:
    """The keeper's renewals were made but never answered, all through an action longer
    than the lease: as far as the driver knew, the lease had lapsed, and the result was
    never asked for. Recovery then closed the run and action 2 never ran."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.9)
    await world.rule(_action(1), _action(2))
    step = world.runtime._step_run

    async def _unanswered_renewal(run_id: Any, token: Any, **values: Any) -> bool | None:
        if values:
            return await step(run_id, token, **values)
        # The keeper's renewal, its answer lost. Not sent: this fixture's lease never
        # lapses (one frozen transaction), and a renewal cancelled mid-query when the
        # action ends would break the one session every step here shares.
        return None

    async def _long(params: dict[str, Any]) -> dict[str, Any]:
        world.effects.append(params["n"])
        if params["n"] == 1:
            await asyncio.sleep(1.5)
        return {"success": True}

    world.runtime._step_run = _unanswered_renewal
    world.runtime.register_action_handler(ActionType.NOTIFY_IN_APP, _long)
    await world.deliver()
    await world.drain()
    await asyncio.gather(*world.runtime._abandoned, return_exceptions=True)

    (run,) = await _runs(db_session)
    assert (run.status, world.effects) == ("finished", [1, 2])
    assert [entry["success"] for entry in run.results] == [True, True]


async def test_a_stop_is_not_held_up_by_a_result_check_that_does_not_answer(
    db_session, world, monkeypatch
) -> None:
    """The result write found the run moved on (an earlier attempt may have landed) and
    the check of that read stalled; a stop came. The stop's bounded retry asked the
    same read again without a bound."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.9)
    await world.rule(_action(1), _action(2))
    step = world.runtime._step_run
    asked = asyncio.Event()

    async def _moved_on(run_id: Any, token: Any, **values: Any) -> bool | None:
        if "at_action" in values:
            asked.set()
            return False
        return await step(run_id, token, **values)

    async def _stalled(*_args: Any) -> bool | None:
        await asyncio.sleep(30)
        return None

    world.runtime._step_run = _moved_on
    world.runtime._result_recorded = _stalled
    await world.deliver()
    driver = asyncio.create_task(world.drain())
    await asyncio.wait_for(asked.wait(), 10)
    began = time.monotonic()
    driver.cancel()
    with pytest.raises(asyncio.CancelledError):
        await driver
    took = time.monotonic() - began
    await asyncio.gather(*world.runtime._abandoned, return_exceptions=True)

    assert took < 1.0


@pytest.mark.parametrize(
    ("condition", "data"),
    [
        pytest.param(
            {"field": "state", "operator": "eq", "value": "up"}, {"state": "u\x00p"}, id="NUL"
        ),
        pytest.param(
            {"field": "rate", "operator": "not_exists", "value": None},
            {"rate": float("nan")},
            id="NaN",
        ),
        pytest.param(
            {"field": "name", "operator": "eq", "value": "x\ufffdy"},
            {"name": json.loads('"x\\ud800y"')},
            id="surrogate",
        ),
    ],
)
async def test_conditions_compare_the_event_as_published(
    db_session, world, condition: dict[str, Any], data: dict[str, Any]
) -> None:
    """the payload was cleaned for JSONB before the conditions saw it,
    so ``state == "up"`` matched ``"u\\x00p"`` and NaN passed ``not_exists``."""
    record = await world.rule(_action(1))
    record.conditions = {"logic": "and", "conditions": [condition]}
    await db_session.commit()

    await world.runtime.process_event(
        "device.up", data, event_id="event-1", event_org_id=str(world.org.id)
    )
    await world.drain()

    assert world.effects == []


# ── gate 03 ────────────────────────────────────────────────────────


async def test_the_keeper_renews_past_the_lease_it_heard_of_while_the_action_runs(
    db_session, world, monkeypatch
) -> None:
    """the keeper stopped renewing once the lease as it last heard of
    it lapsed, though the database had made every renewal; the database lease then
    lapsed under a handler still at work (an LLM provider allows 300 s) and recovery
    closed the run. Here every renewal is made and its answer lost; the keeper still
    renews through an action almost three leases long, and the chain goes on."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.9)
    await world.rule(_action(1), _action(2))
    step = world.runtime._step_run
    renewals: list[float] = []
    began: list[float] = []

    async def _unanswered_renewal(run_id: Any, token: Any, **values: Any) -> bool | None:
        if values:
            return await step(run_id, token, **values)
        # The keeper's renewal, its answer lost. Not sent: this fixture's lease never
        # lapses (one frozen transaction), and a renewal cancelled mid-query when the
        # action ends would break the one session every step here shares.
        renewals.append(time.monotonic())
        return None

    async def _long(params: dict[str, Any]) -> dict[str, Any]:
        world.effects.append(params["n"])
        if params["n"] == 1:
            began.append(time.monotonic())
            await asyncio.sleep(2.5)
        return {"success": True}

    world.runtime._step_run = _unanswered_renewal
    world.runtime.register_action_handler(ActionType.NOTIFY_IN_APP, _long)
    await world.deliver()
    await world.drain()
    await asyncio.gather(*world.runtime._abandoned, return_exceptions=True)

    (run,) = await _runs(db_session)
    assert (run.status, world.effects) == ("finished", [1, 2])
    assert any(at - began[0] > 2.0 for at in renewals), "renewed in the action's last half second"


async def test_an_admission_answered_after_the_lease_still_records_its_first_delay(
    db_session, world, monkeypatch
) -> None:
    """the admitting step took longer than the lease as the driver
    measures it (from before the call); the database granted a fresh lease and the
    throttle allowed the run, but the first delay was never asked to be recorded, and
    recovery closed the run as an uncertain admission."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.9)
    await world.rule(_action(1, delay=60))
    step = world.runtime._step_run

    async def _slow_admission(run_id: Any, token: Any, **values: Any) -> bool | None:
        if values.get("status") == "admitting":
            await asyncio.sleep(1.2)  # before the database is asked
        return await step(run_id, token, **values)

    world.runtime._step_run = _slow_admission
    await world.deliver()
    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, run.lease_token) == ("waiting", None)
    assert run.resume_at is not None
    assert (world.effects, world.later) == ([], [60])


async def test_actions_receive_the_event_as_published(db_session, world) -> None:
    """the actions received the JSONB-cleaned trigger (a
    webhook forwarding the event sent "up" for "u\\x00p"); the run's record keeps the
    cleaned one for the history."""
    await world.rule(_action(1))
    seen: list[dict[str, Any]] = []

    async def _capture(params: dict[str, Any]) -> dict[str, Any]:
        seen.append(params["__context__"]["trigger_data"])
        return {"success": True}

    world.runtime.register_action_handler(ActionType.NOTIFY_IN_APP, _capture)
    surrogate = json.loads('"x\\ud800y"')
    published = {"state": "u\x00p", "rate": float("nan"), "name": surrogate}
    await world.runtime.process_event(
        "device.up", published, event_id="event-1", event_org_id=str(world.org.id)
    )
    await world.drain()

    (payload,) = seen
    assert payload["state"] == "u\x00p" and payload["name"] == surrogate
    assert math.isnan(payload["rate"])
    (run,) = await _runs(db_session)
    assert run.trigger_data == {"state": "up", "rate": None, "name": "x\ufffdy"}


# ── gate 03 ────────────────────────────────────────────────────────


async def test_a_first_delay_after_a_late_admission_is_asked_through_the_lease_it_got(
    db_session, world, monkeypatch
) -> None:
    """past an admission the database answered after the lease as
    measured from before it, the first delay had a last ten seconds: a write that waited
    longer for a connection was given up, though the database had just granted a whole
    lease. It is asked again while the database may hold the lease (from the answer)."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.9)
    await world.rule(_action(1, delay=60))
    step = world.runtime._step_run
    stalled: list[float] = []

    async def _late(run_id: Any, token: Any, **values: Any) -> bool | None:
        if values.get("status") == "admitting":
            await asyncio.sleep(1.2)  # before the database is asked
        elif values.get("status") == "waiting" and not stalled:
            stalled.append(time.monotonic())
            await asyncio.sleep(0.3)  # longer than a sixth of the lease: given up on
        return await step(run_id, token, **values)

    world.runtime._step_run = _late
    await world.deliver()
    await world.drain()
    await asyncio.gather(*world.runtime._abandoned, return_exceptions=True)

    (run,) = await _runs(db_session)
    assert stalled
    assert (run.status, run.lease_token) == ("waiting", None)
    assert (world.effects, world.later) == ([], [60])


async def test_a_result_after_unanswered_renewals_is_asked_through_the_lease_they_may_hold(
    db_session, world, monkeypatch
) -> None:
    """after renewals the database made but never answered, an
    action's result had a last ten seconds; a write that waited longer was given up and
    the rest of the chain was lost. It is asked again while the database may hold the
    lease (a lease past the last renewal)."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.9)
    await world.rule(_action(1), _action(2))
    step = world.runtime._step_run
    stalled: list[float] = []

    async def _unanswered(run_id: Any, token: Any, **values: Any) -> bool | None:
        if not values:
            # The keeper's renewal, its answer lost (not sent: this fixture's one
            # frozen transaction never lets the lease lapse).
            return None
        if values.get("at_action") == 0 and not stalled:
            stalled.append(time.monotonic())
            await asyncio.sleep(0.3)  # longer than a sixth of the lease: given up on
        return await step(run_id, token, **values)

    async def _long(params: dict[str, Any]) -> dict[str, Any]:
        world.effects.append(params["n"])
        if params["n"] == 1:
            await asyncio.sleep(2.0)
        return {"success": True}

    world.runtime._step_run = _unanswered
    world.runtime.register_action_handler(ActionType.NOTIFY_IN_APP, _long)
    await world.deliver()
    await world.drain()
    await asyncio.gather(*world.runtime._abandoned, return_exceptions=True)

    (run,) = await _runs(db_session)
    assert stalled
    assert (run.status, world.effects) == ("finished", [1, 2])


async def test_a_live_action_keeps_its_lease_with_every_pooled_connection_held(
    monkeypatch,
) -> None:
    """the run's renewals drew on the pool the actions' handlers hold
    (an LLM's, through a provider call of up to five minutes); with every connection
    held, renewals waited, the lease lapsed under the live action, and recovery closed
    its run. Here the pool has one connection and the handler holds it for three leases
    (real sessions, a lease the database lets lapse): the lease holds, a recovery from
    elsewhere leaves the run alone, and the chain goes on."""
    from sqlalchemy import delete, text
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    import app.services.automation as automation
    from app.core.config import settings
    from app.db.session import CelerySessionLocal

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 1.5)
    small = create_async_engine(
        str(settings.DATABASE_URL),
        pool_size=1,
        max_overflow=0,
        pool_timeout=30,
        connect_args={"statement_cache_size": 0},
    )
    pooled = async_sessionmaker(small, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(db_module, "AsyncSessionLocal", pooled)
    runtime = type(automation_engine)()
    runtime._check_throttle = AsyncMock(return_value=True)  # type: ignore[method-assign]
    effects: list[int] = []
    holding, release = asyncio.Event(), asyncio.Event()

    async def _effect(params: dict[str, Any]) -> dict[str, Any]:
        effects.append(params["n"])
        if params["n"] == 1:
            async with db_module.AsyncSessionLocal() as held:  # the pool's one connection
                await held.execute(text("SELECT 1"))
                holding.set()
                await release.wait()
        return {"success": True}

    runtime.register_action_handler(ActionType.NOTIFY_IN_APP, _effect)
    queued: list[Any] = []
    runtime._spawn = queued.append  # type: ignore[method-assign]

    class _Valkey:
        async def set(self, *_a: Any, **_k: Any) -> Any:
            return True

    runtime._get_redis = _Valkey  # type: ignore[method-assign]
    org_id = uuid4()
    async with CelerySessionLocal() as db:
        db.add(Organization(id=org_id, name="runs", slug=uuid4().hex, is_active=True))
        await db.flush()
        record = AutomationRuleRecord(
            organization_id=org_id,
            name=f"rule-{uuid4().hex[:6]}",
            trigger_type="event",
            trigger_config={"event_pattern": "device.up"},
            actions=[_action(1), _action(2)],
            status="active",
            priority=0,
            cooldown_seconds=0,
            max_triggers_per_hour=100,
        )
        db.add(record)
        await db.commit()
        rule_id = record.id

    async def _run() -> Any:
        async with CelerySessionLocal() as db:
            return (
                await db.execute(
                    select(
                        AutomationRunRecord.status,
                        AutomationRunRecord.lease_token,
                        AutomationRunRecord.lease_until > func.now(),
                    ).where(AutomationRunRecord.rule_id == rule_id)
                )
            ).one()

    driver: asyncio.Task[Any] | None = None
    try:
        await runtime.process_event(
            "device.up", {"device": "sw1"}, event_id=uuid4().hex, event_org_id=str(org_id)
        )
        (drive,) = queued
        driver = asyncio.create_task(drive)
        await asyncio.wait_for(holding.wait(), 10)
        await asyncio.sleep(4.5)  # three leases with the pool's one connection held

        status, token, live = await _run()
        assert (status, live) == ("running", True), "the lease lapsed under the action"
        monkeypatch.setattr(db_module, "AsyncSessionLocal", CelerySessionLocal)
        elsewhere = type(automation_engine)()  # another process's recovery
        elsewhere._spawn = lambda _c: _c.close()  # type: ignore[method-assign]
        await elsewhere.recover_runs()
        assert await _run() == (("running", token, True))

        release.set()
        await asyncio.wait_for(driver, 20)
        await asyncio.gather(*runtime._abandoned, return_exceptions=True)
        assert effects == [1, 2]
        assert (await _run())[0] == "finished"
    finally:
        release.set()
        if driver is not None and not driver.done():
            driver.cancel()
            await asyncio.gather(driver, return_exceptions=True)
        await small.dispose()
        async with CelerySessionLocal() as db:
            await db.execute(
                delete(AutomationExecutionRecord).where(
                    AutomationExecutionRecord.rule_id == rule_id
                )
            )
            await db.execute(
                delete(AutomationRunRecord).where(AutomationRunRecord.rule_id == rule_id)
            )
            await db.execute(delete(AutomationRuleRecord).where(AutomationRuleRecord.id == rule_id))
            await db.execute(delete(Organization).where(Organization.id == org_id))
            await db.commit()


@pytest.mark.parametrize("given_up", ["the start", "the last check"])
async def test_a_hand_back_after_a_call_given_up_is_asked_through_the_lease_it_may_have_taken(
    db_session, world, monkeypatch, given_up
) -> None:
    """a start or a last check given up on after a sixth of the lease
    may still land and renew the lease. The hand-back that follows is asked while the
    lease that call may have taken lasts, not only the one measured from before it."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.9)
    await world.rule(_action(1))
    step = world.runtime._step_run
    renew = world.runtime._renew_for_action
    began: list[float] = []
    measured_from: list[float] = []

    class _Bound(automation._LeaseBound):
        def __init__(self, lease: list[float], until: float | None) -> None:
            measured_from.append(max(lease))
            super().__init__(lease, until)

    async def _slow_start(run_id: Any, token: Any, **values: Any) -> bool | None:
        if given_up == "the start" and values.get("action_started_at") and not began:
            began.append(time.monotonic())
            await asyncio.sleep(0.3)  # past a sixth of the lease: given up on
        return await step(run_id, token, **values)

    async def _slow_check(*args: Any) -> Any:
        if given_up == "the last check" and not began:
            began.append(time.monotonic())
            await asyncio.sleep(0.3)  # past a sixth of the lease: given up on
        return await renew(*args)

    monkeypatch.setattr(automation, "_LeaseBound", _Bound)
    world.runtime._step_run = _slow_start
    world.runtime._renew_for_action = _slow_check
    await world.deliver()
    await world.drain()
    world.runtime._step_run = step
    world.runtime._renew_for_action = renew
    await asyncio.gather(*world.runtime._abandoned, return_exceptions=True)

    (run,) = await _runs(db_session)
    assert (run.status, run.action_started_at, run.lease_token, world.effects) == (
        "running",
        None,
        None,
        [],
    )
    # Measured from when the call was given up, not from before it was sent.
    assert began and any(at >= began[0] + 0.1 for at in measured_from)


async def test_a_renewal_in_flight_as_the_action_ends_counts_for_its_result(
    db_session, world, monkeypatch
) -> None:
    """the keeper was cancelled while its renewal was in flight (the
    handler had just finished), and that call's end was never marked, so the result was
    asked only through the lease as measured before it. Here the database makes the
    renewal and its answer never comes; the handler ends; the result cannot reach the
    database until after that old bound and before the lease the renewal took ends.
    It is recorded, and the chain goes on."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 3.0)
    await world.rule(_action(1), _action(2))
    step = world.runtime._step_run
    renewed: list[float] = []
    writable = [float("inf")]
    release = asyncio.Event()

    async def _steps(run_id: Any, token: Any, **values: Any) -> bool | None:
        if not values and not renewed:
            made = await step(run_id, token)  # the database makes the renewal
            renewed.append(time.monotonic())
            try:
                await asyncio.sleep(10)  # and its answer never comes
            except asyncio.CancelledError:
                await release.wait()  # its cancelling outlasts the whole result
                raise
            return made
        if "next_action" in values and values.get("at_action") == 0:
            if time.monotonic() < writable[0]:
                return None  # the result cannot reach the database yet
        return await step(run_id, token, **values)

    async def _effect(params: dict[str, Any]) -> dict[str, Any]:
        world.effects.append(params["n"])
        if params["n"] == 1:
            while not renewed:
                await asyncio.sleep(0.01)
            # The renewal came a third of the lease after the last answered step, so
            # the lease as measured from that step ends with its margin at about
            # renewed + 2.5 s; the database holds the lease to renewed + 3 s.
            writable[0] = renewed[0] + 2.75
        return {"success": True}

    world.runtime._step_run = _steps
    world.runtime.register_action_handler(ActionType.NOTIFY_IN_APP, _effect)
    await world.deliver()
    await world.drain()
    world.runtime._step_run = step
    release.set()
    await asyncio.gather(*world.runtime._abandoned, return_exceptions=True)

    (run,) = await _runs(db_session)
    assert renewed and time.monotonic() >= writable[0]
    assert (run.status, world.effects) == ("finished", [1, 2])


async def test_a_renewal_that_lands_after_its_keeper_stopped_marks_its_end(
    world, monkeypatch
) -> None:
    """a renewal given up on, or cut off when its keeper stopped, is
    cancelled and left to finish; its cancelling can outlast the keeper, and the
    database can still make it. Its own end moves the lease mark."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.6)
    started, release = asyncio.Event(), asyncio.Event()

    async def _renewal(run_id: Any, token: Any, **values: Any) -> bool | None:
        started.set()
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            await release.wait()  # the call's cleanup outlasts the keeper
            raise
        return True

    world.runtime._step_run = _renewal
    began = time.monotonic()
    lease = [began, began]
    keeper = asyncio.create_task(world.runtime._keep_lease(uuid4(), uuid4(), lease))
    await started.wait()
    keeper.cancel()
    await asyncio.gather(keeper, return_exceptions=True)
    stopped = lease[1]
    await asyncio.sleep(0.05)
    released = time.monotonic()
    release.set()
    await asyncio.gather(*world.runtime._abandoned, return_exceptions=True)

    assert lease[1] >= released > stopped


async def test_a_run_keeps_its_bookkeeping_while_the_database_refuses_new_connections(
    monkeypatch,
) -> None:
    """the run path opened a new connection for every step, so a
    database that refuses new ones (its limit, or PgBouncer's pool, taken by other
    work) left a finished action's result unrecorded, and recovery then closed the run.
    The run path's reserved connections are opened once and held: with every new
    connection refused, a chain is admitted, runs, and is recorded on them."""
    import asyncpg
    from sqlalchemy import delete, event
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    import app.services.automation as automation
    from app.core.config import settings
    from app.db.session import CelerySessionLocal, build_run_engine, reserve_run_connections

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 1.5)
    engine = build_run_engine(str(settings.DATABASE_URL), reserved=2)
    monkeypatch.setattr(
        db_module,
        "run_session_factory",
        async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False),
    )
    monkeypatch.setattr(db_module, "AsyncSessionLocal", CelerySessionLocal)
    refused = [False]
    tried: list[int] = []

    @event.listens_for(engine.sync_engine, "do_connect")
    def _limit(*_args: Any) -> None:
        if refused[0]:
            tried.append(1)
            raise asyncpg.exceptions.TooManyConnectionsError("sorry, too many clients already")

    runtime = type(automation_engine)()
    runtime._check_throttle = AsyncMock(return_value=True)  # type: ignore[method-assign]
    effects: list[int] = []

    async def _effect(params: dict[str, Any]) -> dict[str, Any]:
        effects.append(params["n"])
        await asyncio.sleep(0.6)  # past a lease renewal
        return {"success": True}

    runtime.register_action_handler(ActionType.NOTIFY_IN_APP, _effect)
    queued: list[Any] = []
    runtime._spawn = queued.append  # type: ignore[method-assign]

    class _Valkey:
        async def set(self, *_a: Any, **_k: Any) -> Any:
            return True

    runtime._get_redis = _Valkey  # type: ignore[method-assign]
    org_id = uuid4()
    async with CelerySessionLocal() as db:
        db.add(Organization(id=org_id, name="runs", slug=uuid4().hex, is_active=True))
        await db.flush()
        record = AutomationRuleRecord(
            organization_id=org_id,
            name=f"rule-{uuid4().hex[:6]}",
            trigger_type="event",
            trigger_config={"event_pattern": "device.up"},
            actions=[_action(1), _action(2)],
            status="active",
            priority=0,
            cooldown_seconds=0,
            max_triggers_per_hour=100,
        )
        db.add(record)
        await db.commit()
        rule_id = record.id

    try:
        assert await reserve_run_connections() == 2
        refused[0] = True  # from here on, the database takes no new connection

        await runtime.process_event(
            "device.up", {"device": "sw1"}, event_id=uuid4().hex, event_org_id=str(org_id)
        )
        (drive,) = queued
        await asyncio.wait_for(drive, 20)
        await asyncio.gather(*runtime._abandoned, return_exceptions=True)

        assert effects == [1, 2]
        async with CelerySessionLocal() as db:
            status = (
                await db.execute(
                    select(AutomationRunRecord.status).where(AutomationRunRecord.rule_id == rule_id)
                )
            ).scalar_one()
        assert status == "finished"
        # Kept for the runs that come next: still held, none opened while refused.
        assert await reserve_run_connections() == 2
    finally:
        refused[0] = False
        await engine.dispose()
        async with CelerySessionLocal() as db:
            await db.execute(
                delete(AutomationExecutionRecord).where(
                    AutomationExecutionRecord.rule_id == rule_id
                )
            )
            await db.execute(
                delete(AutomationRunRecord).where(AutomationRunRecord.rule_id == rule_id)
            )
            await db.execute(delete(AutomationRuleRecord).where(AutomationRuleRecord.id == rule_id))
            await db.execute(delete(Organization).where(Organization.id == org_id))
            await db.commit()


async def test_every_recovery_pass_keeps_the_reserved_connections_open(monkeypatch) -> None:
    """The reserved connections are opened again, or checked, on every recovery pass: an
    idle timeout (PgBouncer's) or a database restart drops them, and a run would first
    need a new one when the database may refuse it."""
    import app.services.automation as automation

    passes: list[int] = []

    async def _reserve() -> int:
        passes.append(1)
        return 2

    monkeypatch.setattr(db_module, "reserve_run_connections", _reserve)
    monkeypatch.setattr(automation, "RUN_RECOVERY_SECONDS", 0.01)
    runtime = type(automation_engine)()
    runtime.recover_runs = AsyncMock()  # type: ignore[method-assign]
    runtime._running = True
    looping = asyncio.create_task(runtime._recover_forever())
    await asyncio.sleep(0.1)
    runtime._running = False
    await asyncio.wait_for(looping, 2)

    assert len(passes) >= 2
    assert runtime.recover_runs.await_count == len(passes)


def test_behind_pgbouncer_the_run_path_has_a_pool_of_its_own() -> None:
    """The reserved connections alone do not reserve server connections behind
    PgBouncer (transaction pooling: every transaction takes one from the pool of its
    database alias). The run path's alias has a pool of its own, the max tier names it,
    and the run engine connects to it."""
    import configparser
    import pathlib

    from app.core.config import Settings

    root = pathlib.Path(__file__).resolve().parents[3]
    ini = configparser.ConfigParser(inline_comment_prefixes=(";",))
    ini.read(root / "docker" / "pgbouncer" / "pgbouncer.ini", encoding="utf-8")
    runs = dict(part.split("=", 1) for part in ini["databases"]["freesdn_runs"].split())
    main = dict(part.split("=", 1) for part in ini["databases"]["freesdn"].split())
    assert runs["dbname"] == main["dbname"] and runs["host"] == main["host"]
    assert int(runs["pool_size"]) >= 2

    assert "RUN_DB_NAME=freesdn_runs" in (root / ".env.max.example").read_text(encoding="utf-8")
    assert "RUN_DB_NAME: ${RUN_DB_NAME:-}" in (root / "docker-compose.yml").read_text(
        encoding="utf-8"
    )

    url = "postgresql+asyncpg://freesdn:pw@pgbouncer:6432/freesdn"
    pooled = Settings(DATABASE_URL=url, RUN_DB_NAME="freesdn_runs")
    assert pooled.run_database_url == "postgresql+asyncpg://freesdn:pw@pgbouncer:6432/freesdn_runs"
    assert Settings(DATABASE_URL=url, RUN_DB_NAME="").run_database_url == url


async def test_a_stop_lets_attempts_given_up_on_finish_cancelling() -> None:
    """attempts given up on were left cancelling when the
    runtime stopped, and the pools closed under them. A stop waits for them, within a
    short bound."""
    runtime = type(automation_engine)()
    finished: list[int] = []

    async def _slow() -> None:
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            await asyncio.sleep(0.05)  # its cleanup takes a moment
            finished.append(1)
            raise

    assert await runtime._within(_slow(), 0.01) is None
    assert runtime._abandoned and not finished
    await runtime.stop()

    assert finished == [1]


async def test_no_driver_starts_once_a_stop_has_begun(monkeypatch) -> None:
    """an event already in flight could start a driver after
    a stop had taken its list of drivers, and that driver outlived the stop. Once a stop
    has begun nothing new is driven; the run stays recorded for the next start."""
    runtime = type(automation_engine)()
    driven: list[object] = []

    async def _drive(run_id: object) -> None:
        driven.append(run_id)

    async def _slow_to_cancel() -> None:
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            await asyncio.sleep(0.05)  # the stop waits here, past its list of drivers
            raise

    async def _no_recovery() -> None:
        await asyncio.sleep(3600)

    monkeypatch.setattr(runtime, "_drive", _drive)
    monkeypatch.setattr(runtime, "_recover_forever", _no_recovery)
    runtime._spawn(_slow_to_cancel())
    stopping = asyncio.create_task(runtime.stop())
    await asyncio.sleep(0.01)

    runtime._spawn(runtime._drive(uuid4()))  # the event in flight, its run recorded
    await stopping
    await asyncio.sleep(0.01)

    assert driven == []
    assert not runtime._drivers

    await runtime.start()
    try:
        runtime._spawn(runtime._drive("after a start"))
        await asyncio.sleep(0.01)
        assert driven == ["after a start"]
    finally:
        await runtime.stop()


async def test_a_failed_reservation_check_leaves_the_recovery_loop_running(monkeypatch) -> None:
    """a failure while the reserved connections were checked
    or handed back ended the recovery loop, and no run was recovered after it."""
    import app.services.automation as automation

    passes: list[int] = []

    async def _reserve() -> int:
        passes.append(1)
        if len(passes) == 1:
            raise RuntimeError("the pool could not take a connection back")
        return 2

    monkeypatch.setattr(db_module, "reserve_run_connections", _reserve)
    monkeypatch.setattr(automation, "RUN_RECOVERY_SECONDS", 0.01)
    runtime = type(automation_engine)()
    runtime.recover_runs = AsyncMock()  # type: ignore[method-assign]
    runtime._running = True
    looping = asyncio.create_task(runtime._recover_forever())
    await asyncio.sleep(0.1)
    runtime._running = False
    await asyncio.wait_for(looping, 2)

    assert len(passes) >= 2
    assert runtime.recover_runs.await_count == len(passes)


async def test_a_reserved_connection_not_handed_back_leaves_the_others(monkeypatch) -> None:
    """one reserved connection that could not be handed back
    to the pool left the next ones checked out and raised out of the reservation."""
    from sqlalchemy.ext.asyncio import AsyncConnection, AsyncSession, async_sessionmaker

    from app.core.config import settings
    from app.db.session import build_run_engine, reserve_run_connections

    engine = build_run_engine(str(settings.DATABASE_URL), reserved=2)
    monkeypatch.setattr(
        db_module,
        "run_session_factory",
        async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False),
    )
    real_close = AsyncConnection.close
    failed: list[Any] = []
    closed: list[Any] = []

    async def _close(self: Any) -> None:
        if not failed:
            failed.append(self)
            raise RuntimeError("could not hand it back")
        closed.append(self)
        await real_close(self)

    monkeypatch.setattr(AsyncConnection, "close", _close)
    try:
        assert await reserve_run_connections() == 2
        assert len(failed) == 1 and len(closed) == 1
        assert engine.pool.checkedin() == 1
    finally:
        monkeypatch.setattr(AsyncConnection, "close", real_close)
        for connection in failed:
            await real_close(connection)
        await engine.dispose()


def test_compose_passes_the_run_pool_settings() -> None:
    """the run pool's sizes were not passed to the containers,
    so an operator's env file could not change them."""
    import pathlib

    root = pathlib.Path(__file__).resolve().parents[3]
    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    assert "RUN_DB_RESERVED: ${RUN_DB_RESERVED:-2}" in compose
    assert "RUN_DB_MAX_OVERFLOW: ${RUN_DB_MAX_OVERFLOW:-20}" in compose


@pytest.mark.parametrize(
    ("lease", "connect", "stalls"),
    [
        pytest.param(6, 0.3, 2, id="given back during the first attempt"),
        # given back during the second attempt, whose stalled
        # connect left less of the bound than a pause: the pause ran the bound out.
        pytest.param(30, 1.5, 3, id="given back during a later attempt"),
    ],
)
async def test_a_result_asked_at_shutdown_gets_a_reserved_connection_given_back(
    monkeypatch, lease: int, connect: float, stalls: int
) -> None:
    """with both reserved connections in use, the result's write
    opened an overflow connection whose connect was bounded only by its own ten seconds.
    At shutdown the result is asked once more within ten seconds, all spent on a connect
    that did not answer, while a reserved connection came back at once; recovery then
    closed the run. The run engine's connects are bounded far below that window, so
    the attempt after it gets the connection given back."""
    from sqlalchemy import delete, event
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    import app.services.automation as automation
    from app.core.config import settings
    from app.db.session import CelerySessionLocal, build_run_engine, reserve_run_connections

    # Scaled down: a final window of lease / 6 seconds, a connect bound of ``connect``.
    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", lease)
    monkeypatch.setattr(db_module, "RUN_DB_CONNECT_TIMEOUT", connect)
    engine = build_run_engine(str(settings.DATABASE_URL), reserved=2)
    monkeypatch.setattr(
        db_module,
        "run_session_factory",
        async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False),
    )
    monkeypatch.setattr(db_module, "AsyncSessionLocal", CelerySessionLocal)

    async def _silent(_reader: Any, _writer: Any) -> None:
        await asyncio.sleep(3600)

    black_hole = await asyncio.start_server(_silent, "127.0.0.1", 0)
    port = black_hole.sockets[0].getsockname()[1]
    stall = [False]
    stalled: list[int] = []

    @event.listens_for(engine.sync_engine, "do_connect")
    def _unanswered(_dialect: Any, _record: Any, _cargs: Any, cparams: Any) -> None:
        if stall[0]:
            stalled.append(1)
            cparams["host"], cparams["port"] = "127.0.0.1", port

    runtime = type(automation_engine)()
    runtime._check_throttle = AsyncMock(return_value=True)  # type: ignore[method-assign]
    held: list[Any] = []

    async def _effect(params: dict[str, Any]) -> dict[str, Any]:
        if params["n"] == 1:
            # Two other writes take both reserved connections; a new one gets no answer.
            held.extend([await engine.connect(), await engine.connect()])
            stall[0] = True
        return {"success": True}

    runtime.register_action_handler(ActionType.NOTIFY_IN_APP, _effect)
    queued: list[Any] = []
    runtime._spawn = queued.append  # type: ignore[method-assign]

    class _Valkey:
        async def set(self, *_a: Any, **_k: Any) -> Any:
            return True

    runtime._get_redis = _Valkey  # type: ignore[method-assign]
    org_id = uuid4()
    async with CelerySessionLocal() as db:
        db.add(Organization(id=org_id, name="runs", slug=uuid4().hex, is_active=True))
        await db.flush()
        record = AutomationRuleRecord(
            organization_id=org_id,
            name=f"rule-{uuid4().hex[:6]}",
            trigger_type="event",
            trigger_config={"event_pattern": "device.up"},
            actions=[_action(1), _action(2)],
            status="active",
            priority=0,
            cooldown_seconds=0,
            max_triggers_per_hour=100,
        )
        db.add(record)
        await db.commit()
        rule_id = record.id

    try:
        assert await reserve_run_connections() == 2
        await runtime.process_event(
            "device.up", {"device": "sw1"}, event_id=uuid4().hex, event_org_id=str(org_id)
        )
        (drive,) = queued
        driver = asyncio.ensure_future(drive)
        for _ in range(500):  # the result's write waits on a connect that does not answer
            if stalled:
                break
            await asyncio.sleep(0.01)
        assert stalled
        driver.cancel()  # shutdown, mid-attempt
        for _ in range(1000):  # the final asks' connects: the first, or a later one too
            if len(stalled) >= stalls:
                break
            await asyncio.sleep(0.01)
        assert len(stalled) >= stalls
        await asyncio.sleep(0.05 * connect / 0.3)
        for connection in held:  # the other writes end: both reserved connections back
            await connection.close()
        held.clear()
        await asyncio.gather(driver, return_exceptions=True)
        await asyncio.gather(*runtime._abandoned, return_exceptions=True)

        async with CelerySessionLocal() as db:
            run = (
                await db.execute(
                    select(AutomationRunRecord).where(AutomationRunRecord.rule_id == rule_id)
                )
            ).scalar_one()
        # The first action's result is recorded: the run stands at the next action.
        assert (run.next_action, run.action_started_at) == (1, None)
    finally:
        stall[0] = False
        for connection in held:
            await connection.close()
        black_hole.close()
        await engine.dispose()
        async with CelerySessionLocal() as db:
            await db.execute(
                delete(AutomationExecutionRecord).where(
                    AutomationExecutionRecord.rule_id == rule_id
                )
            )
            await db.execute(
                delete(AutomationRunRecord).where(AutomationRunRecord.rule_id == rule_id)
            )
            await db.execute(delete(AutomationRuleRecord).where(AutomationRuleRecord.id == rule_id))
            await db.execute(delete(Organization).where(Organization.id == org_id))
            await db.commit()


def test_behind_pgbouncer_the_run_path_has_client_slots_of_its_own() -> None:
    """both aliases shared PgBouncer's 200 client slots, so
    after a PgBouncer restart (or an idle client dropped) the main workload reconnecting
    could take them all before the run engine reconnected, and a finished action's
    result could not be written. Each alias has client slots of its own: the main one
    is capped, the run one keeps at least the reserved connections of every API worker
    of the max tier, run twice over (the HA deployment). PgBouncer 1.26.1 enforces the
    per-alias cap (checked on the build host, 2026-12-12: the second client of an alias
    capped at one was refused)."""
    import configparser
    import pathlib

    from app.core.config import Settings

    root = pathlib.Path(__file__).resolve().parents[3]
    ini = configparser.ConfigParser(inline_comment_prefixes=(";",))
    ini.read(root / "docker" / "pgbouncer" / "pgbouncer.ini", encoding="utf-8")
    runs = dict(part.split("=", 1) for part in ini["databases"]["freesdn_runs"].split())
    main = dict(part.split("=", 1) for part in ini["databases"]["freesdn"].split())
    total = int(ini["pgbouncer"]["max_client_conn"])
    main_cap = int(main["max_db_client_connections"])
    runs_cap = int(runs["max_db_client_connections"])

    assert main_cap + runs_cap <= total
    env = (root / ".env.max.example").read_text(encoding="utf-8")
    workers = int(
        next(line for line in env.splitlines() if line.startswith("WEB_CONCURRENCY="))[16:]
    )
    # As shipped (the test suite itself holds none: RUN_DB_RESERVED=0).
    reserved = Settings.model_fields["RUN_DB_RESERVED"].default
    assert reserved >= 2
    assert f"RUN_DB_RESERVED: ${{RUN_DB_RESERVED:-{reserved}}}" in (
        root / "docker-compose.yml"
    ).read_text(encoding="utf-8")
    assert runs_cap >= 2 * workers * reserved
    # every API process's run engine at its largest
    # (its reserved connections and its overflow) reconnects at once after a restart.
    overflow = Settings.model_fields["RUN_DB_MAX_OVERFLOW"].default
    assert f"RUN_DB_MAX_OVERFLOW: ${{RUN_DB_MAX_OVERFLOW:-{overflow}}}" in (
        root / "docker-compose.yml"
    ).read_text(encoding="utf-8")
    assert runs_cap >= 2 * workers * (reserved + overflow)


def test_behind_pgbouncer_a_failed_login_is_retried_within_a_stop_s_window() -> None:
    """after a failed server login (PostgreSQL
    restarting), PgBouncer waits ``server_login_retry`` before it tries again, 15 s
    unless set, and every client queued meanwhile waits with it: longer than the stop's
    window (a sixth of the lease), so a run being stopped could not hand itself back.
    The wait and a reconnect (the run engine's connect bound) fit in that window."""
    import configparser
    import pathlib

    from app.db.session import RUN_DB_CONNECT_TIMEOUT
    from app.services import automation

    root = pathlib.Path(__file__).resolve().parents[3]
    ini = configparser.ConfigParser(inline_comment_prefixes=(";",))
    ini.read(root / "docker" / "pgbouncer" / "pgbouncer.ini", encoding="utf-8")
    retry = float(ini["pgbouncer"]["server_login_retry"])

    assert retry + RUN_DB_CONNECT_TIMEOUT < automation.RUN_LEASE_SECONDS / 6


def test_direct_postgres_has_room_for_every_pool() -> None:
    """without PgBouncer the app
    connects to PostgreSQL as its owner, so no reserved slot can keep room for the
    run engine, and after a restart every pool reconnects at once. The bundled
    PostgreSQL takes enough connections for every pool at its largest (the HA
    overlay's second API too), so the run engine's held connections find a slot."""
    import pathlib
    import re

    root = pathlib.Path(__file__).resolve().parents[3]
    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    named = re.search(r'"max_connections=\$\{POSTGRES_MAX_CONNECTIONS:-(\d+)\}"', compose)
    assert named, "the bundled PostgreSQL names its max_connections"
    limit = int(named.group(1))
    # A hot standby refuses fewer connections than its primary.
    setting = f"${{POSTGRES_MAX_CONNECTIONS:-{limit}}}"
    ha = (root / "docker-compose.ha.yml").read_text(encoding="utf-8")
    assert f"POSTGRES_MAX_CONNECTIONS: {setting}" in ha
    standby = (root / "docker" / "postgres" / "standby-entrypoint.sh").read_text(encoding="utf-8")
    # At least this setting: its own last limit or its primary's when higher (SORT rows
    # 7 and 8; scripts/tests/test_database_runtime_upgrade.sh, section 7).
    assert f'local floor="{setting}"' in standby
    assert standby.count("limit=$(start_limit)") == 2
    assert standby.count('postgres -c "max_connections=${limit}"') == 2
    assert standby.count("exec docker-entrypoint.sh") == 2

    installer = _install_config()
    checked = []
    for tier in ("lite", "pro", "max"):
        env = {
            key.strip(): value.split("#", 1)[0].strip()
            for key, _, value in (
                line.partition("=")
                for line in (root / f".env.{tier}.example").read_text(encoding="utf-8").splitlines()
                if "=" in line and not line.lstrip().startswith("#")
            )
        }
        if env.get("DB_HOST", "postgres") == "pgbouncer":
            continue  # its own limits: test_behind_pgbouncer_...
        checked.append(tier)
        # The installer's estimate (scripts/install_config.py): both APIs' pools at
        # their largest, five sessions per worker slot, the rest. A fresh file fits
        # the default; an upgraded one that does not gains its own limit
        # (test_an_upgraded_max_without_pgbouncer_gets_a_limit_that_holds_its_pools).
        need = installer.postgres_connections_needed(env)
        assert need <= limit == installer.DEFAULT_POSTGRES_CONNECTIONS, (tier, need, limit)
        assert installer.backfilled_settings(env) == {}
    assert checked == ["lite", "pro"]


# ── release gate 03, ───────────────────────────────────────────────


@pytest.mark.parametrize("lease", [60, 6])
@pytest.mark.parametrize("left", [10.0, 6.0, 5.0, 4.0, 1.5, 1.0, 0.5, 0.01, 0.0])
def test_a_pause_between_attempts_leaves_a_last_attempt_its_share(
    monkeypatch, lease: int, left: float
) -> None:
    """a pause never runs into the last sixtieth of
    the lease a last attempt needs, and never past the bound."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", lease)
    left = left * lease / 60
    pause = automation._retry_pause(left)
    share = automation._reconnect_share()

    assert 0 <= pause <= min(left, lease / 20)
    if left > lease / 60:
        assert left - pause >= lease / 60 - 1e-9
    # (High 1): the next attempt keeps a reconnect's share when there is one.
    if left > share:
        assert left - pause >= share - 1e-9
        # (High 2): and the pause is no more than a twentieth of what is left.
        assert pause <= left / 20 + 1e-9


async def test_a_stop_waits_for_the_recovery_loop_to_finish_cancelling() -> None:
    """a stop cancelled the recovery loop and went
    on, so the loop could still be handing back reserved connections while the pools
    were disposed."""
    runtime = type(automation_engine)()
    finished: list[int] = []

    async def _recovering() -> None:
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            await asyncio.sleep(0.05)  # a hand-back still under way
            finished.append(1)
            raise

    runtime._recovery = asyncio.ensure_future(_recovering())
    await asyncio.sleep(0)

    await runtime.stop()

    assert finished == [1]
    assert runtime._recovery is None


def _install_config() -> Any:
    import importlib.util
    import pathlib

    path = pathlib.Path(__file__).resolve().parents[3] / "scripts" / "install_config.py"
    spec = importlib.util.spec_from_file_location("freesdn_install_config", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_installer_knows_the_stack_pool_defaults() -> None:
    """The installer sizes PostgreSQL from an environment file's pool settings, with
    the stack's defaults for those it does not name: they are compose's (and the
    application's, for the run engine)."""
    import pathlib
    import re

    from app.core.config import Settings

    installer = _install_config()
    compose = (pathlib.Path(__file__).resolve().parents[3] / "docker-compose.yml").read_text(
        encoding="utf-8"
    )
    for key, default in installer.POOL_DEFAULTS.items():
        found = set(re.findall(r"\$\{" + key + r":-(\d+)\}", compose))
        assert found == {str(default)}, (key, found)
    for key in ("RUN_DB_RESERVED", "RUN_DB_MAX_OVERFLOW"):
        assert Settings.model_fields[key].default == installer.POOL_DEFAULTS[key]
    assert f"POSTGRES_MAX_CONNECTIONS:-{installer.DEFAULT_POSTGRES_CONNECTIONS}}}" in compose


def test_an_upgraded_max_without_pgbouncer_gets_a_limit_that_holds_its_pools() -> None:
    """a Max install upgraded while connecting
    straight to PostgreSQL needs about a thousand connections with HA, far above the
    default 400. The installer gives such a file a limit that holds them."""
    import pathlib

    root = pathlib.Path(__file__).resolve().parents[3]
    installer = _install_config()
    env = {
        key.strip(): value
        for key, _, value in (
            line.partition("=")
            for line in (root / ".env.max.example").read_text(encoding="utf-8").splitlines()
            if "=" in line and not line.lstrip().startswith("#")
        )
    }
    env["DB_HOST"], env["DB_PORT"] = "postgres", "5432"
    need = installer.postgres_connections_needed(env)
    assert need > installer.DEFAULT_POSTGRES_CONNECTIONS

    limit = int(installer.backfilled_settings(env)["POSTGRES_MAX_CONNECTIONS"])

    assert need <= limit < need + 100


def test_the_api_stops_before_the_pooler_and_the_standby_reads_the_tuning_file() -> None:
    """no API depended on PgBouncer, so Compose could
    stop the pooler (15 s) while an API (40 s) was still recording runs through it. And
    the limit compose passes is a floor: a cluster configured for more keeps it, on the
    standby too (it starts with the primary's tuning file)."""
    import pathlib

    import yaml

    root = pathlib.Path(__file__).resolve().parents[3]
    base = yaml.safe_load((root / "docker-compose.yml").read_text(encoding="utf-8"))
    ha = yaml.safe_load((root / "docker-compose.ha.yml").read_text(encoding="utf-8"))
    for service in (base["services"]["api"], ha["services"]["api-2"]):
        pooler = service["depends_on"]["pgbouncer"]
        assert pooler["required"] is False
        assert pooler["condition"] == "service_healthy"
    assert (
        "./docker/postgres/custom.conf:/etc/postgresql/conf.d/custom.conf:ro"
        in (ha["services"]["postgres-standby"]["volumes"])
    )
    entrypoint = (root / "docker" / "postgres" / "runtime-entrypoint.sh").read_text(
        encoding="utf-8"
    )
    assert 'postgres -C max_connections -D "$PGDATA"' in entrypoint
    assert "(( 10#$configured > 10#$floor ))" in entrypoint


# ── release gate 03, ───────────────────────────────────────────────


@pytest.mark.parametrize("lease", [60, 6])
@pytest.mark.parametrize("left", [20.0, 10.0, 4.0, 2.0, 1.0, 0.5, 0.01, 0.0])
def test_an_attempt_leaves_time_for_another(monkeypatch, lease: int, left: float) -> None:
    """an attempt takes no more than a sixth of the
    lease, and no more than half of what is left down to a last attempt's share."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", lease)
    left = left * lease / 60
    bound = automation._attempt_bound(left)
    share = automation._reconnect_share()

    assert 0 <= bound <= min(left, lease / 6)
    # Half of what is left, but never less than a reconnect's share.
    assert bound <= max(left / 2, share) + 1e-9
    assert bound >= min(left, share) - 1e-9


@pytest.mark.parametrize(
    "reconnect",
    [0.0, 1.2 / 60, 2.5 / 60],
    ids=["answered at once", "a 1.2 s reconnect", "a 2.5 s reconnect"],
)
@pytest.mark.parametrize("step", ["a result", "a hand-back"])
async def test_a_stalled_attempt_leaves_time_for_another(
    monkeypatch, step: str, reconnect: float
) -> None:
    """an attempt that checked out an existing
    connection whose pre-ping stalled took a stop's whole last bound, while another
    reserved connection was back; the result (or hand-back) went unrecorded. The first
    attempt here stalls; the next one, on another connection, answers. (High
    1): it answers after a reconnect (1.2 s or 2.5 s at the shipped lease, within the
    run engine's 3 s connect bound): the pause before it leaves the next attempt a
    reconnect's share, and the attempt is not cut below it."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 6)
    runtime = type(automation_engine)()
    attempts: list[float] = []

    async def _step_run(_run_id: Any, _token: Any, **_values: Any) -> bool:
        attempts.append(time.monotonic())
        if len(attempts) == 1:
            await asyncio.sleep(3600)  # the stalled pre-ping
        await asyncio.sleep(reconnect * automation.RUN_LEASE_SECONDS)
        return True

    monkeypatch.setattr(runtime, "_step_run", _step_run)
    lease = [time.monotonic(), 0.0]
    until = time.monotonic() + automation._stop_bound()  # a stop's last bound
    if step == "a result":
        done = await runtime._record_result_until(
            uuid4(),
            uuid4(),
            lease,
            at_action=0,
            until=until,
            results=[],
            next_action=1,
            action_started_at=None,
        )
    else:
        done = await runtime._step_until_lapse(uuid4(), uuid4(), lease, until=until, renew=False)

    assert done is True
    assert len(attempts) == 2 and attempts[1] < until
    await runtime.stop()  # the stalled attempt finishes cancelling


async def test_a_delayed_run_waking_while_a_stop_waits_for_recovery_is_not_driven(
    monkeypatch,
) -> None:
    """the stop waited for the recovery loop to finish
    cancelling before it cancelled the drivers, and a delayed run that woke meanwhile
    entered its handler, only to be cancelled (recovery then closed as interrupted an
    action that did nothing). The drivers are cancelled with the recovery loop."""
    runtime = type(automation_engine)()
    driven: list[object] = []

    async def _drive(run_id: object) -> None:
        driven.append(run_id)

    async def _recovering() -> None:
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            await asyncio.sleep(0.2)  # its hand-back, held open
            raise

    async def _wakes_later() -> None:  # what _wake_later does, a short delay
        await asyncio.sleep(0.05)
        await runtime._drive(uuid4())

    monkeypatch.setattr(runtime, "_drive", _drive)
    runtime._recovery = asyncio.ensure_future(_recovering())
    runtime._spawn(_wakes_later())
    await asyncio.sleep(0)

    await runtime.stop()
    await asyncio.sleep(0.1)

    assert driven == []
    assert not runtime._drivers


@pytest.mark.parametrize("when", ["before the last check", "during the last check"])
async def test_no_handler_is_entered_once_a_stop_has_begun(monkeypatch, when: str) -> None:
    """a driver already past its claim could still
    enter its handler once a stop had begun. Its last check now refuses: the action is
    marked missed (the driver hands the run back from it), never entered."""
    from types import SimpleNamespace

    runtime = type(automation_engine)()
    asked: list[object] = []

    async def _renew(run_id: Any, _token: Any, _selected: Any) -> str:
        asked.append(run_id)
        if when == "during the last check":
            runtime._stopping = True
        return "renewed"

    monkeypatch.setattr(runtime, "_renew_for_action", _renew)
    if when == "before the last check":
        runtime._stopping = True
    missed, entered = [False], [False]
    selected = SimpleNamespace(organization_id=uuid4(), id=uuid4())
    tokens = (
        runtime._execution_authority.set(selected),  # type: ignore[arg-type]
        runtime._run_hold.set((uuid4(), uuid4(), [time.monotonic(), 0.0])),
        runtime._hold_missed.set(missed),
        runtime._hold_entered.set(entered),
    )
    try:
        assert await runtime._authorize_action() is False
    finally:
        runtime._hold_entered.reset(tokens[3])
        runtime._hold_missed.reset(tokens[2])
        runtime._run_hold.reset(tokens[1])
        runtime._execution_authority.reset(tokens[0])

    assert missed == [True] and entered == [False]
    assert len(asked) == (0 if when == "before the last check" else 1)


@pytest.mark.parametrize("step", ["a history row", "the last check"])
async def test_a_runs_bookkeeping_that_locks_a_rule_waits_on_it_briefly(
    monkeypatch, step: str
) -> None:
    """behind PgBouncer every waiting transaction
    holds one of the run alias's few server connections, and finishes waiting on a rule
    row held elsewhere took them all for up to the statement timeout. Each run
    transaction that locks a rule or organization row first bounds its lock waits."""
    from types import SimpleNamespace

    import app.services.automation as automation

    runtime = type(automation_engine)()
    statements: list[str] = []

    class _Session:
        async def execute(self, statement: Any, *_args: Any, **_kwargs: Any) -> Any:
            statements.append(str(statement))
            raise RuntimeError("the database stops here")

        async def rollback(self) -> None:
            return None

    @asynccontextmanager
    async def _session():
        yield _Session()

    monkeypatch.setattr(automation, "_run_sessions", lambda: _session)
    if step == "a history row":
        assert await runtime._record_run(uuid4()) is False
    else:
        selected = SimpleNamespace(organization_id=uuid4(), id=uuid4())
        assert await runtime._renew_for_action(uuid4(), uuid4(), selected) is None  # type: ignore[arg-type]

    assert statements and statements[0].startswith("SET LOCAL lock_timeout")


async def test_a_runs_lock_wait_gives_up_on_postgresql(monkeypatch) -> None:
    """The bound holds on PostgreSQL itself: a lock held by another transaction is
    waited on for a six-hundredth of the lease (here 10 ms), then the statement gives
    up."""
    from sqlalchemy import text

    import app.services.automation as automation
    from app.db.session import create_test_engine

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 6)
    engine = create_test_engine()
    key = 0x6A7303  # an advisory lock only this test takes
    try:
        async with engine.connect() as holder, holder.begin():
            await holder.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": key})
            async with engine.connect() as waiter, waiter.begin():
                await waiter.execute(automation._lock_wait_sql())
                started = time.monotonic()
                with pytest.raises(Exception) as gave_up:
                    await waiter.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": key})
                waited = time.monotonic() - started
    finally:
        await engine.dispose()

    assert "lock timeout" in str(gave_up.value)
    assert waited < 2


async def test_a_delayed_run_that_wakes_once_a_stop_has_begun_waits_for_the_next_start(
    monkeypatch,
) -> None:
    """a delay that ends once a stop has begun drives
    nothing; the run stays recorded for the next start."""
    runtime = type(automation_engine)()
    driven: list[object] = []

    async def _drive(run_id: object) -> None:
        driven.append(run_id)

    monkeypatch.setattr(runtime, "_drive", _drive)
    runtime._stopping = True
    await runtime._wake_later(uuid4(), 0)

    runtime._stopping = False
    await runtime._wake_later(uuid4(), 0)
    assert len(driven) == 1


# ── release gate 03, ───────────────────────────────────────────────


def test_a_reconnect_s_share_holds_the_run_engine_s_connect_bound() -> None:
    """The share each next attempt keeps covers the
    run engine's connect bound at the shipped lease, with time for an answer."""
    import app.services.automation as automation
    from app.db.session import RUN_DB_CONNECT_TIMEOUT

    assert automation._reconnect_share() >= RUN_DB_CONNECT_TIMEOUT + 1


@pytest.mark.parametrize(
    "left",
    [70.0, 30.0, 18.0, 15.0, 12.0],
    ids=["a lease", "a long bound", "a stop's bound", "a short bound", "a shorter one"],
)
def test_an_attempt_after_a_stalled_one_waits_out_a_busy_pool(left: float) -> None:
    """after a first attempt that stalled through its
    bound, the next ones had four seconds, less than the run pool's five-second wait for
    a connection: a busy pool that would hand one over in 4.2 s saw each attempt give up
    and queue again at the back. The share each attempt keeps holds a full wait and
    time to be answered, and so does the attempt after a stalled one."""
    import app.services.automation as automation
    from app.db.session import RUN_DB_POOL_TIMEOUT

    share = automation._reconnect_share()
    assert share >= RUN_DB_POOL_TIMEOUT + 0.5
    left -= automation._attempt_bound(left)  # stalled through its bound
    left -= automation._retry_pause(left)
    if left >= share:
        assert automation._attempt_bound(left) >= share - 1e-9


async def test_queued_lock_waits_leave_the_run_pool_to_a_result_in_time() -> None:
    """behind PgBouncer the run alias has few server
    connections, and transactions queued behind a rule row held elsewhere each waited
    two seconds before giving up, holding them ahead of a stopping worker's result. A
    pool of two connections stands for the alias's server pool here: six waiters queue
    on a held lock, and a result's statement on the same pool is answered within a
    sixtieth of the lease (each waiter gives up within a six-hundredth)."""
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine

    import app.services.automation as automation
    from app.core.config import settings
    from app.db.session import create_test_engine

    holding = create_test_engine()
    pool = create_async_engine(
        str(settings.DATABASE_URL), pool_size=2, max_overflow=0, pool_timeout=60
    )
    key = 0x6A7304  # an advisory lock only this test takes

    async def _waiter() -> str:
        try:
            async with pool.connect() as conn, conn.begin():
                await conn.execute(automation._lock_wait_sql())
                await conn.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": key})
        except Exception as exc:
            return "gave up" if "lock timeout" in str(exc) else type(exc).__name__
        return "locked"

    try:
        async with holding.connect() as holder, holder.begin():
            await holder.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": key})
            waiters = [asyncio.create_task(_waiter()) for _ in range(6)]
            async with asyncio.timeout(10):
                while pool.sync_engine.pool.checkedout() < 2:  # type: ignore[attr-defined]
                    await asyncio.sleep(0.01)
            started = time.monotonic()
            async with pool.connect() as conn:
                await conn.execute(text("SELECT 1"))
            answered = time.monotonic() - started
            outcomes = await asyncio.gather(*waiters)
    finally:
        await pool.dispose()
        await holding.dispose()

    assert outcomes == ["gave up"] * 6
    assert answered < automation.RUN_LEASE_SECONDS / 60


async def test_once_automation_intake_stops_a_delay_that_ends_drives_nothing(
    monkeypatch,
) -> None:
    """the first step of the app's teardown. From it,
    a delay that ends drives nothing and no driver starts; a start clears it."""
    runtime = type(automation_engine)()
    driven: list[object] = []

    async def _drive(run_id: object) -> None:
        driven.append(run_id)

    async def _no_recovery() -> None:
        await asyncio.sleep(3600)

    monkeypatch.setattr(runtime, "_drive", _drive)
    monkeypatch.setattr(runtime, "_recover_forever", _no_recovery)
    runtime.begin_stop()
    await runtime._wake_later(uuid4(), 0)
    runtime._spawn(runtime._drive(uuid4()))
    await asyncio.sleep(0)
    assert driven == [] and not runtime._drivers

    await runtime.start()
    try:
        await runtime._wake_later(uuid4(), 0)
        assert len(driven) == 1
    finally:
        await runtime.stop()


def test_the_app_teardown_stops_automation_intake_before_it_awaits_anything() -> None:
    """the teardown awaited the plugin scheduler,
    cameras, modules and plugins before the automation engine stopped, and a delayed run
    that woke meanwhile entered its handler. ``begin_stop`` comes before the teardown's
    first await (read from the lifespan's own source: a whole lifespan needs every
    subsystem)."""
    import ast
    import pathlib

    import app.main as main

    tree = ast.parse(pathlib.Path(main.__file__).read_text(encoding="utf-8"))
    [lifespan] = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.AsyncFunctionDef) and node.name == "lifespan"
    ]
    [handover] = [
        node for node in ast.walk(lifespan) if isinstance(node, (ast.Yield, ast.YieldFrom))
    ]
    after = [node for node in ast.walk(lifespan) if getattr(node, "lineno", 0) > handover.lineno]
    first_await = min(node.lineno for node in after if isinstance(node, ast.Await))
    stops = [
        node.lineno
        for node in after
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "begin_stop"
    ]
    assert stops and min(stops) < first_await


# ── release gate 03, ───────────────────────────────────────────────


@pytest.mark.parametrize(
    "reconnect", [1.2 / 60, 2.5 / 60], ids=["a 1.2 s reconnect", "a 2.5 s reconnect"]
)
@pytest.mark.parametrize("step", ["a result", "a hand-back"])
async def test_two_connect_timeouts_leave_a_reconnect_its_time(
    monkeypatch, step: str, reconnect: float
) -> None:
    """in a stop's last bound (then 10 s at the shipped
    lease) two connect timeouts (3 s each, ``RUN_DB_CONNECT_TIMEOUT``) and the full
    pause between them left a healthy reconnect under a second, and the result (or the
    hand-back) went unrecorded. The pause is a twentieth of what is left at most."""
    import app.services.automation as automation
    from app.db.session import RUN_DB_CONNECT_TIMEOUT

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 6)
    scale = automation.RUN_LEASE_SECONDS / 60
    runtime = type(automation_engine)()
    attempts: list[float] = []

    async def _step_run(_run_id: Any, _token: Any, **_values: Any) -> bool | None:
        attempts.append(time.monotonic())
        if len(attempts) <= 2:
            await asyncio.sleep(RUN_DB_CONNECT_TIMEOUT * scale)
            return None  # the connect timed out: nothing recorded
        await asyncio.sleep(reconnect * automation.RUN_LEASE_SECONDS)
        return True

    monkeypatch.setattr(runtime, "_step_run", _step_run)
    lease = [time.monotonic(), 0.0]
    until = time.monotonic() + automation._stop_bound()  # a stop's last bound
    if step == "a result":
        done = await runtime._record_result_until(
            uuid4(),
            uuid4(),
            lease,
            at_action=0,
            until=until,
            results=[],
            next_action=1,
            action_started_at=None,
        )
    else:
        done = await runtime._step_until_lapse(uuid4(), uuid4(), lease, until=until, renew=False)

    assert done is True
    assert len(attempts) == 3 and attempts[2] < until


async def test_a_stop_decided_while_the_rule_s_row_is_held_stays_decided(monkeypatch) -> None:
    """a driver read its rule turned off and decided
    to stop the run; the finish counted the trigger in the same commit, waited on the
    rule's row (an operator turning the rule on again, not yet committed), gave up and
    rolled the closing back with the count. Recovery then found the rule on again and
    ran the action. On two real database sessions: the closing commits whatever holds
    the rule's row, the run is ``counting``; recovery counts it once, after the row is
    free, and never drives it."""
    from types import SimpleNamespace

    from sqlalchemy import delete

    from app.db.session import CelerySessionLocal

    monkeypatch.setattr(db_module, "AsyncSessionLocal", CelerySessionLocal)
    runtime = type(automation_engine)()
    queued: list[Any] = []
    runtime._spawn = queued.append  # type: ignore[method-assign]
    org_id, token = uuid4(), uuid4()
    triggered = datetime.now(UTC) - timedelta(minutes=5)
    async with CelerySessionLocal() as db:
        db.add(Organization(id=org_id, name="runs", slug=uuid4().hex, is_active=True))
        await db.flush()
        record = AutomationRuleRecord(
            organization_id=org_id,
            name=f"rule-{uuid4().hex[:6]}",
            trigger_type="event",
            trigger_config={"event_pattern": "device.up"},
            actions=[_action(1)],
            status="disabled",
            priority=0,
            cooldown_seconds=0,
            max_triggers_per_hour=100,
        )
        db.add(record)
        await db.flush()
        rule_id = record.id
        run = AutomationRunRecord(
            rule_id=rule_id,
            organization_id=org_id,
            event_id=uuid4().hex,
            status="running",
            definition_digest="0" * 64,
            triggered_at=triggered,
            trigger_data={"device": "sw1"},
            lease_token=token,
            lease_until=datetime.now(UTC) + timedelta(seconds=60),
            next_action=0,
        )
        db.add(run)
        await db.commit()
        run_id = run.id

    operator = CelerySessionLocal()
    try:
        # The operator turns the rule on again; not committed yet, it holds the row.
        await operator.execute(
            update(AutomationRuleRecord)
            .where(AutomationRuleRecord.id == rule_id)
            .values(status="active")
        )
        stopped = SimpleNamespace(
            id=run_id,
            rule_id=rule_id,
            organization_id=org_id,
            triggered_at=triggered,
            trigger_data={"device": "sw1"},
        )
        closed = await runtime._finish_run(
            stopped, token, [], stopped="Automation definition changed or unavailable"
        )
        async with CelerySessionLocal() as db:
            held = await db.get(AutomationRunRecord, run_id)
            assert held is not None
            assert (closed, held.status, held.lease_token) == (True, "counting", None)
            assert (await db.get(AutomationExecutionRecord, run_id)) is not None
        await operator.commit()

        await runtime.recover_runs()
        await runtime.recover_runs()  # a second pass counts nothing more
        assert await runtime._count_run(run_id, rule_id, triggered) is False  # nor a late one

        async with CelerySessionLocal() as db:
            done = await db.get(AutomationRunRecord, run_id)
            rule_row = await db.get(AutomationRuleRecord, rule_id)
            assert done is not None and rule_row is not None
            assert done.status == "finished"
            assert rule_row.trigger_count == 1
    finally:
        for pending in queued:
            pending.close()
        await operator.close()
        async with CelerySessionLocal() as db:
            await db.execute(
                delete(AutomationExecutionRecord).where(
                    AutomationExecutionRecord.rule_id == rule_id
                )
            )
            await db.execute(
                delete(AutomationRunRecord).where(AutomationRunRecord.rule_id == rule_id)
            )
            await db.execute(delete(AutomationRuleRecord).where(AutomationRuleRecord.id == rule_id))
            await db.execute(delete(Organization).where(Organization.id == org_id))
            await db.commit()


@pytest.mark.parametrize("counted", [True, False])
async def test_a_stop_decided_while_the_organization_s_row_is_held_stays_decided(
    monkeypatch, counted: bool
) -> None:
    """the history row checks its keys against the
    organization's row, and one locked for update elsewhere (discovery does) timed the
    insert out and, in one commit, rolled the closing back with it; with the rule on
    again, recovery ran the action the driver had stopped. On real database sessions:
    the closing commits on its own (``recording``); recovery, once the row is free and
    the rule on again, writes the history once, counts the trigger only for a run that
    was admitted, and never drives the run."""
    from types import SimpleNamespace

    from sqlalchemy import delete

    from app.db.session import CelerySessionLocal

    monkeypatch.setattr(db_module, "AsyncSessionLocal", CelerySessionLocal)
    runtime = type(automation_engine)()
    queued: list[Any] = []
    runtime._spawn = queued.append  # type: ignore[method-assign]
    org_id, token = uuid4(), uuid4()
    triggered = datetime.now(UTC) - timedelta(minutes=5)
    reason = "Automation definition changed or unavailable; the run stopped"
    async with CelerySessionLocal() as db:
        db.add(Organization(id=org_id, name="runs", slug=uuid4().hex, is_active=True))
        await db.flush()
        record = AutomationRuleRecord(
            organization_id=org_id,
            name=f"rule-{uuid4().hex[:6]}",
            trigger_type="event",
            trigger_config={"event_pattern": "device.up"},
            actions=[_action(1)],
            status="disabled",
            priority=0,
            cooldown_seconds=0,
            max_triggers_per_hour=100,
        )
        db.add(record)
        await db.flush()
        rule_id = record.id
        run = AutomationRunRecord(
            rule_id=rule_id,
            organization_id=org_id,
            event_id=uuid4().hex,
            status="running",
            definition_digest="0" * 64,
            triggered_at=triggered,
            trigger_data={"device": "sw1"},
            lease_token=token,
            lease_until=datetime.now(UTC) + timedelta(seconds=60),
            next_action=0,
        )
        db.add(run)
        await db.commit()
        run_id = run.id

    holder = CelerySessionLocal()
    try:
        # Another transaction holds the organization's row for update.
        await holder.execute(
            select(Organization.id).where(Organization.id == org_id).with_for_update()
        )
        closed = await runtime._finish_run(
            SimpleNamespace(id=run_id),
            token,
            [],
            stopped=reason,
            counted=counted,
            lease=[time.monotonic(), 0.0],
        )
        async with CelerySessionLocal() as db:
            held = await db.get(AutomationRunRecord, run_id)
            assert held is not None
            assert (closed, held.status, held.lease_token, held.counted, held.stopped) == (
                True,
                "recording",
                None,
                counted,
                reason,
            )
            assert (await db.get(AutomationExecutionRecord, run_id)) is None
            # The rule is turned on again before recovery.
            await db.execute(
                update(AutomationRuleRecord)
                .where(AutomationRuleRecord.id == rule_id)
                .values(status="active")
            )
            await db.commit()
        await holder.commit()

        await runtime.recover_runs()
        await runtime.recover_runs()  # a second pass writes nothing more
        assert await runtime._record_run(run_id) is False  # nor a late one

        async with CelerySessionLocal() as db:
            done = await db.get(AutomationRunRecord, run_id)
            history = await db.get(AutomationExecutionRecord, run_id)
            rule_row = await db.get(AutomationRuleRecord, rule_id)
            assert done is not None and history is not None and rule_row is not None
            assert done.status == "finished"
            assert (history.success, history.error) == (False, reason)
            assert rule_row.trigger_count == (1 if counted else 0)
        assert queued == []
    finally:
        for pending in queued:
            pending.close()
        await holder.close()
        async with CelerySessionLocal() as db:
            await db.execute(
                delete(AutomationExecutionRecord).where(
                    AutomationExecutionRecord.rule_id == rule_id
                )
            )
            await db.execute(
                delete(AutomationRunRecord).where(AutomationRunRecord.rule_id == rule_id)
            )
            await db.execute(delete(AutomationRuleRecord).where(AutomationRuleRecord.id == rule_id))
            await db.execute(delete(Organization).where(Organization.id == org_id))
            await db.commit()


async def test_a_closing_the_database_did_not_answer_is_asked_again(monkeypatch) -> None:
    """a closing the database did
    not answer was given up at once, and the run stayed open for a driver after it to
    decide again. Asked again while the database may still hold the lease."""
    from types import SimpleNamespace

    import app.services.automation as automation

    monkeypatch.setattr(automation, "_retry_pause", lambda _left: 0.0)
    runtime = type(automation_engine)()
    asked: list[Any] = []

    async def _step(_run_id: Any, _token: Any, **values: Any) -> bool | None:
        asked.append(values.get("status"))
        return None if len(asked) == 1 else True

    runtime._step_run = _step  # type: ignore[method-assign]
    runtime._record_run = AsyncMock(return_value=True)  # type: ignore[method-assign]
    run_id = uuid4()

    closed = await runtime._finish_run(
        SimpleNamespace(id=run_id), uuid4(), [], lease=[time.monotonic(), 0.0]
    )

    assert (closed, asked) == (True, ["recording", "recording"])
    runtime._record_run.assert_awaited_once_with(run_id)


async def test_a_stop_during_the_closing_asks_once_more() -> None:
    """A stop (shutdown) that cancels the driver while its closing is asked asks once
    more within a short bound: a closing that never landed left the run open for a
    driver after the restart to decide again. Its history is left to recovery."""
    from types import SimpleNamespace

    runtime = type(automation_engine)()
    asked: list[Any] = []
    started = asyncio.Event()

    async def _step(_run_id: Any, _token: Any, **values: Any) -> bool | None:
        asked.append(values.get("status"))
        if len(asked) == 1:
            started.set()
            await asyncio.Event().wait()
        return True

    runtime._step_run = _step  # type: ignore[method-assign]
    runtime._record_run = AsyncMock(return_value=True)  # type: ignore[method-assign]
    closing = asyncio.ensure_future(
        runtime._finish_run(SimpleNamespace(id=uuid4()), uuid4(), [], lease=[time.monotonic(), 0.0])
    )
    await started.wait()

    closing.cancel()
    with pytest.raises(asyncio.CancelledError):
        await closing

    assert asked == ["recording", "recording"]
    runtime._record_run.assert_not_awaited()
    await asyncio.gather(*runtime._abandoned, return_exceptions=True)


async def test_a_driver_scheduled_before_a_stop_claims_nothing(db_session, world) -> None:
    """a driver scheduled before the stop began
    claimed its queued run into admission, where a cancelled throttle check closed it
    unrun. It claims nothing; the run waits queued for the next start."""
    await world.rule(_action(1))
    await world.deliver()
    world.runtime.begin_stop()
    world.runtime._claim_run = AsyncMock(side_effect=AssertionError("claimed"))  # type: ignore[method-assign]

    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, run.lease_token, world.effects) == ("queued", None, [])
    world.runtime._check_throttle.assert_not_awaited()


async def test_a_stop_after_the_claim_hands_the_run_back_queued(
    db_session, world, monkeypatch
) -> None:
    await world.rule(_action(1))
    await world.deliver()
    read_rules = world.runtime._read_rules

    async def _stop_meanwhile(**kwargs: Any) -> Any:
        world.runtime.begin_stop()
        return await read_rules(**kwargs)

    monkeypatch.setattr(world.runtime, "_read_rules", _stop_meanwhile)

    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, run.lease_token, world.effects) == ("queued", None, [])
    world.runtime._check_throttle.assert_not_awaited()


async def test_a_stop_during_the_admitting_write_hands_the_run_back_queued(
    db_session, world, monkeypatch
) -> None:
    """a stop that began while the admission was
    written left the run admitting while the engine stopped, where a cancelled throttle
    check closed it unrun. Handed back queued, its throttle never asked."""
    await world.rule(_action(1))
    await world.deliver()
    step_run = world.runtime._step_run
    statuses: list[Any] = []

    async def _stop_while_admitting(run_id: Any, token: Any, **values: Any) -> Any:
        statuses.append(values.get("status"))
        done = await step_run(run_id, token, **values)
        if values.get("status") == "admitting":
            world.runtime.begin_stop()
        return done

    monkeypatch.setattr(world.runtime, "_step_run", _stop_while_admitting)

    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, run.lease_token, world.effects) == ("queued", None, [])
    assert statuses[:2] == ["admitting", "queued"]
    world.runtime._check_throttle.assert_not_awaited()


# ── release gate 03, ───────────────────────────────────────────────


@pytest.mark.parametrize("lease", [60, 6])
@pytest.mark.parametrize("second", [0.0, 0.5, 1.0])
@pytest.mark.parametrize("first", [0.0, 0.5, 1.0])
def test_a_stop_s_last_bound_leaves_a_third_attempt_its_share(
    monkeypatch, lease: int, first: float, second: float
) -> None:
    """in a stop's last bound, two failed attempts
    (each taking none, half or all of its bound, the pause after each) still leave a
    third a reconnect's share."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", lease)
    share = automation._reconnect_share()
    left = automation._stop_bound()
    for taken in (first, second):
        left -= automation._attempt_bound(left) * taken
        left -= automation._retry_pause(left)

    assert left >= share - 1e-9
    assert automation._attempt_bound(left) >= share - 1e-9


@pytest.mark.parametrize(
    "second",
    ["a connect timeout", "a stalled attempt"],
)
@pytest.mark.parametrize("step", ["a result", "a hand-back"])
async def test_two_failures_of_either_kind_leave_a_healthy_reconnect_its_time(
    monkeypatch, step: str, second: str
) -> None:
    """in a stop's last bound, a stalled pre-ping
    (cut at its bound) and then a connect timeout (3 s, ``RUN_DB_CONNECT_TIMEOUT``) or a
    second stall left a healthy 2.5 s reconnect under two seconds: the completed
    action's result (or the hand-back) went unrecorded. Both, then the reconnect."""
    import app.services.automation as automation
    from app.db.session import RUN_DB_CONNECT_TIMEOUT

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 6)
    scale = automation.RUN_LEASE_SECONDS / 60
    runtime = type(automation_engine)()
    attempts: list[float] = []

    async def _step_run(_run_id: Any, _token: Any, **_values: Any) -> bool | None:
        attempts.append(time.monotonic())
        if len(attempts) == 1 or (len(attempts) == 2 and second == "a stalled attempt"):
            await asyncio.sleep(3600)  # a stalled pre-ping, cut at the attempt's bound
        if len(attempts) == 2:
            await asyncio.sleep(RUN_DB_CONNECT_TIMEOUT * scale)
            return None  # the connect timed out: nothing recorded
        await asyncio.sleep(2.5 * scale)  # a healthy reconnect
        return True

    monkeypatch.setattr(runtime, "_step_run", _step_run)
    lease = [time.monotonic(), 0.0]
    until = time.monotonic() + automation._stop_bound()
    if step == "a result":
        done = await runtime._record_result_until(
            uuid4(),
            uuid4(),
            lease,
            at_action=0,
            until=until,
            results=[],
            next_action=1,
            action_started_at=None,
        )
    else:
        done = await runtime._step_until_lapse(uuid4(), uuid4(), lease, until=until, renew=False)

    assert done is True
    assert len(attempts) == 3 and attempts[2] < until
    await runtime.stop()  # the stalled attempts finish cancelling


def test_a_stop_s_last_steps_fit_in_the_api_s_graceful_shutdown() -> None:
    """The drivers' last steps (a stop's last bound) and the abandoned attempts'
    cancelling after them fit in gunicorn's graceful timeout, which fits in Compose's
    stop grace period for the API, as shipped. The bound counts from the teardown's
    first step, where the application starts the engine's stop, which comes
    after the requests in flight are given their drain: gunicorn's clock starts before
    it. The API runs the worker that bounds it."""
    import pathlib
    import re

    import app.server_worker as server_worker
    import app.services.automation as automation

    root = pathlib.Path(__file__).resolve().parents[3]
    entrypoint = (root / "backend" / "docker-entrypoint.sh").read_text(encoding="utf-8")
    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    graceful_at = re.search(r"GUNICORN_GRACEFUL_TIMEOUT:-(\d+)", entrypoint)
    grace_at = re.search(r"API_STOP_GRACE_PERIOD:-(\d+)s", compose)
    assert graceful_at is not None and grace_at is not None
    graceful, grace = int(graceful_at.group(1)), int(grace_at.group(1))

    drain = server_worker.REQUEST_DRAIN_SECONDS
    # Requests in flight keep the 30 s gunicorn gave them before 27.01: a manual run is
    # inline in its request and writes its results when its chain ends (5 s cut a chain
    # with a 10 s delay after its first action).
    assert drain >= 30
    teardown = drain + automation._stop_bound() + automation.RUN_LEASE_SECONDS / 6
    assert teardown < graceful < grace
    assert "-k app.server_worker.UvicornWorker" in entrypoint
    # The image's fallback command (an entrypoint overridden) runs the same worker with
    # the same graceful timeout: gunicorn's own 30 s was shorter than the budget.
    dockerfile = (root / "backend" / "Dockerfile").read_text(encoding="utf-8")
    (fallback,) = [line for line in dockerfile.splitlines() if "exec gunicorn" in line]
    assert "-k app.server_worker.UvicornWorker" in fallback
    assert f'--graceful-timeout \\"${{GUNICORN_GRACEFUL_TIMEOUT:-{graceful}}}\\"' in fallback
    worker = server_worker.UvicornWorker.CONFIG_KWARGS
    assert worker["timeout_graceful_shutdown"] == drain


# ── gate 03, ───────────────────────────────────────────────────────


async def _deliver_made(world, made: datetime, event_id: str = "event-1") -> None:
    await world.runtime.process_event(
        "device.up",
        {"device": "sw1"},
        event_id=event_id,
        event_org_id=str(world.org.id),
        event_time=made,
    )
    await world.drain()


async def test_a_redelivery_after_its_finished_run_is_gone_starts_nothing(
    db_session, world
) -> None:
    """recovery removes a finished run after a day, and
    the in-app notification outbox republishes an event under its own id and time, with
    no overall expiry. Two days on, the run was gone and the redelivery ran the rule's
    actions again and counted it again. An event older than the admission window starts
    no run; one within it finds its run."""
    import app.services.automation as automation

    await world.rule(_action(1))
    made = datetime.now(UTC) - timedelta(minutes=1)
    await _deliver_made(world, made)
    await _deliver_made(world, made)  # within the window: its run is there
    assert world.effects == [1]

    # Past ``RUN_KEEP_FINISHED`` on, as this clock sees it: the run finished that long
    # ago and recovery removes it; the event, under its own id, was made that long and
    # a minute ago.
    gone = automation.RUN_KEEP_FINISHED + timedelta(hours=1)
    await db_session.execute(
        update(AutomationRunRecord).values(finished_at=datetime.now(UTC) - gone)
    )
    await db_session.commit()
    await world.runtime.recover_runs()
    assert await _runs(db_session) == []
    world.claims.clear()  # the previous release's Valkey claim lapsed long ago

    await _deliver_made(world, made - gone)

    assert world.effects == [1]
    assert await _runs(db_session) == []
    assert automation.RUN_ADMIT_EVENTS_FOR < automation.RUN_KEEP_FINISHED


@pytest.mark.parametrize(
    ("offset", "admitted"),
    [
        pytest.param(timedelta(hours=-11, minutes=-59), True, id="just inside the window"),
        pytest.param(timedelta(hours=-12, minutes=-1), False, id="just past the window"),
        pytest.param(timedelta(minutes=59), True, id="a clock a little ahead"),
        pytest.param(timedelta(hours=1, minutes=1), False, id="a clock too far ahead"),
    ],
)
async def test_an_event_starts_a_run_only_within_its_window(
    db_session, world, offset, admitted
) -> None:
    from app.core.metrics import automation_events_not_run_total

    await world.rule(_action(1))
    not_run = automation_events_not_run_total.labels(reason="outside_window")
    before = not_run._value.get()

    await _deliver_made(world, datetime.now(UTC) + offset)

    assert world.effects == ([1] if admitted else [])
    assert len(await _runs(db_session)) == (1 if admitted else 0)
    # A late delivery is counted, so an operator can see what an outage cost.
    assert not_run._value.get() - before == (0 if admitted else 1)


def test_an_event_time_without_a_zone_is_read_as_utc() -> None:
    from app.services.automation import _event_admitted

    assert _event_admitted(datetime.now(UTC).replace(tzinfo=None))
    assert not _event_admitted((datetime.now(UTC) - timedelta(days=1)).replace(tzinfo=None))


async def test_the_bus_handler_passes_the_event_s_time(monkeypatch) -> None:
    from types import SimpleNamespace

    from app.core.events import event_bus
    from app.services.automation import AutomationEngine

    handlers: list[Any] = []

    def _subscribe(_pattern: str, handler: Any) -> str:
        handlers.append(handler)
        return "sub-1"

    monkeypatch.setattr(event_bus, "subscribe", _subscribe)
    engine = AutomationEngine()
    engine.process_event = AsyncMock(return_value=[])  # type: ignore[method-assign]
    await engine.start()
    made = datetime.now(UTC) - timedelta(days=3)
    try:
        await handlers[0](
            SimpleNamespace(
                event_type="device.up", payload={}, id="e-1", organization_id="o", timestamp=made
            )
        )
    finally:
        engine._running = False
        engine._subscription_id = None

    assert engine.process_event.await_args.kwargs["event_time"] == made


@pytest.mark.parametrize(
    "status", ["queued", "admitting", "running", "waiting", "recording", "counting"]
)
async def test_a_rule_with_an_unfinished_run_is_not_deleted(db_session, world, status) -> None:
    """a run finished its actions and committed
    ``recording``, its history insert failed, and an administrator deleted the rule
    before recovery: the delete removed the run with it, and the completed results never
    reached the history. A rule with a run not finished is not deleted; once its runs
    are finished, it is."""
    from app.services.automation import RuleHasUnfinishedRunsError

    record = await world.rule(_action(1))
    rule_id, org_id = record.id, world.org.id  # a rollback below expires the objects
    run_id = (await _stopped_run(db_session, world, record, next_action=1, results=[])).id
    await db_session.execute(
        update(AutomationRunRecord).where(AutomationRunRecord.id == run_id).values(status=status)
    )
    await db_session.commit()
    service = AutomationService(db=db_session, engine=world.runtime)

    with pytest.raises(RuleHasUnfinishedRunsError) as refused:
        await service.delete_rule(rule_id, organization_id=org_id)
    await db_session.rollback()

    assert str(refused.value).startswith("1 run(s) of this rule")
    assert [run.id for run in await _runs(db_session)] == [run_id]
    assert await db_session.get(AutomationRuleRecord, rule_id) is not None

    await db_session.execute(
        update(AutomationRunRecord)
        .where(AutomationRunRecord.id == run_id)
        .values(status="finished", finished_at=datetime.now(UTC))
    )
    await db_session.commit()
    assert await service.delete_rule(rule_id, organization_id=org_id) is True
    await db_session.commit()
    # The finished run stays (no foreign key to the rule): it stops a redelivery of its
    # event until it expires (gate 03).
    assert [(run.id, run.status) for run in await _runs(db_session)] == [(run_id, "finished")]


async def test_the_delete_route_answers_409_for_a_rule_with_unfinished_runs(monkeypatch) -> None:
    from types import SimpleNamespace

    from fastapi import HTTPException

    from app.api.v1.endpoints import automation as automation_api
    from app.services.automation import RuleHasUnfinishedRunsError

    async def _refuse(*_args: Any, **_kwargs: Any) -> bool:
        raise RuleHasUnfinishedRunsError(2)

    monkeypatch.setattr(automation_api.AutomationService, "delete_rule", _refuse)
    monkeypatch.setattr(automation_api, "_require_admin", lambda _user: None)

    with pytest.raises(HTTPException) as refused:
        await automation_api.delete_automation_rule(
            uuid4(), AsyncMock(), SimpleNamespace(organization_id=uuid4())
        )

    assert refused.value.status_code == 409
    assert str(refused.value.detail).startswith("2 run(s) of this rule")


# ── gate 03, ───────────────────────────────────────────────────────


async def test_a_rule_deleted_and_restored_does_not_run_its_event_again(db_session, world) -> None:
    """deleting a rule removed its finished runs with
    it (a cascading foreign key), and a backup restores a rule with its id: a
    redelivery of the event then found no run and ran the rule's actions again. A
    finished run outlives its rule."""
    record = await world.rule(_action(1))
    rule_id, org_id = record.id, world.org.id
    definition = {
        "organization_id": org_id,
        "name": record.name,
        "trigger_type": record.trigger_type,
        "trigger_config": record.trigger_config,
        "actions": record.actions,
        "status": "active",
        "priority": 0,
        "cooldown_seconds": 0,
        "max_triggers_per_hour": 100,
    }
    await world.deliver("event-restored")
    await world.drain()
    assert world.effects == [1]

    service = AutomationService(db=db_session, engine=world.runtime)
    assert await service.delete_rule(rule_id, organization_id=org_id) is True
    await db_session.commit()
    # Restored from a backup, with its id; the previous release's claim has expired.
    db_session.add(AutomationRuleRecord(id=rule_id, **definition))
    await db_session.commit()
    world.claims.clear()

    await world.deliver("event-restored")
    await world.drain()

    assert world.effects == [1]
    runs = await _runs(db_session)
    assert [(run.rule_id, run.status) for run in runs] == [(rule_id, "finished")]


async def test_a_deleted_rule_s_runs_keep_only_what_stops_a_redelivery(db_session, world) -> None:
    """a deleted rule's finished runs kept what its
    events carried and what its actions answered until they expired, three days after
    its history was gone. They keep their rule, event and status now."""
    record = await world.rule(_action(1))
    rule_id, org_id = record.id, world.org.id
    answer = {"action_type": "notify.in_app", "success": False, "error": "refused by sw1"}
    run = await _stopped_run(
        db_session,
        world,
        record,
        next_action=1,
        results=[answer],
        trigger_wire='{"device": "sw1"}',
        stopped="Action notify.in_app failed: refused by sw1",
    )
    run_id, event_id = run.id, run.event_id
    await db_session.execute(
        update(AutomationRunRecord)
        .where(AutomationRunRecord.id == run_id)
        .values(status="finished", finished_at=datetime.now(UTC))
    )
    await db_session.commit()

    service = AutomationService(db=db_session, engine=world.runtime)
    assert await service.delete_rule(rule_id, organization_id=org_id) is True
    await db_session.commit()

    (kept,) = await _runs(db_session)
    assert (kept.id, kept.rule_id, kept.event_id, kept.status) == (
        run_id,
        rule_id,
        event_id,
        "finished",
    )
    assert (kept.trigger_data, kept.trigger_wire, kept.results, kept.stopped) == (
        None,
        None,
        [],
        None,
    )


async def _committed_rule(engine: Any) -> tuple[Any, Any]:
    """An organization and an active rule, committed (other transactions see them)."""
    from sqlalchemy.ext.asyncio import AsyncSession

    async with AsyncSession(engine, expire_on_commit=False) as db:
        org = Organization(name="runs-locks", slug=uuid4().hex, is_active=True)
        db.add(org)
        await db.flush()
        record = AutomationRuleRecord(
            organization_id=org.id,
            name=f"rule-{uuid4().hex[:6]}",
            trigger_type="event",
            trigger_config={"event_pattern": "device.up"},
            actions=[_action(1)],
            status="active",
            priority=0,
            cooldown_seconds=0,
            max_triggers_per_hour=100,
        )
        db.add(record)
        await db.commit()
        return org, record


async def _drop_org(engine: Any, org_id: Any) -> None:
    from sqlalchemy import delete
    from sqlalchemy.ext.asyncio import AsyncSession

    async with AsyncSession(engine) as db:
        await db.execute(
            delete(AutomationRunRecord).where(AutomationRunRecord.organization_id == org_id)
        )
        await db.execute(delete(Organization).where(Organization.id == org_id))
        await db.commit()


async def test_a_run_the_throttle_would_refuse_is_recorded_closed_and_keeps_its_event(
    db_session, world
) -> None:
    """Row 2: a run the throttle would refuse now (the rule's hour full) is recorded
    finished, nothing run and no history, and starts no driver; a redelivery of its
    event finds it and records nothing more."""
    await world.rule(_action(1))
    claims: dict[str, str] = {}

    class _Full:
        async def set(self, key: str, value: str, *, nx: bool = False, ex: int = 0) -> Any:
            if nx and key in claims:
                return None
            claims[key] = value
            return True

        async def eval(self, _script: str, _keys: int, *_args: Any) -> Any:
            return [0, 100]  # the hour's 100 runs counted

    world.runtime._get_redis = _Full  # type: ignore[method-assign]
    await world.deliver("event-full")
    claims.clear()  # the previous release's claim lapsed: the run row alone answers
    await world.deliver("event-full")
    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, run.finished_at is not None, run.lease_token) == ("finished", True, None)
    assert await _history(db_session, run.id) is None
    assert world.effects == []
    world.runtime._check_throttle.assert_not_awaited()


async def test_a_run_is_not_admitted_for_a_rule_being_deleted(monkeypatch) -> None:
    """Without the foreign key, admission takes the rule's row under a key-share lock:
    a delete under way (its row locked, the rule deleted, not yet committed) holds the
    admission, which then finds the rule gone and records no run."""
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from app.db.session import create_test_engine

    engine = create_test_engine()
    # Admission's sessions on this test's engine: the app's pool may still hold a
    # connection an earlier test's event loop opened ("Event loop is closed").
    monkeypatch.setattr(db_module, "AsyncSessionLocal", async_sessionmaker(engine))
    runtime = type(automation_engine)()
    refused: list[str] = []
    runtime._coordination_refused = lambda _rule, why: refused.append(why)  # type: ignore[method-assign]
    org, record = await _committed_rule(engine)
    rule = AutomationService._rule_from_record(record)
    try:
        async with AsyncSession(engine) as deleting:
            service = AutomationService(db=deleting, engine=runtime)
            assert await service.delete_rule(record.id, organization_id=org.id) is True
            admitting = asyncio.create_task(runtime._queue_run(rule, "event-held", {}, "{}"))
            await asyncio.sleep(0.3)
            assert not admitting.done()
            await deleting.commit()
        assert await asyncio.wait_for(admitting, 5) is None
        assert refused == []  # the rule was gone, not an error
        async with AsyncSession(engine) as check:
            assert (
                await check.scalar(
                    select(func.count())
                    .select_from(AutomationRunRecord)
                    .where(AutomationRunRecord.rule_id == record.id)
                )
                == 0
            )
    finally:
        await _drop_org(engine, org.id)
        await engine.dispose()


async def test_a_rule_whose_run_is_being_admitted_is_not_deleted() -> None:
    """The other order: a run admitted under the rule's key-share lock (not committed
    yet) holds the delete, which then counts it and refuses."""
    from sqlalchemy.ext.asyncio import AsyncSession

    from app.db.session import create_test_engine
    from app.services.automation import RuleHasUnfinishedRunsError

    engine = create_test_engine()
    runtime = type(automation_engine)()
    org, record = await _committed_rule(engine)
    rule = AutomationService._rule_from_record(record)
    try:
        async with AsyncSession(engine) as admitting:
            locked = await admitting.execute(
                select(AutomationRuleRecord.id)
                .where(AutomationRuleRecord.id == record.id)
                .with_for_update(read=True, key_share=True)
            )
            assert locked.scalar_one() == record.id
            admitting.add(
                AutomationRunRecord(
                    rule_id=record.id,
                    organization_id=org.id,
                    event_id="event-first",
                    status="queued",
                    definition_digest=runtime._digest(rule),
                    triggered_at=datetime.now(UTC),
                    trigger_data={},
                    next_action=0,
                    results=[],
                )
            )
            await admitting.flush()

            async def _delete() -> bool:
                async with AsyncSession(engine) as deleting:
                    service = AutomationService(db=deleting, engine=runtime)
                    deleted = await service.delete_rule(record.id, organization_id=org.id)
                    await deleting.commit()
                    return deleted

            deleting_task = asyncio.create_task(_delete())
            await asyncio.sleep(0.3)
            assert not deleting_task.done()
            await admitting.commit()
        with pytest.raises(RuleHasUnfinishedRunsError):
            await asyncio.wait_for(deleting_task, 5)
        async with AsyncSession(engine) as check:
            assert await check.get(AutomationRuleRecord, record.id) is not None
    finally:
        await _drop_org(engine, org.id)
        await engine.dispose()


async def test_a_rule_edit_under_way_does_not_hold_an_admission(monkeypatch) -> None:
    """``FOR KEY SHARE``, as a foreign key check takes it: an edit of the rule under way
    (its row updated, not committed yet: a rename, its trigger count) does not hold a
    run's admission. Under ``FOR SHARE`` the admission waited for the edit."""
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from app.db.session import create_test_engine

    engine = create_test_engine()
    # Admission's sessions on this test's engine: the app's pool may still hold a
    # connection an earlier test's event loop opened ("Event loop is closed").
    monkeypatch.setattr(db_module, "AsyncSessionLocal", async_sessionmaker(engine))
    runtime = type(automation_engine)()
    org, record = await _committed_rule(engine)
    rule = AutomationService._rule_from_record(record)
    try:
        async with AsyncSession(engine) as editing:
            await editing.execute(
                update(AutomationRuleRecord)
                .where(AutomationRuleRecord.id == record.id)
                .values(name="renamed")
            )
            run_id = await asyncio.wait_for(runtime._queue_run(rule, "event-edit", {}, "{}"), 5)
            assert run_id is not None
            await editing.rollback()
    finally:
        await _drop_org(engine, org.id)
        await engine.dispose()


def test_admission_locks_the_rule_as_a_foreign_key_check_would() -> None:
    """``FOR KEY SHARE``: a delete waits for it, an edit of the rule (or its trigger
    count) and a driver's ``FOR SHARE`` read do not."""
    from sqlalchemy.dialects import postgresql

    statement = (
        select(AutomationRuleRecord.id)
        .where(AutomationRuleRecord.id == uuid4())
        .with_for_update(read=True, key_share=True)
    )
    assert str(statement.compile(dialect=postgresql.dialect())).endswith("FOR KEY SHARE")


def test_a_finished_run_outlasts_every_redelivery_with_a_time_of_its_own() -> None:
    """an alert's resolution is announced again for a
    day after it, each retry stamped with its own time, and a finished run was kept a
    day: a retry near the end reached automation after the run was gone. The run is
    kept two days longer than that, and the admission window stays well inside."""
    import app.services.automation as automation
    from app.services.alert_rules import ANNOUNCE_GIVE_UP_SECONDS

    horizon = timedelta(seconds=ANNOUNCE_GIVE_UP_SECONDS)
    assert horizon + timedelta(days=2) <= automation.RUN_KEEP_FINISHED
    assert (
        automation.RUN_ADMIT_EVENTS_FOR + automation.RUN_EVENT_TIME_AHEAD
        <= automation.RUN_KEEP_FINISHED / 2
    )


async def test_a_resolution_announced_again_a_day_later_finds_its_run(
    db_session, world, monkeypatch
) -> None:
    """The real publisher, called as the sweep calls it: its retry carries the same
    id and a fresh time, a day and an hour after the run finished (past the old day),
    and recovery's cleanup has run; the retry starts nothing."""
    from types import SimpleNamespace

    from app.services import alert_rules as alert_rules_module
    from app.services.alert_rules import AlertRuleService

    published: list[Any] = []

    class _Bus:
        async def publish(self, event: Any, **_: Any) -> None:
            published.append(event)

    monkeypatch.setattr(alert_rules_module, "get_event_bus", lambda: _Bus())
    db_session.add(
        AutomationRuleRecord(
            organization_id=world.org.id,
            name=f"rule-{uuid4().hex[:6]}",
            trigger_type="event",
            trigger_config={"event_pattern": "alert.resolved"},
            actions=[_action(1)],
            status="active",
            priority=0,
            cooldown_seconds=0,
            max_triggers_per_hour=100,
        )
    )
    await db_session.commit()
    alert = SimpleNamespace(
        id=uuid4(),
        resolved_by=None,
        resolved_at=datetime.now(UTC) - timedelta(hours=1),
        organization_id=world.org.id,
        rule_id=None,
        severity="warning",
        title="Resolved",
        message="",
        device_id=None,  # the resolution carries its subject (gate 11)
        site_id=None,
    )
    service = AlertRuleService(db_session)

    async def handler(event: Any) -> None:
        # As the bus handler calls it (test_the_bus_handler_passes_the_event_s_time).
        await world.runtime.process_event(
            event.event_type,
            event.payload,
            event_id=event.id,
            event_org_id=event.organization_id,
            event_time=event.timestamp,
        )

    await service._publish_resolved(alert)
    await handler(published[0])
    await world.drain()
    assert world.effects == [1]

    (run,) = await _runs(db_session)
    await db_session.execute(
        update(AutomationRunRecord)
        .where(AutomationRunRecord.id == run.id)
        .values(finished_at=datetime.now(UTC) - timedelta(days=1, hours=1))
    )
    await db_session.commit()
    await world.runtime.recover_runs()
    await world.drain()
    world.claims.clear()

    await service._publish_resolved(alert)
    assert published[1].id == published[0].id
    assert published[1].timestamp > published[0].timestamp
    await handler(published[1])
    await world.drain()

    assert world.effects == [1]
    assert [r.id for r in await _runs(db_session)] == [run.id]


async def test_a_resolution_s_run_goes_on_while_its_session_is_still_closing(
    db_session, world, monkeypatch
) -> None:
    """the resolution committed, then the handler
    waited for its session to close before it returned, and a stop meanwhile left a
    done action's outcome unknown and ended the run. The session is closed apart: with
    a close that never ends, the run records the resolution and goes on to its next
    action."""
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    from app.services import automation as automation_module

    alert_id = uuid4()
    never = asyncio.Event()

    class _Session:
        committed = 0

        async def get(self, _model: Any, key: Any) -> Any:
            return SimpleNamespace(id=key, organization_id=world.org.id)

        async def commit(self) -> None:
            _Session.committed += 1

        async def close(self) -> None:
            await never.wait()

        async def __aenter__(self) -> Any:
            return self

        async def __aexit__(self, *_: Any) -> bool:
            return False

    monkeypatch.setattr("app.db.async_session_factory", _Session)
    resolver = MagicMock()
    resolver.resolve_alert = AsyncMock(return_value=SimpleNamespace(id=alert_id))
    resolver.deliver_resolutions = AsyncMock()
    monkeypatch.setattr(
        "app.services.alert_rules.AlertRuleService", MagicMock(return_value=resolver)
    )
    await world.rule(
        {
            "action_type": "alert.resolve",
            "params": {"alert_id": str(alert_id)},
            "delay_seconds": 0,
            "continue_on_error": False,
        },
        _action(2),
    )
    try:
        await world.deliver("event-resolve")
        await asyncio.wait_for(world.drain(), 5)

        (run,) = await _runs(db_session)
        assert run.status == "finished"
        assert [entry["success"] for entry in run.results] == [True, True]
        assert world.effects == [2]
        assert len(automation_module._CLOSING) == 1  # still closing
    finally:
        for task in [*automation_module._CLOSING, *automation_module._ANNOUNCEMENTS]:
            task.cancel()
        await asyncio.gather(
            *automation_module._CLOSING, *automation_module._ANNOUNCEMENTS, return_exceptions=True
        )


# ── gate 03, ──────────────────────────────────────


async def test_a_refused_resolution_s_run_goes_on_while_its_session_is_still_closing(
    db_session, world, monkeypatch
) -> None:
    """the alert was already resolved, so the handler
    refused; it then waited for its session to close, and a stop there left the known
    refusal unknown and ended the run, though the next action was to run after an
    error. With a close that never ends, the run records the refusal and goes on."""
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    from app.services import automation as automation_module

    alert_id = uuid4()
    never = asyncio.Event()

    class _Session:
        async def get(self, _model: Any, key: Any) -> Any:
            return SimpleNamespace(id=key, organization_id=world.org.id)

        async def commit(self) -> None:
            raise AssertionError("a refusal commits nothing")

        async def close(self) -> None:
            await never.wait()

    monkeypatch.setattr("app.db.async_session_factory", _Session)
    resolver = MagicMock()
    resolver.resolve_alert = AsyncMock(return_value=None)  # already resolved
    monkeypatch.setattr(
        "app.services.alert_rules.AlertRuleService", MagicMock(return_value=resolver)
    )
    await world.rule(
        {
            "action_type": "alert.resolve",
            "params": {"alert_id": str(alert_id)},
            "delay_seconds": 0,
            "continue_on_error": True,
        },
        _action(2),
    )
    try:
        await world.deliver("event-refused")
        await asyncio.wait_for(world.drain(), 5)

        (run,) = await _runs(db_session)
        assert run.status == "finished"
        assert [entry["success"] for entry in run.results] == [False, True]
        assert world.effects == [2]
        assert len(automation_module._CLOSING) == 1  # still closing
    finally:
        for task in [*automation_module._CLOSING, *automation_module._ANNOUNCEMENTS]:
            task.cancel()
        await asyncio.gather(
            *automation_module._CLOSING, *automation_module._ANNOUNCEMENTS, return_exceptions=True
        )


async def test_a_refusal_the_last_check_saw_stands_while_its_session_ends(
    db_session, world, monkeypatch
) -> None:
    """the last check before the action saw the rule
    disabled, then waited for its session to end; an end that outlasted the check's
    time (or a stop meanwhile) handed the run back, and the rule turned on again before
    recovery ran the refused action. The refusal is answered before the session ends:
    the run is closed with it, and recovery runs nothing."""
    import app.services.automation as automation

    record = await world.rule(_action(1))
    stall = [False]
    release = asyncio.Event()

    @asynccontextmanager
    async def _sessions():
        stalls, stall[0] = stall[0], False
        yield db_session
        if stalls:
            await release.wait()

    monkeypatch.setattr(db_module, "run_session_factory", _sessions)
    authorize = world.runtime._authorize_action

    async def _check() -> bool:
        record.status = "disabled"  # committed before the check reads the rule
        await db_session.flush()
        stall[0] = True  # the check's own session
        return await authorize()

    world.runtime._authorize_action = _check  # type: ignore[method-assign]
    try:
        await world.deliver("event-disabled")
        await asyncio.wait_for(world.drain(), 5)

        (run,) = await _runs(db_session)
        assert run.status == "finished"
        assert [entry["success"] for entry in run.results] == [False]
    finally:
        release.set()
        await asyncio.gather(
            *automation._CLOSING, *world.runtime._abandoned, return_exceptions=True
        )

    world.runtime._authorize_action = authorize  # type: ignore[method-assign]
    record.status = "active"
    await db_session.flush()
    await world.runtime.recover_runs()
    await asyncio.wait_for(world.drain(), 5)
    assert world.effects == []


async def test_a_snapshot_of_a_rule_now_another_organization_s_is_not_admitted(
    monkeypatch,
) -> None:
    """admission held the rule by its id alone, so a
    snapshot whose rule id came back under another organization admitted a run of the
    snapshot's organization on the other organization's rule."""
    from dataclasses import replace

    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from app.db.session import create_test_engine

    engine = create_test_engine()
    # Admission's sessions on this test's engine: the app's pool may still hold a
    # connection an earlier test's event loop opened ("Event loop is closed").
    monkeypatch.setattr(db_module, "AsyncSessionLocal", async_sessionmaker(engine))
    runtime = type(automation_engine)()
    refused: list[str] = []
    runtime._coordination_refused = lambda _rule, why: refused.append(why)  # type: ignore[method-assign]
    org, record = await _committed_rule(engine)
    rule = replace(AutomationService._rule_from_record(record), organization_id=uuid4())
    try:
        assert await asyncio.wait_for(runtime._queue_run(rule, "event-moved", {}, "{}"), 5) is None
        assert refused == []  # refused as another organization's rule, not an error
        async with AsyncSession(engine) as db:
            runs = await db.execute(
                select(func.count())
                .select_from(AutomationRunRecord)
                .where(AutomationRunRecord.rule_id == record.id)
            )
            assert runs.scalar_one() == 0
        own = AutomationService._rule_from_record(record)
        assert await asyncio.wait_for(runtime._queue_run(own, "event-own", {}, "{}"), 5)
    finally:
        await _drop_org(engine, org.id)
        await engine.dispose()


# ── gate 03, ─────────────────────


async def test_a_refusal_the_driver_had_not_taken_when_stopped_stands(db_session, world) -> None:
    """the last check refused the action (the rule was
    disabled), and a stop cancelled the driver before it took the answer: the run was
    handed back, and the rule turned on again before recovery ran the refused action.
    The run is left with the action's start recorded, and recovery closes it."""
    import contextlib

    record = await world.rule(_action(1))
    authorize = world.runtime._authorize_action
    within = world.runtime._within
    answers: list[Any] = []

    async def _check() -> bool:
        record.status = "disabled"  # committed before the check reads the rule
        await db_session.flush()
        return await authorize()

    async def _stopped_after_the_check(step: Any, seconds: float, **kwargs: Any) -> Any:
        if getattr(step, "cr_code", None) is None or step.cr_code.co_name != "_renew_for_action":
            return await within(step, seconds, **kwargs)
        check = asyncio.ensure_future(step)
        await asyncio.wait({check})
        answers.append(check.result())
        raise asyncio.CancelledError  # the stop, before the driver takes the answer

    world.runtime._authorize_action = _check  # type: ignore[method-assign]
    world.runtime._within = _stopped_after_the_check  # type: ignore[method-assign]
    try:
        await world.deliver("event-stopped")
        with contextlib.suppress(asyncio.CancelledError):
            await asyncio.wait_for(world.drain(), 5)
    finally:
        world.runtime._authorize_action = authorize  # type: ignore[method-assign]
        world.runtime._within = within  # type: ignore[method-assign]

    assert answers == ["changed"]
    (run,) = await _runs(db_session)
    assert run.action_started_at is not None  # not handed back

    record.status = "active"
    await db_session.flush()
    # On the database's clock (the test's transaction began before this test's steps).
    await db_session.execute(
        update(AutomationRunRecord).values(lease_until=func.now() - timedelta(seconds=1))
    )
    await db_session.commit()
    await world.runtime.recover_runs()
    await asyncio.wait_for(world.drain(), 5)
    await world.runtime.recover_runs()
    await asyncio.wait_for(world.drain(), 5)

    assert world.effects == []
    (run,) = await _runs(db_session)
    assert run.status == "finished"


def _ending(how: str, entered: asyncio.Event, release: asyncio.Event):
    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def _session():
        yield _ending.db  # type: ignore[attr-defined]
        entered.set()
        if how == "fails":
            raise RuntimeError("the session could not be closed")
        await release.wait()

    return _session


async def test_a_complete_read_is_answered_when_its_session_end_fails(
    db_session, world, monkeypatch
) -> None:
    """a read that found the rule disabled answered
    nothing when its session's end failed, and the run was tried again later."""
    import app.services.automation as automation

    record = await world.rule(_action(1))
    record.status = "disabled"
    await db_session.flush()
    entered, release = asyncio.Event(), asyncio.Event()
    _ending.db = db_session  # type: ignore[attr-defined]
    monkeypatch.setattr(db_module, "AsyncSessionLocal", _ending("fails", entered, release))
    try:
        answer = await world.runtime._read_rules(organization_id=world.org.id, rule_id=record.id)
    finally:
        await asyncio.gather(*automation._CLOSING, return_exceptions=True)

    # Read (the disabled rule, which the check then refuses), not "no answer".
    assert answer is not None and [rule.id for rule in answer] == [record.id]


async def test_a_complete_read_is_answered_before_its_session_ends(
    db_session, world, monkeypatch
) -> None:
    """(High 2)a stop while the read's session ended took its answer away."""
    import app.services.automation as automation

    record = await world.rule(_action(1))
    entered, release = asyncio.Event(), asyncio.Event()
    _ending.db = db_session  # type: ignore[attr-defined]
    monkeypatch.setattr(db_module, "AsyncSessionLocal", _ending("stalls", entered, release))
    reading = asyncio.ensure_future(
        world.runtime._read_rules(organization_id=world.org.id, rule_id=record.id)
    )
    try:
        await asyncio.wait_for(entered.wait(), 5)
        await asyncio.sleep(0)
        assert reading.done()  # answered while its session still ends
        assert [rule.id for rule in reading.result()] == [record.id]
    finally:
        reading.cancel()
        release.set()
        await asyncio.gather(reading, *automation._CLOSING, return_exceptions=True)


@pytest.mark.parametrize("event_id", ["event-typed", None], ids=["durable", "inline"])
async def test_a_parameter_changed_from_1_to_true_is_another_definition(
    db_session, world, event_id
) -> None:
    """the last check compared definitions as Python
    values, where a JSON true equals 1, so the old action ran on a rule since edited."""
    record = await world.rule(_action(1))
    authorize = world.runtime._authorize_action

    async def _check() -> bool:
        # Written as another session commits it: the ORM compares JSON values with
        # Python's == and would not write a 1 changed to true at all.
        await db_session.execute(
            update(AutomationRuleRecord)
            .where(AutomationRuleRecord.id == record.id)
            .values(actions=[{**_action(1), "params": {"n": True}}])
        )
        db_session.expire(record)
        return await authorize()

    world.runtime._authorize_action = _check  # type: ignore[method-assign]
    try:
        if event_id is None:
            await world.runtime.process_event(
                "device.up", {"device": "sw1"}, event_id=None, event_org_id=str(world.org.id)
            )
        else:
            await world.deliver(event_id)
        await asyncio.wait_for(world.drain(), 5)
    finally:
        world.runtime._authorize_action = authorize  # type: ignore[method-assign]

    assert world.effects == []


# ── gate 03, ───────────────────────────────────────


async def test_a_refusal_read_after_the_lease_lapsed_still_closes_the_run(
    db_session, world, monkeypatch
) -> None:
    """the read of the rule outlasted the lease (a
    pool queue) and answered that it was disabled; the close was never asked, as the
    lease had lapsed, the run stayed open, and recovery ran the refused action once the
    rule was on again. With no other driver on the run, the close still lands."""
    from app.services import automation as automation_module

    record = await world.rule(_action(1))
    read = world.runtime._read_rules
    real_left = automation_module._LeaseBound.left
    late = [False]

    async def _slow_read(**kwargs: Any) -> Any:
        if kwargs.get("rule_id") is None:
            return await read(**kwargs)
        record.status = "disabled"  # committed before the read
        await db_session.flush()
        answer = await read(**kwargs)
        late[0] = True  # the read took longer than the lease
        return answer

    def _left(self: Any) -> float:
        # Every lease bound reads as lapsed from the late read on, not only the first
        # asked (a renewal could take a one-shot answer before the close did).
        return -1.0 if late[0] else real_left(self)

    monkeypatch.setattr(automation_module._LeaseBound, "left", _left)
    world.runtime._read_rules = _slow_read  # type: ignore[method-assign]
    try:
        await world.deliver("event-late-read")
        await asyncio.wait_for(world.drain(), 20)
    finally:
        late[0] = False
        world.runtime._read_rules = read  # type: ignore[method-assign]

    record.status = "active"
    await db_session.flush()
    await db_session.execute(
        update(AutomationRunRecord).values(lease_until=func.now() - timedelta(seconds=1))
    )
    await db_session.commit()
    await world.runtime.recover_runs()
    await asyncio.wait_for(world.drain(), 5)
    await world.runtime.recover_runs()
    await asyncio.wait_for(world.drain(), 5)

    assert world.effects == []
    (run,) = await _runs(db_session)
    assert run.status == "finished"
    assert "definition changed" in (run.stopped or "")


# ── gate 03, ───────────────────────────────────────


@pytest.mark.parametrize(
    ("first_left", "first_step", "short_attempts"),
    [
        pytest.param(-1.0, "unanswered", False, id="an attempt the database did not answer"),
        pytest.param(-1.0, "slow", True, id="an attempt that outlasted its bound"),
        pytest.param(0.001, "slow", False, id="a lease with a moment left"),
    ],
)
async def test_a_late_refusal_is_asked_again_past_the_lease(
    db_session, world, monkeypatch, first_left, first_step, short_attempts
) -> None:
    """a refusal decided once the lease had lapsed (or
    was about to) was asked once, for one attempt of four seconds or what was left of
    the lease; an attempt that did not land (a pool queue) left the run open, and
    recovery ran the refused action once the rule was on again. Since the
    driver's refusal is closed in the transaction that decides it: no closing step is
    asked after it (one that would fail cannot leave the run open)."""
    from app.services import automation as automation_module

    record = await world.rule(_action(1))
    read = world.runtime._read_rules
    step = world.runtime._step_run
    real_left = automation_module._LeaseBound.left
    late = [False]
    first = [first_left]
    failed = [first_step]

    async def _slow_read(**kwargs: Any) -> Any:
        if kwargs.get("rule_id") is None:
            return await read(**kwargs)
        record.status = "disabled"  # committed before the read
        await db_session.flush()
        answer = await read(**kwargs)
        late[0] = True  # the read took longer than the lease
        return answer

    def _left(self: Any) -> float:
        if late[0]:
            answer, first[0] = first[0], -1.0
            return answer
        return real_left(self)

    async def _step(run_id: Any, token: Any, **values: Any) -> Any:
        if late[0] and values.get("status") == "recording" and failed[0]:
            how, failed[0] = failed[0], None
            if how == "unanswered":
                return None
            await asyncio.sleep(0.3)  # given up on before it answers
        return await step(run_id, token, **values)

    monkeypatch.setattr(automation_module._LeaseBound, "left", _left)
    if short_attempts:
        monkeypatch.setattr(automation_module, "_attempt_bound", lambda left: min(left, 0.05))
    world.runtime._read_rules = _slow_read  # type: ignore[method-assign]
    world.runtime._step_run = _step  # type: ignore[method-assign]
    try:
        await world.deliver("event-late-close")
        await asyncio.wait_for(world.drain(), 20)
    finally:
        late[0] = False
        world.runtime._read_rules = read  # type: ignore[method-assign]
        world.runtime._step_run = step  # type: ignore[method-assign]
    assert failed[0] == first_step  # no closing step was asked: none to fail

    record.status = "active"
    await db_session.flush()
    await db_session.execute(
        update(AutomationRunRecord).values(lease_until=func.now() - timedelta(seconds=1))
    )
    await db_session.commit()
    await world.runtime.recover_runs()
    await asyncio.wait_for(world.drain(), 5)
    await world.runtime.recover_runs()
    await asyncio.wait_for(world.drain(), 5)

    assert world.effects == []
    (run,) = await _runs(db_session)
    assert run.status == "finished"
    assert "definition changed" in (run.stopped or "")


# ── gate 03, ───────────────────────────────────────


async def test_a_claim_passes_over_a_run_its_driver_is_deciding_on(monkeypatch) -> None:
    """the driver read the rule as disabled, and its
    close queued for a connection past the lease; recovery claimed the run meanwhile,
    read the rule on again, and ran the refused action. The read and the close are one
    transaction with the run's row held: a claim meanwhile passes over the row, and
    finds the run closed after. Two real connections of the run pool."""
    from sqlalchemy import delete
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from app.core.config import settings
    from app.db.session import CelerySessionLocal, build_run_engine

    engine = build_run_engine(str(settings.DATABASE_URL), reserved=2)
    monkeypatch.setattr(
        db_module,
        "run_session_factory",
        async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False),
    )
    monkeypatch.setattr(db_module, "AsyncSessionLocal", CelerySessionLocal)
    runtime = type(automation_engine)()
    runtime._check_throttle = AsyncMock(return_value=True)  # type: ignore[method-assign]
    effects: list[int] = []

    async def _effect(params: dict[str, Any]) -> dict[str, Any]:
        effects.append(params["n"])
        return {"success": True}

    runtime.register_action_handler(ActionType.NOTIFY_IN_APP, _effect)
    queued: list[Any] = []
    runtime._spawn = queued.append  # type: ignore[method-assign]

    class _Valkey:
        async def set(self, *_a: Any, **_k: Any) -> Any:
            return True

    runtime._get_redis = _Valkey  # type: ignore[method-assign]
    org_id = uuid4()
    async with CelerySessionLocal() as db:
        db.add(Organization(id=org_id, name="runs", slug=uuid4().hex, is_active=True))
        await db.flush()
        record = AutomationRuleRecord(
            organization_id=org_id,
            name=f"rule-{uuid4().hex[:6]}",
            trigger_type="event",
            trigger_config={"event_pattern": "device.up"},
            actions=[_action(1)],
            status="active",
            priority=0,
            cooldown_seconds=0,
            max_triggers_per_hour=100,
        )
        db.add(record)
        await db.commit()
        rule_id = record.id

    async def _set_rule(status: str) -> None:
        async with CelerySessionLocal() as db:
            await db.execute(
                update(AutomationRuleRecord)
                .where(AutomationRuleRecord.id == rule_id)
                .values(status=status)
            )
            await db.commit()

    claim = runtime._claim_run
    read = runtime._read_rules
    claims: list[Any] = []

    async def _claim_lapsed(run_id: Any, token: Any) -> Any:
        claimed = await claim(run_id, token)
        claims.append(claimed)
        if claimed is not None and len(claims) == 1:
            # The lease lapses before the driver decides (a pool queue).
            async with CelerySessionLocal() as db:
                await db.execute(
                    update(AutomationRunRecord)
                    .where(AutomationRunRecord.id == run_id)
                    .values(lease_until=func.now() - timedelta(seconds=1))
                )
                await db.commit()
        return claimed

    async def _run_id() -> Any:
        async with CelerySessionLocal() as db:
            return (
                await db.execute(
                    select(AutomationRunRecord.id).where(AutomationRunRecord.rule_id == rule_id)
                )
            ).scalar_one()

    deciding: list[bool] = []

    async def _read_while_recovery_tries(**kwargs: Any) -> Any:
        if kwargs.get("db") is None or deciding:
            return await read(**kwargs)
        deciding.append(True)
        await _set_rule("disabled")  # committed before the driver's read
        answer = await read(**kwargs)
        await _set_rule("active")  # and on again before recovery reads it
        # Recovery's driver, meanwhile: one that took the run would run the action.
        await asyncio.wait_for(runtime._drive(await _run_id()), 10)
        return answer

    monkeypatch.setattr(runtime, "_claim_run", _claim_lapsed)
    monkeypatch.setattr(runtime, "_read_rules", _read_while_recovery_tries)
    try:
        await runtime.process_event(
            "device.up", {"device": "sw1"}, event_id=uuid4().hex, event_org_id=str(org_id)
        )
        (drive,) = queued
        await asyncio.wait_for(drive, 20)
        await asyncio.gather(*runtime._abandoned, return_exceptions=True)

        assert len(claims) == 2 and claims[1] is None, "the claim passed over the run"
        assert effects == []
        async with CelerySessionLocal() as db:
            run = (
                await db.execute(
                    select(AutomationRunRecord).where(AutomationRunRecord.rule_id == rule_id)
                )
            ).scalar_one()
        assert run.status == "finished"
        assert "definition changed" in (run.stopped or "")
        # And after it, the run is closed: nothing claims it again.
        assert await claim(run.id, uuid4()) is None
    finally:
        await engine.dispose()
        async with CelerySessionLocal() as db:
            await db.execute(
                delete(AutomationExecutionRecord).where(
                    AutomationExecutionRecord.rule_id == rule_id
                )
            )
            await db.execute(
                delete(AutomationRunRecord).where(AutomationRunRecord.rule_id == rule_id)
            )
            await db.execute(delete(AutomationRuleRecord).where(AutomationRuleRecord.id == rule_id))
            await db.execute(delete(Organization).where(Organization.id == org_id))
            await db.commit()


# ── gate 03, ────────────────────


def test_the_app_teardown_starts_the_automation_stop_before_it_awaits_anything() -> None:
    """the teardown awaited the plugin scheduler (up
    to ten seconds) and the camera streams (five) before it stopped the automation
    engine, and a result its drivers then asked within their last bound ran past
    gunicorn's graceful timeout. The engine's stop starts before the teardown's first
    await, beside the rest, and is awaited where the engine used to stop (read from the
    lifespan's own source: a whole lifespan needs every subsystem)."""
    import ast
    import pathlib

    import app.main as main

    tree = ast.parse(pathlib.Path(main.__file__).read_text(encoding="utf-8"))
    [lifespan] = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.AsyncFunctionDef) and node.name == "lifespan"
    ]
    [handover] = [
        node for node in ast.walk(lifespan) if isinstance(node, (ast.Yield, ast.YieldFrom))
    ]
    after = [node for node in ast.walk(lifespan) if getattr(node, "lineno", 0) > handover.lineno]
    first_await = min(node.lineno for node in after if isinstance(node, ast.Await))
    def _automation_stop(node: Any) -> bool:
        return (
            isinstance(node, ast.Attribute)
            and node.attr == "stop"
            and isinstance(node.value, ast.Name)
            and node.value.id == "_automation"
        )

    # Started as ``_automation.stop()``, or as ``_after(<task>, _automation.stop)``:
    # it leaves the event bus once the bus stops listening (gate 11, High 1).
    started = [
        node.lineno
        for node in after
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in {"ensure_future", "create_task"}
        and node.args
        and isinstance(node.args[0], ast.Call)
        and (
            _automation_stop(node.args[0].func)
            or (
                isinstance(node.args[0].func, ast.Name)
                and node.args[0].func.id == "_after"
                and any(_automation_stop(arg) for arg in node.args[0].args)
            )
        )
    ]
    awaited = [
        node.lineno
        for node in after
        if isinstance(node, ast.Await)
        and isinstance(node.value, ast.Name)
        and node.value.id == "automation_stopping"
    ]
    direct = [
        node.lineno
        for node in after
        if isinstance(node, ast.Await)
        and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Attribute)
        and node.value.func.attr == "stop"
        and isinstance(node.value.func.value, ast.Name)
        and "automation" in node.value.func.value.id
    ]
    assert started and min(started) < first_await
    assert awaited and min(awaited) > min(started)
    assert direct == []  # no second stop after the rest of the teardown


@pytest.mark.parametrize(
    "stalls",
    [1, 2, 3],
    ids=["the attempt out stalled", "and one more", "and two more"],
)
async def test_a_result_queued_behind_two_pools_is_recorded_through_a_stop(
    monkeypatch, stalls: int
) -> None:
    """in a stop's last bound, after a stalled
    attempt, each attempt was cut at a reconnect's share (5.5 s), while a healthy one
    waited 4.8 s for the run pool and 0.9 s for PgBouncer: two were cut before either
    sent the result. Attempts are not cut: another starts beside one not answered in
    its bound, and the one out when the stop came goes on. Here the stop comes while
    an attempt is out; that one and up to two after it stall, the next queues 5.7 s
    (scaled). The stop starts at the teardown's first step while the rest of the
    teardown takes fifteen seconds, and ends within gunicorn's graceful timeout
    (High 1)."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 12)
    scale = automation.RUN_LEASE_SECONDS / 60
    runtime = type(automation_engine)()
    attempts: list[float] = []
    landed: list[int] = []
    out = asyncio.Event()

    async def _step_run(_run_id: Any, _token: Any, **_values: Any) -> bool:
        attempts.append(time.monotonic())
        attempt = len(attempts)
        out.set()
        if attempt <= stalls:
            await asyncio.sleep(3600)  # a stalled pre-ping
        await asyncio.sleep(5.7 * scale)  # the run pool's queue, then PgBouncer's
        landed.append(attempt)
        return True

    monkeypatch.setattr(runtime, "_step_run", _step_run)

    async def _driver() -> None:
        lease = [time.monotonic(), 0.0]
        await runtime._record_result(
            uuid4(),
            uuid4(),
            lease,
            at_action=0,
            results=[],
            next_action=1,
            action_started_at=None,
        )

    runtime._spawn(_driver())
    await asyncio.wait_for(out.wait(), 5)
    began = time.monotonic()
    stopping = asyncio.ensure_future(runtime.stop())  # the teardown's first step
    await asyncio.sleep(15 * scale)  # the plugin scheduler, the camera streams
    await stopping
    took = time.monotonic() - began

    assert landed == [stalls + 1]
    assert took < 30 * scale  # GUNICORN_GRACEFUL_TIMEOUT
    assert not runtime._abandoned


async def test_a_refusal_whose_close_failed_to_commit_is_closed_after(db_session, world) -> None:
    """the driver read its rule turned off and
    wrote the close in the same transaction, and the commit failed: the run was handed
    back, and with the rule on again recovery ran the action it had refused. The
    decided close is asked again (guarded by the driver's token) and stands."""
    record = await world.rule(_action(1))
    read = world.runtime._read_rules
    commit = db_session.commit
    failed: list[bool] = []

    async def _commit_fails() -> None:
        db_session.commit = commit  # once
        failed.append(True)
        await db_session.rollback()  # a commit that fails lands nothing
        raise RuntimeError("the commit failed")

    async def _read_then_fail(**kwargs: Any) -> Any:
        if kwargs.get("db") is None or failed:
            return await read(**kwargs)
        record.status = "disabled"  # committed before the driver's read
        await db_session.flush()
        answer = await read(**kwargs)
        db_session.commit = _commit_fails  # type: ignore[method-assign]
        return answer

    world.runtime._read_rules = _read_then_fail  # type: ignore[method-assign]
    try:
        await world.deliver("event-commit-fails")
        await asyncio.wait_for(world.drain(), 10)
    finally:
        world.runtime._read_rules = read  # type: ignore[method-assign]
        db_session.commit = commit  # type: ignore[method-assign]
    assert failed == [True]

    record.status = "active"
    await db_session.flush()
    await db_session.execute(
        update(AutomationRunRecord).values(lease_until=func.now() - timedelta(seconds=1))
    )
    await db_session.commit()
    await world.runtime.recover_runs()
    await asyncio.wait_for(world.drain(), 5)

    assert world.effects == []
    (run,) = await _runs(db_session)
    assert run.status == "finished"
    assert "definition changed" in (run.stopped or "")


async def test_a_refusal_whose_close_a_stop_cut_is_closed_within_the_stop(
    db_session, world
) -> None:
    """a stop cancelled the driver while the
    close it had decided was being committed; the transaction rolled back, the run
    stayed open, and recovery ran the refused action once the rule was on again. The
    decided close is asked within the stop's last bound before the driver ends."""
    import contextlib

    record = await world.rule(_action(1))
    read = world.runtime._read_rules
    commit = db_session.commit
    cut: list[bool] = []

    async def _commit_cut() -> None:
        db_session.commit = commit  # once
        cut.append(True)
        await db_session.rollback()  # a commit the stop cancelled lands nothing
        raise asyncio.CancelledError

    async def _read_then_stop(**kwargs: Any) -> Any:
        if kwargs.get("db") is None or cut:
            return await read(**kwargs)
        record.status = "disabled"
        await db_session.flush()
        answer = await read(**kwargs)
        db_session.commit = _commit_cut  # type: ignore[method-assign]
        return answer

    world.runtime._read_rules = _read_then_stop  # type: ignore[method-assign]
    try:
        await world.deliver("event-stop-cuts")
        with contextlib.suppress(asyncio.CancelledError):
            await asyncio.wait_for(world.drain(), 10)
    finally:
        world.runtime._read_rules = read  # type: ignore[method-assign]
        db_session.commit = commit  # type: ignore[method-assign]
    assert cut == [True]

    record.status = "active"
    await db_session.flush()
    await db_session.execute(
        update(AutomationRunRecord).values(lease_until=func.now() - timedelta(seconds=1))
    )
    await db_session.commit()
    await world.runtime.recover_runs()
    await asyncio.wait_for(world.drain(), 5)
    await world.runtime.recover_runs()
    await asyncio.wait_for(world.drain(), 5)

    assert world.effects == []
    (run,) = await _runs(db_session)
    assert run.status == "finished"
    assert "definition changed" in (run.stopped or "")


async def test_a_definition_check_that_does_not_answer_is_given_up(
    db_session, world, monkeypatch
) -> None:
    """the definition check's transaction
    was not bounded, and each statement could wait the engine's 30 s command bound
    while it held the run's row. It is given a sixth of the lease: one that does not
    answer decides nothing, and the run is handed back unrun."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 6)
    await world.rule(_action(1))
    read = world.runtime._read_rules
    hung: list[bool] = []

    async def _hangs(**kwargs: Any) -> Any:
        if kwargs.get("db") is None or hung:
            return await read(**kwargs)
        hung.append(True)
        await asyncio.sleep(3600)  # a statement that does not answer
        return await read(**kwargs)

    world.runtime._read_rules = _hangs  # type: ignore[method-assign]
    try:
        await world.deliver("event-hangs")
        began = time.monotonic()
        await asyncio.wait_for(world.drain(), 10)
        took = time.monotonic() - began
    finally:
        world.runtime._read_rules = read  # type: ignore[method-assign]
    await asyncio.gather(*world.runtime._abandoned, return_exceptions=True)

    assert hung == [True]
    assert took < automation.RUN_LEASE_SECONDS / 6 + 1.0 + 1.0  # its bound, the hand-back
    assert world.effects == []
    (run,) = await _runs(db_session)
    assert run.lease_token is None and run.status not in ("recording", "counting", "finished")


# ── gate 03, ─────────────────────────────────────


@pytest.mark.parametrize("stalls", [1, 2], ids=["the attempt out stalled", "and one more"])
@pytest.mark.parametrize("step", ["a first delay through a stop", "a hand-back"])
async def test_a_first_delay_or_a_hand_back_queued_behind_two_pools_is_recorded(
    monkeypatch, step: str, stalls: int
) -> None:
    """an action's first delay and a hand-back were
    still asked one attempt at a time, each cut at its bound: one that waited 4.8 s for
    the run pool and 0.9 s for PgBouncer (5.7 s, scaled) was cut before it sent its
    write, the run left admitting (closed unrun by recovery) or its action recorded as
    interrupted. Their attempts are hedged; the first delay's attempt out when a stop
    comes goes on in the stop's last bound."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 12)
    scale = automation.RUN_LEASE_SECONDS / 60
    runtime = type(automation_engine)()
    attempts: list[float] = []
    landed: list[int] = []
    out = asyncio.Event()

    async def _step_run(_run_id: Any, _token: Any, **_values: Any) -> bool:
        attempts.append(time.monotonic())
        attempt = len(attempts)
        out.set()
        if attempt <= stalls:
            await asyncio.sleep(3600)  # a stalled pre-ping
        await asyncio.sleep(5.7 * scale)  # the run pool's queue, then PgBouncer's
        landed.append(attempt)
        return True

    monkeypatch.setattr(runtime, "_step_run", _step_run)
    lease = [time.monotonic(), 0.0]
    began = time.monotonic()
    if step == "a hand-back":
        await runtime._hand_back(
            uuid4(),
            uuid4(),
            delay_served=False,
            lease=lease,
            until=time.monotonic() + automation._stop_bound(),
        )
    else:
        waiting = {"renew": False, "status": "waiting", "lease_token": None, "lease_until": None}
        runtime._spawn(runtime._record_wait(uuid4(), uuid4(), lease, waiting))
        await asyncio.wait_for(out.wait(), 5)
        await runtime.stop()
    took = time.monotonic() - began

    assert landed == [stalls + 1]
    assert took < automation._stop_bound() + automation.RUN_LEASE_SECONDS / 6
    await asyncio.gather(*runtime._abandoned, return_exceptions=True)


async def test_a_first_delay_s_attempt_out_when_a_stop_comes_goes_on_in_its_bound(
    monkeypatch,
) -> None:
    """the attempt out when a stop cancels the driver is the
    one that can land (queued for the run pool, then PgBouncer; every later attempt
    stalls). Carried into the stop's last bound, it records the first delay; abandoned
    there, the run was closed unrun."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 12)
    scale = automation.RUN_LEASE_SECONDS / 60
    runtime = type(automation_engine)()
    landed: list[int] = []
    attempts: list[int] = []
    out = asyncio.Event()

    async def _step_run(_run_id: Any, _token: Any, **_values: Any) -> bool:
        attempts.append(len(attempts) + 1)
        attempt = attempts[-1]
        out.set()
        if attempt > 1:
            await asyncio.sleep(3600)  # a stalled pre-ping
        await asyncio.sleep(5.7 * scale)  # the run pool's queue, then PgBouncer's
        landed.append(attempt)
        return True

    monkeypatch.setattr(runtime, "_step_run", _step_run)
    waiting = {"renew": False, "status": "waiting", "lease_token": None, "lease_until": None}
    runtime._spawn(runtime._record_wait(uuid4(), uuid4(), [time.monotonic(), 0.0], waiting))
    await asyncio.wait_for(out.wait(), 5)
    began = time.monotonic()
    await runtime.stop()
    took = time.monotonic() - began

    assert landed == [1]
    # The stop ends when that attempt lands, not when its bound runs out: it is the
    # same write, carried into the bound.
    assert took < automation._stop_bound() * 0.8
    await asyncio.gather(*runtime._abandoned, return_exceptions=True)


async def test_a_definition_is_decided_only_with_the_lease_to_close_it_in(
    db_session, world
) -> None:
    """a claim slow to be answered left the database
    a lease about to lapse; the driver read its rule turned off, the close's commit
    failed, and another driver claimed the run before the close was asked again. The
    driver decides only while the database's clock gives it the lease for the check and
    a decided close after it: short of that, it renews the lease first."""
    import app.services.automation as automation

    record = await world.rule(_action(1))
    claim = world.runtime._claim_run
    read = world.runtime._read_rules
    left: list[float] = []

    async def _claim_short(run_id: Any, token: Any) -> Any:
        claimed = await claim(run_id, token)
        if claimed is not None and not left:
            # The database's lease about to lapse: five seconds of it left.
            await db_session.execute(
                update(AutomationRunRecord)
                .where(AutomationRunRecord.id == run_id)
                .values(lease_until=func.clock_timestamp() + timedelta(seconds=5))
            )
            await db_session.commit()
        return claimed

    async def _read_disabled(**kwargs: Any) -> Any:
        if kwargs.get("db") is None or left:
            return await read(**kwargs)
        lease_left = (
            await db_session.execute(
                select(
                    func.extract("epoch", AutomationRunRecord.lease_until - func.clock_timestamp())
                )
            )
        ).scalar_one()
        left.append(float(lease_left))
        record.status = "disabled"  # read as turned off
        await db_session.flush()
        return await read(**kwargs)

    world.runtime._claim_run = _claim_short  # type: ignore[method-assign]
    world.runtime._read_rules = _read_disabled  # type: ignore[method-assign]
    try:
        await world.deliver("event-short-lease")
        await asyncio.wait_for(world.drain(), 10)
    finally:
        world.runtime._claim_run = claim  # type: ignore[method-assign]
        world.runtime._read_rules = read  # type: ignore[method-assign]

    assert left and left[0] > automation._deciding_margin()  # renewed before deciding
    assert world.effects == []
    (run,) = await _runs(db_session)
    assert run.status == "finished"
    assert "definition changed" in (run.stopped or "")


async def test_a_step_waits_on_no_row_lock_past_the_run_engine_s_lock_wait(monkeypatch) -> None:
    """a step's attempt waited on a run row another
    transaction had updated and not committed for the 30 s command bound, holding a
    connection of the run pool the while (hedged attempts of one write behind each
    other took it from an unrelated result). It gives up at the run engine's lock wait
    and is asked again. Two real connections."""
    from sqlalchemy import delete
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from app.core.config import settings
    from app.db.session import CelerySessionLocal, build_run_engine

    engine = build_run_engine(str(settings.DATABASE_URL), reserved=2)
    monkeypatch.setattr(
        db_module,
        "run_session_factory",
        async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False),
    )
    monkeypatch.setattr(db_module, "AsyncSessionLocal", CelerySessionLocal)
    runtime = type(automation_engine)()
    runtime._check_throttle = AsyncMock(return_value=True)  # type: ignore[method-assign]
    queued: list[Any] = []
    runtime._spawn = queued.append  # type: ignore[method-assign]

    class _Valkey:
        async def set(self, *_a: Any, **_k: Any) -> Any:
            return True

    runtime._get_redis = _Valkey  # type: ignore[method-assign]
    org_id = uuid4()
    async with CelerySessionLocal() as db:
        db.add(Organization(id=org_id, name="runs", slug=uuid4().hex, is_active=True))
        await db.flush()
        record = AutomationRuleRecord(
            organization_id=org_id,
            name=f"rule-{uuid4().hex[:6]}",
            trigger_type="event",
            trigger_config={"event_pattern": "device.up"},
            actions=[_action(1)],
            status="active",
            priority=0,
            cooldown_seconds=0,
            max_triggers_per_hour=100,
        )
        db.add(record)
        await db.commit()
        rule_id = record.id
    token = uuid4()
    try:
        await runtime.process_event(
            "device.up", {"device": "sw1"}, event_id=uuid4().hex, event_org_id=str(org_id)
        )
        for drive in queued:
            drive.close()  # no driver: the run is held below as one would hold it
        async with CelerySessionLocal() as db:
            run_id = (
                await db.execute(
                    select(AutomationRunRecord.id).where(AutomationRunRecord.rule_id == rule_id)
                )
            ).scalar_one()
            await db.execute(
                update(AutomationRunRecord)
                .where(AutomationRunRecord.id == run_id)
                .values(
                    status="running",
                    lease_token=token,
                    lease_until=func.now() + timedelta(seconds=60),
                )
            )
            await db.commit()
        async with CelerySessionLocal() as holder:
            # Another transaction updated the row and has not committed.
            await holder.execute(
                update(AutomationRunRecord)
                .where(AutomationRunRecord.id == run_id)
                .values(updated_at=func.now())
            )
            began = time.monotonic()
            answer = await asyncio.wait_for(runtime._step_run(run_id, token), 20)
            took = time.monotonic() - began
            await holder.rollback()

        assert answer is None  # not recorded: asked again after the usual pause
        assert took < 5
        assert await runtime._step_run(run_id, token) is True
    finally:
        await engine.dispose()
        async with CelerySessionLocal() as db:
            await db.execute(
                delete(AutomationRunRecord).where(AutomationRunRecord.rule_id == rule_id)
            )
            await db.execute(delete(AutomationRuleRecord).where(AutomationRuleRecord.id == rule_id))
            await db.execute(delete(Organization).where(Organization.id == org_id))
            await db.commit()


async def test_a_hand_back_s_attempt_out_when_a_stop_comes_goes_on_in_its_bound(
    monkeypatch,
) -> None:
    """a hand-back (an action start or a last check
    not answered) asked when a stop cancels the driver abandoned its attempts before
    asking again in the stop's bound; the one queued attempt that could land was lost,
    and recovery closed unrun an admitted run. Carried into the bound, it lands."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 12)
    scale = automation.RUN_LEASE_SECONDS / 60
    runtime = type(automation_engine)()
    landed: list[int] = []
    attempts: list[int] = []
    out = asyncio.Event()

    async def _step_run(_run_id: Any, _token: Any, **values: Any) -> bool:
        assert values["status"] == "running" and values["lease_token"] is None
        attempts.append(len(attempts) + 1)
        attempt = attempts[-1]
        out.set()
        if attempt > 1:
            await asyncio.sleep(3600)  # a stalled pre-ping
        await asyncio.sleep(5.7 * scale)  # the run pool's queue, then PgBouncer's
        landed.append(attempt)
        return True

    monkeypatch.setattr(runtime, "_step_run", _step_run)
    runtime._spawn(
        runtime._hand_back(uuid4(), uuid4(), delay_served=False, lease=[time.monotonic(), 0.0])
    )
    await asyncio.wait_for(out.wait(), 5)
    began = time.monotonic()
    await runtime.stop()
    took = time.monotonic() - began

    assert landed == [1]
    assert took < automation._stop_bound() * 0.8
    await asyncio.gather(*runtime._abandoned, return_exceptions=True)


async def test_one_attempt_of_a_write_waits_out_a_locked_row(monkeypatch) -> None:
    """every attempt gave up at the lock wait and went
    back to the queues; a write whose row came free late was asked by attempts each
    queued anew, and the last came after the stop's bound. The write's one waiter keeps
    its connection and lands once the row is free; another attempt still gives up. Two
    real connections."""
    from sqlalchemy import delete
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    import app.services.automation as automation
    from app.core.config import settings
    from app.db.session import CelerySessionLocal, build_run_engine

    engine = build_run_engine(str(settings.DATABASE_URL), reserved=2)
    monkeypatch.setattr(
        db_module,
        "run_session_factory",
        async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False),
    )
    monkeypatch.setattr(db_module, "AsyncSessionLocal", CelerySessionLocal)
    runtime = type(automation_engine)()
    org_id = uuid4()
    async with CelerySessionLocal() as db:
        db.add(Organization(id=org_id, name="runs", slug=uuid4().hex, is_active=True))
        await db.flush()
        record = AutomationRuleRecord(
            organization_id=org_id,
            name=f"rule-{uuid4().hex[:6]}",
            trigger_type="event",
            trigger_config={"event_pattern": "device.up"},
            actions=[_action(1)],
            status="active",
            priority=0,
            cooldown_seconds=0,
            max_triggers_per_hour=100,
        )
        db.add(record)
        await db.flush()
        token = uuid4()
        run = AutomationRunRecord(
            rule_id=record.id,
            organization_id=org_id,
            event_id=uuid4().hex,
            status="running",
            definition_digest="0" * 64,
            triggered_at=datetime.now(UTC),
            trigger_data={"device": "sw1"},
            lease_token=token,
            lease_until=datetime.now(UTC) + timedelta(seconds=60),
            next_action=0,
        )
        db.add(run)
        await db.commit()
        rule_id, run_id = record.id, run.id
    try:
        async with CelerySessionLocal() as holder:
            # Another transaction updated the row and has not committed.
            await holder.execute(
                update(AutomationRunRecord)
                .where(AutomationRunRecord.id == run_id)
                .values(updated_at=func.now())
            )

            async def _as(turn: Any) -> Any:
                automation._ROW_WAIT.set(turn)
                return await runtime._step_run(run_id, token)

            taken = automation._RowWait()
            taken.holder = object()  # another attempt of the write waits already
            other = await asyncio.wait_for(asyncio.ensure_future(_as(taken)), 20)
            began = time.monotonic()
            free = automation._RowWait()
            waiter = asyncio.ensure_future(_as(free))
            await asyncio.sleep(1.5)
            assert not waiter.done()  # still waiting on its connection
            await holder.rollback()
            answer = await asyncio.wait_for(waiter, 20)
            took = time.monotonic() - began

        assert other is None  # gave up at the lock wait
        assert answer is True and took >= 1.5
        assert free.taken is False  # given back
    finally:
        await engine.dispose()
        async with CelerySessionLocal() as db:
            await db.execute(
                delete(AutomationRunRecord).where(AutomationRunRecord.rule_id == rule_id)
            )
            await db.execute(delete(AutomationRuleRecord).where(AutomationRuleRecord.id == rule_id))
            await db.execute(delete(Organization).where(Organization.id == org_id))
            await db.commit()


@asynccontextmanager
async def _two_runs_behind_a_run_pool(monkeypatch, *, connections: int):
    """A run pool of ``connections`` and no overflow, two runs (A and B) held by a
    driver's token, and a transaction holding run A's row updated and not committed.
    Yields (runtime, engine, token, run A, run B, holder)."""
    from sqlalchemy import delete
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from app.core.config import settings
    from app.db.session import CelerySessionLocal, build_run_engine

    monkeypatch.setattr(settings, "RUN_DB_MAX_OVERFLOW", 0)
    engine = build_run_engine(str(settings.DATABASE_URL), reserved=connections)
    monkeypatch.setattr(
        db_module,
        "run_session_factory",
        async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False),
    )
    monkeypatch.setattr(db_module, "AsyncSessionLocal", CelerySessionLocal)
    runtime = type(automation_engine)()
    org_id = uuid4()
    token = uuid4()
    async with CelerySessionLocal() as db:
        db.add(Organization(id=org_id, name="runs", slug=uuid4().hex, is_active=True))
        await db.flush()
        record = AutomationRuleRecord(
            organization_id=org_id,
            name=f"rule-{uuid4().hex[:6]}",
            trigger_type="event",
            trigger_config={"event_pattern": "device.up"},
            actions=[_action(1)],
            status="active",
            priority=0,
            cooldown_seconds=0,
            max_triggers_per_hour=100,
        )
        db.add(record)
        await db.flush()
        runs = [
            AutomationRunRecord(
                rule_id=record.id,
                organization_id=org_id,
                event_id=uuid4().hex,
                status="running",
                definition_digest="0" * 64,
                triggered_at=datetime.now(UTC),
                trigger_data={"device": "sw1"},
                lease_token=token,
                lease_until=datetime.now(UTC) + timedelta(seconds=60),
                next_action=0,
            )
            for _ in range(2)
        ]
        db.add_all(runs)
        await db.commit()
        rule_id, run_a, run_b = record.id, runs[0].id, runs[1].id
    try:
        async with CelerySessionLocal() as holder:
            await holder.execute(
                update(AutomationRunRecord)
                .where(AutomationRunRecord.id == run_a)
                .values(updated_at=func.now())
            )
            try:
                yield runtime, engine, token, run_a, run_b, holder
            finally:
                await holder.rollback()
    finally:
        await asyncio.gather(*runtime._abandoned, return_exceptions=True)
        await engine.dispose()
        async with CelerySessionLocal() as db:
            await db.execute(
                delete(AutomationRunRecord).where(AutomationRunRecord.rule_id == rule_id)
            )
            await db.execute(delete(AutomationRuleRecord).where(AutomationRuleRecord.id == rule_id))
            await db.execute(delete(Organization).where(Organization.id == org_id))
            await db.commit()


async def test_a_stop_does_not_give_a_write_a_second_waiter(monkeypatch) -> None:
    """the turn to wait out a locked row belonged to
    one call of ``_hedged``; carried into a stop's bound, the write's attempts got a
    second waiter, the run pool's two connections both waited on run A's row, and run
    B's result (its row free) found no connection. The turn is the write's: B's result
    lands while A's write still waits. Two real connections, no overflow."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 12)
    async with _two_runs_behind_a_run_pool(monkeypatch, connections=2) as (
        runtime,
        _engine,
        token,
        run_a,
        run_b,
        holder,
    ):
        out: set[asyncio.Task[tuple[float, Any]]] = set()

        def _write_a() -> Any:
            return runtime._step_run(run_a, token, status="running")

        until = time.monotonic() + 30
        first = asyncio.ensure_future(
            runtime._hedged(_write_a, lambda: until - time.monotonic(), out)
        )
        await asyncio.sleep(1.0)  # its first attempt waits on run A's row
        first.cancel()  # a stop: the attempts are carried on
        await asyncio.gather(first, return_exceptions=True)
        assert out
        carried = asyncio.ensure_future(
            runtime._hedged(_write_a, lambda: until - time.monotonic(), out)
        )
        await asyncio.sleep(3.0)  # the carried call starts attempts of its own

        b = await asyncio.wait_for(runtime._step_run(run_b, token, status="running"), 10)
        assert b is True  # a connection was there for run B's result
        assert not carried.done()  # A still waits, on one connection

        await holder.rollback()
        answer, _sent = await asyncio.wait_for(carried, 20)
        assert answer is True
        runtime._abandon_all(out)


async def test_the_attempt_that_meets_a_locked_row_waits_when_the_first_stalled(
    monkeypatch,
) -> None:
    """the first attempt of a write was its waiter
    before it had a connection; stalled in its checkout, it left a sibling that reached
    the locked row to give up, and the write was asked only by attempts queued anew
    after the row came free. An attempt with a usable connection takes the turn, waits
    at the row and lands when it is released."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 12)
    async with _two_runs_behind_a_run_pool(monkeypatch, connections=2) as (
        runtime,
        _engine,
        token,
        run_a,
        _run_b,
        holder,
    ):
        calls = [0]
        in_flight: set[int] = set()
        answers: dict[int, Any] = {}

        async def _write_a() -> Any:
            calls[0] += 1
            me = calls[0]
            if me == 1:
                await asyncio.sleep(3600)  # stalled before it had a connection
            in_flight.add(me)
            try:
                answers[me] = await runtime._step_run(run_a, token, status="running")
                return answers[me]
            finally:
                in_flight.discard(me)

        out: set[asyncio.Task[tuple[float, Any]]] = set()
        until = time.monotonic() + 30
        task = asyncio.ensure_future(
            runtime._hedged(_write_a, lambda: until - time.monotonic(), out)
        )
        await asyncio.sleep(2.5)  # a sibling reaches the row
        samples = []
        for _ in range(5):
            samples.append(set(in_flight))
            await asyncio.sleep(0.25)
        await holder.rollback()
        answer, _sent = await asyncio.wait_for(task, 20)
        runtime._abandon_all(out)

        assert answer is True
        # One attempt stayed at the locked row throughout (each other gives up at the
        # lock wait, in a twentieth of a second), and it is the one that landed.
        (waiter,) = set.intersection(*samples)
        assert waiter != 1 and answers[waiter] is True


async def test_a_late_admission_renews_its_lease_before_the_throttle_is_asked(
    db_session, world, monkeypatch
) -> None:
    """an admission answered late left the database's
    lease nearly gone; the throttle let the run in and its first delay came after the
    lease. The lease is renewed before the throttle is asked, and the run records its
    first delay."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 1.2)
    await world.rule(_action(1, delay=60))
    step = world.runtime._step_run
    throttle = world.runtime._check_throttle
    order: list[str] = []

    async def _late(run_id: Any, token: Any, **values: Any) -> bool | None:
        answer = await step(run_id, token, **values)
        if values.get("status") == "admitting":
            order.append("admitted")
            await asyncio.sleep(0.9)  # the answer comes late: little lease left
        elif not values:
            order.append("renewed")
        return answer

    async def _throttle(rule: Any) -> bool:
        order.append("throttle")
        return await throttle(rule)

    world.runtime._step_run = _late
    world.runtime._check_throttle = _throttle
    await world.deliver()
    await world.drain()

    assert order[:3] == ["admitted", "renewed", "throttle"]
    (run,) = await _runs(db_session)
    assert (run.status, run.lease_token) == ("waiting", None)
    assert (world.effects, world.later) == ([], [60])


async def test_a_slow_throttle_leaves_the_first_start_its_lease(
    db_session, world, monkeypatch
) -> None:
    """the lease was checked before the throttle
    only, and the keeper's first renewal came a third of a lease after it started; a
    throttle that answered slowly left the first start and its hand-back too little
    of the lease, and recovery closed unrun a run the throttle had counted. The keeper
    renews from the lease's last acknowledged renewal (here at once, while the throttle
    is asked). Past the throttle the lease is short of the margin (here the keeper's
    renewals go unanswered): the admitted run is handed back at once, and a later
    driver records its first delay without asking the throttle again (a
    renewal first could outlast what was left of the lease)."""
    import app.services.automation as automation

    # The bounds are shares of the lease: with a short one a busy machine alone was too slow.
    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 4.8)
    await world.rule(_action(1, delay=60))
    step = world.runtime._step_run
    throttle = world.runtime._check_throttle
    asking = [False]
    log: list[tuple[str, float]] = []

    async def _steps(run_id: Any, token: Any, **values: Any) -> bool | None:
        if values.get("status") == "admitting":
            await asyncio.sleep(2.2)  # a late answer: a little over the margin left
            answer = await step(run_id, token, **values)
            log.append(("admitted", time.monotonic()))
            return answer
        if not values or values == {"renew": True}:
            if asking[0]:
                log.append(("renewal unanswered", time.monotonic()))
                return None
            answer = await step(run_id, token, **values)
            log.append(("renewed", time.monotonic()))
            return answer
        if values.get("status") == "waiting":
            log.append(("waiting", time.monotonic()))
        if values.get("status") == "running" and values.get("lease_token", True) is None:
            log.append(("handed back", time.monotonic()))
        return await step(run_id, token, **values)

    async def _slow(rule: Any) -> bool:
        asking[0] = True
        log.append(("throttle", time.monotonic()))
        try:
            await asyncio.sleep(2)
            return await throttle(rule)
        finally:
            asking[0] = False
            log.append(("allowed", time.monotonic()))

    world.runtime._step_run = _steps
    world.runtime._check_throttle = _slow
    await world.deliver()
    await world.drain()

    names = [name for name, _ in log]
    asked = dict(log)["throttle"]
    first_try = next(at for name, at in log if name == "renewal unanswered")
    assert first_try - asked < 0.6  # from the lease, not a third of a lease later
    after = names[names.index("allowed") :]
    assert after[1:] == ["handed back"]  # no renewal first, no delay in what was left
    (run,) = await _runs(db_session)
    assert (run.status, run.lease_token, run.action_started_at) == ("running", None, None)

    await world.runtime.recover_runs()
    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, run.lease_token) == ("waiting", None)
    assert [name for name, _ in log].count("throttle") == 1  # asked once
    assert (world.effects, world.later) == ([], [60])


async def test_a_stop_during_an_unanswered_start_s_hand_back_asks_in_one_bound(
    db_session, world, monkeypatch
) -> None:
    """a stop that reached the hand-back of an
    unanswered start asked again in its bound (``_hand_back``), and the driver's stop
    handler asked a second time in a fresh one: two bounds past the graceful timeout.
    One bound."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 12)
    await world.rule(_action(1))
    step = world.runtime._step_run
    lapse = world.runtime._step_until_lapse
    handing = asyncio.Event()
    bounded: list[float] = []

    async def _steps(run_id: Any, token: Any, **values: Any) -> bool | None:
        if values.get("action_started_at") is not None:
            await asyncio.sleep(3600)  # the start is never answered
        if "lease_token" in values and values["lease_token"] is None:
            handing.set()
            await asyncio.sleep(3600)  # nor is the hand-back
        return await step(run_id, token, **values)

    async def _counted(*args: Any, **kwargs: Any) -> Any:
        if kwargs.get("until") is not None and "lease_token" in kwargs:
            bounded.append(kwargs["until"])
        return await lapse(*args, **kwargs)

    world.runtime._step_run = _steps
    world.runtime._step_until_lapse = _counted
    await world.deliver()
    driver = asyncio.ensure_future(world.drain())
    await asyncio.wait_for(handing.wait(), 20)
    driver.cancel()
    await asyncio.gather(driver, return_exceptions=True)
    await asyncio.gather(*world.runtime._abandoned, return_exceptions=True)

    assert len(bounded) == 1


# ── gate 03, ──────────────────────────────────────


async def test_a_stop_after_the_throttle_allowed_a_run_keeps_it_admitted(
    db_session, world, monkeypatch
) -> None:
    """past the throttle's yes the lease was renewed
    first, and a stop during that renewal left the counted run admitting; recovery
    closed it unrun. The lease short past the throttle, the admitted run is handed back
    at once; a stop while that is asked asks again in the stop's bound. One throttle
    decision, one run of the action."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 1.2)
    await world.rule(_action(1))
    step = world.runtime._step_run
    throttle = world.runtime._check_throttle
    asking = [False]
    hold = [True]
    handing = asyncio.Event()

    async def _steps(run_id: Any, token: Any, **values: Any) -> bool | None:
        if values.get("status") == "admitting":
            await asyncio.sleep(0.55)  # a late answer: a little over the margin left
            return await step(run_id, token, **values)
        if (not values or values == {"renew": True}) and asking[0]:
            return None  # the keeper's renewals go unanswered while the throttle is asked
        if values.get("status") == "running" and values.get("lease_token", True) is None:
            if hold[0]:
                handing.set()
                await asyncio.sleep(30)  # the hand-back's first attempt not answered
        return await step(run_id, token, **values)

    async def _slow(rule: Any) -> bool:
        asking[0] = True
        try:
            await asyncio.sleep(0.5)
            return await throttle(rule)
        finally:
            asking[0] = False

    world.runtime._step_run = _steps
    world.runtime._check_throttle = _slow
    await world.deliver()
    driver = asyncio.create_task(world.drain())
    await asyncio.wait_for(handing.wait(), 10)
    hold[0] = False
    driver.cancel()  # a stop while the admitted run is handed back
    with pytest.raises(asyncio.CancelledError):
        await driver
    await asyncio.gather(*world.runtime._abandoned, return_exceptions=True)

    (run,) = await _runs(db_session)
    assert (run.status, run.lease_token, run.action_started_at, world.effects) == (
        "running",
        None,
        None,
        [],
    )

    world.runtime._step_run = step
    world.runtime._check_throttle = throttle
    await world.runtime.recover_runs()
    await world.drain()

    (run,) = await _runs(db_session)
    assert (run.status, world.effects) == ("finished", [1])
    assert throttle.await_count == 1, "admitted once"


async def test_a_write_s_turn_is_held_until_its_transaction_ends(monkeypatch) -> None:
    """the turn was given back when the statement
    ended, before the commit; the write's next attempt took it and waited behind the
    first attempt's own update while that commit stalled, and the run pool's two
    connections were both held from run B's result. The turn is held until the
    transaction ends: B's result lands while A's commit still stalls. Two real
    connections, no overflow."""
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 12)
    async with _two_runs_behind_a_run_pool(monkeypatch, connections=2) as (
        runtime,
        engine,
        token,
        run_a,
        run_b,
        holder,
    ):
        await holder.rollback()  # run A's row is free: A's first attempt updates it
        stall = [True]
        stalled = asyncio.Event()
        release = asyncio.Event()

        class _Stalling(AsyncSession):
            async def commit(self) -> None:
                if stall[0]:
                    stall[0] = False
                    stalled.set()
                    await release.wait()  # the first commit, A's, stalls
                await super().commit()

        monkeypatch.setattr(
            db_module,
            "run_session_factory",
            async_sessionmaker(engine, class_=_Stalling, expire_on_commit=False),
        )
        out: set[asyncio.Task[tuple[float, Any]]] = set()

        def _write_a() -> Any:
            return runtime._step_run(run_a, token, status="running")

        until = time.monotonic() + 30
        write = asyncio.ensure_future(
            runtime._hedged(_write_a, lambda: until - time.monotonic(), out)
        )
        try:
            await asyncio.wait_for(stalled.wait(), 10)
            await asyncio.sleep(3.0)  # past the attempt bound: the write asks again

            b = await asyncio.wait_for(runtime._step_run(run_b, token, status="running"), 10)
            assert b is True  # a connection was there for run B's result
            assert not write.done()  # A's commit still stalls

            release.set()
            answer, _sent = await asyncio.wait_for(write, 20)
            assert answer is True
        finally:
            # A failure ends here too: the stalled commit and every attempt let go.
            release.set()
            write.cancel()
            runtime._abandon_all(out)
            await asyncio.gather(write, *runtime._abandoned, return_exceptions=True)


def _stall_statement(
    engine: Any, prefix: str, stall: list[bool], stalled: asyncio.Event, release: asyncio.Event
) -> None:
    """The run engine's first statement starting with ``prefix`` waits for ``release``
    before it is sent (in the greenlet SQLAlchemy runs it in)."""
    from sqlalchemy import event
    from sqlalchemy.util import await_only

    def _before(_conn: Any, _cursor: Any, statement: str, *_rest: Any) -> None:
        if stall[0] and statement.lstrip().upper().startswith(prefix):
            stall[0] = False
            stalled.set()
            await_only(release.wait())

    event.listen(engine.sync_engine, "before_cursor_execute", _before)


async def test_a_turn_holder_stalled_before_its_update_gives_the_turn_on(monkeypatch) -> None:
    """G03-6: the attempt holding a write's turn
    stalled opening its savepoint, before its update; every later attempt asked nothing
    until the stalled connection's command timeout, past a stop's bound, and recovery
    recorded the finished action as interrupted. Unanswered past its attempt's bound
    where it holds no lock of the row, the holder gives the turn to the next attempt:
    the result lands on the second connection within a stop's bound, and the stalled
    attempt, answered late, asks nothing. Two real connections, no overflow. The stall
    is the SAVEPOINT statement itself (SQLAlchemy sends it with the nested transaction's
    first use of its connection: G03-6 delta review)."""
    import app.services.automation as automation
    from app.db.session import CelerySessionLocal

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 12)
    async with _two_runs_behind_a_run_pool(monkeypatch, connections=2) as (
        runtime,
        engine,
        token,
        run_a,
        _run_b,
        holder,
    ):
        await holder.rollback()  # run A's row is free
        stall = [True]
        stalled = asyncio.Event()
        release = asyncio.Event()

        _stall_statement(engine, "SAVEPOINT", stall, stalled, release)
        out: set[asyncio.Task[tuple[float, Any]]] = set()

        def _write_a() -> Any:
            return runtime._step_run(run_a, token, status="running", next_action=3)

        # A stop's window: the result must land in it.
        until = time.monotonic() + automation._stop_bound()
        write = asyncio.ensure_future(
            runtime._hedged(_write_a, lambda: until - time.monotonic(), out)
        )
        try:
            await asyncio.wait_for(stalled.wait(), 10)
            answer, _sent = await asyncio.wait_for(write, 20)
            assert answer is True
            assert time.monotonic() <= until
            release.set()
            late = await asyncio.wait_for(asyncio.gather(*out), 20)
            assert late and all(result is None for _sent, result in late)
        finally:
            release.set()
            write.cancel()
            runtime._abandon_all(out)
            await asyncio.gather(write, *runtime._abandoned, return_exceptions=True)
        async with CelerySessionLocal() as db:
            assert (await db.get(AutomationRunRecord, run_a)).next_action == 3


async def test_a_waiter_at_a_locked_row_lets_another_run_s_result_through(monkeypatch) -> None:
    """G03-6 delta reviews: run A's row is locked; the holder of its write's turn
    stalled rolling back to its savepoint after the lock wait, holding one of two run
    connections, and new connections are refused (the database at its limit). The
    attempt that took the turn waited the row out on the other and run B's result found
    none (High 2); trying once and ending lost the write's place (the next review);
    ending the stalled connection left B a place only a refused new connection could
    fill (the one after). The waiter hands its connection back at each lock wait while
    the pool is full and queues again: B's result lands, and A's write lands soon after
    the row comes free, the stalled holder never answering. Two connections, no
    overflow."""
    import asyncpg
    from sqlalchemy import event

    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 12)
    async with _two_runs_behind_a_run_pool(monkeypatch, connections=2) as (
        runtime,
        engine,
        token,
        run_a,
        run_b,
        holder,
    ):
        # Run A's row stays locked by ``holder`` until it is freed below.
        refused = [False]

        @event.listens_for(engine.sync_engine, "do_connect")
        def _limit(*_args: Any) -> None:
            if refused[0]:
                raise asyncpg.exceptions.TooManyConnectionsError("sorry, too many clients")

        stall = [True]
        stalled = asyncio.Event()
        release = asyncio.Event()
        _stall_statement(engine, "ROLLBACK TO SAVEPOINT", stall, stalled, release)
        out: set[asyncio.Task[tuple[float, Any]]] = set()

        def _write_a() -> Any:
            return runtime._step_run(run_a, token, status="running")

        until = time.monotonic() + 30
        write = asyncio.ensure_future(
            runtime._hedged(_write_a, lambda: until - time.monotonic(), out)
        )
        try:
            await asyncio.wait_for(stalled.wait(), 10)
            await asyncio.sleep(4.0)  # past the attempt bound: the turn has passed on
            refused[0] = True  # both connections are open; no new one is let in
            b = await asyncio.wait_for(runtime._step_run(run_b, token, status="running"), 10)
            assert b is True  # the waiter's connection went to run B's result
            assert not write.done()

            await holder.rollback()  # A's row comes free
            freed = time.monotonic()
            answer, _sent = await asyncio.wait_for(write, 20)
            assert answer is True
            assert time.monotonic() - freed < 2.0  # the waiter's place was kept
            assert not release.is_set()  # the stalled holder never answered
        finally:
            release.set()
            write.cancel()
            runtime._abandon_all(out)
            await asyncio.gather(write, *runtime._abandoned, return_exceptions=True)


async def test_a_hand_back_asks_again_while_the_database_surely_holds_the_lease(
    monkeypatch,
) -> None:
    """G03-7: the throttle answered with a few seconds
    of the real lease left; the hand-back's first attempt stalled before a connection,
    and the next was timed from the lease as last renewed, with its margin: it came
    after the real lease, and another worker's recovery closed the allowed run unrun.
    The next attempt starts by half of what the database surely still holds."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 12)
    runtime = type(automation_engine)()
    calls: list[float] = []
    release = asyncio.Event()

    async def _step(_run_id: Any, _token: Any, **_values: Any) -> bool | None:
        calls.append(time.monotonic())
        if len(calls) == 1:
            await release.wait()  # the first attempt stalls before a connection
            return None
        return True

    runtime._step_run = _step
    began = time.monotonic()
    surely = 1.5  # what the database surely still holds of the lease
    # Sent 10.5 s ago and acknowledged; the keeper's last call ended just now, so the
    # lease may also run a whole lease from now.
    held = [began - (12 - surely), began]
    try:
        await asyncio.wait_for(
            runtime._hand_back(uuid4(), uuid4(), delay_served=False, lease=held), 10
        )
    finally:
        release.set()
        await asyncio.gather(*runtime._abandoned, return_exceptions=True)
    assert len(calls) >= 2
    assert calls[1] - began < surely - 0.5  # asked again well within the sure lease


async def _hand_back_with(
    monkeypatch, *, lease: float, sent_ago: float, answer_after: float
) -> tuple[float, list[float]]:
    """A hand-back whose first attempt stalls before a connection and whose next ones
    answer ``answer_after`` seconds after they start (a healthy reconnect), the lease
    last acknowledged ``sent_ago`` seconds before it and a call that may have renewed it
    ended just now. (when it began, [when each attempt answered or started])."""
    import app.services.automation as automation

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", lease)
    runtime = type(automation_engine)()
    starts: list[float] = []
    answered: list[float] = []
    release = asyncio.Event()

    async def _step(_run_id: Any, _token: Any, **_values: Any) -> bool | None:
        starts.append(time.monotonic())
        if len(starts) == 1:
            await release.wait()  # the first attempt stalls before a connection
            return None
        await asyncio.sleep(answer_after)
        answered.append(time.monotonic())
        return True

    runtime._step_run = _step
    began = time.monotonic()
    held = [began - sent_ago, began]
    try:
        await asyncio.wait_for(
            runtime._hand_back(uuid4(), uuid4(), delay_served=False, lease=held), 30
        )
    finally:
        release.set()
        await asyncio.gather(*runtime._abandoned, return_exceptions=True)
    return began, [*starts[1:2], *answered[:1]]


@pytest.mark.parametrize("sure", [8, 6])
async def test_a_hand_back_leaves_a_reconnect_its_share_of_the_sure_lease(
    monkeypatch, sure
) -> None:
    """G03-7 delta reviews: eight seconds of the lease were sure; the next attempt,
    started at half of them, needed a healthy reconnect's five seconds and answered
    after the lease (High 3); with six, a quarter of them was too late (a later one). It
    starts early enough to answer within it."""
    import app.services.automation as automation

    share = 60 * 11 / 120
    began, (_second, answer) = await _hand_back_with(
        monkeypatch, lease=60, sent_ago=60 - sure, answer_after=share * 0.9
    )
    assert automation._reconnect_share() == share
    assert answer - began < sure  # within the lease the database surely held


async def test_a_hand_back_with_under_a_second_of_sure_lease_asks_again_within_it(
    monkeypatch,
) -> None:
    """G03-7 delta reviews (High 1 of the second): half a second at the least came
    after a sure lease of 400 ms; an attempt on a healthy connection, answering in
    25 ms, came after another worker's recovery could close the run."""
    began, (_second, answer) = await _hand_back_with(
        monkeypatch, lease=60, sent_ago=59.6, answer_after=0.025
    )
    assert answer - began < 0.4


async def test_a_hand_back_past_the_sure_lease_asks_again_at_once(monkeypatch) -> None:
    """G03-7 delta review (High 3): once the sure lease was out, the schedule went back
    to a whole attempt bound, though a renewal not answered may still hold the lease."""
    began, (second, _answer) = await _hand_back_with(
        monkeypatch, lease=12, sent_ago=13, answer_after=0
    )
    assert second - began < 1.0


async def test_an_attempt_asks_nothing_while_its_write_s_turn_is_taken(monkeypatch) -> None:
    """an attempt that asked beside the one holding
    the turn could land while that one paused at the lock wait and leave it waiting
    behind its update, a second connection held. While the turn is taken, an attempt
    of the write asks nothing; with the turn free, it lands."""
    import app.services.automation as automation
    from app.db.session import CelerySessionLocal

    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 12)
    async with _two_runs_behind_a_run_pool(monkeypatch, connections=2) as (
        runtime,
        _engine,
        token,
        _run_a,
        run_b,
        holder,
    ):
        await holder.rollback()
        turn = automation._RowWait()
        turn.holder = object()
        reset = automation._ROW_WAIT.set(turn)
        try:
            assert await runtime._step_run(run_b, token, next_action=1) is None
            turn.holder = None
            assert await runtime._step_run(run_b, token, next_action=2) is True
            assert turn.taken is False  # given back when the transaction ended
        finally:
            automation._ROW_WAIT.reset(reset)
        async with CelerySessionLocal() as db:
            assert (await db.get(AutomationRunRecord, run_b)).next_action == 2


# ── G03-6: each finished action's result is kept apart from its run's row ──────────
# A run's step (its result with its next action) is one update of the run's row, which
# can wait on the row's lock; a stalled earlier write holding the row, during a stop,
# with no new connection to be had, lost the result and the run closed as unknown.


async def _kept_rows(db_session, run_id) -> list[AutomationRunResultRecord]:
    return list(
        (
            await db_session.execute(
                select(AutomationRunResultRecord)
                .where(AutomationRunResultRecord.run_id == run_id)
                .order_by(AutomationRunResultRecord.action_index)
                .execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
    )


def _kept_entry(*, success: bool = True) -> dict[str, Any]:
    return {
        "action_type": "notify.in_app",
        "success": success,
        "error": None if success else "refused",
        "execution_time_ms": 4.0,
        "output": {"success": success},
    }


async def test_the_driver_keeps_each_result_apart(db_session, world) -> None:
    await world.rule(_action(1), _action(2))
    await world.deliver()
    await world.drain()

    (run,) = await _runs(db_session)
    history = await _history(db_session, run.id)
    kept = await _kept_rows(db_session, run.id)
    assert [(k.action_index, k.next_action) for k in kept] == [(0, 1), (1, 2)]
    assert [k.entry for k in kept] == history.actions_executed


async def test_a_step_not_recorded_leaves_the_result_to_recovery(db_session, world) -> None:
    """The step of action 1 never reaches the run's row (the multi-fault loss): recovery
    takes the kept result, does not run action 1 again and goes on with action 2.
    Before, the run closed with action 1's outcome unknown and action 2 never ran."""
    await world.rule(_action(1), _action(2))
    real = world.runtime._record_result
    world.runtime._record_result = AsyncMock(return_value=False)  # type: ignore[method-assign]
    await world.deliver()
    await world.drain()
    world.runtime._record_result = real  # type: ignore[method-assign]
    (run,) = await _runs(db_session)
    assert (world.effects, run.next_action, run.action_started_at is not None) == ([1], 0, True)
    await db_session.execute(
        update(AutomationRunRecord)
        .where(AutomationRunRecord.id == run.id)
        .values(lease_until=datetime.now(UTC) - timedelta(minutes=1))
    )
    await db_session.commit()

    await world.runtime.recover_runs()
    await world.drain()

    assert world.effects == [1, 2]
    history = await _history(db_session, run.id)
    assert history.success is True and history.error is None
    assert [a["success"] for a in history.actions_executed] == [True, True]


async def test_a_kept_result_is_folded_into_a_stopped_run(db_session, world) -> None:
    record = await world.rule(_action(1), _action(2))
    run = await _stopped_run(
        db_session,
        world,
        record,
        next_action=0,
        results=[],
        action_started_at=datetime.now(UTC) - timedelta(minutes=2),
    )
    db_session.add(
        AutomationRunResultRecord(run_id=run.id, action_index=0, entry=_kept_entry(), next_action=1)
    )
    await db_session.commit()

    await world.runtime.recover_runs()
    await world.drain()

    assert world.effects == [2]
    history = await _history(db_session, run.id)
    assert history.success is True
    assert history.actions_executed[0] == _kept_entry()


async def test_a_kept_result_that_ended_the_chain_ends_the_run(db_session, world) -> None:
    record = await world.rule(_action(1), _action(2))
    run = await _stopped_run(
        db_session,
        world,
        record,
        next_action=0,
        results=[],
        action_started_at=datetime.now(UTC) - timedelta(minutes=2),
    )
    db_session.add(
        AutomationRunResultRecord(
            run_id=run.id, action_index=0, entry=_kept_entry(success=False), next_action=2
        )
    )
    await db_session.commit()

    await world.runtime.recover_runs()
    await world.drain()

    assert world.effects == []
    history = await _history(db_session, run.id)
    assert history.success is False
    assert history.actions_executed == [_kept_entry(success=False)]
    assert "outcome unknown" not in json.dumps(history.actions_executed)


async def test_a_result_kept_for_another_action_is_not_folded(db_session, world) -> None:
    """Only the action the run stopped in: a kept result of an earlier one (its step
    recorded since) leaves the stopped action unknown, as before."""
    record = await world.rule(_action(1), _action(2))
    run = await _stopped_run(
        db_session,
        world,
        record,
        next_action=1,
        results=[_kept_entry()],
        action_started_at=datetime.now(UTC) - timedelta(minutes=2),
    )
    db_session.add(
        AutomationRunResultRecord(run_id=run.id, action_index=0, entry=_kept_entry(), next_action=1)
    )
    await db_session.commit()

    await world.runtime.recover_runs()
    await world.drain()

    assert world.effects == []
    history = await _history(db_session, run.id)
    assert history.error.startswith("The run stopped during action 2; its outcome is unknown")


async def test_two_recoveries_fold_a_kept_result_once(db_session, world) -> None:
    record = await world.rule(_action(1), _action(2))
    run = await _stopped_run(
        db_session,
        world,
        record,
        next_action=0,
        results=[],
        action_started_at=datetime.now(UTC) - timedelta(minutes=2),
    )
    db_session.add(
        AutomationRunResultRecord(run_id=run.id, action_index=0, entry=_kept_entry(), next_action=1)
    )
    await db_session.commit()
    (row,) = (
        await db_session.execute(
            select(
                AutomationRunRecord.id,
                AutomationRunRecord.next_action,
                AutomationRunRecord.lease_token,
                AutomationRunRecord.action_started_at,
            ).where(AutomationRunRecord.id == run.id)
        )
    ).all()

    first = await world.runtime._fold_kept_result(row, [_kept_entry()], 1)
    second = await world.runtime._fold_kept_result(row, [_kept_entry()], 1)

    assert (first, second) == (True, False)


async def test_a_kept_result_that_cannot_be_kept_leaves_the_step_as_before(
    db_session, world, monkeypatch
) -> None:
    """A result the table does not take (its connection refused) is still recorded with
    the run's step: the run finishes as it did before the table."""

    @asynccontextmanager
    async def _refused():
        raise ConnectionError("no connection")
        yield  # pragma: no cover

    monkeypatch.setattr(db_module, "result_session_factory", _refused)
    await world.rule(_action(1), _action(2))
    await world.deliver()
    await world.drain()

    (run,) = await _runs(db_session)
    assert world.effects == [1, 2]
    assert (await _history(db_session, run.id)).success is True
    assert await _kept_rows(db_session, run.id) == []


async def test_kept_results_of_runs_no_longer_kept_are_removed(db_session, world) -> None:
    from app.services import automation

    old = datetime.now(UTC) - automation.RUN_KEEP_FINISHED - timedelta(days=2)
    gone, recent = uuid4(), uuid4()
    db_session.add_all(
        [
            AutomationRunResultRecord(
                run_id=gone, action_index=0, entry=_kept_entry(), next_action=1, recorded_at=old
            ),
            AutomationRunResultRecord(
                run_id=recent, action_index=0, entry=_kept_entry(), next_action=1
            ),
        ]
    )
    await db_session.commit()

    await world.runtime.recover_runs()

    left = {
        r.run_id
        for r in (
            await db_session.execute(
                select(AutomationRunResultRecord).execution_options(populate_existing=True)
            )
        ).scalars()
    }
    assert gone not in left and recent in left


def test_behind_pgbouncer_results_are_kept_through_a_pool_of_their_own() -> None:
    """G03-6 behind PgBouncer: a result inserted through the run alias queues for one of
    its server connections, which run transactions waiting on a locked row can all
    hold. Results have an alias of their own, with client slots for every API process
    of the max tier run twice over (HA); the max tier names it and the result engine
    connects to it."""
    import configparser
    import pathlib

    from app.core.config import Settings

    root = pathlib.Path(__file__).resolve().parents[3]
    ini = configparser.ConfigParser(inline_comment_prefixes=(";",))
    ini.read(root / "docker" / "pgbouncer" / "pgbouncer.ini", encoding="utf-8")
    alias = {
        name: dict(part.split("=", 1) for part in ini["databases"][name].split())
        for name in ("freesdn", "freesdn_runs", "freesdn_results")
    }
    kept = alias["freesdn_results"]
    assert kept["dbname"] == alias["freesdn"]["dbname"]
    assert kept["host"] == alias["freesdn"]["host"]
    assert int(kept["pool_size"]) >= 1
    env = (root / ".env.max.example").read_text(encoding="utf-8")
    workers = int(
        next(line for line in env.splitlines() if line.startswith("WEB_CONCURRENCY="))[16:]
    )
    assert int(kept["max_db_client_connections"]) >= 2 * workers
    assert sum(int(a["max_db_client_connections"]) for a in alias.values()) <= int(
        ini["pgbouncer"]["max_client_conn"]
    )

    assert "RESULT_DB_NAME=freesdn_results" in env
    assert "RESULT_DB_NAME: ${RESULT_DB_NAME:-}" in (root / "docker-compose.yml").read_text(
        encoding="utf-8"
    )

    url = "postgresql+asyncpg://freesdn:pw@pgbouncer:6432/freesdn"
    pooled = Settings(
        DATABASE_URL=url, RUN_DB_NAME="freesdn_runs", RESULT_DB_NAME="freesdn_results"
    )
    assert pooled.result_database_url == (
        "postgresql+asyncpg://freesdn:pw@pgbouncer:6432/freesdn_results"
    )
    # Without an alias of their own, results go where the run path goes.
    runs_only = Settings(DATABASE_URL=url, RUN_DB_NAME="freesdn_runs", RESULT_DB_NAME="")
    assert runs_only.result_database_url == runs_only.run_database_url
    assert Settings(DATABASE_URL=url).result_database_url == url


def test_the_result_engine_connects_to_the_result_alias() -> None:
    import inspect

    from app.db import session

    source = inspect.getsource(session)
    assert "result_engine = build_result_engine(settings.result_database_url)" in source


# ── SORT rows 15 and 9: an event's runs admitted together, within the bus's time ─────


async def test_an_event_s_rules_are_admitted_in_one_transaction(monkeypatch) -> None:
    """Row 15: a session and a commit per matching rule could outlast the bus's 10 s,
    and the rules after lost their runs. Thirty rules: one session, thirty runs."""
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from app.db.session import create_test_engine

    engine = create_test_engine()
    sessions = async_sessionmaker(engine)
    opened: list[int] = []

    def _counted() -> Any:
        opened.append(1)
        return sessions()

    monkeypatch.setattr(db_module, "AsyncSessionLocal", _counted)
    runtime = type(automation_engine)()
    org, first = await _committed_rule(engine)
    try:
        async with AsyncSession(engine, expire_on_commit=False) as db:
            records = [first]
            for _ in range(29):
                record = AutomationRuleRecord(
                    organization_id=org.id,
                    name=f"rule-{uuid4().hex[:6]}",
                    trigger_type="event",
                    trigger_config={"event_pattern": "device.up"},
                    actions=[_action(1)],
                    status="active",
                    priority=0,
                    cooldown_seconds=0,
                    max_triggers_per_hour=100,
                )
                db.add(record)
                records.append(record)
            await db.commit()
        rules = [AutomationService._rule_from_record(r) for r in records]

        runs = await asyncio.wait_for(runtime._queue_runs(rules, "event-many", {}, "{}"), 10)

        assert len(opened) == 1
        assert set(runs) == {rule.id for rule in rules}
        again = await runtime._queue_runs(rules, "event-many", {}, "{}")
        assert again == {}  # recorded already: a redelivery admits nothing
        async with AsyncSession(engine) as db:
            count = await db.scalar(
                select(func.count())
                .select_from(AutomationRunRecord)
                .where(AutomationRunRecord.organization_id == org.id)
            )
        assert count == 30
    finally:
        await _drop_org(engine, org.id)
        await engine.dispose()


async def test_an_admission_past_its_time_is_refused_not_left_to_the_bus(monkeypatch) -> None:
    """Row 9: admission waited on the API pool up to 30 s, past the bus's 10 s, which
    cancelled it unseen. It ends within RUN_ADMIT_SECONDS as a counted refusal."""
    import app.services.automation as automation
    from app.core.metrics import automation_events_not_run_total

    class _Stuck:
        async def __aenter__(self) -> _Stuck:
            await asyncio.Event().wait()  # a pool with no connection to give
            return self

        async def __aexit__(self, *_exc: Any) -> None:
            return None

    monkeypatch.setattr(db_module, "AsyncSessionLocal", _Stuck)
    monkeypatch.setattr(automation, "RUN_ADMIT_SECONDS", 0.2)
    runtime = type(automation_engine)()
    refused: list[str] = []
    runtime._coordination_refused = lambda _rule, why: refused.append(why)  # type: ignore[method-assign]
    rules = [type("R", (), {"id": uuid4(), "organization_id": uuid4()})() for _ in range(3)]
    late = automation_events_not_run_total.labels(reason="admission_timeout")
    before = late._value.get()

    started = time.monotonic()
    runs = await runtime._queue_runs(rules, "event-late", {}, "{}")  # type: ignore[arg-type]

    assert runs == {}
    assert time.monotonic() - started < 2
    assert refused == ["the run could not be recorded in time"] * 3
    assert late._value.get() == before + 1


async def test_an_event_s_runs_are_inserted_in_rule_id_order(monkeypatch) -> None:
    """Two processes admitting one event insert the same keys in the same order, so a
    unique key one holds never waits on the other's in a cycle."""
    from sqlalchemy.dialects import postgresql

    seen: list[Any] = []

    class _Result:
        def __init__(self, rows: list[Any]) -> None:
            self._rows = rows

        def all(self) -> list[Any]:
            return self._rows

    class _Db:
        async def __aenter__(self) -> _Db:
            return self

        async def __aexit__(self, *_exc: Any) -> None:
            return None

        async def execute(self, statement: Any) -> _Result:
            seen.append(statement)
            if len(seen) == 1:
                return _Result([(rule.id, rule.organization_id) for rule in rules])
            return _Result([])

        async def commit(self) -> None:
            return None

        async def rollback(self) -> None:
            return None

    monkeypatch.setattr(db_module, "AsyncSessionLocal", _Db)
    runtime = type(automation_engine)()
    org = uuid4()
    rules = [
        type("R", (), {"id": uuid4(), "organization_id": org, "actions": []})() for _ in range(5)
    ]
    runtime._digest = lambda _rule: "d"  # type: ignore[method-assign]

    await runtime._queue_runs(list(reversed(rules)), "event-order", {}, "{}")  # type: ignore[arg-type]

    params = seen[1].compile(dialect=postgresql.dialect()).params
    inserted = [params[f"rule_id_m{i}"] for i in range(len(rules))]
    assert [str(x) for x in inserted] == sorted(str(rule.id) for rule in rules)



async def test_the_claims_before_the_insert_count_toward_the_bound(
    db_session, world, monkeypatch
) -> None:
    """12-18 review: the bound began at the insert, after the rules were read and each
    claimed in Valkey, so slow claims and a busy pool still reached the bus's 10 s and
    the event was cancelled unseen. The whole admission now ends within the bound, as a
    counted refusal."""
    import app.services.automation as automation
    from app.core.metrics import automation_events_not_run_total

    monkeypatch.setattr(automation, "RUN_ADMIT_SECONDS", 0.5)
    for n in range(3):
        await world.rule(_action(n))

    async def _slow_claim(_rule, _event_id):
        await asyncio.sleep(0.3)
        return True

    world.runtime._previous_release_claim = _slow_claim  # type: ignore[method-assign]
    late = automation_events_not_run_total.labels(reason="admission_timeout")
    before = late._value.get()

    started = time.monotonic()
    await world.deliver()
    await world.drain()

    assert time.monotonic() - started < 2
    assert await _runs(db_session) == []
    assert late._value.get() == before + 1


async def test_an_admission_whose_cleanup_outlasts_the_bus_is_still_counted(monkeypatch) -> None:
    """12-18 recheck: past the bound the insert is cancelled and its cleanup awaited; a
    rollback taking past the bus's 10 s let the bus cancel the admission before the
    event was counted."""
    import app.services.automation as automation
    from app.core.metrics import automation_events_not_run_total

    class _SlowToClose:
        async def __aenter__(self) -> _SlowToClose:
            try:
                await asyncio.Event().wait()  # a pool with no connection to give
            except asyncio.CancelledError:
                await asyncio.sleep(0.5)  # its cleanup, past the bus's cancel
                raise
            return self

        async def __aexit__(self, *_exc: Any) -> None:
            return None

    monkeypatch.setattr(db_module, "AsyncSessionLocal", _SlowToClose)
    monkeypatch.setattr(automation, "RUN_ADMIT_SECONDS", 0.1)
    runtime = type(automation_engine)()
    refused: list[str] = []
    runtime._coordination_refused = lambda _rule, why: refused.append(why)  # type: ignore[method-assign]
    rules = [type("R", (), {"id": uuid4(), "organization_id": uuid4()})() for _ in range(2)]
    late = automation_events_not_run_total.labels(reason="admission_timeout")
    before = late._value.get()

    with pytest.raises(TimeoutError):  # the bus's own bound, here 0.3 s
        await asyncio.wait_for(
            runtime._queue_runs(rules, "event-slow-close", {}, "{}"),  # type: ignore[arg-type]
            0.3,
        )

    assert late._value.get() == before + 1
    assert refused == ["the run could not be recorded in time"] * 2


async def test_a_claim_whose_cleanup_outlasts_the_bus_is_still_counted(
    db_session, world, monkeypatch
) -> None:
    """12-18 recheck: the same for the claims before the insert."""
    import app.services.automation as automation
    from app.core.metrics import automation_events_not_run_total

    monkeypatch.setattr(automation, "RUN_ADMIT_SECONDS", 0.2)
    await world.rule(_action(0))

    async def _slow_to_end(_rule, _event_id):
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            await asyncio.sleep(0.5)  # its cleanup, past the bus's cancel
            raise
        return True

    world.runtime._previous_release_claim = _slow_to_end  # type: ignore[method-assign]
    late = automation_events_not_run_total.labels(reason="admission_timeout")
    before = late._value.get()

    with pytest.raises(TimeoutError):  # the bus's own bound, here 0.4 s
        await asyncio.wait_for(world.deliver(), 0.4)

    assert await _runs(db_session) == []
    assert late._value.get() == before + 1


async def test_an_event_thousands_of_rules_match_is_inserted_in_parts(monkeypatch) -> None:
    """12-18 review: one insert for 3,000 runs binds 36,000 values, past asyncpg's
    32,767, and every run was refused. The parts share one transaction."""
    from sqlalchemy.dialects import postgresql

    statements: list[Any] = []
    commits: list[int] = []

    class _Result:
        def __init__(self, rows: list[Any]) -> None:
            self._rows = rows

        def all(self) -> list[Any]:
            return self._rows

    class _Db:
        async def __aenter__(self) -> _Db:
            return self

        async def __aexit__(self, *_exc: Any) -> None:
            return None

        async def execute(self, statement: Any) -> _Result:
            statements.append(statement)
            if getattr(statement, "is_select", False):
                return _Result([(rule.id, rule.organization_id) for rule in rules])
            return _Result([])

        async def commit(self) -> None:
            commits.append(1)

        async def rollback(self) -> None:
            return None

    monkeypatch.setattr(db_module, "AsyncSessionLocal", _Db)
    runtime = type(automation_engine)()
    runtime._digest = lambda _rule: "d"  # type: ignore[method-assign]
    org = uuid4()
    rules = [
        type("R", (), {"id": uuid4(), "organization_id": org, "actions": []})() for _ in range(3000)
    ]

    await runtime._queue_runs(rules, "event-many", {}, "{}")  # type: ignore[arg-type]

    inserts = [s for s in statements if getattr(s, "is_insert", False)]
    assert len(inserts) > 1 and commits == [1]
    bound = [len(s.compile(dialect=postgresql.dialect()).params) for s in statements]
    assert max(bound) <= 32767
    assert sum(len(s._multi_values[0]) for s in inserts) == 3000


# ── SORT row 5: a run's own length, recorded when it is admitted ───────────────────

_DONE_FIRST = {
    "action_type": "notify.in_app",
    "success": True,
    "error": None,
    "execution_time_ms": 1.0,
    "output": {"success": True},
}


async def test_a_run_records_how_many_actions_it_has(db_session, world) -> None:
    await world.rule(_action(1), _action(2), _action(3))
    await world.deliver()
    await world.drain()

    (run,) = await _runs(db_session)
    assert run.action_count == 3


async def _stopped_in_last_action_of_a_changed_rule(db_session, world, action_count):
    record = await world.rule(_action(1), _action(2))
    run = await _stopped_run(
        db_session,
        world,
        record,
        next_action=1,
        results=[dict(_DONE_FIRST)],
        action_started_at=datetime.now(UTC) - timedelta(minutes=2),
        action_count=action_count,
    )
    # The rule changed while the run was stopped: a third action now.
    record.actions = [_action(1), _action(2), _action(3)]
    await db_session.commit()
    world.runtime._recorded_answer = AsyncMock(  # type: ignore[method-assign]
        return_value={"success": True, "error": None, "recorded_in": "audit"}
    )
    await world.runtime.recover_runs()
    await world.drain()
    return await _history(db_session, run.id)


async def test_a_last_action_answered_done_ends_the_run_though_its_rule_changed(
    db_session, world
) -> None:
    """Recovery counted the current rule's actions: a changed rule made a run whose
    every action succeeded read as stopped, 'the actions after it did not run'."""
    history = await _stopped_in_last_action_of_a_changed_rule(db_session, world, 2)

    assert history.success is True
    assert not history.error
    assert [a["success"] for a in history.actions_executed] == [True, True]
    assert world.effects == []  # nothing ran again


async def test_a_run_admitted_before_its_length_was_recorded_says_it_cannot_tell(
    db_session, world
) -> None:
    history = await _stopped_in_last_action_of_a_changed_rule(db_session, world, None)

    assert history.success is False
    assert "its rule has changed since, so whether actions followed it is not known" in (
        history.error
    )


async def test_a_kept_result_of_the_last_action_ends_the_run_though_its_rule_changed(
    db_session, world
) -> None:
    """12-18 review of G03-6 (High): the last action done and its result kept, the run's
    step not recorded, and the rule edited before recovery: the fold handed the run to a
    driver, whose definition check recorded the done chain as stopped."""
    record = await world.rule(_action(1), _action(2))
    run = await _stopped_run(
        db_session,
        world,
        record,
        next_action=1,
        results=[dict(_DONE_FIRST)],
        action_started_at=datetime.now(UTC) - timedelta(minutes=2),
        action_count=2,
    )
    db_session.add(
        AutomationRunResultRecord(run_id=run.id, action_index=1, entry=_kept_entry(), next_action=2)
    )
    record.actions = [_action(1), _action(2), _action(3)]
    await db_session.commit()

    await world.runtime.recover_runs()
    await world.drain()

    assert world.effects == []
    history = await _history(db_session, run.id)
    assert history.success is True
    assert not history.error
    assert [a["success"] for a in history.actions_executed] == [True, True]
