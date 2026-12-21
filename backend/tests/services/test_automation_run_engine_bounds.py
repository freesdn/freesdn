# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The automation run engine's bounds, without a database (rows 2, 3, 4, 6 and F21 of
the 27.01 bug list).

- Row 2: every event a rule matched was recorded and driven until the throttle refused
  it; a flood of events took the run pool with runs the throttle would refuse.
- Row 3: a cancellation during the admission's write left the run admitting, and
  recovery closed it unrun although its throttle was never asked.
- Row 4: a session closed apart had no bound, and a stop did not wait for those still
  closing.
- Row 6: hedged attempts of one write took the run pool's connections (fixed in gate 03
  rounds 29 to 32 by the write's turn); shown here.
- F21: a bound that ended during the first rule's claim refused no rule.
"""

from __future__ import annotations

import asyncio
import time
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

import app.services.automation as automation
from app.services.automation import AutomationRule, TriggerType, automation_engine

_ORG = uuid4()


def _rule(*, cooldown: int = 0, per_hour: int = 100) -> AutomationRule:
    return AutomationRule(
        id=uuid4(),
        name="bounds",
        description=None,
        organization_id=_ORG,
        trigger_type=TriggerType.EVENT,
        trigger_config={"event_pattern": "device.up"},
        conditions=None,
        actions=[],
        cooldown_seconds=cooldown,
        max_triggers_per_hour=per_hour,
    )


class _Valkey:
    """The previous release's event claim (SET NX, always granted) and each rule's
    throttle state as Valkey holds it, by rule id: ``[cooling, counted]`` (the cooldown
    key is there; runs counted this hour), or an exception to raise."""

    def __init__(self, state: dict[Any, Any] | None = None) -> None:
        self.state = state or {}
        self.read: list[tuple[str, ...]] = []

    async def set(self, key: str, value: str, *, nx: bool = False, ex: int = 0) -> Any:
        return True

    async def eval(self, script: str, keys: int, *args: Any) -> Any:
        self.read.append(tuple(str(arg) for arg in args[:keys]))
        answer = self.state.get(str(args[0]).rsplit(":", 1)[-1], [0, 0])
        if isinstance(answer, Exception):
            raise answer
        return answer


def _admitting(rules: list[AutomationRule], valkey: Any) -> tuple[Any, dict[str, Any]]:
    """An engine whose events select ``rules``; its admission's insert, its drivers and
    its refusals are recorded, not made."""
    runtime = type(automation_engine)()
    runtime._get_redis = lambda: valkey  # type: ignore[method-assign]
    seen: dict[str, Any] = {"queued": [], "driven": [], "refused": []}

    async def _rules(_event_type: str, _org: Any) -> list[AutomationRule]:
        return rules

    async def _queue_runs(
        matched: list[AutomationRule], _event_id: str, *_args: Any, **kwargs: Any
    ) -> dict[Any, Any]:
        seen["queued"].append(({rule.id for rule in matched}, kwargs.get("throttled") or set()))
        return {rule.id: uuid4() for rule in matched}

    def _spawn(work: Any) -> Any:
        work.close()
        seen["driven"].append(work)
        return None

    def _refused(rule: AutomationRule, why: str) -> None:
        seen["refused"].append((rule.id, why))

    runtime._event_rules = _rules  # type: ignore[method-assign]
    runtime._queue_runs = _queue_runs  # type: ignore[method-assign]
    runtime._spawn = _spawn  # type: ignore[method-assign]
    runtime._coordination_refused = _refused  # type: ignore[method-assign]
    return runtime, seen


async def _deliver(runtime: Any, event_id: str = "event-1") -> None:
    await runtime.process_event("device.up", {"x": 1}, event_id=event_id, event_org_id=str(_ORG))


# ── row 2 ────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("cooldown", "state"), [(60, [1, 0]), (0, [0, 5])], ids=["cooldown-on", "hour-full"]
)
async def test_a_run_the_throttle_would_refuse_now_is_recorded_closed_not_driven(
    cooldown: int, state: list[int]
) -> None:
    """Row 2: the run of a rule whose cooldown is on, or whose hour is full, was
    recorded and driven to the throttle, which refused it. It is recorded closed and
    not driven; a rule the same event matched with room left is driven as before."""
    full = _rule(cooldown=cooldown, per_hour=5)
    room = _rule(cooldown=cooldown, per_hour=5)
    valkey = _Valkey({str(full.id): state, str(room.id): [0, 4]})
    runtime, seen = _admitting([full, room], valkey)

    await _deliver(runtime)

    assert seen["queued"] == [({full.id, room.id}, {full.id})]
    assert len(seen["driven"]) == 1
    assert sorted(valkey.read) == sorted(
        (f"automation:cooldown:{rule.id}", f"automation:throttle:{rule.id}")
        for rule in (full, room)
    )


@pytest.mark.parametrize(
    "answer",
    [ConnectionError("Valkey is away"), None, [1], ["1", 0], [True, 0], 1],
    ids=["raises", "none", "short", "text", "bool", "int"],
)
async def test_a_throttle_state_not_read_leaves_the_decision_to_the_throttle(
    answer: Any,
) -> None:
    """Row 2: an answer admission cannot read refuses nothing at admission (the
    throttle, which refuses what it cannot check, decides); a rule whose state it read
    full is still recorded closed."""
    unread = _rule(cooldown=60, per_hour=1)
    full = _rule(cooldown=0, per_hour=1)
    valkey = _Valkey({str(unread.id): answer, str(full.id): [0, 1]})
    runtime, seen = _admitting([unread, full], valkey)

    await _deliver(runtime)

    assert seen["queued"] == [({unread.id, full.id}, {full.id})]
    assert len(seen["driven"]) == 1


@pytest.mark.parametrize(("cooldown", "per_hour", "driven"), [(60, 100, 1), (0, 5, 5)])
async def test_runs_waiting_for_their_throttle_count_against_a_burst(
    cooldown: int, per_hour: int, driven: int
) -> None:
    """Row 2: a burst of events reached admission before any throttle had answered,
    and each was driven. A run admitted here and still deciding counts with the
    throttle's own state: a rule with a cooldown drives one run of the burst, one
    allowed five an hour five; one whose driver ended frees its place."""
    rule = _rule(cooldown=cooldown, per_hour=per_hour)
    runtime, seen = _admitting([rule], _Valkey())
    tasks: list[asyncio.Future[Any]] = []

    def _spawn(work: Any) -> Any:
        work.close()
        task = asyncio.ensure_future(asyncio.sleep(3600))
        tasks.append(task)
        return task

    runtime._spawn = _spawn  # type: ignore[method-assign]
    try:
        for n in range(20):
            await _deliver(runtime, f"burst-{n}")
        assert len(tasks) == driven
        assert sum(1 for _ids, closed in seen["queued"] if closed) == 20 - driven

        tasks[0].cancel()
        await asyncio.gather(tasks[0], return_exceptions=True)
        await asyncio.sleep(0)
        await _deliver(runtime, "after")
        assert len(tasks) == driven + 1
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


# ── F21 ──────────────────────────────────────────────────────────────────────


async def test_a_bound_that_ends_during_the_first_claim_refuses_the_rules_left(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F21: the admission's bound ended while the first rule's claim was
    asked; the event was counted, and no rule was shown refused."""
    monkeypatch.setattr(automation, "RUN_ADMIT_SECONDS", 0.2)
    first, second = _rule(), _rule()

    class _Stalled(_Valkey):
        async def set(self, key: str, value: str, *, nx: bool = False, ex: int = 0) -> Any:
            await asyncio.sleep(3600)

    runtime, seen = _admitting([first, second], _Stalled())

    await _deliver(runtime)

    assert seen["queued"] == [] and seen["driven"] == []
    assert sorted(str(rule_id) for rule_id, _why in seen["refused"]) == sorted(
        [str(first.id), str(second.id)]
    )
    assert {why for _rule_id, why in seen["refused"]} == {"the run could not be recorded in time"}


# ── row 3 ────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("where", ["admission-write", "renewal-before-throttle"])
async def test_a_driver_cancelled_before_its_throttle_hands_the_run_back_queued(
    where: str,
) -> None:
    """Row 3: a stop cancelled the driver while its admission was written (or the
    lease renewed before the throttle): the run stayed admitting and recovery closed
    it unrun, its throttle never asked. It is handed back queued in the stop's bound."""
    runtime = type(automation_engine)()
    run_id, rule = uuid4(), _rule()
    reached = asyncio.Event()
    steps: list[dict[str, Any]] = []
    asked: list[Any] = []

    async def _claim(_run_id: Any, _token: Any) -> Any:
        return SimpleNamespace(id=run_id, results=[], resume_at=None, next_action=0), True

    async def _definition(*_args: Any, **_kwargs: Any) -> Any:
        return (rule,)

    async def _step(_run_id: Any, _token: Any, **values: Any) -> Any:
        steps.append(values)
        if values.get("status") == "admitting" and where == "admission-write":
            reached.set()
            await asyncio.sleep(3600)
        return True

    async def _lease(*_args: Any) -> Any:
        reached.set()
        await asyncio.sleep(3600)

    async def _throttle(checked: Any) -> bool:
        asked.append(checked)
        return True

    runtime._claim_run = _claim  # type: ignore[method-assign]
    runtime._close_if_changed = _definition  # type: ignore[method-assign]
    runtime._step_run = _step  # type: ignore[method-assign]
    runtime._check_throttle = _throttle  # type: ignore[method-assign]
    if where == "renewal-before-throttle":
        runtime._lease_for_deciding = _lease  # type: ignore[method-assign]

    driver = asyncio.ensure_future(runtime._drive(run_id))
    await asyncio.wait_for(reached.wait(), 5)
    driver.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(driver, 10)

    assert asked == []
    handed = [step for step in steps if step.get("status") == "queued"]
    assert handed, "the run was left admitting"
    assert handed[0]["lease_token"] is None and handed[0]["renew"] is False


# ── row 4 ────────────────────────────────────────────────────────────────────


async def test_a_session_end_that_stalls_is_given_up_in_its_bound(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Row 4: a session's close run apart that stalled was never given up."""
    monkeypatch.setattr(automation, "_END_APART_SECONDS", 0.1, raising=False)
    ended = asyncio.Event()

    async def _stalls() -> None:
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            ended.set()
            raise

    before = set(automation._CLOSING)
    automation._end_apart(_stalls)
    (closing,) = set(automation._CLOSING) - before

    done, _ = await asyncio.wait({closing}, timeout=2)
    if not done:
        closing.cancel()
        await asyncio.gather(closing, return_exceptions=True)
    assert done and ended.is_set()
    assert closing not in automation._CLOSING


async def test_a_stop_waits_for_sessions_still_closing() -> None:
    """Row 4: a stop did not wait for sessions still closing apart before the pools
    were disposed."""
    runtime = type(automation_engine)()
    closed: list[str] = []

    async def _close() -> None:
        await asyncio.sleep(0.3)
        closed.append("closed")

    automation._end_apart(_close)
    await runtime.stop()

    assert closed == ["closed"]


# ── row 6 (fixed in gate 03 rounds 29 to 32) ─────────────────────────────────


async def test_hedged_attempts_of_one_write_hold_one_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Row 6 (gate 03, Medium): the attempts of one hedged write each took a
    connection of the run pool. The write's turn (``_RowWait``) is taken by one attempt
    with a connection; while it waits at its row, the others ask nothing and check out
    no connection."""
    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 1.2)
    runtime = type(automation_engine)()
    opened: list[object] = []
    release = asyncio.Event()

    class _Session:
        async def __aenter__(self) -> _Session:
            opened.append(self)
            return self

        async def __aexit__(self, *_exc: Any) -> None:
            return None

        async def execute(self, statement: Any, *_args: Any, **_kwargs: Any) -> Any:
            if str(statement).startswith("SET LOCAL"):
                return None
            await release.wait()  # at the row: another transaction holds it
            return SimpleNamespace(rowcount=1)

        @asynccontextmanager
        async def _nested(self) -> Any:
            yield None

        def begin_nested(self) -> Any:
            return self._nested()

        async def connection(self) -> None:
            return None

        async def commit(self) -> None:
            return None

        def get_bind(self) -> Any:
            raise RuntimeError("no pool here")

    monkeypatch.setattr(automation, "_run_sessions", lambda: _Session)
    run_id, token = uuid4(), uuid4()
    out: set[asyncio.Task[tuple[float, Any]]] = set()
    until = time.monotonic() + 5
    write = asyncio.ensure_future(
        runtime._hedged(
            lambda: runtime._step_run(run_id, token, status="running"),
            lambda: until - time.monotonic(),
            out,
        )
    )
    try:
        # Five attempt bounds (0.2 s each): siblings started, and each asked nothing.
        await asyncio.sleep(1.0)
        assert len(opened) == 1
        release.set()
        answer, _sent = await asyncio.wait_for(write, 5)
        assert answer is True
    finally:
        release.set()
        runtime._abandon_all(out)
        write.cancel()
        await asyncio.gather(write, *runtime._abandoned, return_exceptions=True)
