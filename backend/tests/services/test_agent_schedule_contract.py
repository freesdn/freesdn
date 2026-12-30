# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A saved edge schedule is one an agent will run.

The API checked only that a cron had five fields and saved the schedule before a
push it never read the answer to. The agent loads at most 50 schedules, skips an
expression it cannot parse and one that fires more often than every five minutes,
and answered with the count it received, so a one-minute schedule, or the 51st of a
site, was saved and listed and never ran (baseline review B33). Now the agent's rules
are checked before saving, an agent's set is capped at what it loads, and the agent's
answer (what it loaded, what it skipped and why) is read and logged.

Each test here fails on the old code: the one-minute and impossible-date crons were
accepted, the 51st schedule was saved, the push sent no schedule id and never read an
answer.
"""

from __future__ import annotations

import ast
import asyncio
import contextlib
import logging
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from app.api.v1.endpoints import agent_schedules
from app.api.v1.endpoints.agent_schedules import AgentScheduleIn
from app.services.agent_schedule_contract import (
    MAX_SCHEDULE_ENTRIES,
    MIN_INTERVAL_MINUTES,
    cron_problem,
    worst_agent_load,
)

_AGENT_SCHEDULER = (
    Path(__file__).resolve().parents[3]
    / "agent"
    / "src"
    / "freesdn_agent"
    / "services"
    / "scheduler.py"
)


# ── the agent's rules, checked where the schedule is saved ──────


@pytest.mark.parametrize(
    "cron",
    [
        "* * * * *",  # every minute: the review's example
        "*/2 * * * *",
        "0,1,2,3,4 * * * *",  # five firings an hour, one minute apart
        "0,59 * * * *",  # one minute apart across the hour
        "60 * * * *",  # minute out of range
        "* 24 * * *",
        "0 0 0 * *",  # day of month is 1-based
        "0 0 * * 7",  # weekday is 0-6
        "*/0 * * * *",
        "5-1 * * * *",
        "0 0 31 2 *",  # 31 February: parses, never fires
        "0 0 31 4,6,9,11 *",
    ],
)
def test_a_schedule_the_agent_would_never_run_is_refused(cron: str) -> None:
    with pytest.raises(ValidationError):
        AgentScheduleIn(name="never", cron=cron)


@pytest.mark.parametrize(
    "cron",
    ["*/5 * * * *", "0 2 * * *", "0 */4 * * *", "0 0 29 2 *", "0 0 1 * 1", "15 3 * * 0-6"],
)
def test_a_schedule_the_agent_runs_is_accepted(cron: str) -> None:
    assert AgentScheduleIn(name="runs", cron=f"  {cron} ").cron == cron


def _agent_rules() -> tuple[type, int, int]:
    """The agent's CronExpression and its two limits, read from its source.

    Executed on its own so the backend's tests need none of the agent's packages. The
    agent ships in its own repository; where its source is absent there is nothing
    to compare against."""
    if not _AGENT_SCHEDULER.is_file():
        pytest.skip("the agent's source is not in this checkout")
    tree = ast.parse(_AGENT_SCHEDULER.read_text(encoding="utf-8"))
    keep: list[ast.stmt] = []
    limits: dict[str, int] = {}
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "CronExpression":
            keep.append(node)
        elif isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in {"MAX_SCHEDULE_ENTRIES", "_MIN_INTERVAL_MINUTES"}:
                limits[name] = ast.literal_eval(node.value)
    namespace: dict[str, object] = {}
    module = ast.Module(body=keep, type_ignores=[])
    exec(compile(module, str(_AGENT_SCHEDULER), "exec"), namespace)  # noqa: S102
    return (
        namespace["CronExpression"],  # type: ignore[return-value]
        limits["MAX_SCHEDULE_ENTRIES"],
        limits["_MIN_INTERVAL_MINUTES"],
    )


def test_the_limits_are_the_agents() -> None:
    _cron, most, gap = _agent_rules()
    assert (most, gap) == (MAX_SCHEDULE_ENTRIES, MIN_INTERVAL_MINUTES)


@pytest.mark.parametrize(
    "cron",
    [
        "* * * * *",
        "*/4 * * * *",
        "*/5 * * * *",
        "*/7 * * * *",
        "0,5,10 * * * *",
        "0,4 * * * *",
        "3 * * * *",
        "0 0 1 * 1",
        "1-10/3 * * * *",
        "0-50/10 */2 1-15 1,6,12 1-5",
        "5/10 * * * *",
        "60 * * * *",
        "* * 32 * *",
        "* * * 0 *",
        "1,,2 * * * *",
        "*/x * * * *",
        "a-b * * * *",
        "0 0 * *",
        "0 0 * * * *",
        "",
    ],
)
def test_the_server_and_the_agent_agree(cron: str) -> None:
    """The server accepts exactly what the agent loads (an expression naming no real
    date aside, which the agent loads and never fires)."""
    cron_expression, _most, gap = _agent_rules()
    try:
        agent_loads = cron_expression(cron).min_gap_minutes >= gap
    except ValueError:
        agent_loads = False
    assert (cron_problem(cron) is None) == agent_loads, cron


# ── an agent gets no more schedules than it loads ───────────────


def test_the_worst_loaded_agent_is_counted() -> None:
    a, b = uuid4(), uuid4()
    # A site-wide schedule goes to every agent: the busiest one decides.
    assert worst_agent_load(10, {a: 40, b: 5}, None) == 51
    assert worst_agent_load(10, {a: 40, b: 5}, b) == 16
    assert worst_agent_load(10, {a: 39}, a) == 50
    assert worst_agent_load(49, {}, None) == 50


class _Rows:
    """A session whose one query answers the enabled schedules' agent ids."""

    def __init__(self, owners: list[object]) -> None:
        self.owners = owners

    async def execute(self, _stmt):
        return SimpleNamespace(all=lambda: [(owner,) for owner in self.owners])


async def test_the_51st_schedule_is_refused() -> None:
    site = uuid4()
    with pytest.raises(HTTPException) as refused:
        await agent_schedules._check_agent_capacity(
            _Rows([None] * MAX_SCHEDULE_ENTRIES), site, None, None
        )
    assert refused.value.status_code == 409
    assert "at most 50" in refused.value.detail


async def test_the_50th_schedule_is_accepted() -> None:
    agent = uuid4()
    owners: list[object] = [None] * 30 + [agent] * 19
    await agent_schedules._check_agent_capacity(_Rows(owners), uuid4(), agent, None)


async def test_a_site_wide_schedule_counts_for_the_busiest_agent() -> None:
    busy, quiet = uuid4(), uuid4()
    owners: list[object] = [None] * 10 + [busy] * 40 + [quiet]
    with pytest.raises(HTTPException):
        await agent_schedules._check_agent_capacity(_Rows(owners), uuid4(), None, None)
    await agent_schedules._check_agent_capacity(_Rows(owners), uuid4(), quiet, None)


# ── the push names each schedule and reads the agent's answer ───


class _Connection:
    def __init__(self, answer) -> None:
        self.answer = answer
        self.sent: list[tuple[object, bool]] = []

    async def send_command(self, command, wait_result=True):
        self.sent.append((command, wait_result))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def _schedule(name, cron="0 2 * * *"):
    return SimpleNamespace(
        id=uuid4(),
        name=name,
        scan_type="quick",
        cron=cron,
        targets=["10.0.0.0/30"],
        interface="",
        enabled=True,
        agent_id=None,
    )


class _Database:
    """One site with an agent: ``schedules`` is what is saved there now. It is every
    session, the request's and the push's own."""

    def __init__(self, monkeypatch, connection, *schedules) -> None:
        from app.api.v1.endpoints import agents as agents_api

        self.site, self.agent = uuid4(), uuid4()
        self.schedules = list(schedules)
        self.registry = SimpleNamespace(find_connection=lambda *_a, **_k: connection)
        monkeypatch.setattr(agents_api, "get_agent_registry", self.get_registry)
        monkeypatch.setattr("app.db.async_session_factory", lambda: contextlib.nullcontext(self))

    async def get_registry(self, _session):
        return self.registry

    async def execute(self, stmt):
        rows = list(self.schedules)
        if stmt.column_descriptions[0]["entity"] is agent_schedules.AgentSchedule:
            return SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: rows))
        return SimpleNamespace(all=lambda: [(self.agent, "online")])

    async def push(self) -> None:
        await agent_schedules.push_schedules_to_agents(self, site_id=self.site)


async def _push(monkeypatch, connection) -> list:
    rows = [_schedule("nightly"), _schedule("legacy", "* * * * *")]
    await _Database(monkeypatch, connection, *rows).push()
    await asyncio.gather(*list(agent_schedules._ANSWER_READS))
    return rows


async def test_the_push_names_each_schedule_and_logs_what_the_agent_skipped(
    monkeypatch, caplog
) -> None:
    from app.services.remote_agent import CommandResult

    answer = CommandResult(
        command_id="c",
        success=True,
        result={
            "status": "completed",
            "result": {
                "schedules_received": 2,
                "schedules_loaded": 1,
                "skipped": [{"name": "legacy", "reason": "fires 1 minute(s) apart"}],
            },
        },
    )
    connection = _Connection(answer)
    caplog.set_level(logging.WARNING, logger=agent_schedules.logger.name)

    rows = await _push(monkeypatch, connection)

    ((command, waited),) = connection.sent
    assert waited is True, "the agent's answer is not read"
    assert [s["id"] for s in command.payload["schedules"]] == [str(r.id) for r in rows]
    assert "skipped 1 of 2 schedule(s): 'legacy': 'fires 1 minute(s) apart'" in caplog.text


@pytest.mark.parametrize(
    "answer",
    [
        None,
        SimpleNamespace(success=False, result=None, error="Command timed out"),
        SimpleNamespace(
            success=True, result={"result": {"error": "Scheduler service not available"}}
        ),
    ],
    ids=["no-answer", "timed-out", "no-scheduler"],
)
async def test_an_unconfirmed_push_is_logged(monkeypatch, caplog, answer) -> None:
    caplog.set_level(logging.WARNING, logger=agent_schedules.logger.name)
    await _push(monkeypatch, _Connection(answer))
    assert "did not confirm its 2 schedule(s)" in caplog.text


class _SlowConnection:
    """Holds the first push until released (five seconds at most, so a push that never
    returns fails the test rather than hanging it), as a relay to another process may."""

    def __init__(self) -> None:
        self.release = asyncio.Event()
        self.sent: list[object] = []

    async def send_command(self, command, wait_result=True):
        self.sent.append(command)
        if len(self.sent) == 1:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self.release.wait(), 5)
        return None


async def test_quick_edits_reach_the_agent_in_order(monkeypatch) -> None:
    """Sent from the background, a later set must not overtake an earlier one: the
    agent ends with the newest set, and a set already superseded is not sent."""
    connection = _SlowConnection()
    database = _Database(monkeypatch, connection)
    for name in ("first", "second", "third"):
        database.schedules = [_schedule(name)]
        await database.push()
        await asyncio.sleep(0)
    connection.release.set()
    await asyncio.gather(*list(agent_schedules._ANSWER_READS))

    assert _names(connection) == ["first", "third"]


def _names(connection) -> list[str]:
    return [c.payload["schedules"][0]["name"] for c in connection.sent]


async def test_a_save_that_was_overtaken_does_not_send_the_older_schedules(monkeypatch) -> None:
    """E1236: the first request had read the schedules and was still looking for the agent
    when the second one saved and sent; then it sent what it had read."""
    connection = _SlowConnection()
    connection.release.set()
    database = _Database(monkeypatch, connection, _schedule("older"))
    looking, go_on, registry = asyncio.Event(), asyncio.Event(), database.registry

    async def _slow_registry(_session):
        if not looking.is_set():
            looking.set()
            await asyncio.wait_for(go_on.wait(), 5)
        return registry

    monkeypatch.setattr("app.api.v1.endpoints.agents.get_agent_registry", _slow_registry)
    first = asyncio.create_task(database.push())
    await asyncio.wait_for(looking.wait(), 5)
    database.schedules = [_schedule("newer")]
    await database.push()
    await asyncio.gather(*list(agent_schedules._ANSWER_READS))
    go_on.set()
    await first
    await asyncio.gather(*list(agent_schedules._ANSWER_READS))

    assert _names(connection)[-1] == "newer"


async def test_schedules_saved_by_another_process_meanwhile_are_sent_after_all(
    monkeypatch,
) -> None:
    """E1236: its push may reach the agent before this one, which then has the older ones."""
    connection = _SlowConnection()
    database = _Database(monkeypatch, connection, _schedule("older"))
    await database.push()
    await asyncio.sleep(0)
    database.schedules = [_schedule("newer")]
    connection.release.set()
    await asyncio.gather(*list(agent_schedules._ANSWER_READS))

    assert _names(connection) == ["older", "newer"]


async def test_a_disconnected_agent_costs_the_save_nothing(monkeypatch) -> None:
    """No connection: nothing is sent and nothing waits. The agent gets the current set
    when it connects again (the push in the connect path)."""
    await _push(monkeypatch, None)
    assert not agent_schedules._ANSWER_READS


async def test_a_failed_send_is_logged_not_raised(monkeypatch, caplog) -> None:
    caplog.set_level(logging.ERROR, logger=agent_schedules.logger.name)
    await _push(monkeypatch, _Connection(RuntimeError("socket gone")))
    assert "Failed to push schedules to agent" in caplog.text
