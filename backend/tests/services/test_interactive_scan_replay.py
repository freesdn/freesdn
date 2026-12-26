"""R16: an interactive scan's result the agent sends again saves its hosts once.

The agent keeps a report until it is sent and sends it again after a reconnect (its
outbox). A scheduled run's replay was caught by its run id (R8); an interactive scan's
result carries no run id, and the replay saved every host a second time, stamped with
the replay's time. Its command id names the task, which has its result once the first
report is recorded. No database: the session below answers a query by its table.
"""

from __future__ import annotations

from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import Update

from app.services import remote_agent as ra
from app.services.remote_agent import AgentReport, AgentReportType

AGENT_ID = str(uuid4())


class _Db:
    def __init__(self, site, task) -> None:
        self.site = site
        self.task = task
        self.task_reads: list = []
        self.commits = 0
        self.counted: list = []

    async def execute(self, statement):
        if isinstance(statement, Update):  # The agent's count of finished tasks
            self.counted.append(statement)
            return None
        tables = {getattr(t, "name", "") for t in statement.get_final_froms()}
        if "agent_tasks" in tables:
            self.task_reads.append(statement)
            bound = set(statement.compile().params.values())
            found = self.task if self.task is not None and self.task.id in bound else None
        else:
            found = self.site
        return SimpleNamespace(scalar_one_or_none=lambda: found)

    def add(self, _obj) -> None:
        return None

    async def commit(self) -> None:
        self.commits += 1

    async def rollback(self) -> None:
        return None

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_a):
        return False


def _task(agent_id: str = AGENT_ID, status: str = "running"):
    return SimpleNamespace(
        id=uuid4(),
        agent_id=agent_id,
        status=status,
        progress=40,
        result=None,
        started_at=None,
        completed_at=None,
        error_message=None,
    )


@pytest.fixture
def world(monkeypatch):
    site = SimpleNamespace(id=uuid4(), organization_id=uuid4())
    saved: list = []

    async def _upsert_batch(_session, **kwargs):
        saved.append(kwargs["hosts"])
        return {"created": len(kwargs["hosts"]), "updated": 0, "skipped": 0, "routed": {}}

    monkeypatch.setattr("app.services.discovered_hosts.upsert_batch", _upsert_batch)
    registry = ra.AgentRegistryService.__new__(ra.AgentRegistryService)
    registry._connections = {AGENT_ID: SimpleNamespace(info=SimpleNamespace(site_id=site.id))}
    registry._interactive_tasks = set()

    def _with(task):
        db = _Db(site, task)
        monkeypatch.setattr("app.db.async_session_factory", lambda: db)
        return db

    return SimpleNamespace(registry=registry, saved=saved, using=_with)


def _result(task_id, devices) -> AgentReport:
    report = AgentReport(
        type=AgentReportType.SCAN_RESULT,
        payload={"devices": devices, "total": len(devices)},
        command_id=str(task_id),
    )
    report.agent_id = AGENT_ID
    return report


async def _deliver(registry, report: AgentReport) -> None:
    """As the connection does: the persister, then the interactive task handler."""
    await registry._persist_scan_result(report)
    await registry._update_interactive_task(report)


async def test_a_result_sent_again_saves_its_hosts_once(world) -> None:
    task = _task()
    db = world.using(task)
    world.registry.register_interactive_task(str(task.id))
    report = _result(task.id, [{"ip_address": "192.0.2.5"}, {"ip_address": "192.0.2.6"}])

    await _deliver(world.registry, report)
    await _deliver(world.registry, report)

    assert len(world.saved) == 1, "the replay saved the scan's hosts again"
    assert len(db.counted) == 1, "the replay counted the agent's task again"
    assert task.status == "completed"
    assert task.result == {"devices": report.payload["devices"], "total": 2}


async def test_the_hosts_and_the_task_s_result_are_recorded_together(world) -> None:
    task = _task()
    db = world.using(task)

    await world.registry._persist_scan_result(_result(task.id, [{"ip_address": "192.0.2.5"}]))

    assert task.status == "completed", "the task's result waited for another transaction"
    assert db.commits == 1
    # Read locked: a replay another worker handles meanwhile waits, then reads it done.
    assert db.task_reads[0]._for_update_arg is not None


async def test_a_task_of_another_agent_is_not_taken_for_the_result(world) -> None:
    task = _task(agent_id=str(uuid4()))
    world.using(task)

    await world.registry._persist_scan_result(_result(task.id, [{"ip_address": "192.0.2.5"}]))
    await world.registry._persist_scan_result(_result(task.id, [{"ip_address": "192.0.2.5"}]))

    assert len(world.saved) == 2
    assert task.status == "running"


async def test_a_scan_with_no_task_saves_its_hosts_each_time(world) -> None:
    world.using(None)

    await world.registry._persist_scan_result(_result(uuid4(), [{"ip_address": "192.0.2.5"}]))
    await world.registry._persist_scan_result(_result(uuid4(), [{"ip_address": "192.0.2.5"}]))

    assert len(world.saved) == 2


async def test_a_cancelled_task_keeps_its_state(world) -> None:
    task = _task(status="cancelled")
    world.using(task)

    await world.registry._persist_scan_result(_result(task.id, [{"ip_address": "192.0.2.5"}]))

    assert task.status == "cancelled"
    assert len(world.saved) == 1


async def test_a_cancelled_task_s_late_result_sent_again_saves_its_hosts_once(world) -> None:
    """E66: the late result's hosts are saved; its replays save them no more."""
    task = _task(status="cancelled")
    task.result = {"scanner": "arp", "devices_found": 1}
    world.using(task)
    world.registry.register_interactive_task(str(task.id))
    report = _result(task.id, [{"ip_address": "192.0.2.5"}])

    await _deliver(world.registry, report)
    first = dict(task.result)
    await _deliver(world.registry, report)
    await _deliver(world.registry, report)

    assert len(world.saved) == 1, "a replay saved the cancelled scan's hosts again"
    assert task.status == "cancelled"
    assert task.result == first
    assert task.result["scanner"] == "arp"
    assert ra.LATE_RESULT_SAVED in task.result


async def test_a_very_long_report_is_cut_as_a_scheduled_one_is(world) -> None:
    """E1349: an interactive scan stored the whole list, and its error text, in one row."""
    task = _task()
    world.using(task)
    report = _result(task.id, [{"ip_address": "192.0.2.1"}] * 5003)
    report.payload |= {"status": "failed", "error": "x" * 9000}

    await _deliver(world.registry, report)

    assert len(task.result["devices"]) == 5000
    assert task.result["total"] == 5003
    assert len(task.error_message) == 4000
