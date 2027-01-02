"""Agent connections ending and reconnecting.

SORT F16 (a reconnect after the clock was set back), F56 (a send through a reference held
from before a close), F57 (a report handled during a close), and the baseline review's
18 (an old socket's cleanup and its replacement) and 19 (a terminal report lost to a
failed commit, another worker or a duplicate). Database-free: the sessions are stand-ins.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest

import app.db as app_db
from app.api.v1.endpoints import agents as agents_routes
from app.api.v1.endpoints import websocket as realtime
from app.services.remote_agent import (
    AgentCommand,
    AgentCommandType,
    AgentConnection,
    AgentInfo,
    AgentNotFoundError,
    AgentRegistryService,
    AgentReport,
    AgentReportType,
)


class _Socket:
    """An agent socket: hands out ``frames``, then waits; records what is sent."""

    def __init__(self, frames: list[dict[str, Any]] | None = None) -> None:
        self.frames = [json.dumps(frame) for frame in frames or []]
        self.sent: list[dict[str, Any]] = []
        self.closed: list[int] = []
        self.idle = asyncio.Event()

    async def receive_text(self) -> str:
        if self.frames:
            return self.frames.pop(0)
        await self.idle.wait()
        raise RuntimeError("the socket closed")

    async def send_json(self, data: dict[str, Any]) -> None:
        self.sent.append(data)

    async def close(self, code: int = 1000) -> None:
        self.closed.append(code)


class _Session:
    """A session that records its statements and commits nothing."""

    def __init__(self) -> None:
        self.executed: list[Any] = []

    async def execute(self, statement: Any) -> Any:
        self.executed.append(statement)
        return SimpleNamespace(rowcount=1)

    async def commit(self) -> None:
        return None

    async def __aenter__(self) -> _Session:
        return self

    async def __aexit__(self, *_exc: object) -> bool:
        return False


def _connection(agent_id: str, site_id: UUID, socket: _Socket) -> AgentConnection:
    return AgentConnection(AgentInfo(agent_id=agent_id, site_id=site_id, site_name="lab"), socket)


def _scan() -> AgentCommand:
    return AgentCommand(type=AgentCommandType.SCAN_NETWORK, payload={"scan_type": "ping"})


# -- F56: a reference held from before the close ---------------------------------------


async def test_a_reference_held_from_before_a_close_takes_no_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An interactive scan found the connection, then wrote its task; meanwhile the
    socket began to close. Its send was queued to the closing socket and the task was
    left running, never delivered (F56). It is refused now, as a disconnected agent."""
    agent_id, site_id = str(uuid4()), uuid4()
    registry = AgentRegistryService(None)  # type: ignore[arg-type]
    socket = _Socket()
    connection = _connection(agent_id, site_id, socket)
    registry._connections[agent_id] = connection
    await connection.start()
    monkeypatch.setattr(agents_routes, "_agent_registry", registry)
    monkeypatch.setattr(app_db, "async_session_factory", _Session)
    held = registry.find_connection(agent_id, site_id)
    assert held is connection

    closing, release = asyncio.Event(), asyncio.Event()

    class _SlowSocket(_Socket):
        async def close(self, code: int = 1000) -> None:
            closing.set()
            await release.wait()
            await super().close(code)

    cleanup = asyncio.create_task(
        agents_routes._end_agent_connection(
            [agent_id, connection, datetime.now(UTC)], _SlowSocket()
        )
    )
    await asyncio.wait_for(closing.wait(), timeout=5)

    with pytest.raises(AgentNotFoundError):
        await held.send_command(_scan(), wait_result=False)
    assert connection._command_queue.empty()

    release.set()
    await asyncio.wait_for(cleanup, timeout=5)


async def test_a_connection_whose_agent_hung_up_takes_no_command() -> None:
    """The peer gone, the connection still sat in the registry until its keep-alive
    loop noticed; a command meanwhile went into the dead socket."""
    socket = _Socket()
    connection = _connection(str(uuid4()), uuid4(), socket)
    await connection.start()
    socket.idle.set()  # the agent hung up: the receiver ends
    await asyncio.wait_for(connection._receiver_task, timeout=5)  # type: ignore[arg-type]

    with pytest.raises(AgentNotFoundError):
        await connection.send_command(_scan(), wait_result=False)
    await connection.stop()


# -- baseline review 18: an old socket's cleanup and its replacement -------------------


async def test_an_old_sockets_cleanup_leaves_its_replacement_online_and_usable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fixed before this round (the cleanup ends only its own connection, 12-18
    recheck; the offline mark is held to its own connect time,): B registers
    before A's cleanup, which runs last; B stays registered and takes commands, and the
    offline mark is A's alone."""
    agent_id, site_id = str(uuid4()), uuid4()
    registry = AgentRegistryService(None)  # type: ignore[arg-type]
    socket_a, socket_b = _Socket(), _Socket()
    old = _connection(agent_id, site_id, socket_a)
    registry._connections[agent_id] = old
    await old.start()
    newer = _connection(agent_id, site_id, socket_b)
    registry._connections[agent_id] = newer  # B connected again
    await newer.start()
    monkeypatch.setattr(agents_routes, "_agent_registry", registry)
    session = _Session()
    monkeypatch.setattr(app_db, "async_session_factory", lambda: session)
    a_connected = datetime.now(UTC) - timedelta(seconds=5)

    await agents_routes._end_agent_connection([agent_id, old, a_connected], socket_a)

    assert registry.get_connection(agent_id) is newer
    command = _scan()
    await newer.send_command(command, wait_result=False)
    for _ in range(20):
        if socket_b.sent:
            break
        await asyncio.sleep(0.01)
    assert [frame["id"] for frame in socket_b.sent] == [command.id]
    (offline,) = session.executed
    assert a_connected in offline.compile().params.values()
    await newer.stop()


# -- F57: a report handled during a close ----------------------------------------------


def _persisting(monkeypatch: pytest.MonkeyPatch, seen: dict[str, Any]) -> None:
    site = SimpleNamespace(id=uuid4(), organization_id=uuid4())

    async def _upsert(_session: Any, **kwargs: Any) -> dict[str, Any]:
        seen["site_id"] = kwargs["site_id"]
        seen["hosts"] = kwargs["hosts"]
        return {"created": len(kwargs["hosts"]), "updated": 0, "skipped": 0, "routed": {}}

    class _SiteSession(_Session):
        async def execute(self, statement: Any) -> Any:
            return SimpleNamespace(scalar_one_or_none=lambda: site)

    monkeypatch.setattr("app.services.discovered_hosts.upsert_batch", _upsert)
    monkeypatch.setattr(app_db, "async_session_factory", _SiteSession)


async def test_a_result_handled_after_its_connection_left_the_registry_is_kept(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The rate limiter held a scan result past the detach; handled then, its hosts were
    dropped (no registered connection to read the site from) while its interactive
    task was marked completed (F57). The report carries its connection's site."""
    agent_id, site_id = str(uuid4()), uuid4()
    registry = AgentRegistryService(None)  # type: ignore[arg-type]
    connection = _connection(agent_id, site_id, _Socket())
    connection.add_report_handler(AgentReportType.SCAN_RESULT, registry._persist_scan_result)
    seen: dict[str, Any] = {}
    _persisting(monkeypatch, seen)
    assert registry.get_connection(agent_id) is None  # detached

    await connection._handle_report(
        AgentReport(
            type=AgentReportType.SCAN_RESULT,
            payload={"devices": [{"ip_address": "10.0.0.5"}]},
        )
    )

    assert seen.get("site_id") == site_id
    assert seen["hosts"] == [{"ip_address": "10.0.0.5"}]


async def test_a_stop_lets_the_report_being_handled_finish() -> None:
    """A stop cancelled the receiver in the middle of a report it had read: a result
    the agent sent, and counted as sent, was lost (F57)."""
    frame = {"type": "scan_progress", "payload": {"progress": 40}, "command_id": "c1"}
    socket = _Socket([frame])
    connection = _connection(str(uuid4()), uuid4(), socket)
    started = asyncio.Event()
    handled: list[str | None] = []

    async def _slow(report: AgentReport) -> None:
        started.set()
        await asyncio.sleep(0.2)
        handled.append(report.command_id)

    connection.add_report_handler(AgentReportType.SCAN_PROGRESS, _slow)
    await connection.start()
    await asyncio.wait_for(started.wait(), timeout=5)

    await connection.stop()

    assert handled == ["c1"]


async def test_a_stop_of_an_idle_connection_waits_for_nothing() -> None:
    connection = _connection(str(uuid4()), uuid4(), _Socket())
    connection.REPORT_GRACE_SECONDS = 30.0  # type: ignore[misc]
    await connection.start()
    await asyncio.sleep(0.01)

    await asyncio.wait_for(connection.stop(), timeout=2)


# -- F16: a reconnect after the clock was set back -------------------------------------


class _HandshakeSocket(_Socket):
    client = None

    def __init__(self, auth: dict[str, Any]) -> None:
        super().__init__()
        self.auth = auth

    async def accept(self) -> None:
        return None

    async def receive_text(self) -> str:
        return json.dumps(self.auth)


class _HandshakeSession:
    async def scalar(self, _statement: Any) -> Any:
        return uuid4()  # the site's organization

    async def commit(self) -> None:
        return None


async def test_a_reconnect_after_the_clock_went_back_is_recorded_after_its_predecessor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The predecessor's connect was recorded an hour ahead of the clock (set back
    since). The reconnect's time was the clock's: not recorded over the later one, the
    agent stayed as the predecessor left it, and its own cleanup could not mark it
    offline (F16). Its time is now just after the recorded one, for both."""
    agent_id, site_id = uuid4(), uuid4()
    ahead = datetime.now(UTC) + timedelta(hours=1)
    agent = SimpleNamespace(
        id=agent_id,
        name="edge",
        site_id=site_id,
        site=SimpleNamespace(name="lab"),
        is_enabled=True,
        is_approved=True,
        connected_at=ahead,
        total_connections=3,
        offline_notified_at=None,
    )
    monkeypatch.setattr(realtime, "_validate_ws_origin_optional", AsyncMock(return_value=True))
    monkeypatch.setattr(
        agents_routes.PersistentAgentService,
        "verify_credentials",
        AsyncMock(return_value=agent),
    )
    connection = SimpleNamespace(add_report_handler=lambda *_args: None)
    registry = SimpleNamespace(register_connection=AsyncMock(return_value=connection))
    monkeypatch.setattr(agents_routes, "get_agent_registry", AsyncMock(return_value=registry))
    recorded: list[datetime] = []
    ended: list[Any] = []

    async def _record(*args: Any) -> None:
        recorded.append(args[-1])

    async def _end(opened: Any, _socket: Any) -> None:
        ended.append(opened)

    import app.api.v1.endpoints.agent_schedules as schedules

    monkeypatch.setattr(agents_routes, "_record_connect", _record)
    monkeypatch.setattr(agents_routes, "_hold_agent_connection", AsyncMock())
    monkeypatch.setattr(agents_routes, "_end_agent_connection", _end)
    monkeypatch.setattr(schedules, "push_schedules_to_agents", AsyncMock())
    monkeypatch.setattr(app_db, "async_session_factory", _Session)
    socket = _HandshakeSocket({"agent_key": "k", "site_id": str(site_id)})

    await agents_routes.agent_websocket(
        socket,  # type: ignore[arg-type]
        str(agent_id),
        session=_HandshakeSession(),  # type: ignore[arg-type]
    )

    assert socket.sent[0]["type"] == "auth_success"
    # The agent keeps each report until it is acknowledged only when told so (R15).
    assert socket.sent[0]["acks_reports"] is True
    (registered_at,) = recorded
    assert registered_at > ahead
    ((key, _connection_seen, connected_at),) = ended
    assert key == str(agent_id) and connected_at == registered_at


@pytest.mark.parametrize("recorded", [None, "past", "naive past"])
def test_a_connect_is_timed_by_the_clock_when_nothing_later_is_recorded(
    recorded: str | None,
) -> None:
    before = datetime.now(UTC)
    stored = None
    if recorded == "past":
        stored = before - timedelta(minutes=5)
    elif recorded == "naive past":
        stored = (before - timedelta(minutes=5)).replace(tzinfo=None)

    at = agents_routes._connect_time(SimpleNamespace(connected_at=stored))  # type: ignore[arg-type]

    assert before <= at <= datetime.now(UTC)


# -- baseline review 19: terminal reports ----------------------------------------------


def _task(agent_id: UUID, status: str = "running", **values: Any) -> SimpleNamespace:
    fields: dict[str, Any] = {
        "id": uuid4(),
        "agent_id": agent_id,
        "status": status,
        "progress": 10,
        "result": None,
        "started_at": datetime.now(UTC),
        "completed_at": None,
        "error_message": None,
    }
    fields.update(values)
    return SimpleNamespace(**fields)


class _TaskSession(_Session):
    """The task row as a session reads it; its commit may fail."""

    def __init__(self, task: SimpleNamespace, *, commit_fails: bool = False) -> None:
        super().__init__()
        self.task = task
        self.commit_fails = commit_fails

    async def execute(self, statement: Any) -> Any:
        return SimpleNamespace(scalar_one_or_none=lambda: self.task)

    async def commit(self) -> None:
        if self.commit_fails:
            raise RuntimeError("the database went away before the commit")


def _result(task_id: Any, agent_id: UUID, devices: list[dict[str, Any]]) -> AgentReport:
    report = AgentReport(
        type=AgentReportType.SCAN_RESULT,
        payload={"devices": devices, "total": len(devices)},
        command_id=str(task_id),
    )
    report.agent_id = str(agent_id)
    return report


async def test_a_result_whose_commit_failed_is_taken_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The id left the interactive set before the commit; the commit failed, and the
    agent's replay of the result was ignored: the scan timed out in the operator's
    history although it had finished."""
    agent_id = uuid4()
    registry = AgentRegistryService(None)  # type: ignore[arg-type]
    first = _task(agent_id)
    replayed = _task(agent_id, id=first.id)  # the row as the rollback left it
    sessions = [_TaskSession(first, commit_fails=True), _TaskSession(replayed)]
    monkeypatch.setattr(app_db, "async_session_factory", lambda: sessions.pop(0))
    registry.register_interactive_task(str(first.id))
    report = _result(first.id, agent_id, [{"ip_address": "10.0.0.5"}])

    await registry._update_interactive_task(report)
    assert registry.is_interactive_task(str(first.id))

    await registry._update_interactive_task(report)
    assert replayed.status == "completed"
    assert not registry.is_interactive_task(str(first.id))


async def test_a_result_reaching_another_worker_completes_the_agents_own_task(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The agent reconnected to another worker than the one that dispatched the scan;
    that worker did not know the id and dropped the result. It completes the task now,
    when the task is the reporting agent's own."""
    agent_id = uuid4()
    task = _task(agent_id)
    other = AgentRegistryService(None)  # type: ignore[arg-type]
    monkeypatch.setattr(app_db, "async_session_factory", lambda: _TaskSession(task))

    await other._update_interactive_task(_result(task.id, uuid4(), [{"ip_address": "x"}]))
    assert task.status == "running"  # another agent's report on it changes nothing

    await other._update_interactive_task(_result(task.id, agent_id, [{"ip_address": "10.0.0.5"}]))
    assert task.status == "completed"
    assert task.result == {"devices": [{"ip_address": "10.0.0.5"}], "total": 1}


async def test_progress_of_an_unknown_task_reads_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _no_session() -> Any:
        raise AssertionError("a progress tick of an unknown id read the database")

    monkeypatch.setattr(app_db, "async_session_factory", _no_session)
    report = AgentReport(
        type=AgentReportType.SCAN_PROGRESS, payload={"progress": 5}, command_id=str(uuid4())
    )

    await AgentRegistryService(None)._update_interactive_task(report)  # type: ignore[arg-type]


async def test_a_duplicate_terminal_report_changes_nothing() -> None:
    """A replay converges on the first terminal result: a second result keeps the
    first's devices, and an error after a completion no longer turns it into a
    failure."""
    agent_id = uuid4()
    first = {"devices": [{"ip_address": "10.0.0.5"}], "total": 1}
    task = _task(agent_id, status="completed", progress=100, result=dict(first))
    registry = AgentRegistryService(None)  # type: ignore[arg-type]
    session = _TaskSession(task)

    again = _result(task.id, agent_id, [{"ip_address": "10.0.0.9"}])
    assert await registry._apply_interactive_report(session, task.id, again)  # type: ignore[arg-type]
    error = AgentReport(
        type=AgentReportType.ERROR, payload={"message": "late"}, command_id=str(task.id)
    )
    error.agent_id = str(agent_id)
    assert await registry._apply_interactive_report(session, task.id, error)  # type: ignore[arg-type]

    assert task.status == "completed"
    assert task.result == first
    assert task.error_message is None
