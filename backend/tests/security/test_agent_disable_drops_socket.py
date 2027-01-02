"""Disabling an agent ends its live channel, as deleting it does.

Security review 2026-12-12: a disabled agent's key was refused at its next connect,
but the socket it already held kept taking commands for its site, in this process and
in the others. A disable now drops the socket everywhere, and the socket's keep-alive
loop rechecks the agent's access as a second guard.
"""

from __future__ import annotations

import asyncio
import json
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy.dialects import postgresql

import app.db as app_db
from app.api.v1.endpoints import agents as agents_routes
from app.api.v1.endpoints import websocket as realtime
from app.schemas.agents import AgentUpdateRequest
from app.services.remote_agent import AgentRegistryService


class _Session:
    async def commit(self) -> None:
        return None


@pytest.fixture
def plumbing(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    registry = SimpleNamespace(unregister_connection=AsyncMock())
    published: list[dict[str, Any]] = []

    class _PubSub:
        async def publish_control(self, payload: dict[str, Any]) -> None:
            published.append(payload)

    import app.services.websocket_pubsub as pubsub

    monkeypatch.setattr(pubsub, "get_ws_pubsub", lambda: _PubSub())
    monkeypatch.setattr(agents_routes, "_agent_registry", registry)
    agent_id = uuid4()
    stored = SimpleNamespace(id=agent_id, notification_channels={})
    monkeypatch.setattr(agents_routes, "_verify_agent_org", AsyncMock(return_value=stored))
    monkeypatch.setattr(agents_routes, "_org_id", lambda _user: uuid4())

    async def _update(_svc: Any, aid: Any, **values: Any) -> Any:
        return SimpleNamespace(id=aid, **values)

    monkeypatch.setattr(agents_routes.PersistentAgentService, "update_agent", _update)
    monkeypatch.setattr(agents_routes, "_agent_to_response", lambda agent: agent)
    return SimpleNamespace(registry=registry, published=published, agent_id=agent_id)


async def _patch(plumbing: SimpleNamespace, data: AgentUpdateRequest) -> None:
    await agents_routes.update_agent(plumbing.agent_id, data, SimpleNamespace(), _Session())  # type: ignore[arg-type]


async def test_disabling_an_agent_drops_its_live_socket_everywhere(
    plumbing: SimpleNamespace,
) -> None:
    await _patch(plumbing, AgentUpdateRequest(is_enabled=False))
    plumbing.registry.unregister_connection.assert_awaited_once_with(str(plumbing.agent_id))
    assert plumbing.published == [{"kind": "agent_disabled", "agent_id": str(plumbing.agent_id)}]


async def test_other_edits_leave_the_socket_alone(plumbing: SimpleNamespace) -> None:
    for data in (AgentUpdateRequest(is_enabled=True), AgentUpdateRequest(name="edge-2")):
        await _patch(plumbing, data)
    plumbing.registry.unregister_connection.assert_not_awaited()
    assert plumbing.published == []


async def test_another_process_drops_a_disabled_agents_socket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    registry = SimpleNamespace(unregister_connection=AsyncMock())
    monkeypatch.setattr(agents_routes, "_agent_registry", registry)
    await realtime.handle_ws_control({"kind": "agent_disabled", "agent_id": "a1"})
    registry.unregister_connection.assert_awaited_once_with("a1")


async def test_the_keep_alive_loop_ends_once_the_agent_loses_its_access(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The second guard, for a process that missed the drop message."""
    checks: list[Any] = []

    async def _may_stay(aid: Any) -> bool:
        checks.append(aid)
        return len(checks) < 2  # allowed at the first recheck, disabled at the second

    monkeypatch.setattr(agents_routes, "_agent_may_stay_connected", _may_stay)
    monkeypatch.setattr(agents_routes, "_AGENT_RECHECK_SECONDS", 0.0)
    monkeypatch.setattr(agents_routes, "_AGENT_HOLD_POLL_SECONDS", 0.01)
    connection = SimpleNamespace(_running=True)
    aid = uuid4()
    await asyncio.wait_for(agents_routes._hold_agent_connection(connection, aid), timeout=10)
    assert checks == [aid, aid]


async def test_a_failed_recheck_keeps_the_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0

    async def _flaky(_aid: Any) -> bool:
        nonlocal calls
        calls += 1
        if calls < 3:
            raise ConnectionError("database briefly away")
        connection._running = False  # the agent then disconnects on its own
        return True

    monkeypatch.setattr(agents_routes, "_agent_may_stay_connected", _flaky)
    monkeypatch.setattr(agents_routes, "_AGENT_RECHECK_SECONDS", 0.0)
    monkeypatch.setattr(agents_routes, "_AGENT_HOLD_POLL_SECONDS", 0.01)
    connection = SimpleNamespace(_running=True)
    await asyncio.wait_for(agents_routes._hold_agent_connection(connection, uuid4()), timeout=10)
    assert calls == 3


async def test_a_recheck_failing_past_the_grace_period_closes_the_socket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """12-17 evening security review (Medium): a disable whose message was lost, in a
    process whose database read then failed, left the agent its socket for good."""
    calls = 0

    async def _away(_aid: Any) -> bool:
        nonlocal calls
        calls += 1
        raise ConnectionError("database away")

    monkeypatch.setattr(agents_routes, "_agent_may_stay_connected", _away)
    monkeypatch.setattr(agents_routes, "_AGENT_RECHECK_SECONDS", 0.0)
    monkeypatch.setattr(agents_routes, "_AGENT_HOLD_POLL_SECONDS", 0.01)
    monkeypatch.setattr(agents_routes, "_AGENT_RECHECK_GRACE_SECONDS", 0.05, raising=False)
    connection = SimpleNamespace(_running=True)

    await asyncio.wait_for(agents_routes._hold_agent_connection(connection, uuid4()), timeout=2)

    assert connection._running is True  # closed by the check, not by the agent
    assert calls >= 1


async def test_a_recheck_that_never_answers_closes_the_socket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """12-18 review (High): the grace period was checked only once a read failed, so a
    read that never answered (a stalled database) kept the socket for good."""
    stalled = asyncio.Event()

    async def _stalls(_aid: Any) -> bool:
        stalled.set()
        await asyncio.sleep(3600)
        return True

    monkeypatch.setattr(agents_routes, "_agent_may_stay_connected", _stalls)
    monkeypatch.setattr(agents_routes, "_AGENT_RECHECK_SECONDS", 0.0)
    monkeypatch.setattr(agents_routes, "_AGENT_HOLD_POLL_SECONDS", 0.01)
    monkeypatch.setattr(agents_routes, "_AGENT_RECHECK_GRACE_SECONDS", 0.2)
    connection = SimpleNamespace(_running=True)

    await asyncio.wait_for(agents_routes._hold_agent_connection(connection, uuid4()), timeout=5)

    assert stalled.is_set()
    assert connection._running is True  # closed by the check, not by the agent


async def test_a_recheck_stuck_in_its_cancel_is_given_up_on_not_waited_for(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """12-18 recheck (High): asyncio.wait_for waited for the cancelled read to finish
    cancelling, and a read stuck on a frozen database takes as long to cancel, so the
    grace period did not bound the socket. This read ignores its cancel for 1.5 s."""
    started = asyncio.Event()

    async def _frozen(_aid: Any) -> bool:
        started.set()
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            end = time.monotonic() + 1.5
            while (left := end - time.monotonic()) > 0:
                try:
                    await asyncio.sleep(left)
                except asyncio.CancelledError:
                    continue
            raise
        return True

    monkeypatch.setattr(agents_routes, "_agent_may_stay_connected", _frozen)
    monkeypatch.setattr(agents_routes, "_AGENT_RECHECK_SECONDS", 0.0)
    monkeypatch.setattr(agents_routes, "_AGENT_HOLD_POLL_SECONDS", 0.01)
    monkeypatch.setattr(agents_routes, "_AGENT_RECHECK_GRACE_SECONDS", 0.2)
    connection = SimpleNamespace(_running=True)

    began = time.monotonic()
    await asyncio.wait_for(agents_routes._hold_agent_connection(connection, uuid4()), timeout=10)
    took = time.monotonic() - began

    assert started.is_set()
    assert connection._running is True  # closed by the check, not by the agent
    assert took < 1.0  # the read was given up on, not waited for
    left_behind = set(agents_routes._ABANDONED_RECHECKS)
    assert left_behind  # still ending its cancel on its own
    await asyncio.wait(left_behind, timeout=5)
    await asyncio.sleep(0)
    assert not agents_routes._ABANDONED_RECHECKS


class _RecordingSession:
    """A session that records the statements run on it."""

    def __init__(self) -> None:
        self.executed: list[Any] = []

    async def __aenter__(self) -> _RecordingSession:
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False

    async def execute(self, statement: Any) -> None:
        self.executed.append(statement)

    async def commit(self) -> None:
        return None


class _RefusedSocket:
    """An agent socket whose handshake sends a key that is not the agent's."""

    headers: dict[str, str] = {}
    client = None

    def __init__(self) -> None:
        self.closed: list[int] = []

    async def accept(self) -> None:
        return None

    async def receive_text(self) -> str:
        return json.dumps({"agent_key": "not-the-key", "site_id": str(uuid4())})

    async def send_json(self, _data: Any) -> None:
        return None

    async def close(self, code: int = 1000) -> None:
        self.closed.append(code)


async def test_a_refused_handshake_leaves_the_agents_live_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """12-18 recheck: the cleanup removed whatever connection held the agent's id, so a
    handshake refused for a wrong key dropped the agent's live connection and marked it
    offline, before any authentication."""
    agent_id = uuid4()
    registry = AgentRegistryService(None)  # type: ignore[arg-type]
    live = SimpleNamespace(stop=AsyncMock())
    registry._connections[str(agent_id)] = live  # type: ignore[assignment]
    monkeypatch.setattr(agents_routes, "_agent_registry", registry)
    monkeypatch.setattr(
        agents_routes.PersistentAgentService, "verify_credentials", AsyncMock(return_value=None)
    )
    written = AsyncMock()
    monkeypatch.setattr(agents_routes.PersistentAgentService, "update_agent", written)
    session = _RecordingSession()
    socket = _RefusedSocket()

    await agents_routes.agent_websocket(socket, str(agent_id), session=session)  # type: ignore[arg-type]

    assert socket.closed == [4003]
    assert registry.get_connection(str(agent_id)) is live
    live.stop.assert_not_awaited()
    written.assert_not_awaited()
    assert session.executed == []


async def test_an_old_socket_ending_leaves_the_agents_newer_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """12-18 recheck (Medium): a socket that ended after its agent connected again (a
    keep-alive loop that ended late) unregistered the newer connection by the agent's
    id and marked the agent offline over the newer connect."""
    agent_id = str(uuid4())
    registry = AgentRegistryService(None)  # type: ignore[arg-type]
    old = SimpleNamespace(stop=AsyncMock())
    newer = SimpleNamespace(stop=AsyncMock())
    registry._connections[agent_id] = newer  # type: ignore[assignment]
    monkeypatch.setattr(agents_routes, "_agent_registry", registry)
    session = _RecordingSession()
    monkeypatch.setattr(app_db, "async_session_factory", lambda: session)
    connected_at = datetime.now(UTC)

    await agents_routes._end_agent_connection([agent_id, old, connected_at], _ClosingSocket([]))

    old.stop.assert_awaited_once()
    newer.stop.assert_not_awaited()
    assert registry.get_connection(agent_id) is newer
    (statement,) = session.executed
    compiled = statement.compile()
    assert "connected_at <=" in str(compiled)  # a newer connect is not marked offline
    assert connected_at in compiled.params.values()


async def test_a_socket_ending_ends_its_own_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    agent_id = str(uuid4())
    registry = AgentRegistryService(None)  # type: ignore[arg-type]
    own = SimpleNamespace(stop=AsyncMock())
    registry._connections[agent_id] = own  # type: ignore[assignment]
    monkeypatch.setattr(agents_routes, "_agent_registry", registry)
    session = _RecordingSession()
    monkeypatch.setattr(app_db, "async_session_factory", lambda: session)
    socket = _ClosingSocket([])

    await agents_routes._end_agent_connection([agent_id, own, datetime.now(UTC)], socket)

    own.stop.assert_awaited_once()
    assert registry.get_connection(agent_id) is None
    assert len(session.executed) == 1
    assert socket.closed == [1000]


class _ClosingSocket:
    """An agent socket the cleanup closes; ``order`` records the cleanup's steps."""

    def __init__(self, order: list[str]) -> None:
        self.order = order
        self.closed: list[int] = []

    async def close(self, code: int = 1000) -> None:
        self.order.append("close")
        self.closed.append(code)


async def test_the_cleanup_closes_the_socket_first_and_waits_on_nothing_frozen(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """12-18 (High): with the agent's access read given up on, the cleanup
    stopped the connection's tasks and marked the agent offline, each waiting on the
    frozen database, and never closed the socket: it stayed open while they waited."""
    agent_id = str(uuid4())
    order: list[str] = []
    registry = AgentRegistryService(None)  # type: ignore[arg-type]

    async def _stop() -> None:
        order.append("stop")
        await asyncio.sleep(3600)  # a handler task stuck on the frozen database

    frozen = SimpleNamespace(stop=_stop)
    registry._connections[agent_id] = frozen  # type: ignore[assignment]
    monkeypatch.setattr(agents_routes, "_agent_registry", registry)

    class _FrozenSession(_RecordingSession):
        async def execute(self, _statement: Any) -> None:
            order.append("offline")
            await asyncio.sleep(3600)

    monkeypatch.setattr(app_db, "async_session_factory", lambda: _FrozenSession())
    monkeypatch.setattr(agents_routes, "_AGENT_END_SECONDS", 0.05)
    socket = _ClosingSocket(order)

    began = time.monotonic()
    await asyncio.wait_for(
        agents_routes._end_agent_connection([agent_id, frozen, datetime.now(UTC)], socket),
        timeout=5,
    )

    assert time.monotonic() - began < 1.0
    assert order == ["close", "stop", "offline"]
    assert socket.closed == [1000]
    # The stop and the offline mark were given up on (each waits an hour), ending on
    # their own.
    left_behind = set(agents_routes._ABANDONED_RECHECKS)
    if left_behind:
        await asyncio.wait(left_behind, timeout=5)
    await asyncio.sleep(0)
    assert not agents_routes._ABANDONED_RECHECKS


async def test_a_closing_socket_takes_no_new_command(monkeypatch: pytest.MonkeyPatch) -> None:
    """(Medium)while a slow close ran (up to ten seconds), the connection was
    still registered: a command found it, was queued to the closing socket and reported
    running, never delivered. It leaves the registry before the close is awaited."""
    agent_id = str(uuid4())
    site_id = uuid4()
    registry = AgentRegistryService(None)  # type: ignore[arg-type]
    own = SimpleNamespace(info=SimpleNamespace(site_id=site_id), stop=AsyncMock())
    registry._connections[agent_id] = own  # type: ignore[assignment]
    monkeypatch.setattr(agents_routes, "_agent_registry", registry)
    monkeypatch.setattr(app_db, "async_session_factory", _RecordingSession)
    closing, release = asyncio.Event(), asyncio.Event()

    class _SlowSocket(_ClosingSocket):
        async def close(self, code: int = 1000) -> None:
            closing.set()
            await release.wait()
            await super().close(code)

    socket = _SlowSocket([])
    cleanup = asyncio.create_task(
        agents_routes._end_agent_connection([agent_id, own, datetime.now(UTC)], socket)
    )
    await asyncio.wait_for(closing.wait(), timeout=5)

    # The close is under way: no command finds the connection.
    assert registry.get_connection(agent_id) is None
    assert registry.find_connection(agent_id, site_id) is None
    assert registry.get_connection_for_site(site_id) is None

    release.set()
    await asyncio.wait_for(cleanup, timeout=5)
    own.stop.assert_awaited_once()
    assert socket.closed == [1000]


async def test_a_socket_the_agent_closed_is_not_closed_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from starlette.websockets import WebSocketState

    agent_id = str(uuid4())
    registry = AgentRegistryService(None)  # type: ignore[arg-type]
    own = SimpleNamespace(stop=AsyncMock())
    registry._connections[agent_id] = own  # type: ignore[assignment]
    monkeypatch.setattr(agents_routes, "_agent_registry", registry)
    monkeypatch.setattr(app_db, "async_session_factory", _RecordingSession)
    socket = _ClosingSocket([])
    socket.client_state = WebSocketState.DISCONNECTED  # type: ignore[attr-defined]

    await agents_routes._end_agent_connection([agent_id, own, datetime.now(UTC)], socket)

    assert socket.closed == []
    own.stop.assert_awaited_once()


class _ConnectSession:
    """The handshake's session: the agent row's recorded connect time, read locked."""

    def __init__(self, recorded: datetime | None) -> None:
        self.recorded = recorded
        self.read: list[Any] = []

    async def scalar(self, statement: Any) -> datetime | None:
        self.read.append(statement)
        return self.recorded


@pytest.mark.parametrize("newer", [True, False], ids=["newer connect", "older connect"])
async def test_a_late_handshake_records_no_connect_over_a_newer_one(newer: bool) -> None:
    """12-18 (Medium): socket A registered, then stalled reading its site's
    organization; socket B registered and recorded its connect; A, resumed, recorded a
    later connect time over B's, and A's cleanup then marked the live agent offline.
    A connect is now recorded at its registration, never over a later one."""
    registered_at = datetime.now(UTC)
    recorded = registered_at + timedelta(seconds=1 if newer else -1)
    session = _ConnectSession(recorded)
    svc = SimpleNamespace(update_agent=AsyncMock())
    agent = SimpleNamespace(id=uuid4(), total_connections=1)

    await agents_routes._record_connect(
        session,  # type: ignore[arg-type]
        svc,  # type: ignore[arg-type]
        agent,  # type: ignore[arg-type]
        SimpleNamespace(client=None),  # type: ignore[arg-type]
        registered_at,
    )

    (statement,) = session.read
    assert "FOR UPDATE" in str(statement.compile(dialect=postgresql.dialect()))
    if newer:
        svc.update_agent.assert_not_awaited()
    else:
        svc.update_agent.assert_awaited_once()
        assert svc.update_agent.await_args.kwargs["connected_at"] == registered_at
        assert svc.update_agent.await_args.kwargs["status"] == "online"
