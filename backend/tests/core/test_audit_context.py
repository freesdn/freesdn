# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An audit record written without the request at hand names its user and address (E655).

``AuditService.log`` always read a request context for what its caller left out, and
nothing ever filled it: such a record had no address, and one whose writer was not handed
the user either had no user. Here the real middleware and the real authentication
dependency run; only the row's insert is replaced.
"""

from __future__ import annotations

import asyncio
import threading
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import BackgroundTasks, Depends, FastAPI, Request, WebSocket
from httpx import ASGITransport, AsyncClient, Response
from starlette.testclient import TestClient
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from app.core.dependencies import CurrentUser, get_current_user, get_current_user_optional
from app.core.middleware import setup_middleware
from app.services.audit import AuditService


def _user(name: str) -> CurrentUser:
    fields = {"id": uuid4(), "organization_id": uuid4(), "role": "operator"}
    return CurrentUser(
        SimpleNamespace(**fields, full_name=name.title(), email=f"{name}@example.com"), []
    )


USERS = {"ada": _user("ada"), "ben": _user("ben")}


@pytest.fixture
def rows(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Every row that would be stored, by its action."""
    stored: dict[str, Any] = {}

    async def _keep(_self: Any, entry: Any, **_kwargs: Any) -> None:
        assert entry.action not in stored, "recorded twice"
        stored[entry.action] = entry

    monkeypatch.setattr(AuditService, "_store_entry", _keep)
    return stored


async def _record(action: str, **fields: Any) -> None:
    """As a service deep down does it: neither the request nor the user is at hand."""
    await AuditService(None).log(action=action, resource_type="device", **fields)  # type: ignore[arg-type]


def _app() -> FastAPI:
    app = FastAPI()

    def _who(request: Request) -> CurrentUser | None:
        return USERS.get(request.headers.get("x-test-user", ""))

    app.dependency_overrides[get_current_user_optional] = _who
    app.state.steps = {}

    @app.post("/do/{what}")
    async def do(what: str, _user: CurrentUser = Depends(get_current_user)) -> None:
        await _record(what)

    @app.post("/open/{what}")
    async def open_to_all(what: str) -> None:
        await _record(what)

    setup_middleware(app, enable_rate_limiting=False)
    return app


async def _went_through(answer: Response) -> None:
    answer.raise_for_status()


def _client(app: Any, address: str = "198.51.100.7", user: str = "ada") -> AsyncClient:
    return AsyncClient(
        transport=ASGITransport(app=app, client=(address, 41000)),
        base_url="http://t",
        # With a bearer token, a request needs no CSRF token.
        headers={
            "authorization": "Bearer x",
            "x-test-user": user,
            "user-agent": f"{user}-browser",
        },
        event_hooks={"response": [_went_through]},
    )


def _names_nobody(row: Any) -> bool:
    return not any((row.actor_id, row.actor_name, row.actor_email, row.ip_address, row.user_agent))


async def test_a_record_names_the_user_and_the_address_of_its_request(rows) -> None:
    async with _client(_app()) as client:
        answer = await client.post("/do/call")
    row = rows["call"]
    assert row.actor_id == USERS["ada"].id
    assert (row.actor_name, row.actor_email) == ("Ada", "ada@example.com")
    assert (row.ip_address, row.user_agent) == ("198.51.100.7", "ada-browser")
    assert (row.request_method, row.request_path) == ("POST", "/do/call")
    assert row.request_id == answer.headers["x-request-id"]


async def test_nobody_is_named_for_a_request_nobody_signed_in_for(rows) -> None:
    async with _client(_app()) as client:
        await client.post("/do/first")
        await client.post("/open/second")
    row = rows["second"]
    assert row.actor_id is row.actor_name is row.actor_email is None
    assert row.ip_address == "198.51.100.7"


@pytest.mark.parametrize(
    ("peer", "named"), [("10.0.0.1", "203.0.113.9"), ("198.51.100.7", "198.51.100.7")]
)
async def test_only_a_trusted_proxy_may_name_the_client(rows, peer: str, named: str) -> None:
    """The address of the sign-in records: what the API server made of the header."""
    app = ProxyHeadersMiddleware(_app(), trusted_hosts="10.0.0.1")  # type: ignore[arg-type]
    async with _client(app, address=peer) as client:
        await client.post("/do/call", headers={"X-Forwarded-For": "203.0.113.9"})
    assert rows["call"].ip_address == named


async def test_what_the_writer_says_wins(rows) -> None:
    app = _app()

    @app.post("/explicit")
    async def explicit(user: CurrentUser = Depends(get_current_user)) -> None:
        await _record(
            "said",
            actor_id=user.id,
            actor_name="Said",
            actor_email="said@example.com",
            ip_address="192.0.2.44",
            user_agent="said-agent",
            request_id="said-id",
            request_method="SAID",
            request_path="/said",
        )
        await _record("rest", actor_id=user.id, ip_address="192.0.2.44")

    async with _client(app) as client:
        await client.post("/explicit")
    row = rows["said"]
    assert (row.actor_name, row.actor_email) == ("Said", "said@example.com")
    assert (row.ip_address, row.user_agent) == ("192.0.2.44", "said-agent")
    assert (row.request_id, row.request_method, row.request_path) == ("said-id", "SAID", "/said")
    assert rows["rest"].ip_address == "192.0.2.44"
    assert rows["rest"].user_agent == "ada-browser"  # what it left out is still filled in


async def test_another_actor_does_not_get_the_callers_address(rows) -> None:
    """The user whose task an agent's request fetches was not at the agent's address, and
    what a plugin does is not done by the user whose request it runs in."""
    app, other = _app(), uuid4()

    @app.post("/others")
    async def others(_user: CurrentUser = Depends(get_current_user)) -> None:
        await _record("for-another", actor_id=other)
        await _record("by-a-plugin", actor_type="plugin", actor_name="weather")

    async with _client(app) as client:
        await client.post("/others")
    row = rows["for-another"]
    assert row.actor_id == other
    assert row.actor_name is row.actor_email is row.ip_address is row.user_agent is None
    plugin = rows["by-a-plugin"]
    assert (plugin.actor_id, plugin.actor_name, plugin.ip_address) == (None, "weather", None)


async def test_the_move_of_a_phone_names_the_address_too(rows) -> None:
    """It wrote its row past ``log``, with the user and never an address."""
    from app.services.device_migration import DeviceMigrationService

    app, session = _app(), SimpleNamespace(commit=AsyncMock())

    @app.post("/move")
    async def move(user: CurrentUser = Depends(get_current_user)) -> None:
        service = DeviceMigrationService(session, user.organization_id)  # type: ignore[arg-type]
        await service._write_audit_log(  # noqa: SLF001
            action="moved", resource_type="phone", resource_id="p-1", actor_id=user.id, details={}
        )

    async with _client(app) as client:
        await client.post("/move")
    row = rows["moved"]
    assert (row.actor_id, row.ip_address) == (USERS["ada"].id, "198.51.100.7")
    assert (row.resource_id, row.organization_id) == ("p-1", USERS["ada"].organization_id)
    session.commit.assert_awaited_once()


async def test_two_requests_at_once_keep_their_own(rows) -> None:
    app, both = _app(), asyncio.Barrier(2)

    @app.post("/meet/{what}")
    async def meet(what: str, _user: CurrentUser = Depends(get_current_user)) -> None:
        await both.wait()  # both are signed in, and neither has recorded anything
        await _record(what)
        await both.wait()
        await asyncio.gather(_record(f"{what}-again"))

    async with _client(app) as ada, _client(app, "198.51.100.8", "ben") as ben:
        await asyncio.wait_for(asyncio.gather(ada.post("/meet/a"), ben.post("/meet/b")), 10)
    for what, user, address in (("a", "ada", "198.51.100.7"), ("b", "ben", "198.51.100.8")):
        for row in (rows[what], rows[f"{what}-again"]):
            assert (row.actor_id, row.ip_address) == (USERS[user].id, address)
            assert row.request_path == f"/meet/{what}"


async def test_what_outlives_a_request_names_nobody(rows) -> None:
    """A task the request started may go on for months; it says nothing of that request,
    nor of the one running by then. What the request itself does after its answer does."""
    app = _app()
    ended, seen, tasks = asyncio.Event(), asyncio.Event(), []

    async def _goes_on() -> None:
        await ended.wait()
        await _record("task")
        seen.set()

    @app.post("/start")
    async def start(later: BackgroundTasks, _u: CurrentUser = Depends(get_current_user)) -> None:
        tasks.append(asyncio.create_task(_goes_on()))
        later.add_task(_record, "after-the-answer")

    @app.post("/next")
    async def next_one(_user: CurrentUser = Depends(get_current_user)) -> None:
        ended.set()
        await asyncio.wait_for(seen.wait(), 10)
        await _record("next")

    async with _client(app) as ada, _client(app, "198.51.100.8", "ben") as ben:
        await ada.post("/start")
        await ben.post("/next")
    await asyncio.gather(*tasks)
    assert rows["after-the-answer"].actor_id == USERS["ada"].id
    assert rows["after-the-answer"].ip_address == "198.51.100.7"
    assert _names_nobody(rows["task"]) and rows["task"].request_path is None
    assert rows["next"].actor_id == USERS["ben"].id


async def test_a_subscriber_of_an_event_is_not_the_user_who_published_it(rows) -> None:
    """An automation rule or a Fabric connection acts on the event, in whichever process
    hears it: its record named nobody, and must not name whoever caused the event."""
    from app.core.events import Event, EventBus

    app, bus = _app(), EventBus()

    async def _rule(_event: Event) -> None:
        await _record("rule")

    bus.subscribe("device.status.changed", _rule)

    @app.post("/publish")
    async def publish(_user: CurrentUser = Depends(get_current_user)) -> None:
        await bus.publish(
            Event(event_type="device.status.changed", payload={}), fanout_required=False
        )
        await _record("own")

    async with _client(app) as client:
        await client.post("/publish")
    assert _names_nobody(rows["rule"])
    assert rows["own"].ip_address == "198.51.100.7"  # the request's own context is kept


def test_a_websocket_takes_nothing_from_a_request(rows) -> None:
    app = _app()

    @app.websocket("/ws")
    async def ws(socket: WebSocket) -> None:
        await socket.accept()
        await _record("socket")
        await socket.close()

    with TestClient(app) as client:
        headers = {"authorization": "Bearer x", "x-test-user": "ada"}
        client.post("/do/call", headers=headers).raise_for_status()
        with client.websocket_connect("/ws") as socket:
            socket.receive()
    assert rows["call"].actor_id == USERS["ada"].id
    assert _names_nobody(rows["socket"])


async def test_a_celery_task_has_no_address(rows) -> None:
    """The worker runs a task a request sent: only the request ID goes along."""
    from app.core.celery_app import celery_app, propagate_request_id_to_task

    app, sent = _app(), {}

    @celery_app.task(name="tests.audit_context_probe")
    def probe() -> None:
        asyncio.run(_record("worker"))

    @app.post("/send")
    async def send(_user: CurrentUser = Depends(get_current_user)) -> None:
        propagate_request_id_to_task(headers=sent)
        # A worker is another process: a thread of its own starts as empty here.
        worker = threading.Thread(target=probe.apply)
        worker.start()
        await asyncio.to_thread(worker.join)

    try:
        async with _client(app) as client:
            await client.post("/send")
    finally:
        celery_app.tasks.unregister("tests.audit_context_probe")
    assert set(sent) == {"x-request-id"}
    assert _names_nobody(rows["worker"]) and rows["worker"].request_path is None


async def test_what_the_client_sends_never_costs_the_record(rows) -> None:
    """The columns are bounded: a value too long for its own lost the whole record."""
    from app.models.security_audit import AuditLogRecord

    async with _client(_app()) as client:
        await client.post("/do/" + "a" * 700 + "%00", headers={"X-Request-ID": "x" * 120})
    (row,) = rows.values()
    columns = AuditLogRecord.__table__.c
    for name in ("ip_address", "request_id", "request_method", "request_path"):
        assert 0 < len(getattr(row, name)) <= columns[name].type.length, name
        assert "\x00" not in getattr(row, name)
