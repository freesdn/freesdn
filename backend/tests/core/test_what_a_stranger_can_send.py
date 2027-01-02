# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""How much each route of the API reads of somebody who has not signed in.

E1913, E1915, E1925, E1934 and E1935 were one fault in five places: something large was read,
and often parsed, before anybody asked who sent it. The first two tests ask every route there
is, those of the modules too, and every WebSocket. A new route needs nothing for it; a new
upload has to be named here, and to read nothing before its own check.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import inspect
import json
import re
import socket
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import uvicorn
import websockets
from fastapi import FastAPI, Request
from starlette.routing import WebSocketRoute

from app.core import known_caller, middleware, server_protocols
from app.core.config import settings
from app.core.cookies import ACCESS_COOKIE
from app.core.known_caller import AFTER_SIGN_IN, BEFORE_SIGN_IN
from app.core.metrics_routing import _metadata_routes
from app.core.middleware import BodySizeLimitMiddleware, setup_middleware
from app.core.security import create_access_token
from app.models.agents import RemoteAgent
from app.models.api_keys import APIKey, generate_api_key
from app.models.core import Site
from app.modules.loader import ModuleLoader
from app.plugins.loader import plugin_loader
from app.plugins.public_auth import rotate_public_webhook_secret
from app.server_worker import UvicornWorker
from tests.account_helpers import account, organization, use_session

CHUNK = 65536
AN_ID = "0b7e3c52-5a0f-4a3e-9d8e-0d6c5f1a2b3c"
PVE = "/api/v1/hypervisor/controllers/{controller_id}/nodes/{node}"

#: What may be larger than ``BEFORE_SIGN_IN`` whoever sends it, as its route asks who that is
#: before it reads any of it (``core/upload_form.py`` and its like): of a stranger, nothing.
ASKS_BEFORE_IT_READS = {
    "POST /api/v1/setup/restore": "the setup code, while there is no administrator",
    "POST /api/v1/firmware/upload": "an image of up to 500 MB",
    "POST /api/v1/backups/import": "a backup of up to 50 MB",
    "POST /api/v1/data/imports": "a configuration of up to 50 MB",
    "POST /api/v1/data/imports/validate": "a configuration of up to 50 MB",
    "POST /api/v1/plugins/install": "a plugin of up to 50 MB",
    "POST /api/v1/plugins/{plugin_id}/upgrade": "a plugin of up to 50 MB",
    f"POST {PVE}/storage/{{storage}}/upload": "an ISO image of up to 4 GB",
    f"POST {PVE}/qemu/{{vmid}}/agent/file-write": "JSON with a file of up to 1 MB",
    "POST /api/v1/agents/release-operations/{operation_id}/upload": "an agent of up to 500 MB",
}


@pytest.fixture(scope="module")
async def api() -> FastAPI:
    """All of the API in the middleware it is served in, without the limit per minute."""
    from app.main import app

    loader, modules = ModuleLoader(), FastAPI()
    assert loader.discover_modules()
    await loader.load_all_modules()
    loader.register_routes(modules, prefix="/api/v1")
    whole = FastAPI()
    whole.router.routes[:] = [*app.router.routes, *modules.router.routes]
    setup_middleware(whole, enable_rate_limiting=False)
    return whole


async def _sent(app: Any, method: str, path: str, size: int, **headers: str) -> tuple[int, int]:
    """The answer, and how many bytes of an unannounced ``size`` were taken in for it."""
    taken, status = 0, 0

    async def receive() -> dict[str, Any]:
        nonlocal taken
        taken += CHUNK
        return {"type": "http.request", "body": b"0" * CHUNK, "more_body": taken < size}

    async def send(message: Any) -> None:
        nonlocal status
        status = message.get("status", status)

    named = {"host": "test", "content-type": "application/json", **headers}
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "root_path": "",
        "query_string": b"",
        "headers": [(k.replace("_", "-").encode(), v.encode()) for k, v in named.items()],
        "client": ("192.0.2.1", 1),
        "server": ("test", 80),
    }
    await app(scope, receive, send)
    return status, taken


@pytest.mark.real_setup_code
async def test_no_route_reads_more_than_64_kb_of_a_stranger(
    api: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With credentials that are made up, and go past what looks only whether there are some."""

    async def not_stored(_request: Any) -> bool:
        return False

    monkeypatch.setattr(known_caller, "_is_stored", not_stored)
    made_up = {"authorization": "Bearer made-up", "x_api_key": "fsd_made-up", "x_agent_key": "a"}
    asked, too_much = set(), {}
    for route in _metadata_routes(api.routes):
        for method in sorted((getattr(route, "methods", None) or set()) - {"HEAD", "OPTIONS"}):
            if method == "GET" and not getattr(route, "body_field", None):
                continue  # nothing reads a body there
            call = f"{method} {route.path}"
            path = re.sub(r"\{[^}]+\}", AN_ID, route.path)
            status, taken = await _sent(api, method, path, AFTER_SIGN_IN, **made_up)
            asked.add(call)
            most = 0 if call in ASKS_BEFORE_IT_READS else BEFORE_SIGN_IN + CHUNK
            if taken > most or status < 400:
                too_much[call] = (status, taken)
    assert too_much == {}
    assert len(asked) > 800
    assert ASKS_BEFORE_IT_READS.keys() <= asked


# --- WebSockets, on the server as the image starts it ---


@contextlib.asynccontextmanager
async def _serve(app: Any) -> AsyncIterator[tuple[int, uvicorn.Server]]:
    """The server that the image starts, on a port of its own."""
    listening = socket.create_server(("127.0.0.1", 0))
    config = uvicorn.Config(app, lifespan="off", log_config=None, **UvicornWorker.CONFIG_KWARGS)
    server = uvicorn.Server(config)
    server.capture_signals = contextlib.nullcontext  # type: ignore[method-assign]
    running = asyncio.create_task(server.serve(sockets=[listening]))
    async with asyncio.timeout(20):
        while not server.started:
            await asyncio.sleep(0.02)
    yield listening.getsockname()[1], server
    server.should_exit = True
    server.force_exit = True
    async with asyncio.timeout(20):
        await running


@pytest.fixture
async def served(api: FastAPI) -> AsyncIterator[Any]:
    """The API on that server, and what its WebSocket routes were handed."""
    handed: list[int] = []

    async def counted(scope: Any, receive: Any, send: Any) -> None:
        async def count() -> Any:
            message = await receive()
            if message["type"] == "websocket.receive":
                handed.append(len(message.get("text") or message.get("bytes") or ""))
            return message

        await api(scope, count, send)

    async with _serve(counted) as (port, server):

        def connect(path: str, **more: Any) -> Any:
            address = f"ws://127.0.0.1:{port}{path}"
            return websockets.connect(address, origin=settings.CORS_ORIGINS[0], **more)

        connect.handed, connect.server = handed, server  # type: ignore[attr-defined]
        yield connect


def _sockets(api: FastAPI) -> list[str]:
    return [r.path for r in _metadata_routes(api.routes) if isinstance(r, WebSocketRoute)]


async def test_no_websocket_takes_more_than_64_kb_of_a_stranger(api: FastAPI, served: Any) -> None:
    paths = {path: re.sub(r"\{[^}]+\}", AN_ID, path) for path in _sockets(api)}
    assert len(paths) >= 3
    let_in = set()
    for route, path in paths.items():
        for message in ("[" * (4 * CHUNK), "[],"):  # one that is too long, and many short ones
            served.handed.clear()
            sent = 0
            with contextlib.suppress(websockets.WebSocketException, OSError):
                async with asyncio.timeout(20), served(path) as stranger:
                    let_in.add(route)
                    (protocol,) = served.server.server_state.connections
                    while sent < 64 * CHUNK:
                        await stranger.send(message * max(1, 1000 // len(message)))
                        sent += 1000
            assert sum(served.handed) <= BEFORE_SIGN_IN, route
            if route in let_in:
                # What arrived with the last read is not looked at any more.
                assert protocol.unasked is not None and protocol.unasked <= BEFORE_SIGN_IN + 262144
    assert let_in == {"/api/v1/ws", "/api/v1/agents/ws/{agent_id}"}


async def test_only_a_few_strangers_wait_at_a_time(
    served: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each held a connection of the server for up to 20 seconds, and there was no limit for
    how many (E1945)."""
    monkeypatch.setattr(known_caller, "MOST_WAITING_OF_ONE", 5, raising=False)
    async with asyncio.timeout(60), contextlib.AsyncExitStack() as open_ones:

        async def enters(path: str) -> bool:
            try:
                await open_ones.enter_async_context(served(path))
            except websockets.InvalidStatus as refused:
                assert refused.response.status_code == 403
                return False
            return True

        for path in ("/api/v1/ws", f"/api/v1/agents/ws/{AN_ID}"):
            assert [await enters(path) for _ in range(7)] == [True] * 5 + [False] * 2, path
            # The one that comes next has a place as soon as one of them has gone.
            await open_ones.aclose()
            async with asyncio.timeout(5):
                while known_caller._waiting:
                    await asyncio.sleep(0.01)
        # The others that nobody has signed in on count for the whole process.
        monkeypatch.setattr(known_caller, "MOST_WAITING", 3)
        known_caller._waiting.update({"192.0.2.7": 1, "192.0.2.8": 1})
        try:
            assert [await enters("/api/v1/ws") for _ in range(2)] == [True, False]
        finally:
            known_caller._waiting.clear()


async def test_a_stranger_who_does_not_say_goodbye_is_cut_off() -> None:
    """The server waited ten seconds for it, with the connection open (E1945)."""

    async def route(scope: Any, receive: Any, send: Any) -> None:
        await receive()
        await send({"type": "websocket.accept"})
        await send({"type": "websocket.close", "code": 4001})

    async with _serve(route) as (port, server), asyncio.timeout(20):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(
            b"GET / HTTP/1.1\r\nhost: test\r\nconnection: Upgrade\r\nupgrade: websocket\r\n"
            b"sec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        )
        began = asyncio.get_running_loop().time()
        await reader.read()  # to its end
        assert asyncio.get_running_loop().time() - began < 5
        assert not server.server_state.connections
        writer.close()


async def test_a_websocket_unpacks_nothing(served: Any) -> None:
    """What is compressed is unpacked before anybody can look at its size (E1934)."""
    async with asyncio.timeout(20), served("/api/v1/ws", compression="deflate") as browser:
        assert "Sec-WebSocket-Extensions" not in browser.response.headers


async def test_a_websocket_takes_more_once_its_caller_is_known() -> None:
    """An agent's report of a large scan has megabytes, and its first one follows the
    sign-in at once."""
    taken: list[int] = []

    async def route(scope: Any, receive: Any, send: Any) -> None:
        await receive()
        await send({"type": "websocket.accept"})
        while (message := await receive())["type"] == "websocket.receive":
            if message["text"] == "the key":
                scope["extensions"][known_caller.SIGNED_IN]()
            else:
                taken.append(len(message["text"]))
            await send({"type": "websocket.send", "text": "taken"})

    async with _serve(route) as (port, _), asyncio.timeout(30):
        address = f"ws://127.0.0.1:{port}/"
        async with websockets.connect(address) as agent:
            for message in ("the key", "x" * 5_000_000, "x" * 5_000_000):
                await agent.send(message)
                assert await agent.recv() == "taken"
        with pytest.raises(websockets.ConnectionClosed):
            async with websockets.connect(address) as stranger:
                await stranger.send("x" * 5_000_000)
                await stranger.recv()
    assert taken == [5_000_000, 5_000_000]


# --- the headers, which come before everything ---


async def _length(scope: Any, receive: Any, send: Any) -> None:
    """Says how much came: of headers, and of a body."""
    body, more = 0, True
    while more:
        message = await receive()
        body, more = body + len(message.get("body", b"")), message.get("more_body", False)
    text = f"{sum(len(value) for _, value in scope['headers'])} {body}".encode()
    headers = [(b"content-length", str(len(text)).encode())]
    await send({"type": "http.response.start", "status": 200, "headers": headers})
    await send({"type": "http.response.body", "body": text})


async def _answer(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    head = await reader.readuntil(b"\r\n\r\n")
    length = re.search(rb"content-length: (\d+)", head)
    assert length
    return int(head.split()[1]), await reader.readexactly(int(length[1]))


async def test_the_headers_of_a_request_have_a_limit() -> None:
    """Ten cookies of a proxy fit, for each request of a connection anew, and a body beside
    them is not counted. A megabyte of them does not (E1936)."""
    fits, too_long = b"c" * 60_000, b"c" * 900_000
    async with _serve(_length) as (port, _), asyncio.timeout(30):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        for _again in range(3):
            writer.write(b"POST / HTTP/1.1\r\ncookie: %b\r\ncontent-length: 300000\r\n\r\n" % fits)
            writer.write(b"b" * 300_000)
            assert await _answer(reader) == (200, b"60006 300000")
        writer.write(b"GET / HTTP/1.1\r\ncookie: %b\r\n\r\n" % too_long)
        assert await _answer(reader) == (431, b"The headers have more than 64 KB")
        writer.close()
        for long in (b"GET /?" + too_long, b"GET / HTTP/1.1\r\n" + b"a: b\r\n" * 40_000):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(long)
            assert (await _answer(reader))[0] == 431
            writer.close()


async def test_a_header_without_an_end_is_not_collected() -> None:
    sent = 0
    async with _serve(_length) as (port, server), asyncio.timeout(30):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"GET / HTTP/1.1\r\ncookie: ")
        with contextlib.suppress(OSError):
            while sent < 64 * CHUNK and not reader.at_eof():
                writer.write(b"c" * 16_384)
                await writer.drain()
                sent += 16_384
                await asyncio.sleep(0.005)
        assert not server.server_state.connections
        writer.close()
    assert sent < 16 * CHUNK


async def test_a_line_after_the_body_without_an_end_is_not_collected() -> None:
    """A body in pieces may have headers after it, which count with the others (E1941).
    Those that end, and a body in small pieces, are fine."""
    pieces = b"POST / HTTP/1.1\r\ntransfer-encoding: chunked\r\n\r\n" + b"1\r\nb\r\n" * 40_000
    sent = 0
    async with _serve(_length) as (port, server), asyncio.timeout(30):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(pieces + b"0\r\nsum: 1\r\n\r\n")
        assert await _answer(reader) == (200, b"8 40000")
        writer.write(pieces + b"0\r\nx: ")
        with contextlib.suppress(OSError):
            while sent < 64 * CHUNK and not reader.at_eof():
                writer.write(b"x" * 16_384)
                await writer.drain()
                sent += 16_384
                await asyncio.sleep(0.005)
        assert not server.server_state.connections
        writer.close()
    assert sent < 16 * CHUNK


async def test_a_connection_queues_only_a_few_requests() -> None:
    """The next one of a browser or a web server comes after the answer (E1941)."""
    asked, go = 0, asyncio.Event()

    async def slow(scope: Any, receive: Any, send: Any) -> None:
        nonlocal asked
        asked += 1
        await go.wait()
        await _length(scope, receive, send)

    one = b"GET / HTTP/1.1\r\nhost: h\r\n\r\n"
    async with _serve(slow) as (port, server), asyncio.timeout(30):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(one * 5000)
        with contextlib.suppress(ConnectionResetError):
            assert b"400" in await reader.read(100)
        assert asked == 1
        writer.close()
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(one * server_protocols.MOST_WAITING)
        go.set()
        for _each in range(server_protocols.MOST_WAITING):
            assert await _answer(reader) == (200, b"1 0")
        writer.close()


def test_every_websocket_route_says_when_it_knows_its_caller(api: FastAPI) -> None:
    """One that does not would lose its connection after 64 KB, hours later perhaps."""
    for route in _metadata_routes(api.routes):
        if isinstance(route, WebSocketRoute):
            assert "signed_in(websocket)" in inspect.getsource(route.endpoint), route.path


# --- one message ---


class _Socket:
    def __init__(self, **message: Any) -> None:
        self.message = message

    async def receive_text(self) -> str:
        return self.message["text"]


@pytest.mark.parametrize(
    "message",
    [
        {"text": "[" * 100},
        {"text": "[]"},
        {"text": "7"},
        {"text": "[" * 60_000 + "]" * 60_000},
        {"text": '{"a": "' + "x" * 100 + '"}'},
        {"bytes": b"{}"},
    ],
)
async def test_what_is_not_a_short_json_object_is_refused(message: dict[str, Any]) -> None:
    """A stranger's list, number or binary message ended the route with an error in the log."""
    most = 100 if "xxx" in str(message) else 200_000
    with pytest.raises(json.JSONDecodeError):
        await known_caller.read_message(_Socket(**message), most)  # type: ignore[arg-type]


async def test_a_message_is_read() -> None:
    socket_of_ours: Any = _Socket(text='{"type": "ping"}')
    assert await known_caller.read_message(socket_of_ours, 100) == {"type": "ping"}


# --- who is known ---


@pytest.fixture
def echo() -> FastAPI:
    app = FastAPI()
    app.add_middleware(BodySizeLimitMiddleware)

    @app.post("/{path:path}")
    async def take(request: Request) -> int:
        return len(await request.body())

    return app


BIG = 10 * CHUNK


def _token(**claims: Any) -> str:
    return create_access_token(str(uuid4()), extra_claims=claims or None)


@pytest.mark.parametrize(
    ("headers", "status"),
    [
        (lambda: {"authorization": f"Bearer {_token()}"}, 200),
        (lambda: {"cookie": f"{ACCESS_COOKIE}={_token()}"}, 200),
        # A picture's token, which a page has in an address, and one of another kind.
        (lambda: {"authorization": f"Bearer {_token(scope='stream')}"}, 401),
        (lambda: {"authorization": f"Bearer {_token(type='refresh')}"}, 401),
        (lambda: {"authorization": f"Bearer {_token()}x"}, 401),
        (lambda: {"authorization": f"Basic {_token()}"}, 401),
        (dict, 401),
    ],
)
async def test_a_session_may_send_more(echo: FastAPI, headers: Any, status: int) -> None:
    assert (await _sent(echo, "POST", "/x", BIG, **headers()))[0] == status
    # The same, when it says how much it is: nothing of it is read then.
    answer, taken = await _sent(echo, "POST", "/x", BIG, content_length=str(BIG), **headers())
    assert (answer, taken) == (status, BIG if status == 200 else 0)


async def test_64_kb_need_no_credential(echo: FastAPI) -> None:
    assert await _sent(echo, "POST", "/x", BEFORE_SIGN_IN) == (200, BEFORE_SIGN_IN)


async def test_a_body_that_does_not_come_ends_its_request(
    echo: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It waited for the rest without an end (E1939). Also when a byte comes now and then."""
    monkeypatch.setattr(middleware, "FIRST_PART_WITHIN_SECONDS", 0.4)
    setup_middleware(echo, enable_rate_limiting=False)
    ask = b"POST /api/v1/auth/login HTTP/1.1\r\nhost: h\r\ncontent-length: 65536\r\n\r\n"
    async with _serve(echo) as (port, server), asyncio.timeout(30):
        for every in (60.0, 0.05):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(ask + b"0" * 60_000)
            answer = asyncio.create_task(_answer(reader))
            while not (await asyncio.wait({answer}, timeout=every))[0]:
                writer.write(b"0")
            status, said = answer.result()
            assert (status, b"did not arrive in time" in said) == (408, True)
            assert await reader.read() == b""  # and the connection with it
            writer.close()
        assert not server.server_state.connections


async def test_only_the_wait_for_the_first_part_counts(monkeypatch: pytest.MonkeyPatch) -> None:
    """Not the time a route takes before it reads, nor a large upload of a known caller, nor
    what a stream waits for once the body is there."""
    monkeypatch.setattr(middleware, "FIRST_PART_WITHIN_SECONDS", 0.2)
    app = FastAPI()
    app.add_middleware(BodySizeLimitMiddleware)

    @app.post("/{path:path}")
    async def take(request: Request) -> int:
        await asyncio.sleep(0.3)
        size = len(await request.body())
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(0.3):
                await request.receive()
        return size

    signed = b"authorization: Bearer " + _token().encode()
    async with _serve(app) as (port, _), asyncio.timeout(30):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"POST /x HTTP/1.1\r\ncontent-length: 5\r\n\r\nhello")
        assert await _answer(reader) == (200, b"5")
        writer.write(b"POST /x HTTP/1.1\r\ncontent-length: 300000\r\n%b\r\n\r\n" % signed)
        writer.write(b"0" * 200_000)
        await asyncio.sleep(1)
        writer.write(b"0" * 100_000)
        assert await _answer(reader) == (200, b"300000")
        writer.close()


async def test_a_known_caller_has_the_general_limit(echo: FastAPI) -> None:
    signed = {"authorization": f"Bearer {_token()}"}
    status, taken = await _sent(echo, "POST", "/x", 64 * CHUNK, **signed)
    assert (status, taken) == (413, AFTER_SIGN_IN + CHUNK)


async def test_without_the_database_nobody_is_known(
    echo: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def away(_request: Any) -> bool:
        raise OSError("the database is away")

    monkeypatch.setattr(known_caller, "_is_stored", away)
    assert (await _sent(echo, "POST", "/x", BIG, x_api_key="fsd_12345678"))[0] == 401


def test_the_middleware_and_the_server_are_the_ones_tested() -> None:
    assert middleware.BEFORE_SIGN_IN == BEFORE_SIGN_IN == CHUNK
    assert UvicornWorker.CONFIG_KWARGS["http"] == "app.core.server_protocols:HttpProtocol"
    assert UvicornWorker.CONFIG_KWARGS["ws"] == "app.core.server_protocols:WebSocketProtocol"
    assert UvicornWorker.CONFIG_KWARGS["ws_per_message_deflate"] is False


@pytest.fixture
async def stored(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    """An API key, an agent, and an organization with a secret for a plugin's signed calls."""
    use_session(db_session, monkeypatch)

    @contextlib.asynccontextmanager
    async def session() -> AsyncIterator[Any]:
        yield db_session

    monkeypatch.setattr("app.db.async_session_factory", session)
    org = await organization(db_session)
    user = await account(db_session, org, "org_admin")
    raw, prefix, key_hash = generate_api_key()
    key = APIKey(
        id=uuid4(), user_id=user.id, name="script", key_prefix=prefix, key_hash=key_hash, scopes=[]
    )
    site = Site(id=uuid4(), organization_id=org.id, name="Lab", slug=uuid4().hex)
    db_session.add_all([key, site])
    await db_session.flush()
    agent = RemoteAgent(
        agent_key=hashlib.sha256(b"the key of an agent").hexdigest(),
        name="edge",
        organization_id=org.id,
        site_id=site.id,
        is_approved=True,
        is_enabled=True,
    )
    db_session.add(agent)
    await rotate_public_webhook_secret(db_session, "acme", org.id)
    await db_session.flush()
    hook = SimpleNamespace(path="/hook", methods=["POST"])
    manifest = SimpleNamespace(api_prefix="/acme", public_routes=[hook])
    plugin = SimpleNamespace(manifest=manifest, _plugin_manifest_data=manifest)
    monkeypatch.setattr(plugin_loader, "_loaded", {"acme": plugin})
    return SimpleNamespace(db=db_session, org=org, key=key, raw=raw, agent=agent)


async def _takes(app: FastAPI, path: str = "/x", **headers: str) -> bool:
    status, _ = await _sent(app, "POST", path, BIG, **headers)
    assert status in (200, 401)
    return status == 200


async def test_an_api_key_may_send_more_while_it_is_good(echo: FastAPI, stored: Any) -> None:
    assert await _takes(echo, x_api_key=stored.raw)
    # The first letters are not a secret: a list of the keys shows them.
    assert not await _takes(echo, x_api_key=stored.raw[:12] + "0" * 56)
    stored.key.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    await stored.db.flush()
    assert not await _takes(echo, x_api_key=stored.raw)
    stored.key.expires_at, stored.key.is_active = None, False
    await stored.db.flush()
    assert not await _takes(echo, x_api_key=stored.raw)


@pytest.mark.parametrize("without", ["is_approved", "is_enabled"])
async def test_an_agent_may_send_more_while_it_has_access(
    echo: FastAPI, stored: Any, without: str
) -> None:
    assert await _takes(echo, x_agent_key="the key of an agent")
    assert not await _takes(echo, x_agent_key="the key of another")
    setattr(stored.agent, without, False)
    await stored.db.flush()
    assert not await _takes(echo, x_agent_key="the key of an agent")


async def test_a_signed_call_of_a_plugin_may_be_large(echo: FastAPI, stored: Any) -> None:
    """What it signs is its body, so it is read first: on that route, for an organization
    that has a secret for this plugin."""
    ours = {"x_freesdn_plugin_org": str(stored.org.id)}
    assert await _takes(echo, "/api/v1/acme/hook", **ours)
    assert not await _takes(echo, "/api/v1/acme/other", **ours)
    assert not await _takes(echo, "/api/v1/sites", **ours)
    assert not await _takes(echo, "/api/v1/acme/hook", x_freesdn_plugin_org=str(uuid4()))
    assert not await _takes(echo, "/api/v1/acme/hook", x_freesdn_plugin_org="nobody")
    assert not await _takes(echo, "/api/v1/acme/hook")


async def test_a_signed_call_of_a_plugin_needs_only_its_signature(stored: Any) -> None:
    """The docs name four headers. It was refused as a possible forgery, unless it also had
    a header that has nothing to do with it (E1940)."""
    app = FastAPI()
    setup_middleware(app, enable_rate_limiting=False)

    @app.api_route("/{path:path}", methods=["POST", "PUT"])
    async def take(request: Request) -> int:
        return len(await request.body())

    async def status(method: str, path: str, **headers: str) -> int:
        return (await _sent(app, method, path, 100, **headers))[0]

    assert await status("POST", "/api/v1/acme/hook") == 200
    assert await status("POST", "/api/v1/acme/hook/") == 200
    # Everything else is checked as before, and so is a browser with a session.
    assert await status("PUT", "/api/v1/acme/hook") == 403
    assert await status("POST", "/api/v1/acme/other") == 403
    assert await status("POST", "/api/v1/acme/hook", cookie=f"{ACCESS_COOKIE}={_token()}") == 403
