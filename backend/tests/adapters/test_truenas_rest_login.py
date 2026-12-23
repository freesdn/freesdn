# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E625: the TrueNAS REST client signs in with a stored API key.

FreeSDN keeps the key in the password field. The REST client, for a box of 24.10 or
older, sent what it found there as a password only, unless its caller had said that it was
a key; the callers for a saved controller all said so, and a login password had no way in.
The client tells now, for all of them: a secret of the form of a key goes out as one, and as
a password when the box answers 401; any other goes out as a password only, for 24.04 and
24.10 write a refused key into their audit log as it is. TrueNAS answers 401 to a wrong key
and to a wrong password, 403 to a login that may not. The box here is a real TLS server on
this machine.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any

import pytest

from app.adapters.exceptions import AdapterAuthenticationError, AdapterConnectionError
from app.adapters.truenas.client import TrueNASClient
from app.services.adapter_factory import build_adapter_for_controller
from tests.adapters.test_appliance_tls import certificates  # noqa: F401 - a fixture
from tests.harness_wait import HARNESS_WAIT_SECONDS

KEY = "1-synthetic0key0for0tests"
PASSWORD = "synthetic-password"
#: A login password of the form of a key.
LIKE_A_KEY = "2024-synthetic"


def _basic(password: str) -> str:
    return "Basic " + base64.b64encode(f"admin:{password}".encode()).decode()


class Box:
    """Answers what it lets in with 200, a login in ``may_not`` with 403, others with 401."""

    def __init__(self, port: int) -> None:
        self.port = port
        self.lets_in: set[str] = set()
        self.may_not: set[str] = set()
        #: Each request's Authorization headers, in order.
        self.asked: list[list[str]] = []

    def client(self, **login: Any) -> TrueNASClient:
        return TrueNASClient("localhost", "admin", port=self.port, **login)


@pytest.fixture
async def box(
    certificates: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[Box]:
    ca, context_factory = certificates
    monkeypatch.setenv("FREESDN_DEVICE_CA_BUNDLE", str(ca))
    async with _served(context_factory()) as served:
        yield served


@asynccontextmanager
async def _served(context: Any) -> AsyncIterator[Box]:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HARNESS_WAIT_SECONDS)
            sent = [
                line.partition(":")[2].strip()
                for line in head.decode("latin-1").split("\r\n")
                if line.lower().startswith("authorization:")
            ]
            found.asked.append(sent)
            status = "401 Unauthorized"
            if set(sent) & found.lets_in:
                status = "200 OK"
            elif set(sent) & found.may_not:
                status = "403 Forbidden"
            body = b"[]"
            writer.write(
                f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\nConnection: close\r\n"
                f"Content-Length: {len(body)}\r\n\r\n".encode()
                + body
            )
            await writer.drain()
        finally:
            writer.close()
            with contextlib.suppress(ConnectionError):
                await writer.wait_closed()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=context)
    found = Box(server.sockets[0].getsockname()[1])
    try:
        yield found
    finally:
        server.close()
        await server.wait_closed()


async def _connected(client: TrueNASClient, then: Callable[[], Awaitable[Any]]) -> None:
    await client.connect()
    try:
        await then()
    finally:
        await client.disconnect()


async def test_a_stored_key_is_sent_as_a_key(box: Box) -> None:
    """E625: it went out as the password of ``admin``, and the box refused it."""
    box.lets_in = {f"Bearer {KEY}"}
    client = box.client(password=KEY)
    await _connected(client, client.list_pools)
    assert box.asked == [[f"Bearer {KEY}"]] * 2


async def test_a_stored_password_is_sent_as_a_password_after_the_401(box: Box) -> None:
    """The reads after it go with the login the box took, not through both again."""
    box.lets_in = {_basic(LIKE_A_KEY)}
    client = box.client(password=LIKE_A_KEY)
    await _connected(client, client.list_pools)
    assert box.asked == [[f"Bearer {LIKE_A_KEY}"], [_basic(LIKE_A_KEY)], [_basic(LIKE_A_KEY)]]


async def test_a_secret_that_is_neither_is_tried_once_each(box: Box) -> None:
    client = box.client(password=LIKE_A_KEY)
    with pytest.raises(AdapterAuthenticationError) as refused:
        await client.connect()
    assert box.asked == [[f"Bearer {LIKE_A_KEY}"], [_basic(LIKE_A_KEY)]]
    assert LIKE_A_KEY not in str(refused.value)


@pytest.mark.parametrize("secret", [KEY, PASSWORD])
async def test_a_saved_controller_signs_in_with_either(box: Box, secret: str) -> None:
    """E625: the path of the sync and the polls. It said that every secret is a key, so a
    login password got a 401 and no second try, and was written to the box's audit log."""
    login = f"Bearer {KEY}" if secret == KEY else _basic(secret)
    box.lets_in = {login}
    controller = SimpleNamespace(
        controller_type="truenas",
        host="localhost",
        port=box.port,
        username="admin",
        password=secret,
        use_ssl=True,
        verify_ssl=True,
    )
    adapter = build_adapter_for_controller(controller)
    await adapter.connect()
    await adapter.disconnect()
    # Its first try is the WebSocket of 25.04, which this box has not: no login in that.
    assert box.asked == [[], [login]]


async def test_a_login_refused_later_is_not_tried_another_way(box: Box) -> None:
    """The key was withdrawn while FreeSDN was signed in."""
    box.lets_in = {f"Bearer {KEY}"}
    client = box.client(password=KEY)

    async def withdrawn() -> None:
        box.lets_in = set()
        with pytest.raises(AdapterAuthenticationError):
            await client.list_pools()

    await _connected(client, withdrawn)
    assert box.asked == [[f"Bearer {KEY}"]] * 2


async def test_a_key_that_may_not_is_not_tried_as_a_password(box: Box) -> None:
    box.may_not = {f"Bearer {KEY}"}
    with pytest.raises(AdapterAuthenticationError):
        await box.client(password=KEY).connect()
    assert box.asked == [[f"Bearer {KEY}"]]


async def test_an_explicit_key_is_the_only_login(box: Box) -> None:
    box.lets_in = {_basic(PASSWORD)}
    with pytest.raises(AdapterAuthenticationError):
        await box.client(password=PASSWORD, api_key=KEY).connect()
    assert box.asked == [[f"Bearer {KEY}"]]


@pytest.mark.parametrize(
    "password",
    ["", "pass word", "pässwort", PASSWORD, "12", "12-", "-12", "a1-b", "1-pass word", "1-ä"],
)
async def test_what_can_be_no_key_is_sent_as_a_password_only(box: Box, password: str) -> None:
    """E625: 24.04 and 24.10 write a refused key into the audit log in clear, and a login
    password was tried as one first. No header takes an umlaut either: the login stopped
    with an error of the HTTP library."""
    box.lets_in = {_basic(password)}
    client = box.client(password=password)
    await _connected(client, client.list_pools)
    assert box.asked == [[_basic(password)]] * 2


async def test_a_box_that_is_down_is_not_asked_a_second_way(box: Box) -> None:
    client = box.client(password=PASSWORD)
    client.base_url = "https://localhost:1"
    with pytest.raises(AdapterConnectionError):
        await client.connect()
    assert box.asked == []
