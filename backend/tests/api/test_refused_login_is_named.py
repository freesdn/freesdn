# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A refused login is told as one, by the setup wizard and the controller pages (E1787).

The wizard named the server's log for every failure, a mistyped password too. Proxmox
told a refused login as a host that does not answer, and MikroTik and pfSense an account
without rights. The adapters talk to a stand-in here that refuses everything: a socket
of this machine behind the address of a device.
"""

from __future__ import annotations

import asyncio
import contextlib
from asyncio import selector_events
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest

from app.adapters.exceptions import AdapterError, AdapterTimeoutError
from app.adapters.onvif.adapter import _says_login_refused
from app.adapters.proxmox.adapter import ProxmoxAdapter
from app.adapters.registry import adapter_registry
from app.core.controller_diagnostics import public_controller_error
from app.services.connection_error_hint import connection_error_hint
from app.setup import service as setup_service
from app.setup.schemas import ControllerAddRequest

DEVICE = "10.11.12.13"
LOGIN = "Authentication failed. Verify your username and password"
NO_ANSWER = "Cannot reach the controller."


@pytest.fixture
async def device(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Callable[[int], Awaitable[int]]]:
    """``await device(401)``: the port of a device that answers everything with 401;
    ``await device(0)``: a port where nothing listens."""
    connect = selector_events.BaseSelectorEventLoop.sock_connect
    servers: list[asyncio.Server] = []

    async def here(loop: Any, sock: Any, address: Any) -> None:
        await connect(
            loop, sock, ("127.0.0.1", *address[1:]) if address[0] == DEVICE else address
        )

    monkeypatch.setattr(selector_events.BaseSelectorEventLoop, "sock_connect", here)

    async def answering(code: int) -> int:
        async def answer(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            with contextlib.suppress(asyncio.IncompleteReadError):
                await reader.readuntil(b"\r\n\r\n")
            head = f"HTTP/1.1 {code} No\r\nContent-Type: application/json\r\nContent-Length: 2"
            writer.write(f"{head}\r\nConnection: close\r\n\r\n{{}}".encode())
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(answer, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        if code:
            servers.append(server)
        else:
            server.close()
            await server.wait_closed()
        return port

    yield answering
    for server in servers:
        server.close()


async def _hint(adapter: Any) -> str:
    """What the pages say of a connection that failed while connecting or in its test."""
    async with asyncio.timeout(20):
        try:
            async with adapter:
                result = await adapter.test_connection()
            assert not result.success
            said = result.error
        except AdapterError as failed:
            said = connection_error_hint(failed)
    assert public_controller_error(said) == said  # one of the fixed sentences
    return said


@pytest.mark.parametrize(
    ("vendor", "code", "words"),
    [
        *((vendor, 401, LOGIN) for vendor in ("hikvision", "mikrotik", "openwrt", "pfsense")),
        ("unifi", 401, LOGIN),
        # The login is right, the account may not read.
        *((vendor, 403, LOGIN) for vendor in ("mikrotik", "pfsense")),
        *(
            (vendor, 0, NO_ANSWER)
            for vendor in ("hikvision", "mikrotik", "openwrt", "pfsense", "truenas", "unifi")
        ),
    ],
)
async def test_each_vendor(device: Any, vendor: str, code: int, words: str) -> None:
    adapter = adapter_registry.create_adapter(
        adapter_id=vendor,
        host=DEVICE,
        username="admin",
        password="mistyped",
        port=await device(code),
        use_ssl=False,
        verify_ssl=False,
    )
    assert (await _hint(adapter)).startswith(words)


@pytest.mark.parametrize(
    ("host", "code", "words"),
    [
        ("10.11.12.41", 401, "Proxmox authentication failed."),
        ("10.11.12.43", 403, "Proxmox access denied."),
        ("10.11.12.44", None, NO_ANSWER),
    ],
)
@pytest.mark.parametrize("login", ["password", "token"])
async def test_proxmox(login: str, host: str, code: int | None, words: str) -> None:
    """Of a password its refusal is the cause of the cause, and the error in between has
    no code. A token is sent with the first read only: connecting asks nothing."""

    def answer(request: httpx.Request) -> httpx.Response:
        if code is None:
            raise httpx.ConnectError("no route", request=request)
        return httpx.Response(code, json={"data": None})

    adapter = ProxmoxAdapter(
        host=host if login == "password" else host.replace(".4", ".5"),
        transport=httpx.MockTransport(answer),
        **(
            {"username": "root", "password": "mistyped"}
            if login == "password"
            else {"token_id": "root@pam!freesdn", "token_secret": "mistyped"}
        ),
    )
    assert (await _hint(adapter)).startswith(words)


def test_a_device_that_does_not_answer_in_time() -> None:
    said = connection_error_hint(AdapterTimeoutError("auth.login", adapter_id="truenas"))
    assert said == "Connection timed out. The controller may be overloaded or unreachable."


@pytest.mark.parametrize(
    ("said", "refused"),
    [
        ("Unknown error: HTTPPool(host='room-401', port=40193): connection refused", False),
        ("Unknown error: HTTPPool(host='room-401', port=401): connection refused", False),
        ("Unknown error: server returned response (401) with invalid XML", True),
        ("Sender not Authorized", True),
    ],
)
def test_a_camera_is_not_judged_by_its_name_or_port(said: str, refused: bool) -> None:
    assert _says_login_refused(RuntimeError(said), "room-401") is refused


async def test_the_setup_wizard_says_the_same(device: Any, monkeypatch: Any) -> None:
    """An address with http:// is a plain connection; without one the wizard uses TLS."""
    monkeypatch.setattr(setup_service, "look_up", AsyncMock(return_value=[DEVICE]))
    asked = ControllerAddRequest(
        site_id=uuid4(),
        name="Router",
        adapter_id="mikrotik",
        host=f"http://{DEVICE}",
        port=await device(401),
        username="admin",
        password="mistyped",
    )
    result = await setup_service.SetupService(MagicMock()).test_controller_connection(asked)
    assert result.success is False
    assert result.error is not None and result.error.startswith(LOGIN)
