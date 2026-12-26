# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""FreeSDN ends its session on an OpenWrt router when it disconnects.

It never did: each poll left one behind, which ends by itself five minutes later. rpcd checks
the logout like any other call, so it is sent only where the login's ACL has it.
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

import httpx
import pytest

from app.adapters.openwrt import client as module
from app.adapters.openwrt.client import OpenWRTClient

SESSION = "0123456789abcdef" * 2
#: The session part of what a ``root`` login of LuCI's own groups answers.
LUCI = {"ubus": {"session": ["access", "login"], "uci": ["get"]}}
ALLOWED = {"ubus": {"session": ["destroy"], "uci": ["get"]}}


class _Router:
    def __init__(self, acls: Any) -> None:
        self.acls, self.calls, self.logout = acls, [], httpx.Response(200, json={"result": [0]})
        self.clients: list[httpx.AsyncClient] = []

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        session, path, method, params = body["params"]
        self.calls.append((session, f"{path}.{method}", params))
        if method == "login":
            login = {"ubus_rpc_session": SESSION, "expires": 300, "acls": self.acls}
            return httpx.Response(200, json={"id": body["id"], "result": [0, login]})
        if method != "destroy":
            return httpx.Response(200, json={"id": body["id"], "result": [0, {"model": "x"}]})
        if self.logout is None:
            await asyncio.sleep(5)
        if isinstance(self.logout, Exception):
            raise self.logout
        return self.logout or httpx.Response(200)

    def logouts(self) -> list[Any]:
        return [call for call in self.calls if call[1] == "session.destroy"]


def _connect_to(router: _Router, monkeypatch: pytest.MonkeyPatch) -> OpenWRTClient:
    def build(**kwargs: Any) -> httpx.AsyncClient:
        client = httpx.AsyncClient(**{**kwargs, "transport": httpx.MockTransport(router)})
        router.clients.append(client)
        return client

    monkeypatch.setattr(module, "build_async_client", build)
    return OpenWRTClient("192.0.2.55", "freesdn", "synthetic")


@pytest.mark.parametrize(
    "acls",
    [ALLOWED, {"ubus": {"*": ["*"]}}, {"ubus": {"sess*": ["access", "dest*"]}}],
    ids=["listed", "everything", "pattern"],
)
async def test_the_session_ends_with_the_connection(
    monkeypatch: pytest.MonkeyPatch, acls: Any
) -> None:
    router = _Router(acls)
    client = _connect_to(router, monkeypatch)
    async with client:
        await client.call("system", "board")

    assert router.logouts() == [(SESSION, "session.destroy", {})]
    assert router.calls[-1] == router.logouts()[0]
    assert all(one.is_closed for one in router.clients)
    await client.disconnect()
    assert len(router.logouts()) == 1


@pytest.mark.parametrize("acls", [LUCI, None, {"ubus": []}, {"ubus": {"session": "destroy"}}])
async def test_a_login_that_may_not_log_out_does_not_try(
    monkeypatch: pytest.MonkeyPatch, acls: Any
) -> None:
    """rpcd would refuse it, on each poll."""
    router = _Router(acls)
    async with _connect_to(router, monkeypatch) as client:
        await client.call("system", "board")

    assert [call for _, call, _ in router.calls] == ["session.login", "system.board"]
    assert all(one.is_closed for one in router.clients)


@pytest.mark.parametrize(
    "logout",
    [
        httpx.Response(200, json={"result": [6]}),
        httpx.Response(500),
        httpx.ConnectError("gone"),
        None,
    ],
    ids=["refused", "server error", "no connection", "no answer"],
)
async def test_a_logout_that_fails_changes_nothing(
    monkeypatch: pytest.MonkeyPatch, logout: Any
) -> None:
    router = _Router(ALLOWED)
    router.logout = logout
    client = _connect_to(router, monkeypatch)
    monkeypatch.setattr(client, "LOG_OUT_TIMEOUT", 0.1, raising=False)
    started = time.monotonic()
    # More often than the circuit breaker lets calls fail.
    for _ in range(7):
        async with client:
            assert await client.call("system", "board") == {"model": "x"}

    assert time.monotonic() - started < 4
    assert len(router.logouts()) == 7
    assert all(one.is_closed for one in router.clients)


@pytest.mark.parametrize(
    ("port", "verify", "address"),
    [
        (443, False, "https://192.0.2.55:443"),
        (8443, False, "https://192.0.2.55:8443"),
        (80, False, "http://192.0.2.55:80"),
        (8080, False, "http://192.0.2.55:8080"),
        (8080, True, "https://192.0.2.55:8080"),
    ],
)
def test_the_login_does_not_go_in_clear_to_a_tls_port(
    port: int, verify: bool, address: str
) -> None:
    """E1246: 8443 was asked over plain HTTP, with the login in it."""
    client = OpenWRTClient("192.0.2.55", "freesdn", "synthetic", port=port, verify_ssl=verify)
    assert client.base_url == address
