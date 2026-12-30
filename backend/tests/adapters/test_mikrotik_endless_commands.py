# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1712: a traceroute on a MikroTik ends by itself, and what a command that ran into its
time limit leaves on the router does not fail the next request.

RouterOS runs ``/tool/traceroute`` until somebody stops it when it is given only an address,
so every one timed out. The router then dropped the session the command had run in, and
answered the next request of the same login with 400 "Session closed", whichever connection
it came on: the page after a traceroute said "Failed to connect to MikroTik". The router here
does the same.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.mikrotik.client import (
    MikroTikAPIError,
    MikroTikClient,
    MikroTikUnsettledWriteError,
)

HOP = {"address": "192.0.2.254", "loss": "0", "sent": "1", "last": "0.4", "status": ""}


class Router:
    """RouterOS as far as this goes: ``closed`` requests to come find the session closed."""

    def __init__(self) -> None:
        self.closed = 0
        self.asked: list[tuple[str, str, Any]] = []
        self.traced: list[dict[str, str]] = [HOP]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        path = request.url.path.removeprefix("/rest")
        self.asked.append((request.method, path, body))
        if self.closed:
            self.closed -= 1
            answer = {"error": 400, "message": "Bad Request", "detail": "Session closed"}
            return httpx.Response(400, json=answer)
        if path == "/tool/traceroute":
            if not {"count", "duration"} & set(body):
                self.closed = 1
                raise httpx.ReadTimeout("the command goes on", request=request)
            return httpx.Response(200, json=self.traced)
        if path == "/system/resource":
            return httpx.Response(200, json={"version": "7.25.3"})
        return httpx.Response(200, json=[])


@pytest.fixture
def router(monkeypatch: pytest.MonkeyPatch) -> Router:
    monkeypatch.setattr("app.adapters.mikrotik.client._is_adapter_read_only", lambda: False)
    monkeypatch.setattr("app.adapters.mikrotik.client.asyncio.sleep", AsyncMock())
    return Router()


def _on(router: Callable[..., Any], client: MikroTikClient) -> MikroTikClient:
    client._client = httpx.AsyncClient(
        base_url="http://192.0.2.1", transport=httpx.MockTransport(router)
    )
    return client


def _adapter(router: Router, **settings: Any) -> MikroTikAdapter:
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p", port=80, **settings)
    _on(router, adapter._api)
    return adapter


async def test_a_traceroute_ends_and_the_next_request_is_answered(router: Router) -> None:
    first = await _adapter(router).run_traceroute("198.51.100.7")

    assert first.success, first.error
    assert first.data == {"results": [HOP], "target": "198.51.100.7"}
    assert await _adapter(router).connect() is True


async def test_only_the_last_print_of_the_table_is_the_result(router: Router) -> None:
    """The router prints it again every second (lab CHR 7.25.3: 20 times for a target that
    does not answer)."""
    silent = {"address": "", "loss": "100", "sent": "1", "last": "timeout", "status": ""}
    router.traced = [
        {".section": "0", **HOP},
        {".section": "1", **HOP},
        {".section": "1", **silent},
        {".section": "2", **HOP},
        {".section": "2", **silent},
        {".section": "2", **silent},
    ]
    traced = await _adapter(router).run_traceroute("198.51.100.7")
    assert traced.data["results"] == [HOP, silent, silent]


@pytest.mark.parametrize(("timeout", "longest"), [(30, 25), (10, 5), (120, 100), (3, 3)])
async def test_the_router_stops_before_freesdn_stops_waiting(
    router: Router, timeout: int, longest: int
) -> None:
    await _adapter(router, timeout=timeout).run_traceroute("198.51.100.7")

    ((_method, _path, body),) = router.asked
    assert body["address"] == "198.51.100.7"
    assert body["count"] == "1"
    assert 1 <= int(body["duration"].removesuffix("s")) <= longest


async def test_a_bandwidth_test_ends_by_itself_too(router: Router) -> None:
    """RouterOS runs one without a duration for ever as well; one that is given is kept."""
    client = _on(router, MikroTikClient("192.0.2.1", "u", "p", port=80))
    await client.run_bandwidth_test({"address": "198.51.100.7"}, force=True)
    await client.run_bandwidth_test({"address": "198.51.100.7", "duration": "3s"}, force=True)

    assert [body["duration"] for _method, _path, body in router.asked] == ["10s", "3s"]


async def test_a_read_after_a_dropped_session_is_asked_again(router: Router) -> None:
    router.closed = 2
    assert await _adapter(router).connect() is True
    assert [path for _m, path, _b in router.asked] == ["/system/resource"] * 3


async def test_a_session_that_stays_closed_is_still_an_error(router: Router) -> None:
    router.closed = 99
    with pytest.raises(MikroTikAPIError, match="Session closed"):
        await _on(router, MikroTikClient("192.0.2.1", "u", "p", port=80)).get("/ip/route")
    assert len(router.asked) == 3


async def test_a_write_is_not_sent_twice_and_may_have_been_made(router: Router) -> None:
    """RouterOS ends a command that takes too long the same way: a certificate it was still
    signing was recorded as refused."""
    router.closed = 1
    client = _on(router, MikroTikClient("192.0.2.1", "u", "p", port=80))
    with pytest.raises(MikroTikUnsettledWriteError, match="may have been made"):
        await client.post("/certificate/sign", {".id": "*1"}, force=True)
    assert len(router.asked) == 1


async def test_another_refusal_is_not_asked_again(router: Router) -> None:
    asked: list[str] = []

    def refuse(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.path)
        answer = {"error": 400, "message": "Bad Request", "detail": "no such command prefix"}
        return httpx.Response(400, json=answer)

    with pytest.raises(MikroTikAPIError):
        await _on(refuse, MikroTikClient("192.0.2.1", "u", "p", port=80)).get("/ip/route")
    assert len(asked) == 1
