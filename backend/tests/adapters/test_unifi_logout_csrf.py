# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Logout ends the UniFi OS session: the console answers a logout POST without the
session's CSRF token with 403 and keeps the session live (lab Network 11.1.61,
2026-12-15), so every disconnect left a session toward the console's login limit."""

from __future__ import annotations

import httpx

from app.adapters.unifi.client import UniFiClient


async def _client(
    *, is_unifi_os: bool, csrf: str | None
) -> tuple[UniFiClient, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if is_unifi_os and request.headers.get("x-csrf-token") != "csrf-test-token":
            return httpx.Response(403)
        return httpx.Response(200, json={})

    client = UniFiClient(
        host="192.0.2.1",
        username="admin",
        password="x",
        port=443,
        site="default",
        verify_ssl=False,
        is_unifi_os=is_unifi_os,
    )
    await client._client.aclose()
    client._client = httpx.AsyncClient(
        base_url=client.base_url, transport=httpx.MockTransport(answer)
    )
    client._authenticated = True
    client._csrf_token = csrf
    return client, seen


async def test_logout_sends_the_csrf_token_on_unifi_os() -> None:
    client, seen = await _client(is_unifi_os=True, csrf="csrf-test-token")
    await client.aclose()
    [request] = seen
    assert request.method == "POST"
    assert request.url.path == "/api/auth/logout"
    assert request.headers["x-csrf-token"] == "csrf-test-token"
    assert client._authenticated is False and client._csrf_token is None


async def test_a_classic_controller_logs_out_without_one() -> None:
    client, seen = await _client(is_unifi_os=False, csrf=None)
    await client.aclose()
    [request] = seen
    assert request.url.path == "/api/logout"
    assert "x-csrf-token" not in request.headers
