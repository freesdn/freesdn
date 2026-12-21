# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OPNsense's ARP flush answers configd's plain text, and a flush that worked is
reported as one.

Lab OPNsense 26.7 (2026-12-06): ``POST /api/diagnostics/interface/flushArp``
answers ``text/html`` with one line per entry (``10.250.0.1 (10.250.0.1)
deleted``). The client read every answer as JSON, so the flush, which had
happened, came back as a connection error and counted against the breaker.
"""

from __future__ import annotations

import httpx
import pytest_asyncio

from app.adapters.apply_context import apply_window
from app.adapters.opnsense.adapter import OPNsenseAdapter

FLUSHED = "10.250.0.1 (10.250.0.1) deleted\n198.51.100.7 (198.51.100.7) deleted\n"


@pytest_asyncio.fixture
async def wire():
    adapter = OPNsenseAdapter(
        host="192.0.2.55", username="k", password="s", verify_ssl=True, direct_write_force=True
    )
    client = adapter._api
    state: dict = {"body": FLUSHED, "type": "text/html; charset=UTF-8", "paths": []}

    async def respond(request: httpx.Request) -> httpx.Response:
        state["paths"].append((request.method, request.url.path))
        return httpx.Response(
            200, content=state["body"].encode(), headers={"content-type": state["type"]}
        )

    client._client = httpx.AsyncClient(
        base_url=client.base_url, transport=httpx.MockTransport(respond)
    )
    try:
        yield adapter, client, state
    finally:
        await adapter.disconnect()


async def test_a_flush_that_worked_is_reported_with_what_it_removed(wire) -> None:
    adapter, client, state = wire
    failures = client._circuit._failure_count
    with apply_window():
        result = await adapter.flush_arp()
    assert result.success, result.error
    assert result.data == {"deleted": ["10.250.0.1", "198.51.100.7"]}
    assert result.message == "ARP cache flushed (2 entries removed)"
    assert state["paths"] == [("POST", "/api/diagnostics/interface/flushArp")]
    assert client._circuit._failure_count == failures


async def test_an_empty_cache_is_still_a_flush(wire) -> None:
    adapter, _, state = wire
    state["body"] = ""
    with apply_window():
        result = await adapter.flush_arp()
    assert result.success and result.data == {"deleted": []}


async def test_a_login_page_is_still_an_error(wire) -> None:
    adapter, _, state = wire
    state["body"] = "<html><body>Login</body></html>"
    with apply_window():
        result = await adapter.flush_arp()
    assert not result.success


async def test_one_entry_reads_as_one(wire) -> None:
    adapter, _, state = wire
    state["body"] = "10.250.0.1 (10.250.0.1) deleted\n"
    with apply_window():
        result = await adapter.flush_arp()
    assert result.message == "ARP cache flushed (1 entry removed)"
