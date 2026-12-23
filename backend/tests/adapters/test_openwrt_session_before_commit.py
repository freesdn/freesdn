# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The session is not renewed between a UCI change and its commit (E275).

rpcd keeps uncommitted changes per session. The client logs in again after 280 seconds,
and it did so before any call: when that fell between ``uci set`` and ``uci commit``, the
commit ran in a new session that had nothing to save. The router answered it with success,
so the write was reported done and the change was gone.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.adapters.openwrt import client as client_module
from app.adapters.openwrt.client import OpenWRTClient


class _Clock:
    now = 1000.0

    def monotonic(self) -> float:
        return self.now


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> _Clock:
    fake = _Clock()
    # the module's own ``time`` only: the event loop reads the real clock
    monkeypatch.setattr(client_module, "time", fake)
    return fake


def _client(monkeypatch: pytest.MonkeyPatch, clock: _Clock) -> tuple[OpenWRTClient, list[str]]:
    """A client logged in at ``clock``; the list gets every login and UCI call."""
    client = OpenWRTClient("192.0.2.55", "u", "p")
    seen: list[str] = []

    async def login() -> None:
        seen.append("login")
        client._session_time = clock.now

    async def raw_call(_path: str, method: str, *_a: Any, **_k: Any) -> dict[str, Any]:
        seen.append(method)
        return {}

    monkeypatch.setattr(client, "_login", login)
    monkeypatch.setattr(client, "_raw_call", raw_call)
    monkeypatch.setattr(client, "_refuse_read_only_write", lambda *_a: None)
    client._session_time = clock.now
    return client, seen


@pytest.mark.parametrize("change", ["set", "add", "delete"])
async def test_a_commit_runs_in_the_session_that_made_the_change(
    change: str, monkeypatch: pytest.MonkeyPatch, clock: _Clock
) -> None:
    """E275: ``login`` stood between the change and its commit."""
    client, seen = _client(monkeypatch, clock)
    clock.now += client.SESSION_TTL - 1
    if change == "set":
        await client.uci_set("network", "lan", {"mtu": "1400"})
    elif change == "add":
        await client.uci_add("network", "route", values={"target": "192.0.2.0/24"})
    else:
        await client.uci_delete("network", "lan")
    clock.now += 2  # the session is now older than its renewal time
    await client.uci_commit("network")
    assert seen == [change, "commit"]


async def test_the_next_call_after_the_commit_renews_it(
    monkeypatch: pytest.MonkeyPatch, clock: _Clock
) -> None:
    client, seen = _client(monkeypatch, clock)
    clock.now += client.SESSION_TTL - 1
    await client.uci_set("network", "lan", {"mtu": "1400"})
    clock.now += 2
    await client.uci_commit("network")
    await client.uci_changes("network")
    assert seen == ["set", "commit", "login", "changes"]


async def test_a_change_nobody_committed_does_not_hold_the_session(
    monkeypatch: pytest.MonkeyPatch, clock: _Clock
) -> None:
    """A write that failed half way must not keep a dead session for good."""
    client, seen = _client(monkeypatch, clock)
    await client.uci_set("network", "lan", {"mtu": "1400"})
    clock.now += client.SESSION_TTL + 1
    await client.uci_changes("network")
    assert seen == ["set", "login", "changes"]
