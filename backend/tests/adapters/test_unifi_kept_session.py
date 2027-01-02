# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A worker process goes on with its UniFi session from one task to the next (E1880).

A UniFi OS console takes five logins a minute. Every poll logged in and out again, so the
polls of one minute reached the limit, and the last ones were refused."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from app.adapters.apply_context import apply_window
from app.adapters.exceptions import AdapterConnectionError, AdapterTimeoutError
from app.adapters.unifi import client as unifi_client
from app.adapters.unifi.adapter import UniFiAdapter
from app.adapters.unifi.client import UniFiClient
from app.adapters.unifi.exceptions import UniFiAuthError
from app.core.login_backoff import (
    LOGIN_LIMIT_WORDS,
    LoginLimitedError,
    login_backoff,
    operator_login_test,
)
from app.tasks import sync
from tests.core.test_login_backoff import _Store


def _breaks_off(request: httpx.Request) -> httpx.Response:
    raise httpx.RemoteProtocolError("", request=request)


class _Console:
    """A console with the limit of the real one, and what it was asked."""

    def __init__(self, *, unifi_os: bool = True, limit: int = 5) -> None:
        self.unifi_os, self.limit = unifi_os, limit
        self.live: set[str] = set()
        self.logins = 0
        self.asked: list[tuple[str, str]] = []
        self.down: type[httpx.HTTPError] | None = None
        self.self_answers = 200
        self.forbidden = ""  # a path this account may not read
        self.ended_answer = 401

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.asked.append((request.method, path))
        if self.down is not None:
            raise self.down("no answer", request=request)
        if path == ("/api/auth/login" if self.unifi_os else "/api/login"):
            self.logins += 1
            if self.logins > self.limit:
                return httpx.Response(429)
            name = f"session-{self.logins}"
            self.live.add(name)
            headers = {"set-cookie": f"TOKEN={name}; Path=/", "x-csrf-token": f"csrf-{name}"}
            return httpx.Response(
                200, json={"meta": {"rc": "ok"}, "unique_id": "x"}, headers=headers
            )
        session = request.headers.get("cookie", "").removeprefix("TOKEN=")
        if session not in self.live:
            return httpx.Response(self.ended_answer)
        if self.forbidden and path.endswith(self.forbidden):
            return httpx.Response(403)
        if path.endswith("logout"):
            self.live.discard(session)
        if path.endswith("/api/self") and self.self_answers != 200:
            return httpx.Response(self.self_answers)
        return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": []})


@pytest.fixture(autouse=True)
def _a_fresh_process(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(unifi_client, "in_a_workers_task", lambda: True)
    unifi_client._KEPT_SESSIONS.clear()
    yield
    unifi_client._KEPT_SESSIONS.clear()


_CONSOLE: list[_Console] = []


@pytest.fixture
def _reached(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """A logout outside of a client reaches the console of the test."""
    real = unifi_client.build_async_client

    def build(**kw: Any) -> httpx.AsyncClient:
        if _CONSOLE and "limits" not in kw:
            return httpx.AsyncClient(
                base_url=kw["base_url"], transport=httpx.MockTransport(_CONSOLE[-1])
            )
        return real(**kw)

    monkeypatch.setattr(unifi_client, "build_async_client", build)
    yield
    _CONSOLE.clear()


async def _client(
    console: _Console, *, password: str = "x", mode: bool | None = None
) -> UniFiClient:
    _CONSOLE.append(console)
    client = UniFiClient(host="192.0.2.1", username="u", password=password, is_unifi_os=mode)
    await client._client.aclose()
    client._client = httpx.AsyncClient(
        base_url=client.base_url, transport=httpx.MockTransport(console)
    )
    return client


async def _task(console: _Console, *, password: str = "x", mode: bool | None = None) -> UniFiClient:
    client = await _client(console, password=password, mode=mode)
    try:
        assert await client.login() is True
        await client.get("/stat/device")
    finally:
        await client.aclose()
    return client


@pytest.mark.parametrize("unifi_os", [True, False])
async def test_eight_polls_of_one_minute_need_one_login(unifi_os: bool) -> None:
    console = _Console(unifi_os=unifi_os)
    for _ in range(8):
        await _task(console, mode=unifi_os)
    assert console.logins == 1
    assert len(console.live) == 1  # and no session was left behind


async def test_the_generation_is_known_to_the_next_task() -> None:
    console = _Console()
    await _task(console)
    client = await _task(console)
    assert client.is_unifi_os is True
    assert console.logins == 1


async def test_an_ended_session_is_known_before_anything_is_sent_on_it() -> None:
    console = _Console()
    await _task(console)
    console.live.clear()
    console.asked.clear()
    await _task(console)
    assert console.asked[0] == ("GET", "/proxy/network/api/self")
    assert console.asked[1] == ("POST", "/api/auth/login")
    assert console.logins == 2


async def test_another_password_starts_a_session_of_its_own() -> None:
    console = _Console()
    await _task(console)
    await _task(console, password="y")
    assert console.logins == 2


async def test_of_two_open_at_once_one_session_stays() -> None:
    console = _Console()
    first, second = await _client(console), await _client(console)
    await first.login()
    await second.login()
    await first.aclose()
    await second.aclose()
    assert console.logins == 2
    assert len(console.live) == 1
    first, second = await _client(console), await _client(console)
    await first.login()
    await second.login()  # both on the kept one
    await first.aclose()
    await second.get("/stat/device")
    await second.aclose()
    assert console.logins == 2
    assert len(console.live) == 1


async def test_a_console_without_its_network_application_leaves_no_session_behind(
    _reached: None,
) -> None:
    """UniFi OS takes logins while the application behind it answers 503."""
    console = _Console(limit=50)
    await _task(console)
    console.self_answers = 503
    for _ in range(4):
        await _task(console)
    assert len(console.live) == 1


async def test_a_check_that_was_cut_off_keeps_the_session(monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio

    console = _Console()
    await _task(console)
    client = await _client(console)

    async def hangs(*_a: object, **_k: object) -> None:
        await asyncio.sleep(60)

    monkeypatch.setattr(client._client, "get", hangs)
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(client.login(), 0.05)
    await client.aclose()
    await _task(console)
    assert console.logins == 1


async def test_a_read_the_account_may_not_make_costs_no_login() -> None:
    """Each poll logged in again for the same answer, and dropped its good session (E1884)."""
    console = _Console()
    console.forbidden = "/stat/rogueap"
    for _ in range(3):
        client = await _client(console)
        await client.login()
        for _ in range(3):
            with pytest.raises(UniFiAuthError, match="no permission"):
                await client.get("/stat/rogueap")
        await client.get("/stat/device")
        await client.aclose()
    assert (console.logins, len(console.live)) == (1, 1)


async def test_a_403_of_an_ended_session_still_means_a_login() -> None:
    console = _Console()
    console.ended_answer = 403
    client = await _client(console)
    await client.login()
    console.live.clear()
    assert await client.get("/stat/device")
    assert console.logins == 2


async def test_a_refused_write_still_renews_the_session() -> None:
    """It can be about the CSRF token, which only a login renews. It is not sent again."""
    console = _Console()
    console.forbidden = "/rest/user"
    client = await _client(console)
    await client.login()
    with apply_window(), pytest.raises(UniFiAuthError, match="NOT replayed"):
        await client.post("/rest/user", json={})
    assert console.logins == 2
    assert [m for m, p in console.asked if p.endswith("/rest/user")] == ["POST"]


@pytest.mark.parametrize("down", [None, httpx.ConnectError, httpx.ReadTimeout])
async def test_an_outage_shows_while_a_login_limit_is_remembered(
    monkeypatch: pytest.MonkeyPatch, down: type[httpx.HTTPError] | None
) -> None:
    """No login is sent for up to 15 minutes then, so the check learned nothing (E1884)."""

    async def _held_back(*_a: Any, **_kw: Any) -> None:
        raise LoginLimitedError(600.0)

    monkeypatch.setattr(login_backoff, "admit_or_wait", _held_back)
    console = _Console()
    console.down = down
    adapter = UniFiAdapter(host="192.0.2.1", username="u", password="x")
    adapter._api = await _client(console)
    if down is None:
        with pytest.raises(sync._NoMoreLoginsError):
            await sync._probe_controller_outcome(adapter)
    else:
        error, no_answer = await sync._probe_controller_outcome(adapter)
        assert no_answer is True
        assert error
        assert LOGIN_LIMIT_WORDS not in error
    assert console.logins == 0
    assert len(console.asked) == 1


async def test_a_console_that_is_back_is_logged_in_to_at_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The remembered wait outlasted its restart: it answered again and stayed
    "unreachable" for up to 15 minutes (E1885)."""
    store = _Store()
    monkeypatch.setattr(login_backoff, "_redis_factory", lambda: store)
    console = _Console()

    async def check() -> tuple[str | None, bool]:
        adapter = UniFiAdapter(host="192.0.2.1", username="u", password="x")
        adapter._api = await _client(console)
        return await sync._probe_controller_outcome(adapter)

    login_backoff.limited((await _client(console))._login_backoff_key(), 900.0)
    with pytest.raises(sync._NoMoreLoginsError):
        await check()
    console.down = httpx.ConnectError
    assert (await check())[1] is True
    console.down = None
    assert await check() == (None, False)
    assert console.logins == 1


async def test_a_broken_connection_without_a_text_is_named() -> None:
    """The log and the page said "UniFi login network error: " and nothing after it (E1887)."""
    client = await _client(_Console(), mode=True)
    client._client = httpx.AsyncClient(
        base_url=client.base_url, transport=httpx.MockTransport(_breaks_off)
    )
    with pytest.raises(AdapterConnectionError, match="network error: RemoteProtocolError$"):
        await client.login()


async def test_a_refused_post_that_only_reads_renews_the_session() -> None:
    """It carries the CSRF token as a write does, and the token may be the reason."""
    console = _Console()
    console.forbidden = "/system-log/critical"
    client = await _client(console)
    await client.login()
    with pytest.raises(UniFiAuthError):
        await client._request("POST", "/system-log/critical", lane="v2", json={})
    assert console.logins == 2


async def test_a_session_in_use_is_not_ended_as_an_old_one(_reached: None) -> None:
    """A quiet hour, then two consoles at once: the first to close ends what is old."""
    console = _Console()
    await _task(console)
    [(key, kept)] = unifi_client._KEPT_SESSIONS.items()
    unifi_client._KEPT_SESSIONS[key] = kept._replace(used_at=kept.used_at - 3600)
    client = await _client(console)
    await client.login()
    await unifi_client.end_kept_sessions(unifi_client._KEPT_UNUSED_FOR)
    await client.get("/stat/device")
    await client.aclose()
    assert (console.logins, len(console.live)) == (1, 1)


async def test_a_session_nobody_uses_is_ended(
    monkeypatch: pytest.MonkeyPatch, _reached: None
) -> None:
    """The password was changed in FreeSDN: nothing goes on with the old one's session."""
    console = _Console()
    await _task(console)
    await _task(console, password="y")
    assert len(console.live) == 2
    [old] = [k for k, kept in unifi_client._KEPT_SESSIONS.items() if "session-1" in str(kept)]
    kept = unifi_client._KEPT_SESSIONS[old]
    unifi_client._KEPT_SESSIONS[old] = kept._replace(
        used_at=kept.used_at - unifi_client._KEPT_UNUSED_FOR - 1
    )
    await _task(console, password="y")
    assert console.live == {"session-2"}
    assert console.logins == 2


async def test_a_page_logs_out_as_before(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(unifi_client, "in_a_workers_task", lambda: False)
    console = _Console()
    await _task(console)
    assert console.live == set()
    assert unifi_client._KEPT_SESSIONS == {}


async def test_a_test_of_the_connection_sends_the_login() -> None:
    console = _Console()
    await _task(console)
    with operator_login_test():
        await _task(console)
    assert console.logins == 2


@pytest.mark.parametrize(
    ("answer", "told"),
    [
        (httpx.ConnectError, AdapterConnectionError),
        (httpx.ReadTimeout, AdapterTimeoutError),
    ],
)
async def test_a_console_without_an_answer_keeps_its_session(
    answer: type[httpx.HTTPError], told: type[Exception]
) -> None:
    console = _Console()
    await _task(console)
    console.down = answer
    with pytest.raises(told):
        await _task(console)
    console.down = None
    await _task(console)
    assert console.logins == 1


@pytest.mark.parametrize("unifi_os", [True, False])
def test_a_process_that_ends_logs_its_sessions_out(_reached: None, unifi_os: bool) -> None:
    import asyncio

    from app.core.celery_app import end_kept_console_sessions_on_exit

    console = _Console(unifi_os=unifi_os)
    asyncio.run(_task(console, mode=unifi_os))
    assert len(console.live) == 1
    end_kept_console_sessions_on_exit()
    assert console.live == set()
    assert unifi_client._KEPT_SESSIONS == {}


def test_a_name_server_without_an_answer_does_not_hold_the_end_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import asyncio
    import time

    from app.core.celery_app import end_kept_console_sessions_on_exit

    async def log_out(_kept: object) -> None:
        await asyncio.to_thread(time.sleep, 9)

    asyncio.run(_task(_Console()))
    monkeypatch.setattr(unifi_client._KeptSession, "log_out", log_out)
    began = time.monotonic()
    end_kept_console_sessions_on_exit()
    assert time.monotonic() - began < 7
