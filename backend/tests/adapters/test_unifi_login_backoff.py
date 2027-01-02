# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A refused UniFi login is not tried again with the same credentials for a while, by
any client: the poller's retry every 5 to 6 minutes kept the lab console's account
lockout alive (2026-12-12). New credentials, an operator's connection test, and a
success end the wait."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.adapters.unifi.adapter import UniFiAdapter
from app.adapters.unifi.client import UniFiClient
from app.adapters.unifi.exceptions import UniFiAPIError, UniFiAuthError, UniFiConnectionError
from app.core.login_backoff import operator_login_test
from app.services.connection_error_hint import connection_error_hint

BACKEND = Path(__file__).resolve().parents[2]


async def _client(
    status: int, *, password: str = "wrong", delay: float = 0.0
) -> tuple[UniFiClient, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    async def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if delay:
            await asyncio.sleep(delay)  # a real controller answers later
        if status == 200:
            return httpx.Response(200, json={"unique_id": "u1"})
        return httpx.Response(status, json={})

    client = UniFiClient(
        host="192.0.2.1",
        username="admin",
        password=password,
        port=443,
        site="default",
        verify_ssl=False,
        is_unifi_os=True,
    )
    await client._client.aclose()
    client._client = httpx.AsyncClient(
        base_url=client.base_url, transport=httpx.MockTransport(answer)
    )
    return client, seen


async def test_a_refused_login_is_not_sent_again_by_the_next_client() -> None:
    first, seen_first = await _client(401)
    with pytest.raises(UniFiAuthError):
        await first.login()
    assert len(seen_first) == 1

    second, seen_second = await _client(401)
    with pytest.raises(UniFiAuthError, match="does not try these credentials again"):
        await second.login()
    assert seen_second == []


async def test_new_credentials_try_at_once() -> None:
    first, _ = await _client(401, password="wrong")
    with pytest.raises(UniFiAuthError):
        await first.login()

    fixed, seen = await _client(200, password="right")
    assert await fixed.login() is True
    assert len(seen) == 1


async def test_an_operators_test_tries_once_and_a_success_ends_the_wait() -> None:
    first, _ = await _client(401)
    with pytest.raises(UniFiAuthError):
        await first.login()

    tested, seen_test = await _client(200)
    assert await tested.login(force=True) is True
    assert len(seen_test) == 1

    poller, seen_poll = await _client(200)
    assert await poller.login() is True
    assert len(seen_poll) == 1


async def test_a_rate_limited_login_backs_off_too() -> None:
    first, _ = await _client(429)
    with pytest.raises(UniFiAPIError):
        await first.login()

    # Its own short wait, and no refused login (E1535; the cases: test_unifi_login_limit.py).
    second, seen = await _client(429)
    with pytest.raises(UniFiAPIError, match="The credentials are not the cause") as waiting:
        await second.login()
    assert seen == [] and not isinstance(waiting.value, UniFiAuthError)


async def test_a_connection_test_asks_for_the_forced_login(monkeypatch) -> None:
    adapter = UniFiAdapter(
        host="192.0.2.1", username="admin", password="x", port=443, verify_ssl=False
    )
    asked: list[bool] = []

    async def login(*, force: bool = False) -> bool:
        asked.append(force)
        return False

    monkeypatch.setattr(adapter._api, "login", login)
    result = await adapter.test_connection()
    assert result.success is False
    assert asked == [True]


async def _on_mock(api: UniFiClient, answer: Callable[[httpx.Request], httpx.Response]) -> None:
    await api._client.aclose()
    api._client = httpx.AsyncClient(base_url=api.base_url, transport=httpx.MockTransport(answer))


async def _adapter_answering(login_status: int) -> tuple[UniFiAdapter, list[str]]:
    """A UniFi adapter (UniFi OS detected, as a real one is) and the login paths it sent."""
    logins: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/login"):
            logins.append(request.url.path)
            if login_status != 200:
                return httpx.Response(login_status, json={})
            return httpx.Response(200, json={"unique_id": "u1"})
        return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": [{"version": "9"}]})

    adapter = UniFiAdapter(
        host="192.0.2.1", username="admin", password="wrong", port=443, verify_ssl=False
    )
    await _on_mock(adapter._api, answer)
    return adapter, logins


async def test_an_operators_test_logs_in_as_the_adapter_starts_even_while_backing_off() -> None:
    """The endpoints enter ``async with adapter`` (a login) before ``test_connection``;
    that first login is the one an operator's test has to force."""
    first, _ = await _client(401)
    with pytest.raises(UniFiAuthError):
        await first.login()

    poller, poller_logins = await _adapter_answering(200)
    with pytest.raises(UniFiAuthError, match="does not try these credentials again"):
        async with poller:
            pass
    assert poller_logins == []

    tested, logins = await _adapter_answering(200)
    with operator_login_test():
        async with tested:
            result = await tested.test_connection()
    assert result.success is True, result.error
    assert logins == ["/api/auth/login"]


async def test_a_rate_limited_detection_does_not_send_the_credentials_to_classic_too() -> None:
    """With the console's generation still unknown, a 429 on the UniFi OS login used to
    fall through to the Classic login: the same credentials again at once, and a 404
    there hid the 429 from the backoff."""
    sent: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        sent.append(request.url.path)
        if request.url.path == "/api/auth/login":
            return httpx.Response(429, json={})
        return httpx.Response(404, json={})

    detecting = UniFiClient(
        host="192.0.2.1",
        username="admin",
        password="wrong",
        port=443,
        site="default",
        verify_ssl=False,
    )
    await _on_mock(detecting, answer)
    with pytest.raises(UniFiAPIError):
        await detecting.login()
    assert sent == ["/api/auth/login"]

    second, seen = await _client(429)
    with pytest.raises(UniFiAPIError, match="allows only a few logins per minute"):
        await second.login()
    assert seen == []


async def test_the_wait_follows_the_configured_name_not_the_address_it_resolved_to() -> None:
    clients = [
        UniFiClient(
            host=host,
            username="admin",
            password="wrong",
            port=443,
            site="default",
            verify_ssl=False,
        )
        for host in ("unifi.lab.example", "unifi.lab.example", "other.lab.example")
    ]
    try:
        keys = [client._login_backoff_key() for client in clients]
        assert clients[0].base_url == "https://unifi.lab.example:443"
        assert keys[0] == keys[1] != keys[2]
    finally:
        for client in clients:
            await client._client.aclose()


@pytest.mark.parametrize(
    ("rel", "tests"),
    [("app/api/v1/endpoints/controllers.py", 3), ("app/setup/service.py", 1)],
)
def test_every_operator_connection_test_is_inside_operator_login_test(rel: str, tests: int) -> None:
    """Without it the adapter's login on ``async with`` is refused while backing off,
    and ``test_connection`` (the forced login) never runs."""
    lines = (BACKEND / rel).read_text(encoding="utf-8").splitlines()
    starts = [
        i
        for i, line in enumerate(lines[:-1])
        if line.strip() == "async with adapter:" and "test_connection()" in lines[i + 1]
    ]
    assert len(starts) == tests
    for i in starts:
        assert lines[i - 1].strip() == "with operator_login_test():", f"{rel}:{i + 1}"


async def test_the_first_concurrent_logins_send_wrong_credentials_once() -> None:
    """with no refusal stored yet, concurrent first logins all sent
    the wrong credentials before one refusal was recorded. One sends them; the others
    wait for its answer and send nothing."""
    clients = [await _client(401, delay=0.2) for _ in range(3)]
    results = await asyncio.gather(
        *(client.login() for client, _ in clients), return_exceptions=True
    )
    assert all(isinstance(r, UniFiAuthError) for r in results), results
    assert sum(len(seen) for _, seen in clients) == 1


async def test_the_first_concurrent_logins_all_work_once_the_first_did() -> None:
    clients = [await _client(200, delay=0.2) for _ in range(3)]
    assert await asyncio.gather(*(client.login() for client, _ in clients)) == [True] * 3
    assert [len(seen) for _, seen in clients] == [1, 1, 1]


async def test_a_login_waiting_for_another_with_no_answer_sends_nothing(monkeypatch) -> None:
    """a console slower than the first wait had the other
    first logins send the same credentials while the first was still running."""
    from app.core import login_backoff as backoff_module
    from app.core.login_backoff import PROBE_LEASE

    async def _still_waiting(*_a: Any, **_kw: Any) -> tuple[float, int, bool]:
        return (PROBE_LEASE, 0, False)

    monkeypatch.setattr(backoff_module.login_backoff, "admit_or_wait", _still_waiting)
    client, seen = await _client(401)

    with pytest.raises(UniFiAPIError) as raised:
        await client.login()

    assert "still waiting for the console's answer" in str(raised.value)
    assert not isinstance(raised.value, UniFiAuthError)
    assert seen == []


@pytest.mark.parametrize("known", [True, False])
async def test_a_host_without_a_unifi_login_page_is_no_wrong_password(known: bool) -> None:
    """E1793: another web server at that address was told as "Authentication failed"."""
    client, seen = await _client(404)
    if not known:
        client._explicit_os_mode = None
    with pytest.raises(UniFiConnectionError) as told:
        await client.login()
    assert len(seen) == (1 if known else 2)
    assert connection_error_hint(told.value).startswith("Cannot reach the controller. ")
    # Nothing was refused: the next try is not held back.
    with pytest.raises(UniFiConnectionError):
        await client.login()


async def test_a_400_of_the_login_page_stays_a_refused_login() -> None:
    client, _ = await _client(400)
    assert await client.login() is False
