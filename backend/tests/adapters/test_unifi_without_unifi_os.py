# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A self-hosted UniFi Network application without UniFi OS (10.6.109) asks for a session at
the login address of UniFi OS, as at every address it does not know: 401 with
``api.err.LoginRequired``. That was taken for a wrong password, so such a controller could
not be added at all (E1828, public issue 142)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx
import pytest

from app.adapters.unifi.adapter import UniFiAdapter
from app.adapters.unifi.client import UniFiClient
from app.adapters.unifi.exceptions import UniFiAPIError, UniFiAuthError
from app.core.login_backoff import operator_login_test

OS_LOGIN, CLASSIC_LOGIN = "/api/auth/login", "/api/login"
LOGIN_REQUIRED = {"meta": {"rc": "error", "msg": "api.err.LoginRequired"}, "data": []}
WRONG_FOR_UNIFI_OS = "AUTHENTICATION_FAILED_INVALID_CREDENTIALS"
WRONG_PASSWORD = {"meta": {"rc": "error", "msg": "api.err.Invalid"}, "data": []}


def _network_application(sent: list[str], *, login: httpx.Response | None = None) -> Any:
    """Answers as Network 10.6.109 without UniFi OS does; ``login`` instead of a session."""

    def answer(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        sent.append(path)
        if path == CLASSIC_LOGIN:
            return login or httpx.Response(
                200,
                json={"meta": {"rc": "ok"}, "data": []},
                headers={"Set-Cookie": "unifises=s1; Path=/"},
            )
        if path == OS_LOGIN or "unifises=s1" not in request.headers.get("cookie", ""):
            return httpx.Response(401, json=LOGIN_REQUIRED)
        return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": [{"version": "10.6.109"}]})

    return answer


async def _on(api: UniFiClient, answer: Callable[[httpx.Request], httpx.Response]) -> None:
    await api._client.aclose()
    api._client = httpx.AsyncClient(base_url=api.base_url, transport=httpx.MockTransport(answer))


async def _client(answer: Any, *, unifi_os: bool | None = None) -> UniFiClient:
    client = UniFiClient(
        host="192.0.2.1",
        username="admin",
        password="x",
        port=443,
        site="default",
        verify_ssl=False,
        is_unifi_os=unifi_os,
    )
    await _on(client, answer)
    return client


async def test_a_network_application_without_unifi_os_is_connected() -> None:
    sent: list[str] = []
    adapter = UniFiAdapter(
        host="192.0.2.1", username="admin", password="x", port=443, verify_ssl=False
    )
    await _on(adapter._api, _network_application(sent))
    with operator_login_test():  # as "Test connection" does before the controller is saved
        async with adapter:
            result = await adapter.test_connection()
    assert result.success is True, result.error
    assert result.data["version"] == "10.6.109" and result.data["is_unifi_os"] is False
    assert sent[:3] == [OS_LOGIN, CLASSIC_LOGIN, "/api/s/default/stat/sysinfo"]
    assert "/api/logout" in sent and sent.count(CLASSIC_LOGIN) == 1


async def test_its_session_that_ended_is_renewed() -> None:
    sent: list[str] = []
    client = await _client(_network_application(sent))
    assert await client.login() is True
    client._client.cookies.clear()
    sent.clear()
    assert (await client.get_sysinfo())["data"] == [{"version": "10.6.109"}]
    read = "/api/s/default/stat/sysinfo"
    assert sent == [read, OS_LOGIN, CLASSIC_LOGIN, read]


@pytest.mark.parametrize("status", [400, 401, 403, 429])
async def test_a_login_it_refuses_is_sent_once(status: int) -> None:
    sent: list[str] = []
    refusal = httpx.Response(status, json=WRONG_PASSWORD)
    client = await _client(_network_application(sent, login=refusal))
    with pytest.raises(UniFiAPIError if status == 429 else UniFiAuthError):
        await client.login()
    assert sent == [OS_LOGIN, CLASSIC_LOGIN]
    assert client._authenticated is False


async def test_a_wrong_password_there_is_told_and_not_sent_again_at_once() -> None:
    """The classic login refuses with 400, not with 401: it was sent again with every poll."""
    sent: list[str] = []
    answer = _network_application(sent, login=httpx.Response(400, json=WRONG_PASSWORD))
    with pytest.raises(UniFiAuthError, match="credentials rejected"):
        await (await _client(answer)).login()
    sent.clear()
    with pytest.raises(UniFiAuthError):  # the next poll: a client of its own, the same login
        await (await _client(answer)).login()
    assert sent == []


async def test_a_400_that_names_no_wrong_login_stays_another_address() -> None:
    sent: list[str] = []
    other = httpx.Response(400, json={"meta": {"rc": "error", "msg": "api.err.InvalidPayload"}})
    assert await (await _client(_network_application(sent, login=other))).login() is False


async def test_its_alarms_are_read_at_the_address_of_version_10() -> None:
    asked: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.path)
        if request.url.path.endswith("/list/alarm"):
            return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": [{"key": "EVT_1"}]})
        return httpx.Response(404, json={"meta": {"rc": "error", "msg": "api.err.NotFound"}})

    client = await _client(answer, unifi_os=False)
    client._authenticated = True
    assert (await client.get_alerts(limit=5))["data"] == [{"key": "EVT_1"}]
    assert asked == ["/api/s/default/stat/alarm", "/api/s/default/list/alarm"]


@pytest.mark.parametrize(
    ("status", "body"),
    [
        # UniFi OS, a wrong password (lab console, Network 11.1.61, 2026-12-30)
        (403, {"message": "Invalid username or password", "code": WRONG_FOR_UNIFI_OS}),
        (401, {"code": WRONG_FOR_UNIFI_OS}),
        (401, WRONG_PASSWORD),
        (401, {"meta": {"rc": "ok", "msg": "api.err.LoginRequired"}}),
        (401, {"message": "api.err.LoginRequired"}),
        (401, {}),
        (403, LOGIN_REQUIRED),
        (429, LOGIN_REQUIRED),
    ],
)
async def test_every_other_refusal_ends_the_login_at_once(status: int, body: Any) -> None:
    sent: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        sent.append(request.url.path)
        return httpx.Response(status, json=body)

    with pytest.raises(UniFiAPIError if status == 429 else UniFiAuthError):
        await (await _client(answer)).login()
    assert sent == [OS_LOGIN]


@pytest.mark.parametrize("unifi_os", [True, False])
async def test_a_fixed_mode_stays_fixed(unifi_os: bool) -> None:
    sent: list[str] = []
    client = await _client(_network_application(sent), unifi_os=unifi_os)
    if unifi_os:
        with pytest.raises(UniFiAuthError):
            await client.login()
    else:
        assert await client.login() is True
    assert sent == [OS_LOGIN if unifi_os else CLASSIC_LOGIN]
