# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Requests waiting on one expired UniFi session do not repeat a re-login that failed.

The pool hands one client to many requests, so an expired session answers a burst of
401s; one re-login is made and the others reuse it. When that re-login failed (a 5xx,
a timeout: nothing a login backoff records), the session generation did not move, so
each waiting request sent the credentials again in turn (of the UniFi pool
review, Medium 6). A request now sees that a peer tried after it was sent and takes
that answer.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock

import pytest

from app.adapters.unifi.exceptions import UniFiAuthError
from tests.adapters.test_unifi_client import _make_client, _ok_response


def _expired_session(client, *, login_status: int, burst: int = 1) -> dict[str, int]:
    """Every data request 401s until a login takes; the login answers ``login_status``.
    The first ``burst`` sends are all in flight before any answer comes back, as a
    burst of requests on one pooled session is."""
    state = {"logins": 0, "sent": 0}
    in_flight = asyncio.Event()

    async def fake_request(method, url, **kw):
        state["sent"] += 1
        if state["sent"] >= burst:
            in_flight.set()
        await in_flight.wait()
        if state.get("valid"):
            return _ok_response({"meta": {"rc": "ok"}, "data": [{"ok": 1}]})
        return _ok_response({"meta": {"rc": "error"}}, status=401)

    async def fake_post(url, **kw):
        state["logins"] += 1
        await asyncio.sleep(0)
        if login_status == 200:
            state["valid"] = 1
            return _ok_response({"meta": {"rc": "ok"}, "data": []})
        return _ok_response({"meta": {"rc": "error", "msg": "busy"}}, status=login_status)

    client._client.request = AsyncMock(side_effect=fake_request)
    client._client.post = AsyncMock(side_effect=fake_post)
    return state


async def test_a_failed_relogin_is_not_repeated_by_the_requests_waiting_on_it() -> None:
    client = _make_client(is_unifi_os=False)
    client._authenticated = True
    state = _expired_session(client, login_status=503, burst=6)

    results = await asyncio.gather(
        *(client.get("/stat/device") for _ in range(6)), return_exceptions=True
    )

    assert state["logins"] == 1, f"{state['logins']} logins for one expired session"
    assert all(isinstance(r, Exception) for r in results)
    assert sum(isinstance(r, UniFiAuthError) for r in results) == 5


async def test_a_request_sent_after_the_failure_may_try_again() -> None:
    client = _make_client(is_unifi_os=False)
    client._authenticated = True
    _expired_session(client, login_status=503)
    with pytest.raises(Exception):  # noqa: B017 - the first re-login's 5xx
        await client.get("/stat/device")

    state = _expired_session(client, login_status=200)
    result = await client.get("/stat/device")

    assert result["data"] == [{"ok": 1}]
    assert state["logins"] == 1


async def test_a_relogin_that_took_is_still_shared() -> None:
    client = _make_client(is_unifi_os=False)
    client._authenticated = True
    state = _expired_session(client, login_status=200, burst=6)

    results = await asyncio.gather(*(client.get("/stat/device") for _ in range(6)))

    assert state["logins"] == 1
    assert all(r["data"] == [{"ok": 1}] for r in results)


async def test_a_request_sent_while_the_relogin_runs_does_not_repeat_it() -> None:
    """12-17 evening logic review (Medium): a login was counted when it began, so a
    request sent while it ran took it for one before its own time, and after it failed
    sent the credentials again."""
    client = _make_client(is_unifi_os=False)
    client._authenticated = True
    state = {"logins": 0}
    login_began = asyncio.Event()
    answer_login = asyncio.Event()

    async def fake_request(method, url, **kw):
        return _ok_response({"meta": {"rc": "error"}}, status=401)

    async def fake_post(url, **kw):
        state["logins"] += 1
        login_began.set()
        await answer_login.wait()
        return _ok_response({"meta": {"rc": "error", "msg": "busy"}}, status=503)

    client._client.request = AsyncMock(side_effect=fake_request)
    client._client.post = AsyncMock(side_effect=fake_post)

    first = asyncio.create_task(client.get("/stat/device"))
    await login_began.wait()
    second = asyncio.create_task(client.get("/stat/device"))
    for _ in range(10):  # the second is sent, answered 401 and waits for the login
        await asyncio.sleep(0)
    answer_login.set()
    results = await asyncio.gather(first, second, return_exceptions=True)

    assert state["logins"] == 1, f"{state['logins']} logins for one expired session"
    assert all(isinstance(r, Exception) for r in results)
