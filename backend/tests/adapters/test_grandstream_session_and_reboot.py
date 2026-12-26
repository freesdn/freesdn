# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Grandstream session refresh and reboot acknowledgement (F-07).

Two defects at the same seam, both introduced or left by the retry-idempotency
work:

1. STALE SID. ``_request`` built the URL (and any sid-bearing form body) ONCE,
   before the retry loop. A 401 triggers ``_login()``, which replaces
   ``self._sid`` -- but the retry re-sent the OLD identifier, so the
   re-authentication this transport advertises never worked for config writes.

2. ERASED ACKNOWLEDGEMENT. A phone acknowledges a reboot by DROPPING the
   connection, and ``reboot()`` is written to read ``ServerDisconnectedError``
   as exactly that. The non-idempotent branch wrapped it in
   ``GrandstreamConnectionError``, so that handler never fired and a phone that
   DID reboot was recorded as a definite failure.
"""

from __future__ import annotations

import json

import aiohttp
import pytest

from app.adapters.grandstream.client import GrandstreamPhoneClient


class _FakeResponse:
    def __init__(self, status: int, body: str = "{}") -> None:
        self.status = status
        self._body = body
        self.content_type = "application/json"

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        return False

    async def text(self):
        return self._body

    async def json(self, **_kwargs):
        import json as _json

        return _json.loads(self._body)


class _RecordingSession:
    """Records every URL/body it is asked for; 401s (or ``stale_status``) any stale SID."""

    def __init__(self, good_sid: str, stale_status: int = 401) -> None:
        self.urls: list[str] = []
        self.bodies: list[dict | None] = []
        self._good = good_sid
        self._stale = stale_status

    def request(self, _method, url, **kwargs):
        self.urls.append(url)
        self.bodies.append(kwargs.get("data"))
        sid_ok = f"sid={self._good}" in url or (
            isinstance(kwargs.get("data"), dict) and kwargs["data"].get("sid") == self._good
        )
        return _FakeResponse(200 if sid_ok else self._stale)


def _client(session, sid="stale"):
    c = GrandstreamPhoneClient.__new__(GrandstreamPhoneClient)
    c._session = session
    c._sid = sid
    c._base_url = "http://phone.local"
    return c


@pytest.mark.asyncio
async def test_the_retry_after_login_uses_the_refreshed_sid(monkeypatch) -> None:
    """The core regression: a 401 must be retried with the NEW session id.

    Fails before the fix -- both requests carried ``sid=stale``.
    """
    session = _RecordingSession(good_sid="fresh")
    client = _client(session)

    async def _login():
        client._sid = "fresh"

    monkeypatch.setattr(client, "_login", _login)

    await client._request("GET", "/cgi-bin/config_get", include_sid=True)

    assert len(session.urls) == 2, f"expected one retry, got {session.urls}"
    assert "sid=stale" in session.urls[0]
    assert "sid=fresh" in session.urls[1], (
        f"the retry must carry the refreshed SID; got {session.urls[1]}"
    )


@pytest.mark.asyncio
async def test_a_sid_bearing_form_body_is_refreshed_too(monkeypatch) -> None:
    """``_sys_operation`` puts the sid in the BODY, not the query."""
    session = _RecordingSession(good_sid="fresh")
    client = _client(session)

    async def _login():
        client._sid = "fresh"

    monkeypatch.setattr(client, "_login", _login)

    await client._request(
        "POST", "/cgi-bin/api-sys_operation", data={"request": "REBOOT", "sid": "stale"}
    )

    assert len(session.bodies) == 2, f"expected one retry, got {session.bodies}"
    assert session.bodies[1]["sid"] == "fresh", (
        f"the retried body must carry the refreshed SID; got {session.bodies[1]}"
    )


@pytest.mark.parametrize(
    ("method", "path", "data"),
    [
        ("GET", "/cgi-bin/config_get", None),
        ("POST", "/cgi-bin/api-sys_operation", {"request": "REBOOT", "sid": "stale"}),
    ],
)
@pytest.mark.asyncio
async def test_a_session_another_logout_ended_logs_in_again(monkeypatch, method, path, data):
    """The lab GXP2170 answers 403 once another client of the same user logged out (its
    phone poll does, when it ends). The call logs in again and goes through: before, the
    undo of a key write was refused this way and the key stayed changed (2026-12-09)."""
    session = _RecordingSession(good_sid="fresh", stale_status=403)
    client = _client(session)
    logins: list[str] = []

    async def _login():
        logins.append("login")
        client._sid = "fresh"

    monkeypatch.setattr(client, "_login", _login)

    await client._request(method, path, include_sid=data is None, data=data)

    assert logins == ["login"] and len(session.urls) == 2


@pytest.mark.asyncio
async def test_a_403_after_a_fresh_login_is_an_api_error(monkeypatch) -> None:
    """A refusal the new login does not fix (a role without the right) is reported as
    the phone's 403, once, not as an expired session."""
    from app.adapters.grandstream.exceptions import GrandstreamApiError

    session = _RecordingSession(good_sid="never", stale_status=403)
    client = _client(session)

    async def _login():
        client._sid = "fresh"

    monkeypatch.setattr(client, "_login", _login)

    with pytest.raises(GrandstreamApiError) as refused:
        await client._request("GET", "/cgi-bin/config_get", include_sid=True)
    assert refused.value.status_code == 403 and len(session.urls) == 2


class _Jar:
    def __init__(self) -> None:
        self.cookies = {"session-identity": "ended", "session-role": "admin"}

    def clear(self) -> None:
        self.cookies.clear()


class _LoginSession:
    """The phone's login: it refuses the challenge with 403 while an ended session's
    cookies are sent, as the lab GXP2170 does (2026-12-09)."""

    def __init__(self) -> None:
        self.cookie_jar = _Jar()

    def post(self, url, **_kwargs):
        if self.cookie_jar.cookies:
            return _FakeResponse(403)
        if url.endswith("/cgi-bin/access"):
            return _FakeResponse(200, '{"response": "success", "body": "tok"}')
        login = {"sid": "fresh", "role": "admin", "ver": "1.0.11.106", "mac": "000b82000001"}
        return _FakeResponse(200, json.dumps({"response": "success", "body": login}))


@pytest.mark.asyncio
async def test_a_login_drops_the_ended_session_s_cookies() -> None:
    client = _client(_LoginSession(), sid="ended")
    client.host, client.username, client.password = "phone.local", "admin", "x"

    await client._login()

    assert client._sid == "fresh"


class _DroppingSession:
    """A phone that accepts the command and drops the connection as it reboots."""

    def __init__(self) -> None:
        self.calls = 0

    def request(self, _method, _url, **_kwargs):
        self.calls += 1
        raise aiohttp.ServerDisconnectedError("phone went down")


@pytest.mark.asyncio
async def test_a_dropped_connection_reaches_the_reboot_acknowledgement() -> None:
    """Fails before the fix: the drop was wrapped, so reboot() returned False
    for a phone that had in fact rebooted."""
    session = _DroppingSession()
    client = _client(session)

    with pytest.raises(aiohttp.ServerDisconnectedError):
        await client._request("POST", "/cgi-bin/api-sys_operation", data={"request": "REBOOT"})

    assert session.calls == 1, f"a mutation must be transmitted exactly once; got {session.calls}"


class _AnsweringSession:
    """A phone that answers a system operation with ``answer``, or raises it."""

    def __init__(self, answer) -> None:
        self.answer = answer
        self.calls = 0

    def request(self, _method, _url, **_kwargs):
        self.calls += 1
        if isinstance(self.answer, Exception):
            raise self.answer
        return _FakeResponse(200, self.answer)


def _phone_adapter(session):
    """The adapter, signed in to a phone behind ``session``."""
    from app.adapters.grandstream.adapter import GrandstreamAdapter

    adapter = GrandstreamAdapter("192.0.2.10", "admin", "pw", read_only=False)
    mac = adapter.add_phone("192.0.2.10", mac="00:0b:82:00:00:01")
    client = _client(session)
    client.host, client._connected = "192.0.2.10", True
    adapter._phones[mac].client = client
    return adapter, mac


_COMMANDS = pytest.mark.parametrize("command", ["reboot_phone", "factory_reset_phone"])


@_COMMANDS
@pytest.mark.parametrize(
    "answer",
    [
        '{"response": "success"}',
        aiohttp.ServerDisconnectedError("phone went down"),
        aiohttp.ClientPayloadError("cut off"),
    ],
)
async def test_a_command_the_phone_took_is_done(command, answer) -> None:
    session = _AnsweringSession(answer)
    adapter, mac = _phone_adapter(session)

    assert (await getattr(adapter, command)(mac, force=True)).success is True
    assert session.calls == 1


@_COMMANDS
@pytest.mark.parametrize(
    ("answer", "code"),
    [
        # The phone says no, or never got it: nothing was done.
        ('{"response": "error", "body": "no right"}', None),
        (aiohttp.ConnectionTimeoutError("no connection"), None),
        # Sent, and no answer that says what became of it.
        (TimeoutError(), "OUTCOME_UNKNOWN"),
        (aiohttp.SocketTimeoutError("no answer"), "OUTCOME_UNKNOWN"),
        (ConnectionResetError("reset"), "OUTCOME_UNKNOWN"),
        ("<html>please log in</html>", "OUTCOME_UNKNOWN"),
    ],
)
async def test_a_command_the_phone_did_not_take_is_never_done(command, answer, code) -> None:
    """E1505: a refusal and a timeout were both a phone that restarts."""
    session = _AnsweringSession(answer)
    adapter, mac = _phone_adapter(session)

    result = await getattr(adapter, command)(mac, force=True)

    assert (result.success, result.error_code) == (False, code)
    assert session.calls == 1
