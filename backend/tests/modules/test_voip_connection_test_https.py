# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The phone connection test signs in over HTTPS, and over plain HTTP only when allowed.

Found on the 27.01 lab GXP2170 (firmware 1.0.11.106, factory reset, 2026-12-09): the test
walked every step over plain HTTP. The phone answers HTTP with a redirect to HTTPS; the
GETs followed it, but the login's POST to ``/cgi-bin/access`` turned into a GET, so no
login was ever sent and a phone with a correct login read as "identified", never
"connected" (and its login was not saved). Every phone action already signs in over HTTPS
and uses plain HTTP only when the phone record allows it (``acknowledge_plaintext``); the
connection test now follows the same rule.
"""

from __future__ import annotations

import json
from typing import Any

import aiohttp
import pytest

from app.modules.voip import discovery

PHONE_IP = "192.168.50.21"


class _Resp:
    def __init__(self, status: int, body: Any) -> None:
        self.status = status
        self._text = body if isinstance(body, str) else json.dumps(body)

    async def text(self) -> str:
        return self._text

    async def __aenter__(self) -> _Resp:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None


class _Phone:
    """A Grandstream web interface on the schemes in ``serves``; records every request."""

    def __init__(self, serves: tuple[str, ...]) -> None:
        self.serves = serves
        self.requests: list[tuple[str, str, str | None]] = []  # method, url, Origin

    def _answer(self, method: str, url: str, headers: dict[str, str] | None) -> None:
        self.requests.append((method, url, (headers or {}).get("Origin")))
        if url.split("://", 1)[0] not in self.serves:
            raise aiohttp.ClientConnectionError("connection refused")

    def get(self, url: str, params: Any = None, headers: Any = None, **_: Any) -> _Resp:
        self._answer("GET", url, headers)
        path = url.split(PHONE_IP, 1)[1]
        answers: dict[str, _Resp] = {
            "/": _Resp(200, "<html>webapp.nocache.js</html>"),
            "/cgi-bin/api.values.get": _Resp(200, {"body": {"P67": "000b82fe5aab"}}),
            "/cgi-bin/api-get_lockout": _Resp(200, {"body": "ok"}),
            "/cgi-bin/config_get": _Resp(200, {"configs": []}),
        }
        return answers.get(path, _Resp(404, ""))

    def post(self, url: str, headers: Any = None, **_: Any) -> _Resp:
        self._answer("POST", url, headers)
        path = url.split(PHONE_IP, 1)[1]
        if path == "/cgi-bin/access":
            return _Resp(200, {"response": "success", "body": "challenge-token"})
        if path == "/cgi-bin/dologin":
            return _Resp(200, {"response": "success", "body": {"sid": "sid-1"}})
        return _Resp(404, "")

    def posts(self) -> list[tuple[str, str | None]]:
        return [(url, origin) for method, url, origin in self.requests if method == "POST"]


class _SessionCM:
    def __init__(self, phone: _Phone) -> None:
        self._phone = phone

    async def __aenter__(self) -> _Phone:
        return self._phone

    async def __aexit__(self, *exc: object) -> None:
        return None


def _serve(monkeypatch: pytest.MonkeyPatch, *serves: str) -> _Phone:
    phone = _Phone(serves)
    monkeypatch.setattr(discovery, "build_aiohttp_session", lambda **_: _SessionCM(phone))
    return phone


async def test_a_phone_on_https_is_signed_in_over_https(monkeypatch: pytest.MonkeyPatch) -> None:
    phone = _serve(monkeypatch, "https", "http")
    result = await discovery.test_phone_connection(ip=PHONE_IP, username="admin", password="pw")
    assert result["authenticated"] is True and result["status"] == "connected"
    origin = f"https://{PHONE_IP}"
    assert phone.posts() == [
        (f"{origin}/cgi-bin/access", origin),
        (f"{origin}/cgi-bin/dologin", origin),
    ]
    assert all(url.startswith("https://") for _, url, _ in phone.requests)


async def test_an_http_only_phone_is_identified_but_gets_no_login(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    phone = _serve(monkeypatch, "http")
    result = await discovery.test_phone_connection(ip=PHONE_IP, username="admin", password="pw")
    assert result["status"] == "identified" and result["authenticated"] is False
    assert result["mac_address"] and result["error"] is None
    assert "plain HTTP" in result["auth_note"]
    assert phone.posts() == []  # nothing about the login left FreeSDN


async def test_a_phone_record_that_allows_plain_http_is_signed_in_over_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    phone = _serve(monkeypatch, "http")
    result = await discovery.test_phone_connection(
        ip=PHONE_IP, username="admin", password="pw", allow_plaintext=True
    )
    assert result["authenticated"] is True
    assert [url for url, _ in phone.posts()] == [
        f"http://{PHONE_IP}/cgi-bin/access",
        f"http://{PHONE_IP}/cgi-bin/dologin",
    ]
    assert {origin for _, origin in phone.posts()} == {f"http://{PHONE_IP}"}


async def test_a_record_without_https_never_tries_it(monkeypatch: pytest.MonkeyPatch) -> None:
    phone = _serve(monkeypatch, "http")
    result = await discovery.test_phone_connection(
        ip=PHONE_IP, username="admin", password="pw", use_ssl=False, allow_plaintext=True
    )
    assert result["authenticated"] is True
    assert not any(url.startswith("https://") for _, url, _ in phone.requests)


async def test_a_phone_that_answers_neither_is_unreachable(monkeypatch: pytest.MonkeyPatch) -> None:
    phone = _serve(monkeypatch)
    result = await discovery.test_phone_connection(ip=PHONE_IP, username="admin", password="pw")
    assert result["status"] == "unreachable"
    assert result["error"] == "Connection failed (the device could not be reached)"
    assert [url.split("://")[0] for _, url, _ in phone.requests] == ["https", "http"]
