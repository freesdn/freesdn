# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A redirect is not a success (S13 follow-up).

Discovery's credential probe took any answer under 400 as "Authentication
successful", so a device that redirected (to its sign-in page, its HTTPS address,
another host) passed with credentials nobody checked. A webhook's verify took a
redirect as reachable, while delivery follows none and refuses it: the provider
showed verified and then dropped every alert.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

_REDIRECTS = [301, 302, 303, 307, 308]


class _Response:
    def __init__(self, status_code: int) -> None:
        self.status_code = status_code
        self.headers = {"server": "test-server", "location": "https://elsewhere.example/"}

    def raise_for_status(self) -> None:
        if not 200 <= self.status_code < 300:
            raise RuntimeError(f"HTTP {self.status_code}")


class _NoRows:
    def scalar_one_or_none(self) -> None:
        return None


class _Session:
    async def execute(self, _query: object) -> _NoRows:
        return _NoRows()


def _device_answers(monkeypatch: pytest.MonkeyPatch, codes: dict[str, int]) -> list[str]:
    import app.core.security_utils as su

    asked: list[str] = []

    async def _request(method: str, url: str, **_kw: Any) -> _Response:
        scheme = url.split("://", 1)[0]
        asked.append(scheme)
        return _Response(codes[scheme])

    monkeypatch.setattr(su, "safe_http_request", _request)
    return asked


async def _probe() -> Any:
    from app.api.v1.endpoints.discovery import TestCredentialRequest, test_credentials

    return await test_credentials(
        TestCredentialRequest(ip_address="192.168.1.10", username="admin", password="pw"),
        SimpleNamespace(),
        _Session(),
    )


@pytest.mark.parametrize("code", _REDIRECTS)
async def test_a_device_that_only_redirects_does_not_pass_the_credential_probe(
    monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    asked = _device_answers(monkeypatch, {"https": code, "http": code})
    result = await _probe()
    assert result.success is False
    assert f"redirect (HTTP {code})" in result.message
    assert "could not be checked" in result.message
    assert asked == ["https", "http"]


async def test_a_redirect_on_one_scheme_lets_the_other_answer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _device_answers(monkeypatch, {"https": 302, "http": 200})
    result = await _probe()
    assert result.success is True
    assert result.message == "Authentication successful via HTTP"


async def test_a_plain_success_still_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _device_answers(monkeypatch, {"https": 200, "http": 200})
    result = await _probe()
    assert result.success is True
    assert result.message == "Authentication successful via HTTPS"


@pytest.mark.parametrize("code", _REDIRECTS)
async def test_a_webhook_that_redirects_does_not_verify(
    monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    from app.services import notification as nt

    async def _request(method: str, url: str, **_kw: Any) -> _Response:
        return _Response(code)

    monkeypatch.setattr(nt, "safe_http_request", _request)
    ok, message = await nt.WebhookProvider({"url": "https://hooks.example.com/abc"}).verify()
    assert ok is False
    assert f"redirect (HTTP {code})" in message
