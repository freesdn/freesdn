# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The SAML connection test follows a redirect as the sign-in would.

It sent one HEAD and took the answer under 500 as "reachable", a redirect included:
whatever the redirect pointed to was never asked (security review, S13, Low). It now
follows redirects one hop at a time, each through the same SSRF check, and reports
the answer at the end, naming the host it reached.
"""

from __future__ import annotations

from types import SimpleNamespace

import httpx
import pytest

from app.services import sso
from app.services.sso import SSOService

SSO_URL = "https://idp.example.com/saml/sso"


def _svc() -> SSOService:
    return SSOService.__new__(SSOService)


def _provider() -> SimpleNamespace:
    return SimpleNamespace(
        oidc_issuer=None, oidc_discovery_url=None, saml_sso_url=SSO_URL, saml_slo_url=None
    )


def _answers(monkeypatch: pytest.MonkeyPatch, answers: dict[str, object]) -> list[str]:
    asked: list[str] = []

    async def request(method: str, url: str, **_kw: object) -> httpx.Response:
        asked.append(url)
        found = answers[url]
        if isinstance(found, Exception):
            raise found
        status, location = found if isinstance(found, tuple) else (found, None)
        headers = {"location": location} if location else {}
        return httpx.Response(status, headers=headers, request=httpx.Request(method, url))

    monkeypatch.setattr(sso, "safe_http_request", request)
    return asked


async def test_a_redirect_is_followed_to_the_answer(monkeypatch) -> None:
    asked = _answers(
        monkeypatch,
        {
            SSO_URL: (302, "/login?x=1"),
            "https://idp.example.com/login?x=1": (302, "https://login.example.net/s"),
            "https://login.example.net/s": 200,
        },
    )

    result = await _svc()._test_saml(_provider())

    assert asked[-1] == "https://login.example.net/s"
    assert result.success is True
    assert result.message == "SAML endpoint reachable (redirected to login.example.net)"


async def test_a_redirect_to_an_address_that_fails_is_not_reachable(monkeypatch) -> None:
    _answers(
        monkeypatch,
        {SSO_URL: (302, "https://portal.example.net/"), "https://portal.example.net/": 503},
    )

    result = await _svc()._test_saml(_provider())

    assert result.success is False
    assert "503" in result.message


async def test_a_redirect_to_a_blocked_address_is_not_reachable(monkeypatch) -> None:
    _answers(
        monkeypatch,
        {
            SSO_URL: (302, "http://169.254.169.254/"),
            "http://169.254.169.254/": ValueError("blocked"),
        },
    )

    result = await _svc()._test_saml(_provider())

    assert result.success is False
    assert result.message.startswith("A redirect of the SAML URL blocked (SSRF)")


async def test_endless_redirects_are_not_reachable(monkeypatch) -> None:
    _answers(monkeypatch, {SSO_URL: (302, SSO_URL)})

    result = await _svc()._test_saml(_provider())

    assert result.success is False
    assert "redirects more than" in result.message


async def test_a_plain_answer_needs_no_redirect(monkeypatch) -> None:
    asked = _answers(monkeypatch, {SSO_URL: 200})

    result = await _svc()._test_saml(_provider())

    assert asked == [SSO_URL]
    assert (result.success, result.message) == (True, "SAML endpoint reachable")


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
async def test_a_redirect_without_an_address_is_not_reachable(monkeypatch, status) -> None:
    """12-17 evening logic review (Medium): a 302 without Location was read as
    reachable, though a browser's sign-in stops there."""
    _answers(monkeypatch, {SSO_URL: (302, "/next"), "https://idp.example.com/next": status})

    result = await _svc()._test_saml(_provider())

    assert result.success is False
    assert result.message == (
        f"SAML endpoint redirects ({status}) without an address (redirected to idp.example.com)"
    )
