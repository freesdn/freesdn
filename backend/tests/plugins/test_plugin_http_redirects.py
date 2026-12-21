# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The plugin SDK's HTTP client raises on a redirect (S13-8).

The SDK follows no redirect, so a 3xx is no answer from the vendor. The shipped sync
plugins (librenms, snipe-it, netbox, zabbix) took any answer under 400 as done: an
empty 302 to a write counted as a device or asset added and cleared the failure alert.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from app.plugins.sdk import PluginHTTPClient, PluginHTTPRedirectError


def _answering(monkeypatch: pytest.MonkeyPatch, answer: httpx.Response) -> list[str]:
    asked: list[str] = []

    async def fake(method: str, url: str, **kwargs: Any) -> httpx.Response:
        asked.append(f"{method} {url} follow={kwargs.get('follow_redirects')}")
        return answer

    monkeypatch.setattr("app.core.security_utils.safe_http_request", fake)
    return asked


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
async def test_a_redirect_is_no_answer(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    location = "https://user:secret@elsewhere.example/login"
    asked = _answering(monkeypatch, httpx.Response(code, headers={"location": location}))

    with pytest.raises(PluginHTTPRedirectError, match=f"HTTP {code}") as raised:
        await PluginHTTPClient("librenms-sync", "1.0").post(
            "https://librenms.example/api/v0/devices", json={"hostname": "x"}
        )

    assert "secret" not in str(raised.value) and "elsewhere" not in str(raised.value)
    assert asked == ["POST https://librenms.example/api/v0/devices follow=False"]


@pytest.mark.parametrize("code", [200, 201, 204, 404, 500])
async def test_other_answers_reach_the_plugin(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    _answering(monkeypatch, httpx.Response(code, json={"ok": code < 300}))

    response = await PluginHTTPClient("librenms-sync", "1.0").get("https://librenms.example/")

    assert response.status_code == code
