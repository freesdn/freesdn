# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An endpoint names a certificate that was not accepted (SORT E88).

The TLS library's own words are hidden in a reply, because they read as a credential
name before a colon. The reply is given the exception instead of its text, so it says
in fixed words what is wrong with the certificate. A text with a login stays hidden.
"""

from __future__ import annotations

import ssl
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI, HTTPException

from app.adapters.exceptions import AdapterConnectionError
from app.api.v1.endpoints import controllers, network
from app.core import http_client
from app.core.middleware import setup_exception_handlers
from app.core.url_secrets import REPLY_TEXT_HIDDEN, reply_text
from app.modules.ai.tools import TOOL_REGISTRY, AITool
from app.plugins import supervision
from app.plugins.bridges import PluginAIBridge

_NAMED = "The TLS certificate was not accepted (it is self-signed)."
_LOGIN_URL = "https://root:hunter2@10.0.0.5"


def _raise_as_httpx(request: httpx.Request | None = None) -> None:
    """A self-signed certificate as httpx reports it: its own error, raised while the
    TLS library's is handled."""
    failure = ssl.SSLCertVerificationError(
        1,
        "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
        "self-signed certificate (_ssl.c:1032)",
    )
    failure.verify_code = 18
    try:
        raise failure
    except ssl.SSLError as exc:
        raise httpx.ConnectError(str(exc), request=request) from exc


def _raise_as_adapter() -> None:
    try:
        _raise_as_httpx()
    except httpx.ConnectError as exc:
        raise AdapterConnectionError(f"Connection failed: {exc}") from exc


async def _handled_message(fail: Any) -> tuple[int, str]:
    """What the app-level handlers answer for a route that lets ``fail`` through."""
    app = FastAPI()
    setup_exception_handlers(app)

    @app.get("/device")
    async def device() -> None:
        fail()

    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/device")
    return response.status_code, response.json()["error"]["message"]


async def test_an_adapter_error_no_route_caught_names_the_certificate() -> None:
    assert await _handled_message(_raise_as_adapter) == (502, _NAMED)


async def test_the_storage_page_names_the_certificate(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Appliance:
        async def __aenter__(self) -> None:
            _raise_as_adapter()

        async def __aexit__(self, *_: Any) -> None:
            return None

    ctrl = SimpleNamespace(id=uuid4(), type="truenas", name="nas", host="nas.lab")
    monkeypatch.setattr(
        controllers, "_get_controller_and_adapter", AsyncMock(return_value=(ctrl, _Appliance()))
    )

    with pytest.raises(HTTPException) as answered:
        await controllers.get_controller_storage(ctrl.id, None, None)  # type: ignore[arg-type]

    assert answered.value.status_code == 502
    assert answered.value.detail == f"TrueNAS unreachable: {_NAMED}"


async def _refused_delete(monkeypatch: pytest.MonkeyPatch, fail: Any) -> dict[str, Any]:
    """The reply to an SSID delete whose controller could not be opened."""
    wifi = SimpleNamespace(
        controller_id=uuid4(), site_id=uuid4(), wifi_metadata={}, ssid="net", external_id="net-1"
    )
    ctrl = SimpleNamespace(id=wifi.controller_id)
    session = MagicMock()
    session.execute = AsyncMock(
        return_value=MagicMock(scalar_one_or_none=MagicMock(return_value=ctrl))
    )
    monkeypatch.setattr(
        network, "_get_adapter_for_controller", AsyncMock(side_effect=lambda _ctrl: fail())
    )

    async def push() -> None:
        await network._push_wifi_to_controller(session, wifi, action="delete", raise_refusal=True)

    remove, body = await network._delete_on_controller(push, "SSID", local_only=False)
    assert remove is False
    return body


async def test_a_refused_delete_names_the_certificate(monkeypatch: pytest.MonkeyPatch) -> None:
    """The refusal keeps its reason as text, so the text itself has to name it."""
    body = await _refused_delete(monkeypatch, _raise_as_adapter)

    assert body["controller_warning"] == f"controller write failed (delete): {_NAMED}"
    assert _NAMED in body["reason"]


async def test_a_followed_redirect_names_the_certificate(monkeypatch: pytest.MonkeyPatch) -> None:
    """That error is raised with no link to the failure under it, so only its text can."""

    async def resolve(*_args: Any, **_kwargs: Any) -> list[str]:
        return ["192.0.2.10"]

    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/apply":
            return httpx.Response(303, headers={"location": "/done"})
        _raise_as_httpx(request)
        raise AssertionError("not reached")

    monkeypatch.setattr(http_client, "checked_addresses", resolve)
    transport = http_client._CheckedProxyTransport(
        proxy="socks5://127.0.0.1:1", pin=True, allow_loopback=False
    )
    monkeypatch.setattr(transport, "_inner", lambda _host: httpx.MockTransport(answer))

    async with http_client.build_async_client(transport=transport) as client:
        with pytest.raises(http_client.FollowedHopNotReached) as raised:
            await client.post("https://dev.test/apply", follow_redirects=True)

    assert raised.value.__cause__ is None and raised.value.__context__ is None
    assert reply_text(raised.value) == (
        f"dev.test: the next hop of a redirect could not be reached ({_NAMED})"
    )


async def test_a_quarantined_plugin_tool_names_the_certificate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The quarantine quotes the last failure, which supervision keeps as text."""
    monkeypatch.setattr(supervision, "supervisor", supervision.PluginSupervisor())
    bridge, owner = PluginAIBridge(), object()

    async def handler(**_kwargs: Any) -> dict[str, Any]:
        _raise_as_httpx()
        return {}

    tool = AITool(
        name="t", description="d", parameters={}, handler=handler, permission="cameras:read"
    )
    try:
        bridge.register_plugin_tool("tlsprobe", tool, owner=owner)
        bridge.publish_owner("tlsprobe", owner)
        call = TOOL_REGISTRY["plugin_tlsprobe_t"].handler
        for _ in range(supervision.PluginSupervisor.FAILURE_THRESHOLD):
            assert "internal error" in (await call())["error"]
        answer = await call()
    finally:
        bridge.unregister_plugin_tools("tlsprobe")

    assert answer["retryable"] is False
    assert f"ConnectError: {_NAMED}" in answer["error"]


async def test_a_text_with_a_login_stays_hidden(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail() -> None:
        raise AdapterConnectionError(f"Cannot connect to {_LOGIN_URL}")

    assert await _handled_message(fail) == (502, REPLY_TEXT_HIDDEN)
    body = await _refused_delete(monkeypatch, fail)
    assert body["controller_warning"] == body["reason"] == REPLY_TEXT_HIDDEN
