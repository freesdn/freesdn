# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An OpenWrt router whose certificate is not accepted says so (SORT E88).

The adapter made its results' texts with ``str(exc)``: the exception's type was lost, and
a reply hid the TLS library's words ("certificate verify failed: ..."). The failures here
come through the real client, from the HTTP transport up.
"""

from __future__ import annotations

import json
import ssl
import time
from collections.abc import AsyncIterator, Callable
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException

from app.adapters.apply_context import apply_window
from app.adapters.openwrt import client as openwrt_client
from app.adapters.openwrt.adapter import OpenWRTAdapter
from app.core.url_secrets import REPLY_TEXT_HIDDEN, reply_text
from app.services.adapter_openwrt import GatewayOpenWrtService

NAMED = "The TLS certificate was not accepted (it is self-signed)."

Answer = Callable[[httpx.Request], httpx.Response]
Connect = Callable[[Answer], OpenWRTAdapter]


def _not_accepted(request: httpx.Request) -> httpx.Response:
    """A failed handshake as httpx raises it: httpcore words the TLS library's error
    with ``from None``, so only the context links the two."""
    failure = ssl.SSLCertVerificationError(
        1,
        "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
        "self-signed certificate (_ssl.c:1032)",
    )
    failure.verify_code = 18
    try:
        raise failure
    except ssl.SSLError as exc:
        raise httpx.ConnectError(str(exc), request=request) from None


@pytest.fixture
async def router(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Connect]:
    """An adapter whose client talks to ``answer`` instead of the network."""
    adapters: list[OpenWRTAdapter] = []

    def _connect(answer: Answer) -> OpenWRTAdapter:
        def _build(**kwargs: Any) -> httpx.AsyncClient:
            return httpx.AsyncClient(
                base_url=kwargs["base_url"], transport=httpx.MockTransport(answer)
            )

        monkeypatch.setattr(openwrt_client, "build_async_client", _build)
        adapter = OpenWRTAdapter(host="192.0.2.1", username="root", password="x", verify_ssl=True)
        adapters.append(adapter)
        return adapter

    yield _connect
    for adapter in adapters:
        await adapter.disconnect()


def _signed_in(adapter: OpenWRTAdapter) -> OpenWRTAdapter:
    """``adapter`` with an open session, so the next call is the one that fails."""
    api = adapter._api
    api._client = openwrt_client.build_async_client(base_url=api.base_url)
    api._session_id = "a" * 32
    api._session_time = time.monotonic()
    return adapter


async def _device_info_reply(monkeypatch: pytest.MonkeyPatch, adapter: OpenWRTAdapter) -> Any:
    """What the OpenWrt tab's device info answers when the router cannot be read."""
    service = GatewayOpenWrtService.__new__(GatewayOpenWrtService)

    async def _controller(*_args: Any, **_kwargs: Any) -> Any:
        return SimpleNamespace(id=uuid4())

    async def _adapter(_controller: Any) -> OpenWRTAdapter:
        return adapter

    monkeypatch.setattr(service, "_resolve_controller_or_gateway", _controller)
    monkeypatch.setattr(service, "_get_adapter", _adapter)
    with pytest.raises(HTTPException) as raised:
        await service.get_device_info(uuid4(), uuid4())
    assert raised.value.status_code == 502
    return raised.value.detail


async def test_a_connection_test_names_the_certificate(router: Connect) -> None:
    result = await router(_not_accepted).test_connection()

    assert not result.success
    assert result.error == NAMED
    assert reply_text(result.error) == NAMED


async def test_a_live_read_s_reply_names_the_certificate(
    router: Connect, monkeypatch: pytest.MonkeyPatch
) -> None:
    adapter = _signed_in(router(_not_accepted))

    assert await _device_info_reply(monkeypatch, adapter) == NAMED


async def test_a_longer_text_names_the_certificate_and_is_not_hidden(router: Connect) -> None:
    adapter = _signed_in(router(_not_accepted))
    health = await adapter.health_check()
    ping = await adapter._diagnostic("Ping", "192.0.2.9", adapter._api.get_board_info)

    assert reply_text(health.error) == f"Health check failed: {NAMED}"
    assert reply_text(ping.error) == f"Ping failed: {NAMED}"


async def test_a_reload_that_met_the_certificate_says_so(router: Connect) -> None:
    """The client stores a failed reload's reason as text (``reload_skipped``), and the
    write that asked for it, or a service restart, shows that text later."""

    def _answer(request: httpx.Request) -> httpx.Response:
        call = json.loads(request.content)
        if call["params"][2] in ("reload", "init"):
            return _not_accepted(request)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": call["id"], "result": [0, {}]})

    adapter = _signed_in(router(_answer))
    with apply_window():
        route = await adapter.create_static_route({"network": "10.9.0.0/24", "gateway": "10.0.0.1"})
        restart = await adapter.restart_service("dnsmasq")

    assert route.success  # committed before the reload
    assert f"the network was not reloaded ({NAMED})" in (route.message or "")
    assert reply_text(restart.error) == f"Could not restart dnsmasq: {NAMED}"


async def test_a_login_in_the_error_is_still_hidden(
    router: Connect, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _refused(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connect to https://root:hunter2@10.0.0.5 failed", request=request)

    adapter = _signed_in(router(_refused))

    assert await _device_info_reply(monkeypatch, adapter) == REPLY_TEXT_HIDDEN


async def test_another_failure_reads_as_before(router: Connect) -> None:
    def _refused(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection refused", request=request)

    result = await _signed_in(router(_refused)).get_interfaces()

    assert result.error == "OpenWRT request failed: Connection refused"
