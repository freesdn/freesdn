# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A hypervisor or storage appliance whose certificate is not accepted says so (SORT E88).

The transport raises the failure as httpx does, and the adapters' own clients carry it to
the result or the reply. A text that holds a login is still hidden.
"""

from __future__ import annotations

import ssl
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException

from app.adapters.exceptions import AdapterConnectionError
from app.adapters.proxmox import client as proxmox_client
from app.adapters.proxmox.adapter import ProxmoxAdapter
from app.adapters.truenas import client as truenas_client
from app.adapters.truenas.adapter import TrueNASAdapter
from app.core.url_secrets import REPLY_TEXT_HIDDEN, reply_text
from app.modules.hypervisor import api as hypervisor_api

SELF_SIGNED = "The TLS certificate was not accepted (it is self-signed)."


def _failure() -> ssl.SSLCertVerificationError:
    failure = ssl.SSLCertVerificationError(
        1,
        "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
        "self-signed certificate (_ssl.c:1032)",
    )
    failure.verify_code = 18
    return failure


def _not_accepted(request: httpx.Request) -> httpx.Response:
    try:
        raise _failure()
    except ssl.SSLError as exc:
        # httpcore words the library's failure this way: only the context keeps it.
        raise httpx.ConnectError(str(exc), request=request) from None


def _refused(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("Connection refused", request=request)


def _builder(answer: Callable[[httpx.Request], httpx.Response]) -> Callable[..., Any]:
    def build(**kwargs: Any) -> httpx.AsyncClient:
        return httpx.AsyncClient(**{**kwargs, "transport": httpx.MockTransport(answer)})

    return build


def _truenas(monkeypatch: pytest.MonkeyPatch, answer: Callable[..., httpx.Response]) -> Any:
    """The adapter on its REST client, whose requests ``answer`` takes."""
    monkeypatch.setattr(truenas_client, "build_async_client", _builder(answer))
    adapter = TrueNASAdapter(host="192.0.2.50", api_key="k")
    adapter._api = truenas_client.TrueNASClient(host="192.0.2.50", api_key="k")
    return adapter


async def test_a_truenas_connection_test_names_the_certificate(monkeypatch) -> None:
    result = await _truenas(monkeypatch, _not_accepted).test_connection()
    assert result.success is False
    assert result.error_code == "UNREACHABLE"
    assert result.error == f"TrueNAS unreachable: {SELF_SIGNED}"
    assert reply_text(result.error) == result.error


async def test_a_truenas_status_names_the_certificate(monkeypatch) -> None:
    adapter = _truenas(monkeypatch, _not_accepted)
    # Open client, no request yet: the appliance's certificate changed since.
    adapter._api._client = truenas_client.build_async_client(base_url=adapter._api.base_url)
    try:
        status = await adapter.get_device_status("ignored")
    finally:
        await adapter.disconnect()
    assert status == {"status": "unreachable", "error": SELF_SIGNED}


async def test_another_truenas_failure_keeps_its_words(monkeypatch) -> None:
    result = await _truenas(monkeypatch, _refused).test_connection()
    assert result.error.startswith("TrueNAS unreachable: TrueNAS GET ")
    assert result.error.endswith(" failed: Connection refused")


async def test_a_proxmox_login_names_the_certificate(monkeypatch) -> None:
    monkeypatch.setattr(proxmox_client, "build_async_client", _builder(_not_accepted))
    monkeypatch.setattr(proxmox_client, "_reachability", proxmox_client._ReachabilityTracker())
    adapter = ProxmoxAdapter(host="192.0.2.51", username="root", password="pw")
    with pytest.raises(AdapterConnectionError) as caught:
        await adapter.connect()
    assert reply_text(str(caught.value)) == REPLY_TEXT_HIDDEN
    assert reply_text(caught.value) == SELF_SIGNED


async def _dashboard_reply(monkeypatch: pytest.MonkeyPatch, error: Exception) -> HTTPException:
    async def _controller(*_args: Any) -> Any:
        return SimpleNamespace(id=uuid4())

    async def _fails(_service: Any, _controller: Any) -> Any:
        raise error

    monkeypatch.setattr(hypervisor_api, "_get_controller", _controller)
    monkeypatch.setattr(hypervisor_api.HypervisorService, "get_dashboard", _fails)
    with pytest.raises(HTTPException) as caught:
        await hypervisor_api.get_dashboard(uuid4(), session=None, current_user=None)
    assert caught.value.status_code == 502
    return caught.value


async def test_a_hypervisor_reply_names_the_certificate(monkeypatch) -> None:
    failure = _failure()
    error = ConnectionError(f"Proxmox is unavailable: {failure}")
    error.__cause__ = failure
    assert (await _dashboard_reply(monkeypatch, error)).detail == SELF_SIGNED


async def test_a_hypervisor_reply_still_hides_a_login(monkeypatch) -> None:
    error = ConnectionError("Proxmox at https://root:hunter2@10.0.0.5 is unavailable")
    assert (await _dashboard_reply(monkeypatch, error)).detail == REPLY_TEXT_HIDDEN
