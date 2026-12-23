# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A controller whose certificate is not accepted is named in the result, the probe's
record and the reply (SORT E88): UniFi and Omada through their real clients, the site
check of a UniFi change, and a webhook delivery. A text with a login stays hidden."""

from __future__ import annotations

import ssl
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException

from app.adapters.omada import client as omada_client
from app.adapters.omada.adapter import OmadaAdapter
from app.adapters.unifi.adapter import UniFiAdapter
from app.core.url_secrets import REPLY_TEXT_HIDDEN, reply_text
from app.services.adapter_unifi_devices import GatewayUniFiDevicesService
from app.services.webhooks import PersistentWebhookService
from app.tasks import sync as sync_tasks

NAMED = "The TLS certificate was not accepted (it is self-signed)."
Handler = Callable[[httpx.Request], httpx.Response]


def _not_accepted(request: httpx.Request | None = None) -> httpx.Response:
    """What httpx raises for a self-signed certificate: its own error, linked to the TLS
    library's only by its context."""
    failure = ssl.SSLCertVerificationError(
        1,
        "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
        "self-signed certificate (_ssl.c:1032)",
    )
    failure.verify_code = 18
    try:
        raise failure
    except ssl.SSLCertVerificationError as exc:
        raise httpx.ConnectError(str(exc), request=request) from None


def _quotes_a_login(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("Cannot reach https://root:hunter2@10.0.0.5", request=request)


async def _unifi(handler: Handler) -> UniFiAdapter:
    adapter = UniFiAdapter(
        host="192.0.2.41", username="admin", password="x", port=443, verify_ssl=True
    )
    await adapter._api._client.aclose()
    adapter._api._client = httpx.AsyncClient(
        base_url=adapter._api.base_url, transport=httpx.MockTransport(handler)
    )
    return adapter


@pytest.fixture
def omada(monkeypatch: pytest.MonkeyPatch) -> OmadaAdapter:
    def _build(*, base_url: str, **_: Any) -> httpx.AsyncClient:
        return httpx.AsyncClient(base_url=base_url, transport=httpx.MockTransport(_not_accepted))

    monkeypatch.setattr(omada_client, "build_async_client", _build)
    return OmadaAdapter("omada.invalid", "admin", "x", verify_ssl=True, site_id="s1", max_retries=1)


async def test_unifi_results_name_the_certificate() -> None:
    adapter = await _unifi(_not_accepted)
    tested = await adapter.test_connection()
    assert (tested.success, tested.error) == (False, f"Connection failed: {NAMED}")
    assert reply_text(tested.error) == tested.error

    read = await adapter.get_vlans()
    assert (read.success, read.error) == (False, f"Failed to get VLANs: {NAMED}")


async def test_omada_results_name_the_certificate(omada: OmadaAdapter) -> None:
    tested = await omada.test_connection()
    assert (tested.success, tested.error, tested.message) == (False, NAMED, NAMED)
    assert tested.error_code == "CONNECTION_FAILED"

    # Through _fail_from_exception: its stable error and code stay as they were.
    read = await omada.get_dhcp_server_status()
    assert (read.error, read.error_code) == ("controller_unreachable", "CONNECTION_ERROR")
    assert read.message == NAMED


async def test_the_health_probe_records_the_certificate() -> None:
    reason = await sync_tasks._probe_controller(await _unifi(_not_accepted))
    # The class name stays in front: the unreachable event takes only that part.
    assert reason == f"AdapterConnectionError: {NAMED}"


async def test_a_change_whose_site_check_fails_names_the_certificate() -> None:
    service = object.__new__(GatewayUniFiDevicesService)
    ctrl = SimpleNamespace(site_mappings={})
    with pytest.raises(HTTPException) as refused:
        await service._verify_unifi_site_owned(ctrl, await _unifi(_not_accepted), "default")
    assert refused.value.status_code == 502
    assert refused.value.detail == f"could not list UniFi sites to verify site='default': {NAMED}"


async def test_a_webhook_delivery_names_the_certificate(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _post(*_: Any, **__: Any) -> httpx.Response:
        return _not_accepted()

    monkeypatch.setattr("app.core.security_utils.safe_http_request", _post)
    webhook = SimpleNamespace(
        enabled=True,
        secret=None,
        url="https://hooks.example.com/in",
        verify_ssl=True,
        failure_count=0,
        retry_count=0,
        max_retries=0,
    )
    session = MagicMock(flush=AsyncMock(), refresh=AsyncMock())
    delivery = await PersistentWebhookService.dispatch_webhook(
        session, uuid4(), "webhook.test", {"id": "1"}, _webhook=webhook
    )
    assert delivery.error_message == NAMED


async def test_a_text_with_a_login_is_still_hidden() -> None:
    adapter = await _unifi(_quotes_a_login)
    tested = await adapter.test_connection()
    assert tested.success is False
    assert reply_text(tested.error) == REPLY_TEXT_HIDDEN

    service = object.__new__(GatewayUniFiDevicesService)
    with pytest.raises(HTTPException) as refused:
        await service._verify_unifi_site_owned(
            SimpleNamespace(site_mappings={}), await _unifi(_quotes_a_login), "default"
        )
    assert refused.value.detail == REPLY_TEXT_HIDDEN
