# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A certificate that was not accepted is named in a MikroTik result (SORT E88).

The adapter's results and the services' replies are given the exception, so the fixed
words come from its type. The router's client answers a failed connection in words of
its own, which hold nothing to hide and are shown as they are: the first test holds
that its error still leads to the TLS failure. The others give the adapter and the
service the HTTP library's error itself.
"""

from __future__ import annotations

import ssl
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi import HTTPException

from app.adapters.exceptions import AdapterConnectionError
from app.adapters.mikrotik.client import MikroTikClient
from app.core.tls_errors import tls_verify_failure
from app.core.url_secrets import REPLY_TEXT_HIDDEN, reply_text
from app.services.adapter_mikrotik_firewall import _verify_target_owned
from tests.adapters.test_mikrotik_adapter_fixes import _make_adapter_with_mock_api

SENTENCE = "The TLS certificate was not accepted (it is self-signed)."
LOGIN = "https://root:hunter2@10.0.0.5"
FILTER_RULE = "mikrotik.firewall.filter_rule"


async def _not_accepted(*_args: Any, **_kwargs: Any) -> Any:
    """Fails as httpx does: its own error, raised while the TLS library's is handled."""
    failure = ssl.SSLCertVerificationError(
        1,
        "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
        "self-signed certificate (_ssl.c:1032)",
    )
    failure.verify_code = 18
    try:
        raise failure
    except ssl.SSLError as exc:
        raise httpx.ConnectError(str(exc)) from exc


async def test_the_clients_own_error_leads_to_the_tls_failure() -> None:
    client = MikroTikClient("192.0.2.1", "admin", "pw", verify_ssl=True)
    client._client = httpx.AsyncClient(
        base_url=client.base_url, transport=httpx.MockTransport(_not_accepted)
    )
    with pytest.raises(AdapterConnectionError) as caught:
        await client.get_system_resource()
    assert tls_verify_failure(caught.value) == SENTENCE

    adapter, _api = _make_adapter_with_mock_api()
    adapter._api = client
    result = await adapter.test_connection()
    assert result.success is False
    assert reply_text(result.error) == result.error != REPLY_TEXT_HIDDEN


async def test_a_connection_test_and_a_read_name_the_certificate() -> None:
    adapter, api = _make_adapter_with_mock_api()
    api.connect = AsyncMock()
    api.get_system_resource = _not_accepted
    api.get_interfaces = _not_accepted

    tested = await adapter.test_connection()
    read = await adapter.get_interfaces()

    assert reply_text(tested.error) == f"Connection failed: {SENTENCE}"
    assert reply_text(read.error) == SENTENCE


async def test_a_write_that_failed_names_the_certificate(monkeypatch: pytest.MonkeyPatch) -> None:
    """The texts made after the ``except``: a failed write's, and the last retry's."""
    adapter, api = _make_adapter_with_mock_api()
    api.get_firewall_address_lists = _not_accepted
    alias = await adapter.delete_alias(name="guests")
    assert reply_text(alias.error).startswith("Failed to delete alias 'guests': ")
    assert SENTENCE in reply_text(alias.error)

    monkeypatch.setattr("app.adapters.mikrotik.adapter.asyncio.sleep", AsyncMock())
    sent: list[dict[str, Any]] = []

    async def _update(_sid: str, data: dict[str, Any], **_kwargs: Any) -> Any:
        sent.append(data)
        return [] if len(sent) == 1 else await _not_accepted()

    api.get_services = AsyncMock(return_value=[{".id": "*1", "name": "www", "disabled": "false"}])
    api.update_service = _update
    restart = await adapter.restart_service("www")
    assert len(sent) == 4
    said = reply_text(restart.error)
    assert said.startswith("The www service ")
    assert said.endswith(f"The last answer: {SENTENCE}")


async def test_a_scopes_failed_row_names_the_certificate() -> None:
    adapter, api = _make_adapter_with_mock_api()
    api.get_dhcp_servers = AsyncMock(
        return_value=[
            {
                ".id": "*S1",
                "name": "FreeSdn_ether1",
                "interface": "ether1",
                "address-pool": "FreeSdn_ether1_pool",
            }
        ]
    )
    api.delete_dhcp_server = _not_accepted
    api.get_ip_pools = AsyncMock(return_value=[])
    api.get_dhcp_networks = AsyncMock(return_value=[])

    result = await adapter.delete_dhcp_scope("ether1")

    assert result.success is False
    assert [(row["kind"], row["error"]) for row in result.data["deleted"]] == [("server", SENTENCE)]


async def test_the_ownership_check_names_the_certificate() -> None:
    _adapter, api = _make_adapter_with_mock_api()
    api.get_firewall_filter_rules = _not_accepted
    with pytest.raises(HTTPException) as refused:
        await _verify_target_owned(api, FILTER_RULE, "*1")
    assert refused.value.status_code == 502
    assert refused.value.detail == (
        f"The router's list of firewall rules could not be read, so nothing was changed: {SENTENCE}"
    )


async def test_a_text_with_a_login_is_still_hidden() -> None:
    adapter, api = _make_adapter_with_mock_api()
    api.get_interfaces = AsyncMock(side_effect=httpx.ConnectError(f"cannot reach {LOGIN}"))
    api.get_firewall_filter_rules = api.get_interfaces

    read = await adapter.get_interfaces()
    with pytest.raises(HTTPException) as refused:
        await _verify_target_owned(api, FILTER_RULE, "*1")

    assert reply_text(read.error) == REPLY_TEXT_HIDDEN
    assert refused.value.detail == REPLY_TEXT_HIDDEN
