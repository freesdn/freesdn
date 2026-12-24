# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A certificate that was not accepted is named by the VoIP, camera, door and AI paths
(SORT E88).

The operator read "The error text is hidden" instead: the library's own words look like
a credential, and the exception's type, which says what they are, was dropped on the way
to the reply. Each test fails a client the way its HTTP library does and reads what the
operator would. FreePBX keeps only the exception's class name for a connection error; for
this one the fixed words follow it.
"""

from __future__ import annotations

import ssl
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import aiohttp
import httpx
import pytest
from fastapi import HTTPException

from app.adapters.freepbx.adapter import FreePBXAdapter
from app.adapters.grandstream import adapter as grandstream
from app.adapters.unifi_protect import adapter as protect
from app.core.url_secrets import REPLY_TEXT_HIDDEN, reply_text

SENTENCE = "The TLS certificate was not accepted (it is self-signed)."
LOGIN = "https://root:hunter2@10.0.0.5"


def _failure() -> ssl.SSLCertVerificationError:
    failure = ssl.SSLCertVerificationError(
        1,
        "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
        "self-signed certificate (_ssl.c:1032)",
    )
    failure.verify_code = 18
    return failure


def _httpx_refuses(*_args: Any, **_kwargs: Any) -> Any:
    try:
        raise _failure()
    except ssl.SSLError as exc:
        raise httpx.ConnectError(str(exc)) from None


def _aiohttp_refuses(*_args: Any, **_kwargs: Any) -> Any:
    try:
        raise _failure()
    except ssl.SSLError as exc:
        key: Any = SimpleNamespace(host="192.0.2.1", port=443, ssl=True, is_ssl=True)
        raise aiohttp.ClientConnectorCertificateError(key, exc) from exc


def _aiohttp_drops(*_args: Any, **_kwargs: Any) -> Any:
    raise aiohttp.ClientPayloadError("the answer was cut off")


def _client(**kwargs: Any) -> httpx.AsyncClient:
    """The adapter's HTTP client, on a transport whose every connection is refused."""
    return httpx.AsyncClient(
        base_url=kwargs.get("base_url", ""), transport=httpx.MockTransport(_httpx_refuses)
    )


async def test_the_protect_connection_test_names_the_certificate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(protect, "build_async_client", _client)
    result = await protect.UniFiProtectAdapter("192.0.2.1", "admin", "pw").test_connection()
    assert result.success is False
    assert reply_text(result.error) == SENTENCE


@pytest.mark.parametrize("read", ["list_extensions", "list_trunks"])
async def test_a_freepbx_read_names_the_certificate_and_nothing_else(
    monkeypatch: pytest.MonkeyPatch, read: str
) -> None:
    """The extension list fails with the API's error class, the trunk list with the
    connection's: the two go through different halves of ``_safe_error``."""
    monkeypatch.setattr("app.adapters.freepbx.rest_client.REST_RETRY_DELAY", 0)
    pbx = FreePBXAdapter(host="192.0.2.1", username="admin", password="pw")
    pbx._rest._connected = pbx._rest._api_available = True

    pbx._rest._session = SimpleNamespace(get=_aiohttp_refuses)  # type: ignore[assignment]
    refused = await getattr(pbx, read)()
    pbx._rest._session = SimpleNamespace(get=_aiohttp_drops)  # type: ignore[assignment]
    dropped = await getattr(pbx, read)()

    if read == "list_trunks":
        assert dropped.error == "FreePBXError: FreePBXConnectionError"
        assert reply_text(refused.error) == f"{dropped.error}: {SENTENCE}"
    else:
        assert dropped.error.endswith("the answer was cut off")
        assert reply_text(refused.error) == SENTENCE


async def test_a_refused_firmware_download_names_the_certificate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(grandstream, "build_async_client", _client)
    phones = grandstream.GrandstreamAdapter(
        host="192.0.2.1", username="admin", password="pw", read_only=False
    )
    result = await phones.firmware_upgrade(
        "00:0b:82:aa:bb:cc", "https://fw.example.test/fw.bin", "0" * 64
    )
    assert reply_text(result.error) == f"Firmware download failed: {SENTENCE}"


async def test_a_door_that_could_not_be_locked_names_the_certificate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import app.modules.access_control.api as api
    from app.modules.access_control.service import AccessControlService

    service = AccessControlService.__new__(AccessControlService)
    door = SimpleNamespace(site_id=uuid4(), door_number=1)
    controller = SimpleNamespace(lock_door=_httpx_refuses)
    monkeypatch.setattr(service, "get_door", AsyncMock(return_value=door))
    monkeypatch.setattr(service, "_get_door_adapter", AsyncMock(return_value=controller))
    monkeypatch.setattr(api, "_get_service", lambda _session, _user: service)
    monkeypatch.setattr(api, "assert_can_access_site", lambda *_args, **_kwargs: None)

    with pytest.raises(HTTPException) as raised:
        await api.lock_door(uuid4(), SimpleNamespace(id=uuid4()), None)  # type: ignore[arg-type]

    assert raised.value.status_code == 502
    assert raised.value.detail == SENTENCE


async def test_an_ai_calls_record_names_the_certificate(monkeypatch: pytest.MonkeyPatch) -> None:
    """The call log stores the text; the log page judges it when it is shown."""
    from app.modules.ai.governance import LLMGovernanceService, LLMOperation
    from app.modules.ai.service import AIChatService

    governance = LLMGovernanceService()
    record = AsyncMock()
    monkeypatch.setattr(governance, "log_call", record)
    for layer in ("check_global_kill_switch", "check_org_policy", "check_provider_allowed"):
        monkeypatch.setattr(governance, layer, MagicMock())
    for layer in ("get_org_policy", "check_token_budget", "_redis_budget_rollback"):
        monkeypatch.setattr(governance, layer, AsyncMock())
    provider = SimpleNamespace(chat=_httpx_refuses, close=AsyncMock())
    monkeypatch.setattr(AIChatService, "_get_provider", AsyncMock(return_value=provider))

    with pytest.raises(RuntimeError) as raised:
        await governance.execute_structured(
            MagicMock(commit=AsyncMock()),  # A failed call's record is committed (E565)
            uuid4(),
            LLMOperation.CLASSIFY,
            {"text": "one"},
            provider_id="openai",
        )

    assert record.await_args is not None
    assert reply_text(record.await_args.kwargs["error"]) == SENTENCE
    assert reply_text(raised.value) == f"LLM call failed: {SENTENCE}"


async def test_an_ai_tools_reply_names_the_certificate_and_hides_a_login(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.modules.ai import service as ai
    from app.modules.ai.tools import AITool

    async def _quotes_a_login(**_kwargs: Any) -> Any:
        raise httpx.ConnectError(f"cannot reach {LOGIN}")

    async def _refused(**_kwargs: Any) -> Any:
        _httpx_refuses()

    for name, handler in (("refused", _refused), ("quoted", _quotes_a_login)):
        tool: Any = AITool(name=name, description="d", parameters={}, handler=handler)
        monkeypatch.setitem(ai.TOOL_REGISTRY, name, tool)

    user: Any = SimpleNamespace()
    db: Any = AsyncMock()
    refused = await ai._execute_tool(ai.ToolCall("1", "refused", {}), user, db)
    quoted = await ai._execute_tool(ai.ToolCall("2", "quoted", {}), user, db)

    assert refused == {"error": SENTENCE}
    assert quoted == {"error": REPLY_TEXT_HIDDEN}
