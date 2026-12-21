# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""MikroTik certificate sign and revoke send what RouterOS 7 takes.

Before 27.01 a revoke sent ``{"number": id}`` to ``/certificate/issued-revoke``; RouterOS
7.25 answers "unknown parameter number", so no revoke ever applied. It takes ``.id``.
Signing takes ``number`` (unchanged). Recorded on the lab CHR in
``tests/adapters/test_mikrotik_security_write_cassette.py``.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

from app.adapters.mikrotik.client import MikroTikClient


def _client() -> tuple[MikroTikClient, AsyncMock]:
    c = MikroTikClient(host="192.0.2.1", username="u", password="p", port=443, use_ssl=True)
    resp = MagicMock(status_code=200, text="x")
    resp.json.return_value = []
    http = AsyncMock()
    http.is_closed = False
    http.request = AsyncMock(return_value=resp)
    c._client = http
    return c, http.request


def _sent(request: AsyncMock) -> list[tuple[str, str, Any]]:
    return [
        (call.args[0], call.args[1].rsplit("/rest", 1)[-1], call.kwargs.get("json"))
        for call in request.await_args_list
    ]


@patch("app.adapters.mikrotik.client._is_adapter_read_only", lambda: False)
async def test_a_revoke_names_the_certificate_by_its_id() -> None:
    c, request = _client()
    await c.revoke_certificate("*5", force=True)
    assert _sent(request) == [("POST", "/certificate/issued-revoke", {".id": "*5"})]


@patch("app.adapters.mikrotik.client._is_adapter_read_only", lambda: False)
async def test_a_sign_names_the_certificate_as_number() -> None:
    c, request = _client()
    await c.sign_certificate("*5", {"ca": "lab-ca"}, force=True)
    assert _sent(request) == [("POST", "/certificate/sign", {"number": "*5", "ca": "lab-ca"})]
