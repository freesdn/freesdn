# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""TrueNAS's file channels authenticate with the key the socket logged in with.

A TrueNAS controller usually keeps its API key in the password field, and the
WebSocket login tries that secret as a key first. The uploads and downloads
(``/_upload``, ``/_download``, plain HTTPS beside the socket) read only an
explicitly configured ``api_key``, so with the key in the password field they sent
no key at all and TrueNAS answered 401 (lab TrueNAS 25.10.8, 2026-12-07). The
backup destination builds its adapter with ``api_key=`` and was not affected;
any other path was. A password login gives the file channels no key: a password
is never sent as a Bearer token.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.adapters.truenas.ws_client import TrueNASWSClient


def _client(answers: dict[str, str], **kwargs: Any) -> tuple[TrueNASWSClient, list[str]]:
    client = TrueNASWSClient("nas.lab", **kwargs)
    tried: list[str] = []

    async def _call(method: str, params: list[Any]) -> Any:
        assert method == "auth.login_ex"
        mechanism = params[0]["mechanism"]
        tried.append(mechanism)
        return {"response_type": answers.get(mechanism, "AUTH_ERR")}

    client._call = _call  # type: ignore[method-assign]
    return client, tried


async def test_a_key_in_the_password_field_reaches_the_file_channels() -> None:
    client, tried = _client({"API_KEY_PLAIN": "SUCCESS"}, username="u", password="1-labkey")
    await client._authenticate()
    assert tried == ["API_KEY_PLAIN"]
    assert client._file_key() == "1-labkey"


async def test_a_password_is_never_sent_as_a_bearer_key() -> None:
    client, tried = _client({"PASSWORD_PLAIN": "SUCCESS"}, username="u", password="hunter2")
    await client._authenticate()
    assert tried == ["API_KEY_PLAIN", "PASSWORD_PLAIN"]
    assert client._file_key() is None


async def test_an_explicit_key_is_used_as_before() -> None:
    client, _ = _client({"API_KEY_PLAIN": "SUCCESS"}, username="u", api_key="1-explicit")
    await client._authenticate()
    assert client._file_key() == "1-explicit"


@pytest.mark.parametrize("bad", ["1-key\r\nX-Evil: 1", "1-key\x00"])
async def test_a_logged_in_key_with_control_characters_is_still_refused(bad: str) -> None:
    from app.adapters.exceptions import AdapterAuthenticationError

    client, _ = _client({"API_KEY_PLAIN": "SUCCESS"}, username="u", password=bad)
    await client._authenticate()
    with pytest.raises(AdapterAuthenticationError, match="control characters"):
        await client.upload_blob(dest_path="/mnt/t/f", blob=b"x")
