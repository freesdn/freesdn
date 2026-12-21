# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A FreePBX or Grandstream write answered with a server error may have been made
(SORT E80).

Both clients raise their own error for any answer they do not take as done, and the
staged apply's ledger reads a client's own error as the device's refusal. A server
error, or a FreePBX mutation answered with a body that is not JSON, may come after
the write was made (``http_answer_verdict``): the change was recorded failed, an
invitation to send it again. A 4xx is still a refusal, and a read keeps its error.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest

from app.adapters.apply_context import NOTHING_SENT_MARK, counting_device_writes
from app.services.adapter_staging import outcome_is_unknown

_MUTATION = "mutation{ doreload(input:{}){ status message } }"


class _Answer:
    """One aiohttp answer: ``status`` and ``text``, as both clients read it."""

    def __init__(self, status: int, text: str) -> None:
        self.status = status
        self.content_type = "application/json"
        self._text = text

    async def __aenter__(self) -> _Answer:
        return self

    async def __aexit__(self, *_exc: object) -> bool:
        return False

    async def text(self) -> str:
        return self._text

    async def json(self, **_kwargs: Any) -> Any:
        import json

        return json.loads(self._text)


class _Session:
    def __init__(self, status: int, text: str) -> None:
        self.answer = _Answer(status, text)
        self.sent: list[str] = []

    def post(self, url: str, **_kwargs: Any) -> _Answer:
        self.sent.append(url)
        return self.answer

    def request(self, _method: str, url: str, **_kwargs: Any) -> _Answer:
        self.sent.append(url)
        return self.answer


def _pbx(session: _Session) -> Any:
    from app.adapters.freepbx.rest_client import FreePBXRestClient

    client = FreePBXRestClient(
        host="pbx.example.test",
        username="admin",
        password="",
        api_client_id="cid",
        api_client_secret="csec",
    )
    client._auth_mode = "oauth2"
    client._api_available = True
    client._session = session
    client._ensure_oauth2_token = AsyncMock(return_value="t")  # type: ignore[method-assign]
    return client


@pytest.mark.parametrize(
    ("status", "text", "counted", "unknown"),
    [
        (500, "<html>proxy error</html>", (0, 0, 1), True),
        (200, "<html>saved?</html>", (0, 0, 1), True),
        (400, '{"errors": [{"message": "Extension already in use"}]}', (0, 1, 0), False),
    ],
    ids=["server-error", "not-json", "refused"],
)
async def test_a_freepbx_mutation_is_counted_by_the_pbx_s_answer(
    status: int, text: str, counted: tuple[int, int, int], unknown: bool
) -> None:
    from app.adapters.freepbx.exceptions import FreePBXApiError

    session = _Session(status, text)
    with counting_device_writes() as ledger, pytest.raises(FreePBXApiError) as caught:
        await _pbx(session)._graphql(_MUTATION)

    assert len(session.sent) == 1
    assert (ledger.accepted, ledger.refused, ledger.lost) == counted
    assert outcome_is_unknown(caught.value) is unknown
    assert caught.value.status_code == (status if status != 200 else None)


async def test_a_freepbx_query_answered_with_a_server_error_keeps_its_error() -> None:
    from app.adapters.freepbx.exceptions import FreePBXApiError

    with counting_device_writes() as ledger, pytest.raises(FreePBXApiError) as caught:
        await _pbx(_Session(500, "oops"))._graphql("{ fetchAsteriskDetails { version } }")

    assert type(caught.value) is FreePBXApiError
    assert getattr(caught.value, NOTHING_SENT_MARK, False) is True
    assert not outcome_is_unknown(caught.value)
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 0)


def _phone(session: _Session) -> Any:
    from app.adapters.grandstream.client import GrandstreamPhoneClient

    phone = GrandstreamPhoneClient.__new__(GrandstreamPhoneClient)
    phone._session = session
    phone._sid = "sid"
    phone._base_url = "http://phone.local"
    return phone


@pytest.mark.parametrize(
    ("status", "counted", "unknown"),
    [(500, (0, 0, 1), True), (503, (0, 0, 1), True), (400, (0, 1, 0), False)],
    ids=["server-error", "unavailable", "refused"],
)
async def test_a_grandstream_write_is_counted_by_the_phone_s_answer(
    status: int, counted: tuple[int, int, int], unknown: bool
) -> None:
    from app.adapters.grandstream.exceptions import GrandstreamApiError

    session = _Session(status, "{}")
    with counting_device_writes() as ledger, pytest.raises(GrandstreamApiError) as caught:
        await _phone(session)._request("POST", "/cgi-bin/api-save_mpk", data={"P1": "x"})

    assert len(session.sent) == 1
    assert (ledger.accepted, ledger.refused, ledger.lost) == counted
    assert outcome_is_unknown(caught.value) is unknown
    assert caught.value.status_code == status


@pytest.mark.parametrize(
    ("method", "path"),
    [("GET", "/cgi-bin/config_get"), ("POST", "/cgi-bin/api-get_phone_status")],
    ids=["get", "status-post"],
)
async def test_a_grandstream_read_answered_with_a_server_error_keeps_its_error(
    method: str, path: str
) -> None:
    from app.adapters.grandstream.constants import PHONE_API_GET_PHONE_STATUS
    from app.adapters.grandstream.exceptions import GrandstreamApiError

    assert method == "GET" or path == PHONE_API_GET_PHONE_STATUS
    with counting_device_writes() as ledger, pytest.raises(GrandstreamApiError) as caught:
        await _phone(_Session(500, "{}"))._request(method, path)

    assert type(caught.value) is GrandstreamApiError
    assert getattr(caught.value, NOTHING_SENT_MARK, False) is True
    assert not outcome_is_unknown(caught.value)
    assert (ledger.accepted, ledger.refused, ledger.lost) == (0, 0, 0)
