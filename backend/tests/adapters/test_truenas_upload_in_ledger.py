# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A TrueNAS upload is a write the staged apply's ledger counts (SORT E77).

The file goes to the appliance as an HTTPS POST to ``/_upload``, beside the socket,
and the adapter then polls the job it started (``core.get_jobs``), a counted read.
The POST went outside the ledger, so a poll that failed after the appliance had
taken the file was marked as a read that failed before anything was sent, and the
change was recorded failed: an invitation to upload it again.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from app.adapters.apply_context import NOTHING_SENT_MARK, apply_window, counting_device_writes
from app.services.adapter_staging import outcome_is_unknown


def _truenas(monkeypatch: pytest.MonkeyPatch, status: int, poll: BaseException) -> Any:
    """A TrueNAS adapter whose upload is answered ``status`` and whose job poll fails
    with ``poll``."""
    from app.adapters.truenas import ws_client as module
    from app.adapters.truenas.adapter import TrueNASAdapter
    from app.core import http_client

    real = http_client.build_async_client

    def answer(request: httpx.Request) -> httpx.Response:
        assert request.url.path == module.UPLOAD_PATH
        return httpx.Response(status, json={"job_id": 7} if status < 300 else {"error": "no"})

    def build(**kwargs: Any) -> httpx.AsyncClient:
        kwargs.pop("transport", None)
        return real(transport=httpx.MockTransport(answer), **kwargs)

    monkeypatch.setattr(module, "build_async_client", build)
    api = module.TrueNASWSClient("nas.test", api_key="1-k")
    api._call_uncounted = AsyncMock(side_effect=poll)  # type: ignore[method-assign]
    adapter = TrueNASAdapter(host="nas.test", api_key="1-k", verify_ssl=False)
    adapter._transport = "ws"
    adapter._api = api
    return adapter


async def _upload(adapter: Any) -> None:
    await adapter.upload_file(
        dataset_path="/mnt/tank/freesdn", filename="cam.jpg", blob=b"jpeg", force=True
    )


async def test_a_job_poll_that_fails_after_the_upload_leaves_the_change_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter = _truenas(monkeypatch, 200, httpx.ReadTimeout("slow poll"))
    with (
        apply_window(),
        counting_device_writes() as ledger,
        pytest.raises(httpx.ReadTimeout) as caught,
    ):
        await _upload(adapter)

    assert (ledger.accepted, ledger.refused, ledger.lost) == (1, 0, 0)
    assert getattr(caught.value, NOTHING_SENT_MARK, False) is False
    assert outcome_is_unknown(caught.value)
    assert adapter._api._call_uncounted.await_count == 1


@pytest.mark.parametrize(
    ("status", "counted"),
    [(400, (0, 1, 0)), (500, (0, 0, 1))],
    ids=["refused", "server-error"],
)
async def test_an_upload_is_counted_by_the_appliance_s_answer(
    monkeypatch: pytest.MonkeyPatch, status: int, counted: tuple[int, int, int]
) -> None:
    """A 4xx says the appliance took nothing; a server error may come after it did."""
    from app.adapters.truenas.client import TrueNASAPIError

    adapter = _truenas(monkeypatch, status, AssertionError("no job to poll"))
    with apply_window(), counting_device_writes() as ledger, pytest.raises(TrueNASAPIError):
        await _upload(adapter)

    assert (ledger.accepted, ledger.refused, ledger.lost) == counted
    assert adapter._api._call_uncounted.await_count == 0
