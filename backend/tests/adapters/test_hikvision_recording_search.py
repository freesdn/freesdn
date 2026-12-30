# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A recording search reads every page and says when it failed (E167).

A recorder answers a search page by page and says ``MORE`` while there is more. Only the
first page was read, so a motion-recorded day ended on the timeline where that page did.
And every failure (a refusal, a timeout, an unreadable answer) returned an empty list,
which the timeline drew as "no footage".
"""

from __future__ import annotations

import asyncio
import re
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException

from app.adapters.exceptions import AdapterError, CapabilityNotSupportedError
from app.adapters.hikvision import adapter as hikvision
from app.adapters.hikvision.adapter import HikvisionAdapter
from app.adapters.recorder_clock import RecorderClock

NS = 'xmlns="http://www.hikvision.com/ver20/XMLSchema"'
FIRST = datetime(2026, 12, 7, 0, 0, tzinfo=UTC)
WINDOW = {"start_time": "2026-12-07T00:00:00Z", "end_time": "2026-12-08T00:00:00Z"}


def _page(first: int, count: int, status: str) -> str:
    items = "".join(
        "<searchMatchItem><timeSpan>"
        f"<startTime>{FIRST + timedelta(minutes=5 * n):%Y-%m-%dT%H:%M:%SZ}</startTime>"
        f"<endTime>{FIRST + timedelta(minutes=5 * n + 2):%Y-%m-%dT%H:%M:%SZ}</endTime>"
        "</timeSpan></searchMatchItem>"
        for n in range(first, first + count)
    )
    return (
        f"<CMSearchResult {NS}><responseStatus>true</responseStatus>"
        f"<responseStatusStrg>{status}</responseStatusStrg><numOfMatches>{count}</numOfMatches>"
        f"<matchList>{items}</matchList></CMSearchResult>"
    )


def _recorder(monkeypatch: pytest.MonkeyPatch, answer: Any) -> HikvisionAdapter:
    adapter = HikvisionAdapter(host="192.0.2.9", username="u", password="p", port=80)
    adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(answer))
    adapter._connected = True
    # Its clock: UTC, on time.
    monkeypatch.setattr(adapter, "recorder_clock", AsyncMock(return_value=RecorderClock()))
    return adapter


def _pages(total: int, page: int, asked: list[int]) -> Any:
    def answer(request: httpx.Request) -> httpx.Response:
        if not request.url.path.endswith("/ContentMgmt/search"):
            return httpx.Response(404)
        asked_at = re.search(r"<searchResultPostion>(\d+)<", request.content.decode())
        assert asked_at is not None
        position = int(asked_at.group(1))
        asked.append(position)
        count = min(page, total - position)
        more = position + count < total
        return httpx.Response(200, text=_page(position, count, "MORE" if more else "OK"))

    return answer


async def test_every_page_of_a_search_is_read(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fails on the old search: 40 of the 100 segments."""
    asked: list[int] = []
    recorder = _recorder(monkeypatch, _pages(100, 40, asked))

    found = await recorder.search_recordings(channel=1, **WINDOW, max_results=40)

    assert asked == [0, 40, 80]
    starts = [each["start_time"] for each in found]
    assert len(starts) == len(set(starts)) == 100
    assert starts[-1] == "2026-12-07T08:15:00Z"


async def test_a_recorder_that_always_has_more_ends(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hikvision, "_MAX_SEARCH_SEGMENTS", 100)
    recorder = _recorder(monkeypatch, _pages(10_000, 40, []))

    assert len(await recorder.search_recordings(channel=1, **WINDOW, max_results=40)) == 120


async def test_a_recorder_that_takes_its_time_ends_too(monkeypatch: pytest.MonkeyPatch) -> None:
    """E1561: one segment a page, each after a while: only the segments were counted."""
    monkeypatch.setattr(hikvision, "_SEARCH_SECONDS", 0.5)
    asked: list[int] = []
    pages = _pages(10_000, 1, asked)

    async def slowly(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0.05)
        return pages(request)

    recorder = _recorder(monkeypatch, slowly)

    async with asyncio.timeout(5):
        with pytest.raises(AdapterError, match="took too long"):
            await recorder.search_recordings(channel=1, **WINDOW, max_results=40)
    assert 0 < len(asked) <= 10


async def test_a_day_without_footage_is_an_empty_list(monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = _recorder(
        monkeypatch, lambda _r: httpx.Response(200, text=_page(0, 0, "NO MATCHES"))
    )

    assert await recorder.search_recordings(channel=1, **WINDOW) == []


REFUSED = (
    f"<ResponseStatus {NS}><statusCode>{{}}</statusCode><statusString>x</statusString>"
    "<subStatusCode>{}</subStatusCode></ResponseStatus>"
)


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(500, text=""),
        httpx.Response(200, text="<html>busy"),
        httpx.Response(200, text=REFUSED.format(2, "deviceBusy")),
        httpx.Response(200, text=_page(0, 0, "MORE")),
        httpx.ConnectTimeout("no answer"),
    ],
    ids=["http-500", "not-xml", "refused-with-200", "more-but-nothing", "timeout"],
)
async def test_a_failed_search_is_not_no_footage(
    monkeypatch: pytest.MonkeyPatch, answer: Any
) -> None:
    """Fails on the old search: each of these was an empty list."""

    def reply(_request: httpx.Request) -> httpx.Response:
        if isinstance(answer, Exception):
            raise answer
        return answer

    with pytest.raises((AdapterError, httpx.HTTPError)):
        await _recorder(monkeypatch, reply).search_recordings(channel=1, **WINDOW)


async def test_a_camera_without_a_search_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = _recorder(
        monkeypatch, lambda _r: httpx.Response(403, text=REFUSED.format(4, "notSupport"))
    )

    with pytest.raises(CapabilityNotSupportedError):
        await recorder.search_recordings(channel=1, **WINDOW)


async def _timeline(monkeypatch: pytest.MonkeyPatch, search: Any) -> Any:
    from app.modules.cameras import api
    from app.modules.cameras.service import StreamService

    adapter = SimpleNamespace(
        connect=AsyncMock(), disconnect=AsyncMock(), search_recordings=search, recorder_clock=None
    )
    monkeypatch.setattr(api, "_enforce_camera_access", AsyncMock())
    monkeypatch.setattr(api, "_camera_turn", AsyncMock())
    monkeypatch.setattr(
        api, "_resolve_credentials", AsyncMock(return_value=("192.0.2.9", 80, "u", "p"))
    )
    monkeypatch.setattr(StreamService, "_create_camera_adapter", lambda **_kw: adapter)
    camera = SimpleNamespace(id=uuid4(), channel_id=1, vendor="hikvision")
    user = SimpleNamespace(
        id=uuid4(), organization_id=uuid4(), role="org_admin", has_min_role=lambda _r: True
    )
    service = SimpleNamespace(get_camera=AsyncMock(return_value=camera))
    monkeypatch.setattr(api, "org_scope_or_platform", lambda _user: None)
    return await api.get_camera_timeline(
        camera.id, user, service, MagicMock(), FIRST, FIRST + timedelta(hours=1)
    )


async def test_the_timeline_shows_a_failed_search_as_failed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The route always had a 502 for it; no failure reached it."""
    failed = AsyncMock(side_effect=AdapterError("HTTP 500", adapter_id="hikvision"))

    with pytest.raises(HTTPException) as refused:
        await _timeline(monkeypatch, failed)
    assert refused.value.status_code == 502


async def test_the_timeline_of_a_camera_without_storage_is_not_a_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    none = AsyncMock(side_effect=CapabilityNotSupportedError("none", adapter_id="hikvision"))

    reply = await _timeline(monkeypatch, none)

    assert (reply.supported, reply.segments) == (False, [])
