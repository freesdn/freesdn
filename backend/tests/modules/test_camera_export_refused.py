# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A clip the recorder does not give is a failed export, not an empty file (E1209).

The adapter ended the stream without a word when the recorder refused the download, and
the reply had said 200 by then: the browser saved a finished clip of zero bytes. Whoever
exported it learned that the footage was missing when they opened the file, by when the
recorder may have overwritten it.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException
from starlette.requests import ClientDisconnect

from app.adapters.exceptions import AdapterError
from app.adapters.hikvision import adapter as hik
from app.adapters.recorder_clock import RecorderClock
from app.modules.cameras import api
from app.modules.cameras.schemas import VideoExportRequest

START = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)


def _recorder(monkeypatch: pytest.MonkeyPatch, answer: httpx.Response) -> hik.HikvisionAdapter:
    """A connected recorder that answers the download with ``answer``."""
    adapter = hik.HikvisionAdapter(host="192.0.2.9", username="viewer", password="not-a-secret")
    adapter._connected, adapter._client = True, MagicMock()  # type: ignore[assignment]
    monkeypatch.setattr(adapter, "recorder_clock", AsyncMock(return_value=RecorderClock()))
    monkeypatch.setattr(adapter, "disconnect", AsyncMock())
    transport = httpx.MockTransport(lambda _request: answer)
    monkeypatch.setattr(
        hik, "build_async_client", lambda **_kw: httpx.AsyncClient(transport=transport)
    )
    return adapter


async def _export(monkeypatch: pytest.MonkeyPatch, adapter: Any, *, watermark: bool) -> Any:
    camera = SimpleNamespace(id=uuid4(), channel_id=1, name="Door")
    monkeypatch.setattr(api, "_enforce_camera_access", AsyncMock())
    monkeypatch.setattr(api, "_get_adapter_for_camera", AsyncMock(return_value=(adapter, 1)))
    monkeypatch.setattr(api, "record_before_handing_out", AsyncMock())
    user = SimpleNamespace(
        id=uuid4(), email="a@example.com", organization_id=uuid4(), has_min_role=lambda _r: True
    )
    service = SimpleNamespace(get_camera=AsyncMock(return_value=camera))
    body = VideoExportRequest(
        start_time=START, end_time=START + timedelta(seconds=30), watermark=watermark
    )
    return await api.export_video_clip(camera.id, body, user, service, MagicMock())


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (httpx.Response(403, content=b"<ResponseStatus/>"), "refused the export (HTTP 403)"),
        (httpx.Response(200, content=b""), "sent no footage"),
    ],
    ids=["refused", "nothing sent"],
)
async def test_a_clip_the_recorder_does_not_give_is_a_failed_export(
    monkeypatch: pytest.MonkeyPatch, answer: httpx.Response, reason: str
) -> None:
    adapter = _recorder(monkeypatch, answer)

    with pytest.raises(HTTPException) as failed:
        await _export(monkeypatch, adapter, watermark=False)

    assert failed.value.status_code == 502
    assert reason in failed.value.detail
    adapter.disconnect.assert_awaited_once()


async def test_a_watermarked_clip_that_ends_before_it_began_is_a_failed_export(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The same when FFmpeg gives up on the recorder: the error came after the 200."""

    async def gives_up(**_window: Any) -> Any:
        raise AdapterError("Watermarked export failed (ffmpeg exit status 8)")
        yield b""  # an async generator, as the real one

    adapter = SimpleNamespace(disconnect=AsyncMock(), stream_clip_watermarked=gives_up)

    with pytest.raises(HTTPException) as failed:
        await _export(monkeypatch, adapter, watermark=True)

    assert failed.value.status_code == 502
    assert "ffmpeg exit status 8" in failed.value.detail
    adapter.disconnect.assert_awaited_once()


async def test_a_clip_the_recorder_gives_is_sent_whole(monkeypatch: pytest.MonkeyPatch) -> None:
    clip = b"0123456789abcdef" * 20000  # several reads
    adapter = _recorder(monkeypatch, httpx.Response(200, content=clip))

    reply = await _export(monkeypatch, adapter, watermark=False)

    assert reply.status_code == 200
    assert b"".join([part async for part in reply.body_iterator]) == clip


async def test_a_clip_nobody_reads_on_is_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Its first bytes are read before the reply, so the clip runs when the reply ends
    early: its FFmpeg, or its own connection, is closed with it."""
    ended: list[str] = []

    async def clip(**_window: Any) -> Any:
        try:
            yield b"one"
            yield b"two"
        finally:
            ended.append("closed")

    adapter = SimpleNamespace(disconnect=AsyncMock(), stream_clip_watermarked=clip)
    reply = await _export(monkeypatch, adapter, watermark=True)

    async def gone(_message: Any) -> None:
        raise OSError("the browser left")

    with pytest.raises(ClientDisconnect):
        await reply(
            {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.4"}}, AsyncMock(), gone
        )

    assert ended == ["closed"]
    adapter.disconnect.assert_awaited_once()
