# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Two-way audio calls the Hikvision adapter with the arguments it takes (S6 follow-up).

``send_audio_chunk`` called ``send_audio_data(channel=..., data=...)`` while the adapter
takes ``audio_data``: every chunk raised a TypeError, reported as "Failed to send audio
data", so two-way audio never sent a sound. The tests used a bare mock, which takes any
keyword. These use an autospec of the real adapter, which refuses what it would refuse.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import create_autospec
from uuid import uuid4

import pytest

from app.adapters.hikvision.adapter import HikvisionAdapter


@pytest.fixture
def audio(monkeypatch):
    import app.core.runtime_flags as runtime_flags
    from app.modules.cameras.service import AudioService

    monkeypatch.setattr(runtime_flags, "is_adapter_read_only", lambda: False)
    adapter = create_autospec(HikvisionAdapter, instance=True)
    adapter.send_audio_data.return_value = {"success": True}
    adapter.open_two_way_audio.return_value = {"success": True}
    adapter.close_two_way_audio.return_value = {"success": True}
    service = AudioService(SimpleNamespace())

    async def _camera_and_adapter(*_args, **_kwargs):
        return SimpleNamespace(id=uuid4()), adapter, 2

    service._get_camera_and_adapter = _camera_and_adapter  # type: ignore[method-assign]
    return service, adapter


async def test_a_chunk_reaches_the_adapter_as_audio_data(audio) -> None:
    service, adapter = audio

    result = await service.send_audio_chunk(uuid4(), b"\xff\x7f" * 80, uuid4())

    assert result["status"] == "sent" and result["bytes_sent"] == 160
    adapter.send_audio_data.assert_awaited_once_with(channel=2, audio_data=b"\xff\x7f" * 80)
    adapter.disconnect.assert_awaited()


@pytest.mark.parametrize(
    ("method", "call"),
    [("start_audio_session", "open_two_way_audio"), ("stop_audio_session", "close_two_way_audio")],
)
async def test_the_session_calls_reach_the_adapter(audio, method, call) -> None:
    service, adapter = audio

    await getattr(service, method)(uuid4(), uuid4())

    getattr(adapter, call).assert_awaited_once()


@pytest.mark.parametrize(
    ("method", "call", "args"),
    [
        ("send_audio_chunk", "send_audio_data", (b"\x00" * 8,)),
        ("start_audio_session", "open_two_way_audio", ()),
        ("stop_audio_session", "close_two_way_audio", ()),
    ],
)
async def test_a_call_the_camera_did_not_take_is_not_reported_done(
    audio, method, call, args
) -> None:
    """12-17 evening logic review (Medium): the adapter answers a refused or failed call
    with success false, and the chunk was reported sent."""
    from app.modules.cameras.service import CameraError

    service, adapter = audio
    getattr(adapter, call).return_value = {"success": False, "error": "Audio send failed"}

    with pytest.raises(CameraError, match="did not"):
        await getattr(service, method)(uuid4(), *args, uuid4())
    adapter.disconnect.assert_awaited()
