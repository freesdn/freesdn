# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E682: recorded playback of a camera whose adapter has none is refused as not supported.

Only the Hikvision adapter opens a recording at a given time. The routes looked for its
methods with ``getattr(adapter, ..., None)``, which finds the base adapter's stub on every
vendor: the stub's failed answer went on as the stream's address, and as the JPEG.

The adapters are the real ones; only their connection is replaced.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.onvif.adapter import ONVIFAdapter
from app.adapters.unifi_protect.adapter import UniFiProtectAdapter
from app.core.crypto import encrypt_credential
from app.modules.cameras import api
from app.modules.cameras.service import RecordingService

HOST = "10.1.2.9"
AT = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)

pytestmark = pytest.mark.parametrize("vendor", ["onvif", "unifi_protect"])


@pytest.fixture
def connected(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The adapters that opened a connection."""
    seen: list[str] = []

    async def connect(self: Any) -> bool:
        seen.append(type(self).__name__)
        return True

    for cls in (ONVIFAdapter, UniFiProtectAdapter):
        monkeypatch.setattr(cls, "connect", connect)
        monkeypatch.setattr(cls, "disconnect", AsyncMock())
    monkeypatch.setattr(api, "_enforce_camera_access", AsyncMock())
    return seen


def _camera(vendor: str) -> Any:
    return SimpleNamespace(
        id=uuid4(),
        nvr_id=None,
        organization_id=uuid4(),
        ip_address=HOST,
        port=80,
        username="viewer",
        password_encrypted=encrypt_credential("not-a-secret"),
        channel_id=1,
        vendor=vendor,
    )


async def test_a_recorded_stream_is_refused_as_not_supported(
    monkeypatch: pytest.MonkeyPatch, connected: list[str], vendor: str
) -> None:
    given: list[Any] = []

    async def restream(_name: str, rtsp_url: Any) -> str:
        given.append(rtsp_url)
        raise HTTPException(503, "no video relay here")

    monkeypatch.setattr(api, "_restream", restream)
    login = AsyncMock(return_value=(HOST, 80, "viewer", "not-a-secret"))
    monkeypatch.setattr(api, "_resolve_credentials", login)
    camera = _camera(vendor)
    service = SimpleNamespace(get_camera=AsyncMock(return_value=camera))
    user = SimpleNamespace(organization_id=camera.organization_id, is_superuser=False)
    monkeypatch.setattr(api, "org_scope_or_platform", lambda who: who.organization_id)
    body = api.PlaybackHLSStartRequest(start_time=AT, duration_s=600)

    with pytest.raises(HTTPException) as refused:
        await api.start_playback_hls_stream(camera.id, body, user, service, MagicMock())

    assert given == [], "the stub's answer is no stream address"
    assert refused.value.status_code == 501
    assert connected == []


async def test_a_recorded_frame_is_refused_and_no_answer_is_sent_as_the_picture(
    monkeypatch: pytest.MonkeyPatch, connected: list[str], vendor: str
) -> None:
    camera = _camera(vendor)
    user = SimpleNamespace(organization_id=camera.organization_id)
    monkeypatch.setattr(api, "_authenticate_media_request", AsyncMock(return_value=user))
    row = SimpleNamespace(scalar_one_or_none=lambda: camera)
    service = RecordingService(SimpleNamespace(execute=AsyncMock(return_value=row)))  # type: ignore[arg-type]

    with pytest.raises(HTTPException) as refused:
        await api.get_playback_frame(camera.id, MagicMock(), service, MagicMock(), AT, None)

    assert refused.value.status_code == 404
    assert connected == []
