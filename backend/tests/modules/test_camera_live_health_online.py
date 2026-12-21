# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The live camera health reply says online from what answered (gate 08 follow-up): a
recorder answering stream details said nothing of the camera behind it, and the reply
claimed online for a channel the recorder reported offline."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.core.dependencies import CurrentUser
from app.models.core import User
from app.modules.cameras import api as cameras_api

DETAILS = {"tracks": [{"bitrate_kbps": 2048, "codec": "H.265"}]}


class _Recorder:
    def __init__(self, statuses: list[dict[str, Any]]) -> None:
        self.statuses = statuses

    async def get_channel_track_info(self, channel: int) -> dict[str, Any]:
        return DETAILS

    async def get_channel_status_list(self) -> list[dict[str, Any]]:
        return self.statuses

    async def disconnect(self) -> None:
        return None


class _Service:
    def __init__(self, camera: Any) -> None:
        self.camera = camera

    async def get_camera(self, camera_id: Any, organization_id: Any = None) -> Any:
        return self.camera


def _user() -> CurrentUser:
    return CurrentUser(
        user=User(
            id=uuid4(),
            email=f"{uuid4().hex[:10]}@example.com",
            organization_id=uuid4(),
            role="org_admin",
            hashed_password="x",
            is_active=True,
        ),
        permissions=["*"],
    )


@pytest.mark.parametrize(
    ("nvr", "statuses", "stored", "online"),
    [
        (True, [{"id": 2, "online": False, "online_reported": True}], "online", False),
        (True, [{"id": 2, "online": True, "online_reported": True}], "offline", True),
        (True, [{"id": 2, "online": False, "online_reported": False}], "offline", False),
        (True, [{"id": 2, "online": False, "online_reported": False}], "online", True),
        (True, [], "recording", True),
        (False, [], "offline", True),
    ],
    ids=[
        "recorder says offline",
        "recorder says online",
        "unreported, last polled offline",
        "unreported, last polled online",
        "not in the list, last polled recording",
        "a camera of its own answered",
    ],
)
async def test_the_live_reply_says_online_from_what_answered(
    monkeypatch, nvr: bool, statuses: list[dict[str, Any]], stored: str, online: bool
) -> None:
    camera = SimpleNamespace(
        id=uuid4(), site_id=None, nvr_id=uuid4() if nvr else None, status=stored
    )
    recorder = _Recorder(statuses)

    async def adapter_for(_camera: Any, _session: Any) -> tuple[Any, int]:
        return recorder, 2

    monkeypatch.setattr(cameras_api, "_get_adapter_for_camera", adapter_for)
    reply = await cameras_api.get_camera_health(camera.id, _user(), _Service(camera), None)
    assert reply.is_online is online
    assert reply.bitrate_kbps == 2048
