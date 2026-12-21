# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Camera and NVR stats do not claim a recording count FreeSDN does not have.

No sync path reads recording state from a recorder: camera status is online or
offline, and ``is_recording`` is never set. The stats counted status
"recording", so every real instance showed "0 recording". Until recording state
is read from the device, the field is null.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

from app.api.v1.endpoints.dashboard import CameraStats
from app.modules.cameras.schemas import CameraStatsResponse, NVRStatsResponse
from app.modules.cameras.service import CameraService, NVRService


def _db(rows: list[tuple[str, int]]) -> Any:
    result = MagicMock()
    result.all.return_value = rows
    db = MagicMock()
    db.execute = AsyncMock(return_value=result)
    return db


async def test_camera_stats_leave_recording_unknown() -> None:
    stats = await CameraService(_db([("online", 3), ("offline", 1)])).get_camera_stats()
    assert stats == {"total": 4, "online": 3, "offline": 1, "recording": None, "error": 0}
    assert CameraStatsResponse(**stats).recording is None


async def test_nvr_stats_leave_recording_unknown() -> None:
    stats = await NVRService(_db([("online", 2)])).get_nvr_stats()
    assert stats["recording"] is None and stats["total"] == 2
    assert NVRStatsResponse(**stats).recording is None


def test_dashboard_camera_stats_default_to_unknown() -> None:
    assert CameraStats(total=2, online=1).recording is None
