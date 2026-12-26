# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A reboot the recorder accepted is answered as one (E1448).

The route then stored the state "rebooting", which the table refuses: the page said
"Failed to reboot NVR", the event said "failed", and a second press rebooted it again.

Real PostgreSQL.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from app.adapters.base import AdapterResult
from app.modules.cameras import api, events
from app.modules.cameras.service import NVRService
from tests.modules.test_nvr_moves_with_its_login import fleet  # noqa: F401


@pytest.mark.parametrize("accepted", [True, False])
async def test_the_answer_is_what_the_recorder_said(
    fleet: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    accepted: bool,
) -> None:
    said = AdapterResult.ok() if accepted else AdapterResult.fail("busy", error_code="BUSY")
    recorder = SimpleNamespace(
        connect=AsyncMock(), disconnect=AsyncMock(), reboot_device=AsyncMock(return_value=said)
    )

    async def perform(_db: Any, *, perform: Any, **_: Any) -> Any:
        return await perform()

    told = AsyncMock()
    monkeypatch.setattr(api, "audited_device_action", perform)
    monkeypatch.setattr(api, "_pinned_camera_address", AsyncMock(return_value="192.0.2.9"))
    monkeypatch.setattr(events, "record_nvr_action", told)
    before = fleet.nvr.status

    async def reboot() -> Any:
        return await api.reboot_nvr(
            nvr_id=fleet.nvr.id,
            current_user=fleet.user,
            service=SimpleNamespace(_create_adapter=lambda **_: recorder),
            nvr_service=NVRService(fleet.db),
            confirmed=True,
        )

    if accepted:
        assert (await reboot())["status"] == "ok"
    else:
        with pytest.raises(HTTPException) as refused:
            await reboot()
        assert refused.value.status_code == 502

    recorder.reboot_device.assert_awaited_once()
    assert told.await_args.kwargs["outcome"] == ("ok" if accepted else "failed")
    await fleet.db.refresh(fleet.nvr)
    assert fleet.nvr.status == before
