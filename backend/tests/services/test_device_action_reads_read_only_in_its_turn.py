# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An operational device action reads the read-only switch again in the device's turn.

RO-1 a reboot, a PoE cycle or a gateway action was
checked against the switch before it waited for the device's turn, and the vendor gate
``perform`` meets answered from the cache: a switch turned on during the wait, or saved
in another process, was not seen. With the turn held the switch is read again,
Postgres included, before ``perform``, and the caller's own refusal runs again.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

import app.core.device_slot as device_slot
import app.core.runtime_flags as rf
from app.services.device_writes import audited_device_action


@pytest.fixture
def events(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    log: list[str] = []

    class _Turn:
        async def release(self) -> None:
            log.append("release")

    async def _acquire(*_args: Any, **_kwargs: Any) -> _Turn:
        log.append("turn")
        return _Turn()

    async def _refresh() -> None:
        log.append("refresh")

    monkeypatch.setattr(device_slot, "acquire_write_turn", _acquire)
    monkeypatch.setattr(rf, "refresh_adapter_read_only", _refresh)
    return log


def _action(**kwargs: Any) -> Any:
    return audited_device_action(
        None,
        action="reboot_device",
        target_type="device",
        target_id=uuid4(),
        target_name="switch",
        organization_id=None,
        actor_id=None,
        slot_key="device:switch",
        **kwargs,
    )


async def test_the_switch_is_read_again_in_the_turn_before_the_device_is_asked(events) -> None:
    async def _perform() -> dict[str, bool]:
        events.append("perform")
        return {"success": False}  # refused by the device: nothing to audit

    await _action(perform=_perform)

    assert events == ["turn", "refresh", "perform", "release"]


async def test_a_refusal_in_the_turn_sends_nothing(events) -> None:
    async def _recheck() -> None:
        events.append("recheck")
        raise HTTPException(403, detail="Read-only mode is on: gateway actions are refused.")

    perform = AsyncMock()
    with pytest.raises(HTTPException) as refused:
        await _action(perform=perform, recheck=_recheck)

    assert refused.value.status_code == 403
    perform.assert_not_called()
    assert events == ["turn", "refresh", "recheck", "release"]
