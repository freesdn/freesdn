# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""SORT row 73: an action already past its read-only check when the switch turned on
still reached the device.

Turning read-only mode on waits for every device write that checked the switch before
it: each write holds the switch's lock shared from before its check to the end of its
send, and the switch takes it exclusively (RO-2, ``app/core/controller_reach.py``). A
live action holds it for its scope, which the request middleware opens. Two kinds held
nothing:

- a live action outside a request: an automation's Fabric operation (a FreePBX call
  placed by a rule) runs in a task or an event handler, where no scope is open, so its
  hold was skipped;
- a locate (the LED flash), which read the switch again but took no hold at all.

Without a database: the hold is recorded in the order it is taken and let go, against
the check and the send. The real lock is covered by
``tests/services/test_controller_reach_writes.py``.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

import app.core.runtime_flags as rf
from app.core import controller_reach as reach
from app.core.device_slot import DeviceWriteBusyError
from app.core.fabric.execution import OperationContext, OperationResult
from app.core.fabric.executor import operation_executor
from app.core.fabric.operations import Operation, OperationTier


class _Hold:
    def __init__(self, events: list[str]) -> None:
        self._events = events
        self.holds_controller = False

    async def release(self) -> None:
        self._events.append("released")

    def untrack_here(self) -> None:
        return None


@pytest.fixture
def events(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The order of the switch's hold, the read-only check and the device call."""
    seen: list[str] = []

    async def _hold(controller_id: Any, bind: Any = None, session: Any = None, **_: Any) -> Any:
        assert controller_id is None, "a live action holds the switch alone"
        seen.append("held")
        return _Hold(seen)

    async def _refresh() -> None:
        seen.append("check")

    monkeypatch.setattr(reach, "hold_for_write", _hold)
    monkeypatch.setattr(rf, "refresh_adapter_read_only", _refresh)
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    return seen


async def _released() -> None:
    """Let the hold released apart (``_release_apart``) be handed back."""
    for _ in range(5):
        await asyncio.sleep(0)


def _live(seen: list[str]) -> Operation:
    async def _call(_ctx: Any) -> OperationResult:
        seen.append("sent")
        return OperationResult.ok(output={"called": True})

    return Operation(
        id="test.live_action",
        title="Live",
        permission="test.perm",
        live_action=True,
        handler=_call,
        tier=OperationTier.NATIVE,
        provider_id="test",
    )


async def test_an_automation_s_live_action_holds_the_switch_from_its_check_to_its_end(
    events: list[str],
) -> None:
    """Outside any request (an automation's step), the hold was skipped."""
    result = await operation_executor.execute(_live(events), OperationContext(uuid4(), {}))

    assert result.success
    assert events == ["held", "check", "sent"]
    # Released apart, so a stop on the way out keeps the step's outcome (G03-4).
    await _released()
    assert events == ["held", "check", "sent", "released"]


async def test_inside_a_request_the_live_action_s_hold_is_the_request_s(
    events: list[str],
) -> None:
    """In a request the switch is held until the request ends, once."""
    async with reach.live_action_scope():
        await reach.hold_switch_for_live_action()  # an earlier live action of the request
        result = await operation_executor.execute(_live(events), OperationContext(uuid4(), {}))
        assert result.success
        assert events == ["held", "check", "sent"], "one hold, kept to the request's end"
    assert events == ["held", "check", "sent", "released"]


async def test_a_live_action_held_first_by_itself_in_a_request(events: list[str]) -> None:
    async with reach.live_action_scope():
        result = await operation_executor.execute(_live(events), OperationContext(uuid4(), {}))
        assert result.success
        assert events == ["held", "check", "sent"]
    assert events == ["held", "check", "sent", "released"]


async def test_a_live_action_read_only_refuses_lets_its_hold_go(
    events: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: True)

    result = await operation_executor.execute(_live(events), OperationContext(uuid4(), {}))

    assert (result.success, result.error_code) == (False, "READ_ONLY")
    await _released()
    assert events == ["held", "check", "released"]


async def test_a_live_action_whose_hold_is_refused_is_not_sent(
    events: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Read-only mode being turned on holds the switch's lock: the hold is refused, and
    the action is refused with the hold's reason, nothing sent."""

    async def _refused(*_a: Any, **_k: Any) -> Any:
        raise DeviceWriteBusyError("Read-only mode is being turned on, so the change was not sent")

    monkeypatch.setattr(reach, "hold_for_write", _refused)

    result = await operation_executor.execute(_live(events), OperationContext(uuid4(), {}))

    assert not result.success
    assert "Read-only mode is being turned on" in (result.error or "")
    assert "sent" not in events


class _Adapter:
    def __init__(self, seen: list[str]) -> None:
        self._seen = seen

    async def __aenter__(self) -> _Adapter:
        return self

    async def __aexit__(self, *_: Any) -> None:
        return None

    async def locate_device(self, *_: Any) -> Any:
        self._seen.append("sent")
        return SimpleNamespace(success=True, message="")


async def test_a_device_locate_holds_the_switch_from_its_check_to_the_request_s_end(
    events: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.api.v1.endpoints import devices

    device = SimpleNamespace(mac_address="aa:bb:cc:dd:ee:ff")

    async def _load(*_a: Any, **_k: Any) -> Any:
        return device

    async def _adapter(_device: Any) -> Any:
        return _Adapter(events)

    monkeypatch.setattr(devices, "_load_device", _load)
    monkeypatch.setattr(devices, "_get_adapter_for_device", _adapter)

    async with reach.live_action_scope():
        out = await devices.locate_device(uuid4(), SimpleNamespace(), SimpleNamespace(), 30)
        assert out["success"] is True
        assert "duration" not in out  # no controller takes one: nothing ends it (E571)
        assert events == ["held", "check", "sent"]
    assert events == ["held", "check", "sent", "released"]


async def test_an_ap_locate_holds_the_switch_from_its_check_to_the_request_s_end(
    events: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.api.v1.endpoints import access_points

    device = SimpleNamespace(mac_address="aa:bb:cc:dd:ee:ff")

    async def _get(*_a: Any, **_k: Any) -> Any:
        return device

    async def _adapter(_device: Any) -> Any:
        return _Adapter(events)

    monkeypatch.setattr(access_points, "_get_ap", _get)
    monkeypatch.setattr(access_points, "_get_adapter_for_device", _adapter)

    async with reach.live_action_scope():
        out = await access_points.locate_ap("ap-1", 30, SimpleNamespace(), SimpleNamespace())
        assert out == {"success": True}  # and no duration (E571)
        assert events == ["held", "check", "sent"]
    assert events == ["held", "check", "sent", "released"]


async def test_a_device_control_locate_holds_the_switch_from_its_check(
    events: list[str],
) -> None:
    from app.services.device_control import ActionRequest, ActionType, DeviceControlService

    seen = events

    class _Located:
        async def locate_device(self, *_: Any) -> Any:
            seen.append("sent")
            return SimpleNamespace(success=True)

    device = SimpleNamespace(id=uuid4(), external_id="ap-1")
    request = ActionRequest(device_id=device.id, action_type=ActionType.LOCATE)
    service = DeviceControlService(SimpleNamespace())

    async with reach.live_action_scope():  # execute_action's scope
        await service._execute_action_with_adapter(_Located(), device, request)  # type: ignore[arg-type]
        assert events == ["held", "check", "sent"]
    assert events == ["held", "check", "sent", "released"]
