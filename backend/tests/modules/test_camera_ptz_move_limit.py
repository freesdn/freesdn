# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A camera nobody stops is stopped by the server (E1860).

A Hikvision camera turns until it is told to stop. A page that was gone, a network that
broke off, an API call or an automation rule without a stop left it turning. The camera
here keeps its state: what is asserted is whether it still turns, not which calls ran.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

import app.adapters as adapters_pkg
import app.core.runtime_flags as runtime_flags
from app.adapters.hikvision.adapter import HikvisionAdapter
from app.adapters.onvif.adapter import ONVIFAdapter
from app.modules.cameras import ptz_limit
from app.modules.cameras import service as camera_service
from app.modules.cameras.service import CameraError, PTZService


class _Valkey:
    """The marks as every API process sees them."""

    def __init__(self) -> None:
        self.kept: dict[str, dict[str, str]] = {}
        self.down = False

    def __call__(self, **_kw: Any) -> Any:
        return self

    async def hset(self, key: str, mapping: dict[str, str]) -> None:
        if self.down:
            raise ConnectionError("no Valkey")
        self.kept.setdefault(key, {}).update(mapping)

    async def expire(self, key: str, seconds: int) -> None:
        assert key in self.kept and seconds > ptz_limit.MOVE_LIMIT_SECONDS

    async def hgetall(self, key: str) -> dict[str, str]:
        if self.down:
            raise ConnectionError("no Valkey")
        return self.kept.get(key, {})

    async def aclose(self) -> None:
        return None


class _Turning:
    """A camera that turns until it is told to stop, behind its adapter."""

    def __init__(self) -> None:
        self.turning = False
        self.took: list[str] = []
        self.deaf = 0  # stops it does not take
        self.presets = {3}

    async def ptz_control(self, device_id: str, action: str, speed: int = 50) -> Any:
        if action == "stop" and self.deaf:
            self.deaf -= 1
            return SimpleNamespace(success=False)
        self.took.append(action)
        self.turning = action != "stop"
        return SimpleNamespace(success=True)

    async def goto_preset(self, device_id: str, preset: int) -> Any:
        if preset not in self.presets:
            return SimpleNamespace(success=False)
        self.took.append("preset")
        self.turning = False
        return SimpleNamespace(success=True)

    async def disconnect(self) -> None:
        return None


@pytest.fixture
def scene(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    device, valkey = _Turning(), _Valkey()
    row = SimpleNamespace(
        id=uuid4(), organization_id=uuid4(), nvr_id=None, has_ptz=True, device_type="hikvision",
        ip_address="192.0.2.50", port=80, web_port=80, username="", password_encrypted=None,
    )  # fmt: skip
    db = MagicMock()
    db.execute = AsyncMock(return_value=MagicMock(scalar_one_or_none=lambda: row))
    db.__aenter__ = AsyncMock(return_value=db)
    db.__aexit__ = AsyncMock(return_value=False)
    monkeypatch.setattr("app.db.async_session_factory", MagicMock(return_value=db))
    monkeypatch.setattr(adapters_pkg, "get_adapter", AsyncMock(return_value=device))
    monkeypatch.setattr(camera_service, "_checked_camera_address", AsyncMock())
    read_only = {"on": False}
    monkeypatch.setattr(runtime_flags, "is_adapter_read_only", lambda: read_only["on"])
    monkeypatch.setattr(runtime_flags, "refresh_adapter_read_only", AsyncMock())
    monkeypatch.setattr(ptz_limit, "get_async_redis", valkey)
    monkeypatch.setattr(ptz_limit, "MOVE_LIMIT_SECONDS", 0.2)
    monkeypatch.setattr(ptz_limit, "STOP_AGAIN_AFTER", (0.01, 0.01))
    ptz_limit._here.clear()
    ptz_limit._limits.clear()

    async def send(action: str, **more: Any) -> dict[str, Any]:
        return await PTZService(db).control_ptz(row.id, action, **more)

    async def over() -> None:
        """Every limit came to its end."""
        while ptz_limit._limits:
            await asyncio.wait(set(ptz_limit._limits), timeout=5)

    yield SimpleNamespace(
        device=device, valkey=valkey, row=row, db=db, send=send, over=over, read_only=read_only
    )
    ptz_limit._limits.clear()


async def test_a_camera_nobody_stops_is_stopped(scene: Any) -> None:
    await scene.send("left")
    assert scene.device.turning
    await scene.over()
    assert not scene.device.turning
    assert scene.device.took == ["left", "stop"]


async def test_a_camera_that_was_stopped_gets_no_second_stop(scene: Any) -> None:
    await scene.send("left")
    await scene.send("stop")
    await scene.over()
    assert scene.device.took == ["left", "stop"]


async def test_the_limit_counts_from_the_last_move(scene: Any) -> None:
    await scene.send("left")
    await asyncio.sleep(0.12)
    await scene.send("up")
    await asyncio.sleep(0.12)  # the first move's limit is over, the second's is not
    assert scene.device.turning
    await scene.over()
    assert scene.device.took == ["left", "up", "stop"]


@pytest.mark.parametrize("command", [("stop", {}), ("preset", {"preset": 3}), ("up", {})])
async def test_a_command_at_another_api_process_counts(
    scene: Any, monkeypatch: pytest.MonkeyPatch, command: tuple[str, dict[str, Any]]
) -> None:
    await scene.send("left")
    ours, others = dict(ptz_limit._here), dict[Any, Any]()
    monkeypatch.setattr(ptz_limit, "_here", others)
    monkeypatch.setattr(ptz_limit, "MOVE_LIMIT_SECONDS", 60)
    await scene.send(command[0], **command[1])
    monkeypatch.setattr(ptz_limit, "_here", ours)
    first = next(iter(ptz_limit._limits))
    await asyncio.wait({first}, timeout=5)
    assert scene.device.took == ["left", command[0]]
    ptz_limit._limits.clear()


async def test_a_trip_to_a_preset_is_not_cut_short(scene: Any) -> None:
    await scene.send("left")
    await scene.send("preset", preset=3)
    await scene.over()
    assert scene.device.took == ["left", "preset"]


async def test_a_patrol_is_not_cut_short(scene: Any) -> None:
    await scene.send("left")
    mark = await ptz_limit.before_ptz_command(scene.device, scene.row.id, "patrol")
    await ptz_limit.after_ptz_command(scene.row.id, "patrol", mark)
    await scene.over()
    assert scene.device.took == ["left"]


async def test_a_patrol_after_a_move_the_camera_refused_is_not_cut_short(
    scene: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    turn = scene.device.ptz_control
    monkeypatch.setattr(
        scene.device, "ptz_control", AsyncMock(return_value=SimpleNamespace(success=False))
    )
    assert (await scene.send("left"))["success"] is False
    monkeypatch.setattr(scene.device, "ptz_control", turn)
    mark = await ptz_limit.before_ptz_command(scene.device, scene.row.id, "patrol")
    await ptz_limit.after_ptz_command(scene.row.id, "patrol", mark)
    await scene.over()
    assert scene.device.took == []


@pytest.mark.parametrize("refused", ["preset", "patrol"])
async def test_a_refused_preset_does_not_keep_it_turning(scene: Any, refused: str) -> None:
    """E1865: a preset the camera does not know switched the limit of the move off."""
    await scene.send("left")
    if refused == "preset":
        assert (await scene.send("preset", preset=9))["success"] is False
    else:
        await ptz_limit.before_ptz_command(scene.device, scene.row.id, "patrol")
    assert scene.device.turning
    await scene.over()
    assert not scene.device.turning


async def test_a_stop_that_overtakes_its_move_does_not_keep_it_turning(
    scene: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1865: a page that is closed sends the stop beside the move that is still open."""
    turn, sent, go = scene.device.ptz_control, asyncio.Event(), asyncio.Event()

    async def slow(device_id: str, action: str, speed: int = 50) -> Any:
        if action != "stop":
            sent.set()
            await go.wait()
        return await turn(device_id, action, speed)

    monkeypatch.setattr(scene.device, "ptz_control", slow)
    move = asyncio.create_task(scene.send("left"))
    await sent.wait()
    await scene.send("stop")
    go.set()
    await move
    assert scene.device.took == ["stop", "left"] and scene.device.turning
    await scene.over()
    assert not scene.device.turning


async def test_a_late_answer_to_a_preset_does_not_end_a_later_move(
    scene: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1873: it was noted as the last command, though somebody had moved the camera since."""
    trip, there, go = scene.device.goto_preset, asyncio.Event(), asyncio.Event()

    async def slow(device_id: str, preset: int) -> Any:
        done = await trip(device_id, preset)
        there.set()
        await go.wait()
        return done

    monkeypatch.setattr(scene.device, "goto_preset", slow)
    await scene.send("up")
    preset = asyncio.create_task(scene.send("preset", preset=3))
    await there.wait()
    await scene.send("left")
    go.set()
    await preset
    assert scene.device.turning
    await scene.over()
    assert not scene.device.turning


async def test_a_move_that_valkey_did_not_take_is_ended(
    scene: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1874: Valkey still named the move before it as the last one."""
    await scene.send("left")
    await scene.send("stop")
    monkeypatch.setattr(scene.valkey, "hset", AsyncMock(side_effect=ConnectionError))
    await scene.send("right")
    assert scene.device.turning
    await scene.over()
    assert not scene.device.turning


async def test_a_move_that_breaks_off_before_it_is_sent_keeps_the_limit(
    scene: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1874: the limit of the move before it was over, and the new one had not begun."""
    await scene.send("left")
    noting = asyncio.Event()

    async def hangs(key: str, mapping: dict[str, str]) -> None:
        noting.set()
        await asyncio.sleep(60)

    with monkeypatch.context() as while_it_hangs:
        while_it_hangs.setattr(scene.valkey, "hset", hangs)
        move = asyncio.create_task(scene.send("right"))
        await noting.wait()
        move.cancel()
        with pytest.raises(asyncio.CancelledError):
            await move
    assert scene.device.took == ["left"] and scene.device.turning
    await scene.over()
    assert not scene.device.turning


async def test_a_camera_that_is_not_marked_as_movable_is_stopped_too(scene: Any) -> None:
    """E1863: a rule moves it all the same, and its stop was refused."""
    scene.row.has_ptz = False
    with pytest.raises(CameraError, match="does not support PTZ"):
        await scene.send("left")
    mark = await ptz_limit.before_ptz_command(scene.device, scene.row.id, "left")
    await scene.device.ptz_control(str(scene.row.id), "left")
    await ptz_limit.after_ptz_command(scene.row.id, "left", mark)
    await scene.over()
    assert not scene.device.turning


async def test_without_valkey_the_camera_is_stopped_too(scene: Any) -> None:
    scene.valkey.down = True
    await scene.send("left")
    await scene.over()
    assert not scene.device.turning
    await scene.send("left")
    await scene.send("stop")
    await scene.over()
    assert scene.device.took == ["left", "stop", "left", "stop"]


async def test_a_stop_the_camera_did_not_take_is_sent_again(scene: Any) -> None:
    scene.device.deaf = 3
    await scene.send("left")
    assert (await scene.send("stop"))["success"] is False
    assert scene.device.turning
    await scene.over()
    assert not scene.device.turning


async def test_a_move_without_an_answer_is_ended(scene: Any, monkeypatch: Any) -> None:
    turn = scene.device.ptz_control

    async def broke_off(device_id: str, action: str, speed: int = 50) -> Any:
        done = await turn(device_id, action, speed)
        if action != "stop":
            raise TimeoutError
        return done

    monkeypatch.setattr(scene.device, "ptz_control", broke_off)
    with pytest.raises(CameraError):
        await scene.send("left")
    assert scene.device.turning
    await scene.over()
    assert not scene.device.turning


async def test_read_only_mode_turned_on_meanwhile_does_not_keep_it_turning(scene: Any) -> None:
    await scene.send("left")
    scene.read_only["on"] = True
    await scene.over()
    assert not scene.device.turning


async def test_when_the_api_stops_the_camera_stops_at_once(
    scene: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ptz_limit, "MOVE_LIMIT_SECONDS", 60)
    await scene.send("left")
    async with asyncio.timeout(5):
        await ptz_limit.end_moves_now()
    assert not scene.device.turning


async def test_a_camera_with_a_limit_of_its_own_gets_none_from_here(
    scene: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_Turning, "ptz_move_ends_itself", True, raising=False)
    await scene.send("left")
    assert not ptz_limit._limits
    # Which adapters that is: ONVIF sends PT5S with the move, ISAPI's move has no end.
    assert ONVIFAdapter.ptz_move_ends_itself is True
    assert HikvisionAdapter.ptz_move_ends_itself is False
