# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Read-only mode stops every device action, live ones too (decided 2026-12-12).

PTZ moves and presets, patrols and two-way audio (Hikvision, ONVIF) and FreePBX
call control (originate, hang up, transfer, queue members) used to keep working in
read-only mode: the camera and VoIP services pass ``force=True``, and each adapter's
read-only gate let a listed "operational" action through with force. Now each is
refused before any device is contacted, as a read-only refusal (403), never a
device failure; ``force`` never lifts it, and no adapter gate lets force through.
"""

from __future__ import annotations

import pathlib
import re
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from app.adapters.exceptions import AdapterReadOnlyError

ADAPTERS = pathlib.Path(__file__).resolve().parents[2] / "app" / "adapters"


@pytest.fixture
def read_only(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.core.runtime_flags as runtime_flags

    monkeypatch.setattr(runtime_flags, "is_adapter_read_only", lambda: True)


def test_no_adapter_read_only_gate_lets_force_through() -> None:
    """Hikvision, ONVIF and FreePBX each had ``if force and <action> in
    _OPERATIONAL_...: return`` ahead of their read-only check."""
    found = [
        f"{path.relative_to(ADAPTERS)}:{n}"
        for path in sorted(ADAPTERS.rglob("*.py"))
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if re.search(r"\bif\s+force\s+and\b|_OPERATIONAL_(ACTIONS|OPS)\b", line)
    ]
    assert found == []


def test_the_refusal_needs_read_only(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.core.runtime_flags as runtime_flags
    from app.adapters.apply_context import refuse_live_action_in_read_only

    monkeypatch.setattr(runtime_flags, "is_adapter_read_only", lambda: False)
    refuse_live_action_in_read_only("PTZ move")

    monkeypatch.setattr(runtime_flags, "is_adapter_read_only", lambda: True)
    with pytest.raises(AdapterReadOnlyError) as refused:
        refuse_live_action_in_read_only("PTZ move")
    assert "Read-only mode is on: PTZ move refused" in str(refused.value)


@pytest.mark.parametrize("action", ["left", "zoom_in", "preset"])
async def test_a_ptz_move_or_preset_is_refused_before_the_camera_is_read(read_only, action) -> None:
    from app.modules.cameras.service import PTZService

    db = MagicMock()
    db.execute = AsyncMock()

    with pytest.raises(AdapterReadOnlyError):
        await PTZService(db).control_ptz(uuid4(), action, preset=1 if action == "preset" else None)
    db.execute.assert_not_awaited()


@pytest.mark.parametrize("method", ["start_audio_session", "stop_audio_session", "send"])
async def test_two_way_audio_is_refused_before_the_camera_is_reached(read_only, method) -> None:
    from app.modules.cameras.service import AudioService

    svc = AudioService(MagicMock())
    svc._get_camera_and_adapter = AsyncMock()  # type: ignore[method-assign]

    with pytest.raises(AdapterReadOnlyError):
        if method == "send":
            await svc.send_audio_chunk(uuid4(), b"\x00", uuid4())
        else:
            await getattr(svc, method)(uuid4(), uuid4())
    svc._get_camera_and_adapter.assert_not_awaited()


@pytest.mark.parametrize("route", ["start_ptz_tour", "start_audio_session", "stop_audio_session"])
async def test_the_camera_routes_refuse_before_the_camera_is_read(read_only, route) -> None:
    from app.modules.cameras import api as cameras_api

    service = MagicMock()
    service.get_camera = AsyncMock()
    kwargs = {"tour_id": 1} if "tour" in route else {}

    with pytest.raises(AdapterReadOnlyError):
        await getattr(cameras_api, route)(
            uuid4(), current_user=SimpleNamespace(), service=service, session=MagicMock(), **kwargs
        )
    service.get_camera.assert_not_awaited()


async def test_a_device_control_ptz_move_is_refused(read_only) -> None:
    from app.services.device_control import ActionRequest, ActionType, DeviceControlService

    adapter = MagicMock()
    adapter.ptz_control = AsyncMock()
    request = ActionRequest(
        device_id=uuid4(),
        action_type=ActionType.CAMERA_PTZ,
        parameters={"command": "left", "speed": 50},
        initiated_by="api",
    )

    with pytest.raises(AdapterReadOnlyError):
        await DeviceControlService.__new__(DeviceControlService)._execute_action_with_adapter(
            adapter, SimpleNamespace(id=uuid4(), external_id="cam-1"), request
        )
    adapter.ptz_control.assert_not_awaited()


@pytest.mark.parametrize(
    ("method", "args"),
    [
        ("originate_call", (uuid4(), "1001", "1002")),
        ("hangup_call", (uuid4(), "PJSIP/1001-00000001")),
        ("transfer_call", (uuid4(), "PJSIP/1001-00000001", "1003")),
        ("queue_add_member", (uuid4(), "700", "PJSIP/1001")),
        ("queue_remove_member", (uuid4(), "700", "PJSIP/1001")),
    ],
)
async def test_call_control_is_refused_before_the_pbx_is_reached(read_only, method, args) -> None:
    from app.modules.voip.service import VoIPService

    svc = VoIPService.__new__(VoIPService)
    svc._with_adapter = AsyncMock()  # type: ignore[method-assign]

    with pytest.raises(AdapterReadOnlyError):
        await getattr(svc, method)(*args)
    svc._with_adapter.assert_not_awaited()


async def test_the_refusal_answers_403_read_only(read_only) -> None:
    """The API answers a refused live action as read-only mode (403,
    ``adapter_read_only``), never as a failed device (the audio routes answered 502,
    the PTZ route "PTZ command failed")."""
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient

    from app.adapters.apply_context import refuse_live_action_in_read_only
    from app.core.middleware import setup_exception_handlers

    app = FastAPI()
    setup_exception_handlers(app)

    @app.post("/live")
    async def _live() -> None:
        refuse_live_action_in_read_only("PTZ move")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as client:
        answer = await client.post("/live")

    assert answer.status_code == 403
    assert answer.json()["error"]["type"] == "adapter_read_only"


# Read-only mode switched on after the up-front check: the adapter's own gate refuses,
# and the refusal reaches the caller as such (it used to become "PTZ command failed"
# or "Failed to start audio session").


async def test_a_ptz_refusal_from_the_adapter_stays_a_refusal(monkeypatch) -> None:
    import app.adapters as adapters_pkg
    import app.core.runtime_flags as runtime_flags
    from app.modules.cameras import service as camera_service

    monkeypatch.setattr(runtime_flags, "is_adapter_read_only", lambda: False)
    camera = SimpleNamespace(
        id=uuid4(),
        has_ptz=True,
        device_type="hikvision",
        ip_address="192.0.2.5",
        username="viewer",
        password_encrypted=None,
    )
    db = MagicMock()
    db.execute = AsyncMock(return_value=MagicMock(scalar_one_or_none=lambda: camera))
    adapter = MagicMock()
    adapter.ptz_control = AsyncMock(side_effect=AdapterReadOnlyError("read-only mode is on"))
    adapter.disconnect = AsyncMock()
    monkeypatch.setattr(adapters_pkg, "get_adapter", AsyncMock(return_value=adapter))
    monkeypatch.setattr(
        camera_service, "_checked_camera_address", AsyncMock(return_value="192.0.2.5")
    )

    with pytest.raises(AdapterReadOnlyError):
        await camera_service.PTZService(db).control_ptz(camera.id, "left")
    adapter.disconnect.assert_awaited()


@pytest.mark.parametrize(
    ("method", "call"),
    [
        ("start_audio_session", "open_two_way_audio"),
        ("stop_audio_session", "close_two_way_audio"),
        ("send", "send_audio_data"),
    ],
)
async def test_an_audio_refusal_from_the_adapter_stays_a_refusal(monkeypatch, method, call) -> None:
    import app.core.runtime_flags as runtime_flags
    from app.modules.cameras.service import AudioService

    monkeypatch.setattr(runtime_flags, "is_adapter_read_only", lambda: False)
    adapter = MagicMock()
    setattr(adapter, call, AsyncMock(side_effect=AdapterReadOnlyError("read-only mode is on")))
    adapter.disconnect = AsyncMock()
    svc = AudioService(MagicMock())
    svc._get_camera_and_adapter = AsyncMock(  # type: ignore[method-assign]
        return_value=(SimpleNamespace(id=uuid4()), adapter, 1)
    )

    with pytest.raises(AdapterReadOnlyError):
        if method == "send":
            await svc.send_audio_chunk(uuid4(), b"\x00", uuid4())
        else:
            await getattr(svc, method)(uuid4(), uuid4())


# the staged-apply window opened live actions too:
# the up-front check and the adapters' gates allowed every write inside an approved
# staged apply. A live action is never part of one.

HIKVISION_LIVE = [
    "PTZ control",
    "goto preset",
    "start patrol",
    "open two-way audio",
    "close two-way audio",
    "send audio data",
]


def test_an_apply_window_does_not_open_the_up_front_check(read_only) -> None:
    from app.adapters.apply_context import apply_window, refuse_live_action_in_read_only

    with apply_window(), pytest.raises(AdapterReadOnlyError):
        refuse_live_action_in_read_only("PTZ move")


@pytest.mark.parametrize(
    ("module", "action"),
    [("hikvision", a) for a in HIKVISION_LIVE]
    + [("onvif", "PTZ control"), ("onvif", "goto preset")],
)
def test_an_apply_window_does_not_open_a_live_action_at_the_adapter(
    monkeypatch, module, action
) -> None:
    import importlib

    from app.adapters.apply_context import apply_window

    adapter_module = importlib.import_module(f"app.adapters.{module}.adapter")
    monkeypatch.setattr(adapter_module, "_is_adapter_read_only", lambda: True)
    with apply_window(), pytest.raises(AdapterReadOnlyError):
        adapter_module._enforce_read_only(force=True, action=action)


@pytest.mark.parametrize("module", ["hikvision", "onvif"])
def test_a_config_write_inside_an_approved_apply_still_finishes(monkeypatch, module) -> None:
    import importlib

    from app.adapters.apply_context import apply_window

    adapter_module = importlib.import_module(f"app.adapters.{module}.adapter")
    monkeypatch.setattr(adapter_module, "_is_adapter_read_only", lambda: True)
    with apply_window():
        adapter_module._enforce_read_only(force=True, action="set preset")
    with pytest.raises(AdapterReadOnlyError):
        adapter_module._enforce_read_only(force=True, action="set preset")


@pytest.mark.parametrize(
    "op",
    [
        "AMI Originate",
        "AMI Hangup",
        "AMI Redirect",
        "queue add member",
        "queue remove member",
        "queue pause member",
    ],
)
def test_an_apply_window_does_not_open_freepbx_call_control(op) -> None:
    from app.adapters.apply_context import apply_window
    from app.adapters.freepbx.adapter import FreePBXAdapter, FreePBXReadOnlyError

    adapter = FreePBXAdapter(host="pbx.invalid", username="u", password="p", read_only=True)
    with apply_window(), pytest.raises(FreePBXReadOnlyError):
        adapter._check_write_allowed(True, op)


@pytest.mark.parametrize("module", ["hikvision", "onvif"])
def test_every_live_action_name_is_a_real_action(module) -> None:
    """A typo in the list would let an apply window open that action."""
    import importlib
    import inspect

    adapter_module = importlib.import_module(f"app.adapters.{module}.adapter")
    source = inspect.getsource(adapter_module)
    for action in adapter_module._LIVE_ACTIONS:
        assert f'action="{action}"' in source, action


def test_every_freepbx_live_op_is_a_real_op() -> None:
    import inspect

    import app.adapters.freepbx.adapter as freepbx

    source = inspect.getsource(freepbx)
    for op in freepbx.FreePBXAdapter._LIVE_OPS:
        assert f'self._check_write_allowed(force, "{op}")' in source, op


# a refusal that came after the up-front check
# (read-only mode switched on while the camera was reached) became a 502, and device
# control connected to the camera before it checked.


@pytest.mark.parametrize(
    ("route", "call"),
    [("start_audio_session", "open_two_way_audio"), ("stop_audio_session", "close_two_way_audio")],
)
async def test_a_late_refusal_on_an_audio_route_stays_a_refusal(monkeypatch, route, call) -> None:
    import app.core.runtime_flags as runtime_flags
    from app.modules.cameras import api as cameras_api

    monkeypatch.setattr(runtime_flags, "is_adapter_read_only", lambda: False)
    camera = SimpleNamespace(id=uuid4(), site_id=uuid4(), has_two_way_audio=True)
    service = MagicMock()
    service.get_camera = AsyncMock(return_value=camera)
    adapter = MagicMock()
    setattr(adapter, call, AsyncMock(side_effect=AdapterReadOnlyError("read-only mode is on")))
    adapter.disconnect = AsyncMock()
    monkeypatch.setattr(cameras_api, "org_scope_or_platform", lambda _user: None)
    monkeypatch.setattr(cameras_api, "assert_can_access_site", lambda *_a, **_k: None)
    monkeypatch.setattr(cameras_api, "_enforce_camera_access", AsyncMock())
    monkeypatch.setattr(
        cameras_api, "_get_adapter_for_camera", AsyncMock(return_value=(adapter, 1))
    )

    with pytest.raises(AdapterReadOnlyError):
        await getattr(cameras_api, route)(
            camera.id,
            current_user=SimpleNamespace(id=uuid4()),
            service=service,
            session=MagicMock(),
        )
    adapter.disconnect.assert_awaited()


@pytest.mark.parametrize("route", ["start_ptz_tour", "stop_ptz_tour"])
async def test_a_late_refusal_on_a_patrol_route_stays_a_refusal(monkeypatch, route) -> None:
    import app.core.runtime_flags as runtime_flags
    from app.modules.cameras import api as cameras_api

    monkeypatch.setattr(runtime_flags, "is_adapter_read_only", lambda: False)
    camera = SimpleNamespace(id=uuid4(), site_id=uuid4(), organization_id=uuid4(), name="cam")
    service = MagicMock()
    service.get_camera = AsyncMock(return_value=camera)
    adapter = MagicMock()
    adapter.disconnect = AsyncMock()
    monkeypatch.setattr(cameras_api, "org_scope_or_platform", lambda _user: None)
    monkeypatch.setattr(cameras_api, "assert_can_access_site", lambda *_a, **_k: None)
    monkeypatch.setattr(cameras_api, "_enforce_camera_access", AsyncMock())
    monkeypatch.setattr(
        cameras_api, "_get_adapter_for_camera", AsyncMock(return_value=(adapter, 1))
    )
    monkeypatch.setattr(cameras_api, "_camera_device_slot", AsyncMock(return_value="slot"))
    monkeypatch.setattr(
        cameras_api,
        "audited_device_action",
        AsyncMock(side_effect=AdapterReadOnlyError("read-only mode is on")),
    )
    user = SimpleNamespace(id=uuid4(), site_level_allows=lambda *_a: True)

    with pytest.raises(AdapterReadOnlyError):
        await getattr(cameras_api, route)(
            camera.id, tour_id=1, current_user=user, service=service, session=MagicMock()
        )
    adapter.disconnect.assert_awaited()


async def test_device_control_refuses_a_ptz_move_before_connecting(read_only) -> None:
    from app.services.device_control import ActionRequest, ActionType, DeviceControlService

    service = DeviceControlService.__new__(DeviceControlService)
    service.db = MagicMock()
    service.event_bus = MagicMock(publish=AsyncMock())
    device = SimpleNamespace(id=uuid4(), external_id="cam-1", site_id=None, name="cam")
    adapter = MagicMock()
    adapter.ptz_control = AsyncMock()
    service.get_device = AsyncMock(return_value=device)  # type: ignore[method-assign]
    service.get_adapter_for_device = AsyncMock(return_value=adapter)  # type: ignore[method-assign]
    service.check_capability = lambda *_a: True  # type: ignore[method-assign]

    response = await service.execute_action(
        ActionRequest(
            device_id=device.id,
            action_type=ActionType.CAMERA_PTZ,
            parameters={"command": "left", "speed": 50},
        )
    )

    assert response.success is False
    assert "read-only" in response.message
    adapter.__aenter__.assert_not_awaited()
    adapter.ptz_control.assert_not_awaited()


async def test_fabric_originate_reports_a_read_only_refusal_as_such(read_only) -> None:
    """Fabric answered a refused originate as
    ORIGINATE_ERROR, a failure it cannot tell from a broken PBX."""
    from app.modules.voip.module import _fabric_originate_handler

    ctx = SimpleNamespace(
        db=MagicMock(),
        organization_id=uuid4(),
        accessible_site_ids=None,
        params={"pbx_id": str(uuid4()), "extension": "1001", "destination": "1002"},
    )
    result = await _fabric_originate_handler(ctx)

    assert result.success is False
    assert result.error_code == "ADAPTER_READ_ONLY"


async def test_a_pbx_reload_refused_in_read_only_mode_is_a_refusal(monkeypatch) -> None:
    """a FreePBX reload the adapter refused in read-only
    mode answered 502 "PBX communication error"; it is read-only mode's refusal (403,
    through the API's handler), and the "needs reload" flag stays."""
    import app.core.runtime_flags as runtime_flags
    from app.adapters.base import AdapterResult

    # The service's own gate says read-write: the adapter's refusal is what is tested.
    monkeypatch.setattr(runtime_flags, "is_adapter_read_only", lambda: False)
    from app.adapters.freepbx.adapter import READ_ONLY_REFUSED
    from app.modules.voip.service import VoIPService

    refused = AdapterResult.fail(error="Read-only mode is on", error_code=READ_ONLY_REFUSED)
    adapter = SimpleNamespace(reload_pbx_config=AsyncMock(return_value=refused))
    pbx = SimpleNamespace(settings={"needs_reload": True})
    svc = VoIPService.__new__(VoIPService)

    async def _with_adapter(_pbx_id: Any, _what: str, op: Any) -> Any:
        return await op(adapter, pbx)

    svc._with_adapter = _with_adapter  # type: ignore[method-assign]

    with pytest.raises(AdapterReadOnlyError):
        await svc.reload_pbx_config(uuid4())
    assert pbx.settings == {"needs_reload": True}


async def test_a_pbx_reload_is_refused_on_the_switch_as_it_is_now(read_only) -> None:
    """a reload read only the adapter's
    gate, on this process's cache, so a switch turned on in another process let it
    through. The service reads the switch first: refused before the PBX is reached."""
    from app.modules.voip.service import VoIPService

    adapter = SimpleNamespace(reload_pbx_config=AsyncMock())
    svc = VoIPService.__new__(VoIPService)
    reached = AsyncMock()
    svc._with_adapter = reached  # type: ignore[method-assign]

    with pytest.raises(AdapterReadOnlyError):
        await svc.reload_pbx_config(uuid4())
    reached.assert_not_awaited()
    adapter.reload_pbx_config.assert_not_awaited()


def test_every_live_action_gate_reads_the_switch_now() -> None:
    """RO-1: a live action is refused on the switch as it is now, read again first
    (``refuse_live_action_now``), not on the few seconds' cache. The one exception is
    an audio chunk inside a session the switch was read for when it started: a read
    per chunk would put a Postgres round trip in the stream."""
    import ast
    from pathlib import Path

    app_dir = Path(__file__).resolve().parents[2] / "app"
    allowed = {
        ("adapters/apply_context.py", "refuse_live_action_now"),
        ("modules/cameras/service.py", "send_audio_chunk"),
    }
    found = set()
    for path in app_dir.rglob("*.py"):
        rel = path.relative_to(app_dir).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))

        def walk(node: ast.AST, owner: str, rel: str = rel) -> None:
            for child in ast.iter_child_nodes(node):
                name = owner
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    name = child.name
                if (
                    isinstance(child, ast.Call)
                    and isinstance(child.func, ast.Name)
                    and child.func.id == "refuse_live_action_in_read_only"
                ):
                    found.add((rel, owner))
                walk(child, name)

        walk(tree, "<module>")
    assert found == allowed


async def test_an_ap_locate_reads_the_switch_now_and_answers_a_refusal_as_one(
    monkeypatch,
) -> None:
    """an AP locate reached the Omada
    client's gate on this process's cache, and the route answered its refusal 502. The
    switch is read first, and a refusal is read-only mode's (403)."""
    import app.core.runtime_flags as runtime_flags
    from app.adapters.base import AdapterResult
    from app.api.v1.endpoints import access_points

    order: list[str] = []

    async def _refresh() -> None:
        order.append("switch read")

    class _Adapter:
        async def __aenter__(self) -> _Adapter:
            return self

        async def __aexit__(self, *_exc: Any) -> bool:
            return False

        async def locate_device(self, _mac: str, _duration: int) -> AdapterResult:
            order.append("controller reached")
            return AdapterResult.fail(error="Read-only mode is on", error_code="READ_ONLY")

    async def _ap(*_a: Any) -> Any:
        return SimpleNamespace(mac_address="aa:bb:cc:dd:ee:ff", name="ap")

    async def _adapter(_device: Any) -> _Adapter:
        return _Adapter()

    monkeypatch.setattr(runtime_flags, "refresh_adapter_read_only", _refresh)
    monkeypatch.setattr(access_points, "_get_ap", _ap)
    monkeypatch.setattr(access_points, "_get_adapter_for_device", _adapter)

    with pytest.raises(AdapterReadOnlyError):
        await access_points.locate_ap("ap-1", duration=30, session=MagicMock(), _user=None)
    assert order == ["switch read", "controller reached"]


# Decided 2026-12-17 night (SORT row 74): read-only mode lets a PTZ stop through, and only
# a stop. A move started before the switch was turned on could not be stopped from
# FreeSDN until it was turned off again; a stop changes nothing lasting.


async def test_a_ptz_stop_reaches_the_camera_in_read_only_mode(read_only) -> None:
    from app.modules.cameras.service import CameraNotFoundError, PTZService

    db = MagicMock()
    db.execute = AsyncMock(return_value=MagicMock(scalar_one_or_none=lambda: None))

    # Not refused: the camera is looked up (and here not found).
    with pytest.raises(CameraNotFoundError):
        await PTZService(db).control_ptz(uuid4(), "stop")
    db.execute.assert_awaited()


async def test_a_ptz_stop_reaches_an_nvr_channels_camera_on_its_channel(
    read_only, monkeypatch
) -> None:
    """12-18 review (High): the stop reached an NVR channel's camera at the NVR without
    its channel, so the adapter stopped channel 1 and answered done while channel 3
    moved on."""
    import inspect

    import app.adapters as adapters_pkg
    from app.modules.cameras import service as camera_service

    nvr = SimpleNamespace(
        id=uuid4(),
        ip_address="192.0.2.9",
        port=80,
        username="nvr-viewer",
        password_encrypted=None,
    )
    camera = SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        nvr_id=nvr.id,
        channel_id=3,
        has_ptz=True,
        device_type="hikvision",
        ip_address="192.0.2.9",
        username="viewer",
        password_encrypted=None,
    )
    answers = iter([camera, nvr])
    db = MagicMock()
    db.execute = AsyncMock(
        side_effect=lambda *_a, **_k: MagicMock(scalar_one_or_none=lambda: next(answers))
    )
    sent: dict = {}

    async def _ptz_control(device_id, action, speed=50, channel=None, *, force=False):
        sent.update(action=action, channel=channel)
        return SimpleNamespace(success=True, data={}, error=None)

    assert "channel" in inspect.signature(_ptz_control).parameters
    adapter = MagicMock()
    adapter.ptz_control = _ptz_control
    adapter.disconnect = AsyncMock()
    reached: dict = {}

    async def _get_adapter(**kwargs):
        reached.update(kwargs)
        return adapter

    monkeypatch.setattr(adapters_pkg, "get_adapter", _get_adapter)
    monkeypatch.setattr(
        camera_service, "_checked_camera_address", AsyncMock(side_effect=lambda host: host)
    )

    await camera_service.PTZService(db).control_ptz(camera.id, "stop")

    assert sent == {"action": "stop", "channel": 3}
    assert reached["host"] == "192.0.2.9" and reached["username"] == "nvr-viewer"


def _ptz_through_nvr(monkeypatch, camera, nvr) -> tuple[dict, dict, Any]:
    """The camera and NVR rows as the PTZ service reads them, a recording adapter."""
    import app.adapters as adapters_pkg
    from app.modules.cameras import service as camera_service

    answers = iter([camera, nvr])
    db = MagicMock()
    db.execute = AsyncMock(
        side_effect=lambda *_a, **_k: MagicMock(scalar_one_or_none=lambda: next(answers))
    )
    sent: dict = {}
    reached: dict = {}

    async def _ptz_control(device_id, action, speed=50, channel=None, *, force=False):
        sent.update(action=action, channel=channel)
        return SimpleNamespace(success=True, data={}, error=None)

    adapter = MagicMock()
    adapter.ptz_control = _ptz_control
    adapter.disconnect = AsyncMock()

    async def _get_adapter(**kwargs):
        reached.update(kwargs)
        return adapter

    monkeypatch.setattr(adapters_pkg, "get_adapter", _get_adapter)
    monkeypatch.setattr(
        camera_service, "_checked_camera_address", AsyncMock(side_effect=lambda host: host)
    )
    return sent, reached, camera_service.PTZService(db)


async def test_a_ptz_stop_reaches_the_nvr_at_its_web_port(read_only, monkeypatch) -> None:
    """12-18 recheck (High): the NVR's web port was not passed, so an NVR on 8080 was
    called on 80 and never got the stop."""
    nvr = SimpleNamespace(
        id=uuid4(), ip_address="192.0.2.9", port=8080, username="nvr", password_encrypted=None
    )
    camera = SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        nvr_id=nvr.id,
        channel_id=2,
        has_ptz=True,
        device_type="onvif",
        ip_address="192.0.2.50",
        port=554,
        username="viewer",
        password_encrypted=None,
    )
    sent, reached, service = _ptz_through_nvr(monkeypatch, camera, nvr)

    await service.control_ptz(camera.id, "stop")

    assert reached["host"] == "192.0.2.9" and reached["port"] == 8080
    assert sent == {"action": "stop", "channel": 2}


@pytest.mark.parametrize("channel_id", [None, 0])
async def test_a_camera_on_an_nvr_without_its_channel_is_not_sent_to_channel_1(
    read_only, monkeypatch, channel_id
) -> None:
    """12-18 recheck (High): a camera attached to an NVR with no channel recorded was
    sent to channel 1, another camera's, and its stop answered done."""
    from app.modules.cameras.service import CameraError

    nvr = SimpleNamespace(
        id=uuid4(), ip_address="192.0.2.9", port=80, username="nvr", password_encrypted=None
    )
    camera = SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        nvr_id=nvr.id,
        channel_id=channel_id,
        has_ptz=True,
        device_type="hikvision",
        ip_address="192.0.2.50",
        username="viewer",
        password_encrypted=None,
    )
    sent, reached, service = _ptz_through_nvr(monkeypatch, camera, nvr)

    with pytest.raises(CameraError, match="without a recorded channel"):
        await service.control_ptz(camera.id, "stop")
    assert sent == {} and reached == {}


@pytest.mark.parametrize("module", ["hikvision", "onvif"])
async def test_the_adapter_lets_only_a_ptz_stop_through(monkeypatch, module) -> None:
    import importlib

    adapter_module = importlib.import_module(f"app.adapters.{module}.adapter")
    monkeypatch.setattr(adapter_module, "_is_adapter_read_only", lambda: True)
    cls = adapter_module.HikvisionAdapter if module == "hikvision" else adapter_module.ONVIFAdapter

    class _Reached(Exception):
        pass

    adapter = cls.__new__(cls)
    adapter._connected = False
    adapter.connect = AsyncMock(side_effect=_Reached())  # type: ignore[method-assign]

    with pytest.raises(_Reached):
        await adapter.ptz_control(device_id="cam", action="stop", force=True)
    with pytest.raises(_Reached):
        await adapter.ptz_control(device_id="cam", action="STOP")
    for move in ("left", "zoom_in", "up_right"):
        with pytest.raises(AdapterReadOnlyError):
            await adapter.ptz_control(device_id="cam", action=move, force=True)
    with pytest.raises(AdapterReadOnlyError):
        await adapter.goto_preset(device_id="cam", preset=1, force=True)
    adapter_module._enforce_read_only(force=False, action="PTZ stop")


async def test_a_device_control_ptz_stop_reaches_the_camera(read_only) -> None:
    from app.services.device_control import ActionRequest, ActionType, DeviceControlService

    adapter = MagicMock()
    adapter.ptz_control = AsyncMock(return_value="stopped")
    request = ActionRequest(
        device_id=uuid4(),
        action_type=ActionType.CAMERA_PTZ,
        parameters={"command": "stop", "speed": 50},
        initiated_by="api",
    )

    answer = await DeviceControlService.__new__(DeviceControlService)._execute_action_with_adapter(
        adapter, SimpleNamespace(id=uuid4(), external_id="cam-1"), request
    )

    assert answer == "stopped"
    adapter.ptz_control.assert_awaited_once_with("cam-1", "stop", 50)


def test_only_stop_counts_as_a_stop() -> None:
    from app.adapters.apply_context import is_ptz_stop

    assert is_ptz_stop("stop") and is_ptz_stop("Stop")
    for other in ("left", "preset", "stop_patrol", " stop", "", None, 0, ["stop"]):
        assert not is_ptz_stop(other), other


# Decided 2026-12-18: a patrol stop works in read-only mode too, as a PTZ stop does;
# starting a patrol stays refused.


async def test_a_patrol_stop_reaches_the_camera_in_read_only_mode(monkeypatch, read_only) -> None:
    from app.modules.cameras import api as cameras_api

    camera = SimpleNamespace(id=uuid4(), site_id=uuid4(), organization_id=uuid4(), name="cam")
    service = MagicMock()
    service.get_camera = AsyncMock(return_value=camera)
    adapter = MagicMock()
    adapter.disconnect = AsyncMock()
    adapter.stop_patrol = AsyncMock(return_value={"success": True, "message": "stopped"})
    monkeypatch.setattr(cameras_api, "org_scope_or_platform", lambda _user: None)
    monkeypatch.setattr(cameras_api, "assert_can_access_site", lambda *_a, **_k: None)
    monkeypatch.setattr(
        cameras_api, "_get_adapter_for_camera", AsyncMock(return_value=(adapter, 1))
    )
    monkeypatch.setattr(cameras_api, "_camera_device_slot", AsyncMock(return_value="slot"))
    monkeypatch.setattr(cameras_api, "_enforce_camera_access", AsyncMock())

    async def _perform(_session, **kwargs):
        return await kwargs["perform"]()

    monkeypatch.setattr(cameras_api, "audited_device_action", _perform)
    user = SimpleNamespace(id=uuid4(), site_level_allows=lambda *_a: True)

    answer = await cameras_api.stop_ptz_tour(
        camera.id, tour_id=1, current_user=user, service=service, session=MagicMock()
    )

    assert answer.success is True
    adapter.stop_patrol.assert_awaited_once()

    with pytest.raises(AdapterReadOnlyError):
        await cameras_api.start_ptz_tour(
            camera.id, tour_id=1, current_user=user, service=service, session=MagicMock()
        )


async def test_the_adapter_lets_a_patrol_stop_through_not_a_start(monkeypatch) -> None:
    from app.adapters.hikvision import adapter as hik

    monkeypatch.setattr(hik, "_is_adapter_read_only", lambda: True)

    class _Reached(Exception):
        pass

    adapter = hik.HikvisionAdapter.__new__(hik.HikvisionAdapter)
    adapter._connected = False
    adapter.connect = AsyncMock(side_effect=_Reached())  # type: ignore[method-assign]

    with pytest.raises(_Reached):
        await adapter.stop_patrol(1, force=False)
    with pytest.raises(AdapterReadOnlyError):
        await adapter.start_patrol(1, force=True)
