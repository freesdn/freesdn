# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Native camera automation must authorize the stored author before I/O."""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from app.services import automation
from app.services.automation import Action, ActionType, AutomationEngine

CAMERA_ACTIONS = [
    (ActionType.CAMERA_PTZ, "cameras.ptz", "can_ptz"),
    (ActionType.CAMERA_SNAPSHOT, "cameras.view", "can_live"),
    (ActionType.CAMERA_MOTION_DETECTION, "cameras.manage", "can_configure"),
    (ActionType.CAMERA_REBOOT, "cameras.manage", "can_configure"),
]


@pytest.fixture
def camera_authorization(monkeypatch):
    org, actor_id, camera_id, site_id = (uuid4() for _ in range(4))
    actor = SimpleNamespace(
        id=actor_id,
        organization_id=org,
        role="org_admin",
        is_active=True,
        deleted_at=None,
        site_access=[],
    )
    camera = SimpleNamespace(
        id=camera_id, organization_id=org, site_id=site_id, deleted_at=None, nvr_id=None
    )
    db = MagicMock()
    db.get = AsyncMock(return_value=camera)
    site_row = MagicMock()
    site_row.scalar_one_or_none.return_value = site_id
    site_row.one_or_none.return_value = (camera_id, site_id)
    db.execute = AsyncMock(return_value=site_row)
    db.__aenter__ = AsyncMock(return_value=db)
    db.__aexit__ = AsyncMock(return_value=False)
    monkeypatch.setattr("app.db.async_session_factory", MagicMock(return_value=db))
    lookup = AsyncMock(return_value=actor)
    monkeypatch.setattr("app.core.dependencies._get_user_by_id", lookup)
    access = AsyncMock(
        return_value={
            "has_access": True,
            "can_live": True,
            "can_ptz": True,
            "can_configure": True,
        }
    )
    monkeypatch.setattr("app.modules.cameras.service.CameraAccessService.check_access", access)
    adapter = SimpleNamespace(
        ptz_control=AsyncMock(return_value=SimpleNamespace(success=True)),
        goto_preset=AsyncMock(return_value=SimpleNamespace(success=True)),
        get_snapshot=AsyncMock(return_value=b"owned snapshot"),
        set_motion_detection=AsyncMock(return_value=SimpleNamespace(success=True)),
        reboot_device=AsyncMock(return_value=SimpleNamespace(success=True)),
        disconnect=AsyncMock(),
    )
    connect = AsyncMock(return_value=(adapter, 1))
    monkeypatch.setattr("app.modules.cameras.api._get_adapter_for_camera", connect)
    # These tests are about who may act; model a read-write install. Camera
    # configuration actions are staged writes (b7ee3133), so the fail-safe
    # read-only default would refuse them before authorization is reached.
    import app.core.runtime_flags as rf

    mode = {"read_only": False}
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: mode["read_only"])
    # The database is a mock, so a permitted write runs straight through the
    # chokepoint (covered by tests/api/test_direct_writes_are_staged.py and
    # test_automation_camera_writes_staged.py). In read-only mode the real
    # chokepoint runs: it refuses before any I/O.
    import app.services.device_writes as device_writes

    real_write = device_writes.write_through_staging

    async def _write(db, **kwargs):
        if mode["read_only"]:
            return await real_write(db, **kwargs)
        return await kwargs["perform"]()

    monkeypatch.setattr(device_writes, "write_through_staging", _write)
    return SimpleNamespace(
        mode=mode,
        engine=AutomationEngine(),
        actor=actor,
        camera=camera,
        db=db,
        lookup=lookup,
        access=access,
        adapter=adapter,
        connect=connect,
        context={"organization_id": str(org), "actor_id": str(actor_id)},
    )


@pytest.mark.parametrize("action_type,permission,flag", CAMERA_ACTIONS)
@pytest.mark.parametrize(
    "refusal",
    [
        "missing_actor",
        "invalid_actor",
        "deleted_actor",
        "inactive_actor",
        "foreign_actor",
        "missing_actor_row",
        "lost_permission",
        "outside_site",
        "camera_grant",
        "lookup_failure",
    ],
)
async def test_camera_automation_refuses_before_adapter_io(
    camera_authorization, action_type, permission, flag, refusal, monkeypatch
):
    f = camera_authorization
    if refusal == "missing_actor":
        f.context.pop("actor_id")
    elif refusal == "invalid_actor":
        f.context["actor_id"] = "not-a-uuid"
    elif refusal == "deleted_actor":
        f.actor.deleted_at = object()
    elif refusal == "inactive_actor":
        f.actor.is_active = False
    elif refusal == "foreign_actor":
        f.actor.organization_id = uuid4()
    elif refusal == "missing_actor_row":
        f.lookup.return_value = None
    elif refusal == "lost_permission":
        f.actor.role = "operator"
        monkeypatch.setattr(
            "app.core.dependencies._load_user_permissions", AsyncMock(return_value=[])
        )
    elif refusal == "outside_site":
        f.actor.role = "site_admin"
        f.actor.site_access = [SimpleNamespace(site_id=uuid4(), access_level="admin")]
    elif refusal == "camera_grant":
        f.access.return_value[flag] = False
    else:
        f.lookup.side_effect = RuntimeError("synthetic-private-database-detail")
    result = await f.engine._execute_action(
        Action(
            action_type=action_type,
            params={
                "camera_id": str(f.camera.id),
                "actor_id": str(uuid4()),  # An action payload cannot provide trusted identity.
                "__context__": {
                    "actor_id": str(uuid4()),
                    "organization_id": str(f.camera.organization_id),
                },
            },
        ),
        f.context,
    )
    assert result.success is False
    assert result.error and "synthetic-private-database-detail" not in result.error
    f.connect.assert_not_awaited()
    f.adapter.disconnect.assert_not_awaited()


@pytest.mark.parametrize("action_type,permission,flag", CAMERA_ACTIONS)
async def test_authorized_camera_action_uses_current_context_and_disconnects(
    camera_authorization, action_type, permission, flag
):
    f = camera_authorization
    result = await f.engine._execute_action(
        Action(
            action_type=action_type,
            params={
                "camera_id": str(f.camera.id),
                "actor_id": str(uuid4()),
            },
        ),
        f.context,
    )
    assert result.success is True
    f.lookup.assert_awaited_once_with(f.db, f.context["actor_id"])
    f.access.assert_awaited_once_with(
        user_id=f.actor.id,
        camera_id=f.camera.id,
        organization_id=f.camera.organization_id,
        user_role="org_admin",
    )
    f.connect.assert_awaited_once_with(f.camera, f.db)
    # Let go apart (G03-4): once its task has run.
    await asyncio.wait_for(asyncio.gather(*automation._CLOSING), 5)
    f.adapter.disconnect.assert_awaited_once()


@pytest.mark.parametrize("action_type,permission,flag", CAMERA_ACTIONS)
async def test_camera_access_lookup_error_is_fail_closed(
    camera_authorization, action_type, permission, flag
):
    f = camera_authorization
    f.access.side_effect = RuntimeError("synthetic-private-grant-detail")
    result = await f.engine._execute_action(
        Action(action_type=action_type, params={"camera_id": str(f.camera.id)}), f.context
    )
    assert result.success is False and "synthetic-private-grant-detail" not in result.error
    f.connect.assert_not_awaited()


@pytest.mark.parametrize("action_type,permission,flag", CAMERA_ACTIONS)
async def test_a_rule_leaves_the_cameras_alone_when_their_module_is_off(
    camera_authorization, monkeypatch, action_type, permission, flag
):
    """The module's own routes answer 403 then; a rule still moved, restarted and
    photographed cameras."""
    f = camera_authorization
    switched_off = AsyncMock(return_value=True)
    monkeypatch.setattr("app.modules.enablement.is_module_explicitly_disabled", switched_off)
    action = Action(action_type=action_type, params={"camera_id": str(f.camera.id)})
    result = await f.engine._execute_action(action, f.context)
    assert result.success is False
    assert result.error == "the 'cameras' module is disabled for this organization"
    switched_off.assert_awaited_once_with(f.db, f.camera.organization_id, "cameras")
    f.connect.assert_not_awaited()

    switched_off.return_value = False
    assert (await f.engine._execute_action(action, f.context)).success is True


async def test_camera_permission_revocation_is_observed_on_next_action(camera_authorization):
    f = camera_authorization
    action = Action(action_type=ActionType.CAMERA_REBOOT, params={"camera_id": str(f.camera.id)})
    first = await f.engine._execute_action(action, f.context)
    f.actor.is_active = False
    second = await f.engine._execute_action(action, f.context)
    assert first.success and not second.success
    assert f.lookup.await_count == 2
    f.connect.assert_awaited_once()


@pytest.mark.parametrize("action_type,permission,flag", CAMERA_ACTIONS)
@pytest.mark.parametrize("level", ["read", "unknown-level"])
async def test_camera_automation_honors_site_permission_ceiling(
    camera_authorization, action_type, permission, flag, level
):
    f = camera_authorization
    f.actor.role = "site_admin"
    f.actor.site_access = [SimpleNamespace(site_id=f.camera.site_id, access_level=level)]
    result = await f.engine._execute_action(
        Action(action_type=action_type, params={"camera_id": str(f.camera.id)}), f.context
    )
    allowed = level == "read" and action_type == ActionType.CAMERA_SNAPSHOT
    assert result.success is allowed
    assert f.connect.await_count == int(allowed)


async def test_read_only_mode_refuses_an_automation_camera_configuration_change(
    camera_authorization,
):
    """Turning motion detection on or off is a configuration write: while
    read-only mode is on, an automation rule cannot make it, and the camera is
    not asked."""
    f = camera_authorization
    f.mode["read_only"] = True
    result = await f.engine._execute_action(
        Action(
            action_type=ActionType.CAMERA_MOTION_DETECTION,
            params={"camera_id": str(f.camera.id), "actor_id": str(uuid4()), "enabled": True},
        ),
        f.context,
    )
    assert result.success is False
    f.adapter.set_motion_detection.assert_not_awaited()


@pytest.mark.parametrize("move", [{"ptz_action": "left"}, {"ptz_action": "preset", "preset": 2}])
async def test_read_only_mode_refuses_an_automation_ptz_move(camera_authorization, move):
    """A PTZ move or preset is a live device action: while read-only mode is on an
    automation rule cannot make it, and the camera is not looked up or reached
    (decided 2026-12-12; the handler passes force, which used to let it through)."""
    f = camera_authorization
    f.mode["read_only"] = True
    result = await f.engine._execute_action(
        Action(
            action_type=ActionType.CAMERA_PTZ,
            params={"camera_id": str(f.camera.id), "actor_id": str(uuid4()), **move},
        ),
        f.context,
    )
    assert result.success is False
    assert "Read-only mode is on" in (result.error or "")
    f.connect.assert_not_awaited()
    f.adapter.ptz_control.assert_not_awaited()
    f.adapter.goto_preset.assert_not_awaited()


async def _started(*mocks: AsyncMock) -> bool:
    """Whether each stalled cleanup has begun in its own task (a few loop turns)."""
    for _ in range(50):
        if all(mock.await_count for mock in mocks):
            return True
        await asyncio.sleep(0)
    return False


async def _never_done(*_a, **_kw) -> None:
    # Stalls well past the action's 3 s, yet ends: on code that waits for it, the stop
    # that ends the wait runs the rest of the way out, and an endless one hangs there.
    await asyncio.sleep(5)


@pytest.mark.parametrize("action_type,permission,flag", CAMERA_ACTIONS)
async def test_a_camera_action_returns_while_it_is_still_being_let_go(
    camera_authorization, action_type, permission, flag
):
    """a camera action waited for the camera
    to be let go and its session to close after it had its result, and a stop there
    left a done action's outcome unknown. Both happen apart now."""
    f = camera_authorization
    f.adapter.disconnect = AsyncMock(side_effect=_never_done)
    f.db.close = AsyncMock(side_effect=_never_done)
    f.db.__aexit__ = AsyncMock(side_effect=_never_done)
    try:
        result = await asyncio.wait_for(
            f.engine._execute_action(
                Action(
                    action_type=action_type,
                    params={"camera_id": str(f.camera.id), "actor_id": str(uuid4())},
                ),
                f.context,
            ),
            3,
        )
        assert result.success is True
        # Let go and closed all the same, apart (not left undone).
        assert await _started(f.adapter.disconnect, f.db.close)
    finally:
        for task in list(automation._CLOSING):
            task.cancel()
        await asyncio.wait_for(asyncio.gather(*automation._CLOSING, return_exceptions=True), 5)


async def test_an_alert_created_returns_while_its_session_is_still_closing(monkeypatch):
    """G03-4: alert.create read its alert back after the commit and waited for its
    session to close; a stop in either left a made alert's action unknown."""
    db = MagicMock()
    db.commit = AsyncMock()
    db.refresh = AsyncMock(side_effect=_never_done)
    db.close = AsyncMock(side_effect=_never_done)
    db.__aenter__ = AsyncMock(return_value=db)
    db.__aexit__ = AsyncMock(side_effect=_never_done)
    monkeypatch.setattr("app.db.async_session_factory", MagicMock(return_value=db))
    monkeypatch.setattr(automation, "_system_alert_rule_id", AsyncMock(return_value=uuid4()))
    # No open alert to count it on, and none before it still suppressed (E128);
    # announced apart (E126).
    db.scalar = AsyncMock(return_value=None)
    db.execute = AsyncMock(return_value=MagicMock(first=MagicMock(return_value=None)))
    announced = MagicMock()
    monkeypatch.setattr(automation, "_announce_apart", announced)
    try:
        result = await asyncio.wait_for(
            AutomationEngine()._execute_action(
                Action(action_type=ActionType.ALERT_CREATE, params={"title": "t"}),
                {"organization_id": str(uuid4())},
            ),
            3,
        )
        assert result.success is True
        (alert,) = [c.args[0] for c in db.add.call_args_list]
        assert result.output["alert_id"] == str(alert.id)
        db.commit.assert_awaited_once()
        db.refresh.assert_not_awaited()
        announced.assert_called_once_with(alert.id, fired=True)
        assert await _started(db.close)  # closed all the same, apart
    finally:
        for task in list(automation._CLOSING):
            task.cancel()
        await asyncio.wait_for(asyncio.gather(*automation._CLOSING, return_exceptions=True), 5)


async def test_read_only_mode_lets_an_automation_ptz_stop_through(camera_authorization):
    """Decided 2026-12-17 night (SORT row 74): a stop is the one live action read-only
    mode lets through; moves and presets stay refused (test above)."""
    f = camera_authorization
    f.mode["read_only"] = True
    result = await f.engine._execute_action(
        Action(
            action_type=ActionType.CAMERA_PTZ,
            params={"camera_id": str(f.camera.id), "ptz_action": "stop"},
        ),
        f.context,
    )
    assert result.success is True, result.error
    f.adapter.ptz_control.assert_awaited_once()
    assert f.adapter.ptz_control.await_args.kwargs["action"] == "stop"
    f.adapter.goto_preset.assert_not_awaited()


async def test_a_move_of_a_rule_without_a_stop_ends(camera_authorization, monkeypatch):
    """The rule's camera turned until somebody stopped it by hand (E1860)."""
    from app.modules.cameras import ptz_limit

    f = camera_authorization
    stopped = asyncio.Event()

    async def server_stop(camera_id):
        assert camera_id == f.camera.id
        stopped.set()
        return True

    monkeypatch.setattr(ptz_limit, "MOVE_LIMIT_SECONDS", 0.05)
    monkeypatch.setattr(ptz_limit, "_send_stop", server_stop)
    monkeypatch.setattr(ptz_limit, "get_async_redis", MagicMock(side_effect=ConnectionError))

    async def rule(action):
        result = await f.engine._execute_action(
            Action(
                action_type=ActionType.CAMERA_PTZ,
                params={"camera_id": str(f.camera.id), "ptz_action": action},
            ),
            f.context,
        )
        assert result.success is True, result.error
        await asyncio.sleep(0.01)  # what the engine does apart is done

    await rule("left")
    await asyncio.wait_for(stopped.wait(), 5)
    stopped.clear()
    monkeypatch.setattr(ptz_limit, "MOVE_LIMIT_SECONDS", 0.5)
    await rule("left")
    await rule("stop")
    await asyncio.wait(set(ptz_limit._limits), timeout=5)
    assert not stopped.is_set()  # the rule's own stop was enough
