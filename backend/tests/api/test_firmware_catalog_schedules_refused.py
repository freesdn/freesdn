# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A catalog firmware schedule that would run is refused while no executor is connected.

No verified catalog-binary executor exists: every catalog job fails without trying a
device. The page warned and disabled its schedule actions, but the API still saved an
enabled schedule (201), turned one on and ran one now (200), and the scheduled check
queued a job for each due schedule that then failed (SORT B44). Saving one new, keeping
or turning one on, and running one now are refused (422); reading one, a save that
leaves one off (turning it off among them) and deleting one still work.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

import app.services.firmware as firmware_service
from app.api.v1.endpoints import firmware as routes
from app.core.dependencies import CurrentUser
from app.models.core import UserRole
from app.schemas.firmware import ScheduleCreate, ScheduleUpdate, UpgradeJobCreate
from app.services.firmware import PersistentFirmwareService as Service


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    org = uuid4()
    stored = SimpleNamespace(id=uuid4(), organization_id=org, site_id=None, is_enabled=True)
    calls: dict[str, list[Any]] = {"create": [], "update": [], "toggle": [], "run": []}

    async def create(_session: Any, payload: dict[str, Any], user_id: Any = None) -> Any:
        calls["create"].append(payload)
        return SimpleNamespace(id=uuid4(), **payload)

    async def update(_session: Any, _schedule_id: Any, payload: dict[str, Any]) -> Any:
        calls["update"].append(payload)
        return SimpleNamespace(id=stored.id, **payload)

    async def toggle(_session: Any, schedule_id: Any) -> Any:
        calls["toggle"].append(schedule_id)
        return SimpleNamespace(id=stored.id, is_enabled=not stored.is_enabled)

    async def run_now(_session: Any, schedule_id: Any) -> Any:
        calls["run"].append(schedule_id)
        return SimpleNamespace(id=uuid4())

    monkeypatch.setattr(Service, "get_schedule", AsyncMock(return_value=stored))
    monkeypatch.setattr(Service, "create_schedule", create)
    monkeypatch.setattr(Service, "update_schedule", update)
    monkeypatch.setattr(Service, "toggle_schedule", toggle)
    monkeypatch.setattr(Service, "run_schedule_now", run_now)
    monkeypatch.setattr(Service, "delete_schedule", AsyncMock(return_value=True))
    from app.tasks import firmware as firmware_tasks

    dispatched: list[Any] = []
    monkeypatch.setattr(
        firmware_tasks.run_firmware_upgrade, "delay", lambda job_id: dispatched.append(job_id)
    )
    user = CurrentUser(
        user=SimpleNamespace(id=uuid4(), organization_id=org, role=UserRole.ORG_ADMIN),
        permissions=["*"],
    )
    return SimpleNamespace(
        user=user, stored=stored, calls=calls, dispatched=dispatched, session=AsyncMock()
    )


def _refused(caught: pytest.ExceptionInfo[HTTPException]) -> None:
    assert caught.value.status_code == 422
    assert caught.value.detail == firmware_service.CATALOG_SCHEDULE_UNAVAILABLE


@pytest.mark.parametrize("enabled", [True, False], ids=["on", "off"])
async def test_a_new_schedule_is_refused(world: SimpleNamespace, enabled: bool) -> None:
    with pytest.raises(HTTPException) as caught:
        await routes.create_schedule(
            ScheduleCreate(name="Sunday upgrade", is_enabled=enabled),
            session=world.session,
            user=world.user,
        )

    _refused(caught)
    assert world.calls["create"] == []


@pytest.mark.parametrize(
    ("stored_on", "body"),
    [
        pytest.param(True, {"name": "Renamed"}, id="an edit of one left on"),
        pytest.param(True, {}, id="an empty save of one left on"),
        pytest.param(True, {"is_enabled": True, "name": "Renamed"}, id="saved on"),
        pytest.param(False, {"is_enabled": True}, id="turned on"),
        pytest.param(False, {"is_enabled": True, "name": "Renamed"}, id="turned on and edited"),
    ],
)
async def test_a_save_that_leaves_or_turns_it_on_is_refused(
    world: SimpleNamespace, stored_on: bool, body: dict[str, Any]
) -> None:
    world.stored.is_enabled = stored_on

    with pytest.raises(HTTPException) as caught:
        await routes.update_schedule(
            world.stored.id, ScheduleUpdate(**body), session=world.session, user=world.user
        )

    _refused(caught)
    assert world.calls["update"] == []


@pytest.mark.parametrize(
    ("stored_on", "body"),
    [
        pytest.param(True, {"is_enabled": False}, id="turned off"),
        pytest.param(False, {"is_enabled": False}, id="off and staying off"),
        pytest.param(False, {}, id="an empty save of one left off"),
        pytest.param(False, {"is_enabled": None}, id="a null switch of one left off"),
        pytest.param(True, {"is_enabled": False, "name": "Renamed"}, id="turned off and edited"),
        pytest.param(False, {"name": "Renamed"}, id="an edit of one left off"),
    ],
)
async def test_a_save_that_leaves_it_off_is_kept(
    world: SimpleNamespace, stored_on: bool, body: dict[str, Any]
) -> None:
    world.stored.is_enabled = stored_on

    saved = await routes.update_schedule(
        world.stored.id, ScheduleUpdate(**body), session=world.session, user=world.user
    )

    assert world.calls["update"] == [ScheduleUpdate(**body).model_dump(exclude_unset=True)]
    assert saved.id == world.stored.id


async def test_turning_one_on_is_refused_and_turning_it_off_is_not(
    world: SimpleNamespace,
) -> None:
    world.stored.is_enabled = False
    with pytest.raises(HTTPException) as caught:
        await routes.toggle_schedule(world.stored.id, session=world.session, user=world.user)
    _refused(caught)
    assert world.calls["toggle"] == []

    world.stored.is_enabled = True
    answer = await routes.toggle_schedule(world.stored.id, session=world.session, user=world.user)
    assert answer == {"id": str(world.stored.id), "is_enabled": False}


async def test_running_one_now_is_refused_and_queues_nothing(world: SimpleNamespace) -> None:
    with pytest.raises(HTTPException) as caught:
        await routes.run_schedule_now(world.stored.id, session=world.session, user=world.user)

    _refused(caught)
    assert world.calls["run"] == []
    assert world.dispatched == []


async def test_an_unknown_schedule_is_still_not_found(world: SimpleNamespace) -> None:
    Service.get_schedule.return_value = None  # type: ignore[attr-defined]

    for call in (
        routes.update_schedule(
            world.stored.id, ScheduleUpdate(), session=world.session, user=world.user
        ),
        routes.toggle_schedule(world.stored.id, session=world.session, user=world.user),
        routes.run_schedule_now(world.stored.id, session=world.session, user=world.user),
    ):
        with pytest.raises(HTTPException) as caught:
            await call
        assert caught.value.status_code == 404


async def test_one_is_still_deleted(world: SimpleNamespace) -> None:
    await routes.delete_schedule(world.stored.id, session=world.session, user=world.user)

    Service.delete_schedule.assert_awaited_once()  # type: ignore[attr-defined]


async def test_a_job_for_a_planned_time_is_not_run_at_once(
    world: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E821: nothing starts a job at its time. It was stored with the time and run now."""
    created = AsyncMock(return_value=SimpleNamespace(id=uuid4()))
    ran = AsyncMock()
    monkeypatch.setattr(Service, "create_job", created)
    monkeypatch.setattr(Service, "run_upgrade_job", ran)

    with pytest.raises(HTTPException) as caught:
        await routes.create_job(
            UpgradeJobCreate(
                device_ids=[uuid4()], scheduled_at=datetime.now(UTC) + timedelta(days=1)
            ),
            session=world.session,
            user=world.user,
        )

    assert caught.value.status_code == 422
    assert "planned time" in caught.value.detail
    created.assert_not_awaited()
    ran.assert_not_awaited()


@pytest.mark.parametrize("stored", [True, False])
async def test_a_state_that_is_named_is_the_one_it_gets(
    world: SimpleNamespace, stored: bool
) -> None:
    """E1738: the body was not read, and "off" for a schedule that was off turned it on."""
    world.stored.is_enabled = stored
    off = routes.ScheduleToggleIn(is_enabled=False)

    answer = await routes.toggle_schedule(
        world.stored.id, off, session=world.session, user=world.user
    )

    assert answer["is_enabled"] is False
    assert len(world.calls["toggle"]) == int(stored)


def test_a_switch_that_names_no_state_or_another_field_is_refused() -> None:
    from pydantic import ValidationError

    from app.api.v1.endpoints.backups import ToggleBody

    for body in ({}, {"enabled": False}):
        with pytest.raises(ValidationError):
            ToggleBody.model_validate(body)
    with pytest.raises(ValidationError):
        routes.ScheduleToggleIn.model_validate({"enabled": False})
    assert ToggleBody(is_enabled=False).is_enabled is False
