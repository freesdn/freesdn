# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""No rule adopts a device that somebody forgot or deleted, until a user adopts it.

Review of the merged sync round, point 1. The controller lists a device that was forgotten
as waiting for its adoption. Once its record was deleted as well, the next discovery took
it for a new device, and the auto-adoption rule adopted it again.

The discovery, the pages and the database are real; the controller is a stand-in.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select, update

from app.adapters.base import AdapterResult
from app.api.v1.endpoints import controllers, devices
from app.core.dependencies import CurrentUser
from app.models.core import Controller, User
from app.models.devices import Device
from app.models.ztp import AdoptionJob, AutoAdoptionRule, MACPreRegistration
from app.services.ztp import ZTPEngine
from app.tasks import adoption
from tests.tasks.test_discovery_sites_and_status import (  # noqa: F401 - world is a fixture
    _discover,
    _found,
    _mac,
    world,
)

_evaluate = ZTPEngine.evaluate_device
_IN_USE = {"status": 14, "statusCategory": 1}
_WAITS = {"status": 20, "statusCategory": 2}


@pytest.fixture
async def w(world: Any, monkeypatch: pytest.MonkeyPatch) -> Any:  # noqa: F811
    """A device that is in use on a controller, and a rule that adopts whatever waits."""

    async def _done(*_args: Any, **_kwargs: Any) -> Any:
        return AdapterResult.ok({})

    async def _no_adapter(*_args: Any) -> None:
        return None

    monkeypatch.setattr(ZTPEngine, "evaluate_device", _evaluate)
    monkeypatch.setattr(adoption.execute_adoption, "delay", lambda _job: None)
    monkeypatch.setattr(devices, "_get_adapter_for_device", _no_adapter)
    monkeypatch.setattr(devices, "write_device_config", _done)
    world.db.add(AutoAdoptionRule(organization_id=world.org.id, name="all", enabled=True))
    world.user = CurrentUser(
        user=User(
            id=uuid4(),
            email=f"{uuid4().hex[:10]}@example.com",
            organization_id=world.org.id,
            role="org_admin",
            hashed_password="x",
            is_active=True,
        ),
        permissions=["*"],
    )
    world.org_id = world.org.id
    world.mac = _mac()
    world.found = [_found(world.mac, raw_data=_IN_USE)]
    await world.db.commit()
    await _discover(world)
    return world


async def _device_id(w: Any) -> Any:
    return await w.db.scalar(
        select(Device.id).where(Device.mac_address == w.mac, Device.deleted_at.is_(None))
    )


async def _forget(w: Any) -> None:
    await devices.forget_device(await _device_id(w), w.user, w.db, confirm=True)


async def _delete(w: Any) -> None:
    await devices.delete_device(await _device_id(w), w.user, w.db)
    await w.db.commit()


async def _adopt(w: Any) -> None:
    await devices.adopt_device(await _device_id(w), w.user, w.db)


async def _add_controller(w: Any, site: Any) -> None:
    w.ctrl = Controller(
        name="omada",
        controller_type="omada",
        host="192.0.2.2",
        port=8043,
        site_id=site.id,
        is_active=True,
        sync_enabled=True,
        config={},
    )
    w.db.add(w.ctrl)
    await w.db.commit()


async def _another_controller(w: Any) -> None:
    await _add_controller(w, w.b)


async def _delete_the_site(w: Any) -> None:
    w.a.deleted_at = datetime.now(UTC)
    await w.db.commit()


async def _controller_again(w: Any) -> None:
    """The controller is deleted, with all its devices, and added once more."""
    await controllers.delete_controller(w.ctrl.id, w.user, w.db)
    await w.db.commit()
    await _add_controller(w, w.a)


async def _another_spelling(w: Any) -> None:
    """As a record from before 27.01, or one a module made, may hold the MAC."""
    bare = w.mac.replace(":", "").lower()
    await w.db.execute(
        update(Device)
        .where(Device.mac_address == w.mac)
        .values(mac_address=f"{bare[:4]}.{bare[4:8]}.{bare[8:]}")
        .execution_options(synchronize_session=False)
    )
    await w.db.commit()


async def _jobs(w: Any) -> list[str]:
    """What started an adoption, once the controller lists the device as waiting."""
    w.found = [_found(w.mac, raw_data=_WAITS)]
    await _discover(w)
    assert await _device_id(w) is not None
    return list(
        await w.db.scalars(
            select(AdoptionJob.triggered_by).where(AdoptionJob.organization_id == w.org_id)
        )
    )


_Step = Callable[[Any], Awaitable[None]]


@pytest.mark.parametrize(
    "steps",
    [
        pytest.param([_forget, _delete], id="forgotten and deleted"),
        pytest.param([_delete], id="deleted only"),
        pytest.param([_forget, _controller_again], id="deleted with its controller"),
        pytest.param([_forget, _delete, _another_controller], id="found by another controller"),
        pytest.param(
            [_forget, _delete, _another_controller, _delete_the_site], id="its site deleted, too"
        ),
        pytest.param([_forget, _delete, _another_spelling], id="its MAC in another spelling"),
        pytest.param([_forget, _adopt, _forget, _controller_again], id="adopted in between"),
    ],
)
async def test_no_rule_adopts_a_device_that_somebody_forgot(w: Any, steps: list[_Step]) -> None:
    for step in steps:
        await step(w)

    assert await _jobs(w) == []


@pytest.mark.parametrize(
    "steps",
    [
        pytest.param([_controller_again], id="nobody forgot it"),
        pytest.param([_forget, _adopt, _controller_again], id="adopted again since"),
    ],
)
async def test_a_rule_adopts_what_nobody_forgot(w: Any, steps: list[_Step]) -> None:
    """Who deletes a controller says nothing of each of its devices, and a user that adopts
    a device wants it back."""
    for step in steps:
        await step(w)

    assert await _jobs(w) == ["auto_rule"]


@pytest.mark.parametrize(("made", "jobs"), [("before", []), ("after", ["mac_preregister"])])
async def test_a_pre_registration_made_after_that_adopts_it(
    w: Any, made: str, jobs: list[str]
) -> None:
    """It is a user's word on this very device, and the last word counts."""
    await _forget(w)
    await _delete(w)
    at = datetime.now(UTC) + timedelta(minutes=5 if made == "after" else -5)
    w.db.add(MACPreRegistration(organization_id=w.org_id, mac_address=w.mac, created_at=at))
    await w.db.commit()

    assert await _jobs(w) == jobs


async def test_the_page_says_so(w: Any) -> None:
    """A pre-registration is looked at when a record is made: the page named it as a way to
    get back a device whose record is still there."""
    answer = await devices.forget_device(await _device_id(w), w.user, w.db, confirm=True)

    assert answer["message"].endswith("No auto-adoption rule adopts it again: adopt it yourself.")
