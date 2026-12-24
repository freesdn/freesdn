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
from fastapi import HTTPException
from sqlalchemy import select, update

from app.adapters.base import AdapterResult
from app.api.v1.endpoints import controllers, devices
from app.api.v1.endpoints import ztp as ztp_routes
from app.core.dependencies import CurrentUser
from app.core.events import EventType
from app.models.core import Controller, User
from app.models.devices import Device
from app.models.ztp import AdoptionJob, AutoAdoptionRule, MACPreRegistration
from app.services import ztp
from app.services.discovered_hosts import unwanted_since
from app.services.ztp import ZTPEngine
from app.tasks import adoption, discovery
from tests.tasks.test_discovery_sites_and_status import (  # noqa: F401 - world is a fixture
    _discover,
    _found,
    _mac,
    _Omada,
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
    w.found = [_found(w.mac, raw_data=_WAITS, status="adopting")]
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


async def _register(w: Any, how: str) -> None:
    one = ztp_routes.MACPreRegCreate(mac_address=w.mac, device_name="hall")
    if how == "one":
        await ztp_routes.create_pre_registration(one, session=w.db, user=w.user)
    else:
        many = ztp_routes.MACPreRegBulk(registrations=[one])
        answer = await ztp_routes.bulk_pre_register(many, session=w.db, user=w.user)
        assert answer == {"created": 1, "skipped": 0}
    # The database takes the start of the transaction, which is that of the whole test here.
    its_own = select(MACPreRegistration).where(MACPreRegistration.mac_address == w.mac)
    (await w.db.scalars(its_own)).one().created_at = datetime.now(UTC)
    await w.db.commit()


@pytest.mark.parametrize("before", [False, True], ids=["for the first time", "once more"])
@pytest.mark.parametrize("how", ["one", "many"])
async def test_a_device_that_waits_is_pre_registered(w: Any, how: str, before: bool) -> None:
    """E694: a pre-registration was looked at only when a record was made, and a device that
    was forgotten keeps its own. One from before that counts no more, and blocked a new one."""
    if before:
        await _register(w, how)
    await _forget(w)
    assert await _jobs(w) == []

    await _register(w, how)

    assert await _jobs(w) == ["mac_preregister"]
    assert await _jobs(w) == ["mac_preregister"]  # one adoption, whatever runs after it
    stored = select(Device.name).where(Device.mac_address == w.mac)
    assert await w.db.scalar(stored) == "hall"


async def _registered(w: Any) -> MACPreRegistration:
    its_own = select(MACPreRegistration).where(MACPreRegistration.mac_address == w.mac)
    return (await w.db.scalars(its_own.execution_options(populate_existing=True))).one()


@pytest.mark.parametrize("adopted", ["there", "here"])
async def test_a_pre_registration_of_a_device_adopted_without_it_counts_as_used(
    w: Any, adopted: str
) -> None:
    """E750: the device was adopted on its controller, or from its page. Its pre-registration
    stayed, and adopted it again when somebody took it off that controller, however much
    later."""
    await _forget(w)
    assert await _jobs(w) == []  # it waits
    await _register(w, "one")
    if adopted == "here":
        await _adopt(w)

    w.found = [_found(w.mac, raw_data=_IN_USE)]
    await _discover(w)

    used = await _registered(w)
    assert used.adopted and used.adopted_device_id == await _device_id(w)
    assert used.adopted_at is not None
    assert await _jobs(w) == []


@pytest.mark.parametrize("before", ["adopted here", "adopted there"])
async def test_a_pre_registration_waits_for_the_move_to_another_controller(
    w: Any, before: str
) -> None:
    """E776: the old controller still lists the device, as disconnected. Its discovery used
    the pre-registration up before the new controller listed the device. And a device that
    had been adopted here was not adopted by one at all."""
    if before == "adopted here":
        await _forget(w)
        await _adopt(w)
    await _register(w, "one")
    w.found = [_found(w.mac, **_GONE)]
    await _discover(w)
    assert not (await _registered(w)).adopted

    await _another_controller(w)
    assert await _jobs(w) == ["mac_preregister"]
    assert (await _registered(w)).adopted


_GONE: dict[str, Any] = {
    "raw_data": {"status": 0, "statusCategory": 0},
    "status": "offline",
}
_ELSEWHERE: dict[str, Any] = {
    "raw_data": {"status": 26, "statusCategory": 2},
    "status": "adopting",
}


async def _kept_by(w: Any) -> tuple[Any, str, int]:
    """The controller of the record, its status, and what that controller said last."""
    device = await w.db.get(Device, await _device_id(w), populate_existing=True)
    return device.controller_id, device.status, device.device_metadata["status"]


async def test_a_pre_registration_waits_until_the_old_controller_lets_go(w: Any) -> None:
    """E794: the new controller lists a device that the old one still manages as waiting,
    too. That used the pre-registration up, and sent an adoption for it."""
    await _register(w, "one")
    old = w.ctrl.id
    await _another_controller(w)
    new = w.ctrl.id
    for listed_by, says in ((new, _ELSEWHERE), (old, _GONE), (new, _ELSEWHERE)):
        w.ctrl = await w.db.get(Controller, listed_by)
        w.found = [_found(w.mac, **says)]
        await _discover(w)
        assert not (await _registered(w)).adopted

    assert await _jobs(w) == ["mac_preregister"]


async def test_a_controller_that_lost_a_device_does_not_take_it_back(w: Any) -> None:
    """E794: the old controller lists it as disconnected for as long as nobody removes it."""
    old = w.ctrl
    await _another_controller(w)
    w.found = [_found(w.mac, raw_data=_WAITS, status="adopting")]
    await _discover(w)
    new, w.ctrl = w.ctrl, old

    w.found = [_found(w.mac, **_GONE)]
    await _discover(w)

    assert await _kept_by(w) == (new.id, "adopting", 20)
    w.found = [_found(w.mac, raw_data=_IN_USE)]  # moved back
    await _discover(w)
    assert await _kept_by(w) == (old.id, "online", 14)


@pytest.mark.parametrize("gone", ["deleted", "does not list it any more"])
async def test_a_controller_takes_a_disconnected_device_that_no_other_one_has(
    w: Any, gone: str
) -> None:
    """E794: the sweep marks a device as offline that its controller has not seen for half
    an hour. A run of that controller found it gone (E834)."""
    old = w.ctrl
    if gone != "deleted":
        w.found = []
        await _discover(w)
    await _another_controller(w)
    if gone == "deleted":
        old.deleted_at = datetime.now(UTC)
    else:
        await w.db.execute(update(Device).values(status="offline"))
    await w.db.commit()

    w.found = [_found(w.mac, **_GONE)]
    await _discover(w)

    assert (await _kept_by(w))[0] == w.ctrl.id


async def _runs(w: Any, monkeypatch: pytest.MonkeyPatch, *runs: Any) -> list[Any]:
    """The controller of the record after each run: (controller, what it says) in ``runs``,
    None when it does not list the device. ``w.told``: the device's changes of status that
    were announced."""
    w.told = []

    async def _tell(event: Any, **kwargs: Any) -> None:
        if event == EventType.DEVICE_STATUS_CHANGED:
            w.told.append((kwargs["data"]["old_status"], kwargs["data"]["new_status"]))

    monkeypatch.setattr(discovery, "publish_device_event", _tell)
    kept = []
    for controller, says in runs:
        w.ctrl = controller
        w.found = [] if says is None else [_found(w.mac, **says)]
        await _discover(w)
        kept.append(
            await w.db.scalar(select(Device.controller_id).where(Device.mac_address == w.mac))
        )
    return kept


async def _two_controllers(w: Any) -> tuple[Any, Any]:
    old = w.ctrl
    await _another_controller(w)
    return old, w.ctrl


async def test_a_controller_that_only_sees_a_device_does_not_take_it(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E809: one controller has the device in use, and a second one lists it as managed by
    another. The record changed its controller at every run, and its status with it."""
    old, new = await _two_controllers(w)
    in_use = {"raw_data": _IN_USE}

    kept = await _runs(
        w, monkeypatch, (new, _ELSEWHERE), (old, in_use), (new, _ELSEWHERE), (old, in_use)
    )

    assert kept == [old.id] * 4
    assert w.told == []


@pytest.mark.parametrize("gone", ["deleted", "disconnected"])
async def test_a_device_can_be_taken_over_once_its_controller_lost_it(
    w: Any, monkeypatch: pytest.MonkeyPatch, gone: str
) -> None:
    """E809: a person can adopt it on the second controller then, and it stays with that one
    although the first one goes on listing it as disconnected."""
    old, new = await _two_controllers(w)
    if gone == "deleted":
        old.deleted_at = datetime.now(UTC)
        await w.db.commit()
        kept = await _runs(w, monkeypatch, (new, _ELSEWHERE), (new, _ELSEWHERE))
        assert kept == [new.id] * 2
    else:
        kept = await _runs(
            w, monkeypatch, (old, _GONE), (new, _ELSEWHERE), (old, _GONE), (new, _ELSEWHERE)
        )
        assert kept == [old.id] + [new.id] * 3


async def test_a_unifi_device_that_waits_stays_with_its_new_controller(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E810: UniFi's adapter says "offline" of all that is not online, also of a device that
    waits. Once the old controller said it too, both took the record in turn. While the old
    one still sees the device online, it keeps it: that the other one lists it as not adopted
    is no reason to show a device in use as waiting."""
    old, new = await _two_controllers(w)
    online = {"raw_data": {"adopted": True}}
    lost = {"raw_data": {"adopted": True}, "status": "offline"}
    waits = {"raw_data": {"adopted": False}, "status": "offline"}

    kept = await _runs(
        w, monkeypatch, (old, online), (new, waits), (old, lost), (new, waits), (old, lost)
    )
    assert kept == [old.id] * 3 + [new.id] * 2

    kept = await _runs(w, monkeypatch, (new, waits), (old, lost), (new, online), (old, lost))
    assert kept == [new.id] * 4


_LISTED_BY_BOTH: dict[str, dict[str, Any]] = {
    "UniFi, waits": {"raw_data": {"adopted": False}, "status": "offline"},
    "UniFi, disconnected": {"raw_data": {"adopted": True}, "status": "offline"},
    "Omada, waits": {"raw_data": _WAITS, "status": "adopting"},
    "Omada, disconnected": _GONE,
    "Omada, elsewhere": _ELSEWHERE,
}


@pytest.mark.parametrize("both", _LISTED_BY_BOTH.values(), ids=_LISTED_BY_BOTH)
async def test_two_controllers_that_say_the_same_do_not_swap_a_device(
    w: Any, monkeypatch: pytest.MonkeyPatch, both: dict[str, Any]
) -> None:
    """E834: a device that is new waits at each controller of its network, and one that is
    away is disconnected at both. Each run took it to its own controller. It stays with the
    first, until that one does not list it any more."""
    old, new = await _two_controllers(w)

    kept = await _runs(w, monkeypatch, (old, both), (new, both), (old, both), (new, both))
    assert kept == [old.id] * 4

    kept = await _runs(w, monkeypatch, (old, None), (new, both), (old, both), (new, both))
    assert kept == [old.id] + [new.id] * 3


async def test_a_device_that_is_listed_again_stays(w: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """E834: that one run did not find it is not held against its controller."""
    old, new = await _two_controllers(w)

    kept = await _runs(w, monkeypatch, (old, None), (old, _GONE), (new, _GONE))

    assert kept == [old.id] * 3


async def test_an_appliance_without_a_mac_address_is_not_noted_as_gone(w: Any) -> None:
    """E834: it is listed at every run, and would be written twice at each."""
    w.found = [_found("", name="gateway", serial_number="S1")]
    for _ in range(2):
        await _discover(w)

    noted = select(Device.name, Device.discovery_data["unlisted_by"].astext)
    rows = await w.db.execute(noted.where(Device.controller_id == w.ctrl.id).order_by(Device.name))
    assert rows.all() == [("ap", str(w.ctrl.id)), ("gateway", None)]


async def test_a_controller_that_is_switched_off_does_not_keep_a_disconnected_device(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E834: it is not read any more, so nothing would ever say that it lost the device."""
    old, new = await _two_controllers(w)
    await _runs(w, monkeypatch, (old, _GONE))
    old.is_active = False
    await w.db.commit()

    assert await _runs(w, monkeypatch, (new, _GONE)) == [new.id]


@pytest.mark.parametrize(
    ("interval", "read", "other_read", "keeps"),
    [
        (300, 45, 5, False),
        (300, 30, 5, True),
        (3600, 130, 5, False),
        (3600, 90, 5, True),
        (300, 600, 599, True),  # FreeSDN itself was switched off for ten hours
        (300, 600, None, True),  # the other one was just added: its next run decides
    ],
)
@pytest.mark.parametrize("both", ["UniFi, waits", "Omada, disconnected"])
async def test_a_controller_that_is_not_read_any_more_does_not_keep_a_device(
    w: Any,
    monkeypatch: pytest.MonkeyPatch,
    both: str,
    interval: int,
    read: int,
    other_read: int | None,
    keeps: bool,
) -> None:
    """E842: a controller that broke down stays active in FreeSDN. Its discovery fails, so
    nothing said that it does not list the device any more, and the device could not be
    adopted on the other one. ``read`` and ``other_read``: how many minutes ago the last
    discovery of each got through."""
    old, new = await _two_controllers(w)
    says = _LISTED_BY_BOTH[both]
    await _runs(w, monkeypatch, (old, says))
    old.sync_interval_seconds = interval
    now = datetime.now(UTC)
    old.last_sync = last = now - timedelta(minutes=read)
    new.last_sync = None if other_read is None else now - timedelta(minutes=other_read)
    await w.db.commit()

    async def _no_answer(_self: Any) -> Any:
        raise ConnectionError("no route to the controller")

    with monkeypatch.context() as broken:
        broken.setattr(_Omada, "discover_devices", _no_answer)
        failed = await discovery._discover_devices_for_controller_impl(str(old.id))
    assert failed["success"] is False
    await w.db.refresh(old)
    assert old.last_sync == last

    kept = await _runs(w, monkeypatch, (new, says))
    assert kept == [old.id if keeps else new.id]


async def test_a_device_being_adopted_stays_with_the_controller_that_adopts_it(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E834: another one that lists it as waiting took it away meanwhile. But the one that
    adopts it takes it from one where it only waits."""
    old, new = await _two_controllers(w)
    waits = _LISTED_BY_BOTH["Omada, waits"]
    adopts = {"raw_data": {"status": 22, "statusCategory": 2}, "status": "adopting"}

    kept = await _runs(w, monkeypatch, (old, adopts), (new, waits))
    assert kept == [old.id] * 2

    kept = await _runs(w, monkeypatch, (old, waits), (new, adopts), (old, waits))
    assert kept == [old.id, new.id, new.id]


@pytest.mark.parametrize("site", [{"_omada_site_id": "o1"}, {}], ids=["its site", "not known"])
async def test_a_device_at_a_site_that_could_not_be_read_may_still_be_there(
    w: Any, monkeypatch: pytest.MonkeyPatch, site: dict[str, str]
) -> None:
    """E834: a run that could not read the device's site says nothing of it, nor of one that
    no site is stored with."""
    old, new = await _two_controllers(w)
    away = {**_GONE, "raw_data": {**_GONE["raw_data"], **site}}
    await _runs(w, monkeypatch, (old, away))

    monkeypatch.setattr(_Omada, "sites_not_read", {"o1"}, raising=False)
    await _runs(w, monkeypatch, (old, None))
    monkeypatch.setattr(_Omada, "sites_not_read", set())

    assert await _runs(w, monkeypatch, (new, _GONE)) == [old.id]


async def test_a_pre_registration_does_not_adopt_beside_a_person(w: Any) -> None:
    """E776: the controller lists the device as waiting for a moment more after a user had it
    adopted from its page."""
    await _forget(w)
    assert await _jobs(w) == []
    await _register(w, "one")
    await _adopt(w)

    assert await _jobs(w) == []
    assert (await _registered(w)).adopted


async def test_a_pre_registration_leaves_a_device_that_its_controller_adopts(w: Any) -> None:
    """E774: Omada's category of it is the one of a device that waits."""
    await _register(w, "one")
    w.found = [_found(w.mac, raw_data={"status": 22, "statusCategory": 2}, status="adopting")]
    await _discover(w)

    assert not (await _registered(w)).adopted
    assert (await w.db.scalars(select(AdoptionJob))).all() == []


async def test_a_pre_registration_waits_while_the_adoption_is_not_done(w: Any) -> None:
    """E750: a device that is being adopted, or whose adoption failed, is not in use."""
    await _register(w, "one")

    for code, status in ((22, "adopting"), (24, "adoption_failed")):
        w.found = [_found(w.mac, raw_data={"status": code}, status=status)]
        await _discover(w)

    assert not (await _registered(w)).adopted


async def test_a_pre_registration_that_still_counts_is_made_once(w: Any) -> None:
    await _register(w, "one")

    with pytest.raises(HTTPException) as refused:
        await _register(w, "one")

    assert refused.value.status_code == 409


async def test_a_pre_registration_keeps_the_name_a_user_gave_the_device(w: Any) -> None:
    await _forget(w)
    device = await w.db.get(Device, await _device_id(w))
    device.name = "reception"
    await w.db.commit()
    await _register(w, "one")

    assert await _jobs(w) == ["mac_preregister"]
    await w.db.refresh(device)
    assert device.name == "reception"


async def _why(w: Any) -> str | None:
    return await w.db.scalar(
        select(Device.lifecycle_error).where(
            Device.mac_address == w.mac, Device.deleted_at.is_(None)
        )
    )


@pytest.mark.parametrize("then", ["adopted by hand", "adopted on the controller"])
async def test_the_lifecycle_page_says_why_no_rule_adopts_it(w: Any, then: str) -> None:
    """E695: only the log said it. An adoption takes it away."""
    await _forget(w)
    await _delete(w)
    assert await _jobs(w) == []
    said = await _why(w)
    assert said is not None and "a user forgot or deleted it on 2" in said
    assert said.startswith("No auto-adoption rule adopts this device") and "by hand" in said

    if then == "adopted by hand":
        await _adopt(w)
    else:
        w.found = [_found(w.mac, raw_data=_IN_USE)]
        await _discover(w)

    assert await _why(w) is None


async def test_a_backup_does_not_say_that_an_adopted_device_was_forgotten(w: Any) -> None:
    """E696: the mark stayed after the adoption, and a backup keeps it, but not the date of
    the adoption. Restored onto a new system, no rule adopted the device any more."""
    await _forget(w)
    await _adopt(w)
    await w.db.execute(
        update(Device)
        .where(Device.mac_address == w.mac)
        .values(adopted_at=None)
        .execution_options(synchronize_session=False)
    )
    await w.db.commit()

    assert await unwanted_since(w.db, w.org_id, w.mac) is None


async def test_nobody_is_searched_for_when_no_rule_matches(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E697: each new device that waits cost a search through all devices."""
    searched: list[str] = []

    async def search(_session: Any, _org: Any, mac: str) -> None:
        searched.append(mac)

    monkeypatch.setattr(ztp, "unwanted_since", search)
    await w.db.execute(update(AutoAdoptionRule).values(match_manufacturer="another"))
    await w.db.commit()
    await _delete(w)

    assert await _jobs(w) == [] and searched == []


async def test_the_page_says_so(w: Any) -> None:
    """A pre-registration is looked at when a record is made: the page named it as a way to
    get back a device whose record is still there."""
    answer = await devices.forget_device(await _device_id(w), w.user, w.db, confirm=True)

    assert answer["message"].endswith("No auto-adoption rule adopts it again: adopt it yourself.")
