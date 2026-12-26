# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E773: a device's page offers its adoption when the adoption is due, and only then.

Only the access point page had a button, for every access point, and the healthy ones were
refused. A switch whose adoption had failed, that was reset, or that was just forgotten could
not be adopted anywhere, although the server says "adopt it from its page".

E774, E775: and nothing sends an adoption to a device in use.

The discovery, the pages, the job, the adapter and the database are real; the client of the
controller is a stand-in.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from contextlib import nullcontext
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select, update

from app.api.v1.endpoints import access_points, devices
from app.api.v1.endpoints import ztp as routes
from app.models.core import Controller
from app.models.devices import Device
from app.models.ztp import AdoptionJob
from app.services import ztp
from app.tasks import adoption, sync
from tests.tasks.test_a_waiting_device_stays_in_its_site import (  # noqa: F401 - w is a fixture
    _adopt_from_the_page,
    _found,
    _pass,
    _refused,
    _rule,
    w,
)
from tests.tasks.test_discovery_sites_and_status import _discover, world  # noqa: F401


@pytest.fixture(autouse=True)
def client(w: Any) -> None:  # noqa: F811
    """The device is in one site only. The controller has an access point's settings when it
    has adopted it."""

    async def get_ap(site_id: str, _mac: str) -> dict[str, Any]:
        if site_id in w.omada.pending:
            raise RuntimeError("no such access point")
        return {}

    w.omada.devices["site-2"] = []
    w.omada.get_ap = get_ap
    w.omada.get_ap_ssid_overrides = AsyncMock(return_value=[])


async def _stored(w: Any) -> Device:  # noqa: F811
    device = await _found(w)
    await w.db.refresh(device)
    return device


async def _in_use(w: Any) -> None:  # noqa: F811
    w.omada.pending, w.omada.says = (), {"status": 14}
    await _discover(w)


async def _waits(w: Any) -> None:  # noqa: F811
    w.omada.pending, w.omada.says = ("site-1",), {"status": 20}
    await _discover(w)


async def _managed_elsewhere(w: Any) -> None:  # noqa: F811
    w.omada.pending, w.omada.says = ("site-1",), {"status": 26}
    await _discover(w)


async def _controller_adopts_it(w: Any) -> None:  # noqa: F811
    w.omada.pending, w.omada.says = ("site-1",), {"status": 22}
    await _discover(w)


async def _adopted_here(w: Any) -> None:  # noqa: F811
    await _adopt_from_the_page(w, "device")
    w.omada.written.clear()


async def _forgotten(w: Any) -> None:  # noqa: F811
    await devices.forget_device((await _found(w)).id, w.user, w.db, confirm=True)
    w.omada.written.clear()
    w.omada.pending = ("site-1",)  # its next answer; no discovery has asked yet


async def _a_job(w: Any) -> None:  # noqa: F811
    await routes.manual_adopt((await _found(w)).id, None, session=w.db, user=w.user)


async def _that_runs(w: Any) -> None:  # noqa: F811
    await w.db.execute(update(AdoptionJob).values(status="adopting"))
    await w.db.commit()


async def _that_fails(w: Any) -> None:  # noqa: F811
    w.omada.down = ("site-1",)
    job = (await w.db.scalars(select(AdoptionJob))).one()
    await adoption._execute_adoption(str(job.id))
    w.omada.down = ()
    assert (await _stored(w)).status == "adoption_failed"
    assert w.omada.written == []


async def _controller_deleted(w: Any) -> None:  # noqa: F811
    w.ctrl.deleted_at = datetime.now(UTC)
    await w.db.commit()


async def _another_kind(w: Any) -> None:  # noqa: F811
    w.ctrl.controller_type = "mikrotik"
    await w.db.commit()


async def _offered(w: Any) -> set[bool]:  # noqa: F811
    """What the device's detail, the access point's detail and the list say."""
    device_id = (await _found(w)).id
    shown = await devices.get_device(device_id, w.user, w.db)
    ap = await access_points.get_access_point(str(device_id), w.db, w.user)
    listed = await devices.list_devices(w.user, w.db, search=w.mac, page=1, per_page=25)
    return {shown.can_be_adopted, ap.can_be_adopted, *(d.can_be_adopted for d in listed.items)}


_Step = Callable[[Any], Awaitable[None]]


@pytest.mark.parametrize("page", ["device", "access point"])
@pytest.mark.parametrize(
    "steps",
    [
        pytest.param([_waits], id="it waits"),
        pytest.param([_waits, _a_job, _that_fails], id="its adoption failed"),
        pytest.param([_waits, _adopted_here, _waits], id="it was reset"),
        pytest.param([_in_use, _forgotten], id="it was forgotten, adopted there before"),
        pytest.param(
            [_waits, _adopted_here, _in_use, _forgotten], id="it was forgotten, adopted here before"
        ),
    ],
)
async def test_an_adoption_that_is_due_is_offered_and_taken(
    w: Any,  # noqa: F811
    steps: list[_Step],
    page: str,
) -> None:
    for step in steps:
        await step(w)

    assert await _offered(w) == {True}

    await _adopt_from_the_page(w, page)
    assert w.omada.written == [("adopt_device", "site-1", w.mac)]
    assert await _offered(w) == {False}


@pytest.mark.parametrize(
    "steps",
    [
        pytest.param([_in_use], id="adopted on its controller"),
        pytest.param([_waits, _adopted_here], id="just adopted here"),
        pytest.param([_waits, _adopted_here, _in_use], id="adopted here"),
        pytest.param([_controller_adopts_it], id="its controller is adopting it"),
        pytest.param([_managed_elsewhere], id="another controller manages it"),
        pytest.param([_in_use, _forgotten, _in_use], id="forgotten, and adopted there since"),
        pytest.param([_waits, _a_job], id="a job waits"),
        pytest.param([_waits, _a_job, _that_runs], id="a job runs"),
        pytest.param([_waits, _controller_deleted], id="its controller was deleted"),
        pytest.param([_waits, _another_kind], id="its controller adopts no devices"),
    ],
)
async def test_an_adoption_that_is_not_due_is_not_offered(
    w: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    steps: list[_Step],
) -> None:
    """The first is the one that ``is_adopted`` alone does not tell: it is false for it."""
    for step in steps:
        await step(w)
    monkeypatch.setattr(access_points, "_live_read", AsyncMock(return_value=None))

    assert await _offered(w) == {False}


async def _shown(w: Any) -> Any:  # noqa: F811
    return await access_points.get_access_point(str((await _found(w)).id), w.db, w.user)


@pytest.mark.parametrize("since", ["adopted there", "being adopted there"])
async def test_the_page_of_an_access_point_that_waited_asks_for_it(
    w: Any,  # noqa: F811
    since: str,
) -> None:
    """E795: one that was adopted on its controller since the last discovery was shown as it
    was before. And one that the controller is adopting was an error, when nothing of it can
    be read yet."""
    if since == "adopted there":
        await _waits(w)
        w.omada.pending = ()
        w.omada.get_ap = AsyncMock(return_value={"mac": w.mac, "status": 14, "clientNum": 7})
    else:
        await _controller_adopts_it(w)

    shown = await _shown(w)

    assert shown.clients == (7 if since == "adopted there" else None)
    assert shown.name == (await _found(w)).name


async def test_the_page_of_a_healthy_access_point_still_says_when_it_was_not_read(
    w: Any,  # noqa: F811
) -> None:
    """Only of one that its controller may not have is shown what is stored."""
    await _in_use(w)
    w.omada.get_ap = AsyncMock(side_effect=RuntimeError("busy"))

    with pytest.raises(HTTPException) as refused:
        await _shown(w)

    assert refused.value.status_code == 502


@pytest.mark.parametrize(
    ("read", "live", "ssids", "clients"),
    [
        ("all", True, [], 7),
        ("without its SSIDs", True, None, 7),
        ("nothing", False, None, 3),
    ],
)
async def test_the_page_of_an_access_point_says_what_it_did_not_read(
    w: Any,  # noqa: F811
    read: str,
    live: bool,
    ssids: list[Any] | None,
    clients: int,
) -> None:
    """E812: stored values looked like those of this moment, and SSIDs that could not be read
    like an access point without any."""
    w.omada.says = {"clientNum": 3}
    await _controller_adopts_it(w)
    device = await _found(w)
    device.device_metadata = {**device.device_metadata, "clientNum": 3}
    await w.db.commit()
    answers = {"mac": w.mac, "status": 14, "clientNum": 7}
    failed = RuntimeError("busy")
    w.omada.get_ap = AsyncMock(
        return_value=answers, side_effect=failed if read == "nothing" else None
    )
    if read != "all":
        w.omada.get_ap_ssid_overrides = AsyncMock(side_effect=failed)

    shown = await _shown(w)

    assert (shown.is_live, shown.ssid_overrides, shown.clients) == (live, ssids, clients)


def test_only_the_adapters_that_adopt_are_asked() -> None:
    kinds = "omada tplink_omada unifi ubiquiti unifi_protect hikvision opnsense pfsense mikrotik"
    kinds += " proxmox openwrt freepbx grandstream truenas onvif custom"

    adopt = [
        kind
        for kind in kinds.split()
        if ztp._adopts(SimpleNamespace(controller_type=kind, deleted_at=None))
    ]

    assert adopt == ["omada", "tplink_omada", "unifi", "ubiquiti"]


async def test_a_list_asks_for_the_jobs_of_its_devices_once() -> None:
    controller = Controller(controller_type="unifi")
    waiting = [
        Device(id=uuid4(), controller=controller, device_metadata={"adopted": False})
        for _ in range(3)
    ]
    in_use = Device(id=uuid4(), controller=controller, device_metadata={"adopted": True})
    session: Any = SimpleNamespace(
        scalars=AsyncMock(return_value=SimpleNamespace(all=lambda: [waiting[0].id]))
    )

    assert await ztp.adoptable(session, [in_use]) == set()
    assert session.scalars.await_count == 0
    offered = await ztp.adoptable(session, [*waiting, in_use])
    assert offered == {waiting[1].id, waiting[2].id}
    assert session.scalars.await_count == 1


async def _status_sync(w: Any, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    monkeypatch.setattr(sync, "AsyncSessionLocal", lambda: nullcontext(w.db))
    monkeypatch.setattr(sync, "build_adapter_for_controller", ztp.build_adapter_for_controller)
    monkeypatch.setattr(sync, "publish_device_event", AsyncMock())
    answer = await sync._sync_device_status(str((await _found(w)).id))
    assert answer["success"] is True, answer


@pytest.mark.parametrize("then", ["the controller works on it", "it came online"])
async def test_an_adoption_on_its_way_is_not_sent_again(
    w: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    then: str,
) -> None:
    """E774: Omada's category of a device that it adopts now is that of one that waits. The
    next discovery stored it, and the pages, a job and a retry by hand sent a second one. So
    they did with what a discovery had stored before, once the device had come online."""
    await _waits(w)
    await _a_job(w)
    job = (await w.db.scalars(select(AdoptionJob))).one()
    await _that_fails(w)
    await _adopt_from_the_page(w, "device")
    if then == "the controller works on it":
        await _controller_adopts_it(w)
    else:
        await _waits(w)  # read before the controller began
        w.omada.pending = ()
        await _status_sync(w, monkeypatch)
    before = await _stored(w)
    status = before.status
    assert before.device_metadata["statusCategory"] == 2
    w.omada.written.clear()

    for page in ("device", "access point"):
        assert (await _refused(w, page)).detail == "Device already adopted"
    with pytest.raises(HTTPException) as refused:
        await _a_job(w)
    assert (refused.value.status_code, refused.value.detail) == (400, "Device is already adopted")
    await routes.retry_job(job.id, session=w.db, user=w.user)
    await adoption._execute_adoption(str(job.id))

    assert w.omada.written == []
    device = await _stored(w)
    assert (device.is_adopted, device.status) == (True, status)


@pytest.mark.parametrize(
    ("there", "why"),
    [
        (
            "in use",
            "The device is in use on its controller already. If it was reset since, run a sync of "
            "the controller, then try again. If that does not help, have the controller forget "
            "the device and run a sync once more",  # E813
        ),
        ("came online", "The device is in use on its controller already."),
        ("adopting", "Its controller is adopting the device already"),
    ],
)
async def test_a_device_that_its_controller_adopted_is_refused(
    w: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    there: str,
    why: str,
) -> None:
    """E773: it is not ``is_adopted`` here. No page offered its adoption any more, but each of
    them still sent one, and so did a job by hand."""
    if there == "in use":
        await _in_use(w)
    else:
        await _controller_adopts_it(w)
    if there == "came online":
        w.omada.pending, w.omada.says = (), {}
        await _status_sync(w, monkeypatch)
    assert not (await _stored(w)).is_adopted

    for page in ("device", "access point"):
        assert (await _refused(w, page)).detail.startswith(why)
    with pytest.raises(HTTPException) as refused:
        await _a_job(w)

    assert refused.value.status_code == 400 and refused.value.detail.startswith(why)
    assert (await w.db.scalars(select(AdoptionJob))).all() == []
    assert w.omada.written == []


@pytest.mark.parametrize("unknown", ["never reported on", "its controller was deleted"])
async def test_what_no_controller_says_is_no_reason_to_refuse(
    w: Any,  # noqa: F811
    unknown: str,
) -> None:
    await _in_use(w)
    if unknown == "never reported on":
        (await _found(w)).device_metadata = {"_omada_site_id": "site-1"}
        await w.db.commit()
    else:
        await _controller_deleted(w)

    await _adopt_from_the_page(w, "device")

    assert w.omada.written == [("adopt_device", "site-1", w.mac)]


@pytest.mark.parametrize("then", ["it waits", "in use"])
async def test_a_rule_waits_while_the_controller_adopts_a_new_device(
    w: Any,  # noqa: F811
    then: str,
) -> None:
    """E774: the device was listed for the first time while somebody had it adopted there, and
    the rule sent a second adoption. When the first one fails, the rule still counts."""
    await _rule(w, match_site_id=w.a.id)
    await _controller_adopts_it(w)
    job = (await w.db.scalars(select(AdoptionJob))).one()

    await adoption._execute_adoption(str(job.id))
    await w.db.refresh(job)
    assert w.omada.written == [] and (job.status, job.retry_count) == ("failed", 0)
    assert job.error_message == "Its controller is adopting the device already"
    assert (await _stored(w)).status == "adopting"

    if then == "it waits":
        await _waits(w)
        w.omada.adopt_device = _comes_online(w)
        assert (await _pass(w)).status == "completed"
        assert w.omada.written == [("adopt_device", "site-1", w.mac)]
    else:
        await _in_use(w)
        ended = await _pass(w)
        assert (ended.status, ended.retry_count) == ("failed", 3)
        assert w.omada.written == []


@pytest.mark.parametrize("way", ["device", "access point", "job"])
async def test_only_a_person_takes_a_device_over_from_another_controller(
    w: Any,  # noqa: F811
    way: str,
) -> None:
    """E794: Omada lists it as waiting, too. A rule asked for each such device it saw."""
    await _rule(w, match_site_id=w.a.id)
    await _managed_elsewhere(w)
    assert (await w.db.scalars(select(AdoptionJob))).all() == []

    if way == "job":
        await _a_job(w)
        job = (await w.db.scalars(select(AdoptionJob))).one()
        w.omada.adopt_device = _comes_online(w)
        await adoption._execute_adoption(str(job.id))
    else:
        await _adopt_from_the_page(w, way)

    assert w.omada.written == [("adopt_device", "site-1", w.mac)]


@pytest.mark.parametrize("then", ["adopted by hand", "adopted on the controller"])
async def test_the_page_says_that_no_rule_adopts_a_device_of_another_controller(
    w: Any,  # noqa: F811
    then: str,
) -> None:
    """E814: it waited for good once the other controller had forgotten it, and nothing said
    why. The text goes with the adoption, as that of a forgotten device does."""
    await _rule(w, match_site_id=w.a.id)
    await _managed_elsewhere(w)
    said = (await _stored(w)).lifecycle_error or ""
    assert said.startswith("No auto-adoption rule adopts this device")
    assert "another controller" in said and "by hand" in said

    await _waits(w)  # the other one forgot it
    device = await _stored(w)
    assert device.lifecycle_error == said and ztp.adoption_is_due(device)
    assert (await w.db.scalars(select(AdoptionJob))).all() == []

    await (_adopted_here(w) if then == "adopted by hand" else _in_use(w))
    assert (await _stored(w)).lifecycle_error is None


async def test_without_a_rule_a_device_of_another_controller_has_no_such_text(
    w: Any,  # noqa: F811
) -> None:
    await _managed_elsewhere(w)
    assert (await _stored(w)).lifecycle_error is None


@pytest.mark.parametrize(
    ("since", "why"),
    [
        ("came online", "The device is in use on its controller already."),
        ("being adopted", "Its controller is adopting the device already"),
        ("elsewhere", "Another controller manages the device"),
    ],
)
async def test_the_job_of_a_rule_leaves_a_device_that_has_a_controller(
    w: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    since: str,
    why: str,
) -> None:
    """E793: Omada's category is that of a device that waits for the last two. For the first
    one it is what the last discovery stored; only the status is newer. The next pass sent an
    adoption, and when the controller refused it, a healthy device read "adoption failed".

    E796: the end of the job left it at "error", so FreeSDN did not manage it."""
    await _rule(w, match_site_id=w.a.id)
    await _waits(w)
    await _that_fails(w)
    if since == "came online":
        w.omada.pending = ()
        await _status_sync(w, monkeypatch)
    elif since == "being adopted":
        await _controller_adopts_it(w)
    else:
        await _managed_elsewhere(w)
    status = (await _stored(w)).status

    ended = await _pass(w)

    assert w.omada.written == []
    assert ended.status == "failed" and ended.error_message.startswith(why)
    device = await _stored(w)
    assert device.status == status
    if since == "came online":
        assert ended.retry_count == 3
        assert (device.lifecycle_state, device.lifecycle_error) == ("managed", None)
    else:
        assert ended.retry_count == 1  # that can change, so the next pass looks again


async def test_a_person_who_retries_the_job_of_a_rule_asks_for_it(w: Any) -> None:  # noqa: F811
    """E813: a device that another controller manages is adopted when a person asks for that.
    The retry of a rule's job was refused, although a person had started it."""
    await _rule(w, match_site_id=w.a.id)
    await _waits(w)
    await _that_fails(w)
    await _managed_elsewhere(w)
    job = await _pass(w)  # nobody asked for this run
    assert w.omada.written == [] and job.error_message.startswith("Another controller manages")

    await routes.retry_job(job.id, session=w.db, user=w.user)
    w.omada.adopt_device = _comes_online(w)
    await adoption._execute_adoption(str(job.id))

    assert w.omada.written == [("adopt_device", "site-1", w.mac)]
    await w.db.refresh(job)
    assert job.status == "completed"


@pytest.mark.parametrize("at", ["adopt", "provision"])
async def test_a_device_adopted_on_its_controller_is_managed(w: Any, at: str) -> None:  # noqa: F811
    """E771: it stayed at "error" once a job had failed. One whose job failed later, when the
    controller had taken the adoption, still has something to be put right."""
    await _waits(w)
    await _a_job(w)
    await _that_fails(w)
    if at == "provision":
        await w.db.execute(update(AdoptionJob).values(steps_completed=["validate", "adopt"]))
        await w.db.commit()
    before = await _stored(w)
    assert before.lifecycle_state == "error" and before.lifecycle_error

    await _in_use(w)

    assert (await _stored(w)).lifecycle_state == ("managed" if at == "adopt" else "error")


def _comes_online(w: Any) -> Callable[..., Awaitable[dict[str, Any]]]:  # noqa: F811
    async def adopt_device(site_id: str, mac: str) -> dict[str, Any]:
        w.omada.written.append(("adopt_device", site_id, mac))
        w.omada.pending = ()
        return {}

    return adopt_device


async def test_a_job_leaves_what_was_adopted_on_its_controller(w: Any) -> None:  # noqa: F811
    """E775: the job of a rule had failed, and a user adopted the device on the controller
    itself. Ten minutes later the job sent an adoption to the device in use."""
    await _rule(w)
    w.omada.devices["site-2"] = [w.mac]  # no site for it: the rule names none
    w.omada.pending = ("site-1", "site-2")
    await _discover(w)
    job = (await w.db.scalars(select(AdoptionJob))).one()
    await adoption._execute_adoption(str(job.id))
    await w.db.refresh(job)
    assert (job.status, job.retry_count) == ("failed", 0)
    w.omada.devices["site-2"] = []
    await _in_use(w)

    ended = await _pass(w)

    assert w.omada.written == []
    assert (ended.status, ended.retry_count) == ("failed", 3)
    assert "in use on its controller" in ended.error_message
    assert (await _stored(w)).status == "online"


async def test_a_job_adopts_a_device_that_was_forgotten_here(w: Any) -> None:  # noqa: F811
    """E775: the last answer of the controller still says that it is in use."""
    await _in_use(w)
    await _forgotten(w)
    await _a_job(w)
    job = (await w.db.scalars(select(AdoptionJob))).one()

    await adoption._execute_adoption(str(job.id))

    assert w.omada.written[:1] == [("adopt_device", "site-1", w.mac)]
