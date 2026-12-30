# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E671: a device that waits in several sites of a controller is adopted where it was said.

Omada lists a device that waits for its adoption in every site it may go to. The discovery
made its record in the site it read first, and a rule for that site matched. The listing of
the next site moved the record there in the same run, and the rule's job adopted the device
into that one.

The discovery, the rules, the job, the adapter and the database are real; the client of the
controller is a stand-in.
"""

from __future__ import annotations

from contextlib import nullcontext
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select, update

import app.core.runtime_flags as rf
from app.adapters.omada.adapter import OmadaAdapter
from app.api.v1.endpoints import access_points, devices
from app.api.v1.endpoints import ztp as routes
from app.core.dependencies import CurrentUser
from app.models.core import User
from app.models.devices import Device
from app.models.enterprise import DeviceLifecycleLog, LifecycleState, LifecycleTrigger
from app.models.ztp import AdoptionJob, AutoAdoptionRule, MACPreRegistration
from app.services import device_live_read, ztp
from app.services.adapter_factory import build_adapter_for_controller
from app.services.adapter_omada_bulk import GatewayBulkService
from app.services.enterprise import LifecycleService
from app.services.ztp import AdoptionOrchestrator, ZTPEngine
from app.tasks import adoption, discovery
from tests.services.test_writes_reach_the_devices_own_site import _Sites
from tests.tasks.test_discovery_sites_and_status import (  # noqa: F401 - world is a fixture
    _discover,
    _mac,
    _Omada,
    world,
)

_evaluate = ZTPEngine.evaluate_device


class _Controller(_Sites):
    """Two sites that both list the device as waiting; those in ``down`` do not answer."""

    down: tuple[str, ...] = ()
    address = "192.0.2.11"
    #: What else it says of its devices.
    says: dict[str, Any] = {}

    async def get_devices(self, site_id: str) -> list[dict[str, Any]]:
        if site_id in self.down:
            raise RuntimeError("busy")
        rows = await super().get_devices(site_id)
        return [{**row, "ip": self.address, **self.says} for row in rows]


@pytest.fixture
async def w(world: Any, monkeypatch: pytest.MonkeyPatch) -> Any:  # noqa: F811
    """site-1 is A here and site-2 is B; a new device waits in both."""
    world.mac = _mac()
    world.omada = _Controller(site_1=[world.mac], site_2=[world.mac])
    world.omada.pending = ("site-1", "site-2")
    world.upstream = ["site-1", "site-2"]
    world.ctrl.config = {"username": "u", "password": "p"}
    world.ctrl.site_mappings = {"site-1": str(world.a.id), "site-2": str(world.b.id)}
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
    await world.db.commit()

    def adapter(*args: Any) -> Any:
        built: Any = build_adapter_for_controller(*args)
        built._client = world.omada
        return built

    class _Lists(_Omada):
        async def discover_devices(self) -> list[Any]:
            real = adapter(world.ctrl)
            found = await real.discover_devices()
            self.sites_not_read = getattr(real, "sites_not_read", ())
            return list(found)

    async def page(device: Device, *_more: Any) -> Any:
        return adapter(world.ctrl, device)

    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    monkeypatch.setattr(ZTPEngine, "evaluate_device", _evaluate)
    monkeypatch.setattr(adoption.execute_adoption, "delay", lambda _job: None)
    monkeypatch.setattr(discovery, "build_adapter_for_controller", lambda *_a, **_k: _Lists(world))
    monkeypatch.setattr(ztp, "build_adapter_for_controller", adapter)
    monkeypatch.setattr(devices, "_get_adapter_for_device", page)
    monkeypatch.setattr(access_points, "_get_adapter_for_device", page)
    monkeypatch.setattr(adoption, "AsyncSessionLocal", lambda: nullcontext(world.db))
    monkeypatch.setattr(AdoptionOrchestrator, "_publish_event", AsyncMock())
    monkeypatch.setattr(
        AdoptionOrchestrator, "_ledger_session", lambda _self: nullcontext(world.db)
    )
    monkeypatch.setattr(device_live_read, "take_device_turn", AsyncMock())
    monkeypatch.setattr(OmadaAdapter, "connect", AsyncMock(return_value=True))
    monkeypatch.setattr(OmadaAdapter, "disconnect", AsyncMock())
    return world


async def _rule(w: Any, **sites: Any) -> AutoAdoptionRule:
    rule = AutoAdoptionRule(organization_id=w.org.id, name="all", enabled=True, **sites)
    w.db.add(rule)
    await w.db.commit()
    return rule


async def _found(w: Any) -> Device:
    return (await w.db.scalars(select(Device).where(Device.mac_address == w.mac))).one()


async def _at(w: Any) -> tuple[str, str]:
    """The site of the record here, and the controller's own one that is stored with it."""
    device = await _found(w)
    await w.db.refresh(device)
    name = {w.a.id: "A", w.b.id: "B"}[device.site_id]
    return name, device.device_metadata["_omada_site_id"]


async def _run_the_job(w: Any) -> dict[str, Any]:
    job = (await w.db.scalars(select(AdoptionJob))).one()
    orchestrator = AdoptionOrchestrator(ledger_session_factory=lambda: nullcontext(w.db))
    return await orchestrator._step_adopt(await _found(w), job, w.db)


async def test_a_rule_for_a_site_adopts_into_that_one(w: Any) -> None:
    await _rule(w, match_site_id=w.a.id)

    for _ in range(3):
        await _discover(w)
        assert await _at(w) == ("A", "site-1")

    assert (await _run_the_job(w))["success"] is True
    assert w.omada.written == [("adopt_device", "site-1", w.mac)]


async def test_a_rule_that_moves_the_device_adopts_it_there(w: Any) -> None:
    await _rule(w, match_site_id=w.a.id, target_site_id=w.b.id)
    await _discover(w)
    await _discover(w)

    assert (await _at(w))[0] == "B"
    assert (await _run_the_job(w))["success"] is True
    assert w.omada.written == [("adopt_device", "site-2", w.mac)]


async def test_a_rule_without_a_site_leaves_the_choice_to_a_person(w: Any) -> None:
    """Each site is as good as the other. By hand it goes to the site that the page shows."""
    await _rule(w)
    await _discover(w)

    refused = await _run_the_job(w)

    assert w.omada.written == [] and refused["success"] is False
    assert "Adopt it by hand from its page" in refused["error"]
    assert "give the auto-adoption rule a site" in refused["error"]
    job = (await w.db.scalars(select(AdoptionJob))).one()
    await adoption._execute_adoption(str(job.id))  # its run ends with that; no page before
    shown, _stored = await _at(w)
    await devices.adopt_device((await _found(w)).id, w.user, w.db)
    into = {"A": "site-1", "B": "site-2"}[shown]
    assert w.omada.written == [("adopt_device", into, w.mac)]


@pytest.mark.parametrize(
    ("given", "into"), [("match_site_id", "site-1"), ("target_site_id", "site-2")]
)
async def test_the_job_does_it_once_the_rule_has_a_site(w: Any, given: str, into: str) -> None:
    """As the refusal says: a rule is asked for a new device only, so its job is retried."""
    rule = await _rule(w)
    await _discover(w)
    assert (await _run_the_job(w))["success"] is False
    setattr(rule, given, w.a.id if into == "site-1" else w.b.id)
    await w.db.commit()

    assert (await _run_the_job(w))["success"] is True

    assert w.omada.written == [("adopt_device", into, w.mac)]
    assert await _at(w) == ({"site-1": "A", "site-2": "B"}[into], into)
    await _discover(w)
    assert await _at(w) == ({"site-1": "A", "site-2": "B"}[into], into)


async def test_a_rule_for_the_site_that_is_read_last_adopts_it_there(w: Any) -> None:
    """E718: the record was made in A, where a rule for B did not match it, and rules are
    asked for a new device only."""
    await _rule(w, match_site_id=w.b.id)

    for _ in range(2):
        await _discover(w)
        assert await _at(w) == ("B", "site-2")

    assert (await _run_the_job(w))["success"] is True
    assert w.omada.written == [("adopt_device", "site-2", w.mac)]


async def test_the_first_rule_says_the_site(w: Any) -> None:
    """E718: of two rules, one for each site, it is the one with the higher priority."""
    await _rule(w, match_site_id=w.a.id, priority=20)
    await _rule(w, match_site_id=w.b.id, priority=10)
    await _discover(w)

    assert await _at(w) == ("B", "site-2")


async def test_a_job_by_hand_does_not_follow_the_device_to_another_site(w: Any) -> None:
    """E719: a person adopted it in A. That failed, A does not list it any more, and the
    retry adopted it into B, which nobody had asked for."""
    await _discover(w)
    device_id = (await _found(w)).id
    await routes.manual_adopt(device_id, None, session=w.db, user=w.user)
    w.omada.down = ("site-1",)
    assert (await _run_the_job(w))["success"] is False
    w.omada.down = ()
    w.omada.devices["site-1"] = []
    await _discover(w)
    assert await _at(w) == ("B", "site-2")

    refused = await _run_the_job(w)

    assert refused["success"] is False and w.omada.written == []
    assert "in another site now than when this adoption was started" in refused["error"]
    w.omada.devices["site-1"], w.omada.devices["site-2"] = [w.mac], []
    await _discover(w)
    assert (await _run_the_job(w))["success"] is True
    assert w.omada.written == [("adopt_device", "site-1", w.mac)]


async def _adopt_from_the_page(w: Any, page: str) -> None:
    device_id = (await _found(w)).id
    if page == "device":
        await devices.adopt_device(device_id, w.user, w.db)
    else:
        await access_points.adopt_ap(str(device_id), w.db, w.user)


async def _pass(w: Any) -> Any:
    """What the pass every ten minutes runs, and the job after it."""
    queued: list[str] = []
    adoption.execute_adoption.delay = queued.append
    await adoption._retry_failed_adoptions()
    for job_id in queued:
        await adoption._execute_adoption(job_id)
    return (await w.db.scalars(select(AdoptionJob).execution_options(populate_existing=True))).one()


@pytest.mark.parametrize("page", ["device", "access point"])
async def test_a_refused_job_does_not_adopt_what_a_user_adopted(w: Any, page: str) -> None:
    """E720: the rule's job was refused and stayed open. Ten minutes after the user had
    adopted the device from its page, the job sent the adoption again."""
    await _rule(w)
    await _discover(w)
    job = await _pass(w)
    if job.status == "pending":
        await adoption._execute_adoption(str(job.id))
    assert w.omada.written == []

    await _adopt_from_the_page(w, page)

    assert w.omada.written == [("adopt_device", "site-1", w.mac)]
    w.omada.devices["site-2"] = []  # it is in one site now, so the job had a site for it
    job = await _pass(w)
    assert len(w.omada.written) == 1
    assert (job.status, job.retry_count) == ("failed", 3)
    assert "adopted already, by hand" in job.error_message
    await routes.retry_job(job.id, session=w.db, user=w.user)  # nor when a person retries it
    await adoption._execute_adoption(str(job.id))
    assert len(w.omada.written) == 1
    device = await _found(w)
    await w.db.refresh(device)
    assert device.status == "adopting" and device.is_adopted


async def _adopt_in_a_batch(w: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    w.omada.bulk_adopt_devices = AsyncMock(return_value={w.mac: None})  # None: it was taken
    monkeypatch.setattr(GatewayBulkService, "_get_controller", AsyncMock(return_value=w.ctrl))
    monkeypatch.setattr(GatewayBulkService, "_get_client", AsyncMock(return_value=w.omada))
    monkeypatch.setattr(
        GatewayBulkService, "_omada_site_of_change", AsyncMock(return_value="site-1")
    )
    change: Any = SimpleNamespace(
        controller_id=w.ctrl.id,
        organization_id=w.org.id,
        site_id=w.a.id,
        feature="bulk.device.adopt",
        operation="create",
        payload={"macs": [w.mac]},
        target_id=None,
    )
    await GatewayBulkService(w.db).build_applier(change)(change)
    await w.db.commit()


async def _lifecycle(w: Any) -> tuple[str, str | None]:
    device = await _found(w)
    await w.db.refresh(device)
    return str(device.lifecycle_state), device.lifecycle_error


@pytest.mark.parametrize("left_at", ["error", "adopting", "provisioning"])
@pytest.mark.parametrize("way", ["device", "access point", "batch"])
async def test_an_adopted_device_does_not_stay_where_a_job_left_it(
    w: Any, monkeypatch: pytest.MonkeyPatch, way: str, left_at: str
) -> None:
    """E741: the job failed, a user adopted the device, and it went on reading "error" with
    the reason of the job. So it would with a job that this adoption ends on its way."""
    await _rule(w)
    await _discover(w)
    job = (await w.db.scalars(select(AdoptionJob))).one()
    await adoption._execute_adoption(str(job.id))
    state, reason = await _lifecycle(w)
    assert state == "error" and reason
    if left_at != "error":
        ztp._set_lifecycle(w.db, await _found(w), job, LifecycleState(left_at))
        await w.db.commit()

    if way == "batch":
        await _adopt_in_a_batch(w, monkeypatch)
    else:
        await _adopt_from_the_page(w, way)

    assert await _lifecycle(w) == ("managed", None)
    log = select(
        DeviceLifecycleLog.from_state, DeviceLifecycleLog.trigger, DeviceLifecycleLog.details
    ).where(DeviceLifecycleLog.to_state == "managed")
    assert [tuple(row) for row in await w.db.execute(log)] == [
        (left_at, "user_action", {"adopted_by_hand": True})
    ]


@pytest.mark.parametrize("state", ["error", "ignored"])
async def test_a_state_that_a_user_set_stays_after_the_adoption(w: Any, state: str) -> None:
    """E741: also when a job had failed before."""
    steps = [LifecycleState.IGNORED]
    if state == "error":
        await _rule(w)
        steps = [LifecycleState.PROVISIONING, LifecycleState.ERROR]
    await _discover(w)
    if state == "error":
        job = (await w.db.scalars(select(AdoptionJob))).one()
        await adoption._execute_adoption(str(job.id))
    said = "the fan is broken" if state == "error" else None
    for step in steps:
        await LifecycleService(w.db).transition(
            await _found(w), step, LifecycleTrigger.SYSTEM, error_message=said
        )
    await w.db.flush()
    # The database takes the start of the transaction, which is that of the whole test here.
    await w.db.execute(
        update(DeviceLifecycleLog)
        .where(DeviceLifecycleLog.trigger == "system")
        .values(created_at=datetime.now(UTC))
    )
    await w.db.commit()

    await _adopt_from_the_page(w, "device")

    assert await _lifecycle(w) == (state, said)


async def test_a_batch_adoption_is_one(w: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """E751: the device did not read "adopted", and its page adopted it once more."""
    await _discover(w)
    await _adopt_in_a_batch(w, monkeypatch)

    device = await _found(w)
    await w.db.refresh(device)
    assert device.is_adopted and device.status == "adopting"
    assert (await _refused(w, "device")).detail == "Device already adopted"
    assert w.omada.written == []


async def _refused(w: Any, page: str) -> HTTPException:
    with pytest.raises(HTTPException) as refused:
        await _adopt_from_the_page(w, page)
    assert refused.value.status_code == 409
    return refused.value


@pytest.mark.parametrize("status", ["pending", "adopting"])
@pytest.mark.parametrize("page", ["device", "access point"])
async def test_a_page_does_not_adopt_beside_a_job(w: Any, page: str, status: str) -> None:
    """E752: both sent an adoption."""
    await _rule(w)
    await _discover(w)
    await w.db.execute(update(AdoptionJob).values(status=status))
    await w.db.commit()

    refused = await _refused(w, page)

    assert refused.detail == "Adoption already in progress for this device"
    assert w.omada.written == []


@pytest.mark.parametrize("page", ["device", "access point"])
async def test_a_page_adopts_a_device_once(w: Any, page: str) -> None:
    """E752: the access point page adopted a device that was adopted a moment ago. One that
    waits once more, as it was reset, is adopted again: that is what its button is for."""
    await _discover(w)
    await _adopt_from_the_page(w, page)

    assert (await _refused(w, page)).detail == "Device already adopted"
    assert len(w.omada.written) == 1

    await _discover(w)  # the controller lists it as waiting still, or again
    await _adopt_from_the_page(w, page)
    assert len(w.omada.written) == 2
    w.omada.pending = ()
    await _discover(w)
    assert (await _refused(w, page)).detail == "Device already adopted"


async def test_a_rule_that_names_another_site_since_adopts_nothing(w: Any) -> None:
    """E751: the job adopted the device into the site that the rule had named before."""
    rule = await _rule(w, target_site_id=w.b.id)
    await _discover(w)
    assert (await _at(w))[0] == "B"
    rule.target_site_id = w.a.id
    await w.db.commit()

    refused = await _run_the_job(w)

    assert refused["success"] is False and w.omada.written == []
    assert "in another site now than the one it is to be adopted into" in refused["error"]


async def test_a_device_in_use_is_not_taken_for_one_that_waits(w: Any) -> None:
    """E748: A has the device in use and cannot be read; B still lists it as waiting. That
    listing was stored as the one of A: the device read "adopting", a pre-registration
    adopted it, and after an hour it moved to B."""
    w.omada.pending = ("site-2",)
    await _discover(w)
    assert (await _found(w)).status == "online"
    w.db.add(MACPreRegistration(organization_id=w.org.id, mac_address=w.mac))
    await w.db.commit()

    w.omada.down = ("site-1",)
    for _ in range(2):
        await _discover(w)
        device = await _found(w)
        await w.db.refresh(device)
        assert device.status == "online"
        assert "_omada_site_unread_since" not in device.device_metadata
    assert await _at(w) == ("A", "site-1")
    assert (await w.db.scalars(select(AdoptionJob))).all() == []


@pytest.mark.parametrize("since", ["started by hand", "pre-registered"])
async def test_a_later_word_ends_the_job_of_a_rule(w: Any, since: str) -> None:
    """E720, E694: the job of a rule that failed was run again beside the one that a user
    had asked for since, and could adopt the device into another site."""
    await _rule(w)
    await _discover(w)
    refused = await _pass(w)
    if refused.status == "pending":
        await adoption._execute_adoption(str(refused.id))
    assert (refused.status, refused.retry_count) != ("failed", 3)

    if since == "started by hand":
        await routes.manual_adopt((await _found(w)).id, None, session=w.db, user=w.user)
    else:
        one = routes.MACPreRegCreate(mac_address=w.mac, target_site_id=w.b.id)
        await routes.create_pre_registration(one, session=w.db, user=w.user)
        await _discover(w)

    await w.db.refresh(refused)
    assert (refused.status, refused.retry_count) == ("failed", 3)
    waits = select(AdoptionJob.triggered_by).where(AdoptionJob.status == "pending")
    meant = "manual" if since == "started by hand" else "mac_preregister"
    assert (await w.db.scalars(waits)).all() == [meant]


@pytest.mark.parametrize("asked_by", ["rule", "pre-registration"])
async def test_a_target_site_that_is_gone_adopts_nothing(w: Any, asked_by: str) -> None:
    """E721: the device was adopted into the site that the rule only looks at."""
    if asked_by == "rule":
        await _rule(w, match_site_id=w.a.id, target_site_id=w.b.id)
    else:
        w.db.add(
            MACPreRegistration(organization_id=w.org.id, mac_address=w.mac, target_site_id=w.b.id)
        )
    w.omada.devices["site-2"] = []
    w.ctrl.site_mappings = {"site-1": str(w.a.id)}
    w.b.deleted_at = datetime.now(UTC)
    await w.db.commit()
    await _discover(w)

    refused = await _run_the_job(w)

    assert refused["success"] is False and w.omada.written == []
    assert "was deleted or is inactive" in refused["error"]


async def test_a_site_that_can_never_be_read_does_not_hold_the_device(w: Any) -> None:
    """E721: another site says how the device is, but the record stays where it is for an
    hour. It had no updates, and could not be adopted, for as long as that site was silent."""
    await _discover(w)
    w.omada.down = ("site-1",)
    w.omada.address = "192.0.2.77"
    await _discover(w)
    assert await _at(w) == ("A", "site-1")
    assert (await _found(w)).ip_address == "192.0.2.77"

    await _an_hour_goes_by(w)
    w.omada.down = ()
    await _discover(w)  # read once in between: it is counted anew
    w.omada.down = ("site-1",)
    await _discover(w)
    assert await _at(w) == ("A", "site-1")

    await _an_hour_goes_by(w)
    await _discover(w)
    assert await _at(w) == ("B", "site-2")
    await _adopt_from_the_page(w, "device")
    assert w.omada.written == [("adopt_device", "site-2", w.mac)]


async def _an_hour_goes_by(w: Any) -> None:
    device = await _found(w)
    since = datetime.fromisoformat(device.device_metadata["_omada_site_unread_since"])
    before = (since - timedelta(hours=1)).isoformat()
    device.device_metadata = {**device.device_metadata, "_omada_site_unread_since": before}
    await w.db.commit()


async def test_the_device_moves_when_its_site_does_not_list_it_any_more(w: Any) -> None:
    await _discover(w)
    assert await _at(w) == ("A", "site-1")
    w.omada.down = ("site-1",)
    await _discover(w)
    assert await _at(w) == ("A", "site-1")  # it may still list it

    w.omada.down = ()
    w.omada.devices["site-1"] = []
    await _discover(w)
    assert await _at(w) == ("B", "site-2")

    w.omada.devices["site-1"] = [w.mac]  # listed there again: it stays in the one it is in
    await _discover(w)
    assert await _at(w) == ("B", "site-2")

    w.omada.pending = ("site-2",)  # adopted on the controller itself
    await _discover(w)
    assert await _at(w) == ("A", "site-1")
