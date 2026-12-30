# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Zero-touch adoption waits for the device and sends each step once (review point 5).

E235 judged a device by the ``status`` of its adapter's answer. A Grandstream phone's
answer has none, so no phone was ever adopted. A controller answers the adoption before
the device has restarted: the check came too early, the job failed, its steps were rolled
back, and each retry adopted the device, flashed it and pushed its profile again.
"""

from __future__ import annotations

import asyncio
import contextlib
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select, update

import app.core.runtime_flags as rf
from app.adapters.base import AdapterResult
from app.adapters.exceptions import AdapterOutcomeUnknownError
from app.adapters.grandstream.models import PhoneInfo, PhoneStatus
from app.adapters.omada.adapter import OmadaAdapter
from app.adapters.unifi.adapter import UniFiAdapter
from app.models.core import Controller, Organization, Site
from app.models.devices import Device
from app.models.enterprise import DeviceLifecycleLog
from app.models.staging import AdapterPendingChange
from app.models.ztp import AdoptionJob, AdoptionJobStatus, ProvisioningProfile
from app.services import ztp
from app.tasks import adoption

_DEVICE_WRITE = ztp.AdoptionOrchestrator._device_write
#: What Omada says of a device that waits for its adoption.
_PENDING_RAW = {"status": 20, "statusCategory": 2}


class _Adapter:
    """A controller that takes the adoption at once; ``status`` is what it says of the
    device each time it is asked, the last one from then on."""

    def __init__(self, *status: Any) -> None:
        self.status = list(status)
        self.sent: list[str] = []
        self.asked = 0

    async def __aenter__(self) -> _Adapter:
        return self

    async def __aexit__(self, *_exc: object) -> bool:
        return False

    async def adopt_device(self, _mac: str) -> Any:
        self.sent.append("adopt")
        return AdapterResult.ok({})

    async def get_firmware_info(self, _mac: str) -> dict[str, Any]:
        return {"latest_version": "2.0"}

    async def upgrade_firmware(self, *_args: Any) -> Any:
        self.sent.append("firmware")
        return AdapterResult.ok({})

    async def push_full_config(self, *_args: Any) -> Any:
        self.sent.append("profile")
        return AdapterResult.ok({})

    async def get_device_status(self, _mac: str) -> Any:
        self.asked += 1
        return self.status.pop(0) if len(self.status) > 1 else self.status[0]


@pytest.fixture
async def w(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    """A device with a pending job whose profile has a firmware and a configuration."""
    org = Organization(name="ZTP", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="ztp", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="c", site_id=site.id, controller_type="omada", host="192.0.2.1", port=443
    )
    profile = ProvisioningProfile(
        organization_id=org.id,
        name="edge",
        device_type="switch",
        config_payload={"vlan": 20},
        auto_firmware_update=True,
        target_firmware_version="2.0",
    )
    db_session.add_all([ctrl, profile])
    await db_session.flush()
    tail = uuid4().hex[:6].upper()
    device = Device(
        name="sw",
        site_id=site.id,
        controller_id=ctrl.id,
        device_type="switch",
        mac_address=f"AA:BB:CC:{tail[:2]}:{tail[2:4]}:{tail[4:]}",
        firmware_version="1.0",
        status="online",
    )
    db_session.add(device)
    await db_session.flush()
    job = AdoptionJob(device_id=device.id, organization_id=org.id, profile_id=profile.id)
    db_session.add(job)
    await db_session.commit()
    world = SimpleNamespace(
        db=db_session,
        org_id=org.id,
        job_id=job.id,
        device_id=device.id,
        adapter=None,
        slept=0.0,
        queued=[],
    )

    class _Session:
        async def __aenter__(self) -> Any:
            return db_session

        async def __aexit__(self, *_exc: object) -> bool:
            return False

    async def _get_adapter(*_args: Any, **_kwargs: Any) -> Any:
        return world.adapter

    async def _sleep(seconds: float, *_args: Any) -> None:
        world.slept += seconds

    async def _nothing(*_args: Any, **_kwargs: Any) -> None:
        return None

    async def _at_once(_self: Any, *, perform: Any, **_kwargs: Any) -> Any:
        return await perform()

    clock = SimpleNamespace(monotonic=lambda: world.slept)
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    monkeypatch.setattr(asyncio, "sleep", _sleep)
    monkeypatch.setattr(ztp, "time", clock, raising=False)
    monkeypatch.setattr(ztp.AdoptionOrchestrator, "_get_adapter", _get_adapter)
    monkeypatch.setattr(ztp.AdoptionOrchestrator, "_device_write", _at_once)
    monkeypatch.setattr(
        ztp.AdoptionOrchestrator,
        "_ledger_session",
        lambda _self: contextlib.nullcontext(db_session),
    )
    monkeypatch.setattr(ztp.AdoptionOrchestrator, "_publish_event", _nothing)
    monkeypatch.setattr(adoption, "AsyncSessionLocal", _Session)
    monkeypatch.setattr(adoption.execute_adoption, "delay", lambda job: world.queued.append(job))
    return world


def _returns(value: Any) -> Any:
    async def _it(*_args: Any, **_kwargs: Any) -> Any:
        return value

    return _it


async def _stored(w: Any) -> Any:
    return (
        await w.db.execute(
            select(
                AdoptionJob.status,
                AdoptionJob.steps_completed,
                AdoptionJob.retry_count,
                AdoptionJob.error_message,
                Device.status.label("device"),
                Device.lifecycle_state,
            )
            .join(Device, Device.id == AdoptionJob.device_id)
            .where(AdoptionJob.id == w.job_id)
        )
    ).one()


async def _next_pass(w: Any) -> None:
    """The pass ten minutes later, and the run it queues."""
    await w.db.execute(
        update(AdoptionJob)
        .where(AdoptionJob.id == w.job_id)
        .values(updated_at=datetime.now(UTC) - timedelta(minutes=10))
        .execution_options(synchronize_session=False)
    )
    await w.db.commit()
    w.db.expire_all()
    w.queued.clear()
    await adoption._retry_failed_adoptions()
    for job_id in list(w.queued):
        await adoption._execute_adoption(job_id)


_SENT_ONCE = ["adopt", "firmware", "profile"]


async def test_a_phone_that_answers_is_adopted(w: Any) -> None:
    """Review point 5: what a Grandstream phone's adapter really answers."""
    phone = PhoneStatus(info=PhoneInfo(model="GXP2170", firmware_version="1.0.11.64"))
    w.adapter = _Adapter(phone.model_dump())

    await adoption._execute_adoption(str(w.job_id))

    row = await _stored(w)
    assert (row.status, row.device) == (AdoptionJobStatus.COMPLETED, "online"), row.error_message
    assert row.lifecycle_state == "managed"


@pytest.mark.parametrize(
    "answer",
    [
        PhoneStatus().model_dump(),
        {"mac": "x", "status": "offline", "error": "TimeoutError"},
        {"status": "unknown"},
        None,
    ],
    ids=["a phone that said nothing", "offline", "unknown", "none"],
)
async def test_an_answer_that_is_not_a_device_online_does_not_end_the_adoption(
    w: Any, answer: Any
) -> None:
    """Review point 5: E235 stays: an answer alone is no device online."""
    w.adapter = _Adapter(answer)

    await adoption._execute_adoption(str(w.job_id))

    assert (await _stored(w)).status == AdoptionJobStatus.ADOPTING


async def test_a_device_that_restarts_is_waited_for(w: Any) -> None:
    """Review point 5: online after the second question, in the same run."""
    adopting = {"status": "adopting"}
    w.adapter = _Adapter(adopting, adopting, {"status": "online"})

    await adoption._execute_adoption(str(w.job_id))

    assert (await _stored(w)).status == AdoptionJobStatus.COMPLETED
    assert w.adapter.sent == _SENT_ONCE
    assert 0 < w.slept <= 120


async def test_a_device_that_takes_longer_is_asked_again_and_nothing_is_sent_twice(
    w: Any,
) -> None:
    """Review point 5: the wait is bounded; the job stays "adopting" for the next pass,
    which goes on at the check."""
    w.adapter = _Adapter({"status": "adopting"})
    await adoption._execute_adoption(str(w.job_id))
    row = await _stored(w)
    assert (row.status, row.device) == (AdoptionJobStatus.ADOPTING, "provisioning")
    assert row.steps_completed == ["validate", "adopt", "firmware_check", "provision"]
    assert w.slept <= 120

    w.adapter.status = [{"status": "online"}]
    await _next_pass(w)

    row = await _stored(w)
    assert (row.status, row.device) == (AdoptionJobStatus.COMPLETED, "online")
    assert w.adapter.sent == _SENT_ONCE


async def test_a_job_a_worker_may_still_run_is_left_alone(w: Any) -> None:
    """Review point 5: "adopting" is also what a running job says."""
    w.adapter = _Adapter({"status": "adopting"})
    await adoption._execute_adoption(str(w.job_id))

    await adoption._retry_failed_adoptions()

    assert w.queued == []


async def test_a_job_whose_start_was_lost_is_started(w: Any) -> None:
    """E777: the queue was away right after the job had been stored. Its device could not be
    adopted in any way until a discovery got through. A start that was only late finds the
    job done."""
    w.adapter = _Adapter({"status": "online"})
    await adoption._retry_failed_adoptions()
    assert w.queued == []  # it may be started yet

    await _next_pass(w)
    assert w.queued == [str(w.job_id)]
    await adoption._execute_adoption(str(w.job_id))

    row = await _stored(w)
    assert (row.status, row.retry_count) == (AdoptionJobStatus.COMPLETED, 0)
    assert w.adapter.sent == _SENT_ONCE


async def test_a_late_start_does_not_run_a_job_that_runs_or_failed(w: Any) -> None:
    """E777: the job is started twice then, and only one of the two may do it."""
    w.adapter = _Adapter({"status": "adopting"})
    await _next_pass(w)
    await adoption._execute_adoption(str(w.job_id))
    assert (await _stored(w)).status == AdoptionJobStatus.ADOPTING
    assert w.adapter.sent == _SENT_ONCE

    for _ in range(3):
        await _next_pass(w)
    await adoption._execute_adoption(str(w.job_id))
    assert (await _stored(w)).status == AdoptionJobStatus.FAILED
    assert w.adapter.sent == _SENT_ONCE


@pytest.mark.parametrize("found", ["locked", "failed"])
async def test_a_late_start_says_nothing_of_a_job_that_is_not_its_own(
    w: Any, monkeypatch: pytest.MonkeyPatch, found: str
) -> None:
    """E797: somebody retried the job at the moment when an older start of it ran. That one
    found the row locked, or still "failed", and recorded a failure of the new run."""
    execute = ztp.AdoptionOrchestrator.execute

    async def _at_that_moment(self: Any, job_id: Any, session: Any) -> Any:
        if found == "locked":
            return await execute(self, uuid4(), session)  # a locked row is not found
        await _set_job(w, status="failed")
        answer = await execute(self, job_id, session)
        await _set_job(w, status="pending")
        return answer

    monkeypatch.setattr(ztp.AdoptionOrchestrator, "execute", _at_that_moment)

    await adoption._execute_adoption(str(w.job_id))

    row = await _stored(w)
    assert (row.status, row.error_message, row.device) == ("pending", None, "online")


async def _set_job(w: Any, **values: Any) -> None:
    await w.db.execute(
        update(AdoptionJob)
        .where(AdoptionJob.id == w.job_id)
        .values(**values)
        .execution_options(synchronize_session=False)
    )
    await w.db.commit()
    w.db.expire_all()


async def test_a_retry_by_hand_whose_start_was_lost_is_still_a_persons(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E777: a device that was taken back is adopted again when a person asks for it, and one
    did."""
    from app.api.v1.endpoints import ztp as routes

    await _fail_once_accepted(w)
    w.adapter.sent.clear()
    w.adapter.status = [{"status": "adopting", "waits_for_adoption": True}, {"status": "online"}]
    user = SimpleNamespace(
        id=uuid4(), organization_id=w.org_id, is_superuser=True, role="super_admin"
    )
    start = adoption.execute_adoption.delay

    def _away(_job: str) -> None:
        raise ConnectionError("the queue is away")

    monkeypatch.setattr(adoption.execute_adoption, "delay", _away)
    with pytest.raises(HTTPException) as refused:
        await routes.retry_job(w.job_id, session=w.db, user=user)
    assert refused.value.status_code == 503
    monkeypatch.setattr(adoption.execute_adoption, "delay", start)

    await _next_pass(w)

    assert w.adapter.sent == _SENT_ONCE
    assert (await _stored(w)).status == AdoptionJobStatus.COMPLETED


async def test_a_job_of_an_appliance_runs_whatever_status_it_reports(w: Any) -> None:
    """E775: only a controller that adopts devices says by it that one is in use."""
    phone = PhoneStatus(info=PhoneInfo(model="GXP2170", firmware_version="1.0.11.64"))
    w.adapter = _Adapter(phone.model_dump())
    await w.db.execute(update(Controller).values(controller_type="grandstream"))
    await _set(w, device_metadata={"status": "registered"})
    w.db.expire_all()

    await adoption._execute_adoption(str(w.job_id))

    assert (await _stored(w)).status == AdoptionJobStatus.COMPLETED


async def test_a_device_that_never_comes_online_ends_as_failed(w: Any) -> None:
    """Review point 5: after the retries, with the reason, and each step sent once."""
    w.adapter = _Adapter({"status": "adopting"})
    await adoption._execute_adoption(str(w.job_id))

    for _ in range(3):
        await _next_pass(w)

    row = await _stored(w)
    assert (row.status, row.retry_count) == (AdoptionJobStatus.FAILED, 3)
    assert row.error_message == "The device did not come online once adopted"
    assert w.adapter.sent == _SENT_ONCE
    await _next_pass(w)
    assert w.queued == []


async def test_a_step_that_fails_does_not_send_the_ones_before_it_again(w: Any) -> None:
    """Review point 5: the accepted steps were rolled back with the one that failed."""
    w.adapter = _Adapter({"status": "online"})
    real = w.adapter.push_full_config

    async def _refused(*_args: Any) -> Any:
        return AdapterResult.fail("busy", error_code="BUSY")

    w.adapter.push_full_config = _refused
    await adoption._execute_adoption(str(w.job_id))
    assert (await _stored(w)).status == AdoptionJobStatus.FAILED
    w.adapter.push_full_config = real

    await _next_pass(w)

    assert (await _stored(w)).status == AdoptionJobStatus.COMPLETED
    assert w.adapter.sent == _SENT_ONCE


_FAILED = {"status": "adoption_failed"}


async def _fail_once_accepted(w: Any) -> None:
    """A controller that took the adoption, for a device that never comes online."""
    w.adapter = _Adapter({"status": "adopting"})
    await adoption._execute_adoption(str(w.job_id))
    for _ in range(3):
        await _next_pass(w)
    assert (await _stored(w)).status == AdoptionJobStatus.FAILED
    assert w.adapter.sent == _SENT_ONCE


async def _retry_by_hand(w: Any) -> None:
    from app.api.v1.endpoints import ztp as routes

    user = SimpleNamespace(
        id=uuid4(), organization_id=w.org_id, is_superuser=True, role="super_admin"
    )
    w.queued.clear()
    w.db.expire_all()
    await routes.retry_job(w.job_id, session=w.db, user=user)
    for job_id in list(w.queued):
        await adoption._execute_adoption(job_id)


async def test_a_retry_by_hand_sends_the_adoption_again(w: Any) -> None:
    """Review of the second round, point 3: the controller had taken the adoption, and the
    device was reset. Every retry only asked for it, so it could never be adopted. The
    controller says that the adoption failed (review of the third round, point 3)."""
    await _fail_once_accepted(w)

    w.adapter.sent.clear()
    w.adapter.status = [_FAILED, {"status": "adopting"}, {"status": "online"}]
    await _retry_by_hand(w)

    row = await _stored(w)
    assert w.adapter.sent == _SENT_ONCE
    assert (row.status, row.device) == (AdoptionJobStatus.COMPLETED, "online")


@pytest.mark.parametrize(("raw", "again"), [(20, True), (21, True), (22, False)])
async def test_a_device_the_controller_waits_to_adopt_is_adopted_again(
    w: Any, raw: int, again: bool
) -> None:
    """Review of the fourth round, point 6: a device that was reset is "pending" at an
    Omada controller (20, over wireless 21). It read as "adopting", like one that the
    controller works on (22), and every retry by hand only asked for it once more."""
    adapter = OmadaAdapter("192.0.2.50", "reader", "x")
    listed = adapter._normalize_to_discovered(
        {"mac": "AA-BB-CC-00-00-01", "type": "switch", "status": raw, "statusCategory": 2}
    )
    await _fail_once_accepted(w)

    w.adapter.sent.clear()
    w.adapter.status = [adapter._status_of(listed), {"status": "adopting"}, {"status": "online"}]
    await _retry_by_hand(w)

    assert w.adapter.sent == (_SENT_ONCE if again else [])
    assert (await _stored(w)).status == AdoptionJobStatus.COMPLETED


async def test_a_retry_by_hand_of_a_device_that_came_online_sends_nothing(w: Any) -> None:
    """Review of the second round, point 3: the controller has it by now."""
    await _fail_once_accepted(w)

    w.adapter.sent.clear()
    w.adapter.status = [{"status": "online"}]
    await _retry_by_hand(w)

    assert (await _stored(w)).status == AdoptionJobStatus.COMPLETED
    assert w.adapter.sent == []


@pytest.mark.parametrize(
    "answer", [{"status": "adopting"}, {"status": "unknown"}, {"status": "offline"}, None], ids=str
)
async def test_a_retry_by_hand_of_a_device_that_still_restarts_only_asks_again(
    w: Any, answer: Any
) -> None:
    """Review of the third round, point 3: only "adoption failed" says that it has to be
    adopted again. The retry adopted, flashed and configured a device that was still busy
    with the first adoption."""
    await _fail_once_accepted(w)

    w.adapter.sent.clear()
    w.adapter.status = [answer, answer, {"status": "online"}]
    await _retry_by_hand(w)

    assert w.adapter.sent == []
    assert (await _stored(w)).status == AdoptionJobStatus.COMPLETED


@pytest.mark.parametrize("retries", [3, 5])
async def test_a_retry_by_hand_waits_as_long_as_a_new_job(w: Any, retries: int) -> None:
    """Review of the merged sync round, point 7: a failed job has used its passes up, so the
    device had one minute to come online when somebody retried it. And two retries later
    nobody could retry it any more."""
    await _fail_once_accepted(w)
    await w.db.execute(
        update(AdoptionJob)
        .where(AdoptionJob.id == w.job_id)
        .values(retry_count=retries)
        .execution_options(synchronize_session=False)
    )
    await w.db.commit()
    w.adapter.sent.clear()

    await _retry_by_hand(w)
    assert (await _stored(w)).status == AdoptionJobStatus.ADOPTING
    await _next_pass(w)
    assert (await _stored(w)).status == AdoptionJobStatus.ADOPTING
    w.adapter.status = [{"status": "online"}]
    await _next_pass(w)

    assert (await _stored(w)).status == AdoptionJobStatus.COMPLETED
    assert w.adapter.sent == []


async def test_a_batch_that_adopts_devices_is_a_users_word_on_them(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review of the merged sync round, point 1: as an adoption from the device's own page
    is. From then on a rule may adopt a device again that was forgotten before."""
    from app.services.adapter_omada_bulk import GatewayBulkService

    device = await w.db.get(Device, w.device_id)
    controller = SimpleNamespace(id=device.controller_id, controller_type="omada")
    mac = device.mac_address.replace(":", "-")
    client = SimpleNamespace(bulk_adopt_devices=_returns({mac: None}))  # None: it was taken
    monkeypatch.setattr(GatewayBulkService, "_get_controller", _returns(controller))
    monkeypatch.setattr(GatewayBulkService, "_get_client", _returns(client))
    monkeypatch.setattr(GatewayBulkService, "_omada_site_of_change", _returns("s"))
    change = SimpleNamespace(
        controller_id=controller.id,
        organization_id=w.org_id,
        site_id=device.site_id,
        feature="bulk.device.adopt",
        operation="create",
        payload={"macs": [mac]},
        target_id=None,
    )

    await GatewayBulkService(w.db).build_applier(change)(change)
    await w.db.commit()

    assert await w.db.scalar(select(Device.adopted_at).where(Device.id == w.device_id))


async def _somebody(w: Any, does: str) -> None:
    its_own = Device.id == w.device_id
    if does == "adopts it":
        await ztp.note_adopted(w.db, its_own)
    elif does == "forgets it":
        await ztp.note_forgotten(w.db, its_own)
    else:
        await _set(w, deleted_at=datetime.now(UTC))
    await w.db.commit()


async def _set(w: Any, **values: Any) -> None:
    """Change the device's row, as another process does."""
    await w.db.execute(
        update(Device)
        .where(Device.id == w.device_id)
        .values(**values)
        .execution_options(synchronize_session=False)
    )
    await w.db.commit()


@pytest.mark.parametrize(
    ("does", "why"),
    [
        ("adopts it", "adopted already, by hand"),
        ("forgets it", "The device was forgotten"),
        ("deletes it", "deleted before it was adopted"),
    ],
)
async def test_what_somebody_does_while_the_job_waits_for_its_turn_counts(
    w: Any, monkeypatch: pytest.MonkeyPatch, does: str, why: str
) -> None:
    """E749: between the check of the device and the adoption the job waits for the turn of
    its controller. It sent the adoption all the same."""
    w.adapter = _Adapter({"status": "online"})

    async def _wait_for_the_turn(_self: Any, *, perform: Any, **_kwargs: Any) -> Any:
        await _somebody(w, does)
        return await perform()

    monkeypatch.setattr(ztp.AdoptionOrchestrator, "_device_write", _wait_for_the_turn)
    await adoption._execute_adoption(str(w.job_id))

    assert w.adapter.sent == []
    row = await _stored(w)
    assert (row.status, row.retry_count) == (AdoptionJobStatus.FAILED, 3)
    assert why in row.error_message
    if does == "adopts it":
        assert (row.device, row.lifecycle_state) == ("adopting", "managed")


async def test_a_job_that_fails_leaves_a_device_alone_that_was_adopted_meanwhile(w: Any) -> None:
    """E749: the controller refuses the second adoption, and a healthy device read
    "adoption failed"."""
    w.adapter = _Adapter({"status": "online"})

    async def _too_late(_mac: str) -> Any:
        await _somebody(w, "adopts it")
        return AdapterResult.fail("it is adopted already", error_code="REFUSED")

    w.adapter.adopt_device = _too_late
    await adoption._execute_adoption(str(w.job_id))

    row = await _stored(w)
    assert (row.device, row.lifecycle_state) == ("adopting", "managed")
    assert (row.status, row.retry_count) == (AdoptionJobStatus.FAILED, 3)
    assert row.error_message == "it is adopted already"


@pytest.mark.parametrize(
    "since",
    [
        pytest.param({"deleted_at": datetime(2026, 12, 1, tzinfo=UTC)}, id="deleted"),
        pytest.param(
            {"is_adopted": True, "status": "adopting", "device_metadata": {}}, id="adopted"
        ),
    ],
)
async def test_what_somebody_does_as_a_job_begins_counts(w: Any, since: dict[str, Any]) -> None:
    """E751: the job read its device anew once it held it, but not that it was deleted.
    Nor may it go by what the controller had said before an adoption from the page."""
    w.adapter = _Adapter({"status": "online"})
    await _set(w, device_metadata=_PENDING_RAW)
    read_before = await w.db.get(Device, w.device_id, populate_existing=True)
    await w.db.execute(
        update(Device)
        .where(Device.id == w.device_id)
        .values(**since)
        .execution_options(synchronize_session=False)
    )
    assert read_before.deleted_at is None and not read_before.is_adopted

    await ztp.AdoptionOrchestrator().execute(w.job_id, w.db)

    assert w.adapter.sent == []
    row = await _stored(w)
    assert (row.status, row.retry_count) == (AdoptionJobStatus.FAILED, 3)


@pytest.mark.parametrize("said", [{"status": "adoption_failed"}, {"device_metadata": _PENDING_RAW}])
async def test_a_retry_by_hand_adopts_a_device_whose_adoption_failed_since(
    w: Any, said: dict[str, Any]
) -> None:
    """E751: a user had adopted the device from its page, and its controller then said that
    this failed, or listed the device as waiting once more. A retry of the job by hand was
    ended as "adopted already"."""
    w.adapter = _Adapter({"status": "online"})
    await _somebody(w, "adopts it")
    await _set(w, is_adopted=True, status="adopting")
    await _retry_by_hand(w)
    assert w.adapter.sent == []  # it is adopted

    await _set(w, **said)
    await _retry_by_hand(w)

    assert w.adapter.sent == _SENT_ONCE
    row = await _stored(w)
    assert (row.status, row.device) == (AdoptionJobStatus.COMPLETED, "online")


async def test_a_device_that_answers_failed_is_adopted_again_at_the_next_pass(w: Any) -> None:
    """Review of the second round, point 3: "failed" is an answer. The job says why, and
    its next pass starts with the adoption."""
    w.adapter = _Adapter(_FAILED)
    await adoption._execute_adoption(str(w.job_id))
    row = await _stored(w)
    assert (row.status, row.device) == (AdoptionJobStatus.FAILED, "adoption_failed")
    assert "adoption failed" in row.error_message

    w.adapter.sent.clear()
    w.adapter.status = [_FAILED, {"status": "adopting"}, {"status": "online"}]
    await _next_pass(w)

    assert w.adapter.sent == _SENT_ONCE
    assert (await _stored(w)).status == AdoptionJobStatus.COMPLETED


_PENDING = {"status": "adopting", "waits_for_adoption": True}


@pytest.mark.parametrize("ended", ["waiting", "failed"])
async def test_a_device_that_was_taken_back_is_adopted_again_by_a_person_only(
    w: Any, monkeypatch: pytest.MonkeyPatch, ended: str
) -> None:
    """Review of the fifth round, point 1: the operator forgot the device, or reset it for
    another controller. The next pass, ten minutes later, adopted it again, with its
    firmware and its profile."""
    w.adapter = _Adapter({"status": "adopting"})
    if ended == "failed":  # after the adoption: the profile was refused

        async def _refused(*_args: Any) -> Any:
            return AdapterResult.fail("busy", error_code="BUSY")

        monkeypatch.setattr(w.adapter, "push_full_config", _refused)
    await adoption._execute_adoption(str(w.job_id))

    w.adapter.sent.clear()
    w.adapter.status = [_PENDING]
    for _ in range(2):
        await _next_pass(w)

    row = await _stored(w)
    assert (w.adapter.sent, w.queued) == ([], [])
    assert (row.status, row.device) == (AdoptionJobStatus.FAILED, "adoption_failed")
    assert "waiting for its adoption" in row.error_message and "retry" in row.error_message

    w.adapter.status = [_PENDING, {"status": "adopting"}, {"status": "online"}]
    w.adapter.push_full_config = _Adapter.push_full_config.__get__(w.adapter)
    await _retry_by_hand(w)

    assert w.adapter.sent == _SENT_ONCE
    assert (await _stored(w)).status == AdoptionJobStatus.COMPLETED


async def test_a_worker_that_stopped_at_the_adoption_is_no_persons_retry(w: Any) -> None:
    """Review of the fifth round, point 1: it leaves the job at the same step."""
    w.adapter = _Adapter(_PENDING)
    await w.db.execute(
        update(AdoptionJob)
        .where(AdoptionJob.id == w.job_id)
        .values(
            status=AdoptionJobStatus.ADOPTING,
            current_step="adopt",
            steps_completed=["validate", "adopt"],
        )
        .execution_options(synchronize_session=False)
    )
    await w.db.commit()

    await _next_pass(w)

    assert w.adapter.sent == []
    assert (await _stored(w)).status == AdoptionJobStatus.FAILED


@pytest.mark.parametrize(
    ("status", "retries"),
    [
        (AdoptionJobStatus.PENDING, 0),
        (AdoptionJobStatus.ADOPTING, 1),
        (AdoptionJobStatus.FAILED, 1),
    ],
)
@pytest.mark.parametrize("page", ["devices", "access_points", "bulk"])
async def test_forgetting_a_device_ends_its_open_adoption(
    w: Any, monkeypatch: pytest.MonkeyPatch, page: str, status: str, retries: int
) -> None:
    """Review of the fifth round, point 1: a job whose adoption had not been accepted yet
    sent it to the device that was just forgotten. And after a batch the device counted as
    adopted still, so that nobody could adopt it (review of the merged sync round, point 4)."""
    from app.api.v1.endpoints import access_points, devices
    from app.services.adapter_omada_bulk import GatewayBulkService

    w.adapter = _Adapter(_PENDING)
    device = await w.db.get(Device, w.device_id)
    device.status, device.is_adopted = "adoption_failed", True
    await w.db.execute(
        update(AdoptionJob)
        .where(AdoptionJob.id == w.job_id)
        .values(status=status, retry_count=retries)
        .execution_options(synchronize_session=False)
    )
    await w.db.commit()
    w.db.expire_all()

    async def _device(*_args: Any, **_kwargs: Any) -> Any:
        return await w.db.get(Device, w.device_id)

    _forgotten = _returns(AdapterResult.ok({}))
    user = SimpleNamespace(id=uuid4(), organization_id=w.org_id)
    if page == "bulk":
        controller = SimpleNamespace(id=(await _device()).controller_id, controller_type="omada")
        mac = (await _device()).mac_address.replace(":", "-")
        client = SimpleNamespace(bulk_forget_devices=_returns({mac: None}))  # None: taken
        monkeypatch.setattr(GatewayBulkService, "_get_controller", _returns(controller))
        monkeypatch.setattr(GatewayBulkService, "_get_client", _returns(client))
        monkeypatch.setattr(GatewayBulkService, "_omada_site_of_change", _returns("s"))
        change = SimpleNamespace(
            controller_id=controller.id,
            organization_id=w.org_id,
            site_id=(await _device()).site_id,
            feature="bulk.device.forget",
            operation="create",
            payload={"macs": [mac]},
            target_id=None,
        )
        await GatewayBulkService(w.db).build_applier(change)(change)
        await w.db.commit()
    else:
        module = devices if page == "devices" else access_points
        monkeypatch.setattr(module, "_load_device", _device, raising=False)
        monkeypatch.setattr(module, "_get_ap", _device, raising=False)
        monkeypatch.setattr(module, "_get_adapter_for_device", _returns(None))
        monkeypatch.setattr(module, "write_device_config", _forgotten)
        if page == "devices":
            await devices.forget_device(w.device_id, user, w.db, confirm=True)
        else:
            await access_points.forget_ap(str(w.device_id), True, w.db, user)

    row = await _stored(w)
    assert (row.status, "forgotten" in (row.error_message or "")) == ("failed", True)
    adopted = await w.db.scalar(select(Device.is_adopted).where(Device.id == w.device_id))
    assert (row.device, adopted) == ("unknown", False)
    await _next_pass(w)
    assert (w.queued, w.adapter.sent) == ([], [])


@pytest.mark.parametrize("answer", [{"status": "unknown"}, {"status": "offline"}, None], ids=str)
async def test_any_other_answer_is_only_asked_again(w: Any, answer: Any) -> None:
    """Review of the second round, point 3: the device may still be restarting."""
    w.adapter = _Adapter(answer)
    await adoption._execute_adoption(str(w.job_id))

    await _next_pass(w)

    assert w.adapter.sent == _SENT_ONCE


# --------------------------------------------------------------------------
# E586: a firmware request whose answer was lost
# --------------------------------------------------------------------------


def _device_says(version: str, status: str = "online", raw: int = 14) -> Any:
    return SimpleNamespace(firmware_version=version, status=status, raw_data={"status": raw})


@pytest.mark.parametrize(
    ("info", "sent", "word"),
    [
        (_device_says("1.0", raw=12), 1, "may still run"),
        (_device_says("1.0", status="offline"), 1, "may still run"),
        (TimeoutError("no answer"), 1, "may still run"),
        (_device_says("2.0"), 1, None),
        (_device_says("1.0"), 2, None),
    ],
    ids=["upgrading", "restarting", "does not answer", "has it", "never took it"],
)
async def test_a_firmware_request_is_not_repeated_before_the_device_was_asked(
    w: Any, monkeypatch: pytest.MonkeyPatch, info: Any, sent: int, word: str | None
) -> None:
    """E586: the answer to the upgrade was lost, so the step did not count as done, and the
    next pass flashed the device again while it was writing the first one."""

    async def _info(_mac: str) -> Any:
        if isinstance(info, Exception):
            raise info
        return info

    async def _upgrade(*_args: Any) -> Any:
        w.adapter.sent.append("firmware")
        if w.adapter.sent.count("firmware") == 1:
            raise AdapterOutcomeUnknownError("the answer was lost")
        return AdapterResult.ok({})

    monkeypatch.setattr(ztp.AdoptionOrchestrator, "_device_write", _DEVICE_WRITE)
    w.adapter = _Adapter({"status": "adopting"})
    w.adapter.upgrade_firmware = _upgrade
    w.adapter.get_device_info = _info
    await adoption._execute_adoption(str(w.job_id))
    assert (await _stored(w)).status == AdoptionJobStatus.ADOPTING

    w.adapter.status = [{"status": "online"}]
    await _next_pass(w)

    row = await _stored(w)
    assert row.status == AdoptionJobStatus.COMPLETED, row.error_message
    assert w.adapter.sent.count("firmware") == sent
    assert (word in row.error_message) if word else (row.error_message is None)


# --------------------------------------------------------------------------
# E811: an adoption whose answer was lost
# --------------------------------------------------------------------------


class _Killed(BaseException):
    """The worker is gone: nothing more of the job is stored."""


async def _adopts(w: Any, monkeypatch: pytest.MonkeyPatch, end: Any) -> None:
    """The first run of the job. The controller gets the adoption, and ``end`` is what the
    worker has of it."""
    monkeypatch.setattr(ztp.AdoptionOrchestrator, "_device_write", _DEVICE_WRITE)
    w.adapter = _Adapter({"status": "adopting"})
    takes = w.adapter.adopt_device

    async def _adopt(mac: str) -> Any:
        await takes(mac)
        w.adapter.adopt_device = takes
        if isinstance(end, BaseException):
            raise end
        return end

    w.adapter.adopt_device = _adopt
    with contextlib.suppress(_Killed):
        await adoption._execute_adoption(str(w.job_id))
    assert w.adapter.sent == ["adopt"]


def _lost() -> Any:
    return AdapterOutcomeUnknownError("the answer was lost")


async def _controller_says(w: Any, raw: int) -> None:
    """What the next discovery stores."""
    await _set(
        w,
        status="online" if raw == 14 else "adopting",
        device_metadata={"status": raw, "statusCategory": 1 if raw == 14 else 2},
    )


@pytest.mark.parametrize("raw", [14, 22], ids=["in use", "being adopted"])
@pytest.mark.parametrize("end", [_lost(), _Killed()], ids=["answer lost", "worker gone"])
async def test_a_job_goes_on_with_its_own_adoption(
    w: Any, monkeypatch: pytest.MonkeyPatch, end: Any, raw: int
) -> None:
    """E811: the controller had taken the adoption. The next pass found the device in use, or
    being adopted, and ended the job: no firmware, no profile, and "not adopted"."""
    await _adopts(w, monkeypatch, end)
    await _controller_says(w, raw)
    if raw == 22:
        w.adapter.status = [{"status": "adopting"}] * 2 + [{"status": "online"}]
    else:
        w.adapter.status = [{"status": "online"}]

    await _next_pass(w)

    row = await _stored(w)
    assert w.adapter.sent == _SENT_ONCE
    assert (row.status, row.device) == (AdoptionJobStatus.COMPLETED, "online"), row.error_message
    assert row.steps_completed == ztp.AdoptionOrchestrator.STEPS
    assert await w.db.scalar(select(Device.is_adopted).where(Device.id == w.device_id))


async def test_a_retry_by_hand_of_a_job_whose_answer_was_lost_goes_on(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E811: it was refused, as the device was in use."""
    await _adopts(w, monkeypatch, _lost())
    row = await _stored(w)
    assert row.status == AdoptionJobStatus.FAILED
    assert "The answer to the adoption was lost" in row.error_message
    await _controller_says(w, 14)
    w.adapter.status = [{"status": "online"}]

    await _retry_by_hand(w)

    assert w.adapter.sent == _SENT_ONCE
    assert (await _stored(w)).status == AdoptionJobStatus.COMPLETED


async def test_the_firmware_waits_until_the_controller_has_the_device(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E811: that the adoption was sent does not say that it was taken."""
    await _adopts(w, monkeypatch, _lost())

    await _next_pass(w)

    assert w.adapter.sent == ["adopt"]
    assert (await _stored(w)).status == AdoptionJobStatus.ADOPTING
    w.adapter.status = [{"status": "online"}]
    await _next_pass(w)
    assert w.adapter.sent == _SENT_ONCE
    assert (await _stored(w)).status == AdoptionJobStatus.COMPLETED


async def test_an_adoption_that_did_not_arrive_is_a_persons_to_repeat(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E811: the device waits. Either the adoption never came to its controller, or somebody
    took the device off it since; nobody can tell which."""
    await _adopts(w, monkeypatch, _lost())
    w.adapter.status = [_PENDING]

    await _next_pass(w)

    row = await _stored(w)
    assert w.adapter.sent == ["adopt"]
    assert (row.status, row.retry_count) == (AdoptionJobStatus.FAILED, 3)
    assert "unless you retry this job" in row.error_message
    w.adapter.sent.clear()
    w.adapter.status = [_PENDING, {"status": "online"}]
    await _retry_by_hand(w)
    assert w.adapter.sent == _SENT_ONCE


@pytest.mark.parametrize("since", ["refused", "forgets it", "adopts it", "moved"])
async def test_an_adoption_that_is_not_the_jobs_own_ends_it(
    w: Any, monkeypatch: pytest.MonkeyPatch, since: str
) -> None:
    """E811: the controller refused the job's, or somebody forgot the device or had it adopted
    after it, or it is on another controller now. In use since, it is left alone."""
    refused = AdapterResult.fail("wrong device login", error_code="REFUSED")
    await _adopts(w, monkeypatch, refused if since == "refused" else _lost())
    if since == "moved":
        first = await w.db.get(Controller, (await w.db.get(Device, w.device_id)).controller_id)
        other = Controller(
            name="d", site_id=first.site_id, controller_type="omada", host="192.0.2.2", port=443
        )
        w.db.add(other)
        await w.db.flush()
        await _set(w, controller_id=other.id)
    elif since != "refused":
        await _somebody(w, since)
        await _set(w, is_adopted=False)
    await _controller_says(w, 14)
    w.adapter.status = [{"status": "online"}]

    await _retry_by_hand(w)

    row = await _stored(w)
    assert w.adapter.sent == ["adopt"]
    assert row.status == AdoptionJobStatus.FAILED
    assert "in use on its controller" in row.error_message


async def test_a_lost_answer_is_the_jobs_own_for_a_day(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E834: the job was retried by hand months later. The device had been adopted anew on its
    controller, and got the job's firmware and profile."""
    await _adopts(w, monkeypatch, _lost())
    await w.db.execute(
        update(AdapterPendingChange)
        .where(AdapterPendingChange.organization_id == w.org_id)
        .values(created_at=datetime.now(UTC) - timedelta(days=60))
        .execution_options(synchronize_session=False)
    )
    await _controller_says(w, 14)
    w.adapter.status = [{"status": "online"}]

    await _retry_by_hand(w)

    assert w.adapter.sent == ["adopt"]
    row = await _stored(w)
    assert row.status == AdoptionJobStatus.FAILED
    assert "in use on its controller" in row.error_message


@pytest.mark.parametrize("ahead", [5, -5], ids=["FreeSDN ahead", "the database ahead"])
@pytest.mark.parametrize("adopted", ["before", "since"])
async def test_the_clocks_of_freesdn_and_its_database_may_differ(
    w: Any, monkeypatch: pytest.MonkeyPatch, adopted: str, ahead: int
) -> None:
    """Review of E843: the ledger's time is the database's, that of an adoption by hand is
    FreeSDN's. A few minutes apart, the one before this job's looked like a newer one
    and the job ended without its firmware, or a newer one looked older and a device that
    somebody had adopted anew was flashed."""

    class _Clock(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return datetime.now(tz) + timedelta(minutes=ahead)

    monkeypatch.setattr(ztp, "datetime", _Clock)
    if adopted == "before":
        await _set(w, adopted_at=_Clock.now(UTC) - timedelta(minutes=1))
    await _adopts(w, monkeypatch, _lost())
    if adopted == "since":
        await _somebody(w, "adopts it")
        await _set(w, is_adopted=False)
    await _controller_says(w, 14)
    w.adapter.status = [{"status": "online"}]

    await _retry_by_hand(w)

    row = await _stored(w)
    if adopted == "before":
        assert w.adapter.sent == _SENT_ONCE
        assert row.status == AdoptionJobStatus.COMPLETED, row.error_message
    else:
        assert w.adapter.sent == ["adopt"]
        assert row.status == AdoptionJobStatus.FAILED
        assert "in use on its controller" in row.error_message


async def _accepted_then_ended(w: Any, monkeypatch: pytest.MonkeyPatch, *, days: int) -> None:
    """The controller took the adoption; the worker stopped before the firmware, and that was
    ``days`` ago. The device came online on its own, and is in use."""
    monkeypatch.setattr(ztp.AdoptionOrchestrator, "_device_write", _DEVICE_WRITE)
    w.adapter = _Adapter({"status": "adopting"})
    firmware = ztp.AdoptionOrchestrator._step_firmware_check

    async def _stops(*_args: Any) -> Any:
        raise _Killed

    monkeypatch.setattr(ztp.AdoptionOrchestrator, "_step_firmware_check", _stops)
    with contextlib.suppress(_Killed):
        await adoption._execute_adoption(str(w.job_id))
    monkeypatch.setattr(ztp.AdoptionOrchestrator, "_step_firmware_check", firmware)
    assert w.adapter.sent == ["adopt"]
    assert "adopt" in (await _stored(w)).steps_completed
    then = datetime.now(UTC) - timedelta(days=days)
    await w.db.execute(
        update(AdapterPendingChange)
        .where(AdapterPendingChange.organization_id == w.org_id)
        .values(created_at=then)
        .execution_options(synchronize_session=False)
    )
    await _set_job(w, status="failed", created_at=then)
    await _controller_says(w, 14)
    w.adapter.status = [{"status": "online"}]


async def test_a_retry_months_later_sends_no_firmware_and_no_profile(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E843: the device was in use for two months. Somebody retried its old job, and it was
    flashed and got the job's configuration."""
    await _accepted_then_ended(w, monkeypatch, days=60)

    await _retry_by_hand(w)

    row = await _stored(w)
    assert w.adapter.sent == ["adopt"]
    assert (row.status, row.device) == (AdoptionJobStatus.COMPLETED, "online"), row.error_message
    assert "firmware_check, provision: the device was adopted more than a day" in row.error_message
    # Nobody can retry it any more, so it says what to do of both.
    assert "start its firmware upgrade and apply the profile yourself" in row.error_message


async def test_a_retry_on_the_same_day_sends_what_was_left(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E843, kept as it was."""
    await _accepted_then_ended(w, monkeypatch, days=0)

    await _retry_by_hand(w)

    assert w.adapter.sent == _SENT_ONCE
    assert (await _stored(w)).status == AdoptionJobStatus.COMPLETED


async def test_a_device_that_waits_again_months_later_gets_all_of_it(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E843: it was reset since, and the person who retries the job has it adopted anew."""
    await _accepted_then_ended(w, monkeypatch, days=60)
    await _controller_says(w, 20)
    w.adapter.status = [_PENDING, {"status": "online"}]

    await _retry_by_hand(w)

    assert w.adapter.sent == ["adopt", *_SENT_ONCE]
    assert (await _stored(w)).status == AdoptionJobStatus.COMPLETED


async def test_the_age_of_an_adoption_without_a_ledger_row_is_its_jobs(w: Any) -> None:
    """E843: a job of an older version has no row of what it sent."""
    w.adapter = _Adapter({"status": "online"})
    await _set_job(
        w,
        status="failed",
        steps_completed=["validate", "adopt"],
        created_at=datetime.now(UTC) - timedelta(days=60),
    )
    await _controller_says(w, 14)

    await _retry_by_hand(w)

    assert w.adapter.sent == []
    assert (await _stored(w)).status == AdoptionJobStatus.COMPLETED


class _UniFi(_Adapter):
    """``status`` is the controller's own row of the device; what is said of it is what the
    adapter for UniFi makes of that."""

    async def get_device_status(self, mac: str) -> Any:
        row = await super().get_device_status(mac)
        real = UniFiAdapter(host="192.0.2.1", username="u", password="p", site="default")

        async def _request(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
            return {"meta": {"rc": "ok"}, "data": [{"mac": mac, "model": "U7PRO", **row}]}

        real._api._request = _request  # type: ignore[method-assign]
        return await real.get_device_status(mac)


async def _lost_on_unifi(w: Any, monkeypatch: pytest.MonkeyPatch, row: dict[str, Any]) -> None:
    """The answer to the adoption was lost, and the controller has not adopted the device."""
    await w.db.execute(update(Controller).values(controller_type="unifi"))
    await _adopts(w, monkeypatch, _lost())
    await _set(w, status="offline", device_metadata={"adopted": False})
    w.adapter = _UniFi({"adopted": False, **row})


@pytest.mark.parametrize("row", [{"state": 2}, {"state": 0}, {}], ids=str)
async def test_a_person_has_a_unifi_adoption_sent_again_that_did_not_arrive(
    w: Any, monkeypatch: pytest.MonkeyPatch, row: dict[str, Any]
) -> None:
    """E833: UniFi's answer did not say that the device was not adopted, so also a retry by
    hand only asked for it. It cannot tell a device that waits from one that it is adopting
    now (E798): the passes never send the adoption again."""
    await _lost_on_unifi(w, monkeypatch, row)
    for _ in range(3):
        await _next_pass(w)
    assert w.adapter.sent == []
    ended = await _stored(w)
    assert (ended.status, ended.retry_count) == (AdoptionJobStatus.FAILED, 3)
    assert ended.error_message == "The device did not come online once adopted"

    w.adapter.status = [{"adopted": False, **row}, {"adopted": True, "state": 1}]
    await _retry_by_hand(w)

    assert w.adapter.sent == _SENT_ONCE
    assert (await _stored(w)).status == AdoptionJobStatus.COMPLETED


async def test_a_person_has_an_adoption_on_an_older_omada_controller_sent_again(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E833: its number for a device that waits, 2, was not told as that."""
    await _adopts(w, monkeypatch, _lost())
    await _set(w, status="provisioning", device_metadata={"status": 2})
    real = OmadaAdapter(host="192.0.2.1", username="u", password="p")
    pending = real._status_of(
        real._normalize_to_discovered({"mac": "x", "type": "ap", "status": 2})
    )
    w.adapter = _Adapter(pending)
    await _next_pass(w)
    assert w.adapter.sent == []
    assert (await _stored(w)).status == AdoptionJobStatus.ADOPTING
    for _ in range(2):
        await _next_pass(w)
    assert (await _stored(w)).status == AdoptionJobStatus.FAILED

    w.adapter.status = [pending, {"status": "online"}]
    await _retry_by_hand(w)

    assert w.adapter.sent == _SENT_ONCE
    assert (await _stored(w)).status == AdoptionJobStatus.COMPLETED


@pytest.mark.parametrize("state", [4, 5, 7])
async def test_a_unifi_adoption_that_runs_is_not_sent_again(
    w: Any, monkeypatch: pytest.MonkeyPatch, state: int
) -> None:
    """E833: nor on a retry by hand, while the device's state says that it is worked on."""
    await _lost_on_unifi(w, monkeypatch, {"state": state})

    await _retry_by_hand(w)

    assert w.adapter.sent == []
    assert (await _stored(w)).status == AdoptionJobStatus.ADOPTING
    w.adapter.status = [{"adopted": True, "state": 1}]
    await _next_pass(w)
    assert w.adapter.sent == ["firmware", "profile"]
    assert (await _stored(w)).status == AdoptionJobStatus.COMPLETED


# --------------------------------------------------------------------------
# E599: the device's own record of its adoption
# --------------------------------------------------------------------------


async def _history(w: Any) -> list[tuple[str, str, str]]:
    rows = await w.db.execute(
        select(
            DeviceLifecycleLog.from_state, DeviceLifecycleLog.to_state, DeviceLifecycleLog.trigger
        ).where(DeviceLifecycleLog.device_id == w.device_id)
    )
    return [tuple(map(str, row)) for row in rows.all()]


async def test_an_adoption_is_in_the_devices_lifecycle_log(w: Any) -> None:
    """E599: only a transition made by hand was written there."""
    w.adapter = _Adapter({"status": "online"})

    await adoption._execute_adoption(str(w.job_id))

    by = "user_action"
    assert sorted(await _history(w)) == [
        ("adopting", "provisioning", by),
        ("discovered", "adopting", by),
        ("provisioning", "managed", by),
    ]


async def test_a_failed_adoption_is_in_it_with_its_reason(w: Any) -> None:
    """E599."""
    w.adapter = _Adapter({"status": "online"})

    async def _refused(_mac: str) -> Any:
        return AdapterResult.fail("wrong device login", error_code="REFUSED")

    w.adapter.adopt_device = _refused
    await adoption._execute_adoption(str(w.job_id))

    assert ("adopting", "error", "user_action") in await _history(w)
    error, changed = (
        await w.db.execute(
            select(Device.lifecycle_error, Device.lifecycle_changed_at).where(
                Device.id == w.device_id
            )
        )
    ).one()
    assert "wrong device login" in error
    assert changed is not None


async def test_a_run_that_ended_before_it_began_leaves_the_device_as_failed(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E599: the job read "failed" and its device "online", without a word on why."""

    async def _gone(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("the database is gone")

    monkeypatch.setattr(ztp.AdoptionOrchestrator, "execute", _gone)
    with pytest.raises(RuntimeError):
        await adoption._execute_adoption(str(w.job_id))

    row = await _stored(w)
    assert row.status == AdoptionJobStatus.FAILED
    assert (row.device, row.lifecycle_state) == ("adoption_failed", "error")
    assert await _history(w) == [("discovered", "error", "user_action")]
    assert await w.db.scalar(select(Device.lifecycle_error).where(Device.id == w.device_id))


@pytest.mark.parametrize("gone", ["site deleted", "site inactive", "device deleted"])
@pytest.mark.parametrize("waits", [False, True], ids=["failed before", "still adopting"])
async def test_a_device_whose_site_is_gone_is_not_adopted_any_more(
    w: Any, gone: str, waits: bool
) -> None:
    """Lead of the setup round: the passes over failed and waiting adoptions looked at the
    controller only, so a device was still adopted into a site that was gone. The job ends
    with the reason, and no later pass takes it up."""
    w.adapter = _Adapter({"status": "adopting"})
    if waits:
        await adoption._execute_adoption(str(w.job_id))
        assert (await _stored(w)).status == AdoptionJobStatus.ADOPTING
    else:
        await w.db.execute(
            update(AdoptionJob)
            .where(AdoptionJob.id == w.job_id)
            .values(status=AdoptionJobStatus.FAILED, error_message="Controller is unreachable")
            .execution_options(synchronize_session=False)
        )
    now = datetime.now(UTC)
    model, change = {
        "site deleted": (Site, {"deleted_at": now}),
        "site inactive": (Site, {"is_active": False}),
        "device deleted": (Device, {"deleted_at": now}),
    }[gone]
    ident = Site.organization_id == w.org_id if model is Site else Device.id == w.device_id
    await w.db.execute(
        update(model).where(ident).values(change).execution_options(synchronize_session=False)
    )
    await w.db.commit()
    w.adapter.sent.clear()
    w.adapter.asked = 0
    w.adapter.status = [{"status": "online"}]

    await _next_pass(w)

    row = await _stored(w)
    assert (row.status, row.device) == (AdoptionJobStatus.FAILED, "adoption_failed")
    assert gone.split()[0] in row.error_message and gone.split()[1] in row.error_message
    assert (w.adapter.sent, w.adapter.asked) == ([], 0)
    await _next_pass(w)
    assert w.queued == []

    if gone == "site inactive":  # activated again, a retry by hand adopts it
        await w.db.execute(update(Site).where(ident).values(is_active=True))
        await w.db.commit()
        await _retry_by_hand(w)
        assert (await _stored(w)).status == AdoptionJobStatus.COMPLETED
