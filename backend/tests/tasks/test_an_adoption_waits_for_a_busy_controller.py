# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1196: an adoption that finds its controller busy waits, and does not fail.

FreeSDN's own discovery started the adoption jobs, and went on to read the controller for
minutes. Each job waited a few seconds for its turn, and the device read "adoption failed".

E1197: a failed job cannot be retried while another one adopts the device.

The turns, the transactions and the rows are real; the controller is a stand-in.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import func, select, text, update

from app.adapters.exceptions import AdapterOutcomeUnknownError
from app.api.v1.endpoints import ztp as routes
from app.core import device_slot
from app.core.dependencies import CurrentUser
from app.db.session import CelerySessionLocal
from app.models.core import Controller, User
from app.models.devices import Device
from app.models.ztp import AdoptionJob, ProvisioningProfile
from app.services import ztp
from app.services.adapter_staging import controller_slot_key_for
from app.tasks import adoption, discovery
from tests.services.test_ztp_waits_for_the_device import _Adapter
from tests.tasks.test_adoptions_lock_after_the_turn import (  # noqa: F401 - fixtures
    LIMIT,
    _limited,
    _waits_or_ends,
    inventory,
    waiting,
)

#: What the controller says of a device right after it took the adoption: as before it.
_NOT_YET = {"status": "degraded", "waits_for_adoption": True}


@contextlib.asynccontextmanager
async def _busy(f: Any) -> AsyncIterator[None]:
    """The discovery has the controller's turn."""
    lease = await _takes_the_turn(f)
    try:
        yield
    finally:
        await device_slot.device_slots.arelease(lease)


async def _takes_the_turn(f: Any) -> Any:
    # In a task of its own: a job's would take the turn for its own else.
    lease = await asyncio.create_task(
        device_slot.device_slots.acquire(f.turn, "controller discovery", ttl=600, wait=LIMIT)
    )
    assert lease is not None
    return lease


async def _add_job(f: Any, **values: Any) -> UUID:
    job = AdoptionJob(
        device_id=f.device,
        organization_id=f.org,
        **{"started_at": datetime.now(UTC), "triggered_by": "auto_rule", **values},
    )
    async with CelerySessionLocal() as db:
        db.add(job)
        await db.commit()
        return job.id


async def _set(job_id: UUID, **values: Any) -> None:
    async with CelerySessionLocal() as db:
        await db.execute(
            update(AdoptionJob)
            .where(AdoptionJob.id == job_id)
            .values(**values)
            .execution_options(synchronize_session=False)
        )
        await db.commit()


async def _stored(job_id: UUID) -> Any:
    async with CelerySessionLocal() as db:
        found = await db.execute(
            select(
                AdoptionJob.status,
                AdoptionJob.steps_completed,
                AdoptionJob.retry_count,
                AdoptionJob.error_message,
                Device.status.label("device"),
            )
            .join(Device, Device.id == AdoptionJob.device_id)
            .where(AdoptionJob.id == job_id)
        )
        return found.one()


async def _next_pass(f: Any, job_id: UUID) -> None:
    """The pass ten minutes later, and the runs that it starts."""
    await _set(job_id, updated_at=datetime.now(UTC) - timedelta(minutes=10))
    f.started.clear()
    await adoption._retry_failed_adoptions()
    for started in [job for job in f.started if job == str(job_id)]:
        await adoption._execute_adoption(started)


@pytest.fixture
async def f(waiting: Any, monkeypatch: pytest.MonkeyPatch) -> Any:  # noqa: F811
    """A device that waits for its adoption, with a firmware and a configuration for it."""
    f = waiting
    f.adapter = _Adapter(_NOT_YET, {"status": "online"})
    f.told = []
    f.started = []
    #: What happens right after a step was done.
    f.after = {}

    async def _tell(_self: Any, event: str, _device: Any, _job: Any, data: Any = None) -> None:
        f.told.append(event)
        if event == "adoption.step_completed" and data["step"] in f.after:
            await f.after.pop(data["step"])()

    monkeypatch.setattr(ztp.AdoptionOrchestrator, "_publish_event", _tell)
    monkeypatch.setattr(ztp, "VERIFY_EVERY_SECONDS", 0.01)
    monkeypatch.setattr(device_slot, "_write_wait", lambda: 0.2)
    monkeypatch.setattr(adoption.execute_adoption, "delay", f.started.append)
    async with CelerySessionLocal() as db:
        profile = ProvisioningProfile(
            organization_id=f.org,
            name="edge",
            device_type="access_point",
            config_payload={"vlan": 20},
            auto_firmware_update=True,
            target_firmware_version="2.0",
        )
        db.add(profile)
        await db.execute(update(Device).where(Device.id == f.device).values(firmware_version="1.0"))
        await db.commit()
        f.profile = profile.id
    f.user = CurrentUser(
        user=User(id=uuid4(), organization_id=f.org, role="org_admin", email="a@example.test"),
        permissions=["*"],
        scoped=False,
    )
    return f


@pytest.mark.parametrize("deep_sync", ["ends", "fails"])
@pytest.mark.parametrize("since", ["before the run", "put back during the run"])
async def test_a_discovery_starts_the_jobs_once_it_gave_the_turn_back(
    inventory: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    since: str,
    deep_sync: str,
) -> None:
    """E1196: they were started before the longer half of the discovery, and found the
    controller busy with it."""
    f = inventory
    async with CelerySessionLocal() as db:
        db.add(
            Device(
                id=f.device,
                controller_id=f.controller,
                site_id=f.site,
                name="ap",
                mac_address=f.mac,
                device_type="access_point",
            )
        )
        await db.commit()
        turn = await controller_slot_key_for(db, f.controller)
    assert turn is not None
    job_id = await _add_job(f, status="pending" if since == "before the run" else "adopting")
    held: list[Any] = []

    async def _longer_half(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        assert device_slot.device_slots.holders(turn)
        await _set(job_id, status="pending")
        if deep_sync == "fails":
            raise RuntimeError("no answer")
        return {}

    def _start(job: str) -> None:
        held.append((job, device_slot.device_slots.holders(turn)))

    monkeypatch.setattr(discovery, "deep_sync_controller", _longer_half)
    monkeypatch.setattr(adoption.execute_adoption, "delay", _start)

    result = await discovery._discover_devices_for_controller(str(f.controller))

    assert result["success"] is True
    assert held == [(str(job_id), [])]
    # E1453: a sync that read the devices only was taken for a whole one.
    async with CelerySessionLocal() as db:
        said = await db.scalar(select(Controller.last_error).where(Controller.id == f.controller))
    assert (said, result["deep_sync"]) == (
        (None, {}) if deep_sync == "ends" else (discovery.DETAILS_NOT_READ, {"error": said})
    )


_STEPS = {"adopt": "adopt", "firmware_check": "firmware", "provision": "profile"}


@pytest.mark.parametrize("step", list(_STEPS))
async def test_a_job_goes_on_where_its_controller_was_busy(f: Any, step: str) -> None:
    """E1196: the adoption or the configuration failed on that, and the device read "adoption
    failed". The firmware was left out, and the job was done without it."""
    job_id = await _add_job(f, profile_id=f.profile)
    before = list(_STEPS)[: list(_STEPS).index(step)]
    leases: list[Any] = []

    async def _a_discovery_begins() -> None:
        leases.append(await _takes_the_turn(f))

    if before:
        f.after[before[-1]] = _a_discovery_begins
    else:
        await _a_discovery_begins()
    try:
        await adoption._execute_adoption(str(job_id))
    finally:
        for lease in leases:
            await device_slot.device_slots.arelease(lease)

    row = await _stored(job_id)
    assert (row.status, row.retry_count, row.device) == ("pending", 0, "adopting"), row
    assert row.steps_completed == ["validate", *before]
    assert f"step {step}. Device busy: controller discovery" in row.error_message
    assert f.adapter.sent == [_STEPS[done] for done in before]
    assert "adoption.failed" not in f.told

    await adoption._execute_adoption(str(job_id))  # the discovery ended, and starts it

    row = await _stored(job_id)
    assert (row.status, row.retry_count, row.error_message) == ("completed", 0, None)
    assert row.device == "online"
    assert f.adapter.sent == list(_STEPS.values())
    assert f.told.count("adoption.started") == 1
    assert "adoption.failed" not in f.told


async def test_a_controller_that_stays_busy_ends_the_job_and_says_so(f: Any) -> None:
    """E1196: the job was asked for two hours ago, and no worker was there. The hour counts
    from its first try."""
    job_id = await _add_job(f, started_at=datetime.now(UTC) - timedelta(hours=2))
    async with _busy(f):
        await adoption._execute_adoption(str(job_id))
        assert (await _stored(job_id)).status == "pending"
        await _set(job_id, started_at=datetime.now(UTC) - timedelta(minutes=55))
        await _next_pass(f, job_id)
        assert (await _stored(job_id)).status == "pending"
        assert "adoption.failed" not in f.told

        await _set(job_id, started_at=datetime.now(UTC) - timedelta(minutes=61))
        await _next_pass(f, job_id)

        row = await _stored(job_id)
        assert (row.status, row.device) == ("failed", "adoption_failed")
        assert "busy for an hour, so the step adopt was not sent" in row.error_message
        assert "controller discovery" in row.error_message
        await _next_pass(f, job_id)  # it is over, until somebody retries it
    # Each once, of three tries: "validate" was done in the first.
    assert f.told == ["adoption.started", "adoption.step_completed", "adoption.failed"]
    assert f.adapter.sent == []


async def _waited_an_hour(job_id: UUID) -> None:
    await _set(job_id, started_at=datetime.now(UTC) - timedelta(minutes=61))


@pytest.mark.parametrize("step", ["firmware_check", "provision"])
async def test_each_step_has_an_hour_of_its_own(f: Any, step: str) -> None:
    """E1196: the job had waited for the adoption. Its controller took that, was busy at the
    next step, and the device read "adoption failed" at once."""
    job_id = await _add_job(f, profile_id=f.profile)
    async with _busy(f):
        await adoption._execute_adoption(str(job_id))
    await _waited_an_hour(job_id)
    before = list(_STEPS)[: list(_STEPS).index(step)]
    leases: list[Any] = []

    async def _a_discovery_begins() -> None:
        leases.append(await _takes_the_turn(f))

    f.after[before[-1]] = _a_discovery_begins
    try:
        await adoption._execute_adoption(str(job_id))
    finally:
        for lease in leases:
            await device_slot.device_slots.arelease(lease)

    row = await _stored(job_id)
    assert (row.status, row.device) == ("pending", "adopting"), row
    assert row.steps_completed == ["validate", *before]
    assert f"step {step}. " in row.error_message
    assert "adoption.failed" not in f.told


@pytest.mark.parametrize("then", ["free", "busy"])
async def test_a_firmware_that_waited_an_hour_is_left_out(f: Any, then: str) -> None:
    """E1196: the adoption failed on it. It goes on without the firmware, and says so. A
    controller that is still busy at the step after it ends the job: it had its hour."""
    job_id = await _add_job(f, profile_id=f.profile)
    leases: list[Any] = []

    async def _a_discovery_begins() -> None:
        leases.append(await _takes_the_turn(f))

    writes = ztp.AdoptionOrchestrator._device_write

    async def _device_write(self: Any, **kwargs: Any) -> Any:
        if kwargs["feature"] == "provision" and then == "free":
            await device_slot.device_slots.arelease(leases.pop())
        return await writes(self, **kwargs)

    f.after["adopt"] = _a_discovery_begins
    with pytest.MonkeyPatch.context() as patched:
        patched.setattr(ztp.AdoptionOrchestrator, "_device_write", _device_write)
        try:
            await adoption._execute_adoption(str(job_id))
            assert (await _stored(job_id)).status == "pending"
            await _waited_an_hour(job_id)
            await adoption._execute_adoption(str(job_id))
        finally:
            for lease in leases:
                await device_slot.device_slots.arelease(lease)

    row = await _stored(job_id)
    if then == "free":
        assert (row.status, row.device) == ("completed", "online"), row
        assert "upgrade to 2.0 was not started, as the controller was busy" in row.error_message
        assert f.adapter.sent == ["adopt", "profile"]
    else:
        assert (row.status, row.device) == ("failed", "adoption_failed"), row
        assert "busy for an hour, so the step provision was not sent" in row.error_message
        assert f.adapter.sent == ["adopt"]


async def test_a_job_that_waits_asks_before_it_sends_a_firmware_again(f: Any) -> None:
    """E586, with a run that counts no retry: the answer to the firmware was lost, and the
    controller was busy at the step after it."""
    job_id = await _add_job(f, profile_id=f.profile)
    leases: list[Any] = []

    async def _lost(*_args: Any) -> Any:
        f.adapter.sent.append("firmware")
        raise AdapterOutcomeUnknownError("the answer was lost")

    async def _still_at_it(_mac: str) -> Any:
        return SimpleNamespace(firmware_version="1.0", status="online", raw_data={"status": 12})

    f.adapter.upgrade_firmware = _lost
    f.adapter.get_device_info = _still_at_it
    writes = ztp.AdoptionOrchestrator._device_write

    async def _device_write(self: Any, **kwargs: Any) -> Any:
        if kwargs["feature"] == "provision" and not leases:
            leases.append(await _takes_the_turn(f))
        return await writes(self, **kwargs)

    with pytest.MonkeyPatch.context() as patched:
        patched.setattr(ztp.AdoptionOrchestrator, "_device_write", _device_write)
        try:
            await adoption._execute_adoption(str(job_id))
        finally:
            for lease in leases:
                await device_slot.device_slots.arelease(lease)
        assert (await _stored(job_id)).status == "pending"
        await adoption._execute_adoption(str(job_id))

    row = await _stored(job_id)
    assert (row.status, row.retry_count) == ("completed", 0)
    assert "may still run" in row.error_message
    assert f.adapter.sent == ["adopt", "firmware", "profile"]


async def test_a_job_that_gave_up_on_the_turn_does_not_adopt_what_was_forgotten(
    f: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1196: somebody has their controller forget the device, which takes longer than the job
    waits. The job is run again, and the device is one that was forgotten before that run."""
    job_id = await _add_job(f)
    forgets = asyncio.Event()
    take = device_slot.acquire_write_turn

    async def _turn(*args: Any, **kwargs: Any) -> Any:
        f.asked_for_the_turn.set()
        await forgets.wait()
        return await take(*args, **kwargs)

    monkeypatch.setattr(device_slot, "acquire_write_turn", _turn)
    async with _busy(f), CelerySessionLocal() as page:
        run = asyncio.create_task(adoption._execute_adoption(str(job_id)))
        try:
            await asyncio.wait_for(f.asked_for_the_turn.wait(), LIMIT)
            pid = await _limited(page)
            await ztp.note_forgotten(page, Device.id == f.device)
            forgets.set()
            first = await _waits_or_ends(run, pid)
        finally:
            forgets.set()
            await page.commit()
            await asyncio.wait_for(run, LIMIT)

    row = await _stored(job_id)
    assert (first, row.status, row.error_message) == ("waits", "failed", ztp.FORGOTTEN)
    await _next_pass(f, job_id)
    assert f.adapter.sent == []


async def _retries(f: Any, job_id: UUID) -> int:
    """The status that a retry of the job is answered with."""
    async with CelerySessionLocal() as db:
        try:
            await routes.retry_job(job_id, session=db, user=f.user)
        except HTTPException as refused:
            return refused.status_code
    return 200


@pytest.mark.parametrize("other", ["pending", "adopting"])
async def test_a_failed_job_is_not_retried_beside_another_one(f: Any, other: str) -> None:
    """E1197: it sent a second adoption during the first."""
    failed = await _add_job(f, status="failed", retry_count=3)
    running = await _add_job(f, status=other)

    assert await _retries(f, failed) == 409
    assert ((await _stored(failed)).status, f.started) == ("failed", [])

    await _set(running, status="failed")
    assert await _retries(f, failed) == 200
    assert f.started == [str(failed)]


@pytest.mark.parametrize("runs", [1, 3])
async def test_a_retried_job_runs_alone(f: Any, runs: int) -> None:
    """E1197: another one that had failed was not over. The next pass ran it as well."""
    retried = await _add_job(f, status="failed", retry_count=runs)
    other = await _add_job(f, status="failed", retry_count=1)

    assert await _retries(f, retried) == 200
    await adoption._retry_failed_adoptions()

    ours = (str(retried), str(other))
    assert [job for job in f.started if job in ours] == [str(retried)]
    row = await _stored(retried)
    assert (row.status, row.retry_count, row.error_message) == ("pending", 1, None)
    row = await _stored(other)
    assert (row.status, row.retry_count) == ("failed", 3)
    assert row.error_message == "A user retried another adoption of the device"


async def test_a_retry_waits_for_an_adoption_that_is_being_started(
    f: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1197: the new job is not stored yet when the retry looks for one."""
    failed = await _add_job(f, status="failed", retry_count=3)
    end_open_jobs = routes.end_open_jobs
    first: list[str] = []
    retries: list[asyncio.Task[int]] = []

    async def _meanwhile(session: Any, *args: Any) -> None:
        pid = await session.scalar(text("SELECT pg_backend_pid()"))
        retries.append(asyncio.create_task(_retries(f, failed)))
        first.append(await _waits_or_ends(retries[0], int(pid or 0)))
        await end_open_jobs(session, *args)

    monkeypatch.setattr(routes, "end_open_jobs", _meanwhile)
    async with CelerySessionLocal() as db:
        await routes.manual_adopt(f.device, None, session=db, user=f.user)

    answer = await asyncio.wait_for(retries[0], LIMIT)
    assert (first, answer, len(f.started)) == (["waits"], 409, 1)


async def test_two_retries_at_once_start_one_job(f: Any) -> None:
    """E1197: of two older jobs of one device."""
    jobs = [await _add_job(f, status="failed", retry_count=3) for _ in range(2)]

    answers = await asyncio.wait_for(asyncio.gather(*(_retries(f, job) for job in jobs)), LIMIT)

    assert sorted(answers) == [200, 409]
    async with CelerySessionLocal() as db:
        is_open = AdoptionJob.status == "pending"
        count = select(func.count()).where(AdoptionJob.device_id == f.device, is_open)
        assert await db.scalar(count) == 1
