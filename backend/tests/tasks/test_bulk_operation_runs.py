# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A bulk operation stops when it is cancelled, and its stages do not hold a worker.

E221: cancelling a running job changed nothing. The worker never read the status again,
rebooted or flashed every device left, and then wrote "completed" over "cancelled".

E223: the pause between two stages was a sleep inside the task. The time limit killed the
task in the first pause, so the later stages never ran and the job stayed "running".

These tests run the job as the worker does, message by message, against the database; only
the device call and the broker are stand-ins.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select, update
from sqlalchemy.orm.attributes import set_committed_value

from app.core.celery_app import BROKER_VISIBILITY_TIMEOUT_SECONDS
from app.models.core import Organization, Site
from app.models.devices import Device
from app.models.enterprise import BulkOperation, BulkOperationStatus, LifecycleState
from app.services.enterprise import BulkOperationService
from app.tasks import bulk_operations as bulk
from app.tasks import maintenance


class _Clock(datetime):
    """The worker's clock, moved by the test."""

    moved = timedelta()

    @classmethod
    def now(cls, tz: Any = None) -> datetime:
        return datetime.now(tz) + cls.moved


@pytest.fixture
def world(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    """The broker (``sent``), the devices contacted (``touched``) and a hook that runs
    while a device is contacted (``during``)."""
    w = SimpleNamespace(db=db_session, sent=[], touched=[], during=None, outcome="success")

    class _Session:
        async def __aenter__(self) -> Any:
            return db_session

        async def __aexit__(self, *_exc: object) -> bool:
            return False

    async def _device(db: Any, svc: Any, job: Any, device_id: UUID, **_kwargs: Any) -> None:
        w.touched.append(device_id)
        if w.during is not None:
            await w.during()
        await svc.record_device_result(job, device_id, w.outcome)

    real_sleep = asyncio.sleep

    async def _sleep(seconds: float, *args: Any) -> Any:
        assert seconds < 60, "the worker sleeps through the pause"
        return await real_sleep(seconds, *args)

    _Clock.moved = timedelta()
    monkeypatch.setattr(bulk, "datetime", _Clock, raising=False)
    monkeypatch.setattr(asyncio, "sleep", _sleep)
    monkeypatch.setattr(bulk, "AsyncSessionLocal", _Session)
    monkeypatch.setattr(maintenance, "AsyncSessionLocal", _Session)
    monkeypatch.setattr(bulk, "_execute_on_device", _device)
    monkeypatch.setattr(
        bulk.execute_bulk_operation, "apply_async", lambda **message: w.sent.append(message)
    )
    return w


async def _job(w: Any, devices: int, stages: list[dict[str, int]] | None = None) -> Any:
    """A pending job: its ``id`` (a rollback expires the row) and its ``row``."""
    org = Organization(name="Bulk", slug="bulk-" + uuid4().hex)
    w.db.add(org)
    await w.db.flush()
    site = Site(name="Bulk", slug="bulk-" + uuid4().hex, organization_id=org.id)
    w.db.add(site)
    await w.db.flush()
    rows = [
        Device(
            name=f"sw{n}",
            device_type="switch",
            site_id=site.id,
            lifecycle_state=LifecycleState.MANAGED,
        )
        for n in range(devices)
    ]
    w.db.add_all(rows)
    await w.db.flush()
    w.site = site
    job = await BulkOperationService(w.db).create_job(
        organization_id=org.id,
        operation="reboot",
        target={"scope": "site", "scope_id": str(site.id)},
        device_ids=[r.id for r in rows],
        rollout_strategy={"strategy": "staged", "stages": stages} if stages else None,
    )
    return SimpleNamespace(id=job.id, row=job)


async def _stored(w: Any, job: Any) -> Any:
    """The job's row as the database holds it."""
    return (
        await w.db.execute(
            select(
                BulkOperation.status,
                BulkOperation.current_stage,
                BulkOperation.device_results,
                BulkOperation.devices_skipped,
                BulkOperation.error_message,
                BulkOperation.completed_at,
            ).where(BulkOperation.id == job.id)
        )
    ).one()


async def _cancel_elsewhere(w: Any, job: Any) -> None:
    """The cancel as the API process makes it: the worker's objects do not see it."""
    await w.db.execute(
        update(BulkOperation)
        .where(BulkOperation.id == job.id)
        .values(status=BulkOperationStatus.CANCELLED)
        .execution_options(synchronize_session=False)
    )
    await w.db.commit()


async def _deliver(message: dict[str, Any]) -> None:
    await bulk._execute_bulk_operation(*message["args"], **message["kwargs"])


async def test_a_cancelled_job_contacts_no_further_device(world: Any) -> None:
    """E221: the devices after the cancel were rebooted all the same."""
    job = await _job(world, 3)
    world.during = lambda: _cancel_elsewhere(world, job)

    await bulk._execute_bulk_operation(str(job.id))

    row = await _stored(world, job)
    assert len(world.touched) == 1
    assert len(row.device_results) == 1
    assert row.status == BulkOperationStatus.CANCELLED


async def test_a_cancel_during_the_last_device_is_not_overwritten(world: Any) -> None:
    """E221: the finished run wrote "completed" over the cancel."""
    job = await _job(world, 1)
    world.during = lambda: _cancel_elsewhere(world, job)

    await bulk._execute_bulk_operation(str(job.id))

    assert (await _stored(world, job)).status == BulkOperationStatus.CANCELLED


async def test_a_job_that_ended_cannot_be_cancelled(world: Any) -> None:
    """E221: a cancel that arrives as the job ends does not hide its outcome, also when
    the caller read the job before it ended."""
    job = await _job(world, 1)
    await bulk._execute_bulk_operation(str(job.id))
    # As an API process that read the row earlier has it.
    set_committed_value(job.row, "status", BulkOperationStatus.RUNNING)

    with pytest.raises(ValueError, match="completed"):
        await BulkOperationService(world.db).cancel_job(job.row)

    assert (await _stored(world, job)).status == BulkOperationStatus.COMPLETED


async def test_the_pause_between_stages_is_a_countdown(world: Any) -> None:
    """E223: a 30 minute pause ended the job at the task's time limit. Now each stage is
    a task run, and the pause goes in steps shorter than the broker's redelivery."""
    job = await _job(world, 4, [{"percent": 50, "wait_minutes": 30}, {"percent": 100}])

    await bulk._execute_bulk_operation(str(job.id))

    assert len(world.touched) == 2
    assert (await _stored(world, job)).status == BulkOperationStatus.RUNNING
    [message] = world.sent
    assert message["queue"] == "sync"
    assert message["countdown"] == 900

    _Clock.moved = timedelta(minutes=15, seconds=5)
    await _deliver(world.sent.pop())
    assert len(world.touched) == 2, "the second stage began before its pause was over"
    [message] = world.sent
    assert 800 < message["countdown"] <= 900

    _Clock.moved = timedelta(minutes=30, seconds=10)
    await _deliver(world.sent.pop())
    row = await _stored(world, job)
    assert len(world.touched) == len(set(world.touched)) == 4
    assert (row.status, row.current_stage) == (BulkOperationStatus.COMPLETED, 1)
    assert world.sent == []


async def test_a_message_delivered_twice_does_nothing_the_second_time(world: Any) -> None:
    """E223: the broker may deliver a message again; a stage runs once."""
    job = await _job(world, 3, [{"percent": 34}, {"percent": 34}, {"percent": 100}])

    await bulk._execute_bulk_operation(str(job.id))
    await bulk._execute_bulk_operation(str(job.id))
    assert len(world.touched) == 1
    [second] = world.sent
    world.sent.clear()

    await _deliver(second)
    await _deliver(second)
    assert len(world.touched) == 2
    assert len(world.sent) == 1

    await _deliver(world.sent[0])
    await _deliver(second)
    assert len(world.touched) == len(set(world.touched)) == 3
    assert (await _stored(world, job)).status == BulkOperationStatus.COMPLETED


async def test_a_cancel_during_the_pause_ends_the_chain(world: Any) -> None:
    """E221 and E223: a cancelled job sends no further message."""
    job = await _job(world, 2, [{"percent": 50, "wait_minutes": 60}, {"percent": 100}])
    await bulk._execute_bulk_operation(str(job.id))
    message = world.sent.pop()
    await _cancel_elsewhere(world, job)

    await _deliver(message)
    _Clock.moved = timedelta(minutes=61)
    await _deliver(message)

    assert world.sent == []
    assert len(world.touched) == 1
    assert (await _stored(world, job)).status == BulkOperationStatus.CANCELLED


async def test_every_stage_checks_the_user_again(
    world: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E223: an account removed during the pause does not run the next stage."""
    job = await _job(world, 2, [{"percent": 50, "wait_minutes": 1}, {"percent": 100}])
    users = [SimpleNamespace(id=uuid4()), None]

    async def _load(_db: Any, _user_id: UUID) -> Any:
        return users.pop(0)

    monkeypatch.setattr(bulk, "_load_user_for_authz", _load)
    await bulk._execute_bulk_operation(
        str(job.id), triggered_by_user_id=str(uuid4()), required_permission="devices:write"
    )
    assert len(world.touched) == 1

    _Clock.moved = timedelta(minutes=2)
    await _deliver(world.sent.pop())

    assert len(world.touched) == 1
    assert (await _stored(world, job)).status == BulkOperationStatus.FAILED


async def test_a_long_stage_goes_on_in_a_new_run(
    world: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E223: a stage longer than a task may take was killed by the time limit. The run
    hands the rest to a new one before that."""
    job = await _job(world, 3)
    spent = {"seconds": 0.0}
    monkeypatch.setattr(
        bulk, "time", SimpleNamespace(monotonic=lambda: spent["seconds"]), raising=True
    )

    async def _slow() -> None:
        spent["seconds"] += 130

    world.during = _slow
    await bulk._execute_bulk_operation(str(job.id))
    assert len(world.touched) == 2
    [message] = world.sent
    assert message["countdown"] == 0

    world.sent.clear()
    await _deliver(message)
    assert len(world.touched) == len(set(world.touched)) == 3
    assert world.sent == []
    assert (await _stored(world, job)).status == BulkOperationStatus.COMPLETED


async def test_a_device_deleted_during_the_pause_is_skipped(world: Any) -> None:
    """E223: the devices are the ones the job started with, less those that are gone."""
    job = await _job(world, 2, [{"percent": 50, "wait_minutes": 1}, {"percent": 100}])
    await bulk._execute_bulk_operation(str(job.id))
    await world.db.execute(
        update(Device)
        .where(Device.site_id == world.site.id, Device.id.not_in(world.touched))
        .values(deleted_at=datetime.now(UTC))
    )

    _Clock.moved = timedelta(minutes=2)
    await _deliver(world.sent.pop())

    row = await _stored(world, job)
    assert len(world.touched) == 1
    assert row.devices_skipped == 1
    assert row.status == BulkOperationStatus.COMPLETED


async def test_a_failed_stage_does_not_wait_for_the_next(world: Any) -> None:
    """E223: the failure limit is checked when the stage ends, not after the pause."""
    job = await _job(world, 4, [{"percent": 50, "wait_minutes": 60}, {"percent": 100}])
    world.outcome = "failed"

    await bulk._execute_bulk_operation(str(job.id))

    row = await _stored(world, job)
    assert world.sent == []
    assert row.status == BulkOperationStatus.FAILED
    assert "Failure threshold exceeded at stage 1" in row.error_message


async def test_a_job_whose_worker_died_ends_as_failed(world: Any) -> None:
    """E223: a job whose worker went away showed "running" for ever. The hourly cleanup
    fails it, and leaves a job in a pause alone."""
    dead, paused = await _job(world, 1), await _job(world, 1)
    redelivered = timedelta(seconds=BROKER_VISIBILITY_TIMEOUT_SECONDS)
    for job, idle in ((dead, redelivered + timedelta(hours=1)), (paused, timedelta(minutes=16))):
        await world.db.execute(
            update(BulkOperation)
            .where(BulkOperation.id == job.id)
            .values(status=BulkOperationStatus.RUNNING, updated_at=datetime.now(UTC) - idle)
        )
    await world.db.commit()

    assert await maintenance._fail_abandoned_bulk_operations() == 1

    row = await _stored(world, dead)
    assert row.status == BulkOperationStatus.FAILED
    assert row.completed_at is not None
    assert "worker" in row.error_message
    assert (await _stored(world, paused)).status == BulkOperationStatus.RUNNING


async def test_a_job_the_queue_was_never_told_about_ends_as_failed(world: Any) -> None:
    """E1110: the server ended between storing the job and telling the queue, and it read
    "pending" for good. One that waits behind others is left alone."""
    lost, waiting = await _job(world, 1), await _job(world, 1)
    for job, ago in ((lost, timedelta(days=1, hours=1)), (waiting, timedelta(hours=20))):
        await world.db.execute(
            update(BulkOperation)
            .where(BulkOperation.id == job.id)
            .values(created_at=datetime.now(UTC) - ago)
        )
    await world.db.commit()

    assert await maintenance._fail_abandoned_bulk_operations() == 1

    row = await _stored(world, lost)
    assert row.status == BulkOperationStatus.FAILED
    assert row.completed_at is not None
    assert "No device was contacted" in row.error_message
    assert (await _stored(world, waiting)).status == BulkOperationStatus.PENDING

    # A message that was only very late starts nothing after that.
    await bulk._execute_bulk_operation(str(lost.id))
    assert world.touched == []


async def test_a_run_that_crashes_fails_its_job(world: Any) -> None:
    """E223: nothing follows a crashed run, so the job ends with it."""
    job = await _job(world, 1)
    await world.db.execute(
        update(BulkOperation)
        .where(BulkOperation.id == job.id)
        .values(status=BulkOperationStatus.RUNNING)
    )
    await world.db.commit()

    await bulk._fail_after_crash(str(job.id), "RuntimeError")

    row = await _stored(world, job)
    assert row.status == BulkOperationStatus.FAILED
    assert "RuntimeError" in row.error_message


async def test_a_job_that_ended_in_the_middle_says_a_device_may_have_been_reached(
    world: Any,
) -> None:
    """E1109: the worker died between the command and its result, and the job said that the
    device "was not reached": whoever started it again rebooted it a second time."""
    crashed, dead = await _job(world, 2), await _job(world, 2)

    async def _breaks() -> None:
        raise RuntimeError("the database went away")

    world.during = _breaks
    for job in (crashed, dead):
        with pytest.raises(RuntimeError):
            await bulk._execute_bulk_operation(str(job.id))
    assert len(world.touched) == 2
    await bulk._fail_after_crash(str(crashed.id), "RuntimeError")
    long_ago = datetime.now(UTC) - timedelta(seconds=BROKER_VISIBILITY_TIMEOUT_SECONDS, hours=1)
    await world.db.execute(
        update(BulkOperation).where(BulkOperation.id == dead.id).values(updated_at=long_ago)
    )
    await world.db.commit()
    assert await maintenance._fail_abandoned_bulk_operations() == 1

    for job in (crashed, dead):
        row = await _stored(world, job)
        assert (row.status, row.device_results) == (BulkOperationStatus.FAILED, [])
        assert "not reached" not in row.error_message
        assert "may have received the command" in row.error_message
