# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A bulk job is seen and cancelled by whoever could have made it, and one that never
started says so.

E1105: making a job asks for the permission at every site of its devices. The list, the
details and the cancel asked for the organization alone: an account limited to one site read
the jobs of the others, with their devices' errors, and stopped them.
E1110: a job the task queue did not take stayed "pending" for good, and the answer was an
internal error.

The routes, the job and the database are real; only the broker is a stand-in.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException
from kombu.exceptions import OperationalError
from sqlalchemy import update

from app.api.v1.endpoints import enterprise
from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS, CurrentUser
from app.models.core import Site
from app.models.enterprise import BulkOperation, BulkOperationStatus
from app.services.enterprise import BulkOperationService
from app.tasks import bulk_operations as bulk
from tests.tasks.test_bulk_operations_reach_managed_devices import (  # noqa: F401 - w is a fixture
    _device,
    _stored_job,
    _submit,
    _user,
    w,
)


@pytest.fixture
async def jobs(w: Any) -> Any:  # noqa: F811
    """A reboot at the north site, one at the south site and one over both, in this order."""
    south = Site(name="South", slug=uuid4().hex, organization_id=w.org.id)
    w.db.add(south)
    await w.db.commit()
    here = await _device(w, "north-switch")
    there = await _device(w, "south-switch", site_id=south.id)
    made = {}
    for name, devices in (("north", [here]), ("south", [there]), ("both", [here, there])):
        target = {"scope": "device_list", "device_ids": [str(d.id) for d in devices]}
        made[name] = (await _submit(w, target)).job_id
    return SimpleNamespace(w=w, north=w.site.id, south=south.id, ids=made)


async def _limited(jobs: Any, **levels: str) -> CurrentUser:
    """A site administrator with these grants, as the sign-in builds the account."""
    grants = {getattr(jobs, site): level for site, level in levels.items()}
    return CurrentUser(
        user=(await _user(jobs.w, role="site_admin")).user,
        permissions=list(DEFAULT_ROLE_PERMISSIONS["site_admin"]),
        accessible_site_ids=set(grants),
        site_access_levels=grants,
    )


async def _listed(jobs: Any, user: CurrentUser, limit: int = 50) -> set[str]:
    rows = await enterprise.list_bulk_operations(
        status_filter=None, limit=limit, db=jobs.w.db, user=user
    )
    names = {job_id: name for name, job_id in jobs.ids.items()}
    return {names[row.job_id] for row in rows}


async def _refusal(call: Any) -> int | None:
    try:
        await call
    except HTTPException as refused:
        return refused.status_code
    return None


async def _status(jobs: Any, name: str) -> str:
    return (await _stored_job(jobs.w, jobs.ids[name])).status


async def test_a_job_is_seen_by_who_reaches_all_of_its_sites(jobs: Any) -> None:
    """E1105: a job over two sites names the devices of both, so one site is not enough."""
    seen = {
        "one site": (await _limited(jobs, north="admin"), {"north"}),
        "both sites": (await _limited(jobs, north="write", south="read"), set(jobs.ids)),
        "everything": (await _user(jobs.w), set(jobs.ids)),
    }
    for who, (user, expected) in seen.items():
        assert await _listed(jobs, user) == expected, who
        for name, job_id in jobs.ids.items():
            read = enterprise.get_bulk_operation(job_id, db=jobs.w.db, user=user)
            assert await _refusal(read) == (None if name in expected else 404), (who, name)


async def test_the_jobs_of_other_sites_do_not_use_up_the_list(jobs: Any) -> None:
    """E1105: left out after the page was read, they would have left it short or empty."""
    for _ in range(3):
        target = {"scope": "site", "scope_id": str(jobs.south)}
        jobs.ids[uuid4().hex] = (await _submit(jobs.w, target)).job_id
    # One transaction gives them all the same time: the north one is the oldest.
    await jobs.w.db.execute(
        update(BulkOperation)
        .where(BulkOperation.id == jobs.ids["north"])
        .values(created_at=datetime.now(UTC) - timedelta(hours=1))
    )
    await jobs.w.db.commit()

    assert await _listed(jobs, await _limited(jobs, north="read"), limit=1) == {"north"}


async def test_a_job_is_cancelled_with_the_permission_at_every_site(jobs: Any) -> None:
    """E1105: any grant of the organization was enough to stop a reboot of another site."""

    async def cancel(user: CurrentUser, name: str) -> int | None:
        return await _refusal(
            enterprise.cancel_bulk_operation(jobs.ids[name], db=jobs.w.db, user=user)
        )

    north = await _limited(jobs, north="admin")
    assert [await cancel(north, name) for name in ("south", "both")] == [404, 404]
    # They see it, and could not have made it.
    reads_south = await _limited(jobs, north="write", south="read")
    assert [await cancel(reads_south, name) for name in ("south", "both")] == [403, 403]
    assert await _status(jobs, "south") == await _status(jobs, "both") == "pending"

    assert await cancel(north, "north") is None
    assert await cancel(await _limited(jobs, north="write", south="write"), "both") is None
    assert await cancel(await _user(jobs.w), "south") is None
    assert {await _status(jobs, name) for name in jobs.ids} == {BulkOperationStatus.CANCELLED}


async def test_a_job_that_did_not_keep_its_sites_has_those_of_its_devices(jobs: Any) -> None:
    """E1105: a job of an earlier version says nothing about its sites. Nobody limited to
    sites saw it any more, not even the reboot of their own site that still ran."""
    here = await _device(jobs.w, "old-north")
    gone = await _device(jobs.w, "old-gone", deleted_at=datetime.now(UTC))
    there = await _device(jobs.w, "old-south", site_id=jobs.south)
    jobs.ids.clear()
    for name, devices in (
        ("old north", [here.id, gone.id]),
        ("old south", [there.id]),
        ("old both", [here.id, there.id]),
        ("old unknown", [here.id, uuid4()]),
        ("old empty", []),
    ):
        job = await BulkOperationService(jobs.w.db).create_job(
            organization_id=jobs.w.org.id,
            operation="reboot",
            target={"scope": "tag", "tag": "core"},
            device_ids=devices,
        )
        jobs.ids[name] = job.id

    north = await _limited(jobs, north="admin")
    reads_south = await _limited(jobs, north="admin", south="read")
    of_known = {"old north", "old south", "old both"}
    for user, expected in (
        (north, {"old north"}),
        (reads_south, of_known),
        (await _user(jobs.w), set(jobs.ids)),
    ):
        everything = await enterprise.list_bulk_operations(
            status_filter=None, limit=50, db=jobs.w.db, user=user
        )
        names = {job_id: name for name, job_id in jobs.ids.items()}
        assert {names[row.job_id] for row in everything if row.job_id in names} == expected
        for name, job_id in jobs.ids.items():
            read = enterprise.get_bulk_operation(job_id, db=jobs.w.db, user=user)
            assert await _refusal(read) == (None if name in expected else 404), name

    for user, name, refused in (
        (reads_south, "old both", 403),
        (north, "old both", 404),
        (north, "old north", None),
    ):
        cancel = enterprise.cancel_bulk_operation(jobs.ids[name], db=jobs.w.db, user=user)
        assert await _refusal(cancel) == refused, name
    assert await _status(jobs, "old north") == BulkOperationStatus.CANCELLED


async def test_a_job_that_a_worker_has_already_is_not_called_unqueued(
    w: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1110: the queue took the job and only its answer was lost. The worker rebooted the
    switch while the answer read "No device was contacted; start it again"."""

    def _answer_lost(**_message: Any) -> None:
        raise OperationalError("Connection closed by server")

    real = BulkOperationService.close_unqueued

    async def _after_the_worker(self: Any, job: Any) -> Any:
        # Another process: this session's copy of the job still says "pending".
        await self.db.execute(
            update(BulkOperation)
            .where(BulkOperation.id == job.id)
            .values(status=BulkOperationStatus.RUNNING, started_at=datetime.now(UTC))
            .execution_options(synchronize_session=False)
        )
        return await real(self, job)

    monkeypatch.setattr(bulk.execute_bulk_operation, "apply_async", _answer_lost)
    monkeypatch.setattr(BulkOperationService, "close_unqueued", _after_the_worker)
    await _device(w, "sw1")

    answer = await _submit(w, {"scope": "site", "scope_id": str(w.site.id)})

    assert (answer.status, answer.current_stage) == (BulkOperationStatus.RUNNING, 1)
    row = await _stored_job(w, answer.job_id)
    assert (row.status, row.error_message) == (BulkOperationStatus.RUNNING, None)


async def test_a_job_the_queue_did_not_take_has_failed(
    w: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1110: it waited as "pending" for a worker that nobody had told."""

    def _down(**_message: Any) -> None:
        raise OperationalError("Error 111 connecting to valkey:6379")

    monkeypatch.setattr(bulk.execute_bulk_operation, "apply_async", _down)
    await _device(w, "sw1")

    with pytest.raises(HTTPException) as refused:
        await _submit(w, {"scope": "site", "scope_id": str(w.site.id)})

    assert refused.value.status_code == 503
    assert "valkey" not in str(refused.value.detail)
    job_id: UUID = await w.db.scalar(
        BulkOperation.__table__.select()
        .with_only_columns(BulkOperation.id)
        .where(BulkOperation.organization_id == w.org.id)
    )
    row = await _stored_job(w, job_id)
    assert row.status == BulkOperationStatus.FAILED
    assert "could not be queued" in row.error_message

    # A message that arrives all the same starts nothing.
    await bulk._execute_bulk_operation(str(job_id))
    assert w.touched == []
    assert (await _stored_job(w, job_id)).status == BulkOperationStatus.FAILED
