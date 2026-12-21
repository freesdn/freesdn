# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A change to how a controller is reached never meets a write being sent to it (US-2).

A staged write's adapter is built from the controller as its operation loaded it. A
change saved since, or uncommitted when it loaded, refuses the write after its turn
(409, nothing sent); a change saved while a write is on its way is refused (503,
nothing saved) (``app/core/controller_reach.py``).
These run in real, separately committed PostgreSQL
transactions, the request's session apart from every saver's. Nothing is contacted.
"""

from __future__ import annotations

import asyncio
import contextvars
from collections.abc import AsyncIterator, Coroutine
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import flag_modified

import app.core.runtime_flags as rf
from app.core.config import settings
from app.core.controller_reach import ControllerSaveBusyError, begin_operation, operation_var
from app.core.device_slot import DeviceWriteBusyError
from app.db.models import Controller
from app.db.session import create_test_engine
from app.models.core import Organization, Site
from app.models.staging import AdapterPendingChange
from app.services.adapter_staging import AdapterStagingService

_REACHED = {"site": "default", "username": "admin"}


@pytest.fixture(autouse=True)
def _writable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    monkeypatch.setattr(settings, "DEVICE_WRITE_SLOT_WAIT_SECONDS", 5)


@pytest_asyncio.fixture
async def world() -> AsyncIterator[SimpleNamespace]:
    engine = create_test_engine()
    org_id: UUID | None = None
    try:
        async with AsyncSession(engine, expire_on_commit=False) as seed:
            org = Organization(name="reach", slug=uuid4().hex)
            seed.add(org)
            await seed.flush()
            org_id = org.id
            site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
            seed.add(site)
            await seed.flush()
            ctrl = Controller(
                name="c",
                site_id=site.id,
                controller_type="unifi",
                host="192.0.2.20",
                port=443,
                config=dict(_REACHED),
            )
            seed.add(ctrl)
            await seed.commit()
            ids = SimpleNamespace(engine=engine, org_id=org.id, site_id=site.id, ctrl_id=ctrl.id)
        yield ids
    finally:
        if org_id is not None:
            async with AsyncSession(engine) as cleanup:
                await cleanup.execute(
                    delete(AdapterPendingChange).where(
                        AdapterPendingChange.organization_id == org_id
                    )
                )
                sites = select(Site.id).where(Site.organization_id == org_id)
                await cleanup.execute(delete(Controller).where(Controller.site_id.in_(sites)))
                await cleanup.execute(delete(Site).where(Site.organization_id == org_id))
                await cleanup.execute(delete(Organization).where(Organization.id == org_id))
                await cleanup.commit()
        await engine.dispose()


def _elsewhere(work: Coroutine[Any, Any, Any]) -> asyncio.Task[Any]:
    """Run ``work`` as another request: in a context of its own, not this operation's
    (a save in the write's own operation is the write's own)."""
    return asyncio.create_task(work, context=contextvars.Context())


def _session(world: SimpleNamespace) -> AsyncSession:
    return AsyncSession(world.engine, expire_on_commit=False)


async def _stage(world: SimpleNamespace) -> UUID:
    async with _session(world) as s:
        change = await AdapterStagingService(s).stage_change(
            organization_id=world.org_id,
            controller_id=world.ctrl_id,
            site_id=world.site_id,
            feature="unifi.radios",
            operation="update",
            target_id="ap-1",
            payload={"site": "default", "radio": "ng", "channel": 6},
        )
        await s.commit()
        return change.id


async def _edit(ctrl: Controller, edit: dict[str, Any]) -> None:
    for key, value in edit.items():
        if key == "config":
            ctrl.config = {**(ctrl.config or {}), **value}
        else:
            setattr(ctrl, key, value)


async def _save(world: SimpleNamespace, edit: dict[str, Any]) -> None:
    """Another request saves the controller, in its own transaction."""
    async with _session(world) as s:
        await _edit(await s.get_one(Controller, world.ctrl_id), edit)
        await s.commit()


async def _revision(world: SimpleNamespace) -> int:
    async with _session(world) as s:
        return int(
            (
                await s.execute(
                    select(Controller.reach_revision).where(Controller.id == world.ctrl_id)
                )
            ).scalar_one()
        )


async def _status(world: SimpleNamespace, change_id: UUID) -> str:
    async with _session(world) as s:
        return str((await s.get_one(AdapterPendingChange, change_id)).status)


def _recorder(sent: list[str], during: Any = None) -> Any:
    async def _applier(change: Any) -> dict[str, Any]:
        if during is not None:
            await during()
        sent.append(str(change.target_id))
        return {"ok": True}

    return _applier


class _Operation:
    """A request or a task: the middleware's or the task hook's operation."""

    def __enter__(self) -> None:
        self._token = begin_operation()

    def __exit__(self, *_: object) -> None:
        operation_var.reset(self._token)


_REACH_EDITS = [
    pytest.param({"host": "192.0.2.21"}, id="another address"),
    pytest.param({"port": 8443}, id="another port"),
    pytest.param({"config": {"site": "branch"}}, id="another site"),
    pytest.param({"config": {"password": "rotated"}}, id="another login"),
    pytest.param({"deleted_at": datetime.now(UTC)}, id="deleted"),
]


@pytest.mark.parametrize("edit", _REACH_EDITS)
async def test_an_apply_whose_controller_changed_since_its_operation_loaded_it_is_refused(
    world, edit
) -> None:
    change_id = await _stage(world)
    sent: list[str] = []
    with _Operation():
        async with _session(world) as w:
            await w.get_one(Controller, world.ctrl_id)
            await _elsewhere(_save(world, edit))
            with pytest.raises(HTTPException) as stale:
                await AdapterStagingService(w).apply_change(
                    change_id, force=True, applier=_recorder(sent)
                )
    assert stale.value.status_code == 409
    assert sent == []
    assert await _status(world, change_id) == "pending"


async def test_an_apply_whose_controller_moved_to_another_site_is_refused(world) -> None:
    """A write was checked against the site its controller was in: a move to another
    site counts as a change of reach (tracked Medium, evening round of 2026-12-15)."""
    async with _session(world) as s:
        other = Site(name="t", slug=uuid4().hex, organization_id=world.org_id)
        s.add(other)
        await s.commit()
    change_id = await _stage(world)
    sent: list[str] = []
    with _Operation():
        async with _session(world) as w:
            await w.get_one(Controller, world.ctrl_id)
            await _elsewhere(_save(world, {"site_id": other.id}))
            with pytest.raises(HTTPException) as stale:
                await AdapterStagingService(w).apply_change(
                    change_id, force=True, applier=_recorder(sent)
                )
    assert stale.value.status_code == 409
    assert sent == []


async def test_an_apply_loaded_before_an_uncommitted_change_is_refused_once_it_commits(
    world,
) -> None:
    """the save had stamped its row
    and not committed; the apply loaded the old address, waited, and passed a check
    by time. It now waits for the save to commit, and its revision is behind."""
    change_id = await _stage(world)
    sent: list[str] = []
    async with _session(world) as editor:
        await _edit(await editor.get_one(Controller, world.ctrl_id), {"host": "192.0.2.21"})
        await editor.flush()
        with _Operation():
            async with _session(world) as w:
                assert (await w.get_one(Controller, world.ctrl_id)).host == "192.0.2.20"
                apply = asyncio.create_task(
                    AdapterStagingService(w).apply_change(
                        change_id, force=True, applier=_recorder(sent)
                    )
                )
                await asyncio.sleep(0.5)
                assert not apply.done(), "the apply must wait for the uncommitted save"
                await editor.commit()
                with pytest.raises(HTTPException) as stale:
                    await apply
    assert stale.value.status_code == 409
    assert sent == []


def _update_endpoint(world: SimpleNamespace, host: str) -> Any:
    async def _patch() -> None:
        from app.api.v1.endpoints.controllers import update_controller
        from app.core.dependencies import CurrentUser
        from app.models.core import User
        from app.schemas.core import ControllerUpdate

        admin = User(
            id=uuid4(),
            email=f"{uuid4().hex[:8]}@example.com",
            organization_id=world.org_id,
            role="org_admin",
            hashed_password="x",
            is_active=True,
        )
        async with _session(world) as s:
            await update_controller(
                world.ctrl_id,
                ControllerUpdate(host=host),
                CurrentUser(user=admin, permissions=["controller:update"]),
                s,
                confirm_public_host=False,
            )

    return _patch


_SAVES_DURING_A_SEND = [
    pytest.param(lambda w: lambda: _save(w, {"host": "192.0.2.21"}), id="an edit"),
    pytest.param(lambda w: _update_endpoint(w, "10.20.0.21"), id="the settings PATCH"),
    pytest.param(lambda w: lambda: _save(w, {"deleted_at": datetime.now(UTC)}), id="a delete"),
    pytest.param(lambda w: lambda: _save(w, {"config": {"password": "rotated"}}), id="a new login"),
]


@pytest.mark.parametrize("save", _SAVES_DURING_A_SEND)
async def test_a_save_made_while_a_write_is_on_its_way_is_refused(world, save) -> None:
    """
    a save landed between the check and the send. Any save of how the controller is
    reached, by any writer, is refused while the send lasts (503, nothing saved), at
    once rather than waiting with the row held; saved again
    after the send, it goes ahead."""
    change_id = await _stage(world)
    sent: list[str] = []
    refused: list[BaseException] = []

    async def _meanwhile() -> None:
        try:
            await asyncio.wait_for(_elsewhere(save(world)()), 2)
        except ControllerSaveBusyError as exc:
            refused.append(exc)

    with _Operation():
        async with _session(world) as w:
            await w.get_one(Controller, world.ctrl_id)
            await AdapterStagingService(w).apply_change(
                change_id, force=True, applier=_recorder(sent, _meanwhile)
            )
    assert sent == ["ap-1"]
    assert len(refused) == 1, "the save must be refused while the send lasts"
    assert refused[0].status_code == 503
    assert await _revision(world) == 0
    await _elsewhere(save(world)())
    assert await _revision(world) == 1


async def test_an_applier_reading_its_controller_is_not_held_up_by_a_save(world) -> None:
    """a save took the controller's row, then waited for
    the send's hold; the Proxmox applier reads that row FOR SHARE during the send and
    waited for the save. The database saw no cycle through the separate hold: both
    waited out the save's 30 seconds. The save no longer waits holding the row."""
    change_id = await _stage(world)
    sent: list[str] = []
    refused: list[BaseException] = []

    async def _patch() -> None:
        try:
            await _save(world, {"host": "192.0.2.21"})
        except ControllerSaveBusyError as exc:
            refused.append(exc)

    async def _meanwhile() -> None:
        saving = _elsewhere(_patch())
        await asyncio.sleep(0.5)
        async with _session(world) as applier:
            await asyncio.wait_for(
                applier.execute(
                    select(Controller.id)
                    .where(Controller.id == world.ctrl_id)
                    .with_for_update(read=True)
                ),
                3,
            )
            await applier.rollback()
        await asyncio.wait_for(saving, 5)

    with _Operation():
        async with _session(world) as w:
            await w.get_one(Controller, world.ctrl_id)
            await AdapterStagingService(w).apply_change(
                change_id, force=True, applier=_recorder(sent, _meanwhile)
            )
    assert sent == ["ap-1"]
    assert len(refused) == 1
    assert await _revision(world) == 0


async def test_a_whole_config_saved_from_a_stale_copy_raises_the_revision(world) -> None:
    """a session that loaded login A wrote its whole config
    back after another saved login B; compared with what it loaded, nothing changed,
    and a write that loaded B went ahead with the login the row no longer held."""
    change_id = await _stage(world)
    async with _session(world) as stale:
        held = await stale.get_one(Controller, world.ctrl_id)
        await _save(world, {"config": {"password": "rotated"}})
        assert await _revision(world) == 1
        sent: list[str] = []
        with _Operation():
            async with _session(world) as w:
                await w.get_one(Controller, world.ctrl_id)
                held.config = {**held.config, "site_mapping": {"default": "s"}}
                await _elsewhere(stale.commit())
                assert await _revision(world) == 2
                with pytest.raises(HTTPException) as refused:
                    await AdapterStagingService(w).apply_change(
                        change_id, force=True, applier=_recorder(sent)
                    )
    assert refused.value.status_code == 409
    assert sent == []


async def _poll(world: SimpleNamespace) -> None:
    async with _session(world) as poller:
        ctrl = await poller.get_one(Controller, world.ctrl_id)
        ctrl.status = "error"
        ctrl.last_sync = datetime.now(UTC)
        ctrl.config = {
            **ctrl.config,
            "last_sync_duration_seconds": 1.5,
            "runtime_status": {"reachable": False},
        }
        await poller.commit()
        ctrl.config = {**ctrl.config, "hypervisor_snapshot": {"ok": True}}
        flag_modified(ctrl, "config")
        await poller.commit()


async def test_a_poller_s_writes_leave_the_revision_alone(world) -> None:
    """A poller's status and its own config keys, and a snapshot saved with
    flag_modified (the hypervisor and storage pollers), change nothing that reaches
    the controller: the write goes ahead."""
    change_id = await _stage(world)
    sent: list[str] = []
    with _Operation():
        async with _session(world) as w:
            await w.get_one(Controller, world.ctrl_id)
            await _elsewhere(_poll(world))
            assert await _revision(world) == 0
            await AdapterStagingService(w).apply_change(
                change_id, force=True, applier=_recorder(sent)
            )
    assert sent == ["ap-1"]


async def test_a_rename_that_resends_the_same_address_changes_nothing(world) -> None:
    """the editor sends host, port and TLS on every save."""
    async with _session(world) as s:
        ctrl = await s.get_one(Controller, world.ctrl_id)
        ctrl.name = "renamed"
        ctrl.host = "192.0.2.20"
        ctrl.port = 443
        ctrl.config = {**ctrl.config, "site": "default"}
        await s.commit()
    assert await _revision(world) == 0


async def test_a_write_s_own_save_of_its_controller_is_not_kept_waiting(world) -> None:
    """An applier that stores what the controller answered (a discovered id) saves
    while its own write holds the controller: it goes ahead, and so does the write."""
    change_id = await _stage(world)
    sent: list[str] = []

    async def _meanwhile() -> None:
        await asyncio.wait_for(_save(world, {"config": {"omada_id": "found"}}), 5)

    with _Operation():
        async with _session(world) as w:
            await w.get_one(Controller, world.ctrl_id)
            await AdapterStagingService(w).apply_change(
                change_id, force=True, applier=_recorder(sent, _meanwhile)
            )
    assert sent == ["ap-1"]
    assert await _revision(world) == 1


async def test_an_apply_its_operation_loaded_after_the_change_goes_ahead(world) -> None:
    change_id = await _stage(world)
    await _save(world, {"host": "192.0.2.21"})
    sent: list[str] = []
    with _Operation():
        async with _session(world) as w:
            await w.get_one(Controller, world.ctrl_id)
            await AdapterStagingService(w).apply_change(
                change_id, force=True, applier=_recorder(sent)
            )
    assert sent == ["ap-1"]


async def test_each_request_and_each_task_is_an_operation_of_its_own() -> None:
    """The checks above rest on the request middleware and the task hooks."""
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient

    from app.core.celery_app import clear_task_request_id, set_task_request_id
    from app.core.middleware import RequestIDMiddleware

    app = FastAPI()
    app.add_middleware(RequestIDMiddleware)
    seen: list[Any] = []

    @app.get("/op")
    async def _op() -> dict[str, bool]:
        seen.append(operation_var.get())
        return {"ok": True}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as client:
        await client.get("/op")
        await client.get("/op")
    assert seen[0] is not None and seen[1] is not None and seen[0] is not seen[1]
    assert operation_var.get() is None

    set_task_request_id(task_id="t-1", task=None)
    assert operation_var.get() is not None
    clear_task_request_id()
    assert operation_var.get() is None


async def test_a_stale_copy_saved_behind_an_uncommitted_change_raises_the_revision(
    world,
) -> None:
    """the save compared its copy with the row
    as committed, found nothing changed while another save of a new login was still
    uncommitted, and then wrote the old login over it unseen. It waits for that save
    and compares with what it committed."""
    async with _session(world) as stale:
        held = await stale.get_one(Controller, world.ctrl_id)
        async with _session(world) as editor:
            ctrl = await editor.get_one(Controller, world.ctrl_id)
            await _edit(ctrl, {"config": {"password": "rotated"}})
            await editor.flush()
            held.config = {**held.config, "site_mapping": {"default": "s"}}
            behind = _elsewhere(stale.commit())
            await asyncio.sleep(0.5)
            assert not behind.done(), "the stale save must wait for the uncommitted one"
            await editor.commit()
        await asyncio.wait_for(behind, 10)
    assert await _revision(world) == 2


async def test_a_save_behind_an_import_holding_the_row_waits_then_goes_ahead(world) -> None:
    """the config import locks the row and then saves; a
    PATCH took the controller's lock before its row, and each waited for the other.
    Every save takes the row first."""
    async with _session(world) as importer:
        row = (
            await importer.execute(
                select(Controller).where(Controller.id == world.ctrl_id).with_for_update()
            )
        ).scalar_one()
        patch = _elsewhere(_save(world, {"host": "192.0.2.21"}))
        await asyncio.sleep(0.5)
        assert not patch.done()
        row.config = {**row.config, "password": "imported"}
        await importer.commit()
    await asyncio.wait_for(patch, 10)
    assert await _revision(world) == 2


async def test_an_apply_with_no_connection_free_for_its_hold_is_refused_in_time(
    world, monkeypatch
) -> None:
    """the hold needs a connection beside the apply's own.
    With none free the apply is refused (503, nothing sent) within the device-turn
    wait, not after the pool's own timeout."""
    from sqlalchemy.ext.asyncio import create_async_engine

    monkeypatch.setattr(settings, "DEVICE_WRITE_SLOT_WAIT_SECONDS", 0.5)
    change_id = await _stage(world)
    small = create_async_engine(world.engine.url, pool_size=1, max_overflow=0)
    sent: list[str] = []
    loop = asyncio.get_running_loop()
    try:
        with _Operation():
            async with AsyncSession(small, expire_on_commit=False) as w:
                await w.get_one(Controller, world.ctrl_id)
                began = loop.time()
                with pytest.raises(DeviceWriteBusyError):
                    await AdapterStagingService(w).apply_change(
                        change_id, force=True, applier=_recorder(sent)
                    )
                took = loop.time() - began
    finally:
        await small.dispose()
    assert took < 5
    assert sent == []
    assert await _status(world, change_id) == "pending"


async def test_a_direct_write_recorded_in_a_ledger_of_its_own_is_refused_after_a_change(
    world, monkeypatch
) -> None:
    """a direct write is recorded in a session
    of its own that never loaded the controller; the check is the operation's."""
    import app.services.device_writes as device_writes
    from app.services.device_writes import write_through_staging

    monkeypatch.setattr(device_writes, "ledger_session_factory", None)
    sent: list[str] = []

    async def _perform() -> dict[str, Any]:
        sent.append("radio")
        return {"ok": True}

    with _Operation():
        async with _session(world) as w:
            await w.get_one(Controller, world.ctrl_id)
            await _elsewhere(_save(world, {"host": "192.0.2.21"}))
            with pytest.raises(HTTPException) as stale:
                await write_through_staging(
                    w,
                    organization_id=world.org_id,
                    controller_id=world.ctrl_id,
                    site_id=world.site_id,
                    feature="unifi.radios",
                    operation="update",
                    target_id="ap-1",
                    payload={"site": "default", "radio": "ng", "channel": 6},
                    perform=_perform,
                    force=True,
                    actor_id=None,
                )
    assert stale.value.status_code == 409
    assert sent == []


def test_an_import_never_sets_the_revision() -> None:
    """the import takes every mapped column it is given."""
    from app.services.backup_import import _fields

    values = _fields(Controller, {"name": "c", "reach_revision": 7}, existing=object())
    assert "reach_revision" not in values


async def test_a_change_saved_behind_a_stale_copys_save_raises_the_revision(world) -> None:
    """a stale whole-config save compared, found
    nothing changed, and its UPDATE then landed after a login change had committed. The
    stale save holds the row from its comparison on: the change waits for it and
    compares with what it saved."""
    async with _session(world) as stale:
        held = await stale.get_one(Controller, world.ctrl_id)
        held.config = {**held.config, "site_mapping": {"default": "s"}}
        await stale.flush()
        change = _elsewhere(_save(world, {"config": {"password": "rotated"}}))
        await asyncio.sleep(0.5)
        assert not change.done(), "the change must wait for the stale save"
        await stale.commit()
    await asyncio.wait_for(change, 10)
    assert await _revision(world) == 1


async def test_a_write_after_its_own_uncommitted_change_is_not_kept_waiting_by_it(
    world, monkeypatch
) -> None:
    """An operation that saved a change to how the controller is reached, and has not
    committed it, then writes to it: the write's hold waited for that very operation's
    lock and gave up after the turn wait (gate 10's paired-controller tests). Its own
    lock keeps every other save out already, so nothing is held; sent from a session of
    its own, the write is refused at once, since what the operation loaded is not yet
    the stored settings (nothing sent)."""
    monkeypatch.setattr(settings, "DEVICE_WRITE_SLOT_WAIT_SECONDS", 5)
    change_id = await _stage(world)
    sent: list[str] = []
    loop = asyncio.get_running_loop()
    with _Operation():
        async with _session(world) as request:
            ctrl = await request.get_one(Controller, world.ctrl_id)
            await _edit(ctrl, {"host": "192.0.2.21"})
            await request.flush()
            began = loop.time()
            async with _session(world) as ledger:
                with pytest.raises(HTTPException) as refused:
                    await AdapterStagingService(ledger).apply_change(
                        change_id, force=True, applier=_recorder(sent)
                    )
            took = loop.time() - began
            await request.rollback()
    assert refused.value.status_code == 409
    assert took < 2
    assert sent == []
    assert await _status(world, change_id) == "pending"


async def test_a_write_with_no_wait_for_its_device_still_takes_its_hold(world, monkeypatch) -> None:
    """``DEVICE_WRITE_SLOT_WAIT_SECONDS=0`` is allowed, and
    the hold's connection was given no time at all: every controller write was
    refused. The write is sent, and held: a save during it is refused."""
    monkeypatch.setattr(settings, "DEVICE_WRITE_SLOT_WAIT_SECONDS", 0)
    change_id = await _stage(world)
    sent: list[str] = []
    refused: list[BaseException] = []

    async def _meanwhile() -> None:
        try:
            await _elsewhere(_save(world, {"host": "192.0.2.21"}))
        except ControllerSaveBusyError as exc:
            refused.append(exc)

    with _Operation():
        async with _session(world) as w:
            await w.get_one(Controller, world.ctrl_id)
            await AdapterStagingService(w).apply_change(
                change_id, force=True, applier=_recorder(sent, _meanwhile)
            )
    assert sent == ["ap-1"]
    assert len(refused) == 1
    assert await _revision(world) == 0


async def test_a_hold_whose_first_query_waits_is_refused_in_time(world, monkeypatch) -> None:
    """behind a pooler the connection comes at once and
    its first query waits for a server connection; only the connection was timed. The
    hold's queries share its deadline (here a first query that takes 5 seconds)."""
    from sqlalchemy import text

    import app.core.controller_reach as reach

    monkeypatch.setattr(settings, "DEVICE_WRITE_SLOT_WAIT_SECONDS", 0.2)
    monkeypatch.setattr(reach, "_HOLD_SETUP_FLOOR", 0.5)
    monkeypatch.setattr(
        reach,
        "_SAVE_HOLDERS",
        text(
            "SELECT CAST(NULL AS text) FROM pg_sleep(5) WHERE random() < 0"
            " AND CAST(:space AS integer) IS NOT NULL AND CAST(:key AS text) IS NOT NULL"
        ),
    )
    change_id = await _stage(world)
    sent: list[str] = []
    loop = asyncio.get_running_loop()
    with _Operation():
        async with _session(world) as w:
            await w.get_one(Controller, world.ctrl_id)
            began = loop.time()
            with pytest.raises(DeviceWriteBusyError):
                await AdapterStagingService(w).apply_change(
                    change_id, force=True, applier=_recorder(sent)
                )
            took = loop.time() - began
    assert took < 3
    assert sent == []
    assert await _status(world, change_id) == "pending"


async def test_a_save_on_a_connection_its_operation_used_before_is_not_its_own(
    world, monkeypatch
) -> None:
    """an operation's save was told by its
    connection, which the pool hands to another request once the save commits. That
    request's uncommitted change on the same connection passed for the operation's
    own: the write took no hold and went out with the old settings. A save is told by
    its transaction now: the write waits for the other one, and is refused (503,
    nothing sent)."""
    monkeypatch.setattr(settings, "DEVICE_WRITE_SLOT_WAIT_SECONDS", 0.3)
    change_id = await _stage(world)
    sent: list[str] = []
    async with world.engine.connect() as shared:
        with _Operation():
            # The operation saves a new address on this connection, and commits.
            async with AsyncSession(bind=shared, expire_on_commit=False) as mine:
                await _edit(await mine.get_one(Controller, world.ctrl_id), {"host": "192.0.2.31"})
                await mine.commit()

            async def _theirs() -> AsyncSession:
                # Another request then saves on that same connection, uncommitted.
                theirs = AsyncSession(bind=shared, expire_on_commit=False)
                await _edit(await theirs.get_one(Controller, world.ctrl_id), {"port": 8443})
                await theirs.flush()
                return theirs

            theirs = await _elsewhere(_theirs())
            try:
                async with _session(world) as w:
                    await w.get_one(Controller, world.ctrl_id)
                    with pytest.raises(DeviceWriteBusyError):
                        await AdapterStagingService(w).apply_change(
                            change_id, force=True, applier=_recorder(sent)
                        )
            finally:
                await theirs.rollback()
                await theirs.close()
    assert sent == []
    assert await _status(world, change_id) == "pending"


async def test_a_write_after_its_own_save_in_its_session_is_held_through_the_send(
    world, monkeypatch
) -> None:
    """an operation saved how the
    controller is reached and, in the same session, applied a change. Its own lock
    meant no hold was taken, the revision check passed on its own new settings, and the
    claim's commit released that lock: another save could commit during the send. The
    write is held from its claim to the end of the send."""
    monkeypatch.setattr(settings, "DEVICE_WRITE_SLOT_WAIT_SECONDS", 1)
    change_id = await _stage(world)
    sent: list[str] = []
    refused: list[BaseException] = []

    async def _meanwhile() -> None:
        try:
            await _elsewhere(_save(world, {"host": "192.0.2.22"}))
        except ControllerSaveBusyError as exc:
            refused.append(exc)

    with _Operation():
        async with _session(world) as request:
            ctrl = await request.get_one(Controller, world.ctrl_id)
            await _edit(ctrl, {"host": "192.0.2.21"})
            await request.flush()
            await AdapterStagingService(request).apply_change(
                change_id, force=True, applier=_recorder(sent, _meanwhile)
            )
    assert sent == ["ap-1"]
    assert len(refused) == 1
    assert await _revision(world) == 1


async def test_an_own_save_committing_as_the_hold_after_the_claim_decides_is_refused(
    world, monkeypatch
) -> None:
    """SORT row 128 (security review US-2, Medium): the hold taken after the
    claim read the controller's lock as held by the operation's own save, made in a
    session of its own; that save committed and another request's save took the lock
    before the hold decided. The hold skipped the lock, the revision check passed on
    the committed save, and the write went out while the other change was uncommitted.
    Refused (409), nothing sent."""
    import app.core.controller_reach as reach

    monkeypatch.setattr(settings, "DEVICE_WRITE_SLOT_WAIT_SECONDS", 1)
    change_id = await _stage(world)
    sent: list[str] = []
    real_hold = reach.hold_for_write
    real_own = reach._own_xacts
    mine = _session(world)
    theirs: list[AsyncSession] = []
    after_claim: list[bool] = []

    async def _hold(controller_id: Any, bind: Any = None, session: Any = None, **kw: Any) -> Any:
        if kw.get("switch", True) is False and not after_claim:
            after_claim.append(True)
            # The operation saves the controller again, in a session of its own, and
            # has not committed it when the hold after the claim reads the lock.
            await _edit(await mine.get_one(Controller, world.ctrl_id), {"port": 8443})
            await mine.flush()
        return await real_hold(controller_id, bind, session, **kw)

    async def _theirs() -> AsyncSession:
        other = AsyncSession(world.engine, expire_on_commit=False)
        await _edit(await other.get_one(Controller, world.ctrl_id), {"host": "192.0.2.23"})
        await other.flush()
        return other

    async def _own(controller_id: Any, session: Any) -> set[str]:
        own = await real_own(controller_id, session)
        if after_claim and not theirs:
            # Between the holders' query and the decision: that save commits, and
            # another request's save takes the lock, uncommitted.
            await mine.commit()
            theirs.append(await _elsewhere(_theirs()))
        return own

    monkeypatch.setattr(reach, "hold_for_write", _hold)
    monkeypatch.setattr(reach, "_own_xacts", _own)
    try:
        with _Operation():
            async with _session(world) as w:
                ctrl = await w.get_one(Controller, world.ctrl_id)
                # Its own save in the applying session: the first hold skips the lock
                # and the claim's commit commits it (as the A3 test above).
                await _edit(ctrl, {"host": "192.0.2.21"})
                await w.flush()
                with pytest.raises(HTTPException) as refused:
                    await AdapterStagingService(w).apply_change(
                        change_id, force=True, applier=_recorder(sent)
                    )
    finally:
        for other in theirs:
            await other.rollback()
            await other.close()
        await mine.close()
    assert after_claim and theirs
    assert refused.value.status_code == 409
    assert sent == []
    # The two saves of the operation committed; the other request's was rolled back.
    assert await _revision(world) == 2


# RO-2: an apply checked read-only mode,
# then sent; the switch turned on in between answered at once while the write went out.
# Every write now holds the switch's lock shared from before its check to the end of its
# send, and turning the switch on takes it exclusively, so it waits for those writes.


def _switch_wait(world: SimpleNamespace, seconds: float) -> Any:
    from app.core.controller_reach import wait_for_writes_in_flight

    return wait_for_writes_in_flight(seconds, world.engine)


async def test_read_only_turned_on_during_a_send_waits_for_it(world) -> None:
    change_id = await _stage(world)
    sent: list[str] = []
    during: list[bool] = []

    async def _meanwhile() -> None:
        during.append(await _elsewhere(_switch_wait(world, 0.3)))

    with _Operation():
        async with _session(world) as w:
            await AdapterStagingService(w).apply_change(
                change_id, force=True, applier=_recorder(sent, _meanwhile)
            )
    assert sent == ["ap-1"]
    assert during == [False], "turning read-only on must wait while the write is sent"
    assert await _switch_wait(world, 2) is True


async def test_a_write_without_a_controller_holds_the_switch_too(world) -> None:
    """A write without a controller row (a gateway's, an overlay's) held nothing."""
    async with _session(world) as s:
        change = await AdapterStagingService(s).stage_change(
            organization_id=world.org_id,
            controller_id=None,
            site_id=world.site_id,
            feature="overlay.rules",
            operation="update",
            target_id="rule-1",
            payload={"enabled": True},
        )
        await s.commit()
        change_id = change.id
    sent: list[str] = []
    during: list[bool] = []

    async def _meanwhile() -> None:
        during.append(await _elsewhere(_switch_wait(world, 0.3)))

    with _Operation():
        async with _session(world) as w:
            await AdapterStagingService(w).apply_change(
                change_id,
                force=True,
                applier=_recorder(sent, _meanwhile),
                slot_key=f"gateway:{uuid4()}",
            )
    assert sent == ["rule-1"]
    assert during == [False]


async def test_the_switch_answers_once_the_writes_before_it_are_over(world) -> None:
    from app.core.controller_reach import hold_for_write

    hold = await hold_for_write(None, world.engine)
    assert hold is not None and not hold.holds_controller
    waiting = _elsewhere(_switch_wait(world, 5))
    await asyncio.sleep(0.3)
    assert not waiting.done()
    await hold.release()
    assert await asyncio.wait_for(waiting, 5) is True


async def test_a_write_while_the_switch_turns_on_is_refused_as_such(world, monkeypatch) -> None:
    from sqlalchemy import text

    from app.core import controller_reach as reach

    monkeypatch.setattr(settings, "DEVICE_WRITE_SLOT_WAIT_SECONDS", 0.3)
    monkeypatch.setattr(reach, "_HOLD_SETUP_FLOOR", 2.0)
    async with world.engine.connect() as turning_on:
        await turning_on.execute(
            text("SELECT pg_advisory_xact_lock(:space, 0)"), {"space": reach.SWITCH_LOCK_SPACE}
        )
        with pytest.raises(DeviceWriteBusyError) as busy:
            await reach.hold_for_write(None, world.engine)
        await turning_on.rollback()
    assert "Read-only mode is being turned on" in str(busy.value.detail)


async def test_a_live_action_holds_the_switch_until_its_scope_ends(world, monkeypatch) -> None:
    from app.adapters.apply_context import refuse_live_action_now
    from app.core.controller_reach import live_action_scope

    async def _fresh() -> None:
        return None

    monkeypatch.setattr("app.db.session.hold_engine", world.engine)
    monkeypatch.setattr(rf, "refresh_adapter_read_only", _fresh)

    await refuse_live_action_now("PTZ move")  # no scope: nothing held
    assert await _switch_wait(world, 0.3) is True

    async with live_action_scope():
        await refuse_live_action_now("PTZ move")
        await refuse_live_action_now("PTZ move")  # one hold per scope
        assert await _elsewhere(_switch_wait(world, 0.3)) is False
    assert await _switch_wait(world, 2) is True


async def test_a_scope_let_go_apart_ends_before_its_hold_is_released(world, monkeypatch) -> None:
    """G03-4: an automation's PTZ move waited for its switch hold to be released after
    the move was made, and a stop there took the known outcome away. With
    ``release_apart`` the scope ends at once; the hold is released in a task of its
    own, and the switch is held until then."""
    from app.adapters.apply_context import refuse_live_action_now
    from app.core import controller_reach
    from app.core.controller_reach import live_action_scope

    async def _fresh() -> None:
        return None

    monkeypatch.setattr("app.db.session.hold_engine", world.engine)
    monkeypatch.setattr(rf, "refresh_adapter_read_only", _fresh)
    from app.core import transaction_keepalive

    let_go = asyncio.Event()

    async def _step() -> tuple[Any, ...]:
        async with live_action_scope(release_apart=True):
            await refuse_live_action_now("PTZ move")
            (hold,) = controller_reach._live_holds.get() or []
            real = hold.release

            async def _slow_release() -> None:
                await let_go.wait()
                await real()

            hold.release = _slow_release  # type: ignore[method-assign]
            assert transaction_keepalive._HELD.get()  # kept alive while held
        # Not kept alive here once let go, though its release is still to come.
        return transaction_keepalive._HELD.get()

    try:
        assert await asyncio.wait_for(_step(), 3) == ()
        (releasing,) = controller_reach._RELEASING
        assert await _elsewhere(_switch_wait(world, 0.3)) is False  # held until let go
    finally:
        let_go.set()
        await asyncio.wait_for(asyncio.gather(*controller_reach._RELEASING), 3)
    assert await _switch_wait(world, 2) is True


async def test_turning_read_only_on_waits_for_the_writes_in_flight(monkeypatch) -> None:
    from unittest.mock import AsyncMock, MagicMock

    from app.core import controller_reach as reach

    waits: list[tuple[float, Any]] = []

    async def _wait(seconds: float, bind: Any = None) -> bool:
        waits.append((seconds, bind))
        return False

    monkeypatch.setattr(reach, "wait_for_writes_in_flight", _wait)
    for name in ("_cache", "_cache_primed", "_db_state", "_db_read_at"):
        monkeypatch.setattr(rf, name, getattr(rf, name))
    monkeypatch.setattr(rf, "_write_cache", lambda _stored, **_seen: True)
    monkeypatch.setattr(rf, "_env_default", lambda: False)
    db = MagicMock()
    db.execute = AsyncMock(return_value=MagicMock(scalar_one=MagicMock(return_value=7)))
    db.commit = AsyncMock()

    on = await rf.store_adapter_read_only(db, True)
    assert on.drained is False and waits == [(rf._DRAIN_S, db.bind)]

    off = await rf.store_adapter_read_only(db, False)
    assert off.drained is True and len(waits) == 1, "turning it off waits for nothing"


async def test_read_only_turned_on_during_a_device_action_waits_for_it(world) -> None:
    """A reboot, a service restart or a session kill (``audited_device_action``)."""
    from app.services.device_writes import audited_device_action

    during: list[bool] = []

    async def _perform() -> dict[str, Any]:
        during.append(await _elsewhere(_switch_wait(world, 0.3)))
        return {"success": False}  # not accepted: nothing is recorded

    async with _session(world) as s:
        await audited_device_action(
            s,
            action="reboot",
            target_type="gateway",
            target_id=uuid4(),
            target_name="g",
            organization_id=world.org_id,
            actor_id=None,
            perform=_perform,
            slot_key=f"gateway:{uuid4()}",
        )
    assert during == [False]
    assert await _switch_wait(world, 2) is True
