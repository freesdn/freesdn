# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An adoption, a batch, a discovery and the status sync take their locks in one order.

First the controller's turn, then the rows of its devices. A device's page did it the other
way round: it kept its row while it waited for the turn. Who had the turn waited for that row,
and neither went on until the page gave up. And a discovery that had skipped a device which
somebody was changing took it for a new one, and waited for it with all the others locked.

The transactions are real, on committed rows. Every wait has a limit.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import replace
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

import app.core.runtime_flags as rf
from app.adapters.base import AdapterResult
from app.api.v1.endpoints import access_points, devices
from app.core import device_slot
from app.core.dependencies import CurrentUser
from app.db.session import CelerySessionLocal
from app.models.core import Controller, User
from app.models.devices import Device
from app.models.staging import AdapterPendingChange
from app.services import device_writes, ztp
from app.services.adapter_staging import controller_slot_key_for
from app.tasks import discovery, sync
from tests.tasks.test_discovery_tenant_device_authority import (  # noqa: F401 - a fixture
    another,
    inventory,
    names_of,
    seed_device,
)

#: The most that one wait takes, in seconds, and one for a lock. On the code as it should be
#: none takes so long, also on a busy machine.
LIMIT = 60
LOCK_LIMIT = 30
#: The page waits longer for the turn than who has it waits for the row.
PAGE_WAITS = 3 * LIMIT


async def _change(device_id: UUID, session: AsyncSession, **values: Any) -> None:
    await session.execute(
        update(Device)
        .where(Device.id == device_id)
        .values(**values)
        .execution_options(synchronize_session=False)
    )


async def _limited(session: AsyncSession) -> int:
    """No statement of this transaction waits longer than that for a lock. Its process."""
    await session.execute(text(f"SET LOCAL lock_timeout = '{LOCK_LIMIT}s'"))
    return int(await session.scalar(text("SELECT pg_backend_pid()")) or 0)


@pytest.fixture
async def waiting(
    inventory: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[Any]:
    """An access point that waits for its adoption, and whether its page asked for the turn."""
    f = inventory
    f.sent = []
    f.asked_for_the_turn = asyncio.Event()
    f.forgets = asyncio.Event()

    class _Adapter:
        async def __aenter__(self) -> _Adapter:
            return self

        async def __aexit__(self, *_exc: object) -> bool:
            return False

        async def adopt_device(self, mac: str) -> AdapterResult:
            f.sent.append(mac)
            return AdapterResult.ok({})

        async def forget_device(self, _mac: str) -> AdapterResult:
            f.forgets.set()
            return AdapterResult.ok({})

    f.adapter = _Adapter()

    async def adapter(*_args: Any, **_kwargs: Any) -> Any:
        return f.adapter

    take = device_slot.acquire_write_turn

    async def turn(*args: Any, **kwargs: Any) -> Any:
        f.asked_for_the_turn.set()
        return await take(*args, **kwargs)

    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    monkeypatch.setattr(device_writes, "ledger_session_factory", None)  # its own, as it runs
    monkeypatch.setattr(device_slot, "_write_wait", lambda: float(PAGE_WAITS))
    monkeypatch.setattr(device_slot, "acquire_write_turn", turn)
    monkeypatch.setattr(devices, "_get_adapter_for_device", adapter)
    monkeypatch.setattr(access_points, "_get_adapter_for_device", adapter)
    monkeypatch.setattr(ztp.AdoptionOrchestrator, "_get_adapter", adapter)
    await seed_device(f, f.controller, f.site)
    async with CelerySessionLocal() as db:
        raw = {"status": 20, "statusCategory": 2}
        await _change(f.device, db, status="adopting", device_metadata=raw)
        await db.commit()
        f.turn = await controller_slot_key_for(db, f.controller)
    yield f
    async with CelerySessionLocal() as db:
        await db.execute(
            delete(AdapterPendingChange).where(AdapterPendingChange.organization_id == f.org)
        )
        await db.commit()


async def _from_its_page(f: Any, page: str, *, forget: bool = False) -> Any:
    """What the page answers: the reply, or the status and the text of a refusal. It adopts
    the device, or has it forgotten."""
    user = CurrentUser(
        user=User(id=uuid4(), organization_id=f.org, role="org_admin", email="a@example.test"),
        permissions=["*"],
        scoped=False,
    )
    async with CelerySessionLocal() as session:
        try:
            if forget and page == "device":
                return await devices.forget_device(f.device, user, session, confirm=True)
            if forget:
                return await access_points.forget_ap(str(f.device), True, session, user)
            if page == "device":
                return await devices.adopt_device(f.device, user, session)
            return await access_points.adopt_ap(str(f.device), session, user)
        except HTTPException as refused:
            return refused.status_code, refused.detail


async def _beside(
    f: Any,
    page: str | Callable[[], Awaitable[Any]],
    does: Callable[[AsyncSession], Awaitable[Any]],
) -> Any:
    """The page's answer, when somebody who has the controller's turn does ``does`` while the
    page waits for that turn."""
    # In a task of its own: the page's would take the turn for its own else.
    lease = await asyncio.create_task(
        device_slot.device_slots.acquire(f.turn, "a batch", ttl=10 * LIMIT, wait=LIMIT)
    )
    assert lease is not None
    asks = asyncio.ensure_future(_from_its_page(f, page) if isinstance(page, str) else page())
    try:
        await asyncio.wait_for(f.asked_for_the_turn.wait(), LIMIT)
        async with CelerySessionLocal() as batch:
            await _limited(batch)
            await does(batch)
            await batch.commit()
    finally:
        await device_slot.device_slots.arelease(lease)
        done = await asyncio.wait_for(asyncio.gather(asks, return_exceptions=True), PAGE_WAITS)
    return done[0]


@pytest.mark.parametrize("page", ["device", "access point"])
async def test_a_page_that_waits_for_the_turn_does_not_hold_the_device(
    waiting: Any, page: str
) -> None:
    """A batch adopts the device beside its page. The batch had the turn and waited for the
    row, and the page had the row and waited for the turn. Adopted once, all the same."""
    f = waiting

    answer = await _beside(f, page, lambda batch: ztp.note_adopted(batch, Device.id == f.device))

    assert answer == (409, "Device already adopted")
    assert f.sent == []


@pytest.mark.parametrize(
    ("meanwhile", "answers", "sent"),
    [
        ("read by the status sync", "Adoption initiated for Keep original name", 1),
        ("moved to another controller", "The device was just moved to another controller", 0),
        ("moved to another site", "The device was just moved to another controller", 0),
        ("deleted", "Device not found", 0),
    ],
)
async def test_a_page_looks_at_the_device_again_once_it_has_the_turn(
    waiting: Any, meanwhile: str, answers: str, sent: int
) -> None:
    """Its adapter was made for the controller and the site that the page had shown, and the
    user's rights were asked for that site."""
    f = waiting
    does = {
        "read by the status sync": lambda _db: asyncio.wait_for(
            sync._write_device_statuses({f.device: {"status": "adopting"}}), LOCK_LIMIT
        ),
        "moved to another controller": lambda db: _change(f.device, db, controller_id=f.peer),
        "moved to another site": lambda db: _change(f.device, db, site_id=f.sibling),
        "deleted": lambda db: _change(f.device, db, deleted_at=func.now()),
    }[meanwhile]

    answer = await _beside(f, "device", does)

    said = answer["message"] if isinstance(answer, dict) else answer[1]
    assert said.startswith(answers)
    assert f.sent == [f.mac] * sent


async def test_two_pages_at_once_adopt_the_device_once(waiting: Any) -> None:
    """The one that comes second waits for what the first one stores after its turn."""
    f = waiting

    both = asyncio.gather(_from_its_page(f, "device"), _from_its_page(f, "access point"))
    answers = await asyncio.wait_for(both, PAGE_WAITS)

    assert (409, "Device already adopted") in answers
    assert f.sent == [f.mac]


async def _waits_or_ends(run: asyncio.Task[Any], for_whom: int) -> str:
    """Whether ``run`` ends, or comes to wait for the transaction of that process."""
    blocked = text("SELECT count(*) FROM pg_stat_activity WHERE :pid = ANY(pg_blocking_pids(pid))")
    async with CelerySessionLocal() as watch, asyncio.timeout(LIMIT):
        while not run.done():
            if await watch.scalar(blocked, {"pid": for_whom}):
                return "waits"
            await watch.rollback()
            await asyncio.sleep(0.05)
    return "ended"


async def _a_job_adopts(f: Any) -> dict[str, Any]:
    """What a job's step answers that adopts the device."""
    job = SimpleNamespace(id=uuid4(), organization_id=f.org, triggered_by="manual")
    async with CelerySessionLocal() as worker:
        device = await worker.get(Device, f.device)
        return await ztp.AdoptionOrchestrator()._step_adopt(device, job, worker)


async def test_a_job_waits_for_what_a_page_stores_after_its_turn(waiting: Any) -> None:
    """The page gives the turn back before it commits. A job that got the turn then did not
    see that the device was adopted, and sent a second adoption."""
    f = waiting
    async with CelerySessionLocal() as page:
        pid = await _limited(page)
        await ztp.note_adopted(page, Device.id == f.device)
        job = asyncio.create_task(_a_job_adopts(f))
        try:
            first = await _waits_or_ends(job, pid)
        finally:
            await page.commit()
            ended = await asyncio.wait_for(job, LIMIT)

    assert (first, ended["error"]) == ("waits", ztp.ADOPTED_BY_HAND)
    assert f.sent == []


@pytest.mark.parametrize("page", ["device", "access point"])
async def test_a_job_does_not_adopt_a_device_that_was_just_forgotten(
    waiting: Any, monkeypatch: pytest.MonkeyPatch, page: str
) -> None:
    """The page gave the turn back and locked the row only after that, to store that the
    device was forgotten. A job that waited for the turn adopted the device in between."""
    f = waiting
    module = devices if page == "device" else access_points
    note = module.note_forgotten
    first: list[str] = []

    async def _a_job_that_waits() -> dict[str, Any]:
        await f.forgets.wait()
        return await _a_job_adopts(f)

    job = asyncio.create_task(_a_job_that_waits())

    async def _once_the_job_had_its_turn(session: AsyncSession, *which: Any) -> None:
        pid = await session.scalar(text("SELECT pg_backend_pid()"))
        first.append(await _waits_or_ends(job, int(pid or 0)))
        await note(session, *which)

    monkeypatch.setattr(module, "note_forgotten", _once_the_job_had_its_turn)

    answer = await asyncio.wait_for(_from_its_page(f, page, forget=True), 3 * LIMIT)
    ended = await asyncio.wait_for(job, LIMIT)

    assert answer["success"] is True
    assert f.sent == []
    assert (first, ended["error"]) == (["waits"], ztp.FORGOTTEN)


async def test_a_page_forgets_nothing_on_a_controller_that_the_device_left(waiting: Any) -> None:
    """It was moved while the page waited for the turn of the one it had been on."""
    f = waiting

    async def _forgets() -> Any:
        return await _from_its_page(f, "device", forget=True)

    answer = await _beside(f, _forgets, lambda db: _change(f.device, db, controller_id=f.peer))

    assert answer == (409, ztp.MOVED_MEANWHILE)
    assert not f.forgets.is_set()


async def test_a_job_does_not_hold_the_device_while_its_controller_answers(waiting: Any) -> None:
    """E834: the row that the job had looked at was locked for as long as that took, and who
    renamed the device meanwhile waited for the controller."""
    f = waiting
    adopt = f.adapter.adopt_device
    renamed = update(Device).where(Device.id == f.device).values(name="Renamed meanwhile")

    async def _slowly(mac: str) -> AdapterResult:
        async with CelerySessionLocal() as somebody:
            await somebody.execute(text("SET LOCAL lock_timeout = '2s'"))
            await somebody.execute(renamed)
            await somebody.commit()
        return await adopt(mac)

    f.adapter.adopt_device = _slowly

    done = await asyncio.wait_for(_a_job_adopts(f), 2 * LIMIT)

    assert done == {"success": True}
    assert f.sent == [f.mac]
    assert await names_of(f.controller) == ["Renamed meanwhile"]


async def test_a_discovery_and_a_batch_do_not_wait_for_each_other(
    inventory: Any,  # noqa: F811
) -> None:
    """A batch of another controller that lists the same two devices has locked the first and
    comes to the second. The discovery had locked that one and waited for the first: the
    database ended one of them."""
    f = inventory
    await seed_device(f, f.controller, f.site)
    second = another(f)
    f.devices.append(second)
    async with CelerySessionLocal() as db:
        db.add(
            Device(
                name="Second device",
                site_id=f.site,
                controller_id=f.controller,
                mac_address=second.mac_address,
                device_type="access_point",
                status="offline",
            )
        )
        await db.commit()

    async with CelerySessionLocal() as batch:
        pid = await _limited(batch)
        await ztp.note_adopted(batch, Device.id == f.device)
        await batch.flush()
        run = asyncio.create_task(
            discovery._discover_devices_for_controller_impl(str(f.controller))
        )
        first = await _waits_or_ends(run, pid)

        async def goes_on() -> str:
            await ztp.note_adopted(batch, Device.mac_address == second.mac_address)
            await batch.commit()
            return "adopted"

        both = asyncio.gather(goes_on(), run, return_exceptions=True)
        adopted, found = await asyncio.wait_for(both, 2 * LIMIT)

    assert adopted == "adopted"
    assert isinstance(found, dict) and found["success"] is True, found
    assert first == "ended"
    # The next run stores what this one left out.
    await discovery._discover_devices_for_controller_impl(str(f.controller))
    async with CelerySessionLocal() as db:
        seen = select(Device.model, Device.is_adopted).where(Device.controller_id == f.controller)
        assert (await db.execute(seen)).all() == [("fixture", True)] * 2


async def test_two_discoveries_store_the_same_new_devices(
    inventory: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E834: two controllers list the same two new devices, each in its own order. Each run
    had stored one and waited for the other one's: the database ended one of the two
    statements, and that run left the device out."""
    f = inventory
    both = [f.devices[0], another(f)]
    lists = {f.controller: both, f.peer: both[::-1]}
    async with CelerySessionLocal() as db:
        await db.execute(  # a turn of its own
            update(Controller).where(Controller.id == f.peer).values(host="127.0.0.2")
        )
        await db.commit()

    class _Lists:
        def __init__(self, controller: Any, *_args: Any, **_kwargs: Any) -> None:
            self.controller = controller.id

        async def __aenter__(self) -> _Lists:
            return self

        async def __aexit__(self, *_exc: object) -> bool:
            return False

        async def discover_devices(self) -> list[Any]:
            return [replace(device) for device in lists[self.controller]]

    stored: set[str] = set()
    blocked = text(
        "SELECT count(*) FROM pg_stat_activity WHERE cardinality(pg_blocking_pids(pid)) > 0"
    )

    async def _stored_one(_rules: Any, device: Device, _session: Any) -> None:
        """A run goes on to its second device when the other one has stored its first, too, or
        waits for this run."""
        controller_id = str(device.controller_id)
        if controller_id in stored:
            return
        stored.add(controller_id)
        async with CelerySessionLocal() as watch, asyncio.timeout(LIMIT):
            while len(stored) < 2 and not await watch.scalar(blocked):
                await watch.rollback()
                await asyncio.sleep(0.05)

    monkeypatch.setattr(discovery, "build_adapter_for_controller", _Lists)
    monkeypatch.setattr(ztp.ZTPEngine, "evaluate_device", _stored_one)
    refused: list[Any] = []
    monkeypatch.setattr(discovery, "_left_out", lambda _id, exc: refused.append(exc.orig.sqlstate))

    runs = [discovery._discover_devices_for_controller_impl(str(c)) for c in lists]
    found = await asyncio.wait_for(asyncio.gather(*runs), 3 * LIMIT)

    assert refused == []  # 40P01, a deadlock, it was
    counts = sorted((run["devices_created"], run["devices_updated"]) for run in found)
    assert counts == [(0, 2), (2, 0)]


@pytest.mark.parametrize(
    ("since", "spelled"),
    [
        ("before the run", "as devices are"),
        ("before the run", "in lower case"),
        ("during the run", "as devices are"),
    ],
)
async def test_a_discovery_leaves_out_a_device_that_is_being_changed(
    inventory: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    since: str,
    spelled: str,
) -> None:
    """During the run: another controller's run has stored it since this one looked, and its
    page adopts it, with the row locked. And the discovery made a second device of one whose
    MAC address is stored in another spelling."""
    f = inventory
    f.devices.append(another(f))
    async with CelerySessionLocal() as other:

        async def another_one_changes_it() -> None:
            await seed_device(f, f.controller, f.site)
            if spelled == "in lower case":
                async with CelerySessionLocal() as db:
                    await _change(f.device, db, mac_address=f.mac.lower())
                    await db.commit()
            await other.execute(select(Device.id).where(Device.id == f.device).with_for_update())
            if since == "before the run":
                await _change(f.device, other, status="adopting")

        pid = await _limited(other)
        if since == "before the run":
            await another_one_changes_it()
        else:
            _after_the_first_look(monkeypatch, another_one_changes_it)
        run = asyncio.create_task(
            discovery._discover_devices_for_controller_impl(str(f.controller))
        )
        first = await _waits_or_ends(run, pid)
        await other.commit()
        found = await asyncio.wait_for(run, LIMIT)

    assert first == "ended" and found["success"] is True
    assert await names_of(f.controller) == ["Keep original name", "Second device"]


def _after_the_first_look(
    monkeypatch: pytest.MonkeyPatch, does: Callable[[], Awaitable[None]]
) -> None:
    """``does`` comes right after the discovery asked which MAC addresses it knows."""
    did: list[bool] = []
    execute = AsyncSession.execute

    async def then(self: AsyncSession, statement: Any, *args: Any, **kwargs: Any) -> Any:
        result = await execute(self, statement, *args, **kwargs)
        if not did and str(statement).startswith("SELECT devices.devices.mac_address"):
            did.append(True)
            await does()
        return result

    monkeypatch.setattr(AsyncSession, "execute", then)
