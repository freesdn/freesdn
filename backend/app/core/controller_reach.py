# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A change to how a controller is reached never meets a write being sent to it (US-2).

A staged write's adapter is built from the controller as its operation (the API
request or the Celery task) loaded it, and the write is sent after the device's turn.
Two things keep it from going where the settings no longer point:

- Every controller row carries ``reach_revision``, raised by the save that changes
  how it is reached (``app/models/core.py``). The operation records the revision of
  each controller as it first loaded it; after its turn the write reads the revision
  stored now and refuses (409, nothing sent) when they differ, or the row is gone.
- A save that changes how a controller is reached takes the controller's lock
  exclusively until it commits; a write holds the same lock shared from its check to
  the end of its send. So a write never checks while such a save is uncommitted, and
  a save made while a write is on its way is refused (503, nothing saved; save again
  when the send is over). Writes to one controller share the lock and do not wait for
  each other.

Every save of a controller row takes its locks in one order: the row (as the config
import does when it reads the row to replace it), then the advisory lock, which it
only tries: a save holding the row must not wait for a send, whose applier may read
that row (the Proxmox one, FOR SHARE) while the database sees no wait through the
write's separate hold. A write waits for an uncommitted save up
to ``DEVICE_WRITE_SLOT_WAIT_SECONDS``; its hold (its own connection, which a pooler
may queue on the first query, its queries and its lock) has one deadline, at least
``_HOLD_SETUP_FLOOR`` seconds. Each answers 503 and changes nothing when it runs out.
A save of the operation's own is told by its transaction (PostgreSQL's virtual
transaction id), not its connection, which serves other transactions after it.

The same hold keeps read-only mode from turning on under a write (RO-2):
every device write, a gateway's and a live action
included, holds the switch's lock shared from before its read-only check to the end
of its send. Turning the switch on commits it first, so a write that checks after
that is refused, then takes the lock exclusively, which waits for every write that
checked before (``wait_for_writes_in_flight``).
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

logger = logging.getLogger(__name__)

#: The advisory-lock space of "how a controller is reached" (two-key form, with
#: ``hashtext`` of the controller id as the second key).
LOCK_SPACE = 1179796801

#: The advisory-lock space of the read-only switch (two-key form, key 0): held shared
#: by every write from its read-only check to the end of its send, exclusively by the
#: switch turning on (RO-2).
SWITCH_LOCK_SPACE = 1179796802
_SWITCH_PARAMS = {"space": SWITCH_LOCK_SPACE}

#: The answer (409, nothing sent) to a write whose controller changed how it is
#: reached since its operation loaded it (``_refuse_stale_controller``), or whose
#: operation's own change to it is still uncommitted after the claim
#: (``hold_for_write(refuse_own_save=True)``).
STALE_CONTROLLER_DETAIL = (
    "The device's settings were changed while this change waited for its "
    "turn, so nothing was sent. Apply it again."
)

#: The least time a write's hold may take to set up, even with no wait for the device.
_HOLD_SETUP_FLOOR = 2.0

#: What a request may take in all: nginx answers 504 after 60 seconds (its
#: ``proxy_read_timeout``), and nobody reads what comes later (E587).
REQUEST_SECONDS = 55.0

#: How long a hold keeps its own transaction alive at most (``ReachHold``): past the
#: longest send there is (a large file to Proxmox, two hours), so a hold never
#: released is not kept open for good.
_HOLD_KEEPALIVE_LIMIT = 3 * 3600.0


@dataclass
class Operation:
    """One request or task: the reach revision of each controller as it first loaded
    it, the controllers it is sending a write to now, and the database transaction
    (virtual transaction id) of its latest save of each controller under the lock.
    ``arrived`` is when a request came in, on the event loop's clock; None for a task."""

    seen: dict[UUID, int] = field(default_factory=dict)
    sending: dict[UUID, int] = field(default_factory=dict)
    saving: dict[UUID, str] = field(default_factory=dict)
    arrived: float | None = None


operation_var: ContextVar[Operation | None] = ContextVar("freesdn_operation", default=None)


def begin_operation(*, arrived: float | None = None) -> Token[Operation | None]:
    """An operation begins (the request middleware, the task hook); reset the returned
    token when it ends."""
    return operation_var.set(Operation(arrived=arrived))


def request_time_left() -> float | None:
    """Seconds this request may still take (``REQUEST_SECONDS``), None outside a request."""
    operation = operation_var.get()
    if operation is None or operation.arrived is None:
        return None
    return operation.arrived + REQUEST_SECONDS - asyncio.get_running_loop().time()


def record_seen(controller_id: UUID | None, revision: int | None) -> None:
    """The operation loaded this controller at ``revision``: the first load counts."""
    operation = operation_var.get()
    if operation is not None and controller_id is not None and revision is not None:
        operation.seen.setdefault(controller_id, revision)


def _params(controller_id: UUID) -> dict[str, Any]:
    return {"space": LOCK_SPACE, "key": str(controller_id)}


def lock_wait_lost(exc: DBAPIError) -> bool:
    """A lock wait that ran out (55P03) or ended in a deadlock (40P01)."""
    said = str(exc).lower()
    return (
        getattr(exc.orig, "sqlstate", None) in {"55P03", "40P01"}
        or "lock timeout" in said
        or "deadlock detected" in said
    )


class ControllerSaveBusyError(HTTPException):
    """503: the controller was being written to or saved, so nothing was saved."""

    def __init__(self, reason: str) -> None:
        super().__init__(
            status_code=503,
            detail=f"{reason}. Nothing was saved; save again in a few seconds.",
            headers={"Retry-After": "5"},
        )


@contextmanager
def save_locks() -> Iterator[None]:
    """A save's lock waits: the controller's row (as long as its UPDATE would have
    waited), then its advisory lock (``lock_for_save``). A wait that runs out, or a
    deadlock, answers 503: nothing is saved."""
    try:
        yield
    except DBAPIError as exc:
        if not lock_wait_lost(exc):
            raise
        raise ControllerSaveBusyError(
            "The controller is being changed or written to, so its settings were not saved"
        ) from exc


# The transaction a connection is in now (each holds a lock on its own virtual id).
_OWN_XACT = text(
    "SELECT virtualtransaction FROM pg_locks WHERE locktype = 'virtualxid'"
    " AND pid = pg_backend_pid() AND virtualxid = virtualtransaction"
)


def lock_for_save(connection: Any, controller_id: UUID) -> None:
    """Inside ``save_locks``, holding the controller's row: keep new writes to this
    controller off until the save commits. A write being sent to it now refuses the
    save at once (503, nothing saved) rather than keep it waiting with the row held.
    Skipped for a write's own save (its applier storing what the controller
    answered)."""
    operation = operation_var.get()
    if operation is not None and operation.sending.get(controller_id):
        return
    taken = connection.execute(
        text("SELECT pg_try_advisory_xact_lock(:space, hashtext(:key))"),
        _params(controller_id),
    ).scalar_one()
    if not taken:
        raise ControllerSaveBusyError(
            "A change is being sent to the controller, so its settings were not saved"
        )
    if operation is not None:
        operation.saving[controller_id] = connection.execute(_OWN_XACT).scalar_one()


# The transactions holding a controller's lock exclusively: saves not yet committed.
_SAVE_HOLDERS = text(
    "SELECT virtualtransaction FROM pg_locks WHERE locktype = 'advisory'"
    " AND mode = 'ExclusiveLock'"
    " AND granted AND database = (SELECT oid FROM pg_database"
    " WHERE datname = current_database())"
    " AND classid = CAST(:space AS oid) AND objid = CAST(hashtext(:key) AS oid)"
    " AND objsubid = 2"
)


async def _own_xacts(controller_id: UUID, session: Any) -> set[str]:
    """The transaction of this operation's latest save of the controller, and the one
    the applying session is in now."""
    own: set[str] = set()
    operation = operation_var.get()
    if operation is not None and controller_id in operation.saving:
        own.add(operation.saving[controller_id])
    if session is not None:
        own.update((await session.execute(_OWN_XACT)).scalars())
    return own


async def _discard(connection: Any, *, broken: bool) -> None:
    """End a hold that was never handed out; a connection cut off mid-query (its
    deadline ran out) is not given back to the pool."""
    if connection is None:
        return
    try:
        if broken:
            await connection.invalidate()
        else:
            await connection.rollback()
    except Exception:
        logger.debug("Controller hold connection could not be reset", exc_info=True)
    try:
        await connection.close()
    except Exception:
        logger.debug("Controller hold connection already closed", exc_info=True)


class ReachHold:
    """A write's shared hold on the read-only switch's lock and, with a controller, on
    that controller's lock, until ``release``.

    Its transaction stays open for the whole send, and a pooler ends a client that
    sits idle in a transaction (PgBouncer's ``idle_transaction_timeout``, five
    minutes): its locks went with it, and a save could commit while the rest of a
    long send went out (row 70). The hold runs ``SELECT 1`` on its connection every
    ``KEEPALIVE_SECONDS`` until it is released, whatever the write is doing. A
    ``keep_alive`` block pings it too (it is tracked); the two take turns.
    """

    def __init__(self, connection: Any, controller_id: UUID | None) -> None:
        from app.core.transaction_keepalive import track

        self._connection = connection
        self._controller_id = controller_id
        #: False when only the switch is held (no controller, or its lock was the
        #: operation's own uncommitted save).
        self.holds_controller = controller_id is not None
        #: One query at a time on the hold's connection: its own beat, a
        #: ``keep_alive`` block's ping, its release.
        self._turn = asyncio.Lock()
        # Kept alive in this task's ``keep_alive`` blocks too (through ``execute``).
        track(self)
        self._beat: asyncio.Task[None] | None = None
        try:
            self._beat = asyncio.get_running_loop().create_task(self._keep_alive())
        except RuntimeError:  # no loop: nothing is sent from here
            self._beat = None
        self._operation = operation_var.get()
        if self._operation is not None and controller_id is not None:
            sending = self._operation.sending
            sending[controller_id] = sending.get(controller_id, 0) + 1

    async def execute(self, statement: Any) -> Any:
        """A query on the hold's connection, one at a time (a keep-alive ping)."""
        async with self._turn:
            return await self._connection.execute(statement)

    async def _keep_alive(self) -> None:
        from app.core import transaction_keepalive

        loop = asyncio.get_running_loop()
        until = loop.time() + _HOLD_KEEPALIVE_LIMIT
        while True:
            await asyncio.sleep(transaction_keepalive.KEEPALIVE_SECONDS)
            if loop.time() >= until:
                return
            try:
                await self.execute(text("SELECT 1"))
            except Exception:  # noqa: BLE001 - the send goes on; its release finds out
                logger.warning(
                    "Controller hold for %s could not be kept alive", self._controller_id
                )
                return

    def untrack_here(self) -> None:
        """Stop keeping this hold's transaction alive in the current context. A release
        made in a task of its own (``live_action_scope(release_apart=True)``) untracks it
        in that task's copy of the context only, and the task that held it kept the
        connection, to be pinged later while closed."""
        from app.core.transaction_keepalive import untrack

        untrack(self)

    async def release(self) -> None:
        from app.core.transaction_keepalive import untrack

        untrack(self)
        if self._beat is not None:
            self._beat.cancel()
            self._beat = None
        if self._operation is not None and self._controller_id is not None:
            sending = self._operation.sending
            left = sending.get(self._controller_id, 1) - 1
            if left > 0:
                sending[self._controller_id] = left
            else:
                sending.pop(self._controller_id, None)
        # The send is over and its outcome is recorded: a hold whose connection was
        # dropped meanwhile (a pooler's idle-transaction limit) has nothing left to free.
        try:
            async with self._turn:
                await self._connection.rollback()
        except Exception:
            logger.warning("Controller hold for %s ended with its connection", self._controller_id)
        finally:
            try:
                await self._connection.close()
            except Exception:
                logger.debug("Controller hold connection already closed", exc_info=True)


def _engine_of(bind: Any) -> Any:
    """The engine a hold opens its own connection from: the applying session's, or,
    with none (a live action), a connection of its own (``hold_engine``, not pooled);
    ``None`` for a bind with no database behind it (a test double)."""
    from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

    if isinstance(bind, AsyncConnection):
        return bind.engine
    if isinstance(bind, AsyncEngine):
        return bind
    if bind is None:
        from app.db import session as _db

        return _db.hold_engine
    return None


async def hold_for_write(
    controller_id: UUID | None,
    bind: Any = None,
    session: Any = None,
    *,
    switch: bool = True,
    refuse_own_save: bool = False,
) -> ReachHold | None:
    """Wait for a change being saved to how the controller is reached to commit, then
    hold further ones off until released. A save that stays uncommitted past the
    device-turn wait, or a hold not set up in time, refuses the write (503, nothing
    sent). ``bind`` is the applying
    session's engine or connection: the hold opens its own connection to the same
    database (``hold_engine`` when there is none). A session bound to
    anything else has no database behind it (a test double): there is nothing to
    hold, and ``None`` is returned. Nor is anything held when the save holding the
    controller is this operation's own, uncommitted (``session``: the applying
    session; or a save the operation made under the lock): that lock keeps every other
    save out already, and waiting for it would wait for this very operation.

    ``switch`` (RO-2): the read-only switch's lock is held shared too, taken first, so
    read-only mode turned on after the write's check waits for its send. A write takes
    it once, before its read-only check; without a controller (a gateway's write, a
    live action) the hold is the switch's alone. The hold says whether it holds the
    controller's lock (``holds_controller``).

    ``refuse_own_save``: the hold an apply takes after its claim's commit, which
    committed the applying session's own save. A lock still held by this
    operation's own save is then a save in another session, uncommitted: the
    write is refused (409, nothing sent; the revision check refuses it too while
    that save is uncommitted). Skipped, the write went out unheld when that save
    committed between the holders' query and the revision check and another
    save took the lock: sent while a foreign change was uncommitted (SORT row
    128, security review US-2). A lock the applying session's own open
    transaction holds is the writer's, so no other save can be open: not refused
    (a session whose commits are savepoints, as in a test, holds it so)."""
    from app.core.device_slot import DeviceWriteBusyError, _write_wait

    if controller_id is None and not switch:
        return None
    engine = _engine_of(bind)
    if engine is None:
        return None
    wait = _write_wait()
    connection: Any = None
    waiting_for = "switch"
    reach = controller_id is not None
    own_save_open = False
    held_here = False
    try:
        # One deadline for all of it: the apply holds a connection
        # already, so a pool used up by applies, or a pooler queueing the first query for
        # a server connection, refuses them in time; a zero wait still sets it up.
        async with asyncio.timeout(max(wait, _HOLD_SETUP_FLOOR)):
            connection = await engine.connect().start()
            await connection.begin()
            await connection.execute(
                text("SELECT set_config('lock_timeout', :v, true)"),
                {"v": f"{max(1, int(wait * 1000))}"},
            )
            if switch:
                await connection.execute(
                    text("SELECT pg_advisory_xact_lock_shared(:space, 0)"), _SWITCH_PARAMS
                )
            if controller_id is not None:
                waiting_for = "controller"
                holders = set(
                    (await connection.execute(_SAVE_HOLDERS, _params(controller_id))).scalars()
                )
                if holders and holders & await _own_xacts(controller_id, session):
                    reach = False
                    # Held by the applying session's own transaction, the lock is the
                    # writer's: only an own save open in another session is refused.
                    held_here = bool(
                        refuse_own_save
                        and session is not None
                        and holders & set((await session.execute(_OWN_XACT)).scalars())
                    )
                else:
                    await connection.execute(
                        text("SELECT pg_advisory_xact_lock_shared(:space, hashtext(:key))"),
                        _params(controller_id),
                    )
            if not reach and not switch:
                await _discard(connection, broken=False)
                if not refuse_own_save or held_here:
                    return None
                own_save_open = True
    except (TimeoutError, PoolTimeoutError) as exc:
        await _discard(connection, broken=True)
        raise DeviceWriteBusyError(
            "No database connection came free in time to hold the controller, so the change "
            "was not sent"
        ) from exc
    except DBAPIError as exc:
        await _discard(connection, broken=False)
        if not lock_wait_lost(exc):
            raise
        raise DeviceWriteBusyError(
            "Read-only mode is being turned on, so the change was not sent"
            if waiting_for == "switch"
            else "The controller's settings are being saved, so the change was not sent"
        ) from exc
    except BaseException:
        await _discard(connection, broken=True)
        raise
    if own_save_open:
        raise HTTPException(409, detail=STALE_CONTROLLER_DETAIL)
    return ReachHold(connection, controller_id if reach else None)


async def wait_for_writes_in_flight(seconds: float, bind: Any = None) -> bool:
    """Wait until every device write that read the read-only switch before now has
    finished its send (RO-2): take the switch's lock exclusively, then let it go. False
    when one is still being sent after ``seconds``."""
    engine = _engine_of(bind)
    if engine is None:
        return True
    connection: Any = None
    try:
        async with asyncio.timeout(seconds + _HOLD_SETUP_FLOOR):
            connection = await engine.connect().start()
            await connection.begin()
            await connection.execute(
                text("SELECT set_config('lock_timeout', :v, true)"),
                {"v": f"{max(1, int(seconds * 1000))}"},
            )
            await connection.execute(
                text("SELECT pg_advisory_xact_lock(:space, 0)"), _SWITCH_PARAMS
            )
    except (TimeoutError, PoolTimeoutError):
        await _discard(connection, broken=True)
        return False
    except DBAPIError as exc:
        await _discard(connection, broken=False)
        if lock_wait_lost(exc):
            return False
        raise
    except BaseException:
        await _discard(connection, broken=True)
        raise
    await _discard(connection, broken=False)
    return True


#: The live-action holds of the scope open now (``live_action_scope``).
_live_holds: ContextVar[list[ReachHold] | None] = ContextVar("freesdn_live_holds", default=None)


#: Live-action holds being let go apart (``live_action_scope(release_apart=True)``).
_RELEASING: set[asyncio.Task[None]] = set()


@asynccontextmanager
async def live_action_scope(*, release_apart: bool = False) -> AsyncIterator[None]:
    """The span of a live device action (a request, or the task step that sends it):
    the switch's hold ``hold_switch_for_live_action`` takes inside it is kept until it
    ends (RO-2). The request middleware opens one for every request; a task step that
    sends a live action opens its own.

    ``release_apart``: for a step whose outcome must not be lost on the way out (an
    automation's PTZ move): the holds are released in a task of their own once the
    scope ends, so a stop while they are handed back does not take the step's known
    result away (G03-4). Nothing is awaited on the way out then."""
    holds: list[ReachHold] = []
    token = _live_holds.set(holds)
    try:
        yield
    finally:
        _live_holds.reset(token)
        if release_apart:
            _release_apart(list(reversed(holds)))
        else:
            for hold in reversed(holds):
                await hold.release()


def _release_apart(holds: list[ReachHold]) -> None:
    """Release ``holds`` in order in a task of its own (``live_action_scope``); they
    stop being kept alive here first."""
    if not holds:
        return
    for hold in holds:
        hold.untrack_here()

    async def _release() -> None:
        for hold in holds:
            try:
                await hold.release()
            except Exception:  # noqa: BLE001 - the action that held it is decided
                logger.warning("A live action's hold could not be released", exc_info=True)

    task = asyncio.get_running_loop().create_task(_release())
    _RELEASING.add(task)
    task.add_done_callback(_RELEASING.discard)


async def hold_switch_for_live_action() -> None:
    """Before a live action's read-only check: hold the switch's lock until the scope
    ends, so read-only mode turned on after the check waits for the action. Once per
    scope; outside one (a script, a unit test) nothing is held."""
    holds = _live_holds.get()
    if holds is None or holds:
        return
    hold = await hold_for_write(None)
    if hold is not None:
        holds.append(hold)


@asynccontextmanager
async def live_action_hold() -> AsyncIterator[None]:
    """The switch held for one live action, from before its read-only check to its
    end (RO-2), wherever it runs. Inside a scope (a request) the hold is the scope's
    (``hold_switch_for_live_action``). Outside one, an automation's step or an event
    handler, nothing was held: read-only mode turned on after the action's check
    answered at once while the action went on to the device (SORT row 73). There
    the action opens a scope of its own, released apart: a stop while the hold is
    handed back does not take the action's known outcome away (G03-4)."""
    if _live_holds.get() is not None:
        await hold_switch_for_live_action()
        yield
        return
    async with live_action_scope(release_apart=True):
        await hold_switch_for_live_action()
        yield
