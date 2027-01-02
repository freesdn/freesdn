# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Cross-cutting "approved staged-apply window" signal for adapter clients.

``AdapterStagingService.apply_change`` opens this window around the actual live
controller write — *after* its own ``ADAPTER_READ_ONLY`` + ``force`` gate. Adapter
clients that refuse writes while read-only mode is engaged (currently the Omada
client, whose client layer historically had no such gate) consult
``in_apply_window()`` so that a sanctioned staged apply is permitted even while
read-only mode is on, whereas any *direct* (un-staged) write attempt outside the
window is refused.

The window is task-local (``contextvars``), so a staged apply running in one task
never relaxes the gate for a concurrent direct-endpoint call in another task.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import dataclasses
from collections import Counter
from collections.abc import Awaitable, Callable, Iterator
from typing import Literal
from uuid import UUID

_apply_window: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "adapter_apply_window", default=False
)


def in_apply_window() -> bool:
    """True when the current task is executing an approved staged apply."""
    return _apply_window.get()


# Appended to a read-only refusal when the caller sent force=true, so the
# operator learns why their explicit opt-in did not get through.
FORCE_DOES_NOT_LIFT_READ_ONLY = " force=true alone does not lift read-only mode."


def read_only_refuses_write(read_only: bool) -> bool:
    """The one read-only rule every adapter write gate applies.

    While ``ADAPTER_READ_ONLY`` is on, a device write is refused unless it runs
    inside an approved staged apply (:func:`apply_window`). ``force=True`` does
    NOT lift the lock. It is the explicit-intent flag for read-write mode, and
    several callers send it unconditionally (the camera API, the hypervisor
    power/clone/migrate buttons, the distribution engine's MikroTik
    entrypoints), so letting it open the lock made monitor-only mode
    meaningless: a "read-only" install still rebooted cameras and stopped VMs.

    ``AdapterStagingService.apply_change`` refuses outright while read-only is
    on and only then opens the window, so in practice the window matters only
    when the runtime toggle flips mid-apply. Non-mutating POSTs (OPNsense
    search/get, MikroTik and pfSense ping/traceroute/DNS) are classified as
    reads by each client and never reach this rule.
    """
    return read_only and not in_apply_window()


def refuse_live_action_in_read_only(action: str, *, adapter_id: str | None = None) -> None:
    """Refuse a live device action while read-only mode is on, before any device is
    contacted: a PTZ move or preset, a patrol, two-way audio, call control.

    They change no stored configuration, and used to keep working in read-only mode
    when the caller passed ``force=True`` (the camera and VoIP APIs always did). The
    project's rule (2026-12-12): read-only mode stops every device action, live ones
    too, and ``force`` never lifts it. A live action is never part of a staged apply,
    so an apply window does not open it either."""
    from app.adapters.exceptions import AdapterReadOnlyError
    from app.core.runtime_flags import is_adapter_read_only

    if is_adapter_read_only():
        raise AdapterReadOnlyError(
            f"Read-only mode is on: {action} refused. Live device actions are refused "
            "too; turn read-only mode off to use them.",
            adapter_id=adapter_id,
        )


def is_ptz_stop(action: object) -> bool:
    """Whether a PTZ command is a stop, the one live action read-only mode lets through
    (decided 2026-12-17 night, SORT row 74): it ends a move started before the switch was
    turned on and changes nothing lasting. Moves, presets, patrols, two-way audio and
    call control stay refused. Spelled as the adapters read it (``action.lower()``)."""
    return isinstance(action, str) and action.lower() == "stop"


async def refuse_live_action_now(action: str, *, adapter_id: str | None = None) -> None:
    """``refuse_live_action_in_read_only`` on the switch as it is now: read again first,
    Postgres included, so a live action is refused at once in every process once the
    switch is turned on (RO-1). The switch's lock is held first, until the action's
    scope ends (``live_action_scope``): read-only mode turned on after this check
    waits for the action (RO-2)."""
    from app.core.controller_reach import hold_switch_for_live_action
    from app.core.runtime_flags import refresh_adapter_read_only

    await hold_switch_for_live_action()
    await refresh_adapter_read_only()
    refuse_live_action_in_read_only(action, adapter_id=adapter_id)


@contextlib.contextmanager
def apply_window() -> Iterator[None]:
    """Mark the current task as inside an approved staged apply.

    Synchronous context manager: it only sets/resets a contextvar, so it wraps an
    ``await`` correctly (the value propagates across awaits within the same task).
    """
    token = _apply_window.set(True)
    try:
        yield
    finally:
        _apply_window.reset(token)


@dataclasses.dataclass
class DeviceWriteLedger:
    """What the device answered to the writes of one staged apply.

    The clients of the gateways and controllers a change group reaches (OPNsense,
    pfSense, RouterOS, OpenWrt, Omada, UniFi), and those of the hypervisors, storage,
    cameras and phones (Proxmox, TrueNAS, Hikvision, ONVIF, Grandstream, FreePBX; row
    142: their writes were not counted, so a camera's preset save that timed out was
    recorded failed) count each write they send while a
    staged apply is open: ``accepted`` the device answered as done, ``refused`` it
    answered with a refusal (or never received), ``lost`` it may have made without
    an answer that says so. An adapter method that makes several writes can report
    one failure after the device took the first; the staging chokepoint reads this
    instead of the adapter's word for it.

    ``sent_to``: how many of those the device took, or may have, went to which path. A
    configuration history names its saves by that (OPNsense). ``change_id``: the staged
    row being applied. ``load_unsettled``: how the firewall load it sent ended is not on
    record, as FreeSDN was stopped meanwhile or its database failed (E877).
    """

    accepted: int = 0
    refused: int = 0
    lost: int = 0
    sent_to: Counter[str] = dataclasses.field(default_factory=Counter)
    change_id: UUID | None = None
    load_unsettled: bool = False

    def took_any(self) -> bool:
        """The device took a write of this apply, or may have."""
        return bool(self.accepted or self.lost)

    def describe(self) -> str:
        parts = []
        if self.accepted:
            parts.append(f"the device accepted {self.accepted} write(s)")
        if self.lost:
            parts.append(f"{self.lost} write(s) went without an answer")
        return " and ".join(parts)


_write_ledger: contextvars.ContextVar[DeviceWriteLedger | None] = contextvars.ContextVar(
    "adapter_write_ledger", default=None
)
_counting_one: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "adapter_write_counting_one", default=False
)
_undo_budget: contextvars.ContextVar[list[int] | None] = contextvars.ContextVar(
    "adapter_write_undo_budget", default=None
)


@contextlib.contextmanager
def undoing_own_writes(count: int) -> Iterator[None]:
    """Deletes that remove what ``count`` earlier writes of this same apply made, and
    only that (a refused peer's tunnel interface deleted again): each one the device
    answered as done takes one of those writes off the ledger instead of adding one.
    An apply that put everything back is then the refusal it is, and the other side
    of a change group can be undone; it was counted as a device that took part of
    the change (gate 10, tracked Medium). A delete refused or left unanswered counts
    as any write does, and so does any write past ``count``."""
    token = _undo_budget.set([count])
    try:
        yield
    finally:
        _undo_budget.reset(token)


def writes_taken() -> int:
    """How many writes of the staged apply that is open the device answered as done."""
    ledger = _write_ledger.get()
    return 0 if ledger is None else ledger.accepted


@contextlib.contextmanager
def putting_back(taken: int) -> Iterator[None]:
    """Writes that together put back what this same apply changed since the device had taken
    ``taken`` of its writes (:func:`writes_taken`), however many either took (E1065: a peer
    that pfSense changes in one write goes back in two, or the other way round). Once all
    of them are done the ledger is as it was then. When one is refused, or raises, each
    counts as any write does."""
    yield
    ledger = _write_ledger.get()
    if ledger is not None:
        ledger.accepted = min(ledger.accepted, taken)


@contextlib.contextmanager
def counting_device_writes(change_id: UUID | None = None) -> Iterator[DeviceWriteLedger]:
    """Count the device writes of the staged apply this wraps (task-local)."""
    ledger = DeviceWriteLedger(change_id=change_id)
    token = _write_ledger.set(ledger)
    try:
        yield ledger
    finally:
        _write_ledger.reset(token)


def open_write_ledger() -> DeviceWriteLedger | None:
    """The writes of the staged apply that is open, so far."""
    return _write_ledger.get()


def device_took_a_write() -> bool:
    """Whether the device took, or may have taken, a write of the staged apply that is open."""
    ledger = _write_ledger.get()
    return ledger is not None and ledger.took_any()


def answered_as_refused() -> None:
    """The write just counted was answered with a refusal in its body: it made nothing.

    OPNsense answers a backup it does not have 200 with ``status`` ``not_found``; the
    count took that answer for a write the device made, and the refusal was answered as
    a change whose outcome is unknown (CI, 12-18). Call it only for an answer that says
    nothing was made, right after the write it answers."""
    ledger = _write_ledger.get()
    if ledger is None or _counting_one.get() or ledger.accepted <= 0:
        return
    ledger.accepted -= 1
    ledger.refused += 1


#: How a write's answer counts: made, refused, or possibly made with no answer saying so.
WriteVerdict = Literal["accepted", "refused", "lost"]


def http_answer_verdict(status: int) -> WriteVerdict:
    """How a device's HTTP status for a write counts, for a client that returns the
    answer instead of raising on it (Hikvision): a 2xx made it, a 4xx says no, and a
    redirect or a server error may come after the write was made (``_an_answer``)."""
    if 200 <= status < 300:
        return "accepted"
    if 400 <= status < 500:
        return "refused"
    return "lost"


def write_refused(exc: BaseException) -> bool:
    """Whether a write that raised ``exc`` was not made: the client's own error for
    an answer it read, or a request that never left. Anything else (a reply it
    could not parse, a connection that closed after the request left) leaves it
    unknown whether the device made it."""
    from app.adapters.base import answer_lost
    from app.adapters.exceptions import AdapterConnectionError, AdapterTimeoutError
    from app.services.adapter_staging import never_sent

    if answer_lost(exc):
        return False
    if never_sent(exc) or _no_connection_made(exc):
        return True
    if isinstance(exc, AdapterTimeoutError):
        return False
    if isinstance(exc, AdapterConnectionError):
        # A client's own check before sending (a breaker open, no session) wraps
        # nothing, and one that wraps the device's answer (an HTTP status) is a
        # refusal; one that wraps anything else is a failure after it sent.
        return all(_an_answer(cause) for cause in _causes(exc))
    return _an_answer(exc)


def _causes(exc: BaseException) -> Iterator[BaseException]:
    """What ``exc`` was raised from, and what that was raised from: the clients
    wrap a transport failure with ``from``."""
    seen = {id(exc)}
    cur = exc.__cause__
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        yield cur
        cur = cur.__cause__


#: urllib3's connect-phase failures, inside the ``requests`` error the ONVIF client
#: (zeep) raises: the request never left.
_URLLIB3_NOT_CONNECTED = frozenset(
    {"NewConnectionError", "ConnectTimeoutError", "NameResolutionError"}
)


def _no_connection_made(exc: BaseException) -> bool:
    """Whether ``exc`` is ``requests`` failing to connect (camera off, port closed):
    urllib3's own error sits behind it, as a cause, a context or the ``reason`` of
    the ``MaxRetryError`` it was given."""
    seen: set[int] = set()
    todo: list[BaseException] = [exc]
    while todo:
        cur = todo.pop()
        if id(cur) in seen:
            continue
        seen.add(id(cur))
        if any(
            cls.__name__ in _URLLIB3_NOT_CONNECTED and cls.__module__.startswith("urllib3")
            for cls in type(cur).__mro__
        ):
            return True
        nxt = [cur.__cause__, cur.__context__, getattr(cur, "reason", None)]
        nxt += [a for a in getattr(cur, "args", ()) if isinstance(a, BaseException)]
        todo.extend(e for e in nxt if isinstance(e, BaseException))
    return False


def _zeep_error(exc: BaseException, name: str) -> bool:
    return any(
        cls.__name__ == name and cls.__module__.startswith("zeep") for cls in type(exc).__mro__
    )


def _onvif_wrapped(exc: BaseException) -> BaseException | None:
    """What onvif-zeep's ``ONVIFError`` wraps, or None. Every ONVIF service call
    raises it from inside the ``except`` that caught what zeep raised (a SOAP fault,
    an HTTP error), and keeps that only as its context: the camera's refusal was
    counted as a write that may have been made (SORT E81)."""
    if not any(
        cls.__name__ == "ONVIFError" and cls.__module__.startswith("onvif")
        for cls in type(exc).__mro__
    ):
        return None
    return exc.__cause__ or exc.__context__


def _an_answer(exc: BaseException) -> bool:
    from app.adapters.exceptions import AdapterConnectionError, AdapterError, AdapterTimeoutError

    wrapped = _onvif_wrapped(exc)
    if wrapped is not None:
        return write_refused(wrapped)
    if _zeep_error(exc, "Fault"):
        # A SOAP fault is the camera's answer: it refused the call (ONVIF).
        return True
    if _zeep_error(exc, "TransportError"):
        code = getattr(exc, "status_code", None)
        return isinstance(code, int) and 400 <= code < 500
    if {cls.__name__ for cls in type(exc).__mro__} & {"HTTPStatusError", "ClientResponseError"}:
        # The device's answer: a 4xx says no; a redirect or a server error may come
        # after the write was made.
        response = getattr(exc, "response", None)
        code = getattr(response, "status_code", None) if response is not None else None
        if code is None:
            code = getattr(exc, "status", None)
        return isinstance(code, int) and 400 <= code < 500
    if isinstance(exc, (AdapterConnectionError, AdapterTimeoutError)):
        return write_refused(exc)
    return isinstance(exc, AdapterError) or bool(getattr(type(exc), "client_error", False))


#: Set on the error of a read that failed inside a staged apply before it sent a
#: write the device took or may have taken (``count_device_read``).
NOTHING_SENT_MARK = "_freesdn_nothing_sent"


async def count_device_read[T](send: Awaitable[T]) -> T:
    """Await one read a client sends. Inside a staged apply that has sent no write the
    device took or may have taken, a read that fails is marked (``NOTHING_SENT_MARK``):
    its lost answer was the read's, so nothing of the change is unknown. Omada reads
    the object a whole PATCH is merged onto first, and a read that timed out made the
    change one whose outcome was left unknown though nothing was sent (12-17 evening
    logic review, Medium). A read from inside a counted write is that write's."""
    ledger = _write_ledger.get()
    if ledger is None or ledger.took_any() or _counting_one.get():
        return await send
    try:
        return await send
    except Exception as exc:
        with contextlib.suppress(AttributeError, TypeError):
            setattr(exc, NOTHING_SENT_MARK, True)
        raise


def nothing_sent(exc: BaseException) -> bool:
    """Whether ``exc`` is that of a read that failed (``count_device_read``), or was raised
    from one, in a staged apply that has still sent no write the device took or may have
    taken: whatever the read was for, the device is as it was."""
    ledger = _write_ledger.get()
    return (
        ledger is not None
        and not ledger.took_any()
        and any(getattr(e, NOTHING_SENT_MARK, False) is True for e in (exc, *_causes(exc)))
    )


async def count_device_write[T](
    send: Awaitable[T], judge: Callable[[T], WriteVerdict] | None = None, path: str | None = None
) -> T:
    """Await one write a client sends, counting its answer in the open ledger.

    Outside a staged apply this only awaits ``send``. A write a client sends from
    inside another counted one (a re-login retry) is counted once, by the outer.
    ``judge`` reads an answer the client returns rather than raises on (an HTTP
    response, ``http_answer_verdict``); without it an answer is a write made. ``path``:
    where it goes, for a device whose history names that (``sent_to``).
    """
    ledger = _write_ledger.get()
    if ledger is None or _counting_one.get():
        return await send
    token = _counting_one.set(True)
    try:
        answer = await send
    except (Exception, asyncio.CancelledError) as exc:
        # One stopped while the device had it may have been made as well (E708).
        if write_refused(exc):
            ledger.refused += 1
        else:
            ledger.lost += 1
            if path is not None:
                ledger.sent_to[path] += 1
        raise
    finally:
        _counting_one.reset(token)
    verdict = judge(answer) if judge is not None else "accepted"
    if verdict == "refused":
        ledger.refused += 1
        return answer
    if path is not None:
        ledger.sent_to[path] += 1
    if verdict == "lost":
        ledger.lost += 1
        return answer
    budget = _undo_budget.get()
    if budget is not None and budget[0] > 0 and ledger.accepted > 0:
        budget[0] -= 1
        ledger.accepted -= 1
    else:
        ledger.accepted += 1
    return answer
