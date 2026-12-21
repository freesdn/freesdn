# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""SORT row 128 (security review US-2): the hold an apply takes after its claim.

The claim's commit committed the applying session's own save, so a controller lock still
held by the operation's own save is a save in another session, uncommitted. That hold
skipped the lock and the write went on to the revision check; a save committing in
between, with another request's save taking the lock, let the write out unheld while
that change was uncommitted. Asked to (``refuse_own_save``), the hold refuses it (409,
nothing sent). Database-free: the hold's connection and the applying session are
doubles that answer the two lock queries.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException

import app.core.controller_reach as reach

_OWN_SAVE = "5/9"
_FOREIGN_SAVE = "8/1"
_APPLYING = "7/2"


class _Result:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def scalars(self) -> Iterator[Any]:
        return iter(self._rows)

    def scalar_one(self) -> Any:
        return self._rows[0]


class _Connection:
    """The hold's own connection: the save holders it is told, and what it was sent."""

    def __init__(self, holders: list[str]) -> None:
        self.holders = holders
        self.sent: list[str] = []
        self.rolled_back = False
        self.closed = False
        self.invalidated = False

    async def begin(self) -> None:
        return None

    async def execute(self, statement: Any, params: Any = None) -> _Result:
        sql = str(statement)
        self.sent.append(sql)
        if "mode = 'ExclusiveLock'" in sql:
            return _Result(list(self.holders))
        return _Result([None])

    async def rollback(self) -> None:
        self.rolled_back = True

    async def close(self) -> None:
        self.closed = True

    async def invalidate(self) -> None:
        self.invalidated = True


class _Connect:
    def __init__(self, connection: _Connection) -> None:
        self._connection = connection

    async def start(self) -> _Connection:
        return self._connection


class _Engine:
    def __init__(self, connection: _Connection) -> None:
        self._connection = connection

    def connect(self) -> _Connect:
        return _Connect(self._connection)


class _ApplyingSession:
    """The applying session after its claim's commit: a new transaction of its own."""

    async def execute(self, _statement: Any) -> _Result:
        return _Result([_APPLYING])


@pytest.fixture
def own_save_elsewhere() -> Iterator[UUID]:
    """An operation whose latest save of the controller is in another session."""
    controller_id = uuid4()
    token = reach.begin_operation()
    operation = reach.operation_var.get()
    assert operation is not None
    operation.saving[controller_id] = _OWN_SAVE
    try:
        yield controller_id
    finally:
        reach.operation_var.reset(token)


def _engine(monkeypatch: pytest.MonkeyPatch, holders: list[str]) -> _Connection:
    connection = _Connection(holders)
    monkeypatch.setattr(reach, "_engine_of", lambda _bind: _Engine(connection))
    return connection


def _took_the_controller_lock(connection: _Connection) -> bool:
    return any("pg_advisory_xact_lock_shared(:space, hashtext" in s for s in connection.sent)


async def test_after_the_claim_an_own_save_still_open_elsewhere_refuses_the_write(
    monkeypatch: pytest.MonkeyPatch, own_save_elsewhere: UUID
) -> None:
    connection = _engine(monkeypatch, [_OWN_SAVE])

    with pytest.raises(HTTPException) as refused:
        await reach.hold_for_write(
            own_save_elsewhere,
            object(),
            _ApplyingSession(),
            switch=False,
            refuse_own_save=True,
        )

    assert refused.value.status_code == 409
    assert refused.value.detail == reach.STALE_CONTROLLER_DETAIL
    assert not _took_the_controller_lock(connection)
    # Handed back whole: nothing held, nothing cut off.
    assert connection.rolled_back and connection.closed and not connection.invalidated


async def test_after_the_claim_another_requests_save_is_waited_for_as_before(
    monkeypatch: pytest.MonkeyPatch, own_save_elsewhere: UUID
) -> None:
    connection = _engine(monkeypatch, [_FOREIGN_SAVE])

    hold = await reach.hold_for_write(
        own_save_elsewhere,
        object(),
        _ApplyingSession(),
        switch=False,
        refuse_own_save=True,
    )

    assert hold is not None and hold.holds_controller
    assert _took_the_controller_lock(connection)
    await hold.release()


async def test_before_the_claim_an_own_save_is_still_skipped(
    monkeypatch: pytest.MonkeyPatch, own_save_elsewhere: UUID
) -> None:
    """The first hold (no ``refuse_own_save``) keeps skipping the operation's own lock:
    the revision check answers that write, and the applying session's own save is
    committed by the claim."""
    connection = _engine(monkeypatch, [_OWN_SAVE])

    hold = await reach.hold_for_write(
        own_save_elsewhere, object(), _ApplyingSession(), switch=False
    )

    assert hold is None
    assert not _took_the_controller_lock(connection)
    assert connection.rolled_back and connection.closed


async def test_after_the_claim_the_applying_sessions_own_lock_is_not_refused(
    monkeypatch: pytest.MonkeyPatch, own_save_elsewhere: UUID
) -> None:
    """The lock held by the applying session's own open transaction is the writer's:
    no other save can be open, so it is skipped as before row 128, not refused. A
    session whose commits are savepoints (every DB test's) holds it so; refusing it
    stopped every write after a save in the same test session."""
    connection = _engine(monkeypatch, [_APPLYING])
    operation = reach.operation_var.get()
    assert operation is not None
    operation.saving[own_save_elsewhere] = _APPLYING

    hold = await reach.hold_for_write(
        own_save_elsewhere,
        object(),
        _ApplyingSession(),
        switch=False,
        refuse_own_save=True,
    )

    assert hold is None
    assert not _took_the_controller_lock(connection)
    assert connection.rolled_back and connection.closed and not connection.invalidated
