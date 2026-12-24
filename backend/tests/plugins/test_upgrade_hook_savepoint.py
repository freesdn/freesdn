# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""12-18 recheck (Medium): an unsigned upgrade commits the request session before the
plugin starts (its audit row). An on_upgrade that wrote and then raised had its partial
writes committed with it; the request's rollback discarded them before. The hook runs in
a savepoint now: one that raised has what it wrote rolled back."""

from __future__ import annotations

from typing import Any

import sqlalchemy as sa

from app.db.session import CelerySessionLocal
from app.plugins.loader import run_upgrade_hook


class _Hook:
    def __init__(self, fails: bool, commits: bool = False) -> None:
        self.fails = fails
        self.commits = commits

    async def on_upgrade(self, from_version: str, db: Any) -> None:
        await db.execute(sa.text("INSERT INTO hook_writes VALUES (:v)"), {"v": from_version})
        if self.commits:
            await db.commit()
        if self.fails:
            raise RuntimeError("half way")


async def _written_after(fails: bool, commits: bool = False) -> list[str]:
    async with CelerySessionLocal() as db:
        await db.execute(sa.text("CREATE TEMP TABLE hook_writes (v text) ON COMMIT DROP"))
        await db.execute(sa.text("INSERT INTO hook_writes VALUES ('before')"))
        await run_upgrade_hook("savepoint-demo", _Hook(fails, commits), "1.0.0", db)
        rows = (await db.execute(sa.text("SELECT v FROM hook_writes ORDER BY v"))).all()
        await db.rollback()
    return [row[0] for row in rows]


async def test_a_hook_that_raised_has_its_writes_rolled_back() -> None:
    assert await _written_after(fails=True) == ["before"]


async def test_a_hook_that_ran_keeps_its_writes() -> None:
    assert await _written_after(fails=False) == ["1.0.0", "before"]


async def test_a_hook_that_committed_and_raised_has_its_writes_rolled_back() -> None:
    """SORT F7: the savepoint did not hold a hook's own commit. A hook that
    wrote, committed the session and raised kept what it wrote (here the temporary
    table went with that commit), though the warning said it was rolled back."""
    assert await _written_after(fails=True, commits=True) == ["before"]


async def test_a_hook_that_committed_and_ran_keeps_its_writes_for_the_upgrade() -> None:
    assert await _written_after(fails=False, commits=True) == ["1.0.0", "before"]


class _Savepoint:
    def __init__(self, db: _FakeSession) -> None:
        self.db = db

    async def __aenter__(self) -> _Savepoint:
        return self

    async def __aexit__(self, exc_type: object, *_rest: object) -> bool:
        self.db.calls.append("savepoint rolled back" if exc_type else "savepoint released")
        return False


class _FakeSession:
    """The upgrade's session: what reaches it."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def begin_nested(self) -> _Savepoint:
        return _Savepoint(self)

    async def flush(self) -> None:
        self.calls.append("flush")

    async def commit(self) -> None:
        self.calls.append("commit")

    async def rollback(self) -> None:
        self.calls.append("rollback")

    async def close(self) -> None:
        self.calls.append("close")

    async def execute(self, statement: object = "execute") -> None:
        self.calls.append(str(statement))


class _Calls:
    def __init__(self, *steps: str, fails: bool = False) -> None:
        self.steps = steps
        self.fails = fails

    async def on_upgrade(self, _from_version: str, db: Any) -> None:
        for step in self.steps:
            await getattr(db, step)()
        if self.fails:
            raise RuntimeError("half way")


async def test_a_hooks_commit_only_flushes_inside_its_savepoint() -> None:
    """SORT F7: the hook's commit committed the upgrade's whole transaction."""
    db = _FakeSession()

    await run_upgrade_hook("savepoint-demo", _Calls("commit", fails=True), "1.0.0", db)

    assert db.calls == ["flush", "savepoint rolled back"]


async def test_a_hooks_rollback_takes_back_its_own_writes_only() -> None:
    """The hook's rollback rolled back the upgrade's whole transaction; it now ends the
    hook, and the savepoint takes back what the hook wrote."""
    db = _FakeSession()

    await run_upgrade_hook("savepoint-demo", _Calls("execute", "rollback"), "1.0.0", db)

    assert db.calls == ["execute", "savepoint rolled back"]


async def test_a_hook_closing_the_session_leaves_the_upgrades_open() -> None:
    """The statement after the hook finds an error that the hook kept to itself (E1005)."""
    db = _FakeSession()

    await run_upgrade_hook("savepoint-demo", _Calls("execute", "close"), "1.0.0", db)

    assert db.calls == ["execute", "SELECT 1", "savepoint released"]
