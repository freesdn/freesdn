# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A plugin finding raised twice is one alert, and every repeat is counted (R1).

``AlertSDK.create`` read the open alert of a finding and, finding none, inserted one: two
raises at once (two API workers each run the plugin) both read none and both inserted, so
the operator got two alerts and two notifications. And it counted a repeat in Python on
the alert as its session held it: the plugin's session is long-lived and keeps what it
read (``expire_on_commit=False``), so a repeat another worker counted meanwhile was
overwritten with this copy's count plus one.

No database: the sessions below share one store and one lock, as two workers' sessions
share the database and its advisory lock.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from sqlalchemy.sql.dml import Update

from app.models.alert_rules import Alert
from app.plugins import sdk as sdk_mod
from app.plugins.sdk import AlertSDK


@pytest.fixture
def stubbed(monkeypatch):
    rule = SimpleNamespace(id=uuid4(), notification_channels=[], name="plugin:acme")

    async def _rule(self):
        return rule

    async def _noop(self, *a, **k):
        return None

    monkeypatch.setattr(sdk_mod.AlertSDK, "_get_or_create_plugin_rule", _rule)
    monkeypatch.setattr(sdk_mod.AlertSDK, "_notify", _noop)
    monkeypatch.setattr(sdk_mod.AlertSDK, "_publish_fired", _noop)
    return rule


class _Store:
    """The database: the committed alerts, and the advisory lock of the one finding."""

    def __init__(self) -> None:
        self.rows: list[Alert] = []
        self.lock = asyncio.Lock()


class _WorkerSession:
    """One worker's session. An insert is seen by the other once committed; the
    advisory lock is held until the commit or the rollback."""

    def __init__(self, store: _Store) -> None:
        self.store = store
        self.pending: list[Any] = []
        self.held = False

    async def execute(self, stmt: Any) -> Any:
        res = MagicMock()
        if "pg_advisory_xact_lock" in str(stmt):
            if not self.held:
                await self.store.lock.acquire()
                self.held = True
            return res
        if isinstance(stmt, Update):
            row = self.store.rows[0]
            row.occurrence_count = (row.occurrence_count or 1) + 1
            return res
        # The open-alert lookup answers with what was committed when it ran; the other
        # worker runs while this one waits for the answer.
        res.scalar_one_or_none.return_value = self.store.rows[0] if self.store.rows else None
        await asyncio.sleep(0.01)
        return res

    def add(self, obj: Any) -> None:
        self.pending.append(obj)

    async def commit(self) -> None:
        for obj in self.pending:
            obj.occurrence_count = obj.occurrence_count or 1
        self.store.rows.extend(self.pending)
        self.pending.clear()
        self._release()

    async def rollback(self) -> None:
        self.pending.clear()
        self._release()

    def _release(self) -> None:
        if self.held:
            self.held = False
            self.store.lock.release()


def _sdk(db: Any) -> AlertSDK:
    return AlertSDK("acme", ["alerts.read", "alerts.write"], uuid4(), db)


async def test_two_raises_at_once_of_a_new_finding_are_one_alert(stubbed) -> None:
    """Fails on the old create: both read no open alert and both inserted one."""
    store = _Store()

    first, second = await asyncio.gather(
        _sdk(_WorkerSession(store)).create(title="Port 3 is half-duplex", message="m"),
        _sdk(_WorkerSession(store)).create(title="Port 3 is half-duplex", message="m"),
    )

    assert len(store.rows) == 1, f"{len(store.rows)} alerts for one finding"
    assert store.rows[0].occurrence_count == 2
    assert sorted([first["deduplicated"], second["deduplicated"]]) == [False, True]
    assert first["id"] == second["id"]
    assert not store.lock.locked(), "the lock outlived the raises"


class _StaleCopySession:
    """The plugin's long-lived session: it holds the alert as it read it the last time
    (one occurrence), while another worker has counted four more repeats since. Its
    lookup answers with that copy, as the identity map does; its commit writes the
    copy's changed count, as a flush of a changed attribute does."""

    def __init__(self, row: Alert, copy: Alert) -> None:
        self.row = row
        self.copy = copy
        self.read_count = copy.occurrence_count

    async def execute(self, stmt: Any) -> Any:
        res = MagicMock()
        if isinstance(stmt, Update):
            self.row.occurrence_count = (self.row.occurrence_count or 1) + 1
            return res
        res.scalar_one_or_none.return_value = self.copy
        return res

    def add(self, _obj: Any) -> None:
        raise AssertionError("a repeat must not insert")

    async def commit(self) -> None:
        if self.copy.occurrence_count != self.read_count:
            self.row.occurrence_count = self.copy.occurrence_count

    async def rollback(self) -> None:
        pass


async def test_a_repeat_counts_on_the_database_not_on_the_sessions_copy(stubbed) -> None:
    """Fails on the old create: the row read 2 after this repeat, not 6."""
    alert_id = uuid4()
    row = Alert(id=alert_id, title="t", severity="warning", status="firing", occurrence_count=5)
    copy = Alert(id=alert_id, title="t", severity="warning", status="firing", occurrence_count=1)

    out = await _sdk(_StaleCopySession(row, copy)).create(title="t", message="m")

    assert out["deduplicated"] is True
    assert row.occurrence_count == 6


class _FailingLookup(_WorkerSession):
    async def execute(self, stmt: Any) -> Any:
        if "pg_advisory_xact_lock" in str(stmt):
            return await super().execute(stmt)
        raise RuntimeError("the lookup failed")


async def test_a_raise_that_fails_releases_the_lock(stubbed) -> None:
    """Held past a failed raise, the lock would stall every other worker's raise of the
    finding until this long-lived session next committed."""
    store = _Store()
    with pytest.raises(RuntimeError):
        await _sdk(_FailingLookup(store)).create(title="t", message="m")
    assert not store.lock.locked()

    out = await asyncio.wait_for(_sdk(_WorkerSession(store)).create(title="t", message="m"), 2)
    assert out["deduplicated"] is False


def test_a_plugins_lock_is_its_own_in_each_organization() -> None:
    from app.plugins.sdk import _plugin_alert_lock_key

    org = uuid4()
    keys = {
        _plugin_alert_lock_key(org, "port-hygiene"),
        _plugin_alert_lock_key(org, "new-device-watch"),
        _plugin_alert_lock_key(uuid4(), "port-hygiene"),
    }
    assert len(keys) == 3
    assert all(-(2**63) <= key < 2**63 for key in keys)
