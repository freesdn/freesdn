# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A write gate never acts on a stale read-only answer.

On the event loop ``is_adapter_read_only`` answers an expired cache with the value
the process last read while a background refresh runs, so an API process that sat
idle answered once with a value of any age. On fsdn-lab (2026-12-09) an apply was
refused as read-only a minute after the Settings switch was turned off; the same
window let a write through right after the switch was turned on. The staging gates
(``apply_change``, ``apply_now``, ``apply_group_now``) and the edge agent's device
tasks read the switch off the event loop now, where an expired cache is refreshed
before the answer.

RO-1 (S6): a cache still within its
few seconds answered without a read, and a save whose Valkey update was missed
reached other processes only at their next Postgres read. A gate about to act now
reads the switch again first, Postgres included, and so does a live device action;
and refreshes run one at a time, so one that read earlier never finishes over a
newer answer.
"""

from __future__ import annotations

import asyncio
import threading
import time
from typing import Any
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

import app.core.runtime_flags as rf
from app.adapters.apply_context import refuse_live_action_now
from app.adapters.exceptions import AdapterReadOnlyError
from app.services.adapter_staging import AdapterStagingService

LONG_AGO_S = 600.0


@pytest.fixture
def switch(monkeypatch: pytest.MonkeyPatch) -> Any:
    """This process last read the switch long ago (or ``fresh``: moments ago, its cache
    still valid); ``now`` is what Postgres says today, and Valkey too unless the save's
    Valkey update was missed."""
    today: dict[str, rf.StoredSwitch] = {}
    monkeypatch.setattr(rf, "_env_default", lambda: False)
    monkeypatch.setattr(rf, "_read_cache", lambda: today["valkey"])
    monkeypatch.setattr(rf, "_read_db", lambda: today["now"])
    monkeypatch.setattr(rf, "_write_cache", lambda _stored, **_seen: True)
    monkeypatch.setattr(rf, "_cache_primed", True)
    monkeypatch.setattr(rf, "_refresh_in_flight", False)
    monkeypatch.setattr(rf, "_db_state", rf.StoredSwitch(False, 1, "database"))
    monkeypatch.setattr(rf, "_db_read_at", time.monotonic())

    def _set(
        *, last_read: bool, now: bool, fresh: bool = False, valkey_missed: bool = False
    ) -> None:
        last = rf.StoredSwitch(last_read, 1, "database")
        expiry = time.monotonic() + (rf._CACHE_TTL_S if fresh else -LONG_AGO_S)
        monkeypatch.setattr(rf, "_cache", (last, expiry))
        today["now"] = rf.StoredSwitch(now, 2, "database")
        today["valkey"] = rf.StoredSwitch(last_read, 1, "cache") if valkey_missed else today["now"]

    return _set


@pytest.mark.parametrize(
    ("last_read", "now"), [(False, True), (True, False)], ids=["turned-on", "turned-off"]
)
async def test_the_gate_answers_what_the_switch_says_now(switch, last_read, now) -> None:
    switch(last_read=last_read, now=now)

    assert await AdapterStagingService(MagicMock()).read_only_now() is now


async def test_an_apply_right_after_the_switch_turned_on_is_refused(switch) -> None:
    switch(last_read=False, now=True)
    svc = AdapterStagingService(MagicMock())

    with pytest.raises(HTTPException) as refused:
        await svc.apply_change(uuid4(), force=True, applier=None)

    assert refused.value.status_code == 403
    assert refused.value.detail.startswith("Read-only mode is on: device writes are refused.")
    svc.db.execute.assert_not_called()


@pytest.mark.parametrize(
    ("last_read", "now"), [(False, True), (True, False)], ids=["turned-on", "turned-off"]
)
@pytest.mark.parametrize("valkey_missed", [False, True], ids=["valkey-told", "valkey-missed"])
async def test_a_gate_acts_on_a_switch_saved_moments_ago(
    switch, last_read, now, valkey_missed
) -> None:
    """RO-1: this process read the switch a moment ago (its cache still valid), then
    another process saved it; with its Valkey update missed, only Postgres has it."""
    switch(last_read=last_read, now=now, fresh=True, valkey_missed=valkey_missed)
    assert rf.is_adapter_read_only() is last_read  # the hot path's cached answer

    assert await AdapterStagingService(MagicMock()).read_only_now() is now


@pytest.mark.parametrize("valkey_missed", [False, True], ids=["valkey-told", "valkey-missed"])
async def test_a_live_action_is_refused_as_soon_as_the_switch_is_on(switch, valkey_missed) -> None:
    switch(last_read=False, now=True, fresh=True, valkey_missed=valkey_missed)

    with pytest.raises(AdapterReadOnlyError):
        await refuse_live_action_now("PTZ move")


async def test_a_refresh_that_read_earlier_never_finishes_over_a_newer_one(
    switch, monkeypatch
) -> None:
    """A refresh that read the stores, then took long to finish, put its older answer
    over the newer one a gate's refresh had just read: an older answer never replaces a
    newer one now."""
    switch(last_read=False, now=False)
    older = rf.StoredSwitch(False, 2, "database")
    newer = rf.StoredSwitch(True, 3, "database")
    stores = {"now": older}
    entered, release = threading.Event(), threading.Event()
    reads: list[rf.StoredSwitch] = []

    def _read_db() -> rf.StoredSwitch:
        value = stores["now"]
        reads.append(value)
        if len(reads) == 1:
            entered.set()
            release.wait(5)
        return value

    monkeypatch.setattr(rf, "_read_db", _read_db)
    monkeypatch.setattr(rf, "_read_cache", lambda: stores["now"])
    slow = threading.Thread(target=rf._refresh_cache, kwargs={"force_db": True})
    slow.start()
    try:
        assert entered.wait(5)
        stores["now"] = newer  # the switch is turned on meanwhile
        # The gate's refresh finishes before the slow one is let go, so the older
        # answer is always the last to be published (a sleep left
        # that to the scheduler).
        gate = AdapterStagingService(MagicMock()).read_only_now()
        assert await asyncio.wait_for(gate, 5) is True
        assert rf._cache[0] == newer
    finally:
        release.set()
    slow.join(5)
    assert not slow.is_alive()
    assert rf._cache[0] == newer
    # Nor the Postgres state: the slow refresh read version 2 after the state it
    # compared with was taken, and put it back over version 3 (RO-1).
    assert rf._db_state == newer


async def test_an_outage_keeps_the_newest_answer(switch, monkeypatch) -> None:
    """RO-1 Postgres said version 1, off; Valkey later said version 2,
    on. With both stores down, a refresh put the older Postgres answer back: off."""
    switch(last_read=True, now=True)
    monkeypatch.setattr(rf, "_cache", (rf.StoredSwitch(True, 2, "cache"), 0.0))
    monkeypatch.setattr(rf, "_db_state", rf.StoredSwitch(False, 1, "database"))

    def _down() -> Any:
        raise rf._Unreadable("down")

    monkeypatch.setattr(rf, "_read_cache", _down)
    monkeypatch.setattr(rf, "_read_db", _down)

    assert await AdapterStagingService(MagicMock()).read_only_now() is True
    assert rf._cache[0] == rf.StoredSwitch(True, 2, "cache")


async def test_a_same_version_answer_never_lifts_read_only(switch, monkeypatch) -> None:
    """RO-1 an older process wrote "off" to Valkey without a
    new version. With Postgres down, that same-version "off" replaced the process's
    known "on", and writes were allowed."""
    switch(last_read=True, now=True)
    known = rf.StoredSwitch(True, 2, "cache")
    monkeypatch.setattr(rf, "_cache", (known, 0.0))
    monkeypatch.setattr(rf, "_db_state", rf.StoredSwitch(False, 1, "database"))
    monkeypatch.setattr(rf, "_read_cache", lambda: rf.StoredSwitch(False, 2, "cache"))

    def _down() -> Any:
        raise rf._Unreadable("down")

    monkeypatch.setattr(rf, "_read_db", _down)

    assert await AdapterStagingService(MagicMock()).read_only_now() is True
    assert rf._cache[0] == known
    # A newer version still decides, either way.
    assert rf._newer(known, rf.StoredSwitch(False, 3, "cache")) == rf.StoredSwitch(
        False, 3, "cache"
    )
    assert rf._newer(rf.StoredSwitch(False, 2, "cache"), known) == known


async def test_a_save_published_late_never_replaces_a_newer_answer(switch, monkeypatch) -> None:
    """RO-1 a save of version 2 (off) whose publication came after a
    gate had read version 3 (on) put off back in the process's cache."""
    from unittest.mock import AsyncMock

    switch(last_read=True, now=True, fresh=True)
    newer = rf.StoredSwitch(True, 3, "database")
    monkeypatch.setattr(rf, "_cache", (newer, time.monotonic() + 60))
    monkeypatch.setattr(rf, "_db_state", newer)
    db = MagicMock()
    db.execute = AsyncMock(return_value=MagicMock(scalar_one=lambda: 2))
    db.commit = AsyncMock()

    result = await rf.store_adapter_read_only(db, False)

    assert result.status.setting_version == 2  # what this save wrote
    assert rf._cache[0] == newer
    assert rf._db_state == newer
    assert rf.is_adapter_read_only() is True


async def test_a_gate_refuses_when_postgres_cannot_be_read(switch, monkeypatch) -> None:
    """the process last read "off"; the
    switch was turned on in Postgres and the save's Valkey update was missed. A gate's
    forced refresh could not read Postgres and acted on the old "off". It refuses until
    a read succeeds; a known "on" stays (the outage tests above)."""
    switch(last_read=False, now=True, fresh=True, valkey_missed=True)

    def _down() -> Any:
        raise rf._Unreadable("down")

    monkeypatch.setattr(rf, "_read_db", _down)
    assert await AdapterStagingService(MagicMock()).read_only_now() is True

    monkeypatch.setattr(rf, "_read_db", lambda: rf.StoredSwitch(False, 3, "database"))
    assert await AdapterStagingService(MagicMock()).read_only_now() is False


async def test_a_second_failed_read_never_lifts_the_refusal(switch, monkeypatch) -> None:
    """after one failed forced read the cache
    held "unknown"; a second failed read skipped the refusal and put the process's
    older read-write answer back. Only a Postgres read that succeeds lifts it."""
    switch(last_read=False, now=True, fresh=True, valkey_missed=True)

    def _down() -> Any:
        raise rf._Unreadable("down")

    monkeypatch.setattr(rf, "_read_db", _down)
    svc = AdapterStagingService(MagicMock())
    assert await svc.read_only_now() is True
    assert await svc.read_only_now() is True
    assert rf.is_adapter_read_only() is True
    assert (await rf.read_only_status()).enforced_by == "unverified"


async def test_a_refresh_that_started_before_a_failed_read_cannot_lift_it(
    switch, monkeypatch
) -> None:
    """a refresh read the old "off" and paused;
    the switch was turned on (its Valkey update missed) and a gate's forced read failed.
    The paused refresh then published "off" over the gate's refusal, and the gate
    allowed the write. Its read started before the failed one, so it cannot lift it."""
    switch(last_read=False, now=True, valkey_missed=True)
    old = rf.StoredSwitch(False, 1, "database")
    entered, release = threading.Event(), threading.Event()
    calls: list[str] = []

    def _read_db() -> rf.StoredSwitch:
        calls.append("read")
        if len(calls) == 1:
            entered.set()
            release.wait(5)
            return old
        raise rf._Unreadable("down")

    monkeypatch.setattr(rf, "_read_db", _read_db)
    monkeypatch.setattr(rf, "_db_read_at", None)  # the background refresh reads Postgres
    slow = threading.Thread(target=rf._refresh_cache)
    slow.start()
    try:
        assert entered.wait(5)
        assert await AdapterStagingService(MagicMock()).read_only_now() is True
    finally:
        release.set()
    slow.join(5)
    assert not slow.is_alive()
    assert rf.is_adapter_read_only() is True
    assert await asyncio.to_thread(AdapterStagingService(MagicMock()).is_read_only) is True

    # A read that starts after the failed one decides again, either way.
    monkeypatch.setattr(rf, "_read_db", lambda: rf.StoredSwitch(False, 3, "database"))
    monkeypatch.setattr(rf, "_read_cache", lambda: rf.StoredSwitch(False, 3, "cache"))
    assert await AdapterStagingService(MagicMock()).read_only_now() is False
