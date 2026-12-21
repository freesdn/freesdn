# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
The Settings read-only switch is stored in Postgres, cached in Valkey, and can
never loosen what the environment enforces.

Before 26.12 the switch lived only in a Valkey key, and a missing key meant
"use ADAPTER_READ_ONLY from the environment". The shipped compose file sets
that to read-WRITE, so a Valkey flush or a lost volume silently turned an
operator's "read-only" back into "write to every device". And the key, when
present, overrode the environment in both directions, so the UI could switch
off a read-only mode the deployment had set on purpose.

Now: effective = environment OR stored switch; Postgres is the record; a
process that can read neither store refuses writes.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any
from uuid import uuid4

import pytest

import app.core.redis_client as redis_client
import app.core.runtime_flags as rf

_VALUE = rf._REDIS_KEY
_VERSION = rf._REDIS_VERSION_KEY


class _Valkey:
    """A Valkey stand-in that runs the same compare-and-set the Lua script does."""

    def __init__(self) -> None:
        self.data: dict[str, str] = {}
        self.down = False

    def mget(self, keys: list[str]) -> list[str | None]:
        if self.down:
            raise ConnectionError("valkey unreachable")
        return [self.data.get(k) for k in keys]

    def eval(self, script: str, numkeys: int, *args: Any) -> int:
        if self.down:
            raise ConnectionError("valkey unreachable")
        assert script == rf._CAS_SCRIPT and numkeys == 2
        value_key, version_key, value, version, *seen = args
        cur = int(self.data.get(version_key, "-1"))
        new = int(version)
        if new > cur or (value_key not in self.data and new >= cur):
            # Read-write over a read-only value only when the writer saw it (F122).
            if (
                seen
                and value == "false"
                and self.data.get(value_key) == "true"
                and int(seen[0]) != max(cur, 0)
            ):
                return 0
            self.data[value_key] = value
            self.data[version_key] = version
            return 1
        return 0


class _Postgres:
    def __init__(self) -> None:
        self.row: tuple[bool, int] | None = None
        self.down = False
        self.reads = 0

    def __call__(self) -> rf.StoredSwitch | rf._NoRow:
        self.reads += 1
        if self.down:
            raise rf._Unreadable("postgres unreachable")
        if self.row is None:
            return rf._NO_ROW
        return rf.StoredSwitch(self.row[0], self.row[1], "database")

    def promote(self, cached: rf.StoredSwitch) -> rf.StoredSwitch | rf._NoRow:
        """INSERT ... ON CONFLICT DO NOTHING, then read back, as the real one does."""
        if self.row is None:
            self.row = (cached.read_only, max(cached.version, 1))
        return self()


@pytest.fixture
def stores(monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[_Valkey, _Postgres]]:
    valkey = _Valkey()
    postgres = _Postgres()
    monkeypatch.setattr(redis_client, "get_sync_redis", lambda **_: valkey)
    monkeypatch.setattr(rf, "_client", None)
    monkeypatch.setattr(rf, "_cache", (None, 0.0))
    monkeypatch.setattr(rf, "_cache_primed", False)
    monkeypatch.setattr(rf, "_refresh_in_flight", False)
    monkeypatch.setattr(rf, "_db_state", None)
    monkeypatch.setattr(rf, "_db_read_at", None)
    monkeypatch.setattr(rf, "_disputed_versions", {})
    monkeypatch.setattr(rf, "_read_only_read", None, raising=False)
    monkeypatch.setattr(rf, "_read_only_read_at", None, raising=False)
    monkeypatch.setattr(rf, "_kept_read_at", None, raising=False)
    monkeypatch.setattr(rf, "_db_state_read_at", None, raising=False)
    monkeypatch.setattr(rf, "_read_db", postgres)
    monkeypatch.setattr(rf, "_promote_cached", postgres.promote)
    # Every call re-reads; Postgres is consulted on every refresh.
    monkeypatch.setattr(rf, "_CACHE_TTL_S", 0.0)
    monkeypatch.setattr(rf, "_DB_TTL_S", 0.0)
    env = {"read_only": False}
    monkeypatch.setattr(rf, "_env_default", lambda: env["read_only"])
    valkey.env = env  # type: ignore[attr-defined]
    yield valkey, postgres
    rf._cache = (None, 0.0)
    rf._cache_primed = False
    rf._client = None
    rf._db_state = None
    rf._db_read_at = None


def _env(valkey: _Valkey, read_only: bool) -> None:
    valkey.env["read_only"] = read_only  # type: ignore[attr-defined]


# ── The bug: losing the cache turned read-only off ───────────────────────────


def test_a_flushed_valkey_keeps_the_saved_read_only_switch(stores) -> None:
    valkey, postgres = stores
    postgres.row = (True, 3)
    valkey.data = {_VALUE: "true", _VERSION: "3"}
    assert rf.is_adapter_read_only() is True

    valkey.data.clear()  # FLUSHALL, a lost volume, a restarted cache

    assert rf.is_adapter_read_only() is True
    # ...and the cache is refilled from the record.
    assert valkey.data == {_VALUE: "true", _VERSION: "3"}


def test_a_worker_started_during_a_valkey_outage_reads_postgres(stores) -> None:
    valkey, postgres = stores
    valkey.down = True
    postgres.row = (True, 1)
    assert rf.is_adapter_read_only() is True
    postgres.row = (False, 2)
    assert rf.is_adapter_read_only() is False


def test_nothing_readable_refuses_writes(stores) -> None:
    valkey, postgres = stores
    valkey.down = True
    postgres.down = True
    assert rf.is_adapter_read_only() is True


def test_a_postgres_blip_keeps_the_cached_switch(stores) -> None:
    valkey, postgres = stores
    postgres.row = (True, 4)
    valkey.data = {_VALUE: "true", _VERSION: "4"}
    assert rf.is_adapter_read_only() is True
    postgres.down = True
    assert rf.is_adapter_read_only() is True


def test_both_stores_down_keeps_the_last_value_read(stores) -> None:
    valkey, postgres = stores
    postgres.row = (True, 2)
    assert rf.is_adapter_read_only() is True
    valkey.down = True
    postgres.down = True
    assert rf.is_adapter_read_only() is True


def test_a_missing_cache_key_with_postgres_down_refuses_writes(stores) -> None:
    """No cached value and no answer from the record is not "never set"."""
    _valkey, postgres = stores
    postgres.down = True
    assert rf.is_adapter_read_only() is True


# ── The record wins over a stale cache, a newer cache wins over an old read ──


def test_a_cache_that_missed_a_write_is_corrected_from_postgres(stores) -> None:
    """A PUT made while Valkey was down: the row is newer than the cache."""
    valkey, postgres = stores
    valkey.data = {_VALUE: "false", _VERSION: "5"}
    postgres.row = (True, 6)
    assert rf.is_adapter_read_only() is True
    assert valkey.data == {_VALUE: "true", _VERSION: "6"}


def test_a_newer_cached_value_beats_an_older_postgres_read(stores) -> None:
    valkey, postgres = stores
    postgres.row = (True, 6)
    assert rf.is_adapter_read_only() is True
    # Another process saved v7 and published it; this process's Postgres read
    # is still v6 (stale) and must not win, nor overwrite the cache.
    postgres.down = True
    valkey.data = {_VALUE: "false", _VERSION: "7"}
    assert rf.is_adapter_read_only() is False
    assert valkey.data == {_VALUE: "false", _VERSION: "7"}


def test_a_value_saved_before_the_upgrade_is_moved_into_postgres(stores) -> None:
    """The legacy key, with no row behind it (the upgrade could not copy it).

    It used to be honoured only while Valkey kept it: a later flush turned the
    saved read-only back into the read-write environment default.
    """
    valkey, postgres = stores
    valkey.data = {_VALUE: "true"}
    assert rf.is_adapter_read_only() is True
    assert postgres.row == (True, 1)
    assert rf._cache[0] == rf.StoredSwitch(True, 1, "database")
    assert valkey.data == {_VALUE: "true", _VERSION: "1"}

    valkey.data.clear()

    assert rf.is_adapter_read_only() is True
    assert postgres.row == (True, 1)


def test_never_saved_anywhere_is_read_write_on_a_read_write_environment(stores) -> None:
    assert rf.is_adapter_read_only() is False


# ── The environment always wins in the restrictive direction ─────────────────


@pytest.mark.parametrize(
    ("env", "switch", "expected"),
    [(False, False, False), (False, True, True), (True, False, True), (True, True, True)],
)
def test_effective_is_the_more_restrictive_source(stores, env, switch, expected) -> None:
    valkey, postgres = stores
    _env(valkey, env)
    postgres.row = (switch, 1)
    assert rf.is_adapter_read_only() is expected


def test_a_cached_read_write_value_cannot_override_an_env_read_only(stores) -> None:
    """The old resolution let the Valkey key win over the environment."""
    valkey, _postgres = stores
    _env(valkey, True)
    valkey.data = {_VALUE: "false"}
    assert rf.is_adapter_read_only() is True


# ── Saving ───────────────────────────────────────────────────────────────────


async def test_saving_off_while_the_environment_enforces_read_only_is_refused(stores) -> None:
    valkey, _postgres = stores
    _env(valkey, True)

    class _NoDb:
        async def execute(self, *_a: Any, **_k: Any) -> Any:
            raise AssertionError("nothing may be written")

    with pytest.raises(rf.EnvironmentEnforcesReadOnly):
        await rf.store_adapter_read_only(_NoDb(), False)  # type: ignore[arg-type]


async def test_saving_writes_the_row_then_the_cache(stores, db_session) -> None:
    from app.models.platform_settings import ADAPTER_READ_ONLY_KEY, PlatformSetting

    valkey, _postgres = stores
    actor = uuid4()
    first = await rf.store_adapter_read_only(db_session, True, actor_id=actor)
    second = await rf.store_adapter_read_only(db_session, False, actor_id=actor)

    row = await db_session.get(PlatformSetting, ADAPTER_READ_ONLY_KEY)
    await db_session.refresh(row)
    assert row.value == {"read_only": False}
    assert row.updated_by == actor
    assert first.status.setting_version < second.status.setting_version == row.version
    assert valkey.data == {_VALUE: "false", _VERSION: str(row.version)}
    assert second.propagated is True
    assert second.status.read_only is False
    assert second.status.enforced_by == "none"


async def test_saving_while_valkey_is_down_is_durable_and_says_so(stores, db_session) -> None:
    valkey, _postgres = stores
    valkey.down = True
    result = await rf.store_adapter_read_only(db_session, True)
    assert result.propagated is False
    assert result.status.read_only is True
    assert result.status.enforced_by == "setting"


# ── Status report ────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("env", "row", "postgres_down", "enforced_by"),
    [
        (True, (True, 1), False, "environment_and_setting"),
        (True, (False, 1), False, "environment"),
        (False, (True, 1), False, "setting"),
        (False, (False, 1), False, "none"),
        (False, None, True, "unverified"),
    ],
)
async def test_status_names_the_source_in_force(stores, env, row, postgres_down, enforced_by):
    valkey, postgres = stores
    _env(valkey, env)
    postgres.row = row
    postgres.down = postgres_down
    status = await rf.read_only_status()
    assert status.enforced_by == enforced_by
    assert status.env_read_only is env
    assert status.read_only is (enforced_by != "none")


# ── The compare-and-set itself, on the real Valkey ───────────────────────────


def test_the_cas_script_never_replaces_a_newer_version() -> None:
    """Runs the Lua script against the suite's Valkey, on throwaway keys."""
    from app.core.redis_client import get_sync_redis

    client = get_sync_redis(decode_responses=True, socket_timeout=2, socket_connect_timeout=2)
    try:
        client.ping()
    except Exception as exc:  # pragma: no cover - environment-dependent
        pytest.skip(f"no Valkey reachable: {exc}")
    value_key = f"test:ro:{uuid4().hex}"
    version_key = f"{value_key}:version"

    def cas(value: str, version: int, seen: int | None = None) -> int:
        args = [value, str(version)] + ([] if seen is None else [str(seen)])
        return int(client.eval(rf._CAS_SCRIPT, 2, value_key, version_key, *args))

    try:
        client.set(value_key, "true")  # a pre-26.12 value, no version
        assert cas("false", 1) == 1
        assert cas("true", 3) == 1
        assert cas("false", 2) == 0  # older: refused
        assert cas("false", 3) == 0  # same version: refused
        assert client.mget([value_key, version_key]) == ["true", "3"]
        client.delete(value_key)  # value lost, version kept
        assert cas("true", 3) == 1
        assert client.get(value_key) == "true"
        # F122: read-write over a read-only value only when the writer saw that value.
        assert cas("false", 4, seen=-2) == 0  # saw none
        assert cas("false", 4, seen=2) == 0  # saw another one
        assert client.mget([value_key, version_key]) == ["true", "3"]
        assert cas("false", 4, seen=3) == 1
        assert cas("true", 5, seen=-2) == 1  # read-only replaces any older value
        client.set(value_key, "true")
        client.delete(version_key)  # a value saved before 26.12, no version
        assert cas("false", 6, seen=-2) == 0
        assert cas("false", 6, seen=0) == 1
        assert cas("false", 7, seen=-2) == 1  # read-write over read-write
    finally:
        client.delete(value_key, version_key)


@pytest.mark.parametrize("seen_by", ["process", "valkey", "both"])
async def test_a_save_after_a_restore_to_a_lower_version_is_not_ignored(
    stores, db_session, seen_by
) -> None:
    """RO-1 tracked Medium: after a database restore to a lower version, a save
    was numbered from the restored row, below the answer the processes kept; they
    ignored it while the save reported read-only off."""
    from app.models.platform_settings import ADAPTER_READ_ONLY_KEY, PlatformSetting

    valkey, _postgres = stores
    restored = await rf.store_adapter_read_only(db_session, False)
    # Before the restore the switch had reached a higher version, on.
    kept = rf.StoredSwitch(True, restored.status.setting_version + 5, "database")
    valkey.data = {_VALUE: "false", _VERSION: str(restored.status.setting_version)}
    if seen_by in ("valkey", "both"):
        valkey.data = {_VALUE: "true", _VERSION: str(kept.version)}
    rf._cache, rf._cache_primed, rf._db_state = (None, 0.0), False, None
    if seen_by in ("process", "both"):
        rf._cache, rf._cache_primed, rf._db_state = (kept, float("inf")), True, kept

    saved = await rf.store_adapter_read_only(db_session, False)

    row = await db_session.get(PlatformSetting, ADAPTER_READ_ONLY_KEY)
    await db_session.refresh(row)
    assert saved.status.setting_version == row.version > kept.version
    assert saved.status.read_only is False
    assert valkey.data == {_VALUE: "false", _VERSION: str(row.version)}
    if seen_by in ("process", "both"):
        assert rf._cache[0] is not None and rf._cache[0].read_only is False


async def test_a_save_is_above_a_version_no_process_here_has_seen(stores, db_session) -> None:
    """12-17 evening security review (High): process A kept version 100 (on), process B
    80, the database was restored to 10 and Valkey restarted empty. B's save was
    numbered 81 from what it could see, and A went on enforcing its newer answer while
    the save reported read-only off. A save is now numbered from the clock."""
    from app.models.platform_settings import ADAPTER_READ_ONLY_KEY, PlatformSetting

    valkey, _postgres = stores
    await rf.store_adapter_read_only(db_session, True)
    elsewhere = 10_000_000  # the version another process kept; nothing here has seen it
    valkey.data = {}
    rf._cache, rf._cache_primed, rf._db_state = (None, 0.0), False, None

    saved = await rf.store_adapter_read_only(db_session, False)

    row = await db_session.get(PlatformSetting, ADAPTER_READ_ONLY_KEY)
    await db_session.refresh(row)
    assert saved.status.setting_version == row.version > elsewhere
    assert valkey.data == {_VALUE: "false", _VERSION: str(row.version)}
    assert saved.propagated is True


async def test_valkey_keeping_only_its_version_still_takes_the_save(stores, db_session) -> None:
    """12-17 evening logic review (High): Valkey kept version 100 but lost its value; a
    process that read nothing from it numbered its save from the restored row (6), and
    Valkey refused it while the save reported it had gone out."""
    valkey, _postgres = stores
    await rf.store_adapter_read_only(db_session, True)
    valkey.data = {_VERSION: "100"}
    rf._cache, rf._cache_primed, rf._db_state = (None, 0.0), False, None

    saved = await rf.store_adapter_read_only(db_session, False)

    assert saved.status.setting_version > 100
    assert valkey.data == {_VALUE: "false", _VERSION: str(saved.status.setting_version)}
    assert saved.propagated is True


async def test_a_save_valkey_refuses_is_not_reported_as_sent(
    stores, db_session, monkeypatch
) -> None:
    """A save Valkey refused (it keeps a higher version) said it had gone out to every
    process (12-17 evening logic review)."""
    valkey, _postgres = stores
    ahead = str(2**62)
    valkey.data = {_VALUE: "true", _VERSION: ahead}
    rf._cache, rf._cache_primed, rf._db_state = (None, 0.0), False, None
    # Valkey's version could not be read when the save was numbered.
    monkeypatch.setattr(rf, "_version_floor", lambda: 0)

    saved = await rf.store_adapter_read_only(db_session, False)

    assert saved.propagated is False
    assert valkey.data == {_VALUE: "true", _VERSION: ahead}


# ── A version the stores lost (12-17 late reviews, High) ─────────────────────


def _timed(postgres: _Postgres):
    """The Postgres stand-in, its answer marked with when the read was sent."""
    import time
    from dataclasses import replace

    marks = "read_started" in rf.StoredSwitch.__dataclass_fields__

    def _read() -> rf.StoredSwitch | rf._NoRow:
        sent = time.monotonic()
        answer = postgres()
        if marks and isinstance(answer, rf.StoredSwitch):
            return replace(answer, read_started=sent)
        return answer

    return _read


def _kept(monkeypatch, switch: rf.StoredSwitch, seen_at: float) -> None:
    rf._cache, rf._cache_primed = (switch, 0.0), True
    rf._db_state = switch
    monkeypatch.setattr(rf, "_kept_seen_at", seen_at, raising=False)
    monkeypatch.setattr(rf, "_db_state_seen_at", seen_at, raising=False)
    # Read when it was taken, as a refresh or a save records it.
    monkeypatch.setattr(rf, "_kept_read_at", seen_at, raising=False)
    monkeypatch.setattr(rf, "_db_state_read_at", seen_at, raising=False)


def test_a_version_both_stores_lost_is_dropped(stores, monkeypatch) -> None:
    """Process A kept read-write at version 100 (its clock ran fast). The database was
    restored and Valkey emptied; process B saved read-only on, numbered 81 from what it
    could see. A ignored every save below 100 and kept writing to devices."""
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_read_db", _timed(postgres))
    _kept(monkeypatch, rf.StoredSwitch(False, 100, "database"), time.monotonic() - 1.0)
    postgres.row = (True, 81)
    valkey.data = {_VALUE: "true", _VERSION: "81"}

    assert rf.is_adapter_read_only() is True
    assert rf._cache[0] is not None and rf._cache[0].version == 81
    assert isinstance(rf._db_state, rf.StoredSwitch) and rf._db_state.version == 81


def test_a_lost_version_with_valkey_emptied_follows_postgres(stores, monkeypatch) -> None:
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_read_db", _timed(postgres))
    _kept(monkeypatch, rf.StoredSwitch(False, 100, "database"), time.monotonic() - 1.0)
    postgres.row = (True, 10)
    valkey.data = {}

    assert rf.is_adapter_read_only() is True
    assert valkey.data == {_VALUE: "true", _VERSION: "10"}


def test_a_read_sent_before_the_answer_was_kept_proves_nothing(stores, monkeypatch) -> None:
    """Two overlapping reads can answer in either order: one sent before the newer
    answer was kept may still hold the older version, and must not replace it."""
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_read_db", _timed(postgres))
    _kept(monkeypatch, rf.StoredSwitch(True, 100, "database"), time.monotonic() + 3600.0)
    postgres.row = (False, 99)
    valkey.data = {}

    assert rf.is_adapter_read_only() is True
    assert rf._cache[0] is not None and rf._cache[0].version == 100


def test_valkey_still_holding_the_kept_version_keeps_it(stores, monkeypatch) -> None:
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_read_db", _timed(postgres))
    _kept(monkeypatch, rf.StoredSwitch(True, 100, "database"), time.monotonic() - 1.0)
    postgres.row = (False, 81)
    valkey.data = {_VALUE: "true", _VERSION: "100"}

    assert rf.is_adapter_read_only() is True
    assert rf._cache[0] is not None and rf._cache[0].version == 100


def test_valkey_unread_never_drops_the_kept_version(stores, monkeypatch) -> None:
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_read_db", _timed(postgres))
    _kept(monkeypatch, rf.StoredSwitch(True, 100, "database"), time.monotonic() - 1.0)
    postgres.row = (False, 81)
    valkey.down = True

    assert rf.is_adapter_read_only() is True
    assert rf._cache[0] is not None and rf._cache[0].version == 100


def test_a_lost_version_is_not_replaced_by_a_read_write_one_postgres_lost(
    stores, monkeypatch
) -> None:
    """12-18 review (High): kept read-only 100, Postgres restored to read-only 81, and
    Valkey still holding a stale read-write 90. The drop of 100 followed Valkey's 90,
    the higher one, and kept it: devices were written while Postgres said read-only."""
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_read_db", _timed(postgres))
    _kept(monkeypatch, rf.StoredSwitch(True, 100, "database"), time.monotonic() - 1.0)
    postgres.row = (True, 81)
    valkey.data = {_VALUE: "false", _VERSION: "90"}

    assert rf.is_adapter_read_only() is True
    assert rf._cache[0] is not None and rf._cache[0].version == 81

    # Later refreshes, Postgres not due: Valkey's 90 is still not followed.
    monkeypatch.setattr(rf, "_DB_TTL_S", 3600.0)
    rf._refresh_cache()
    rf._refresh_cache()
    assert rf._cache[0] is not None and rf._cache[0].read_only is True


def test_a_newer_save_after_the_dispute_is_followed(stores, monkeypatch) -> None:
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_read_db", _timed(postgres))
    _kept(monkeypatch, rf.StoredSwitch(True, 100, "database"), time.monotonic() - 1.0)
    postgres.row = (True, 81)
    valkey.data = {_VALUE: "false", _VERSION: "90"}
    assert rf.is_adapter_read_only() is True

    postgres.row = (False, 120)  # the operator turns read-only off again
    valkey.data = {_VALUE: "false", _VERSION: "120"}

    assert rf.is_adapter_read_only() is False


def test_a_version_put_in_valkey_between_the_two_reads_is_not_dropped(stores, monkeypatch) -> None:
    """12-18 review (High): this refresh read Valkey empty; another one then kept
    read-only 100 and put it in Valkey; this one's Postgres read, after a rollback,
    answered read-write 80. The refill was refused, but 100 was dropped all the same."""
    import time

    valkey, postgres = stores
    postgres.row = (False, 80)
    timed = _timed(postgres)

    def _meanwhile() -> rf.StoredSwitch | rf._NoRow:
        _kept(monkeypatch, rf.StoredSwitch(True, 100, "database"), time.monotonic() - 1.0)
        valkey.data = {_VALUE: "true", _VERSION: "100"}
        return timed()

    monkeypatch.setattr(rf, "_read_db", _meanwhile)
    valkey.data = {}

    rf._refresh_cache()

    assert rf._cache[0] is not None and rf._cache[0].version == 100
    assert rf._cache[0].read_only is True


def test_a_version_key_without_its_value_keeps_no_lost_read_write_version(
    stores, monkeypatch
) -> None:
    """12-18 recheck (High): kept read-write 100; Postgres restored to read-only 81;
    Valkey lost its value key but kept version 100, so every refill of 81 was refused.
    The refusal held the drop, and read-write 100 was kept on every refresh, forced
    ones included, while Postgres said read-only."""
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_read_db", _timed(postgres))
    _kept(monkeypatch, rf.StoredSwitch(False, 100, "database"), time.monotonic() - 1.0)
    postgres.row = (True, 81)
    valkey.data = {_VERSION: "100"}

    assert rf.is_adapter_read_only() is True
    assert rf._cache[0] is not None and rf._cache[0].version == 81

    rf._refresh_cache(force_db=True)
    rf._refresh_cache(force_db=True)
    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    assert rf.is_adapter_read_only() is True


def test_a_refused_refill_never_holds_read_write_over_read_only(stores, monkeypatch) -> None:
    """12-18 recheck: this refresh read Valkey empty; another one then put the kept
    read-write 100 in Valkey; Postgres, restored, answered read-only 81. The refused
    refill held the drop, and read-write was kept over the read-only record."""
    import time

    valkey, postgres = stores
    postgres.row = (True, 81)
    timed = _timed(postgres)
    _kept(monkeypatch, rf.StoredSwitch(False, 100, "database"), time.monotonic() - 1.0)

    def _meanwhile() -> rf.StoredSwitch | rf._NoRow:
        valkey.data = {_VALUE: "false", _VERSION: "100"}
        return timed()

    monkeypatch.setattr(rf, "_read_db", _meanwhile)
    valkey.data = {}

    rf._refresh_cache()

    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    assert rf._cache[0].version == 81
    # The next refresh reads Valkey's read-write 100 and Postgres's read-only 81.
    monkeypatch.setattr(rf, "_read_db", timed)
    assert rf.is_adapter_read_only() is True


def test_a_read_write_version_seen_after_a_refused_refill_is_read_in_postgres_first(
    stores, monkeypatch
) -> None:
    """12-18 (High): this refresh read Valkey empty; another one then put
    read-write 100 in Valkey; Postgres, restored, answered read-only 81. The answer was
    right, but with the real cache and Postgres TTLs the next ordinary refresh, five
    seconds on, took read-write 100 from Valkey alone: Postgres was not due."""
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_CACHE_TTL_S", 5.0)
    monkeypatch.setattr(rf, "_DB_TTL_S", 30.0)
    postgres.row = (True, 81)
    timed = _timed(postgres)
    _kept(monkeypatch, rf.StoredSwitch(False, 100, "database"), time.monotonic() - 1.0)

    def _meanwhile() -> rf.StoredSwitch | rf._NoRow:
        valkey.data = {_VALUE: "false", _VERSION: "100"}
        return timed()

    monkeypatch.setattr(rf, "_read_db", _meanwhile)
    valkey.data = {}

    rf._refresh_cache()

    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    # The next ordinary refresh: Postgres, read just now, is not due by its TTL.
    monkeypatch.setattr(rf, "_read_db", timed)
    reads = postgres.reads
    rf._refresh_cache()

    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    assert postgres.reads == reads + 1

    # A save of read-write 100 that Postgres does hold is followed again.
    postgres.row = (False, 100)
    rf._refresh_cache()
    assert rf._cache[0] is not None and rf._cache[0].read_only is False
    assert not rf._disputed_versions
    reads = postgres.reads
    rf._refresh_cache()
    assert postgres.reads == reads
    assert rf._cache[0] is not None and rf._cache[0].read_only is False


def test_overlapping_refreshes_keep_both_disputed_versions(stores, monkeypatch) -> None:
    """(High)refresh A's refill of read-only 81 was refused by a stale
    read-write 90 and paused; refresh B then disputed read-write 100 against Postgres's
    read-only 81; A resumed and replaced that dispute with 90. The next ordinary refresh,
    Postgres not due, followed read-write 100 from Valkey alone."""
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_CACHE_TTL_S", 5.0)
    monkeypatch.setattr(rf, "_DB_TTL_S", 30.0)
    postgres.row = (True, 81)
    timed = _timed(postgres)
    _kept(monkeypatch, rf.StoredSwitch(True, 81, "database"), time.monotonic() - 1.0)
    rf._db_read_at = None

    def _meanwhile() -> rf.StoredSwitch | rf._NoRow:
        # A's Postgres read: a stale read-write 90 reaches Valkey meanwhile.
        valkey.data = {_VALUE: "false", _VERSION: "90"}
        return timed()

    held_since = rf._held_since
    overlapped: list[bool] = []

    def _paused(read_version: int | None) -> tuple[bool, rf.StoredSwitch | None]:
        answer = held_since(read_version)
        if not overlapped:
            # A pauses here; refresh B runs: Valkey holds read-write 100 now.
            overlapped.append(True)
            valkey.data = {_VALUE: "false", _VERSION: "100"}
            monkeypatch.setattr(rf, "_read_db", timed)
            rf._refresh_cache(force_db=True)
            assert 100 in rf._disputed_versions
        return answer

    monkeypatch.setattr(rf, "_read_db", _meanwhile)
    monkeypatch.setattr(rf, "_held_since", _paused)
    valkey.data = {}

    rf._refresh_cache()

    assert overlapped and {90, 100} <= rf._disputed_versions.keys()
    # The next ordinary refresh: Postgres is not due by its TTL, yet it is read.
    reads = postgres.reads
    rf._refresh_cache()

    assert postgres.reads == reads + 1
    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    assert rf.is_adapter_read_only() is True

    # A save Postgres holds, above both, is followed again and ends both disputes.
    postgres.row = (False, 120)
    valkey.data = {_VALUE: "false", _VERSION: "120"}
    rf._refresh_cache(force_db=True)
    assert rf._cache[0] is not None and rf._cache[0].read_only is False
    assert not rf._disputed_versions


def test_a_version_key_without_its_value_does_not_hold_a_lost_version(stores, monkeypatch) -> None:
    """12-18 recheck: a refusal caused by a version key alone is not a newer value. The
    kept read-only 100 the database lost was held on every refresh, and every save
    numbered below it ignored (the 12-17 late case, through an evicted value key)."""
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_read_db", _timed(postgres))
    _kept(monkeypatch, rf.StoredSwitch(True, 100, "database"), time.monotonic() - 1.0)
    postgres.row = (True, 81)
    valkey.data = {_VERSION: "100"}

    rf._refresh_cache()

    assert rf._cache[0] is not None and rf._cache[0].version == 81
    assert rf._cache[0].read_only is True


def test_a_disputed_version_read_before_the_dispute_is_not_published(stores, monkeypatch) -> None:
    """(High)an ordinary refresh took read-write 100 from Valkey (Postgres not
    due) and paused before it published. A forced refresh then read Postgres's read-only
    81, disputed 100 and published 81. The first resumed and published read-write 100
    over it, the higher version: devices were written while Postgres said read-only."""
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_CACHE_TTL_S", 5.0)
    monkeypatch.setattr(rf, "_DB_TTL_S", 30.0)
    monkeypatch.setattr(rf, "_read_db", _timed(postgres))
    # From read-write 90: over a read-only state, a read-write value in Valkey is
    # confirmed in Postgres before it is followed, and this refresh would read.
    _kept(monkeypatch, rf.StoredSwitch(False, 90, "database"), time.monotonic() - 1.0)
    rf._db_read_at = time.monotonic()  # Postgres read just now: not due
    postgres.row = (True, 81)
    valkey.data = {_VALUE: "false", _VERSION: "100"}

    decide = rf._decide
    forced: list[bool] = []

    def _paused(cached, cache_unreadable, db):
        answer = decide(cached, cache_unreadable, db)
        if not forced:
            # The ordinary refresh has decided; a forced one runs before it publishes.
            forced.append(True)
            rf._refresh_cache(force_db=True)
            assert 100 in rf._disputed_versions
            assert rf._cache[0] is not None and rf._cache[0].version == 81
        return answer

    monkeypatch.setattr(rf, "_decide", _paused)
    reads = postgres.reads

    rf._refresh_cache()

    assert forced and postgres.reads == reads + 1  # the forced refresh's read only
    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    assert rf._cache[0].version == 81
    assert rf.is_adapter_read_only() is True


def test_a_read_sent_before_a_dispute_does_not_end_it(stores, monkeypatch) -> None:
    """(High)refresh A read read-only 110 from Postgres during a Valkey outage
    and stalled. The database was then restored to read-only 81, Valkey came back with
    a stale read-write 100, and refresh B disputed it. Refresh C read Valkey (100,
    disputed: not followed) and paused; A resumed and ended the dispute with its 110; C
    read 81 from Postgres, which dropped 110, and did not dispute 100 again. The next
    ordinary refresh followed read-write 100 from Valkey alone."""
    import threading
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_CACHE_TTL_S", 5.0)
    monkeypatch.setattr(rf, "_DB_TTL_S", 30.0)
    timed = _timed(postgres)
    _kept(monkeypatch, rf.StoredSwitch(True, 110, "database"), time.monotonic() - 1.0)
    rf._db_read_at = None
    postgres.row = (True, 110)
    valkey.down = True

    a_read, a_go, c_reads = threading.Event(), threading.Event(), threading.Event()
    after_a: list[bool] = []

    def _read() -> rf.StoredSwitch | rf._NoRow:
        if threading.current_thread() is a:
            answer = timed()  # read before the restore; the answer comes late
            a_read.set()
            assert a_go.wait(5.0)
            return answer
        if c_reads.is_set():
            # C has read Valkey and paused: A resumes and ends first.
            a_go.set()
            a.join(5.0)
            # Checked before C answers: C's own read disputes 100 again, so a check at
            # the end alone passed with A ending the dispute.
            after_a.append(100 in rf._disputed_versions)
        return timed()

    monkeypatch.setattr(rf, "_read_db", _read)
    a = threading.Thread(target=rf._refresh_cache)
    a.start()
    try:
        assert a_read.wait(5.0)

        # The restore: Postgres at read-only 81, Valkey back with a stale read-write 100.
        postgres.row = (True, 81)
        valkey.down = False
        valkey.data = {_VALUE: "false", _VERSION: "100"}
        rf._refresh_cache(force_db=True)  # B
        assert 100 in rf._disputed_versions

        c_reads.set()
        rf._refresh_cache()  # C
        c_reads.clear()
    finally:
        a_go.set()
        a.join(5.0)
    assert not a.is_alive()

    assert after_a == [True]
    assert 100 in rf._disputed_versions
    # The next ordinary refresh, Postgres not due by its TTL: Valkey's 100 is not followed.
    rf._refresh_cache()
    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    assert rf.is_adapter_read_only() is True

    # A save Postgres holds, read after the dispute, is followed again and ends it.
    postgres.row = (False, 120)
    valkey.data = {_VALUE: "false", _VERSION: "120"}
    rf._refresh_cache(force_db=True)
    assert rf._cache[0] is not None and rf._cache[0].read_only is False
    assert not rf._disputed_versions


def test_a_disputed_late_read_keeps_a_newer_read_only_answer(stores, monkeypatch) -> None:
    """(High)refresh X took read-write 80 and paused before it published;
    refresh A read read-write 100 from Postgres and stalled. The database was restored to
    read-only 81 and refresh B disputed Valkey's stale read-write 100; a save of read-only
    110 was then cached by an ordinary refresh. A resumed, took its 100 as the database's
    state and, its answer disputed, cleared what was published; X resumed and published
    read-write 80 with nothing newer left to compare it with."""
    import threading
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_CACHE_TTL_S", 5.0)
    monkeypatch.setattr(rf, "_DB_TTL_S", 30.0)
    timed = _timed(postgres)
    _kept(monkeypatch, rf.StoredSwitch(False, 80, "database"), time.monotonic() - 1.0)
    rf._db_read_at = time.monotonic()  # Postgres read just now: not due for X
    postgres.row = (False, 80)
    valkey.data = {_VALUE: "false", _VERSION: "80"}

    x_decided, x_go = threading.Event(), threading.Event()
    a_read, a_go = threading.Event(), threading.Event()
    decide = rf._decide

    def _decide_paused(cached, cache_unreadable, db):
        answer = decide(cached, cache_unreadable, db)
        if threading.current_thread() is x:
            x_decided.set()
            assert x_go.wait(5.0)
        return answer

    def _read() -> rf.StoredSwitch | rf._NoRow:
        answer = timed()
        if threading.current_thread() is a:
            a_read.set()
            assert a_go.wait(5.0)
        return answer

    monkeypatch.setattr(rf, "_decide", _decide_paused)
    monkeypatch.setattr(rf, "_read_db", _read)
    x = threading.Thread(target=rf._refresh_cache)
    a = threading.Thread(target=rf._refresh_cache, kwargs={"force_db": True})
    x.start()
    try:
        assert x_decided.wait(5.0)
        # A save of read-write 100: A reads it from Postgres and stalls.
        postgres.row = (False, 100)
        valkey.data = {_VALUE: "false", _VERSION: "100"}
        a.start()
        assert a_read.wait(5.0)

        # The restore: Postgres at read-only 81, Valkey still at read-write 100.
        postgres.row = (True, 81)
        rf._refresh_cache(force_db=True)  # B
        assert 100 in rf._disputed_versions
        # A save of read-only 110, cached by an ordinary refresh (Postgres not due).
        postgres.row = (True, 110)
        valkey.data = {_VALUE: "true", _VERSION: "110"}
        rf._refresh_cache()
        assert rf._cache[0] is not None and rf._cache[0].version == 110

        a_go.set()
        a.join(5.0)
        assert not a.is_alive()
        # A's late read-write 100 is not the database's state, and 110 stays published.
        assert isinstance(rf._db_state, rf.StoredSwitch) and rf._db_state.read_only is True
        assert rf._cache[0] is not None and rf._cache[0].version == 110
    finally:
        a_go.set()
        x_go.set()
        if a.ident is not None:
            a.join(5.0)
        x.join(5.0)
    assert not x.is_alive()

    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    assert rf._cache[0].version == 110
    assert rf.is_adapter_read_only() is True


def test_a_disputed_answer_with_none_to_fall_back_on_keeps_read_only(stores) -> None:
    """(High)a refresh whose own answer was a disputed read-write version, with
    no other to fall back on (both stores unreachable; the Postgres state an overlapping
    read left before the dispute), cleared the read-only 110 published here: a refresh
    that had decided an older read-write answer before it then published that one."""
    valkey, postgres = stores
    rf._cache, rf._cache_primed = (rf.StoredSwitch(True, 110, "cache"), 0.0), True
    rf._db_state = rf.StoredSwitch(False, 100, "database")
    rf._disputed_versions[100] = rf._db_read_seq
    valkey.down = True
    postgres.down = True

    rf._refresh_cache()

    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    assert rf._cache[0].version == 110


def _stalled_refresh(postgres: _Postgres, monkeypatch):
    """A forced refresh in its own thread whose Postgres read is answered (as the
    database was when it was sent) but reaches it only on ``go``; ``read`` is set once it
    has read."""
    import threading

    timed = _timed(postgres)
    read, go = threading.Event(), threading.Event()

    def _read() -> rf.StoredSwitch | rf._NoRow:
        answer = timed()
        if threading.current_thread() is thread:
            read.set()
            assert go.wait(5.0)
        return answer

    monkeypatch.setattr(rf, "_read_db", _read)
    thread = threading.Thread(target=rf._refresh_cache, kwargs={"force_db": True})
    return thread, read, go


def test_a_late_read_write_answer_below_the_disputed_version_is_not_taken(
    stores, monkeypatch
) -> None:
    """(High)refresh A read read-write 99 from Valkey and from Postgres, and its
    Postgres answer stalled. A save of read-write 100 followed, then a restore to
    read-only 81; refresh B read 81 (the 99 kept here dropped as lost) and disputed
    Valkey's 100. A's 99 then came: not the disputed version and above 81, it was taken
    as the database's state and published, and devices were written again."""
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_CACHE_TTL_S", 5.0)
    monkeypatch.setattr(rf, "_DB_TTL_S", 30.0)
    _kept(monkeypatch, rf.StoredSwitch(False, 99, "database"), time.monotonic() - 1.0)
    rf._db_read_at = None
    postgres.row = (False, 99)
    valkey.data = {_VALUE: "false", _VERSION: "99"}
    a, a_read, a_go = _stalled_refresh(postgres, monkeypatch)
    a.start()
    try:
        assert a_read.wait(5.0)
        postgres.row = (False, 100)  # a save of read-write 100
        valkey.data = {_VALUE: "false", _VERSION: "100"}
        postgres.row = (True, 81)  # the restore
        rf._refresh_cache(force_db=True)  # B
        assert 100 in rf._disputed_versions
        assert rf._cache[0] is not None and rf._cache[0].version == 81
    finally:
        a_go.set()
        a.join(5.0)
    assert not a.is_alive()

    assert isinstance(rf._db_state, rf.StoredSwitch) and rf._db_state.read_only is True
    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    assert rf._cache[0].version == 81
    assert rf.is_adapter_read_only() is True


def test_a_late_read_write_answer_never_lifts_a_read_only_one_read_after_it(
    stores, monkeypatch
) -> None:
    """(High)as above, with Valkey emptied by the restore, so nothing is
    disputed: refresh A's late read-write 99, the higher version, replaced the read-only
    81 a read sent after it had found, and A published it."""
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_CACHE_TTL_S", 5.0)
    monkeypatch.setattr(rf, "_DB_TTL_S", 30.0)
    _kept(monkeypatch, rf.StoredSwitch(False, 99, "database"), time.monotonic() - 1.0)
    rf._db_read_at = None
    postgres.row = (False, 99)
    valkey.data = {_VALUE: "false", _VERSION: "99"}
    a, a_read, a_go = _stalled_refresh(postgres, monkeypatch)
    a.start()
    try:
        assert a_read.wait(5.0)
        postgres.row = (True, 81)  # the restore, Valkey emptied with it
        valkey.data = {}
        rf._refresh_cache(force_db=True)  # B
        assert not rf._disputed_versions
        assert rf._cache[0] is not None and rf._cache[0].version == 81
    finally:
        a_go.set()
        a.join(5.0)
    assert not a.is_alive()

    assert isinstance(rf._db_state, rf.StoredSwitch) and rf._db_state.read_only is True
    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    assert rf.is_adapter_read_only() is True

    # A read sent after the read-only one finds a save of read-write 120: followed.
    postgres.row = (False, 120)
    valkey.data = {_VALUE: "false", _VERSION: "120"}
    rf._refresh_cache(force_db=True)
    assert rf._cache[0] is not None and rf._cache[0].read_only is False


def test_a_refresh_whose_postgres_answer_is_covered_publishes_nothing_read_write(
    stores, monkeypatch
) -> None:
    """(High)refresh A read read-write 90 from Valkey and read-write 100 from
    Postgres, and stalled. Postgres was restored to read-only 81; refresh B saw Valkey's
    100, disputed it and published 81. A's 100 was covered and not taken, but A's own
    Valkey 90, neither disputed nor below 81, was followed and published: read-write."""
    in_valkey, in_postgres = 90, 100
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_CACHE_TTL_S", 5.0)
    monkeypatch.setattr(rf, "_DB_TTL_S", 30.0)
    _kept(monkeypatch, rf.StoredSwitch(False, in_valkey, "database"), time.monotonic() - 1.0)
    rf._db_read_at = None
    postgres.row = (False, in_postgres)
    valkey.data = {_VALUE: "false", _VERSION: str(in_valkey)}
    a, a_read, a_go = _stalled_refresh(postgres, monkeypatch)
    a.start()
    try:
        assert a_read.wait(5.0)
        valkey.data = {_VALUE: "false", _VERSION: "100"}
        postgres.row = (True, 81)  # the restore
        rf._refresh_cache(force_db=True)  # B
        assert 100 in rf._disputed_versions
        assert rf._cache[0] is not None and rf._cache[0].version == 81
    finally:
        a_go.set()
        a.join(5.0)
    assert not a.is_alive()

    assert 100 in rf._disputed_versions
    assert isinstance(rf._db_state, rf.StoredSwitch) and rf._db_state.version == 81
    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    assert rf._cache[0].version == 81
    assert rf.is_adapter_read_only() is True


class _Stalls:
    """Forced refreshes in their own threads whose Postgres reads are held: answered as
    the database was when the query was sent (``late``: when it runs, on release), and
    handed to the refresh only on release. ``connecting``: held before the query goes,
    as a connection still being made; it is sent, stamped and answered on release."""

    def __init__(self, postgres: _Postgres, monkeypatch) -> None:
        self._postgres = postgres
        self._held: dict[Any, tuple[Any, Any, str]] = {}
        monkeypatch.setattr(rf, "_read_db", self._read)

    def _read(self) -> rf.StoredSwitch | rf._NoRow:
        import threading
        import time
        from dataclasses import replace

        sent = time.monotonic()
        held = self._held.get(threading.current_thread())
        mode = held[2] if held is not None else ""
        if held is not None and mode in ("late", "connecting"):
            held[0].set()
            assert held[1].wait(5.0)
            if mode == "connecting":
                sent = time.monotonic()  # the query goes once connected
        answer = self._postgres()
        if held is not None and mode == "answered":
            held[0].set()
            assert held[1].wait(5.0)
        if isinstance(answer, rf.StoredSwitch):
            return replace(answer, read_started=sent)
        return answer

    def start(self, *, late: bool = False, connecting: bool = False) -> Any:
        """A forced refresh, returned once its read has begun (and, unless ``late`` or
        ``connecting``, been answered)."""
        import threading

        read, go = threading.Event(), threading.Event()
        thread = threading.Thread(target=rf._refresh_cache, kwargs={"force_db": True})
        mode = "connecting" if connecting else "late" if late else "answered"
        self._held[thread] = (read, go, mode)
        thread.start()
        assert read.wait(5.0)
        return thread

    def release(self, thread: Any) -> None:
        self._held[thread][1].set()
        thread.join(5.0)
        assert not thread.is_alive()

    def release_all(self) -> None:
        for thread, (_read, go, _mode) in self._held.items():
            go.set()
            thread.join(5.0)


def test_a_late_read_write_answer_is_covered_by_the_order_of_the_reads(stores, monkeypatch) -> None:
    """(Low, for's rule)refresh B sent its query first, and it ran after
    a restore: read-only 81, and B disputed Valkey's read-write 100. Refresh A, sent after
    B but run before the restore, answered read-write 99 once the dispute stood: no
    read-only answer was sent after A's, so only the order of the reads covers it. By
    version (99 below the disputed 100) it was taken as the database's state, and with
    Postgres down the next refresh published it."""
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_CACHE_TTL_S", 5.0)
    monkeypatch.setattr(rf, "_DB_TTL_S", 30.0)
    _kept(monkeypatch, rf.StoredSwitch(False, 99, "database"), time.monotonic() - 1.0)
    rf._db_read_at = None
    postgres.row = (False, 99)
    valkey.data = {_VALUE: "false", _VERSION: "100"}
    stalls = _Stalls(postgres, monkeypatch)
    try:
        b = stalls.start(late=True)  # sent first, run after the restore
        a = stalls.start()  # sent second, run now: read-write 99
        postgres.row = (True, 81)  # the restore
        stalls.release(b)
        assert 100 in rf._disputed_versions
        stalls.release(a)
    finally:
        stalls.release_all()

    assert isinstance(rf._db_state, rf.StoredSwitch) and rf._db_state.read_only is True
    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    postgres.down = True
    rf._refresh_cache()
    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    assert rf.is_adapter_read_only() is True


def test_a_read_write_state_taken_after_a_read_only_query_was_sent_is_not_published(
    stores, monkeypatch
) -> None:
    """(High)refresh A read read-write 99 and stalled. After a save of 100 and a
    restore to read-only 81, forced refresh B read Valkey's 100 and sent its query. A then
    took its 99 as the Postgres state, after B's query was sent, so B could not show it
    lost, kept it as the higher version and disputed 100; its fallback decided again from
    the Postgres state and published read-write 99, though B had read read-only 81."""
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_CACHE_TTL_S", 5.0)
    monkeypatch.setattr(rf, "_DB_TTL_S", 30.0)
    _kept(monkeypatch, rf.StoredSwitch(False, 99, "database"), time.monotonic() - 1.0)
    rf._db_read_at = None
    postgres.row = (False, 99)
    valkey.data = {_VALUE: "false", _VERSION: "99"}
    stalls = _Stalls(postgres, monkeypatch)
    try:
        a = stalls.start()  # read-write 99
        postgres.row = (False, 100)  # a save of read-write 100
        valkey.data = {_VALUE: "false", _VERSION: "100"}
        postgres.row = (True, 81)  # the restore
        b = stalls.start()  # Valkey 100; Postgres read-only 81
        stalls.release(a)
        stalls.release(b)
    finally:
        stalls.release_all()

    assert 100 in rf._disputed_versions
    assert isinstance(rf._db_state, rf.StoredSwitch) and rf._db_state.read_only is True
    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    assert rf._cache[0].version == 81
    assert rf.is_adapter_read_only() is True


def test_an_earlier_read_only_answer_does_not_move_the_mark_back(stores, monkeypatch) -> None:
    """(High)refresh C read read-only 81 and stalled; after a save of read-write
    99, refresh A read it and stalled. A restore to read-only 81 emptied Valkey, and
    refresh B read and published 81. C resumed first, and its equal version replaced
    B's answer with C's earlier time; A then passed the check against the read-only
    state's time, took 99 and published it."""
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_CACHE_TTL_S", 5.0)
    monkeypatch.setattr(rf, "_DB_TTL_S", 30.0)
    _kept(monkeypatch, rf.StoredSwitch(True, 81, "database"), time.monotonic() - 1.0)
    rf._db_read_at = None
    postgres.row = (True, 81)
    valkey.data = {_VALUE: "true", _VERSION: "81"}
    stalls = _Stalls(postgres, monkeypatch)
    try:
        c = stalls.start()  # read-only 81
        postgres.row = (False, 99)  # a save of read-write 99
        valkey.data = {_VALUE: "false", _VERSION: "99"}
        a = stalls.start()  # read-write 99
        postgres.row = (True, 81)  # the restore, Valkey emptied with it
        valkey.data = {}
        rf._refresh_cache(force_db=True)  # B
        assert rf._cache[0] is not None and rf._cache[0].version == 81
        stalls.release(c)
        stalls.release(a)
    finally:
        stalls.release_all()

    assert isinstance(rf._db_state, rf.StoredSwitch) and rf._db_state.read_only is True
    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    assert rf.is_adapter_read_only() is True


@pytest.mark.parametrize("b_runs", ["before_the_refill", "during_the_refill"])
def test_a_stale_read_write_answer_is_not_written_back_to_valkey(
    stores, monkeypatch, b_runs
) -> None:
    """(High)refresh A read an empty Valkey and read-write 99 from Postgres, and
    paused before its refill. After a restore, refresh B read read-only 81, published it
    and refilled Valkey with 81. A resumed and wrote 99 over it (a higher version): A kept
    81 itself, but the next ordinary refresh, Postgres not due, followed 99 from Valkey.
    ``during_the_refill``: B ran after A's check, while A's write was on its way."""
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_CACHE_TTL_S", 5.0)
    monkeypatch.setattr(rf, "_DB_TTL_S", 30.0)
    monkeypatch.setattr(rf, "_read_db", _timed(postgres))
    _kept(monkeypatch, rf.StoredSwitch(False, 99, "database"), time.monotonic() - 1.0)
    rf._db_read_at = None
    postgres.row = (False, 99)
    valkey.data = {}
    ran: list[bool] = []

    def _b() -> None:
        if not ran:
            ran.append(True)
            postgres.row = (True, 81)  # the restore
            rf._refresh_cache(force_db=True)  # B
            assert valkey.data.get(_VALUE) == "true"

    decide, write = rf._decide, rf._write_cache

    def _decided(cached, cache_unreadable, db):
        answer = decide(cached, cache_unreadable, db)
        if b_runs == "before_the_refill":
            _b()
        return answer

    def _writing(stored: rf.StoredSwitch, **kwargs: Any) -> bool:
        if b_runs == "during_the_refill" and not stored.read_only:
            _b()
        return write(stored, **kwargs)

    monkeypatch.setattr(rf, "_decide", _decided)
    monkeypatch.setattr(rf, "_write_cache", _writing)

    rf._refresh_cache(force_db=True)  # A

    assert ran
    assert valkey.data.get(_VALUE) == "true" or 99 in rf._disputed_versions
    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    # The next ordinary refresh, Postgres not due by its TTL.
    rf._refresh_cache()
    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    assert rf.is_adapter_read_only() is True


def test_a_read_is_judged_by_when_its_query_went(stores, monkeypatch) -> None:
    """(High)refresh B began connecting first; refresh A connected faster, read
    read-write 99 and stalled. Postgres was restored to read-only 81, Valkey empty; B
    then sent its query and published 81. Judged by when each refresh began rather than
    when its query went, A passed as newer than B's read-only answer and published 99."""
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_CACHE_TTL_S", 5.0)
    monkeypatch.setattr(rf, "_DB_TTL_S", 30.0)
    _kept(monkeypatch, rf.StoredSwitch(False, 99, "database"), time.monotonic() - 1.0)
    rf._db_read_at = None
    postgres.row = (False, 99)
    valkey.data = {}  # nothing in Valkey for B to dispute: no dispute covers A
    stalls = _Stalls(postgres, monkeypatch)
    try:
        b = stalls.start(connecting=True)  # begins first, still connecting
        a = stalls.start()  # its query goes now: read-write 99
        postgres.row = (True, 81)  # the restore
        stalls.release(b)  # its query goes now: read-only 81
        assert not rf._disputed_versions
        assert rf._cache[0] is not None and rf._cache[0].version == 81
        stalls.release(a)
    finally:
        stalls.release_all()

    assert isinstance(rf._db_state, rf.StoredSwitch) and rf._db_state.read_only is True
    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    assert rf.is_adapter_read_only() is True


def test_a_promoted_read_only_answer_is_a_read_only_read(stores, monkeypatch) -> None:
    """(High)a cold worker's refresh A read read-write 99 from Postgres and
    stalled, Valkey still holding read-only 81. A restore left no row; refresh B promoted
    Valkey's 81 and read it back from Postgres, but that read-only answer was not
    recorded as one, and A then took its 99 and published it."""
    valkey, postgres = stores
    monkeypatch.setattr(rf, "_CACHE_TTL_S", 5.0)
    monkeypatch.setattr(rf, "_DB_TTL_S", 30.0)
    postgres.row = (False, 99)
    valkey.data = {_VALUE: "true", _VERSION: "81"}
    stalls = _Stalls(postgres, monkeypatch)
    try:
        a = stalls.start()  # read-write 99
        postgres.row = None  # the restore: no row
        rf._refresh_cache(force_db=True)  # B promotes 81 and reads it back
        assert postgres.row == (True, 81)
        assert rf._cache[0] is not None and rf._cache[0].version == 81
        stalls.release(a)
    finally:
        stalls.release_all()

    assert isinstance(rf._db_state, rf.StoredSwitch) and rf._db_state.read_only is True
    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    assert rf.is_adapter_read_only() is True


def test_an_overtaken_refill_whose_reply_was_lost_is_disputed(stores, monkeypatch) -> None:
    """(High)refresh A refilled Valkey with read-write 99 while refresh B read
    read-only 81 after a restore and refilled it; Valkey took A's 99 but its reply was
    lost. The error left 99 undisputed, and the next ordinary refresh followed it."""
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_CACHE_TTL_S", 5.0)
    monkeypatch.setattr(rf, "_DB_TTL_S", 30.0)
    monkeypatch.setattr(rf, "_read_db", _timed(postgres))
    _kept(monkeypatch, rf.StoredSwitch(False, 99, "database"), time.monotonic() - 1.0)
    rf._db_read_at = None
    postgres.row = (False, 99)
    valkey.data = {}
    ran: list[bool] = []
    write = rf._write_cache

    def _writing(stored: rf.StoredSwitch, **kwargs: Any) -> bool:
        if stored.read_only or ran:
            return write(stored, **kwargs)
        ran.append(True)
        postgres.row = (True, 81)  # the restore
        rf._refresh_cache(force_db=True)  # B
        assert valkey.data.get(_VALUE) == "true"
        # Since F122 the 81 B refilled refuses A's 99 (A never saw it): that case is in
        # test_runtime_flags_two_processes.py. Here B's 81 does not stay (Valkey restarted
        # after B's refill), so A's 99 lands where nothing refuses it ...
        valkey.data.clear()
        write(stored, **kwargs)  # Valkey takes 99 ...
        raise TimeoutError("... and its reply is lost")

    monkeypatch.setattr(rf, "_write_cache", _writing)

    rf._refresh_cache(force_db=True)  # A

    assert ran and valkey.data.get(_VALUE) == "false"
    assert 99 in rf._disputed_versions
    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    rf._refresh_cache()  # ordinary, Postgres not due by its TTL
    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    assert rf.is_adapter_read_only() is True


def test_a_read_write_value_in_valkey_above_a_read_only_state_is_confirmed_first(
    stores, monkeypatch
) -> None:
    """(High)another process wrote a read-write 99 the database had lost over
    Valkey's read-only 81 (its dispute of it stays its own). This process, which had just
    read read-only 81, followed 99 from Valkey alone on its next ordinary refresh,
    Postgres not due. A save Postgres holds is followed after one read."""
    valkey, postgres = stores
    monkeypatch.setattr(rf, "_CACHE_TTL_S", 5.0)
    monkeypatch.setattr(rf, "_DB_TTL_S", 30.0)
    monkeypatch.setattr(rf, "_read_db", _timed(postgres))
    postgres.row = (True, 81)
    valkey.data = {_VALUE: "true", _VERSION: "81"}
    rf._refresh_cache(force_db=True)
    assert rf._cache[0] is not None and rf._cache[0].read_only is True

    valkey.data = {_VALUE: "false", _VERSION: "99"}  # the other process's late refill
    reads = postgres.reads
    rf._refresh_cache()  # ordinary, Postgres not due by its TTL

    assert postgres.reads == reads + 1
    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    assert 99 in rf._disputed_versions
    assert rf.is_adapter_read_only() is True

    postgres.row = (False, 120)  # the operator turns read-only off
    valkey.data = {_VALUE: "false", _VERSION: "120"}
    rf._refresh_cache()
    assert rf._cache[0] is not None and rf._cache[0].read_only is False


class _SaveSession:
    """The session a save writes through: the row is written at ``version`` as the
    statement runs."""

    def __init__(self, postgres: _Postgres, read_only: bool, version: int) -> None:
        self._postgres = postgres
        self._row = (read_only, version)
        self.bind = None

    async def execute(self, _statement: Any) -> Any:
        from types import SimpleNamespace

        self._postgres.row = self._row
        version = self._row[1]
        return SimpleNamespace(scalar_one=lambda: version)

    async def commit(self) -> None:
        return None


async def test_a_save_a_read_only_answer_overtook_is_not_followed(stores, monkeypatch) -> None:
    """(High)a save of read-write 99 committed and was delayed on its way to
    Valkey. A restore to read-only 81 followed, and a refresh published 81 and refilled
    Valkey with it. The save then wrote 99 over it and published it, stamped after the
    read-only answer though committed before it; the next ordinary refresh followed 99."""
    import time

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_CACHE_TTL_S", 5.0)
    monkeypatch.setattr(rf, "_DB_TTL_S", 30.0)
    monkeypatch.setattr(rf, "_read_db", _timed(postgres))
    _kept(monkeypatch, rf.StoredSwitch(True, 98, "database"), time.monotonic() - 1.0)
    postgres.row = (True, 98)
    valkey.data = {_VALUE: "true", _VERSION: "98"}
    ran: list[bool] = []
    write = rf._write_cache

    def _writing(stored: rf.StoredSwitch, **kwargs: Any) -> bool:
        if not ran and not stored.read_only:
            ran.append(True)
            postgres.row = (True, 81)  # the restore, Valkey emptied with it
            valkey.data = {}
            rf._refresh_cache(force_db=True)
            assert rf._cache[0] is not None and rf._cache[0].version == 81
        return write(stored, **kwargs)

    monkeypatch.setattr(rf, "_write_cache", _writing)

    await rf.store_adapter_read_only(_SaveSession(postgres, False, 99), False)

    assert ran
    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    assert 99 in rf._disputed_versions
    rf._refresh_cache()  # ordinary, Postgres not due by its TTL
    assert rf._cache[0] is not None and rf._cache[0].read_only is True
    assert rf.is_adapter_read_only() is True


def test_a_late_read_sent_before_a_restore_does_not_replace_the_read_sent_after(
    stores, monkeypatch
) -> None:
    """F46 (Medium): refresh A sent its query before a restore and was answered
    read-only 110; refresh B, sent after the restore, read the read-write 81 and refilled
    Valkey with it. A's answer, handed back late, replaced B's as the higher version, and
    A wrote read-only 110 into Valkey over the 81: every process then followed 110 from
    Valkey above Postgres's 81, read-only until the switch was saved again."""
    valkey, postgres = stores
    monkeypatch.setattr(rf, "_CACHE_TTL_S", 5.0)
    monkeypatch.setattr(rf, "_DB_TTL_S", 30.0)
    postgres.row = (True, 110)
    stalls = _Stalls(postgres, monkeypatch)
    try:
        a = stalls.start()  # Valkey empty; Postgres answered read-only 110, handed back late
        postgres.row = (False, 81)  # the restore
        rf._refresh_cache(force_db=True)  # B, sent after it: read-write 81, refilled
        assert valkey.data == {_VALUE: "false", _VERSION: "81"}
        stalls.release(a)
    finally:
        stalls.release_all()

    assert isinstance(rf._db_state, rf.StoredSwitch) and rf._db_state.version == 81
    assert valkey.data == {_VALUE: "false", _VERSION: "81"}
    assert rf._cache[0] is not None and rf._cache[0].read_only is False
    rf._refresh_cache()  # ordinary, Postgres not due by its TTL: Valkey's 81 is followed
    assert rf._cache[0] is not None and rf._cache[0].read_only is False
    assert rf.is_adapter_read_only() is False


def test_a_late_promoted_read_back_does_not_replace_a_read_sent_after_it(
    stores, monkeypatch
) -> None:
    """R10 (F46 on the promote path): a cold worker's refresh A found no row and promoted
    Valkey's read-only 50; another process had saved read-only 110 meanwhile, so A's
    read-back answered 110, and was handed back late. A restore to read-write 81 followed,
    and refresh B, sent after the read-back, read 81 and refilled Valkey. A's 110, the
    higher version, replaced B's 81 and was refilled into Valkey over it: every process
    then followed 110 above Postgres's 81, read-only until the switch was saved again."""
    import threading
    import time
    from dataclasses import replace

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_CACHE_TTL_S", 5.0)
    monkeypatch.setattr(rf, "_DB_TTL_S", 30.0)
    valkey.data = {_VALUE: "true", _VERSION: "50"}
    postgres.row = None
    promoting, saved, answered, go = (threading.Event() for _ in range(4))

    def _promote(cached: rf.StoredSwitch) -> rf.StoredSwitch | rf._NoRow:
        promoting.set()
        assert saved.wait(5.0)
        sent = time.monotonic()
        answer = postgres.promote(cached)  # the row saved meanwhile is kept and read back
        answered.set()
        assert go.wait(5.0)
        if isinstance(answer, rf.StoredSwitch):
            return replace(answer, read_started=sent)
        return answer

    monkeypatch.setattr(rf, "_promote_cached", _promote)
    a = threading.Thread(target=rf._refresh_cache, kwargs={"force_db": True})
    a.start()
    try:
        assert promoting.wait(5.0)
        postgres.row = (True, 110)  # another process's save
        saved.set()
        assert answered.wait(5.0)
        postgres.row = (False, 81)  # the restore, Valkey emptied with it
        valkey.data = {}
        rf._refresh_cache(force_db=True)  # B, sent after A's read-back
        assert valkey.data == {_VALUE: "false", _VERSION: "81"}
    finally:
        saved.set()
        go.set()
        a.join(5.0)
    assert not a.is_alive()

    assert isinstance(rf._db_state, rf.StoredSwitch) and rf._db_state.version == 81
    assert valkey.data == {_VALUE: "false", _VERSION: "81"}
    assert rf._cache[0] is not None and rf._cache[0].read_only is False
    assert rf.is_adapter_read_only() is False


async def test_a_save_does_not_replace_a_postgres_read_sent_after_its_commit(
    stores, monkeypatch
) -> None:
    """R10 (F46 on the save path): a save of read-only 110 committed; before it took its
    answer in, a restore to read-write 81 followed, read by a refresh sent after the
    commit. The save's 110, the higher version, replaced that read as the Postgres state,
    though a read sent after a commit holds the save unless the database went back."""
    import app.core.controller_reach as controller_reach

    valkey, postgres = stores
    monkeypatch.setattr(rf, "_CACHE_TTL_S", 5.0)
    monkeypatch.setattr(rf, "_DB_TTL_S", 30.0)
    monkeypatch.setattr(rf, "_read_db", _timed(postgres))

    async def _drained(*_a: Any, **_k: Any) -> bool:
        return True

    monkeypatch.setattr(controller_reach, "wait_for_writes_in_flight", _drained)
    postgres.row = (False, 100)
    valkey.data = {_VALUE: "false", _VERSION: "100"}
    rf._refresh_cache(force_db=True)
    write = rf._write_cache
    ran: list[bool] = []

    def _writing(stored: rf.StoredSwitch, **kwargs: Any) -> bool:
        if stored.version != 110:
            return write(stored, **kwargs)
        ran.append(True)
        postgres.row = (False, 81)  # the restore, Valkey emptied with it
        valkey.data = {}
        rf._refresh_cache(force_db=True)  # sent after the save's commit
        assert isinstance(rf._db_state, rf.StoredSwitch) and rf._db_state.version == 81
        raise ConnectionError("valkey unreachable")  # the save's own write is lost

    monkeypatch.setattr(rf, "_write_cache", _writing)

    await rf.store_adapter_read_only(_SaveSession(postgres, True, 110), True)

    assert ran
    assert isinstance(rf._db_state, rf.StoredSwitch) and rf._db_state.version == 81
    assert valkey.data == {_VALUE: "false", _VERSION: "81"}
