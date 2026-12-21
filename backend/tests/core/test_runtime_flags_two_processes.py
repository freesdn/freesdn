# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
Two processes share Valkey and Postgres; the read-only marks each one keeps are its
own (F122).

A process that had read read-write 99 from Postgres, before a restore took the
database back to read-only 81, put its 99 back in Valkey over the 81 another process
had refilled after the restore: the higher version, and the read-only answer that
overtook it was the other process's. Valkey then held a read-write value the database
had lost, until the next save; processes that had not read Postgres since followed it,
and the others read Postgres on every refresh to dispute it.

Each process here is its own copy of the module, so nothing one of them marks is seen
by the other, as between two workers.
"""

from __future__ import annotations

import importlib.util
import sys
import time
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

import app.core.runtime_flags as rf

_VALUE = rf._REDIS_KEY
_VERSION = rf._REDIS_VERSION_KEY


class _Valkey:
    """Shared by both processes. Runs the compare-and-set the Lua script runs: a newer
    version only, and read-write over a read-only value only when the writer saw that
    very value (its version, sent as the third argument) before the read behind it."""

    def __init__(self) -> None:
        self.data: dict[str, str] = {}

    def mget(self, keys: list[str]) -> list[str | None]:
        return [self.data.get(k) for k in keys]

    def eval(self, script: str, numkeys: int, *args: Any) -> int:
        assert script == rf._CAS_SCRIPT and numkeys == 2
        value_key, version_key, value, version, *seen = args
        cur = int(self.data.get(version_key, "-1"))
        new = int(version)
        if not (new > cur or (value_key not in self.data and new >= cur)):
            return 0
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


class _Postgres:
    def __init__(self) -> None:
        self.row: tuple[bool, int] | None = None
        self.reads = 0

    def reader(self, mod: ModuleType) -> Any:
        def _read() -> Any:
            sent = time.monotonic()
            self.reads += 1
            if self.row is None:
                return mod._NO_ROW
            return mod.StoredSwitch(self.row[0], self.row[1], "database", read_started=sent)

        return _read


class _SaveSession:
    """The session a save writes through: the row takes ``version`` as it runs."""

    def __init__(self, postgres: _Postgres, read_only: bool, version: int) -> None:
        self._postgres = postgres
        self._row = (read_only, version)
        self.bind = None

    async def execute(self, _statement: Any) -> Any:
        self._postgres.row = self._row
        version = self._row[1]
        return SimpleNamespace(scalar_one=lambda: version)

    async def commit(self) -> None:
        return None


@pytest.fixture
def stores() -> tuple[_Valkey, _Postgres]:
    return _Valkey(), _Postgres()


def _process(name: str, stores: tuple[_Valkey, _Postgres], monkeypatch) -> ModuleType:
    """A fresh copy of the module: a process of its own on the shared stores."""
    valkey, postgres = stores
    spec = importlib.util.spec_from_file_location(f"app.core._rf_process_{name}", rf.__file__)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, mod)
    spec.loader.exec_module(mod)
    mod._client = valkey
    mod._read_db = postgres.reader(mod)
    mod._env_default = lambda: False
    mod._CACHE_TTL_S = 5.0
    mod._DB_TTL_S = 30.0
    return mod


def _restore(stores: tuple[_Valkey, _Postgres]) -> None:
    """The database goes back to read-only 81; Valkey restarts empty with it."""
    valkey, postgres = stores
    postgres.row = (True, 81)
    valkey.data.clear()


def test_a_process_behind_a_restore_does_not_refill_its_read_write(stores, monkeypatch) -> None:
    """A read read-write 99, the database was restored to read-only 81 and B refilled
    Valkey with it; A's next ordinary refresh, Postgres not due by its TTL, put 99 back
    over the 81."""
    valkey, postgres = stores
    postgres.row = (False, 99)
    a = _process("a", stores, monkeypatch)
    a._refresh_cache(force_db=True)
    assert valkey.data == {_VALUE: "false", _VERSION: "99"}

    _restore(stores)
    b = _process("b", stores, monkeypatch)
    b._refresh_cache(force_db=True)
    assert valkey.data == {_VALUE: "true", _VERSION: "81"}

    a._refresh_cache()  # ordinary: Postgres not due for A

    assert valkey.data == {_VALUE: "true", _VERSION: "81"}
    assert a._cache[0] is not None and a._cache[0].read_only is True
    # B needs no Postgres read to stay where it is: nothing in Valkey to dispute.
    reads = postgres.reads
    b._refresh_cache()
    assert postgres.reads == reads
    assert b._cache[0] is not None and b._cache[0].read_only is True


def test_a_refill_overtaken_by_another_process_is_refused(stores, monkeypatch) -> None:
    """A late refill, across two processes: A read an empty Valkey and read-write
    99 from Postgres; before its refill was written, the restore came and B refilled
    Valkey with read-only 81. A's refill then wrote 99 over it: A's mark of a read-only
    answer was empty, B's is B's own."""
    valkey, postgres = stores
    postgres.row = (False, 99)
    a = _process("a", stores, monkeypatch)
    b = _process("b", stores, monkeypatch)
    write = a._write_cache
    ran: list[bool] = []

    def _writing(stored: Any, **kwargs: Any) -> bool:
        if not stored.read_only and not ran:
            ran.append(True)
            _restore(stores)
            b._refresh_cache(force_db=True)
            assert valkey.data == {_VALUE: "true", _VERSION: "81"}
        return bool(write(stored, **kwargs))

    a._write_cache = _writing

    a._refresh_cache(force_db=True)

    assert ran
    assert valkey.data == {_VALUE: "true", _VERSION: "81"}
    a._refresh_cache()  # ordinary: Postgres not due for A
    assert valkey.data == {_VALUE: "true", _VERSION: "81"}
    assert a._cache[0] is not None and a._cache[0].read_only is True


async def test_a_save_overtaken_by_another_process_is_not_written(stores, monkeypatch) -> None:
    """A delayed save, across two processes: A saved read-write 99 over the
    read-only 98 it saw in Valkey and was delayed on its way there; the restore came and
    B refilled Valkey with read-only 81. A's save then wrote 99 over it."""
    valkey, postgres = stores
    postgres.row = (True, 98)
    valkey.data = {_VALUE: "true", _VERSION: "98"}
    a = _process("a", stores, monkeypatch)
    b = _process("b", stores, monkeypatch)
    a._refresh_cache(force_db=True)
    write = a._write_cache
    ran: list[bool] = []

    def _writing(stored: Any, **kwargs: Any) -> bool:
        if not stored.read_only and not ran:
            ran.append(True)
            _restore(stores)
            b._refresh_cache(force_db=True)
        return bool(write(stored, **kwargs))

    a._write_cache = _writing

    saved = await a.store_adapter_read_only(_SaveSession(postgres, False, 99), False)

    assert ran
    assert saved.propagated is False
    assert valkey.data == {_VALUE: "true", _VERSION: "81"}
    a._cache = (a._cache[0], 0.0)
    a._refresh_cache()  # ordinary: Postgres not due for A
    assert valkey.data == {_VALUE: "true", _VERSION: "81"}
    assert a._cache[0] is not None and a._cache[0].read_only is True


# ── Controls: what was right before stays right ──────────────────────────────


def test_a_save_another_process_missed_still_reaches_valkey(stores, monkeypatch) -> None:
    """A save of read-write 99 whose Valkey update was missed: the read-only 81 in
    Valkey is older, and a process whose Postgres read went after its Valkey read
    refills 99 over it."""
    valkey, postgres = stores
    postgres.row = (True, 81)
    valkey.data = {_VALUE: "true", _VERSION: "81"}
    a = _process("a", stores, monkeypatch)
    a._refresh_cache(force_db=True)
    assert a._cache[0] is not None and a._cache[0].read_only is True

    postgres.row = (False, 99)  # saved elsewhere; its Valkey write failed
    a._refresh_cache(force_db=True)

    assert valkey.data == {_VALUE: "false", _VERSION: "99"}
    assert a._cache[0] is not None and a._cache[0].read_only is False


def test_a_read_write_state_behind_valkey_is_refilled_after_one_read(stores, monkeypatch) -> None:
    """A holds read-write 99 from Postgres while Valkey still holds the read-only 81 a
    missed update left: its ordinary refresh reads Postgres once, then refills."""
    valkey, postgres = stores
    postgres.row = (False, 99)
    valkey.data = {_VALUE: "true", _VERSION: "81"}
    a = _process("a", stores, monkeypatch)
    a._refresh_cache(force_db=True)
    assert valkey.data == {_VALUE: "false", _VERSION: "99"}

    valkey.data = {_VALUE: "true", _VERSION: "81"}  # a refill of an older read landed
    a._refresh_cache()

    assert valkey.data == {_VALUE: "false", _VERSION: "99"}
    assert a._cache[0] is not None and a._cache[0].read_only is False


async def test_a_save_over_the_read_only_value_it_saw_is_written(stores, monkeypatch) -> None:
    valkey, postgres = stores
    postgres.row = (True, 81)
    valkey.data = {_VALUE: "true", _VERSION: "81"}
    a = _process("a", stores, monkeypatch)
    a._refresh_cache(force_db=True)

    saved = await a.store_adapter_read_only(_SaveSession(postgres, False, 99), False)

    assert saved.propagated is True
    assert valkey.data == {_VALUE: "false", _VERSION: "99"}
