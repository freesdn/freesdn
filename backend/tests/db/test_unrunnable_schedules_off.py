# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Migration 072 turns off the agent schedules saved before 27.01 with a cron no agent
runs (R7): the agent skipped them and only logged it, and the list showed them active
for good. Run here against a recorded connection: a schedule still on whose cron fails
the agent's rules is turned off, one an edit changed meanwhile is left alone, a good
one is not touched, and the revision refuses to be written out as SQL."""

from __future__ import annotations

import importlib.util
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

VERSIONS = Path(__file__).resolve().parents[2] / "alembic" / "versions"
REVISION = "072_unrunnable_schedules_off"


def _revision() -> Any:
    spec = importlib.util.spec_from_file_location("sched_072", VERSIONS / f"{REVISION}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Bind:
    """Answers the read with ``rows``; an update of an id in ``edited`` finds no row
    (an edit an older API made between the read and the write)."""

    def __init__(self, rows: list[tuple[Any, str]], edited: frozenset[Any] = frozenset()):
        self.rows = rows
        self.edited = edited
        self.reads: list[str] = []
        self.writes: list[dict[str, Any]] = []

    def execute(self, statement: Any, params: Any = None) -> Any:
        text = " ".join(str(statement).split())
        if text.startswith("SELECT"):
            self.reads.append(text)
            return SimpleNamespace(all=lambda: list(self.rows))
        assert text.startswith("UPDATE"), text
        self.writes.append({"text": text, **(params or {})})
        return SimpleNamespace(rowcount=0 if params["id"] in self.edited else 1)


def _wire(monkeypatch: pytest.MonkeyPatch, revision: Any, bind: Any, *, present: bool = True):
    monkeypatch.setattr(revision, "context", SimpleNamespace(is_offline_mode=lambda: False))
    monkeypatch.setattr(revision, "op", SimpleNamespace(get_bind=lambda: bind))
    monkeypatch.setattr(revision, "_present", lambda _bind: present)


def test_a_schedule_whose_cron_no_agent_runs_is_turned_off(monkeypatch, caplog) -> None:
    revision = _revision()
    every_minute, daily, no_date, garbage, edited = (uuid4() for _ in range(5))
    bind = _Bind(
        [
            (every_minute, "* * * * *"),
            (daily, "0 3 * * *"),
            (no_date, "0 0 31 2 *"),
            (garbage, "not a cron"),
            (edited, "*/2 * * * *"),
        ],
        edited=frozenset({edited}),
    )
    _wire(monkeypatch, revision, bind)

    with caplog.at_level(logging.WARNING, logger="alembic.runtime.migration"):
        revision.upgrade()

    assert bind.reads and "enabled IS TRUE AND deleted_at IS NULL" in bind.reads[0]
    written = {w["id"]: w["cron"] for w in bind.writes}
    # Each failing schedule, by id and with the cron it was judged on; never the good one.
    assert written == {
        every_minute: "* * * * *",
        no_date: "0 0 31 2 *",
        garbage: "not a cron",
        edited: "*/2 * * * *",
    }
    for write in bind.writes:
        assert "SET enabled = FALSE" in write["text"]
        assert "WHERE id = :id AND cron = :cron AND enabled IS TRUE" in write["text"]
    # Logged by id with the reason; the one an edit changed is not claimed.
    logged = caplog.text
    assert str(every_minute) in logged and "minute(s) apart" in logged
    assert str(no_date) in logged and "no date that exists" in logged
    assert str(garbage) in logged
    assert str(edited) not in logged
    assert str(daily) not in logged


def test_without_the_table_nothing_is_read(monkeypatch) -> None:
    revision = _revision()
    bind = _Bind([(uuid4(), "* * * * *")])
    _wire(monkeypatch, revision, bind, present=False)

    revision.upgrade()

    assert bind.reads == [] and bind.writes == []


def test_the_revision_refuses_to_be_written_out_as_sql(monkeypatch) -> None:
    revision = _revision()
    monkeypatch.setattr(revision, "context", SimpleNamespace(is_offline_mode=lambda: True))

    class _NoDatabase:
        def __getattr__(self, name: str) -> Any:
            raise AssertionError(f"op.{name} used offline")

    monkeypatch.setattr(revision, "op", _NoDatabase())

    with pytest.raises(RuntimeError, match="cannot be written out as SQL"):
        revision.upgrade()


def test_the_downgrade_changes_nothing(monkeypatch) -> None:
    revision = _revision()

    class _NoDatabase:
        def __getattr__(self, name: str) -> Any:
            raise AssertionError(f"op.{name} used by the downgrade")

    monkeypatch.setattr(revision, "op", _NoDatabase())

    revision.downgrade()
