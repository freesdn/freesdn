# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""The setup's database check while a migration is pending (E1624).

It walked the revisions from the head down to the installed one, which Alembic refuses, and
the whole check then said that the database could not be checked."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory

from app.setup.service import SetupService


class _Database:
    """Answers with this installed revision; no real database is asked."""

    def __init__(self, revision: str | None) -> None:
        self.revision = revision

    async def rollback(self) -> None:
        return None

    async def execute(self, statement: Any, *_a: Any) -> Any:
        said = str(statement)
        answer = {"version()": "PostgreSQL 18", "alembic_version": self.revision}
        found = next((value for part, value in answer.items() if part in said), None)
        return SimpleNamespace(scalar=lambda: found)


@pytest.fixture
def revisions(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    monkeypatch.delenv("LOGDB_URL", raising=False)
    script = ScriptDirectory.from_config(Config("alembic.ini"))
    return [revision.revision for revision in script.walk_revisions()]  # newest first


@pytest.mark.parametrize("behind", [0, 1, 5])
async def test_it_counts_what_is_pending(revisions: list[str], behind: int) -> None:
    check = await SetupService(_Database(revisions[behind])).check_database()

    assert (check.connected, check.error) == (True, None)
    assert check.schema_current is (behind == 0)
    assert (check.migrations_pending, check.migrations_applied) == (
        behind,
        len(revisions) - behind,
    )


async def test_a_revision_of_a_newer_release_is_not_current(revisions: list[str]) -> None:
    check = await SetupService(_Database("999_of_a_newer_release")).check_database()

    assert (check.connected, check.schema_current, check.migrations_pending) == (True, False, 0)
