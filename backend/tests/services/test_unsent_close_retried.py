"""Row 26: a change its request claimed and never sent is closed as failed, even when the
database fails the first attempt.

``claim_renewed`` failing on the database (``ClaimUnconfirmed``) means nothing reached the
device; ``_fail_if_still_applying`` then closes the row as failed. One failed attempt left
it ``applying``, and the sweep marked a change that was never sent as of unknown outcome
five minutes on ("verify the device"). No database: the session below fails a given number
of statements, then answers.
"""

from __future__ import annotations

import logging
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.services import adapter_staging
from app.services.adapter_staging import AdapterStagingService


class _Db:
    def __init__(self, failures: int) -> None:
        self.failures = failures
        self.statements: list = []
        self.commits = 0
        self.rollbacks = 0

    async def execute(self, statement):
        self.statements.append(statement)
        if self.failures:
            self.failures -= 1
            raise ConnectionError("the database went away")
        return None

    async def commit(self) -> None:
        self.commits += 1

    async def rollback(self) -> None:
        self.rollbacks += 1


@pytest.fixture
def no_waits(monkeypatch):
    waited: list[float] = []

    async def _sleep(seconds: float) -> None:
        waited.append(seconds)

    monkeypatch.setattr(
        adapter_staging, "UNSENT_CLOSE_RETRY_DELAYS", (0.5, 2.0, 5.0), raising=False
    )
    monkeypatch.setattr(adapter_staging.asyncio, "sleep", _sleep)
    return waited


async def _close(db: _Db) -> None:
    unsent = HTTPException(409, detail="nothing was sent")
    await AdapterStagingService(db)._fail_if_still_applying(uuid4(), unsent, None)  # type: ignore[arg-type]


async def test_an_unsent_row_is_closed_when_the_first_attempts_fail(no_waits) -> None:
    db = _Db(failures=2)

    await _close(db)

    assert db.commits == 1, "the row was left applying after a failed close"
    assert len(db.statements) == 3
    assert db.rollbacks == 2
    assert no_waits == [0.5, 2.0]


async def test_each_attempt_closes_only_a_row_still_applying(no_waits) -> None:
    db = _Db(failures=1)

    await _close(db)

    for statement in db.statements:
        assert str(statement).startswith("UPDATE")
        assert "applying" in statement.compile().params.values()
        assert "failed" in statement.compile().params.values()


async def test_a_database_that_stays_down_is_given_up_on_without_raising(no_waits, caplog) -> None:
    db = _Db(failures=99)

    with caplog.at_level(logging.WARNING):
        await _close(db)

    assert db.commits == 0
    assert len(db.statements) == 4
    assert no_waits == [0.5, 2.0, 5.0]
    assert "4 attempts" in caplog.text


async def test_a_close_that_works_at_once_does_not_wait(no_waits) -> None:
    db = _Db(failures=0)

    await _close(db)

    assert db.commits == 1 and len(db.statements) == 1
    assert no_waits == []
