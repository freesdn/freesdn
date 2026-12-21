# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Migration 058: when this installation's durable automation runs began (G03-3).

The upgrade records the time it ran in ``core.platform_settings``
(``automation_runs_since``), keeping a row already there; the downgrade deletes it.
Runs the real Alembic CLI from 057.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
import sqlalchemy as sa

from app.services.automation import RUNS_SINCE_KEY, _runs_since
from tests.db.conftest import (
    build_pre_fix_database,
    drop_scratch_database,
    run_alembic,
    scratch_engine,
)

REVISION = "058_automation_runs_since"
PREVIOUS = "057_controller_reach_revision"


@pytest.fixture
def at_previous(maintenance_engine):
    name = "freesdn_runs_since_057"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", PREVIOUS)
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _since(engine: sa.Engine) -> object:
    with engine.connect() as conn:
        return conn.scalar(
            sa.text("SELECT value FROM core.platform_settings WHERE key = :key"),
            {"key": RUNS_SINCE_KEY},
        )


def test_the_upgrade_records_when_it_ran_and_the_downgrade_deletes_it(at_previous) -> None:
    engine, url = at_previous
    assert _since(engine) is None
    before = datetime.now(UTC) - timedelta(minutes=5)

    run_alembic(url, "upgrade", REVISION)

    since = _runs_since(_since(engine))
    assert since is not None and before <= since <= datetime.now(UTC) + timedelta(minutes=5)

    run_alembic(url, "downgrade", PREVIOUS)

    assert _since(engine) is None


def test_the_upgrade_keeps_a_row_already_there(at_previous) -> None:
    engine, url = at_previous
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "INSERT INTO core.platform_settings (key, value) "
                'VALUES (:key, \'{"at": "2026-01-01T00:00:00+00:00"}\'::jsonb)'
            ),
            {"key": RUNS_SINCE_KEY},
        )

    run_alembic(url, "upgrade", REVISION)

    assert _runs_since(_since(engine)) == datetime(2026, 1, 1, tzinfo=UTC)
