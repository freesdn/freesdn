# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Migration 055: alerts are found by their rule and fingerprint through an index.

Every check's newest-alert read and an edit's re-key filter ``events.alerts`` by
``rule_id`` and ``fingerprint``; only ``rule_id`` was indexed (G05-11). The upgrade
adds ``(rule_id, fingerprint, fired_at)``; the downgrade drops it. Runs the real
Alembic CLI from 054.
"""

from __future__ import annotations

import pytest
import sqlalchemy as sa

from tests.db.conftest import (
    build_pre_fix_database,
    drop_scratch_database,
    run_alembic,
    scratch_engine,
)

REVISION = "055_alert_fingerprint_index"
PREVIOUS = "054_camera_snapshot_unknown"


@pytest.fixture
def at_previous(maintenance_engine):
    name = "freesdn_alert_fingerprint_054"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", PREVIOUS)
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _index(engine: sa.Engine) -> str | None:
    with engine.connect() as conn:
        return conn.scalar(
            sa.text(
                "SELECT indexdef FROM pg_indexes WHERE schemaname = 'events' "
                "AND tablename = 'alerts' AND indexname = 'ix_alerts_rule_fingerprint_fired'"
            )
        )


def test_the_upgrade_adds_the_index_and_the_downgrade_drops_it(at_previous) -> None:
    engine, url = at_previous
    assert _index(engine) is None

    run_alembic(url, "upgrade", REVISION)
    definition = _index(engine)
    assert definition is not None
    assert "(rule_id, fingerprint, fired_at)" in definition

    run_alembic(url, "downgrade", PREVIOUS)
    assert _index(engine) is None
