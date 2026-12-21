# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Migration 043 widens ``audit.audit_logs.action`` so a staged apply's row fits.

At 50 characters Postgres refused the audit row of every VLAN distribution step
(``apply:direct.gateway.distribution.create_vlan_interface:create`` is 62), and the
apply went through unaudited (fsdn-lab, 2026-12-09). Runs the real Alembic CLI from
042; the downgrade leaves the column wide rather than cut signed rows.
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

REVISION = "043_audit_action_width"
PREVIOUS = "042_paired_pbx_not_polled"


@pytest.fixture
def at_previous(maintenance_engine):
    name = "freesdn_audit_action_043"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", PREVIOUS)
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _width(engine: sa.Engine) -> int:
    with engine.connect() as conn:
        return int(
            conn.scalar(
                sa.text(
                    "SELECT character_maximum_length FROM information_schema.columns "
                    "WHERE table_schema = 'audit' AND table_name = 'audit_logs' "
                    "AND column_name = 'action'"
                )
            )
        )


def test_the_action_column_takes_a_distribution_steps_action(at_previous) -> None:
    engine, url = at_previous
    assert _width(engine) == 50

    run_alembic(url, "upgrade", REVISION)

    assert _width(engine) == 255


def test_the_downgrade_keeps_the_column_wide(at_previous) -> None:
    engine, url = at_previous
    run_alembic(url, "upgrade", REVISION)

    run_alembic(url, "downgrade", PREVIOUS)

    assert _width(engine) == 255
