# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Migration 048: an older partial archive is recognised from its message.

Before 048 a backup whose module failed to collect was COMPLETED with the omission
only in ``error_message``; retention counted it like a complete archive. The upgrade
reads the module ids back from the message so retention never takes an old partial
archive for a complete one. Runs the real Alembic CLI from 047 with real rows.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
import sqlalchemy as sa

from tests.db.conftest import (
    build_pre_fix_database,
    drop_scratch_database,
    run_alembic,
    scratch_engine,
)

REVISION = "048_backup_omitted_contributors"
PREVIOUS = "047_timestamp_defaults_now"
ORG = str(uuid4())
PREFIX = "Incomplete backup — these modules failed to collect and are NOT in this archive: "
ROWS = {
    "two_modules": ("completed", PREFIX + "voip (RuntimeError); cameras (OSError)"),
    "cut_short": ("completed", PREFIX + "vo"),
    "cut_after_one": ("completed", PREFIX + "voip (RuntimeError); came"),
    "complete": ("completed", None),
    "other_message": ("completed", "Stored on a remote that cannot prune"),
    "failed_run": ("failed", PREFIX + "voip (RuntimeError)"),
}
IDS = {name: str(uuid4()) for name in ROWS}
_FILL = {
    "boolean": "false",
    "integer": "0",
    "bigint": "0",
    "jsonb": "'{}'::jsonb",
    "uuid": "gen_random_uuid()",
}


def _insert_backup(conn: sa.Connection, backup_id: str, status: str, message: str | None) -> None:
    """Every NOT NULL column without a default gets a plain value of its type."""
    required = conn.execute(
        sa.text(
            "SELECT column_name, data_type FROM information_schema.columns "
            "WHERE table_schema = 'backup' AND table_name = 'backups' "
            "AND is_nullable = 'NO' AND column_default IS NULL"
        )
    ).all()
    columns = {"id": ":id", "organization_id": ":org", "status": ":status"}
    columns["error_message"] = ":message"
    for name, data_type in required:
        columns.setdefault(name, _FILL.get(data_type, "'x'"))
    conn.execute(
        sa.text(
            f"INSERT INTO backup.backups ({', '.join(columns)}) "
            f"VALUES ({', '.join(columns.values())})"
        ),
        {"id": backup_id, "org": ORG, "status": status, "message": message},
    )


@pytest.fixture
def at_previous(maintenance_engine):
    name = "freesdn_backup_048"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", PREVIOUS)
        with engine.begin() as conn:
            conn.execute(
                sa.text(
                    "INSERT INTO core.organizations (id, name, slug, is_active, settings) "
                    "VALUES (:id, 'Backup fixture', 'backup-fixture', true, '{}'::jsonb)"
                ),
                {"id": ORG},
            )
            for row, (status, message) in ROWS.items():
                _insert_backup(conn, IDS[row], status, message)
        yield engine, url
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)


def _omitted(engine: sa.Engine) -> dict[str, object]:
    with engine.connect() as conn:
        found = dict(
            conn.execute(
                sa.text("SELECT id::text, omitted_contributors FROM backup.backups")
            ).all()
        )
    return {row: found[IDS[row]] for row in ROWS}


def test_older_partial_archives_are_recognised(at_previous) -> None:
    engine, url = at_previous
    run_alembic(url, "upgrade", REVISION)
    assert _omitted(engine) == {
        "two_modules": ["voip", "cameras"],
        "cut_short": ["unknown"],  # never taken for a complete archive
        "cut_after_one": ["voip", "unknown"],  # still says more is missing
        "complete": None,
        "other_message": None,
        "failed_run": None,  # a failed run is not an archive retention counts
    }


def test_the_downgrade_drops_the_column_and_keeps_the_message(at_previous) -> None:
    engine, url = at_previous
    run_alembic(url, "upgrade", REVISION)
    run_alembic(url, "downgrade", PREVIOUS)
    with engine.connect() as conn:
        columns = {
            c["name"] for c in sa.inspect(conn).get_columns("backups", schema="backup")
        }
        message = conn.execute(
            sa.text("SELECT error_message FROM backup.backups WHERE id = CAST(:id AS uuid)"),
            {"id": IDS["two_modules"]},
        ).scalar_one()
    assert "omitted_contributors" not in columns
    assert message == ROWS["two_modules"][1]
