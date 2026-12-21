# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Install the agent release reference fences where a fresh install left them out.

A fresh install builds its schema with ``create_all`` and stamps the head
(``scripts/migrate.py``); revision 027's functions and triggers are deliberately not
attached to ``create_all`` (025 must first verify its original journal triggers), so
every database made that way was stamped past 027 without them. The runtime then
refuses every agent release delivery, binary check and cleanup ("Release reference
functions differ from frozen definitions"), and the API logs "Release reference
startup unavailable" at each start.

This revision installs them exactly as 027 does when none of them exists, and
verifies them in every case: a partial or altered install is refused, never
overwritten. A database that went through 027 already has them and is left as it is.
Online PostgreSQL only, under the same table locks as 027.

Revision ID: 075_release_reference_fences
Revises: 074_seal_provider_headers
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op
from app.db.agent_release_reference_schema import REFERENCE_DDL
from app.services.agent_release_reference_validation import (
    validate_release_reference_installation,
)

revision: str = "075_release_reference_fences"
down_revision: str | Sequence[str] | None = "074_seal_provider_headers"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_FUNCTIONS = ("lock_release_references", "assert_release_reference", "check_release_references")
_TRIGGERS = (
    "release_reference_writer_fence",
    "operation_reference_writer_fence",
    "release_reference_deferred",
    "operation_reference_deferred",
)


def _locked() -> sa.Connection:
    if op.get_context().as_sql or op.get_bind().dialect.name != "postgresql":
        raise RuntimeError("Release reference repair requires online PostgreSQL inspection")
    connection = op.get_bind()
    configuration = connection.execute(
        sa.text(
            "SELECT current_setting('transaction_isolation'),"
            "current_setting('session_replication_role')"
        )
    ).one()
    if tuple(configuration) != ("read committed", "origin"):
        raise RuntimeError("Release reference repair requires origin triggers and READ COMMITTED")
    # Held through the DDL, the verification and Alembic's own revision update.
    op.execute(
        "LOCK TABLE agents.agent_release_operations, agents.agent_releases IN ACCESS EXCLUSIVE MODE"
    )
    return connection


def _present(connection: sa.Connection) -> tuple[int, int]:
    functions = connection.scalar(
        sa.text(
            "SELECT count(*) FROM pg_catalog.pg_proc p "
            "JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace "
            "WHERE n.nspname='agents' AND p.proname = ANY(:names)"
        ),
        {"names": list(_FUNCTIONS)},
    )
    triggers = connection.scalar(
        sa.text(
            "SELECT count(*) FROM pg_catalog.pg_trigger t "
            "JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid "
            "JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace "
            "WHERE NOT t.tgisinternal AND n.nspname='agents' AND t.tgname = ANY(:names)"
        ),
        {"names": list(_TRIGGERS)},
    )
    return int(functions or 0), int(triggers or 0)


def _verify(connection: sa.Connection) -> None:
    # The runtime's own check: the journal, the frozen functions and triggers. It sets
    # search_path for the rest of the transaction; Alembic's revision update after it
    # needs the one the migration started with.
    search_path = connection.scalar(sa.text("SELECT current_setting('search_path')"))
    validate_release_reference_installation(connection)
    connection.execute(
        sa.text("SELECT set_config('search_path', :value, true)"), {"value": search_path}
    )


def _validate_history(connection: sa.Connection) -> None:
    # As 027: every retained owned association must name a release; nothing is
    # backfilled, an inconsistent journal is reconciled by hand first.
    result = connection.execute(
        sa.text(
            "SELECT DISTINCT release_id FROM agents.agent_release_operations "
            "WHERE storage_kind='owned' ORDER BY release_id"
        ).execution_options(stream_results=True, max_row_buffer=256)
    )
    try:
        for row in result:
            connection.scalar(
                sa.text("SELECT agents.assert_release_reference(:id)"), {"id": row[0]}
            )
    finally:
        result.close()


def upgrade() -> None:
    connection = _locked()
    if _present(connection) == (0, 0):
        for statement in REFERENCE_DDL:
            op.execute(sa.text(statement))
    # A partial or altered install is refused here, never overwritten.
    _verify(connection)
    _validate_history(connection)


def downgrade() -> None:
    # Nothing to undo: revision 074 and every code since 027 expect these fences, so
    # dropping them would leave a 074 database the runtime refuses. 027's own
    # downgrade removes them when a database goes below 027.
    pass
