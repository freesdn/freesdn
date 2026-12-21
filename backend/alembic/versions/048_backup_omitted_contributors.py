# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Record which modules a backup archive is missing: ``backup.backups.omitted_contributors``.

A module whose collection fails is left out of the archive so one broken module does not
block a backup of the others, and the row is still COMPLETED with the omission only in
``error_message``. Retention counted such a partial archive like a complete one, so with
``max_backups=1`` tonight's partial archive deleted yesterday's complete one. The column
lets retention keep a schedule's newest complete archive.

Rows written before this revision carry the omission only in the message
("Incomplete backup ... NOT in this archive: voip (RuntimeError); camera (OSError)"):
the upgrade reads the module ids back from it, or records ``unknown`` when the message
was cut short, so an old partial archive is never taken for a complete one. Every other
older row stays NULL, "completeness unknown": a Celery worker child used to store
core-only archives without a message, so none of them is taken for complete either. New
archives record [] when complete. The downgrade drops the column; the message stays.

Revision ID: 048_backup_omitted_contributors
Revises: 047_timestamp_defaults_now
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision: str = "048_backup_omitted_contributors"
down_revision: str | Sequence[str] | None = "047_timestamp_defaults_now"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_MARKER = "NOT in this archive: "
_ID = re.compile(r"^([A-Za-z0-9_.:-]+) \(")


def omitted_from_message(message: str) -> list[str]:
    """The module ids an older "Incomplete backup" message names.

    Anything it cannot read as a module id adds ``unknown``, so a message cut short
    after the first id still says that more is missing.
    """
    _, _, tail = message.partition(_MARKER)
    ids = []
    for part in tail.split("; "):
        found = _ID.match(part.strip())
        name = found.group(1) if found else "unknown"
        if name not in ids:
            ids.append(name)
    return ids


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("backups", schema="backup"):
        return
    columns = {c["name"] for c in inspector.get_columns("backups", schema="backup")}
    if "omitted_contributors" not in columns:  # a fresh database has it from the models
        op.add_column(
            "backups",
            sa.Column("omitted_contributors", JSONB(none_as_null=True), nullable=True),
            schema="backup",
        )
    rows = bind.execute(
        sa.text(
            "SELECT id, error_message FROM backup.backups "
            "WHERE status = 'completed' AND error_message LIKE 'Incomplete backup%'"
        )
    ).all()
    for row in rows:
        bind.execute(
            sa.text(
                "UPDATE backup.backups SET omitted_contributors = CAST(:ids AS jsonb) "
                "WHERE id = :id"
            ),
            {"id": row.id, "ids": json.dumps(omitted_from_message(row.error_message))},
        )


def downgrade() -> None:
    bind = op.get_bind()
    if not sa.inspect(bind).has_table("backups", schema="backup"):
        return
    columns = {c["name"] for c in sa.inspect(bind).get_columns("backups", schema="backup")}
    if "omitted_contributors" in columns:
        op.drop_column("backups", "omitted_contributors", schema="backup")
