# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Record which end a distribution run's owed lifecycle event announces.

069 records the event as owed, and the lock cleanup publishes what is still owed. It
built the event from the run's status at that time: a run rolled back before the
publish read rolled back, so the cleanup announced .failed for a run that had
completed, and .completed never went out. The end the event announces is now kept
with the mark. Rows owed before this revision have none and are announced as their
status stands, as before.

Downgrade drops the column; the code before this revision never reads it.

Revision ID: 076_distribution_owed_end
Revises: 075_release_reference_fences
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "076_distribution_owed_end"
down_revision: str | Sequence[str] | None = "075_release_reference_fences"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "gw_distribution_records"
_SCHEMA = "gateway"
_COLUMN = "lifecycle_announce_status"


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table(_TABLE, schema=_SCHEMA):
        return
    present = {c["name"] for c in inspector.get_columns(_TABLE, schema=_SCHEMA)}
    if _COLUMN not in present:
        op.add_column(
            _TABLE,
            sa.Column(_COLUMN, sa.String(20), nullable=True),
            schema=_SCHEMA,
        )


def downgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table(_TABLE, schema=_SCHEMA):
        return
    present = {c["name"] for c in inspector.get_columns(_TABLE, schema=_SCHEMA)}
    if _COLUMN in present:
        op.drop_column(_TABLE, _COLUMN, schema=_SCHEMA)
