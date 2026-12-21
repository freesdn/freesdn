# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Record a distribution run's lifecycle event as owed until it is published.

A finished run's gateway.distribution.completed or .failed event was published once
and forgotten: a publish that reached no other process, or a worker that stopped
between the run's commit and its publish, lost it, and an automation waiting for the
run's end never ran (SORT row 144, G10-3-M13). The run now records the event as owed
in the transaction that records its end; a publish that reached another process clears
the mark, and the scheduled lock cleanup publishes what is still owed under the
event's own id. Rows that exist before this revision owe nothing.

Downgrade drops the column; the code before this revision never reads it.

Revision ID: 069_distribution_lifecycle_owed
Revises: 068_device_resource_measured_at
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "069_distribution_lifecycle_owed"
down_revision: str | Sequence[str] | None = "068_device_resource_measured_at"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "gw_distribution_records"
_SCHEMA = "gateway"
_COLUMN = "lifecycle_announce_after"


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table(_TABLE, schema=_SCHEMA):
        return
    present = {c["name"] for c in inspector.get_columns(_TABLE, schema=_SCHEMA)}
    if _COLUMN not in present:
        op.add_column(
            _TABLE,
            sa.Column(_COLUMN, sa.DateTime(timezone=True), nullable=True),
            schema=_SCHEMA,
        )


def downgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table(_TABLE, schema=_SCHEMA):
        return
    present = {c["name"] for c in inspector.get_columns(_TABLE, schema=_SCHEMA)}
    if _COLUMN in present:
        op.drop_column(_TABLE, _COLUMN, schema=_SCHEMA)
