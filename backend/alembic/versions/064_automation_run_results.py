# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Keep each finished automation action's result apart from its run's row.

The driver records an action's result with the run's next step in one update of the
run's row, which can wait on the row's lock. ``core.automation_run_results`` takes
the result first, as an insert that waits on no run's row (no foreign key), one row
per run and action; recovery folds a kept result into a run that stopped with that
action's start recorded (G03-6). A new, empty table: nothing is backfilled.

Downgrade drops the table. The code before this revision never reads it; a run that
stopped with its result only here is then closed as unknown, as before.

Revision ID: 064_automation_run_results
Revises: 063_seal_notification_urls
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

from alembic import op

revision: str = "064_automation_run_results"
down_revision: str | Sequence[str] | None = "063_seal_notification_urls"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "automation_run_results"
_SCHEMA = "core"


def upgrade() -> None:
    if sa.inspect(op.get_bind()).has_table(_TABLE, schema=_SCHEMA):
        return
    op.create_table(
        _TABLE,
        sa.Column("run_id", UUID(as_uuid=True), nullable=False),
        sa.Column("action_index", sa.Integer(), nullable=False),
        sa.Column("entry", JSONB(), nullable=False),
        sa.Column("next_action", sa.Integer(), nullable=False),
        sa.Column(
            "recorded_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("run_id", "action_index", name="pk_automation_run_results"),
        schema=_SCHEMA,
    )


def downgrade() -> None:
    op.drop_table(_TABLE, schema=_SCHEMA)
