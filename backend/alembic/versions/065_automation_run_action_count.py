# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Record how many actions an automation run's rule had when the run was admitted.

Recovery closes a run that stopped in an action whose answer the device recorded; the
run is done when that action was its last. It counted the actions of the rule as it is
now, so a rule changed in the meantime made a run whose every action succeeded read as
stopped, "the actions after it did not run" (SORT row 5). ``action_count`` is the run's
own length. Nullable, nothing backfilled: a run admitted before this revision is judged
as before when its rule is unchanged, and said to be unknown when it changed.

Downgrade drops the column; the code before this revision never reads it.

Revision ID: 065_automation_run_action_count
Revises: 064_automation_run_results
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "065_automation_run_action_count"
down_revision: str | Sequence[str] | None = "064_automation_run_results"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "automation_runs"
_SCHEMA = "core"
_COLUMN = "action_count"


def upgrade() -> None:
    columns = {c["name"] for c in sa.inspect(op.get_bind()).get_columns(_TABLE, schema=_SCHEMA)}
    if _COLUMN in columns:
        return
    op.add_column(_TABLE, sa.Column(_COLUMN, sa.Integer(), nullable=True), schema=_SCHEMA)


def downgrade() -> None:
    op.drop_column(_TABLE, _COLUMN, schema=_SCHEMA)
