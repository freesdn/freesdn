# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""When an alert rule was last turned on: ``events.alert_rules.enabled_at``.

A pattern rule counts the events of its window from its last check (caught up for an
hour or two cadences) and never from before it was made; nothing marked when it was
turned on again, so a rule disabled for ten minutes and enabled again reported a burst
from while it was off. The rule now counts nothing from before ``enabled_at``.

It also records the longest check interval in force since the last check
(``owed_interval_seconds``: the one that check was made under, and any longer one saved
since): a pattern rule whose interval was shortened before a check was due catches up two
of the interval it was still owed, not only of the new one.

A fresh database has the columns from the models (001 builds them); the upgrade adds them
where they are missing. A rule enabled before has none: it counts from its creation, as
before; one checked before catches up as before until its next check. The downgrade
drops them.

Revision ID: 051_alert_rule_enabled_at
Revises: 050_automation_runs
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "051_alert_rule_enabled_at"
down_revision: str | Sequence[str] | None = "050_automation_runs"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "alert_rules"
_SCHEMA = "events"
_COLUMNS = (
    ("enabled_at", sa.DateTime(timezone=True)),
    ("owed_interval_seconds", sa.Integer()),
)


def _columns() -> set[str] | None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table(_TABLE, schema=_SCHEMA):
        return None
    return {c["name"] for c in inspector.get_columns(_TABLE, schema=_SCHEMA)}


def upgrade() -> None:
    columns = _columns()
    if columns is None:
        return
    for name, kind in _COLUMNS:
        if name not in columns:
            op.add_column(_TABLE, sa.Column(name, kind, nullable=True), schema=_SCHEMA)


def downgrade() -> None:
    columns = _columns()
    if columns is None:
        return
    for name, _kind in reversed(_COLUMNS):
        if name in columns:
            op.drop_column(_TABLE, name, schema=_SCHEMA)
