# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Record when a device's CPU, memory, temperature and uptime were last measured.

A status refresh moves a device's last_seen without a new resource reading, and the
metrics collector recorded the stored figures again at the new last_seen: one old CPU
spike lived on as long as the device answered status requests (baseline review B14).
Each figure now has its own measured time, set whenever the figure is written. Rows
that hold a figure start with their last_seen, the time the figure was stamped with
until now.

Downgrade drops the columns; the code before this revision never reads them.

Revision ID: 068_device_resource_measured_at
Revises: 067_automation_rule_updated_by
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "068_device_resource_measured_at"
down_revision: str | Sequence[str] | None = "067_automation_rule_updated_by"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "devices"
_SCHEMA = "devices"
#: Each measured-at column and the figure it dates.
_COLUMNS = {
    "cpu_measured_at": "cpu_usage_percent",
    "memory_measured_at": "memory_usage_percent",
    "temperature_measured_at": "temperature_celsius",
    "uptime_measured_at": "uptime_seconds",
}


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table(_TABLE, schema=_SCHEMA):
        return
    present = {c["name"] for c in inspector.get_columns(_TABLE, schema=_SCHEMA)}
    for column, figure in _COLUMNS.items():
        if column in present:
            continue
        op.add_column(
            _TABLE,
            sa.Column(column, sa.DateTime(timezone=True), nullable=True),
            schema=_SCHEMA,
        )
        op.execute(
            sa.text(
                f"UPDATE {_SCHEMA}.{_TABLE} SET {column} = last_seen "
                f"WHERE {figure} IS NOT NULL AND {column} IS NULL"
            )
        )


def downgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table(_TABLE, schema=_SCHEMA):
        return
    present = {c["name"] for c in inspector.get_columns(_TABLE, schema=_SCHEMA)}
    for column in _COLUMNS:
        if column in present:
            op.drop_column(_TABLE, column, schema=_SCHEMA)
