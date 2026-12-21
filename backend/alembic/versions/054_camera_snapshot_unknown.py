# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A camera health snapshot may say nothing of the camera's status.

``cameras.camera_health_snapshots.is_online`` becomes nullable. A channel the
recorder's status list did not report (the list was refused, timed out or left it
out) was stored as online, and every SLA and daily report counted it as uptime that
nobody saw. Such a snapshot is now stored with ``is_online`` null: its stream details
are kept, and uptime is counted over the snapshots that saw a status.

The upgrade drops the NOT NULL; rows stored before keep their value. The downgrade
stores null rows as online, as the code before it did, and restores the NOT NULL.

Revision ID: 054_camera_snapshot_unknown
Revises: 053_adapter_change_groups
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "054_camera_snapshot_unknown"
down_revision: str | Sequence[str] | None = "053_adapter_change_groups"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "camera_health_snapshots"
_SCHEMA = "cameras"


def _has_table() -> bool:
    return sa.inspect(op.get_bind()).has_table(_TABLE, schema=_SCHEMA)


def upgrade() -> None:
    if _has_table():
        op.alter_column(
            _TABLE, "is_online", existing_type=sa.Boolean(), nullable=True, schema=_SCHEMA
        )


def downgrade() -> None:
    if _has_table():
        op.execute(
            sa.text(f"UPDATE {_SCHEMA}.{_TABLE} SET is_online = true WHERE is_online IS NULL")
        )
        op.alter_column(
            _TABLE, "is_online", existing_type=sa.Boolean(), nullable=False, schema=_SCHEMA
        )
