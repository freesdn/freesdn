# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A controller counts the changes to how it is reached.

``core.controllers.reach_revision`` (integer, 0 for rows stored before) is raised by
every save that changes the controller's address, port, TLS settings, credential,
type, deletion or the connection keys of its ``config`` (US-2). A staged write
refuses, after the device's turn, when it differs from the revision its operation
loaded: the adapter it writes with may point where the settings no longer do, and
nothing is sent. The downgrade drops the column.

Revision ID: 057_controller_reach_revision
Revises: 056_provider_org_cascade
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "057_controller_reach_revision"
down_revision: str | Sequence[str] | None = "056_provider_org_cascade"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "controllers"
_SCHEMA = "core"
_COLUMN = "reach_revision"


def _columns() -> set[str] | None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table(_TABLE, schema=_SCHEMA):
        return None
    return {column["name"] for column in inspector.get_columns(_TABLE, schema=_SCHEMA)}


def upgrade() -> None:
    columns = _columns()
    if columns is not None and _COLUMN not in columns:
        op.add_column(
            _TABLE,
            sa.Column(_COLUMN, sa.Integer(), nullable=False, server_default=sa.text("0")),
            schema=_SCHEMA,
        )


def downgrade() -> None:
    columns = _columns()
    if columns is not None and _COLUMN in columns:
        op.drop_column(_TABLE, _COLUMN, schema=_SCHEMA)
