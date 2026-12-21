# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Drop ``firewall.gateway_connections.capabilities``, a column nothing ever filled.

Every gateway carried an empty list here: no sync, test or poll wrote it, the
connection test answered a hard-coded empty list, and since 27.01 no page reads
it. What a gateway can do comes from its adapter and the maturity table
(``app/adapters/maturity.py``), so the column goes instead of being filled.

Backups made before this revision still restore: restore keeps only the fields
that are columns of the model, so an archived ``capabilities`` list is ignored.
The downgrade puts the column back with an empty list on every row, which is
what each row held.

Revision ID: 038_drop_gateway_capabilities
Revises: 037_vpn_orgless_connections
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision: str = "038_drop_gateway_capabilities"
down_revision: str | Sequence[str] | None = "037_vpn_orgless_connections"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_SCHEMA = "firewall"
_TABLE = "gateway_connections"
_COLUMN = "capabilities"


def _columns() -> set[str]:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table(_TABLE, schema=_SCHEMA):
        return set()
    return {c["name"] for c in inspector.get_columns(_TABLE, schema=_SCHEMA)}


def upgrade() -> None:
    if _COLUMN in _columns():
        op.drop_column(_TABLE, _COLUMN, schema=_SCHEMA)


def downgrade() -> None:
    columns = _columns()
    if columns and _COLUMN not in columns:
        op.add_column(
            _TABLE,
            sa.Column(_COLUMN, JSONB(), server_default=sa.text("'[]'::jsonb"), nullable=False),
            schema=_SCHEMA,
        )
        op.alter_column(_TABLE, _COLUMN, server_default=None, schema=_SCHEMA)
