# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Record how a legal hold's window allowed for the recorder's clock.

A recorder labels its footage with its own clock, and since 27.01 FreeSDN moves a
recorded window by the clock's measured error (project decision 2026-12-07: never
silently). ``cameras.evidence_archives.recorder_clock`` keeps what the archive task
found: the requested window, the window on the recorder's clock, the error, how far
the window moved and when it was measured. Holds archived before this revision have
none (NULL): their windows were not moved.

Revision ID: 039_evidence_recorder_clock
Revises: 038_drop_gateway_capabilities
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision: str = "039_evidence_recorder_clock"
down_revision: str | Sequence[str] | None = "038_drop_gateway_capabilities"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_SCHEMA = "cameras"
_TABLE = "evidence_archives"
_COLUMN = "recorder_clock"


def _columns() -> set[str]:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table(_TABLE, schema=_SCHEMA):
        return set()
    return {c["name"] for c in inspector.get_columns(_TABLE, schema=_SCHEMA)}


def upgrade() -> None:
    columns = _columns()
    if columns and _COLUMN not in columns:
        op.add_column(_TABLE, sa.Column(_COLUMN, JSONB(), nullable=True), schema=_SCHEMA)


def downgrade() -> None:
    if _COLUMN in _columns():
        op.drop_column(_TABLE, _COLUMN, schema=_SCHEMA)
