# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""The status a staged change was discarded from.

A discarded row said only "discarded": one discarded while pending had never been sent,
one discarded from applying or from an unknown outcome may have reached the device, and
nothing told them apart. A tunnel's teardown takes every discarded push as one that may
have reached its gateway, so an OpenVPN push discarded before it was sent (no instance
id recorded, as it made none) kept the teardown refused for good (gate 10, tracked
Medium). The discard now records the status it ended; rows discarded before this stay
NULL and are read as before.

Revision ID: 062_staging_discarded_from
Revises: 061_seal_enterprise_config
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "062_staging_discarded_from"
down_revision: str | Sequence[str] | None = "061_seal_enterprise_config"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_SCHEMA = "core"
_TABLE = "adapter_pending_changes"
_COLUMN = "discarded_from"


def _columns() -> set[str] | None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table(_TABLE, schema=_SCHEMA):
        return None
    return {column["name"] for column in inspector.get_columns(_TABLE, schema=_SCHEMA)}


def upgrade() -> None:
    columns = _columns()
    if columns is not None and _COLUMN not in columns:
        op.add_column(_TABLE, sa.Column(_COLUMN, sa.String(32), nullable=True), schema=_SCHEMA)


def downgrade() -> None:
    columns = _columns()
    if columns is not None and _COLUMN in columns:
        op.drop_column(_TABLE, _COLUMN, schema=_SCHEMA)
