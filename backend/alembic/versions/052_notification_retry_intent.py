# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A notification retry handed to the queue is recorded with its delivery.

``core.notification_deliveries`` gains ``retry_due_at`` (when the next attempt is
due) and ``retry_payload`` (what it sends: recipient, body, provider), with a partial
index on the due time. A retry lived only in the broker: a task the broker lost, or a
worker stopped while holding it, left the delivery failed and never sent again. A
sweep now sends again the retries whose attempt never came, and both columns are
cleared once the delivery is made or given up.

The upgrade adds two nullable columns and the index; rows stored before keep their
values (no retry recorded). The downgrade drops them: a retry still pending then
lives only in the broker, as before.

Revision ID: 052_notification_retry_intent
Revises: 051_alert_rule_enabled_at
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "052_notification_retry_intent"
down_revision: str | Sequence[str] | None = "051_alert_rule_enabled_at"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "notification_deliveries"
_SCHEMA = "core"
_INDEX = "ix_notif_delivery_retry_due"


def _columns() -> set[str] | None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table(_TABLE, schema=_SCHEMA):
        return None
    return {column["name"] for column in inspector.get_columns(_TABLE, schema=_SCHEMA)}


def upgrade() -> None:
    columns = _columns()
    if columns is None:
        return
    if "retry_due_at" not in columns:
        op.add_column(
            _TABLE,
            sa.Column("retry_due_at", sa.DateTime(timezone=True), nullable=True),
            schema=_SCHEMA,
        )
    if "retry_payload" not in columns:
        op.add_column(
            _TABLE,
            sa.Column("retry_payload", postgresql.JSONB(), nullable=True),
            schema=_SCHEMA,
        )
    op.create_index(
        _INDEX,
        _TABLE,
        ["retry_due_at"],
        schema=_SCHEMA,
        postgresql_where=sa.text("retry_due_at IS NOT NULL"),
        if_not_exists=True,
    )


def downgrade() -> None:
    columns = _columns()
    if columns is None:
        return
    op.drop_index(_INDEX, table_name=_TABLE, schema=_SCHEMA, if_exists=True)
    for column in ("retry_payload", "retry_due_at"):
        if column in columns:
            op.drop_column(_TABLE, column, schema=_SCHEMA)
