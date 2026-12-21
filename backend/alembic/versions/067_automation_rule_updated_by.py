# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Record who saved an automation rule last.

A rule acts as its author, and it went on acting after that author was demoted,
deactivated or deleted (SORT row 92). The author is whoever saved it last: an
administrator who saves a paused rule takes it over. ``updated_by`` is that person,
set from ``created_by`` here and at every create; null, the rule's creator is its
author. No foreign key: one set null when the user's row went away made a rule saved
by them act as its creator again. A copy of this revision that made the key drops it.

Downgrade drops the column; the code before this revision never reads it.

Revision ID: 067_automation_rule_updated_by
Revises: 066_seal_webhook_urls
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

from alembic import op

revision: str = "067_automation_rule_updated_by"
down_revision: str | Sequence[str] | None = "066_seal_webhook_urls"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "automation_rules"
_SCHEMA = "core"
_COLUMN = "updated_by"
_KEY = "fk_automation_rules_updated_by_users"


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table(_TABLE, schema=_SCHEMA):
        return
    if _COLUMN not in {c["name"] for c in inspector.get_columns(_TABLE, schema=_SCHEMA)}:
        op.add_column(_TABLE, sa.Column(_COLUMN, UUID(as_uuid=True), nullable=True), schema=_SCHEMA)
    for key in inspector.get_foreign_keys(_TABLE, schema=_SCHEMA):
        if key.get("constrained_columns") == [_COLUMN] and key.get("name"):
            op.drop_constraint(key["name"], _TABLE, schema=_SCHEMA, type_="foreignkey")
    op.execute(
        sa.text(
            f"UPDATE {_SCHEMA}.{_TABLE} SET {_COLUMN} = created_by "
            f"WHERE {_COLUMN} IS NULL AND created_by IS NOT NULL"
        )
    )


def downgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table(_TABLE, schema=_SCHEMA):
        return
    if _COLUMN not in {c["name"] for c in inspector.get_columns(_TABLE, schema=_SCHEMA)}:
        return
    op.drop_column(_TABLE, _COLUMN, schema=_SCHEMA)
