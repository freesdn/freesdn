# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A deleted automation rule's execution history is kept.

``core.automation_executions.rule_id`` was ``NOT NULL`` and ``ON DELETE CASCADE``:
deleting a rule deleted the record of everything it had run, although the model
kept ``organization_id`` apart precisely so the history outlives the rule (G03-2,
gate 03). The key becomes ``ON DELETE SET NULL`` and the history keeps the
rule's name (``rule_name``, filled for the rows stored before from their rule).

The downgrade deletes the rows whose rule is gone (the old key cannot hold them, and
the old release deleted them with the rule), restores ``NOT NULL`` and the cascade,
and drops ``rule_name``.

Revision ID: 059_automation_history_kept
Revises: 058_automation_runs_since
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "059_automation_history_kept"
down_revision: str | Sequence[str] | None = "058_automation_runs_since"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "automation_executions"
_SCHEMA = "core"
_NAME = "fk_automation_executions_rule_id_automation_rules"


def _present() -> tuple[set[str], list[str]] | None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table(_TABLE, schema=_SCHEMA):
        return None
    columns = {column["name"] for column in inspector.get_columns(_TABLE, schema=_SCHEMA)}
    keys = [
        str(key["name"])
        for key in inspector.get_foreign_keys(_TABLE, schema=_SCHEMA)
        if key.get("constrained_columns") == ["rule_id"]
        and key.get("referred_table") == "automation_rules"
        and key.get("name")
    ]
    return columns, keys


def _replace(keys: list[str], ondelete: str) -> None:
    for name in keys:
        op.drop_constraint(name, _TABLE, schema=_SCHEMA, type_="foreignkey")
    op.create_foreign_key(
        _NAME,
        _TABLE,
        "automation_rules",
        ["rule_id"],
        ["id"],
        source_schema=_SCHEMA,
        referent_schema="core",
        ondelete=ondelete,
    )


def upgrade() -> None:
    present = _present()
    if present is None:
        return
    columns, keys = present
    if "rule_name" not in columns:
        op.add_column(_TABLE, sa.Column("rule_name", sa.String(255)), schema=_SCHEMA)
        op.execute(
            "UPDATE core.automation_executions AS e SET rule_name = r.name "
            "FROM core.automation_rules AS r WHERE e.rule_id = r.id"
        )
    op.alter_column(_TABLE, "rule_id", nullable=True, schema=_SCHEMA)
    _replace(keys, "SET NULL")


def downgrade() -> None:
    present = _present()
    if present is None:
        return
    columns, keys = present
    op.execute("DELETE FROM core.automation_executions WHERE rule_id IS NULL")
    op.alter_column(_TABLE, "rule_id", nullable=False, schema=_SCHEMA)
    _replace(keys, "CASCADE")
    if "rule_name" in columns:
        op.drop_column(_TABLE, "rule_name", schema=_SCHEMA)
