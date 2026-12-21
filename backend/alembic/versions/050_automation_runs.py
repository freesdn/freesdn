# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""An event-triggered automation run under way: ``core.automation_runs``.

An event's rules ran inside the event bus's handler, which the bus cancels after
10 seconds: a delay before an action (capped at 300 s) or a slow action cut the
chain short, with nothing recorded, and a restart lost a run in progress. Each rule
an event selects is now one durable run, inserted by the handler (the insert is the
claim across processes) and driven outside it; each action is recorded as it starts
and ends, a delay is a recorded ``resume_at``, and a run stopped during an action is
closed as unknown instead of repeated. The history row is still written when the run
finishes, so the Automation page reads what it read before.

A fresh database has the table from the models (001 builds them); the upgrade creates it
where it is missing. The downgrade drops it.

Revision ID: 050_automation_runs
Revises: 049_backup_schedule_occurrences
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

from alembic import op

revision: str = "050_automation_runs"
down_revision: str | Sequence[str] | None = "049_backup_schedule_occurrences"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "automation_runs"
_SCHEMA = "core"


def upgrade() -> None:
    if sa.inspect(op.get_bind()).has_table(_TABLE, schema=_SCHEMA):
        return
    op.create_table(
        _TABLE,
        sa.Column("rule_id", UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", UUID(as_uuid=True), nullable=False),
        sa.Column("event_id", sa.String(length=128), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("definition_digest", sa.String(length=64), nullable=False),
        sa.Column("triggered_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("trigger_data", JSONB(), nullable=True),
        sa.Column("trigger_wire", sa.Text(), nullable=True),
        sa.Column("next_action", sa.Integer(), nullable=False),
        sa.Column("results", JSONB(), nullable=False),
        sa.Column("action_started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resume_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("lease_token", UUID(as_uuid=True), nullable=True),
        sa.Column("lease_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("stopped", sa.Text(), nullable=True),
        sa.Column("counted", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("id", UUID(as_uuid=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["core.organizations.id"],
            name="fk_automation_runs_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_automation_runs"),
        sa.UniqueConstraint("rule_id", "event_id", name="uq_automation_runs_rule_id"),
        schema=_SCHEMA,
    )
    op.create_index(
        "ix_automation_runs_status",
        _TABLE,
        ["status", "lease_until"],
        schema=_SCHEMA,
    )


def downgrade() -> None:
    if sa.inspect(op.get_bind()).has_table(_TABLE, schema=_SCHEMA):
        op.drop_table(_TABLE, schema=_SCHEMA)
