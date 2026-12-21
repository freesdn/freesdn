# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""One row per due time of a backup schedule: ``backup.backup_schedule_occurrences``.

The scheduler locked the schedule row while it made an archive, which kept two workers
from both running it, but nothing named the occurrence itself. A worker that stopped
after its archive was committed and before the schedule moved on left the same due time
due, and the next tick made a second archive; an upload whose outcome was unknown rolled
back the claim, and the next minute sent a new one. An occurrence row, unique per
(schedule, due time), carries the attempts, the archive id of the latest one, and its
state, so the scheduler finishes, retries with a pause, or holds it for inspection;
``transfer_started_at`` fences a remote transfer against a worker that took over.

A fresh database has the table from the models (001 builds them); the upgrade creates it
where it is missing. The downgrade drops it.

Revision ID: 049_backup_schedule_occurrences
Revises: 048_backup_omitted_contributors
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

from alembic import op

revision: str = "049_backup_schedule_occurrences"
down_revision: str | Sequence[str] | None = "048_backup_omitted_contributors"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TABLE = "backup_schedule_occurrences"
_SCHEMA = "backup"


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table("backup_schedules", schema=_SCHEMA):
        return
    if inspector.has_table(_TABLE, schema=_SCHEMA):
        return
    op.create_table(
        _TABLE,
        sa.Column("schedule_id", UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", UUID(as_uuid=True), nullable=True),
        sa.Column("scheduled_for", sa.DateTime(timezone=True), nullable=False),
        sa.Column("state", sa.String(length=24), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("attempt_backup_id", UUID(as_uuid=True), nullable=True),
        sa.Column("transfer_started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.String(length=255), nullable=True),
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
            ["schedule_id"],
            ["backup.backup_schedules.id"],
            name="fk_backup_schedule_occurrences_schedule_id_backup_schedules",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["core.organizations.id"],
            name="fk_backup_schedule_occurrences_organization_id_organizations",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_backup_schedule_occurrences"),
        sa.UniqueConstraint(
            "schedule_id",
            "scheduled_for",
            name="uq_backup_schedule_occurrences_schedule_id",
        ),
        schema=_SCHEMA,
    )


def downgrade() -> None:
    if sa.inspect(op.get_bind()).has_table(_TABLE, schema=_SCHEMA):
        op.drop_table(_TABLE, schema=_SCHEMA)
