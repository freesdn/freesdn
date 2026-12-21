# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""When this installation's durable automation runs began.

``core.platform_settings`` gets the row ``automation_runs_since``, ``{"at": <the time
this migration ran>}``: before any process of this release runs an event. An event
made before then may have been run by the previous release, which kept no durable
record of it, only a Valkey claim of 300 seconds; a retry of that event published
after the upgrade came after the claim was gone and ran its actions again.
Such an event now starts no run. An existing row is kept.
The downgrade deletes the row.

Revision ID: 058_automation_runs_since
Revises: 057_controller_reach_revision
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "058_automation_runs_since"
down_revision: str | Sequence[str] | None = "057_controller_reach_revision"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_KEY = "automation_runs_since"


def _has_settings() -> bool:
    return sa.inspect(op.get_bind()).has_table("platform_settings", schema="core")


def upgrade() -> None:
    if not _has_settings():
        return
    op.execute(
        sa.text(
            "INSERT INTO core.platform_settings (key, value) "
            "VALUES (:key, jsonb_build_object('at', now())) "
            "ON CONFLICT (key) DO NOTHING"
        ).bindparams(key=_KEY)
    )


def downgrade() -> None:
    if not _has_settings():
        return
    op.execute(sa.text("DELETE FROM core.platform_settings WHERE key = :key").bindparams(key=_KEY))
