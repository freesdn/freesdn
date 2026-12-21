# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Widen ``audit.audit_logs.action`` to 255 characters.

A staged apply is audited as ``apply:<feature>:<operation>``, and a feature may be 128
characters long. The column held 50, so Postgres refused the row of every apply whose
feature is longer than 37 characters: every step of a VLAN distribution
(``apply:direct.gateway.distribution.create_vlan_interface:create`` is 62). The apply
itself went through, so 77 device writes on the lab left no audit row (fsdn-lab,
2026-12-09). Widening a ``varchar`` does not rewrite the table or touch a signed row.

Downgrade leaves the column wide: narrowing it would cut or refuse signed audit rows,
and the older code writes nothing longer than 50 there.

Revision ID: 043_audit_action_width
Revises: 042_paired_pbx_not_polled
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "043_audit_action_width"
down_revision: str | Sequence[str] | None = "042_paired_pbx_not_polled"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    if not sa.inspect(op.get_bind()).has_table("audit_logs", schema="audit"):
        return
    op.execute("ALTER TABLE audit.audit_logs ALTER COLUMN action TYPE varchar(255)")


def downgrade() -> None:
    pass
