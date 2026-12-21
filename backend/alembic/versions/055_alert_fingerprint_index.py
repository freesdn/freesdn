# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Alerts are found by their rule and fingerprint through an index.

Every check of a rule reads the newest alert of a fingerprint (its rule, its site,
the events it counts) and an edit's re-key reads a rule's alerts by fingerprint;
only ``rule_id`` was indexed, so each read scanned every alert the rule ever raised
(G05-11). ``events.alerts`` gets an index
on ``(rule_id, fingerprint, fired_at)``.

The upgrade creates it if it is not there; the downgrade drops it.

Revision ID: 055_alert_fingerprint_index
Revises: 054_camera_snapshot_unknown
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "055_alert_fingerprint_index"
down_revision: str | Sequence[str] | None = "054_camera_snapshot_unknown"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_INDEX = "ix_alerts_rule_fingerprint_fired"
_TABLE = "alerts"
_SCHEMA = "events"


def _has_table() -> bool:
    return sa.inspect(op.get_bind()).has_table(_TABLE, schema=_SCHEMA)


def upgrade() -> None:
    if _has_table():
        op.create_index(
            _INDEX,
            _TABLE,
            ["rule_id", "fingerprint", "fired_at"],
            schema=_SCHEMA,
            if_not_exists=True,
        )


def downgrade() -> None:
    if _has_table():
        op.drop_index(_INDEX, table_name=_TABLE, schema=_SCHEMA, if_exists=True)
