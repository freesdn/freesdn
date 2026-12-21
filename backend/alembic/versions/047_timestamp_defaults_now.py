# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Give 18 timestamp columns a real ``now()`` default instead of a frozen instant.

Their models declared ``server_default="now()"``: a quoted string, so the DDL read
``DEFAULT 'now()'`` and PostgreSQL converted that literal once, when the table was
made. Every row that took the default got the table's creation time: on the lab, the
notification providers and deliveries, the in-app outbox, webhook dead letters, device
health records and a camera report all read 2026-12-04 08:06:14 (found 2026-12-10).
That broke "newest provider wins", delivery history, and the order of everything those
tables list by time. The test baseline from 2026-08-28 already carries the same bug.

The models now say ``func.now()``. This resets the default on an existing install,
and only where it is still a frozen instant. Rows already written keep the time they
were given: their real time is not recorded anywhere.

Revision ID: 047_timestamp_defaults_now
Revises: 046_vpn_connection_byte_counts
"""

from __future__ import annotations

import re
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "047_timestamp_defaults_now"
down_revision: str | Sequence[str] | None = "046_vpn_connection_byte_counts"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

COLUMNS: tuple[tuple[str, str, str], ...] = (
    ("cameras", "camera_group_members", "created_at"),
    ("cameras", "camera_health_snapshots", "captured_at"),
    ("cameras", "camera_reports", "generated_at"),
    ("core", "automation_rules", "created_at"),
    ("core", "in_app_notification_events", "created_at"),
    ("core", "in_app_notification_events", "next_attempt_at"),
    ("core", "in_app_notifications", "created_at"),
    ("core", "notification_deliveries", "sent_at"),
    ("core", "notification_preferences", "updated_at"),
    ("core", "notification_providers", "created_at"),
    ("core", "notification_providers", "updated_at"),
    ("core", "sso_sessions", "created_at"),
    ("core", "webhook_dead_letters", "created_at"),
    ("devices", "device_group_members", "added_at"),
    ("devices", "device_health", "created_at"),
    ("devices", "device_health", "updated_at"),
    ("devices", "device_lifecycle_log", "created_at"),
    ("enterprise", "config_versions", "created_at"),
)

# A default that is a quoted date, as PostgreSQL stores a converted literal.
_FROZEN = re.compile(r"^'\d{4}-\d{2}-\d{2}")


def reset_frozen_defaults(conn: sa.Connection) -> list[str]:
    """Set ``DEFAULT now()`` on each listed column whose default is a frozen instant.

    Returns the columns changed. A table a disabled module never created is skipped.
    """
    changed: list[str] = []
    for schema, table, column in COLUMNS:
        default = conn.execute(
            sa.text(
                "SELECT column_default FROM information_schema.columns "
                "WHERE table_schema = :s AND table_name = :t AND column_name = :c"
            ),
            {"s": schema, "t": table, "c": column},
        ).scalar_one_or_none()
        if default is None or not _FROZEN.match(default):
            continue
        conn.execute(
            sa.text(f'ALTER TABLE "{schema}"."{table}" ALTER COLUMN "{column}" SET DEFAULT now()')
        )
        changed.append(f"{schema}.{table}.{column}")
    return changed


def upgrade() -> None:
    reset_frozen_defaults(op.get_bind())


def downgrade() -> None:
    # Putting a frozen instant back would only reintroduce the bug.
    pass
