# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Widen ``vpn.vpn_connections.rx_bytes`` and ``tx_bytes`` to 64 bits.

A WireGuard connection's record now carries its tunnel's byte counts (the two-minute
sync copies them from the VPN sidecar; nothing wrote them before, so every connection
read 0 bytes). The columns were 32-bit: a tunnel past 2 GiB would make Postgres refuse
the sync's write for every connection. ``bigint`` holds any count a tunnel reaches.

Widening ``integer`` to ``bigint`` rewrites the table, which holds one row per saved
connection. The downgrade leaves the columns wide: narrowing them would refuse rows
the newer code wrote, and the older code writes nothing there.

Revision ID: 046_vpn_connection_byte_counts
Revises: 045_paired_controller_sync
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "046_vpn_connection_byte_counts"
down_revision: str | Sequence[str] | None = "045_paired_controller_sync"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    if not sa.inspect(op.get_bind()).has_table("vpn_connections", schema="vpn"):
        return
    op.execute(
        "ALTER TABLE vpn.vpn_connections "
        "ALTER COLUMN rx_bytes TYPE bigint, ALTER COLUMN tx_bytes TYPE bigint"
    )


def downgrade() -> None:
    pass
