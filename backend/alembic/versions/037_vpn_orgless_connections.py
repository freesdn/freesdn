# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Remove the VPN connection records the old status sync wrote for nobody.

Until 27.01 the two-minute status sync (``vpn.sync_vpn_connections``) wrote each
live tunnel into ``vpn.vpn_connections`` under its daemon's name ("OpenVPN
(ovpn-<id>)", the WireGuard interface, "Tailscale (<tailnet>)", "Netbird (<fqdn>)")
with no organization and no configuration. Every read of the table is per
organization, so nobody saw them, and the fixed sync no longer writes them. A
connection someone made always has an organization (the API takes the user's).

Only rows with no organization AND no configuration of any kind go: such a row
cannot be seen or connected. Health checks keep their rows (their link is set to
NULL); reconnect state of such a row, which cannot exist, would go with it.

Revision ID: 037_vpn_orgless_connections
Revises: 036_site_zero_touch_provisioning
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "037_vpn_orgless_connections"
down_revision: str | Sequence[str] | None = "036_site_zero_touch_provisioning"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    if not sa.inspect(bind).has_table("vpn_connections", schema="vpn"):
        return
    bind.execute(
        sa.text(
            """
            DELETE FROM vpn.vpn_connections
             WHERE organization_id IS NULL
               AND openvpn_config_content IS NULL
               AND openvpn_config_path IS NULL
               AND wireguard_config_content IS NULL
               AND netbird_setup_key IS NULL
            """
        )
    )


def downgrade() -> None:
    # The rows held only a stale copy of what a daemon reported; nothing to restore.
    pass
