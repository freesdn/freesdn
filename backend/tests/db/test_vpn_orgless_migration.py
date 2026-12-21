# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""037 removes the VPN connection records the old status sync wrote for nobody.

Until 27.01 the sync wrote each live tunnel under its daemon's name with no
organization and no configuration (seen on the lab: "OpenVPN (ovpn-<id>)" next to the
user's own "lab-opnsense-ovpn"). The upgrade deletes exactly those rows; a record with
an organization, or with any configuration, stays.
"""

import sqlalchemy as sa
from sqlalchemy.orm import Session

from app.models.core import Organization
from app.models.vpn import VPNConnectionRecord
from tests.db.conftest import (
    build_pre_fix_database,
    drop_scratch_database,
    run_alembic,
    scratch_engine,
)

BEFORE = "036_site_zero_touch_provisioning"
AFTER = "037_vpn_orgless_connections"


def _names(engine: sa.Engine) -> list[str]:
    with engine.connect() as conn:
        return sorted(conn.execute(sa.text("SELECT name FROM vpn.vpn_connections")).scalars().all())


def test_the_upgrade_removes_only_what_the_old_sync_wrote(maintenance_engine) -> None:
    name = "freesdn_vpn_orgless_upgrade"
    url = build_pre_fix_database(maintenance_engine, name)
    engine = scratch_engine(url)
    try:
        run_alembic(url, "upgrade", BEFORE)
        with Session(engine) as db:
            org = Organization(name="VPN orgless fixture", slug="vpn-orgless-migration")
            db.add(org)
            db.flush()
            db.add_all(
                [
                    # what the old sync wrote: no organization, no configuration
                    VPNConnectionRecord(
                        name="OpenVPN (ovpn-2de93ebcab804dde8942d2a374c3112a)",
                        vpn_type="openvpn",
                        status="connecting",
                    ),
                    VPNConnectionRecord(name="wg0", vpn_type="wireguard", status="connected"),
                    VPNConnectionRecord(
                        name="Tailscale (lab.ts.net)", vpn_type="tailscale", status="connected"
                    ),
                    # kept: the user's own, and an org-less one that carries a config
                    VPNConnectionRecord(
                        name="lab-opnsense-ovpn",
                        vpn_type="openvpn",
                        status="connecting",
                        organization_id=org.id,
                    ),
                    VPNConnectionRecord(
                        name="legacy with a config",
                        vpn_type="openvpn",
                        status="disconnected",
                        openvpn_config_content="ciphertext",
                    ),
                ]
            )
            db.commit()

        run_alembic(url, "upgrade", AFTER)
        assert _names(engine) == ["lab-opnsense-ovpn", "legacy with a config"]

        run_alembic(url, "downgrade", BEFORE)  # nothing to restore, and it must not fail
        run_alembic(url, "upgrade", AFTER)
        assert _names(engine) == ["lab-opnsense-ovpn", "legacy with a config"]
    finally:
        engine.dispose()
        drop_scratch_database(maintenance_engine, name)
