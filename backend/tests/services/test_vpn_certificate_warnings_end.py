# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The warning that a VPN certificate expires ends with the certificate (E1384).

The daily scan wrote when a site's certificate expires and never took it back. A site moved
from OpenVPN to WireGuard, or given a file without a certificate, was warned about the old
one for good. Real PostgreSQL through the ``db_session`` savepoint fixture.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest

from app.models.core import Organization, Site
from app.models.vpn import SiteVPNConfiguration
from app.services.vpn_cert_lifecycle import VPNCertLifecycleService


async def _site(db: Any, **config: Any) -> SiteVPNConfiguration:
    org = Organization(name="Certificates", slug=uuid4().hex)
    db.add(org)
    await db.flush()
    site = Site(organization_id=org.id, name="Office", slug=uuid4().hex)
    db.add(site)
    await db.flush()
    row = SiteVPNConfiguration(
        site_id=site.id,
        organization_id=org.id,
        enabled=True,
        is_primary=True,
        cert_metadata={"subject": "CN=office"},
        cert_expires_at=datetime.now(UTC) + timedelta(days=3),
        **config,
    )
    db.add(row)
    await db.flush()
    return row


@pytest.mark.parametrize(
    "config",
    [
        {"vpn_type": "wireguard"},
        {"vpn_type": "wireguard", "openvpn_config_content": "client\nremote vpn.example 1194\n"},
        {"vpn_type": "openvpn", "openvpn_config_content": "client\nremote vpn.example 1194\n"},
        {"vpn_type": "ipsec"},
    ],
    ids=["another-type", "another-type-with-the-old-file", "a-file-without-one", "ipsec"],
)
async def test_it_goes_with_the_certificate(db_session: Any, config: dict[str, Any]) -> None:
    row = await _site(db_session, **config)
    service = VPNCertLifecycleService(db_session)
    warned = await service.get_expiring_certs(row.organization_id)
    assert len(warned) == (0 if config["vpn_type"] == "wireguard" else 1)

    assert (await service.scan_certificates(row.organization_id))["updated"] == 1

    assert row.cert_expires_at is None and row.cert_metadata is None
    assert await service.get_expiring_certs(row.organization_id) == []


async def test_it_stays_while_the_file_cannot_be_read(
    db_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Under another encryption key the file does not open: nothing says it holds none."""
    row = await _site(db_session, vpn_type="openvpn", openvpn_config_content="sealed")
    monkeypatch.setattr(
        VPNCertLifecycleService, "_decrypted_config", staticmethod(lambda _value: None)
    )
    service = VPNCertLifecycleService(db_session)

    await service.scan_certificates(row.organization_id)

    assert len(await service.get_expiring_certs(row.organization_id)) == 1
