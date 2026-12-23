# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E120: what was imported from a deleted gateway is not listed on. Real PostgreSQL.

Deleting a gateway marks its row, so nothing cascades: its rules, NAT, tunnels, IDS
events, interfaces and leases stayed on the Imported tab, and its open drift events
stayed open, for good.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.core.crypto import encrypt_dict
from app.models.core import Organization, Site
from app.modules.firewall.gateway_service import GatewayService
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.api import dashboard_api
from app.modules.gateway.models import (
    DriftEvent,
    DriftResolution,
    ImportedDHCPLease,
    ImportedFirewallRule,
    ImportedIDSEvent,
    ImportedInterface,
    ImportedNATRule,
    ImportedVPNTunnel,
)

_NOW = datetime(2026, 12, 21, tzinfo=UTC)
_IMPORTED: dict[type, dict[str, Any]] = {
    ImportedFirewallRule: {
        "external_id": "1",
        "name": "r",
        "direction": "in",
        "action": "pass",
        "protocol": "any",
    },
    ImportedNATRule: {"external_id": "1", "name": "n", "nat_type": "snat"},
    ImportedVPNTunnel: {
        "external_id": "1",
        "name": "t",
        "vpn_type": "wireguard",
        "status": "up",
    },
    ImportedIDSEvent: {"event_time": _NOW, "signature": "s", "severity": "high"},
    ImportedInterface: {"external_id": "lan", "name": "LAN"},
    ImportedDHCPLease: {"ip_address": "192.0.2.10", "mac_address": "aa:bb:cc:00:10:01"},
}
_LISTS = [
    dashboard_api.list_imported_firewall_rules,
    dashboard_api.list_imported_nat_rules,
    dashboard_api.list_imported_vpn_tunnels,
    dashboard_api.list_imported_ids_events,
    dashboard_api.list_imported_interfaces,
    dashboard_api.list_imported_dhcp_leases,
]


@pytest.fixture
async def world(db_session):
    org = Organization(name="Deleted gateway", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    gateways = [
        GatewayConnection(
            org_id=org.id,
            site_id=site.id,
            name=name,
            vendor="opnsense",
            host=f"{name}.example.test",
            credentials=encrypt_dict({"api_key": "k"}),
            settings={},
        )
        for name in ("kept", "deleted")
    ]
    db_session.add_all(gateways)
    await db_session.flush()
    for gw in gateways:
        common = {"organization_id": org.id, "site_id": site.id, "device_id": gw.id}
        for model, fields in _IMPORTED.items():
            db_session.add(model(**common, **fields, last_synced_at=_NOW))
        db_session.add(
            DriftEvent(
                **common,
                drift_type="suppression_violated",
                resource_type="dhcp",
                severity="warning",
                message=f"DHCP still active on {gw.name}",
            )
        )
    await db_session.commit()
    return org, gateways


async def _listed(db: Any, org: Any, endpoint: Any, gw: Any = None) -> tuple[int, int]:
    user = SimpleNamespace(id=uuid4(), organization_id=org.id, is_site_limited=False)
    reply = await endpoint(user, db, device_id=gw and gw.id, limit=100, offset=0)
    return reply.total, len(reply.items)


async def test_a_deleted_gateways_imports_and_open_drift_are_gone(db_session, world) -> None:
    org, (kept, deleted) = world
    for endpoint in _LISTS:
        assert await _listed(db_session, org, endpoint) == (2, 2), endpoint.__name__

    await GatewayService(db_session).delete_gateway(deleted.id, org.id)
    await db_session.commit()

    for endpoint in _LISTS:
        assert await _listed(db_session, org, endpoint) == (1, 1), endpoint.__name__
        assert await _listed(db_session, org, endpoint, kept) == (1, 1), endpoint.__name__
        assert await _listed(db_session, org, endpoint, deleted) == (0, 0), endpoint.__name__
    events = await db_session.execute(select(DriftEvent.device_id, DriftEvent.resolution))
    assert dict(events.tuples().all()) == {
        kept.id: DriftResolution.PENDING,
        deleted.id: DriftResolution.OBSOLETE,
    }
