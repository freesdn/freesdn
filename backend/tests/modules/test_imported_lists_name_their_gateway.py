# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E448: the Imported tab's rows say which gateway they are from, and their pages hold
every row once. Real PostgreSQL.

Rules were sorted by their number alone, so those of two gateways came mixed (1, 1, 2,
2), with nothing on the row to tell them apart. The other lists were paged without an
order, which the database may answer differently from page to page.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.encoders import jsonable_encoder

from app.core.crypto import encrypt_dict
from app.models.core import Organization, Site
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.api import dashboard_api
from app.modules.gateway.models import (
    ImportedDHCPLease,
    ImportedFirewallRule,
    ImportedIDSEvent,
    ImportedInterface,
    ImportedNATRule,
    ImportedVPNTunnel,
)

_NOW = datetime(2026, 12, 22, tzinfo=UTC)
#: The n-th row (0, 1, 2) of a gateway in each list, in the order the list shows them.
_ROWS: dict[Any, tuple[type, Any]] = {
    dashboard_api.list_imported_firewall_rules: (
        ImportedFirewallRule,
        lambda n: {
            "external_id": str(n),
            "name": f"rule {9 - n}",
            "rule_index": n,
            "direction": "in",
            "action": "pass",
            "protocol": "any",
        },
    ),
    dashboard_api.list_imported_nat_rules: (
        ImportedNATRule,
        lambda n: {"external_id": str(n), "name": f"nat {n}", "nat_type": "snat"},
    ),
    dashboard_api.list_imported_vpn_tunnels: (
        ImportedVPNTunnel,
        lambda n: {
            "external_id": str(n),
            "name": f"tunnel {n}",
            "vpn_type": "wireguard",
            "status": "unknown",
        },
    ),
    dashboard_api.list_imported_interfaces: (
        ImportedInterface,
        lambda n: {"external_id": str(n), "name": f"port {n}"},
    ),
    dashboard_api.list_imported_dhcp_leases: (
        ImportedDHCPLease,
        lambda n: {"ip_address": f"192.0.2.1{n}", "mac_address": f"aa:bb:cc:00:10:0{n}"},
    ),
}


@pytest.fixture
async def site(db_session):
    org = Organization(name="Imported lists", slug=uuid4().hex)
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
        for name in ("one", "two")
    ]
    db_session.add_all(gateways)
    await db_session.flush()
    return SimpleNamespace(org=org, site=site, devices=sorted(gw.id for gw in gateways))


async def _pages(db: Any, site: Any, endpoint: Any) -> list[dict[str, Any]]:
    """The whole list, read in pages of two."""
    user = SimpleNamespace(id=uuid4(), organization_id=site.org.id, is_site_limited=False)
    items: list[dict[str, Any]] = []
    for offset in (0, 2, 4):
        reply = await endpoint(user, db, limit=2, offset=offset)
        assert reply.total == 6
        items += jsonable_encoder(reply)["items"]
    return items


@pytest.mark.parametrize("endpoint", _ROWS, ids=lambda e: e.__name__)
async def test_each_list_is_by_gateway_and_names_it(db_session, site, endpoint: Any) -> None:
    model, fields = _ROWS[endpoint]
    # Stored last row first, the gateways in turn: the order nothing asked for.
    for n in (2, 1, 0):
        for device in reversed(site.devices):
            db_session.add(
                model(
                    organization_id=site.org.id,
                    site_id=site.site.id,
                    device_id=device,
                    last_synced_at=_NOW,
                    **fields(n),
                )
            )
            await db_session.flush()
    await db_session.commit()

    items = await _pages(db_session, site, endpoint)

    key = "ip_address" if model is ImportedDHCPLease else "external_id"
    wanted = [(str(device), fields(n)[key]) for device in site.devices for n in (0, 1, 2)]
    assert [row[key] for row in items] == [value for _device, value in wanted]
    assert [(row["device_id"], row[key]) for row in items] == wanted
    assert {UUID(row["site_id"]) for row in items} == {site.site.id}


async def test_ids_events_are_newest_first(db_session, site) -> None:
    for minutes in (1, 3, 5, 0, 2, 4):
        db_session.add(
            ImportedIDSEvent(
                organization_id=site.org.id,
                site_id=site.site.id,
                device_id=site.devices[minutes % 2],
                event_time=_NOW - timedelta(minutes=minutes),
                signature=f"{minutes} minutes ago",
                severity="high",
                last_synced_at=_NOW,
            )
        )
        await db_session.flush()
    await db_session.commit()

    items = await _pages(db_session, site, dashboard_api.list_imported_ids_events)
    assert [row["signature"] for row in items] == [f"{n} minutes ago" for n in range(6)]
