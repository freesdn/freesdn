# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a gateway sync read is stored, or the sync says that it was not. Real PostgreSQL.

E1482: a gateway may be in no site, and the imported tables took no row without one: all
five sections of its sync failed to store, every time, and the sync said success.
E1483: a RouterOS rule's packet counter is a 64-bit number, the column held 32 bits: one
rule past 2,147,483,647 packets kept every rule of the gateway from being stored again.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.modules.firewall.models import GatewaySyncLog
from app.modules.gateway.api import dashboard_api
from app.modules.gateway.models import (
    ImportedDHCPLease,
    ImportedFirewallRule,
    ImportedInterface,
    ImportedNATRule,
    ImportedVPNTunnel,
)
from app.modules.gateway.services import sync_service
from app.modules.gateway.services.sync_service import SyncService
from tests.modules.test_gateway_sync_vendor_values import _Adapter, _gateway, _ok, _rows

LISTS = {
    "firewall_rules": (ImportedFirewallRule, dashboard_api.list_imported_firewall_rules),
    "nat_rules": (ImportedNATRule, dashboard_api.list_imported_nat_rules),
    "vpn_tunnels": (ImportedVPNTunnel, dashboard_api.list_imported_vpn_tunnels),
    "interfaces": (ImportedInterface, dashboard_api.list_imported_interfaces),
    "dhcp_leases": (ImportedDHCPLease, dashboard_api.list_imported_dhcp_leases),
}


class _Box(_Adapter):
    def __init__(self, packets: str = "42") -> None:
        super().__init__(
            interfaces={"interfaces": [{".id": "*1", "name": "ether1", "mtu": "1500"}]},
            rules=[{".id": "*A", "action": "accept", "packets": packets}],
            nat=[{".id": "*N", "chain": "srcnat", "action": "masquerade"}],
            vpn={"wireguard": [{".id": "*W", "name": "wg0", "type": "wireguard"}]},
        )

    async def get_dhcp_leases(self) -> Any:
        return _ok({"leases": [{"ip_address": "192.0.2.50", "mac_address": "aa:bb:cc:00:10:01"}]})


async def _synced(db: Any, gw: Any, box: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr(sync_service, "build_adapter", lambda _gw: box)
    await SyncService(db).sync_gateway(gw.id)
    await db.refresh(gw)
    logs = select(GatewaySyncLog).where(GatewaySyncLog.gateway_id == gw.id)
    return (await db.scalars(logs.order_by(GatewaySyncLog.started_at.desc()))).first()


async def test_a_gateway_without_a_site_gets_its_rows(
    db_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    gw = await _gateway(db_session, "mikrotik")
    gw.site_id = None
    await db_session.flush()

    log = await _synced(db_session, gw, _Box(), monkeypatch)

    assert log.details == dict.fromkeys(LISTS, 1), log.details
    assert (log.status, gw.sync_status, gw.last_sync_error) == ("success", "success", None)
    everywhere = SimpleNamespace(id=uuid4(), organization_id=gw.org_id, is_site_limited=False)
    for model, endpoint in LISTS.values():
        (row,) = await _rows(db_session, model, gw)
        assert row.site_id is None
        reply = await endpoint(everywhere, db_session, limit=10, offset=0)
        assert [(i.device_id, i.site_id) for i in reply.items] == [(gw.id, None)]


@pytest.mark.parametrize("granted", [True, False], ids=["another site", "no site"])
async def test_a_user_limited_to_sites_does_not_see_them(
    db_session: Any, monkeypatch: pytest.MonkeyPatch, granted: bool
) -> None:
    gw = await _gateway(db_session, "mikrotik")
    site_id, gw.site_id = gw.site_id, None
    await db_session.flush()
    await _synced(db_session, gw, _Box(), monkeypatch)
    limited = SimpleNamespace(
        id=uuid4(),
        organization_id=gw.org_id,
        is_site_limited=True,
        accessible_site_ids=[site_id] if granted else [],
    )
    for model, endpoint in LISTS.values():
        assert await _rows(db_session, model, gw)
        reply = await endpoint(limited, db_session, limit=10, offset=0)
        assert (reply.total, reply.items) == (0, [])


async def test_a_busy_rule_s_counter_is_stored(
    db_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    gw = await _gateway(db_session, "mikrotik")

    log = await _synced(db_session, gw, _Box(packets="98765432101"), monkeypatch)

    assert log.details["firewall_rules"] == 1 and log.status == "success"
    (rule,) = await _rows(db_session, ImportedFirewallRule, gw)
    assert rule.hit_count == 98765432101


async def test_a_section_that_is_not_stored_is_no_good_sync(
    db_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    gw = await _gateway(db_session, "mikrotik")

    async def broken(self: Any, gw: Any, rows: Any) -> int:
        raise ValueError("synthetic")

    with monkeypatch.context() as patched:
        patched.setattr(SyncService, "_upsert_dhcp_leases", broken)
        patched.setattr(SyncService, "_upsert_vpn_tunnels", broken)
        log = await _synced(db_session, gw, _Box(), monkeypatch)

    assert log.status == "partial"
    assert set(log.details["errors"]) == {"dhcp_leases", "vpn_tunnels"}
    assert gw.sync_status == "failed"
    assert gw.last_sync_error.startswith("read, but not stored: dhcp_leases (")
    assert "vpn_tunnels" in gw.last_sync_error
    assert gw.is_online and gw.last_sync_at is not None

    log = await _synced(db_session, gw, _Box(), monkeypatch)
    assert (log.status, gw.sync_status, gw.last_sync_error) == ("success", "success", None)


async def test_a_section_the_gateway_refused_is_named_and_the_log_is_partial(
    db_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It answered (no DHCP server on it, say): the gateway itself is fine."""
    gw = await _gateway(db_session, "mikrotik")
    box = _Box()

    async def refused() -> Any:
        return SimpleNamespace(success=False, data=None, error="no such command")

    box.get_dhcp_leases = refused  # type: ignore[method-assign]
    log = await _synced(db_session, gw, box, monkeypatch)

    assert (log.status, gw.sync_status, gw.last_sync_error) == ("partial", "success", None)
    assert log.details["errors"] == {"dhcp_leases": "no such command"}
