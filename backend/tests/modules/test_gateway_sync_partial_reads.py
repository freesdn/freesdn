# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A gateway sync keeps the VPN rows it could not read again. Real PostgreSQL.

RouterOS and OpenWrt answer each kind of tunnel on its own. When one of them failed (a
router busy for a moment), the read still counted as good with that kind empty, and the
sync replaced every stored tunnel of the gateway with what was left (E268). RouterOS
leases were stored without their MAC address and host name (E267); the adapter's own rows
are used here, not a hand-written answer.
"""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import select

from app.adapters.mikrotik.client import MikroTikAPIError
from app.modules.firewall.models import GatewaySyncLog
from app.modules.gateway.models import ImportedDHCPLease, ImportedVPNTunnel
from app.modules.gateway.services import sync_service
from app.modules.gateway.services.sync_service import SyncService
from tests.adapters.test_mikrotik_rows_for_the_sync import _adapter as _routeros
from tests.modules.test_gateway_sync_vendor_values import _Adapter, _gateway, _rows

WG = [{".id": "*1", "name": "wg0", "listen-port": "51820"}]
PEER = [{".id": "*2", "name": "branch", "address": "198.51.100.9/32"}]


async def _sync(db: Any, gw: Any, adapter: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr(sync_service, "build_adapter", lambda _gw: adapter)
    return await SyncService(db).sync_gateway(gw.id)


class _Vpn(_Adapter):
    def __init__(self, status: Any) -> None:
        super().__init__()
        self._status = status

    async def get_vpn_status(self) -> Any:
        return await self._status()


async def _tunnels(db: Any, gw: Any) -> dict[str, str]:
    return {t.name: t.vpn_type for t in await _rows(db, ImportedVPNTunnel, gw)}


async def test_a_part_that_was_not_read_keeps_its_tunnels(
    db_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E268: the WireGuard rows were deleted when only the IPsec menu answered."""
    gw = await _gateway(db_session, "mikrotik")
    whole = _routeros(get_wireguard_interfaces=WG, get_ipsec_peers=PEER)
    await _sync(db_session, gw, _Vpn(whole.get_vpn_status), monkeypatch)
    assert await _tunnels(db_session, gw) == {"wg0": "wireguard", "branch": "ipsec"}

    renamed = [{**PEER[0], "name": "branch-2"}]
    busy = MikroTikAPIError("busy", 500)
    partial = _routeros(get_wireguard_interfaces=busy, get_ipsec_peers=renamed)
    await _sync(db_session, gw, _Vpn(partial.get_vpn_status), monkeypatch)
    assert await _tunnels(db_session, gw) == {"wg0": "wireguard", "branch-2": "ipsec"}

    logs = await _logs(db_session, gw)
    assert "wireguard" in logs[-1].details["errors"]["vpn_tunnels"]
    assert "errors" not in logs[0].details


async def test_a_part_that_answers_none_loses_its_tunnels(
    db_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The other half: a good answer without tunnels still removes them."""
    gw = await _gateway(db_session, "mikrotik")
    whole = _routeros(get_wireguard_interfaces=WG, get_ipsec_peers=PEER)
    await _sync(db_session, gw, _Vpn(whole.get_vpn_status), monkeypatch)
    gone = _routeros(get_ipsec_peers=PEER)
    await _sync(db_session, gw, _Vpn(gone.get_vpn_status), monkeypatch)
    assert await _tunnels(db_session, gw) == {"branch": "ipsec"}


async def _logs(db: Any, gw: Any) -> list[Any]:
    query = select(GatewaySyncLog).where(GatewaySyncLog.gateway_id == gw.id)
    return list((await db.execute(query.order_by(GatewaySyncLog.started_at))).scalars())


async def test_a_routeros_lease_is_stored_with_its_mac_and_name(
    db_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E267: the stored row had the address and neither of the two."""
    gw = await _gateway(db_session, "mikrotik")
    lease = {
        ".id": "*1",
        "address": "192.0.2.50",
        "mac-address": "AA:BB:CC:00:10:01",
        "host-name": "printer",
        "server": "dhcp-lan",
        "status": "bound",
    }
    router = _routeros(get_dhcp_leases=[lease])

    class _Leases(_Adapter):
        async def get_dhcp_leases(self) -> Any:
            return await router.get_dhcp_leases()

    result = await _sync(db_session, gw, _Leases(), monkeypatch)
    assert result["status"] == "success"
    [row] = await _rows(db_session, ImportedDHCPLease, gw)
    assert (str(row.ip_address), str(row.mac_address).upper(), row.hostname) == (
        "192.0.2.50",
        "AA:BB:CC:00:10:01",
        "printer",
    )
