# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What the RouterOS adapter hands the gateway sync: leases and VPN status.

A lease is ``address``, ``mac-address`` and ``host-name`` on RouterOS; the sync reads the
names every other gateway's rows have, so MikroTik leases were stored without their MAC
address (E267). And a VPN menu that could not be read was answered as one with no tunnels,
so the sync deleted the rows it had (E268). ``tests/modules/test_gateway_sync_partial_reads``
follows both into the database.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

from app.adapters.base import AdapterResult
from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.mikrotik.client import MikroTikAPIError
from app.modules.firewall.gateway_live_reads import aggregate_payload


def _adapter(**answers: Any) -> MikroTikAdapter:
    adapter = MikroTikAdapter(host="192.0.2.1", username="admin", password="x")
    api = MagicMock()
    for name in (
        "get_ipsec_policies",
        "get_ipsec_peers",
        "get_ipsec_active",
        "get_wireguard_interfaces",
        "get_wireguard_peers",
        "get_l2tp_server",
        "get_pptp_server",
    ):
        setattr(api, name, AsyncMock(return_value=[]))
    for name, answer in answers.items():
        failed = isinstance(answer, Exception)
        mock = AsyncMock(side_effect=answer) if failed else AsyncMock(return_value=answer)
        setattr(api, name, mock)
    adapter._api = api  # type: ignore[assignment]
    return adapter


async def test_a_lease_carries_the_names_the_sync_reads() -> None:
    """E267: the row had only RouterOS's own names."""
    row = {
        ".id": "*1",
        "address": "192.0.2.50",
        "mac-address": "AA:BB:CC:00:10:01",
        "host-name": "printer",
        "server": "dhcp-lan",
        "status": "bound",
    }
    result = await _adapter(get_dhcp_leases=[row]).get_dhcp_leases()
    assert result.success, result.error
    [lease] = result.data
    assert (lease["ip_address"], lease["mac_address"], lease["hostname"]) == (
        "192.0.2.50",
        "AA:BB:CC:00:10:01",
        "printer",
    )
    assert {key: lease[key] for key in row} == row, "RouterOS's own names stay for the page"


async def test_a_lease_names_the_interface_of_its_server() -> None:
    """E267: the page and the sync had no interface for a RouterOS lease. RouterOS gives
    it with the DHCP server the lease names; a lease for every server has none."""
    servers = [
        {".id": "*1", "name": "dhcp-lan", "interface": "bridge"},
        {".id": "*2", "name": "dhcp-guest", "interface": "vlan20"},
    ]
    rows = [
        {"address": "192.0.2.50", "server": "dhcp-guest"},
        {"address": "192.0.2.51", "server": "all"},
        {"address": "192.0.2.52"},
    ]
    result = await _adapter(get_dhcp_leases=rows, get_dhcp_servers=servers).get_dhcp_leases()
    assert [lease.get("interface", "not said") for lease in result.data] == ["vlan20", None, None]


async def test_leases_are_listed_when_the_servers_are_not() -> None:
    """E267: the interface is unknown (None) then, and the lease is still a lease."""
    rows = [{"address": "192.0.2.50", "server": "dhcp-lan"}]
    adapter = _adapter(get_dhcp_leases=rows, get_dhcp_servers=MikroTikAPIError("busy", 500))
    result = await adapter.get_dhcp_leases()
    assert result.success, result.error
    assert [lease.get("interface", "not said") for lease in result.data] == [None]


async def test_a_lease_from_a_pool_shows_the_address_it_has() -> None:
    """A static lease's ``address`` can name a pool; the one handed out is the active one."""
    row = {
        "address": "lan-pool",
        "active-address": "192.0.2.51",
        "mac-address": "AA:BB:CC:00:10:02",
    }
    [lease] = (await _adapter(get_dhcp_leases=[row]).get_dhcp_leases()).data
    assert (lease["ip_address"], lease["mac_address"], lease["hostname"]) == (
        "192.0.2.51",
        "AA:BB:CC:00:10:02",
        None,
    )


async def test_a_vpn_menu_that_was_not_read_is_named() -> None:
    """E268: an unread menu looked like one without tunnels."""
    adapter = _adapter(get_wireguard_peers=MikroTikAPIError("busy", 500))
    result = await adapter.get_vpn_status()
    assert result.success, result.error
    assert result.data["unread"] == ["wireguard"]


async def test_a_whole_read_names_nothing_and_a_partial_one_says_what() -> None:
    whole = (await _adapter().get_vpn_status()).data
    assert "unread" not in whole
    partial = (await _adapter(get_l2tp_server=MikroTikAPIError("busy", 500)).get_vpn_status()).data
    assert partial["unread"] == ["l2tp"]
    live = aggregate_payload(AdapterResult.ok(data=partial), "vpn", vendor="mikrotik")
    assert set(live["tunnels"]) == {"ipsec", "wireguard", "l2tp", "pptp"}
    # The page is told too (E1567): the part is empty there, like one with no tunnels.
    assert live["unread"] == ["l2tp"]
    complete = aggregate_payload(AdapterResult.ok(data=whole), "vpn", vendor="mikrotik")
    assert "unread" not in complete
