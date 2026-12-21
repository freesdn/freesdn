# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Two MikroTik DHCP servers on one interface are refused, not "the first" (G10-18).

RouterOS lists each server under its own id, and a VLAN's interface can carry two (one
of them disabled, say). The lookup took the first match, so removing the scope or
turning its DHCP off acted on one server and said done while the other still served
the VLAN. Which one is the scope's cannot be told: the step is refused, nothing sent.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

from app.adapters.mikrotik.adapter import MikroTikAdapter

VLAN = {".id": "*7", "name": "fsdn-e2e-chr", "vlan-id": "3992", "interface": "ether1"}
POOL = {".id": "*P", "name": "FreeSdn_vlan3992_pool", "ranges": "10.239.92.100-10.239.92.150"}
NETWORK = {
    ".id": "*N",
    "address": "10.239.92.0/24",
    "gateway": "10.239.92.1",
    "comment": "FreeSdn managed – vlan3992",
}


def _server(row_id: str, interface: str, **extra: str) -> dict[str, str]:
    return {
        ".id": row_id,
        "name": f"dhcp{row_id[1:]}",
        "interface": interface,
        "address-pool": POOL["name"],
        **extra,
    }


TWO = [_server("*S1", "fsdn-e2e-chr"), _server("*S2", "fsdn-e2e-chr", disabled="true")]

WRITES = (
    "add_ip_pool",
    "add_dhcp_network",
    "add_dhcp_server",
    "update_ip_pool",
    "update_dhcp_network",
    "update_dhcp_server",
    "delete_ip_pool",
    "delete_dhcp_network",
    "delete_dhcp_server",
)


def _adapter(servers: list[dict[str, Any]]) -> tuple[MikroTikAdapter, MagicMock]:
    adapter = MikroTikAdapter(
        host="10.0.0.1",
        username="admin",
        password="x",
        port=80,
        use_ssl=False,
        verify_ssl=False,
    )
    api = MagicMock()
    api.get_interfaces = AsyncMock(
        return_value=[{".id": "*1", "name": "ether1"}, {".id": "*7", "name": "fsdn-e2e-chr"}]
    )
    api.get_vlan_interfaces = AsyncMock(return_value=[VLAN])
    api.get_bridge_interfaces = AsyncMock(return_value=[])  # a router without a bridge
    api.get_dhcp_servers = AsyncMock(return_value=servers)
    api.get_ip_pools = AsyncMock(return_value=[POOL])
    api.get_dhcp_networks = AsyncMock(return_value=[NETWORK])
    for name in WRITES:
        setattr(api, name, AsyncMock(return_value={".id": "*new"}))
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


def _nothing_written(api: MagicMock) -> None:
    for name in WRITES:
        getattr(api, name).assert_not_awaited()


async def test_removing_a_scope_with_two_servers_on_its_interface_is_refused() -> None:
    adapter, api = _adapter(TWO)

    result = await adapter.delete_dhcp_scope("vlan3992")

    assert not result.success
    assert result.error_code == "AMBIGUOUS_DHCP_SERVER"
    assert "2 DHCP servers are on fsdn-e2e-chr" in (result.error or "")
    _nothing_written(api)


async def test_turning_dhcp_off_with_two_servers_on_the_interface_is_refused() -> None:
    adapter, api = _adapter(TWO)

    result = await adapter.suppress_dhcp(3992)

    assert not result.success
    assert result.error_code == "AMBIGUOUS_DHCP_SERVER"
    _nothing_written(api)


async def test_a_scope_is_not_taken_for_made_when_two_servers_are_there() -> None:
    adapter, api = _adapter(TWO)

    result = await adapter.create_dhcp_scope(
        "vlan3992",
        "10.239.92.100",
        "10.239.92.150",
        gateway="10.239.92.1",
        subnet="10.239.92.0/24",
    )

    assert not result.success
    assert result.error_code == "AMBIGUOUS_DHCP_SERVER"
    _nothing_written(api)


async def test_a_server_on_another_interface_does_not_count() -> None:
    adapter, api = _adapter([_server("*S9", "ether1"), _server("*S1", "fsdn-e2e-chr")])

    result = await adapter.suppress_dhcp(3992)

    assert result.success, result.error
    api.update_dhcp_server.assert_awaited_once_with("*S1", {"disabled": "true"}, force=False)
