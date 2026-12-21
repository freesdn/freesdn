# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A MikroTik with no bridge takes a VLAN on a LAN port, not on its uplink.

``_resolve_parent_interface`` took the first running ethernet port when the router
had no bridge. On the lab CHR (2026-12-09) that was ether1, the port with the default
route and FreeSDN's management address, so a distribution put the VLAN, its gateway
address and its DHCP server on the uplink and not on ether2, the LAN. The uplink is
now the active default route's interface, a DHCP client's or a WAN list member's, and
a router with one port (a router on a stick) keeps it.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.adapters.exceptions import AdapterError
from app.adapters.mikrotik.adapter import MikroTikAdapter

LAB_CHR_PORTS = [
    {"name": "ether1", "type": "ether", "running": "true"},
    {"name": "ether2", "type": "ether", "running": "true"},
    {"name": "lo", "type": "loopback", "running": "true"},
]
LAB_CHR_ROUTES = [
    {
        "dst-address": "0.0.0.0/0",
        "gateway": "10.250.0.1",
        "immediate-gw": "10.250.0.1%ether1",
        "active": "true",
    },
    {
        "dst-address": "10.250.0.0/24",
        "gateway": "ether1",
        "immediate-gw": "ether1",
        "active": "true",
    },
    {
        "dst-address": "10.251.4.0/24",
        "gateway": "ether2",
        "immediate-gw": "ether2",
        "active": "true",
    },
]
ADDRESSES = [
    {"address": "10.250.0.14/24", "interface": "ether1"},
    {"address": "10.251.4.1/24", "interface": "ether2"},
]


def _adapter(
    ports: list[dict[str, Any]],
    *,
    routes: Any = (),
    clients: Any = (),
    members: Any = (),
) -> MikroTikAdapter:
    a = MikroTikAdapter(
        host="192.0.2.14", username="u", password="p", port=80, use_ssl=False, verify_ssl=False
    )
    api = MagicMock()
    api.get_interfaces = AsyncMock(return_value=ports)

    def _answer(value: Any) -> AsyncMock:
        if isinstance(value, Exception):
            return AsyncMock(side_effect=value)
        return AsyncMock(return_value=list(value))

    api.get_routes = _answer(routes)
    api.get_ip_addresses = AsyncMock(return_value=ADDRESSES)
    paths = {"/ip/dhcp-client": clients, "/interface/list/member": members}

    async def _get(path: str, *_a: Any, **_k: Any) -> Any:
        value = paths[path]
        if isinstance(value, Exception):
            raise value
        return list(value)

    api.get = AsyncMock(side_effect=_get)
    a._api = api  # type: ignore[assignment]
    return a


async def test_the_lab_chr_takes_the_vlan_on_its_lan_port() -> None:
    assert await _adapter(LAB_CHR_PORTS, routes=LAB_CHR_ROUTES)._resolve_parent_interface() == (
        "ether2"
    )


@pytest.mark.parametrize(
    "route",
    [
        {"dst-address": "0.0.0.0/0", "gateway": "10.250.0.1", "active": "true"},
        {"dst-address": "0.0.0.0/0", "gateway": "10.250.0.1%ether1", "active": True},
    ],
    ids=["gateway-ip-only", "routeros-7.0-bool"],
)
async def test_the_default_routes_port_is_found_from_its_gateway(route: dict[str, Any]) -> None:
    assert await _adapter(LAB_CHR_PORTS, routes=[route])._resolve_parent_interface() == "ether2"


async def test_a_dhcp_client_or_wan_list_port_is_the_uplink() -> None:
    by_client = _adapter(LAB_CHR_PORTS, clients=[{"interface": "ether1", "disabled": "false"}])
    by_list = _adapter(LAB_CHR_PORTS, members=[{"list": "WAN", "interface": "ether1"}])
    assert await by_client._resolve_parent_interface() == "ether2"
    assert await by_list._resolve_parent_interface() == "ether2"


async def test_an_inactive_default_route_or_a_disabled_client_names_no_uplink() -> None:
    idle = [{**LAB_CHR_ROUTES[0], "active": "false"}]
    a = _adapter(LAB_CHR_PORTS, routes=idle, clients=[{"interface": "ether1", "disabled": "true"}])
    assert await a._resolve_parent_interface() == "ether1"


async def test_a_bridge_still_wins() -> None:
    ports = [*LAB_CHR_PORTS, {"name": "bridge", "type": "bridge", "running": "true"}]
    assert await _adapter(ports, routes=LAB_CHR_ROUTES)._resolve_parent_interface() == "bridge"


async def test_a_router_on_a_stick_keeps_its_one_port() -> None:
    a = _adapter([LAB_CHR_PORTS[0]], routes=LAB_CHR_ROUTES)
    assert await a._resolve_parent_interface() == "ether1"
    a._api.get_routes.assert_not_awaited()  # type: ignore[attr-defined]


async def test_when_every_running_port_leads_out_the_first_is_kept() -> None:
    a = _adapter(
        LAB_CHR_PORTS, members=[{"list": "WAN", "interface": n} for n in ("ether1", "ether2")]
    )
    assert await a._resolve_parent_interface() == "ether1"


async def test_reads_that_fail_fall_back_to_the_first_running_port() -> None:
    broken = RuntimeError("no such command")
    a = _adapter(LAB_CHR_PORTS, routes=broken, clients=broken, members=broken)
    assert await a._resolve_parent_interface() == "ether1"


async def test_no_running_port_is_still_refused() -> None:
    down = [{**p, "running": "false"} for p in LAB_CHR_PORTS]
    with pytest.raises(AdapterError):
        await _adapter(down)._resolve_parent_interface()
