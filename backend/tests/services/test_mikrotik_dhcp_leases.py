# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E638: the leases of a MikroTik router name the interface they are on.

RouterOS gives a lease its DHCP server only, and the server its interface, so the lease
list had none.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.services.adapter_mikrotik_dhcp import GatewayMikrotikDHCPService

LEASES = [
    {".id": "*1", "address": "192.0.2.50", "server": "dhcp-guest", "dynamic": "true"},
    {".id": "*2", "address": "192.0.2.51", "server": "all"},
    {".id": "*3", "address": "192.0.2.52"},
    {".id": "*4", "address": "192.0.2.53", "server": "removed"},
]
SERVERS = [
    {".id": "*1", "name": "dhcp-lan", "interface": "bridge"},
    {".id": "*2", "name": "dhcp-guest", "interface": "vlan20"},
]


async def _leases(
    monkeypatch: pytest.MonkeyPatch, leases: list[dict[str, Any]], servers: Any
) -> tuple[list[dict[str, Any]], AsyncMock]:
    read = (
        AsyncMock(side_effect=servers)
        if isinstance(servers, Exception)
        else AsyncMock(return_value=servers)
    )
    client = SimpleNamespace(
        host="192.0.2.1", get_dhcp_leases=AsyncMock(return_value=leases), get_dhcp_servers=read
    )
    service = GatewayMikrotikDHCPService.__new__(GatewayMikrotikDHCPService)
    monkeypatch.setattr(service, "_resolve_controller_or_gateway", AsyncMock(), raising=False)
    monkeypatch.setattr(service, "_get_client", AsyncMock(return_value=client), raising=False)
    answer = await service.list_leases(uuid4(), uuid4())
    return answer["items"], read


async def test_a_lease_has_the_interface_of_its_server(monkeypatch: pytest.MonkeyPatch) -> None:
    """None for a lease of every server, of none, and of one that is gone. The servers are
    read once, and RouterOS's own fields stay as they are."""
    items, read = await _leases(monkeypatch, LEASES, SERVERS)
    assert items == [
        {**lease, "interface": interface}
        for lease, interface in zip(LEASES, ["vlan20", None, None, None], strict=True)
    ]
    read.assert_awaited_once()


async def test_the_leases_are_listed_when_the_servers_are_not(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    items, _ = await _leases(monkeypatch, LEASES, RuntimeError("busy"))
    assert items == [{**lease, "interface": None} for lease in LEASES]


async def test_no_servers_are_read_for_leases_that_name_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    items, read = await _leases(monkeypatch, [], SERVERS)
    assert items == []
    read.assert_not_awaited()
