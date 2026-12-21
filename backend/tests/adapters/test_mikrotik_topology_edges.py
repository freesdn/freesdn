# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The MikroTik topology route on a router that has neighbours.

``build_topology`` made edges without an ``id``, and the route's response
model requires one, so the topology route answered 500 on any router with a
neighbour: only a router with none got a graph. The schema also dropped what
the router reports about each neighbour (platform, board, version, address),
the interface an edge was seen on, the partial-read warnings, and the firmware
status's ``last-checked``.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

from app.adapters.mikrotik.client import MikroTikClient
from app.api.v1.endpoints import adapter_mikrotik_system as routes
from app.schemas.gateway_mikrotik import MikroTikFirmwareStatus

SWITCH = "AA:BB:CC:DD:EE:01"
AP = "AA:BB:CC:DD:EE:02"


def _answer(rows: Any) -> MagicMock:
    resp = MagicMock(status_code=200, text="ok")
    resp.json.return_value = rows
    return resp


async def _topology(neighbors: list[dict[str, Any]], lldp: list[dict[str, Any]]) -> dict[str, Any]:
    client = MikroTikClient(
        host="192.0.2.1",
        username="u",
        password="p",
        port=80,
        use_ssl=False,
        verify_ssl=False,
        timeout=5,
    )
    http = AsyncMock()
    http.is_closed = False
    http.request = AsyncMock(
        side_effect=[
            _answer([{"name": "router01"}]),
            _answer([{"name": "ether1"}, {"name": "ether2"}]),
            _answer(neighbors),
            _answer(lldp),
        ]
    )
    client._client = http
    return await client.build_topology()


# RouterOS 7 /ip/neighbor rows, as the CHR reports them.
NEIGHBORS = [
    {
        "interface": "ether1",
        "address": "192.0.2.14",
        "mac-address": SWITCH,
        "identity": "switch01",
        "platform": "MikroTik",
        "board": "CRS326",
        "version": "7.21.3 (stable)",
        "discovered-by": "lldp",
    },
    {
        "interface": "ether1",
        "mac-address": SWITCH,
        "identity": "switch01",
        "discovered-by": "mndp",
    },
    {
        "interface": "ether2",
        "mac-address": AP,
        "identity": "ap01",
        "discovered-by": "lldp",
    },
]


async def _route(envelope: dict[str, Any], monkeypatch) -> dict[str, Any]:
    class _Service:
        def __init__(self, session: Any) -> None:
            pass

        async def get_topology(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            return envelope

    monkeypatch.setattr(routes, "GatewayMikrotikSystemService", _Service)
    user = SimpleNamespace(organization_id=uuid4(), is_superuser=False)
    response = await routes.get_topology(uuid4(), user, None)
    return response.model_dump(by_alias=True)


async def test_a_router_with_neighbours_gets_its_graph(monkeypatch) -> None:
    body = await _route(await _topology(NEIGHBORS, []), monkeypatch)
    assert [n["label"] for n in body["nodes"]] == ["router01", "switch01", "ap01"]
    assert len(body["edges"]) == 3
    assert len({e["id"] for e in body["edges"]}) == 3
    first = body["edges"][0]
    assert first["source"] == "local:router01"
    assert first["target"] == f"neighbor:{SWITCH}"
    assert first["interface"] == "ether1"
    assert first["protocol"] == "lldp"
    switch = body["nodes"][1]
    assert switch["platform"] == "MikroTik"
    assert switch["board"] == "CRS326"
    assert switch["version"] == "7.21.3 (stable)"
    assert switch["address"] == "192.0.2.14"


async def test_the_same_exchange_from_both_feeds_is_one_edge() -> None:
    lldp = [{"interface": "ether2", "chassis-id": AP, "system-name": "ap01"}]
    topo = await _topology(NEIGHBORS, lldp)
    to_ap = [e for e in topo["edges"] if e["target"] == f"neighbor:{AP}"]
    assert len(to_ap) == 1
    assert to_ap[0]["protocol"] == "lldp"


async def test_a_neighbour_known_only_by_its_address_is_not_given_it_twice() -> None:
    topo = await _topology([{"interface": "ether1", "address": "192.0.2.20"}], [])
    assert topo["nodes"][1]["id"] == "neighbor:192.0.2.20"
    assert topo["nodes"][1]["address"] is None


async def test_the_route_passes_the_failed_reads_on(monkeypatch) -> None:
    envelope = {
        "nodes": [{"id": "local:router", "label": "router", "type": "router"}],
        "edges": [],
        "warnings": ["neighbors: timed out"],
    }
    body = await _route(envelope, monkeypatch)
    assert body["warnings"] == ["neighbors: timed out"]


def test_the_firmware_status_keeps_when_it_last_checked() -> None:
    row = {
        "channel": "stable",
        "installed-version": "7.21.3",
        "latest-version": "7.21.3",
        "status": "System is already up to date",
        "last-checked": "2026-12-07 15:02:11",
    }
    body = MikroTikFirmwareStatus.model_validate(row).model_dump(by_alias=True)
    assert body["last-checked"] == "2026-12-07 15:02:11"
