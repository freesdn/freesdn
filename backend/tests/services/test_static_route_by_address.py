# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1052: a static route with the address of a gateway, as the page's example has it.

OPNsense and pfREST take the name of one of their gateways there. The route was refused with
"Specify a valid gateway from the list", and no page shows that list. The real clients over
synthetic transports; no device."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest

from app.adapters.exceptions import AdapterRefusedError
from app.adapters.opnsense import client as opnsense_client
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.pfsense import client as pfsense_client
from app.modules.firewall.gateway_bodies import vendor_body
from app.services.adapter_opnsense_routing import GatewayOpnsenseRoutingService
from tests.adapters.test_pfsense_gateway_rows import ROUTES, _refs, _route
from tests.adapters.test_pfsense_v2_contract import FakePfSense, make_adapter

ITEM = "0b5cc7a0-6e15-4c5a-9a59-7f2a1c3d4e5f"
INVENTORY = "/api/routing/settings/search_gateway"
STATUS = "/api/routes/gateway/status"
NETWORK = "198.51.100.0/24"


@pytest.fixture(autouse=True)
def _writable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(opnsense_client, "_is_adapter_read_only", lambda: False)
    monkeypatch.setattr(pfsense_client, "_is_adapter_read_only", lambda: False)


def _gateway(name: str, address: str | None, **more: Any) -> dict[str, Any]:
    row = {"uuid": name, "name": name, "gateway": address, "ipprotocol": "inet", "disabled": False}
    return {**row, **more}


GATEWAYS = [
    _gateway("WAN_GW", "192.0.2.1"),
    _gateway("WAN_DHCP", None),
    _gateway("WAN_GW6", "2001:db8::1", ipprotocol="inet6"),
    _gateway("OLD_GW", "192.0.2.9", disabled=True),
    _gateway("ONE_GW", "192.0.2.5"),
    _gateway("TWO_GW", "192.0.2.5"),
]


class _Box:
    """An OPNsense with these gateways, which takes only their names for a route."""

    def __init__(self) -> None:
        self.reads: dict[str, Any] = {
            INVENTORY: {"rows": GATEWAYS, "total": len(GATEWAYS)},
            STATUS: {
                "status": "ok",
                "items": [
                    {"name": "WAN_GW", "address": "192.0.2.1"},
                    {"name": "WAN_DHCP", "address": "203.0.113.7"},
                    {"name": "OLD_GW", "address": "~"},
                ],
            },
        }
        self.asked: list[str] = []
        self.routes: list[dict[str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.asked.append(path)
        if path in self.reads:
            return httpx.Response(200, json=self.reads[path])
        if "/getroute/" in path:
            return httpx.Response(200, json={"route": {"network": NETWORK}})
        if path.endswith("/reconfigure"):
            return httpx.Response(200, json={"status": "ok"})
        if path.endswith("/addroute") or "/setroute/" in path:
            route = json.loads(request.content)["route"]
            if route.get("gateway", "WAN_GW") not in {row["name"] for row in GATEWAYS}:
                why = {"route.gateway": "Specify a valid gateway from the list"}
                return httpx.Response(200, json={"result": "failed", "validations": why})
            self.routes.append(route)
            return httpx.Response(200, json={"result": "saved", "uuid": ITEM})
        return httpx.Response(404, json={"message": "Endpoint not found"})

    async def write(self, door: str, operation: str, route: dict[str, Any]) -> str | None:
        """Why this route is refused from there; None when it is taken."""
        adapter = OPNsenseAdapter(
            host="192.0.2.99", username="k", password="s", direct_write_force=True
        )
        adapter._api._client = httpx.AsyncClient(
            base_url=adapter._api.base_url, transport=httpx.MockTransport(self)
        )
        if door == "the-page":
            body = vendor_body("opnsense", "static_route", route, partial=operation == "update")
            if operation == "create":
                result = await adapter.create_static_route(body)
            else:
                result = await adapter.update_static_route(ITEM, body)
            assert result.success or result.error_code == "CONFLICT"
            return None if result.success else str(result.error)
        service = GatewayOpnsenseRoutingService(MagicMock())
        found = AsyncMock(return_value=MagicMock())
        service._resolve_controller_or_gateway = found  # type: ignore[method-assign]
        service._get_client = AsyncMock(return_value=adapter._api)  # type: ignore[method-assign]
        change = SimpleNamespace(
            feature="opnsense.routing.static_route",
            operation=operation,
            payload=route,
            target_id=None if operation == "create" else ITEM,
            controller_id=uuid4(),
            organization_id=uuid4(),
        )
        try:
            await service.build_applier(change)(change)
        except AdapterRefusedError as refused:
            assert refused.status_code == 409
            return str(refused)
        return None


@pytest.fixture
def box() -> _Box:
    return _Box()


_EVERY_WAY = [
    (door, operation) for door in ("the-page", "staged") for operation in ("create", "update")
]


@pytest.mark.parametrize(("door", "operation"), _EVERY_WAY)
@pytest.mark.parametrize(
    ("network", "address", "name"),
    [
        (NETWORK, "192.0.2.1", "WAN_GW"),
        (NETWORK, "203.0.113.7", "WAN_DHCP"),
        ("2001:db8:1::/48", "2001:DB8:0::1", "WAN_GW6"),
    ],
)
async def test_the_address_of_a_gateway_becomes_its_name(
    box: _Box, door: str, operation: str, network: str, address: str, name: str
) -> None:
    assert await box.write(door, operation, {"network": network, "gateway": address}) is None
    (route,) = box.routes
    assert (route["network"], route["gateway"]) == (network, name)


@pytest.mark.parametrize(("door", "operation"), _EVERY_WAY)
@pytest.mark.parametrize(
    ("address", "says", "not_said"),
    [
        ("192.0.2.77", "No enabled gateway of this firewall has the address 192.0.2.77", "GW6"),
        ("192.0.2.9", "No enabled gateway of this firewall has the address 192.0.2.9", "OLD_GW"),
        ("192.0.2.5", "More than one gateway of this firewall has the address", "WAN_GW"),
    ],
)
async def test_an_address_of_no_one_gateway_is_refused_with_their_names(
    box: _Box, door: str, operation: str, address: str, says: str, not_said: str
) -> None:
    why = await box.write(door, operation, {"network": NETWORK, "gateway": address})

    assert why is not None and says in why and "ONE_GW (192.0.2.5)" in why
    assert not_said not in why and "Nothing was changed" in why
    assert box.routes == [] and not any("route/" in path for path in box.asked)


@pytest.mark.parametrize(("door", "operation"), _EVERY_WAY)
async def test_a_route_by_name_goes_out_as_it_is(box: _Box, door: str, operation: str) -> None:
    assert await box.write(door, operation, {"network": NETWORK, "gateway": "WAN_DHCP"}) is None
    assert box.routes[0]["gateway"] == "WAN_DHCP" and INVENTORY not in box.asked


@pytest.mark.parametrize("door", ["the-page", "staged"])
async def test_opnsense_judges_where_it_does_not_list_its_gateways(box: _Box, door: str) -> None:
    """A key without the right for it, or a version without that list."""
    del box.reads[INVENTORY]
    why = await box.write(door, "create", {"network": NETWORK, "gateway": "192.0.2.1"})
    assert why is not None and "OPNsense refused" in why and "from the list" in why


# ── pfSense ──────────────────────────────────────────────────────────────────


def _pfsense() -> FakePfSense:
    rows = [
        _gateway("WANGW", "192.0.2.1", monitor=None),
        _gateway("CABLE", "dynamic", monitor=None),
        # It pings something else, whose address is not the gateway's.
        _gateway("LTE", "dynamic", monitor="203.0.113.99"),
    ]
    states = [
        {"name": "CABLE", "monitorip": "203.0.113.7", "status": "online"},
        {"name": "LTE", "monitorip": "203.0.113.99", "status": "online"},
    ]
    return FakePfSense(
        reads={"/routing/gateways": rows, "/status/gateways": states},
        indexed={ROUTES: [_route("203.0.113.128/25", "WANGW")]},
    )


@pytest.mark.parametrize("operation", ["create", "update"])
@pytest.mark.parametrize(("address", "name"), [("192.0.2.1", "WANGW"), ("203.0.113.7", "CABLE")])
async def test_pfsense_gets_the_name_too(operation: str, address: str, name: str) -> None:
    box = _pfsense()
    adapter = make_adapter(box)
    route = {"network": NETWORK, "gateway": address, "description": "", "enabled": True}
    body = vendor_body("pfsense", "static_route", route)

    if operation == "create":
        result = await adapter.create_static_route(body)
    else:
        result = await adapter.update_static_route(_refs(box, ROUTES, "routes")[0], body)

    assert result.success, result.error
    row = box.indexed[ROUTES][-1]
    assert (row["network"], row["gateway"]) == (NETWORK, name)


@pytest.mark.parametrize("operation", ["create", "update"])
@pytest.mark.parametrize("address", ["192.0.2.77", "203.0.113.99"])
async def test_pfsense_refuses_an_address_no_gateway_has(operation: str, address: str) -> None:
    box = _pfsense()
    adapter = make_adapter(box)
    body = vendor_body("pfsense", "static_route", {"network": NETWORK, "gateway": address})

    if operation == "create":
        result = await adapter.create_static_route(body)
    else:
        result = await adapter.update_static_route(_refs(box, ROUTES, "routes")[0], body)

    assert not result.success and result.error_code == "CONFLICT"
    assert "WANGW (192.0.2.1)" in str(result.error) and "LTE" in str(result.error)
    assert box.writes() == []
