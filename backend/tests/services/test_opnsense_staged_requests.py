# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a staged OPNsense change sends, and what it leaves behind on the shared client.

E218: a staged OpenVPN instance, and a tunnel's push, went out without ``vpnid``, which
OPNsense requires. E219: a static route staged as disabled went live on 26.7, which
renamed ``disabled`` to ``enabled``. E220: every service call closed the pooled client
under the other requests using it. A real client over a synthetic transport; no device.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest

import app.services as services_pkg
from app.adapters.opnsense import client as client_module
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import OPNsenseClient
from app.services.adapter_opnsense_interfaces import GatewayOpnsenseInterfacesService
from app.services.adapter_opnsense_routing import GatewayOpnsenseRoutingService
from app.services.adapter_opnsense_vpn import GatewayOpnsenseVpnService

ITEM = "0b5cc7a0-6e15-4c5a-9a59-7f2a1c3d4e5f"


@pytest.fixture(autouse=True)
def _writable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: False)


def _wire(client: OPNsenseClient) -> list[tuple[str, str, Any]]:
    """``client`` over a transport that holds every item and saves every change."""
    sent: list[tuple[str, str, Any]] = []

    def peer(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        sent.append((request.method, request.url.path, body))
        if "/getroute/" in request.url.path:
            return httpx.Response(200, json={"route": {"network": "10.9.0.0/16"}})
        if request.url.path.endswith("/reconfigure"):
            return httpx.Response(200, json={"status": "ok"})
        return httpx.Response(200, json={"result": "saved", "uuid": ITEM})

    client._client = httpx.AsyncClient(
        base_url="https://192.0.2.1", transport=httpx.MockTransport(peer)
    )
    return sent


def _service(cls: Any) -> tuple[Any, OPNsenseClient, list[tuple[str, str, Any]]]:
    client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
    sent = _wire(client)
    svc = cls(MagicMock())
    svc._resolve_controller_or_gateway = AsyncMock(return_value=MagicMock())
    svc._get_client = AsyncMock(return_value=client)
    svc._held_by_a_tunnel = AsyncMock(return_value=None)
    return svc, client, sent


def _change(feature: str, operation: str, payload: dict[str, Any]) -> Any:
    return SimpleNamespace(
        feature=feature,
        operation=operation,
        payload=payload,
        target_id=None if operation == "create" else ITEM,
        controller_id=uuid4(),
        organization_id=uuid4(),
    )


# ── E218 ────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(("given", "expected"), [({}, ""), ({"vpnid": "7"}, "7")])
async def test_a_staged_openvpn_instance_asks_for_a_free_id(
    given: dict[str, str], expected: str
) -> None:
    svc, _client, sent = _service(GatewayOpnsenseVpnService)
    change = _change("opnsense.vpn.openvpn.instance", "create", {"role": "server", **given})
    await svc.build_applier(change)(change)
    ((_, path, body),) = [s for s in sent if s[0] == "POST"]
    assert path == "/api/openvpn/instances/add"
    assert body == {"instance": {"role": "server", "vpnid": expected}}


async def test_a_pushed_openvpn_tunnel_asks_for_a_free_id() -> None:
    adapter = OPNsenseAdapter(host="192.0.2.1", username="k", password="s", direct_write_force=True)
    sent = _wire(adapter._api)
    config = {"vpn_type": "openvpn", "instance": {"description": "HQ"}}
    result = await adapter.push_vpn_config("aa:bb", config)
    assert result.success, result.error
    (body,) = [b for _, path, b in sent if path == "/api/openvpn/instances/add"]
    assert body["instance"]["vpnid"] == ""


# ── E219 ────────────────────────────────────────────────────────────────────

ROUTE = {"network": "10.9.0.0/16", "gateway": "WAN_GW"}


@pytest.mark.parametrize("operation", ["create", "update"])
@pytest.mark.parametrize(
    ("switch", "enabled", "disabled"),
    [
        ({"disabled": "1"}, "0", "1"),
        ({"disabled": "0"}, "1", "0"),
        ({"disabled": True}, "0", "1"),
        ({"enabled": "0"}, "0", "1"),
        ({"enabled": True}, "1", "0"),
    ],
)
async def test_a_staged_route_names_its_switch_for_every_version(
    operation: str, switch: dict[str, Any], enabled: str, disabled: str
) -> None:
    svc, _client, sent = _service(GatewayOpnsenseRoutingService)
    change = _change("opnsense.routing.static_route", operation, {**ROUTE, **switch})
    await svc.build_applier(change)(change)
    ((_, _path, body),) = [s for s in sent if s[0] == "POST"]
    assert body == {"route": {**ROUTE, "enabled": enabled, "disabled": disabled}}


async def test_an_edit_that_leaves_the_switch_alone_does_not_name_it() -> None:
    """E219: OPNsense keeps the fields an update does not send."""
    svc, _client, sent = _service(GatewayOpnsenseRoutingService)
    change = _change("opnsense.routing.static_route", "update", {"descr": "x"})
    await svc.build_applier(change)(change)
    assert sent[-1][2] == {"route": {"descr": "x"}}


# ── E220 ────────────────────────────────────────────────────────────────────


async def test_a_read_and_an_apply_leave_the_shared_client_open() -> None:
    svc, client, _sent = _service(GatewayOpnsenseInterfacesService)
    held = client._client
    await svc.list_interfaces(uuid4(), uuid4())
    assert client._client is held and held is not None and not held.is_closed

    routes, client, _sent = _service(GatewayOpnsenseRoutingService)
    held = client._client
    change = _change("opnsense.routing.static_route", "create", {**ROUTE})
    await routes.build_applier(change)(change)
    assert client._client is held and held is not None and not held.is_closed


def test_no_gateway_service_closes_the_client_it_shares() -> None:
    """``_get_client`` hands out the pool's client; the pool closes it."""
    closing: list[str] = []
    for path in sorted(Path(services_pkg.__path__[0]).glob("adapter_*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and ast.unparse(node) == "client.close()":
                closing.append(f"{path.name}:{node.lineno}")
    assert closing == []
