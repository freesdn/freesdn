# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The staged-change route's OPNsense reads list rows, paged and masked.

The client passes OPNsense's search answer on as ``{"rows": [...], "total": N,
"rowCount": N, "current": 1}``, and the reads behind
``/api/v1/gateway-opnsense-<area>/{id}/rules`` (and every other staged-route
read) took only a list: on the lab 26.7 (2026-12-07) the rule read's ``items``
was that raw dict, so ``limit``/``offset`` did nothing, a caller looking for a
row found none, and most reads' rows never went through ``redact_secrets``.
"""

from __future__ import annotations

import importlib
from typing import Any
from uuid import uuid4

import pytest

from app.services import adapter_opnsense_firewall as fw
from app.services.adapter_opnsense_firewall import GatewayOpnsenseFirewallService, search_rows

SEARCH = {
    "total": 3,
    "rowCount": 3,
    "current": 1,
    "rows": [
        {"uuid": "a", "description": "one"},
        {"uuid": "b", "description": "two", "password": "s3cret"},
        {"uuid": "c", "description": "three"},
    ],
}


def test_a_search_answer_becomes_its_rows_with_secrets_masked() -> None:
    rows = search_rows(SEARCH)
    assert [r["uuid"] for r in rows] == ["a", "b", "c"]
    assert rows[1]["password"] != "s3cret"


def test_a_list_stays_a_list_and_another_shape_is_masked_whole() -> None:
    assert search_rows([{"uuid": "a"}]) == [{"uuid": "a"}]
    masked = search_rows({"lan": {"descr": "LAN", "password": "s3cret"}})
    assert masked["lan"]["descr"] == "LAN"
    assert masked["lan"]["password"] != "s3cret"


class _Client:
    async def get_firewall_rules(self) -> dict[str, Any]:
        return SEARCH

    async def get_aliases(self) -> dict[str, Any]:
        return SEARCH

    async def close(self) -> None:
        pass


def _service() -> GatewayOpnsenseFirewallService:
    svc = GatewayOpnsenseFirewallService.__new__(GatewayOpnsenseFirewallService)

    async def resolve(*_a: Any, **_k: Any) -> object:
        return object()

    async def client(_ctrl: Any) -> _Client:
        return _Client()

    svc._resolve_controller_or_gateway = resolve  # type: ignore[method-assign]
    svc._get_client = client  # type: ignore[method-assign]
    return svc


async def test_the_rule_read_pages_the_rows() -> None:
    cid = uuid4()
    fw._cache_invalidate(cid)
    page = await _service().list_rules(cid, uuid4(), limit=2, offset=1)
    assert [r["uuid"] for r in page["items"]] == ["b", "c"]
    assert page["total"] == 3
    assert page["items"][0]["password"] != "s3cret"


async def test_the_alias_read_pages_the_rows() -> None:
    cid = uuid4()
    fw._cache_invalidate(cid)
    page = await _service().list_aliases(cid, uuid4(), limit=1, offset=0)
    assert [r["uuid"] for r in page["items"]] == ["a"]
    assert page["total"] == 3


class _AnySearch:
    """Answers every client read with OPNsense's search answer."""

    def __getattr__(self, name: str) -> Any:
        if not name.startswith("get_"):
            raise AttributeError(name)

        async def read(*_a: Any, **_k: Any) -> dict[str, Any]:
            return SEARCH

        return read

    async def close(self) -> None:
        pass


# Every staged-route read whose OPNsense endpoint is a search (``search*``).
READS = [
    ("cron", "GatewayOpnsenseCronService", "list_jobs", "items"),
    ("dhcp", "GatewayOpnsenseDhcpService", "list_leases", "items"),
    ("dhcp", "GatewayOpnsenseDhcpService", "list_static_mappings", "items"),
    ("dns", "GatewayOpnsenseDnsService", "list_host_overrides", "items"),
    ("dns", "GatewayOpnsenseDnsService", "list_domain_overrides", "items"),
    ("ids", "GatewayOpnsenseIdsService", "list_rules", "items"),
    ("shaper", "GatewayOpnsenseShaperService", "list_pipes", "items"),
    ("shaper", "GatewayOpnsenseShaperService", "list_queues", "items"),
    ("shaper", "GatewayOpnsenseShaperService", "list_rules", "items"),
    ("services", "GatewayOpnsenseServicesService", "list_services", "items"),
    ("vpn", "GatewayOpnsenseVpnService", "list_wireguard_servers", "items"),
    ("vpn", "GatewayOpnsenseVpnService", "list_wireguard_peers", "items"),
    ("vpn", "GatewayOpnsenseVpnService", "list_openvpn_instances", "items"),
    ("vpn", "GatewayOpnsenseVpnService", "get_openvpn_status", "sessions"),
    ("vpn", "GatewayOpnsenseVpnService", "list_ipsec_tunnels", "items"),
    ("vpn", "GatewayOpnsenseVpnService", "get_ipsec_status", "sad"),
    ("interfaces", "GatewayOpnsenseInterfacesService", "list_interfaces", "items"),
    ("interfaces", "GatewayOpnsenseInterfacesService", "list_vlans", "items"),
    ("nat", "GatewayOpnsenseNatService", "list_source_rules", "items"),
    ("nat", "GatewayOpnsenseNatService", "list_port_forwards", "items"),
    ("routing", "GatewayOpnsenseRoutingService", "list_static_routes", "items"),
]


@pytest.mark.parametrize(("area", "cls", "method", "key"), READS)
async def test_every_staged_read_lists_the_rows_masked(
    area: str, cls: str, method: str, key: str
) -> None:
    service_class = getattr(importlib.import_module(f"app.services.adapter_opnsense_{area}"), cls)
    svc = service_class.__new__(service_class)

    async def resolve(*_a: Any, **_k: Any) -> object:
        return object()

    async def client(_ctrl: Any) -> _AnySearch:
        return _AnySearch()

    svc._resolve_controller_or_gateway = resolve
    svc._get_client = client
    answer = await getattr(svc, method)(uuid4(), uuid4())
    rows = answer[key]
    assert [r["uuid"] for r in rows] == ["a", "b", "c"]
    assert rows[1]["password"] != "s3cret"
