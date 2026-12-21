# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A gateway live read the adapter does not have answers 501, not an empty table.

Found on the 27.01 lab pfSense: about sixty gateway reads (routing table,
IPsec, WireGuard, IDS, shaper, Kea, dynamic DNS...) have no pfSense method,
so BaseAdapter's stub answered NOT_SUPPORTED and the gateway service turned
that into ``[]`` with a 200: the page said "none" where FreeSDN cannot read
anything. A composite read refuses only when every part is missing (a vendor
with WireGuard peers but no servers or handshakes still answers with its peers).
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.adapters.base import AdapterResult, unsupported_reads
from app.adapters.exceptions import CapabilityNotSupportedError
from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.pfsense.adapter import PfSenseAdapter
from app.modules.firewall.gateway_service import GatewayAggregateReadError, GatewayService


class _Opened:
    def __init__(self, vendor: str, adapter: Any) -> None:
        self.pair = (SimpleNamespace(id=uuid4(), vendor=vendor), adapter)

    async def __aenter__(self) -> Any:
        return self.pair

    async def __aexit__(self, *_exc: object) -> bool:
        return False


def _service(vendor: str, adapter: Any) -> GatewayService:
    svc = GatewayService.__new__(GatewayService)
    svc._adapter_for = AsyncMock(return_value=_Opened(vendor, adapter))  # type: ignore[method-assign]
    svc._get_gw = AsyncMock()  # type: ignore[method-assign]
    return svc


def _with(adapter: Any, **reads: AdapterResult) -> Any:
    for name, result in reads.items():
        setattr(adapter, name, AsyncMock(return_value=result))
    return adapter


def _pfsense(**reads: AdapterResult) -> PfSenseAdapter:
    return _with(PfSenseAdapter(host="192.0.2.1", username="u", password="p"), **reads)


def _mikrotik(**reads: AdapterResult) -> MikroTikAdapter:
    return _with(MikroTikAdapter(host="192.0.2.2", username="u", password="p"), **reads)


@pytest.mark.parametrize(
    "read",
    [
        "get_live_routing_table",
        "get_live_ids_alerts",
        "get_live_shaper_pipes",
        "get_live_kea_dhcpv4_leases",
        "get_live_dyndns_accounts",
        "get_live_ndp_table",
        "get_live_vip_status",
    ],
)
async def test_a_read_pfsense_lacks_answers_501(read: str) -> None:
    svc = _service("pfsense", _pfsense())
    with pytest.raises(CapabilityNotSupportedError):
        await getattr(svc, read)(uuid4(), uuid4())


async def test_a_cached_read_does_not_cache_the_refusal() -> None:
    svc = _service("pfsense", _pfsense())
    gw, org = uuid4(), uuid4()
    for _ in range(2):
        with pytest.raises(CapabilityNotSupportedError):
            await svc.get_live_installed_plugins(gw, org)


async def test_a_read_pfsense_has_still_answers() -> None:
    rows = [{"ip_address": "10.250.0.1", "mac_address": "bc:24:11:82:08:e4", "interface": "WAN"}]
    svc = _service("pfsense", _pfsense(get_arp_table=AdapterResult.ok(rows)))
    body = await svc.get_live_arp_table(uuid4(), uuid4())
    assert body["count"] == 1 and body["arp_entries"][0]["ip_address"] == "10.250.0.1"


async def test_an_empty_answer_from_a_real_read_stays_empty() -> None:
    svc = _service("pfsense", _pfsense(get_static_routes=AdapterResult.ok([])))
    body = await svc.get_live_static_routes(uuid4(), uuid4())
    assert body["routes"] == [] and body["count"] == 0


async def test_a_composite_answers_with_the_part_the_vendor_has() -> None:
    peers = AdapterResult.ok({"peers": [{"name": "laptop"}], "count": 1})
    missing = AdapterResult.fail("not here", error_code="NOT_SUPPORTED")
    svc = _service(
        "mikrotik",
        _mikrotik(
            get_wireguard_peers=peers,
            get_wireguard_servers=missing,
            get_wireguard_handshakes=missing,
        ),
    )
    body = await svc.get_live_wireguard(uuid4(), uuid4())
    assert body["peers"] == [{"name": "laptop"}] and body["count"] == 1
    assert body["servers"] == [] and body["handshakes"] == {}


async def test_a_failed_read_is_not_called_unsupported() -> None:
    # A device error is not "this gateway cannot": it keeps its own answer.
    svc = _service("pfsense", _pfsense(get_services=AdapterResult.fail("timed out")))
    with pytest.raises(Exception) as caught:
        await svc.get_live_services(uuid4(), uuid4())
    assert not isinstance(caught.value, CapabilityNotSupportedError)


@pytest.mark.parametrize(
    "read", ["get_live_haproxy_status", "get_live_tailscale_status", "get_live_netbird_status"]
)
async def test_an_aggregate_keeps_its_own_501(read: str) -> None:
    svc = _service("pfsense", _pfsense())
    with pytest.raises(GatewayAggregateReadError) as caught:
        await getattr(svc, read)(uuid4(), uuid4())
    assert caught.value.status_code == 501


async def test_the_stub_records_only_inside_a_live_read() -> None:
    adapter = _pfsense()
    result = await adapter.get_routing_table()
    assert result.error_code == "NOT_SUPPORTED"
    assert unsupported_reads.get() is None
    seen: list[str] = []
    token = unsupported_reads.set(seen)
    try:
        await adapter.get_routing_table()
        await adapter.toggle_nothing_here()  # a write stub is not a read
    finally:
        unsupported_reads.reset(token)
    assert seen == ["get_routing_table"]


async def test_a_firmware_upgrade_status_pfsense_lacks_answers_501() -> None:
    # Found on the lab pfSense 2.8: the upgrade status answered 200 with {}.
    svc = _service("pfsense", _pfsense())
    with pytest.raises(CapabilityNotSupportedError):
        await svc.firmware_upgrade_status(uuid4(), uuid4())


async def test_a_firmware_upgrade_status_still_answers_where_it_exists() -> None:
    status = AdapterResult.ok({"status": "done"})
    svc = _service("opnsense", _with(SimpleNamespace(), firmware_upgrade_status=status))
    body = await svc.firmware_upgrade_status(uuid4(), uuid4())
    assert body["vendor"] == "opnsense" and body["result"] == {"status": "done"}
