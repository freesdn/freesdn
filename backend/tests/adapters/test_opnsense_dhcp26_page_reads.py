# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The OPNsense DHCP page and the running configuration on a box without ISC DHCP.

The gateway pages read DHCP through the adapter, which already falls back to
Dnsmasq and Kea on a stock 26.x. The OPNsense DHCP page
(``/gateway-opnsense-dhcp/{id}/leases`` and ``/static-mappings``) and the
running configuration read the raw client, which asked ISC only: a 404 on the
lab's 26.7. They now get OPNsense's own Dnsmasq and Kea rows, each saying which
server it came from; an ISC box answers exactly as before.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest

from app.adapters.exceptions import AdapterConnectionError
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import OPNsenseAPIError, OPNsenseClient
from app.services.adapter_opnsense_dhcp import GatewayOpnsenseDhcpService

ISC_LEASES = "/api/dhcpv4/leases/searchLease"
DNSMASQ_LEASES = "/api/dnsmasq/leases/search"
KEA_LEASES = "/api/kea/leases4/search"
DNSMASQ_HOSTS = "/api/dnsmasq/settings/searchHost"
KEA_RESERVATIONS = "/api/kea/dhcpv4/searchReservation"


def recordset(rows: list[dict[str, Any]]) -> dict[str, Any]:
    return {"rows": rows, "total": len(rows), "rowCount": len(rows), "current": 1}


DNSMASQ_LEASE = {"address": "10.251.1.150", "hwaddr": "52:54:00:aa:bb:cc", "hostname": "*"}
KEA_LEASE = {"address": "10.30.0.9", "hwaddr": "52:54:00:11:22:33", "state": 0}
HOST = {"uuid": "h1", "host": "nas", "ip": "10.251.1.5", "hwaddr": "aa:bb:cc:00:00:01"}
DNS_ONLY = {"uuid": "h2", "host": "dns-only", "ip": "10.251.1.6", "hwaddr": "", "client_id": ""}
BY_CLIENT_ID = {"uuid": "h3", "host": "cid", "ip": "10.251.1.7", "client_id": "01:aa"}
RESERVATION = {"uuid": "r1", "ip_address": "10.30.0.9", "hw_address": "52:54:00:11:22:33"}


def _client(wire: dict[str, Any], calls: list[tuple[str, str]]) -> OPNsenseClient:
    def respond(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        calls.append((request.method, path))
        if path not in wire:
            return httpx.Response(404, json={"errorMessage": "Endpoint not found"})
        answer = wire[path]
        if isinstance(answer, BaseException):
            raise answer
        if isinstance(answer, httpx.Response):
            return answer
        return httpx.Response(200, json=answer)

    client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
    client.max_retries = 1
    client._client = httpx.AsyncClient(
        base_url="https://192.0.2.1", transport=httpx.MockTransport(respond)
    )
    return client


async def test_an_isc_box_answers_its_own_lease_search_unchanged() -> None:
    calls: list[tuple[str, str]] = []
    isc = recordset([{"address": "10.0.0.5", "mac": "aa:bb:cc:dd:ee:ff"}])
    answer = await _client({ISC_LEASES: isc}, calls).get_dhcp_leases_any()
    assert answer == isc
    assert calls == [("GET", ISC_LEASES)]


async def test_without_isc_leases_are_dnsmasq_and_kea_rows_tagged_by_server() -> None:
    calls: list[tuple[str, str]] = []
    wire = {DNSMASQ_LEASES: recordset([DNSMASQ_LEASE]), KEA_LEASES: recordset([KEA_LEASE])}
    answer = await _client(wire, calls).get_dhcp_leases_any()
    assert answer["rows"] == [
        {**DNSMASQ_LEASE, "dhcp_server": "dnsmasq"},
        {**KEA_LEASE, "dhcp_server": "kea"},
    ]
    assert answer["total"] == answer["rowCount"] == 2
    assert calls == [("GET", ISC_LEASES), ("POST", DNSMASQ_LEASES), ("POST", KEA_LEASES)]


async def test_without_isc_static_maps_leave_dns_only_hosts_out() -> None:
    calls: list[tuple[str, str]] = []
    wire = {
        DNSMASQ_HOSTS: recordset([HOST, DNS_ONLY, BY_CLIENT_ID]),
        KEA_RESERVATIONS: recordset([RESERVATION]),
    }
    answer = await _client(wire, calls).get_dhcp_static_mappings_any()
    assert [(row["uuid"], row["dhcp_server"]) for row in answer["rows"]] == [
        ("h1", "dnsmasq"),
        ("h3", "dnsmasq"),
        ("r1", "kea"),
    ]
    assert answer["total"] == answer["rowCount"] == 3
    assert not [path for _, path in calls if path.startswith("/api/dhcpv4/")]  # no ISC API


async def test_a_server_the_box_does_not_route_is_left_out() -> None:
    calls: list[tuple[str, str]] = []
    answer = await _client(
        {DNSMASQ_LEASES: recordset([DNSMASQ_LEASE])}, calls
    ).get_dhcp_leases_any()
    assert [row["dhcp_server"] for row in answer["rows"]] == ["dnsmasq"]


async def test_a_box_with_no_dhcp_api_at_all_is_a_404() -> None:
    with pytest.raises(OPNsenseAPIError) as caught:
        await _client({}, []).get_dhcp_leases_any()
    assert caught.value.status_code == 404


async def test_an_isc_failure_other_than_404_is_not_hidden_by_the_fallback() -> None:
    calls: list[tuple[str, str]] = []
    wire = {ISC_LEASES: httpx.Response(500, json={"message": "boom"})}
    with pytest.raises(OPNsenseAPIError) as caught:
        await _client(wire, calls).get_dhcp_leases_any()
    assert caught.value.status_code == 500
    assert all(path == ISC_LEASES for _, path in calls)


async def test_a_failed_26x_part_fails_the_read_instead_of_showing_none() -> None:
    wire = {DNSMASQ_LEASES: httpx.ConnectError("refused"), KEA_LEASES: recordset([])}
    with pytest.raises(AdapterConnectionError):
        await _client(wire, []).get_dhcp_leases_any()


@pytest.mark.parametrize(
    ("method", "reader"),
    [
        ("list_leases", "get_dhcp_leases_any"),
        ("list_static_mappings", "get_dhcp_static_mappings_any"),
    ],
)
async def test_the_dhcp_page_reads_with_the_26x_fallback(method: str, reader: str) -> None:
    client = MagicMock()
    rows = recordset([{**HOST, "dhcp_server": "dnsmasq"}])
    setattr(client, reader, AsyncMock(return_value=rows))
    client.close = AsyncMock()
    svc = GatewayOpnsenseDhcpService(MagicMock())
    svc._resolve_controller_or_gateway = AsyncMock(return_value=MagicMock())  # type: ignore[method-assign]
    svc._get_client = AsyncMock(return_value=client)  # type: ignore[method-assign]
    controller_id = uuid4()
    page = await getattr(svc, method)(controller_id, uuid4())
    # The staged route lists the search answer's rows, not the answer itself.
    assert page["items"] == rows["rows"] and page["controller_id"] == controller_id
    client.close.assert_not_awaited()  # shared with other requests (E220)


async def test_running_config_has_26x_dhcp_instead_of_leaving_it_out() -> None:
    calls: list[tuple[str, str]] = []
    wire = {
        DNSMASQ_LEASES: recordset([DNSMASQ_LEASE]),
        KEA_LEASES: recordset([]),
        DNSMASQ_HOSTS: recordset([HOST, DNS_ONLY]),
        KEA_RESERVATIONS: recordset([]),
    }
    adapter = OPNsenseAdapter(
        host="192.0.2.1", username="owned", password="synthetic", verify_ssl=True
    )
    adapter._api = _client(wire, calls)
    config = await adapter.get_running_config("device-1")
    assert config["dhcp_leases"]["rows"] == [{**DNSMASQ_LEASE, "dhcp_server": "dnsmasq"}]
    assert [row["uuid"] for row in config["dhcp_static"]["rows"]] == ["h1"]
