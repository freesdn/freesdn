# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Static DHCP maps on an OPNsense without ISC DHCP (a stock 26.x).

On the lab's 26.7 ISC's ``/api/dhcpv4/*`` is a 404 and Dnsmasq serves LAN, so
every static map write from FreeSDN failed (501). The client now falls back to
the 26.x server that hands out the address (a Kea reservation in its subnet, or
a Dnsmasq host with a hardware address), refuses a map no server would use,
and finds which server holds a map to edit or delete. ISC DHCP has no static-map API
on any OPNsense (its MVC API is lease search and service control; OPNsense's source,
23.7 to 26.1), so nothing goes there, and a DHCP apply loads Dnsmasq and Kea, never
ISC's dhcpd (it did on a box with ISC, so a map written beside it was not loaded).
"""

from __future__ import annotations

import json
import re
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException

from app.adapters.opnsense import client as client_module
from app.adapters.opnsense import dhcp26
from app.adapters.opnsense.client import (
    DhcpNotServedError,
    NotInEffectError,
    OPNsenseClient,
    StaticMapNotFoundError,
)
from app.adapters.opnsense.dhcp26 import StaticMapFieldError

HOST_ID = "122e7d0b-fb0b-4393-b565-b7313a89d076"
RES_ID = "5d0c1f3a-2b4e-4c6d-8e9f-0a1b2c3d4e5f"
KEA_SUBNET = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
MAC = "02:00:5e:10:00:01"
# The gateway page's body (DHCPStaticMappingRequest.model_dump()).
PAGE = {
    "mac_address": MAC,
    "ip_address": "10.251.1.50",
    "hostname": "fsdn-proof",
    "description": "proof",
    "interface": "lan",
}
# /api/interfaces/overview/export rows as the lab's 26.7 answers them.
INTERFACES = [
    {"identifier": "lan", "device": "vtnet0", "addr4": "10.251.1.1/24"},
    {"identifier": "wan", "device": "vtnet1", "addr4": "10.250.0.11/24"},
]
# A Dnsmasq DHCP range on LAN (searchRange row).
RANGE = {
    "uuid": "r-1",
    "interface": "lan",
    "start_addr": "10.251.1.100",
    "end_addr": "10.251.1.199",
}


@pytest.fixture(autouse=True)
def _writable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: False)


class _Box:
    """Just enough of a 26.x DHCP API. ``isc``: the os-isc-dhcp plugin is installed,
    whose MVC API is lease search and service control only."""

    def __init__(
        self,
        *,
        isc: bool = False,
        dnsmasq: bool = True,
        kea: bool = False,
        hosts: tuple[str, ...] = (),
        reservations: tuple[str, ...] = (),
    ) -> None:
        self.isc, self.dnsmasq, self.kea = isc, dnsmasq, kea
        self.hosts, self.reservations = set(hosts), set(reservations)
        self.calls: list[str] = []
        self.bodies: dict[str, Any] = {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.calls.append(path)
        if request.content:
            self.bodies[path] = json.loads(request.content)

        def ok(payload: Any) -> httpx.Response:
            return httpx.Response(200, json=payload)

        isc_api = path == "/api/dhcpv4/leases/searchLease" or path.startswith(
            "/api/dhcpv4/service/"
        )
        if path.startswith("/api/dhcpv4/") and not (self.isc and isc_api):
            return httpx.Response(404, json={"errorMessage": "Endpoint not found"})
        if path.startswith("/api/dhcpv4/"):
            return ok({"status": "ok"})
        if path == "/api/dnsmasq/settings/get":
            return ok({"dnsmasq": {"enable": "1" if self.dnsmasq else "0"}})
        if path == "/api/dnsmasq/settings/searchRange":
            return ok({"rows": [RANGE] if self.dnsmasq else []})
        if path == "/api/interfaces/overview/export":
            return ok(INTERFACES)
        if path == "/api/kea/dhcpv4/get":
            return ok({"dhcpv4": {"general": {"enabled": "1" if self.kea else "0"}}})
        if path == "/api/kea/dhcpv4/searchSubnet":
            return ok({"rows": [{"uuid": KEA_SUBNET, "subnet": "10.251.1.0/24"}]})
        if m := re.fullmatch(r"/api/dnsmasq/settings/getHost/(.+)", path):
            return ok({"host": {"host": "x"}} if m[1] in self.hosts else [])
        if m := re.fullmatch(r"/api/kea/dhcpv4/getReservation/(.+)", path):
            return ok({"reservation": {"hostname": "x"}} if m[1] in self.reservations else [])
        if path.endswith("/reconfigure"):
            return ok({"status": "ok"})
        return ok({"result": "saved", "uuid": HOST_ID})


def _client(box: _Box) -> OPNsenseClient:
    client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
    client._client = httpx.AsyncClient(
        base_url="https://192.0.2.1", transport=httpx.MockTransport(box)
    )
    return client


class TestFields:
    def test_page_and_isc_names_mean_the_same(self):
        page = dhcp26.static_map_fields(PAGE)
        isc = dhcp26.static_map_fields(
            {"mac": MAC, "ipaddr": "10.251.1.50", "hostname": "fsdn-proof", "descr": "proof"}
        )
        assert (
            page
            == isc
            == {
                "mac": MAC,
                "ip": "10.251.1.50",
                "hostname": "fsdn-proof",
                "description": "proof",
            }
        )

    def test_a_field_no_26x_server_keeps_is_refused(self):
        """Dnsmasq and Kea drop a field they lack: an ISC-only gateway would be lost."""
        with pytest.raises(StaticMapFieldError, match="gateway"):
            dhcp26.static_map_fields({**PAGE, "gateway": "10.251.1.1"})

    def test_unset_fields_are_left_out(self):
        assert dhcp26.static_map_fields({"mac_address": MAC, "hostname": None}) == {"mac": MAC}

    def test_vendor_bodies(self):
        fields = dhcp26.static_map_fields(PAGE)
        assert dhcp26.dnsmasq_host(fields) == {
            "host": "fsdn-proof",
            "ip": "10.251.1.50",
            "hwaddr": MAC,
            "descr": "proof",
        }
        assert dhcp26.kea_reservation(fields, KEA_SUBNET) == {
            "ip_address": "10.251.1.50",
            "hw_address": MAC,
            "hostname": "fsdn-proof",
            "description": "proof",
            "subnet": KEA_SUBNET,
        }

    def test_dnsmasq_serves_the_networks_that_hold_a_range(self):
        nets = dhcp26.dnsmasq_networks([RANGE], INTERFACES)
        assert [str(n) for n in nets] == ["10.251.1.0/24"]
        assert dhcp26.serves("10.251.1.50", nets)
        assert not dhcp26.serves("10.250.0.50", nets)  # WAN: no range
        assert not dhcp26.serves("not-an-ip", nets)
        assert dhcp26.dnsmasq_networks([], INTERFACES) == []

    def test_the_kea_subnet_holding_the_address(self):
        rows = [{"uuid": KEA_SUBNET, "subnet": "10.251.1.0/24"}, {"uuid": "x", "subnet": "bad"}]
        assert dhcp26.kea_subnet_for("10.251.1.50", rows) == KEA_SUBNET
        assert dhcp26.kea_subnet_for("192.0.2.1", rows) is None


class TestClientWrites:
    async def test_nothing_goes_to_isc_which_has_no_static_map_api(self):
        box = _Box(isc=True)
        await _client(box).add_dhcp_static_mapping(PAGE, force=True)
        assert not [c for c in box.calls if c.startswith("/api/dhcpv4/")]
        assert box.calls[-1] == "/api/dnsmasq/settings/addHost"

    async def test_without_isc_a_dnsmasq_served_address_becomes_a_dnsmasq_host(self):
        box = _Box()
        await _client(box).add_dhcp_static_mapping(PAGE, force=True)
        assert box.calls[-1] == "/api/dnsmasq/settings/addHost"
        assert box.bodies["/api/dnsmasq/settings/addHost"] == {
            "host": {"host": "fsdn-proof", "ip": "10.251.1.50", "hwaddr": MAC, "descr": "proof"}
        }

    async def test_a_kea_served_address_becomes_a_reservation_in_its_subnet(self):
        box = _Box(dnsmasq=False, kea=True)
        await _client(box).add_dhcp_static_mapping(PAGE, force=True)
        assert box.calls[-1] == "/api/kea/dhcpv4/addReservation"
        assert box.bodies["/api/kea/dhcpv4/addReservation"]["reservation"]["subnet"] == KEA_SUBNET

    @pytest.mark.parametrize(
        ("dnsmasq", "kea", "ip"),
        [(True, False, "192.0.2.50"), (False, False, "10.251.1.50"), (True, True, "10.250.0.50")],
    )
    async def test_an_address_no_server_hands_out_is_refused(self, dnsmasq, kea, ip):
        box = _Box(dnsmasq=dnsmasq, kea=kea)
        with pytest.raises(DhcpNotServedError) as refused:
            await _client(box).add_dhcp_static_mapping({**PAGE, "ip_address": ip}, force=True)
        assert isinstance(refused.value, NotInEffectError)
        assert refused.value.status_code == 409
        assert "Nothing was written" in str(refused.value)
        assert not [c for c in box.calls if "/add" in c and not c.startswith("/api/dhcpv4/")]

    @pytest.mark.parametrize(
        "mapping",
        [{**PAGE, "gateway": "10.251.1.1"}, {"mac_address": MAC}, {"ip_address": "10.251.1.50"}],
    )
    async def test_a_map_26x_cannot_hold_writes_nothing(self, mapping):
        box = _Box()
        with pytest.raises(StaticMapFieldError):
            await _client(box).add_dhcp_static_mapping(mapping, force=True)
        assert box.calls == []

    async def test_an_edit_goes_to_the_server_holding_the_map(self):
        box = _Box(hosts=(HOST_ID,))
        await _client(box).update_dhcp_static_mapping(
            HOST_ID, {**PAGE, "ip_address": "10.251.1.51"}, force=True
        )
        assert box.calls[-1] == f"/api/dnsmasq/settings/setHost/{HOST_ID}"
        assert box.bodies[box.calls[-1]]["host"]["ip"] == "10.251.1.51"

    async def test_a_kea_edit_keeps_its_subnet_current(self):
        box = _Box(dnsmasq=False, kea=True, reservations=(RES_ID,))
        await _client(box).update_dhcp_static_mapping(RES_ID, PAGE, force=True)
        assert box.calls[-1] == f"/api/kea/dhcpv4/setReservation/{RES_ID}"
        assert box.bodies[box.calls[-1]]["reservation"]["subnet"] == KEA_SUBNET

    async def test_an_edit_to_an_address_its_server_does_not_hand_out_is_refused(self):
        box = _Box(hosts=(HOST_ID,))
        with pytest.raises(DhcpNotServedError):
            await _client(box).update_dhcp_static_mapping(
                HOST_ID, {**PAGE, "ip_address": "192.0.2.51"}, force=True
            )
        assert not [c for c in box.calls if "setHost" in c]

    async def test_a_delete_goes_to_the_server_holding_the_map(self):
        box = _Box(reservations=(RES_ID,), kea=True)
        await _client(box).delete_dhcp_static_mapping(RES_ID, force=True)
        assert box.calls[-1] == f"/api/kea/dhcpv4/delReservation/{RES_ID}"

    async def test_an_unknown_id_is_not_found(self):
        box = _Box()
        with pytest.raises(StaticMapNotFoundError) as missing:
            await _client(box).delete_dhcp_static_mapping(HOST_ID, force=True)
        assert missing.value.status_code == 404
        assert not [c for c in box.calls if "/del" in c and not c.startswith("/api/dhcpv4/")]

    @pytest.mark.parametrize(
        ("dnsmasq", "kea", "loaded"),
        [
            (True, False, ["/api/dnsmasq/service/reconfigure"]),
            (False, True, ["/api/kea/service/reconfigure"]),
            (False, False, []),
        ],
    )
    @pytest.mark.parametrize("isc", [False, True])
    async def test_apply_loads_the_26x_servers_that_are_on(self, dnsmasq, kea, loaded, isc):
        box = _Box(dnsmasq=dnsmasq, kea=kea, isc=isc)
        await _client(box).apply_dhcp_changes(force=True)
        assert [c for c in box.calls if c.endswith("/service/reconfigure")] == loaded


@pytest.mark.parametrize(
    ("exc", "code"),
    [
        (DhcpNotServedError("not served", status_code=409), "CONFLICT"),
        (StaticMapFieldError("no such field"), "INVALID_CONFIG"),
        (StaticMapNotFoundError("no such map", status_code=404), "NOT_FOUND"),
    ],
)
async def test_the_gateway_page_shows_each_refusal_with_its_status(exc, code) -> None:
    from app.adapters.opnsense.adapter import OPNsenseAdapter

    a = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    a._api = MagicMock()
    for name in ("add_dhcp_static_mapping", "update_dhcp_static_mapping"):
        setattr(a._api, name, AsyncMock(side_effect=exc))
    a._api.delete_dhcp_static_mapping = AsyncMock(side_effect=exc)
    a._api.apply_dhcp_changes = AsyncMock()
    for result in (
        await a.create_dhcp_static_mapping(PAGE),
        await a.update_dhcp_static_mapping(HOST_ID, PAGE),
    ):
        assert (result.success, result.error, result.error_code) == (False, str(exc), code)
    a._api.apply_dhcp_changes.assert_not_awaited()


@pytest.mark.parametrize(
    ("exc", "status"),
    [
        (DhcpNotServedError("not served", status_code=409), 409),
        (StaticMapFieldError("no such field"), 400),
        (StaticMapNotFoundError("no such map", status_code=404), 404),
    ],
)
async def test_a_staged_static_map_says_why(exc, status) -> None:
    from app.services.adapter_opnsense_dhcp import GatewayOpnsenseDhcpService

    client = MagicMock()
    client.add_dhcp_static_mapping = AsyncMock(side_effect=exc)
    client.close = AsyncMock(return_value=None)
    svc = GatewayOpnsenseDhcpService(MagicMock())
    svc._resolve_controller_or_gateway = AsyncMock(return_value=MagicMock())  # type: ignore[method-assign]
    svc._get_client = AsyncMock(return_value=client)  # type: ignore[method-assign]
    change = SimpleNamespace(
        feature="opnsense.dhcp.static_mapping",
        operation="create",
        payload={"mac": MAC, "ipaddr": "10.251.1.50"},
        target_id=None,
        controller_id=uuid4(),
        organization_id=uuid4(),
    )
    with pytest.raises(HTTPException) as caught:
        await svc.build_applier(change)(change)
    assert (caught.value.status_code, caught.value.detail) == (status, str(exc))
    client.close.assert_not_awaited()  # shared with other requests (E220)
