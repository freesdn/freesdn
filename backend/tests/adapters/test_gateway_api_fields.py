# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OpenWrt and MikroTik read the gateway API's field names.

The gateway pages send each write as the request model's ``model_dump()``
(``gateway_bodies.vendor_body`` passes OpenWrt and MikroTik bodies through
unchanged), so these adapters must read the API's names:

* a port forward's outside port is ``destination_port`` and the inside port
  ``target_port``; OpenWrt put the API's *source* port into ``src_dport`` and
  the outside port into ``dest_port``, so the redirect matched every port on
  the zone and sent it to the wrong inside port;
* a host override is ``hostname`` + ``domain`` + ``server``; OpenWrt wrote no
  address and dropped the domain;
* a domain override's port is Unbound's ``ip@port``; dnsmasq needs ``ip#port``;
* a static route is ``network``; OpenWrt wrote an empty target;
* an alias's addresses are ``content``; OpenWrt and MikroTik created empty sets.

The OpenWrt tab's own staged writes send UCI names (``src_dport``, ``dest_ip``,
``dest_port``); those keep working. All values are synthetic.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.openwrt.adapter import OpenWRTAdapter, _stable_id
from app.modules.firewall.gateway_bodies import vendor_body
from app.modules.firewall.schemas import (
    AliasRequest,
    DNSDomainOverrideRequest,
    DNSOverrideRequest,
    PortForwardRequest,
    StaticRouteRequest,
)


def _openwrt(uci: dict[str, Any] | None = None) -> tuple[OpenWRTAdapter, AsyncMock]:
    adapter = OpenWRTAdapter(host="192.0.2.55", username="owned", password="synthetic")
    api = AsyncMock()
    api.uci_add.return_value = {"section": "cfg0a"}
    api.uci_get_all.return_value = uci or {}
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


def _added(api: AsyncMock) -> tuple[str, str, dict[str, Any]]:
    (config, section_type), kwargs = api.uci_add.await_args
    return config, section_type, kwargs["values"]


def _body(vendor: str, kind: str, request: Any) -> dict[str, Any]:
    return vendor_body(vendor, kind, request.model_dump())


# ─── OpenWrt port forwards ───────────────────────────────────────────────────


async def test_openwrt_port_forward_uses_the_outside_and_inside_ports() -> None:
    adapter, api = _openwrt()
    request = PortForwardRequest(
        protocol="tcp/udp",
        source_net="198.51.100.0/24",
        source_port="40000",
        destination_port="8080",
        target_ip="192.168.1.150",
        target_port="80",
        description="web",
    )
    result = await adapter.create_port_forward(_body("openwrt", "port_forward", request))
    assert result.success, result.error
    config, section_type, values = _added(api)
    assert (config, section_type) == ("firewall", "redirect")
    assert values == {
        "target": "DNAT",
        "dest": "lan",
        "src": "wan",
        "proto": "tcp udp",
        "src_ip": "198.51.100.0/24",
        "src_port": "40000",
        "src_dport": "8080",
        "dest_ip": "192.168.1.150",
        "dest_port": "80",
        "name": "web",
        "enabled": "1",
    }


async def test_openwrt_tab_uci_names_still_work() -> None:
    adapter, api = _openwrt()
    payload = {
        "name": "Forward-SSH",
        "src": "wan",
        "proto": "tcp",
        "src_dport": "2222",
        "dest_ip": "192.168.1.150",
        "dest_port": "22",
        "enabled": True,
    }
    assert (await adapter.create_port_forward(payload)).success
    _, _, values = _added(api)
    assert (values["src_dport"], values["dest_ip"], values["dest_port"], values["name"]) == (
        "2222",
        "192.168.1.150",
        "22",
        "Forward-SSH",
    )


@pytest.mark.parametrize("missing", ["destination_port", "target_ip"])
async def test_openwrt_port_forward_without_outside_port_or_host_is_refused(missing) -> None:
    adapter, api = _openwrt()
    body = {"destination_port": "8080", "target_ip": "192.168.1.150", "target_port": "80"}
    body.pop(missing)
    result = await adapter.create_port_forward(body)
    assert not result.success and result.error_code == "INVALID_CONFIG"
    api.uci_add.assert_not_awaited()


async def test_openwrt_port_forward_update_keeps_unsent_options() -> None:
    adapter, api = _openwrt()
    request = PortForwardRequest(
        destination_port="8443", target_ip="192.168.1.151", target_port="443"
    )
    result = await adapter.update_port_forward(
        "id", _body("openwrt", "port_forward", request), uci_name="cfg0a"
    )
    assert result.success, result.error
    (config, section, values), _ = api.uci_set.await_args
    assert (config, section) == ("firewall", "cfg0a")
    # No name or source filter in the request: the redirect's own stay.
    assert values == {
        "src": "wan",
        "proto": "tcp",
        "src_dport": "8443",
        "dest_ip": "192.168.1.151",
        "dest_port": "443",
        "enabled": "1",
    }


# ─── OpenWrt DNS ─────────────────────────────────────────────────────────────


async def test_openwrt_host_override_has_its_name_and_address() -> None:
    adapter, api = _openwrt()
    request = DNSOverrideRequest(hostname="nas", domain="lab.invalid", server="192.168.1.30")
    result = await adapter.create_dns_override(_body("openwrt", "dns_override", request))
    assert result.success, result.error
    assert _added(api) == ("dhcp", "domain", {"name": "nas.lab.invalid", "ip": "192.168.1.30"})


async def test_openwrt_host_override_without_an_address_is_refused() -> None:
    adapter, api = _openwrt()
    result = await adapter.create_dns_override({"hostname": "nas", "domain": "lab.invalid"})
    assert not result.success and result.error_code == "INVALID_CONFIG"
    api.uci_add.assert_not_awaited()


async def test_openwrt_host_override_update_writes_name_and_address() -> None:
    adapter, api = _openwrt()
    request = DNSOverrideRequest(hostname="nas2", domain="lab.invalid", server="192.168.1.31")
    result = await adapter.update_dns_override(
        "id", _body("openwrt", "dns_override", request), uci_name="cfg0b"
    )
    assert result.success, result.error
    (config, section, values), _ = api.uci_set.await_args
    assert (config, section, values) == (
        "dhcp",
        "cfg0b",
        {"name": "nas2.lab.invalid", "ip": "192.168.1.31"},
    )


async def test_openwrt_domain_override_port_is_dnsmasq_syntax_and_reads_back() -> None:
    uci = {"values": {"cfg01": {".type": "dnsmasq", "server": ["/old.invalid/192.0.2.1"]}}}
    adapter, api = _openwrt(uci)
    request = DNSDomainOverrideRequest(domain="lab.invalid", server="192.0.2.53@5353")
    result = await adapter.create_dns_domain_override(
        _body("openwrt", "dns_domain_override", request)
    )
    assert result.success, result.error
    (config, section, values), _ = api.uci_set.await_args
    assert (config, section) == ("dhcp", "cfg01")
    assert values["server"][-1] == "/lab.invalid/192.0.2.53#5353"

    api.uci_get_all.return_value = {
        "values": {"cfg01": {".type": "dnsmasq", "server": values["server"]}}
    }
    read = await adapter.get_dns_domain_overrides()
    assert read.success, read.error
    rows = read.data["domain_overrides"]
    assert {"domain": "lab.invalid", "server": "192.0.2.53@5353"}.items() <= rows[-1].items()


# ─── OpenWrt routes and aliases ──────────────────────────────────────────────


async def test_openwrt_static_route_targets_the_network() -> None:
    adapter, api = _openwrt()
    request = StaticRouteRequest(
        network="198.51.100.0/24", gateway="192.168.1.2", description="lab"
    )
    result = await adapter.create_static_route(_body("openwrt", "static_route", request))
    assert result.success, result.error
    config, section_type, values = _added(api)
    assert (config, section_type) == ("network", "route")
    assert (values["target"], values["gateway"], values["comment"]) == (
        "198.51.100.0/24",
        "192.168.1.2",
        "lab",
    )
    api.reload_network.assert_awaited()


async def test_openwrt_static_route_without_a_network_is_refused() -> None:
    adapter, api = _openwrt()
    result = await adapter.create_static_route({"gateway": "192.168.1.2"})
    assert not result.success and result.error_code == "INVALID_CONFIG"
    api.uci_add.assert_not_awaited()


async def test_openwrt_static_route_update_moves_the_network() -> None:
    uci = {"values": {"cfg0c": {".type": "route", "target": "203.0.113.0/24"}}}
    adapter, api = _openwrt(uci)
    request = StaticRouteRequest(network="198.51.100.0/24", gateway="192.168.1.2")
    result = await adapter.update_static_route(
        _stable_id("network", "route", "cfg0c"), _body("openwrt", "static_route", request)
    )
    assert result.success, result.error
    (config, section, values), _ = api.uci_set.await_args
    assert (config, section, values["target"]) == ("network", "cfg0c", "198.51.100.0/24")


async def test_openwrt_alias_has_its_addresses() -> None:
    adapter, api = _openwrt()
    request = AliasRequest(
        name="fsdn_hosts", content=["192.0.2.10", "192.0.2.11"], description="Lab hosts"
    )
    result = await adapter.create_alias(_body("openwrt", "alias", request))
    assert result.success, result.error
    config, section_type, values = _added(api)
    assert (config, section_type) == ("firewall", "ipset")
    assert values["entry"] == ["192.0.2.10", "192.0.2.11"]
    assert (values["name"], values["comment"]) == ("fsdn_hosts", "Lab hosts")


async def test_openwrt_alias_of_ports_is_refused() -> None:
    adapter, api = _openwrt()
    request = AliasRequest(name="web", alias_type="port", content=["80", "443"])
    result = await adapter.create_alias(_body("openwrt", "alias", request))
    assert not result.success and result.error_code == "INVALID_ALIAS_TYPE"
    api.uci_add.assert_not_awaited()


async def test_openwrt_alias_update_replaces_the_addresses() -> None:
    uci = {"values": {"cfg0d": {".type": "ipset", "name": "fsdn_hosts"}}}
    adapter, api = _openwrt(uci)
    request = AliasRequest(name="fsdn_hosts", content=["192.0.2.12"])
    result = await adapter.update_alias(
        _stable_id("firewall", "ipset", "cfg0d"), _body("openwrt", "alias", request)
    )
    assert result.success, result.error
    (_, _, values), _ = api.uci_set.await_args
    assert values["entry"] == ["192.0.2.12"]


# ─── MikroTik aliases ────────────────────────────────────────────────────────


def _mikrotik() -> tuple[MikroTikAdapter, MagicMock]:
    adapter = MikroTikAdapter(host="192.0.2.1", username="admin", password="x")
    api = MagicMock()
    api.add_firewall_address_list = AsyncMock(return_value={".id": "*1"})
    api.get_firewall_address_lists = AsyncMock(return_value=[])
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


async def test_mikrotik_alias_adds_each_address() -> None:
    adapter, api = _mikrotik()
    request = AliasRequest(name="fsdn_hosts", content=["192.0.2.10", "192.0.2.11"])
    result = await adapter.create_alias(_body("mikrotik", "alias", request))
    assert result.success, result.error
    calls = api.add_firewall_address_list.await_args_list
    assert [c.args for c in calls] == [("fsdn_hosts", "192.0.2.10"), ("fsdn_hosts", "192.0.2.11")]


async def test_mikrotik_alias_the_router_has_is_reported_not_merged() -> None:
    # RouterOS keeps a host without its /32. The same entries again change nothing and
    # say so (a distribution's undo then leaves the list); other entries are refused:
    # adding them merged FreeSDN's addresses into the router's list.
    adapter, api = _mikrotik()
    api.get_firewall_address_lists.return_value = [
        {".id": "*1", "list": "fsdn_hosts", "address": "192.0.2.10"},
        {".id": "*2", "list": "fsdn_hosts", "address": "198.51.100.0/24"},
        {".id": "*3", "list": "other", "address": "203.0.113.1"},
    ]
    same = await adapter.create_alias(
        name="fsdn_hosts", members=["198.51.100.0/24", "192.0.2.10/32"]
    )
    assert same.success and same.data["already_existed"] is True
    other = await adapter.create_alias(name="fsdn_hosts", members=["192.0.2.10"])
    assert not other.success and other.error_code == "ALIAS_EXISTS"
    api.add_firewall_address_list.assert_not_awaited()


async def test_mikrotik_alias_without_addresses_is_refused() -> None:
    adapter, api = _mikrotik()
    result = await adapter.create_alias(_body("mikrotik", "alias", AliasRequest(name="empty")))
    assert not result.success and result.error_code == "INVALID_CONFIG"
    api.add_firewall_address_list.assert_not_awaited()


def test_vendor_body_passes_openwrt_and_mikrotik_through() -> None:
    body = PortForwardRequest(destination_port="1", target_ip="192.0.2.9", target_port="2")
    for vendor in ("openwrt", "mikrotik"):
        assert _body(vendor, "port_forward", body) == body.model_dump()
