# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What the UniFi tabs stage as a create, against what the controller takes.

Each tab's create body went to a lab console (UniFi Network 11.1.61, 2026-12-15)
exactly as staged. The routing tab's ``{name, network, nexthop}`` was refused
(api.err.RoutingTypeRequired) and a zone with only a name was a 500: both are now
staged as the objects the console created. A firewall policy, rule or NAT rule and a
traffic rule or route with only a name, and a firewall group without a type, were
refused, and a dynamic DNS entry without service or login was stored broken: those are
refused when staged, saying what is missing, instead of failing at apply.
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi import HTTPException

from app.services.adapter_unifi_dns import GatewayUniFiDnsService
from app.services.adapter_unifi_firewall import GatewayUniFiFirewallService
from app.services.adapter_unifi_port_profiles import GatewayUniFiPortProfilesService
from app.services.adapter_unifi_routing import GatewayUniFiRoutingService
from app.services.adapter_unifi_traffic import GatewayUniFiTrafficService
from app.services.adapter_unifi_vpn import GatewayUniFiVpnService


def _stage(cls: type, feature: str, payload: dict[str, Any]) -> tuple[dict[str, Any], Any]:
    return cls.__new__(cls).prepare_staged_change(
        feature=feature, operation="create", payload=payload, target_id=None
    )


def _refused(cls: type, feature: str, payload: dict[str, Any]) -> str:
    with pytest.raises(HTTPException) as exc:
        _stage(cls, feature, payload)
    assert exc.value.status_code == 422
    assert "nothing was staged" in exc.value.detail
    return str(exc.value.detail)


def test_the_routing_tab_form_is_staged_as_the_controllers_route() -> None:
    payload, target = _stage(
        GatewayUniFiRoutingService,
        "unifi.routing.create",
        {"site": "default", "name": "lab", "network": "198.51.100.7/24", "nexthop": "192.0.2.1"},
    )
    assert target is None
    assert payload == {
        "site": "default",
        "name": "lab",
        "type": "static-route",
        "static-route_type": "nexthop-route",
        "static-route_network": "198.51.100.0/24",
        "static-route_nexthop": "192.0.2.1",
        "static-route_distance": 1,
        "enabled": True,
    }


def test_a_route_object_with_its_type_is_staged_as_given() -> None:
    route = {
        "site": "default",
        "name": "x",
        "type": "static-route",
        "static-route_type": "blackhole",
    }
    assert _stage(GatewayUniFiRoutingService, "unifi.routing.create", route) == (route, None)


@pytest.mark.parametrize(
    ("form", "says"),
    [
        ({"name": "lab", "network": "198.51.100.0/24"}, "needs name, network and nexthop"),
        ({"network": "198.51.100.0/24", "nexthop": "192.0.2.1"}, "needs name"),
        ({"name": "lab", "network": "not-a-net", "nexthop": "192.0.2.1"}, "not-a-net"),
        ({"name": "lab", "network": "198.51.100.0/24", "nexthop": "192.0.2.300"}, "192.0.2.300"),
        ({"name": "lab", "network": "2001:db8::/64", "nexthop": "192.0.2.1"}, "not an IPv6"),
    ],
)
def test_a_route_form_that_cannot_make_a_route_is_refused(form: dict, says: str) -> None:
    detail = _refused(GatewayUniFiRoutingService, "unifi.routing.create", {"site": "d", **form})
    assert says in detail


def test_a_zone_is_staged_with_an_empty_network_list() -> None:
    payload, _ = _stage(
        GatewayUniFiFirewallService, "unifi.firewall.create_zone", {"site": "d", "name": "z"}
    )
    assert payload == {"site": "d", "name": "z", "network_ids": []}
    wrapped, _ = _stage(
        GatewayUniFiFirewallService,
        "unifi.firewall.create_zone",
        {"site": "d", "data": {"name": "z"}},
    )
    assert wrapped == {"site": "d", "data": {"name": "z", "network_ids": []}}
    given = {"site": "d", "name": "z", "network_ids": ["n1"]}
    assert _stage(GatewayUniFiFirewallService, "unifi.firewall.create_zone", given)[0] == given


@pytest.mark.parametrize(
    ("cls", "feature"),
    [
        (GatewayUniFiFirewallService, "unifi.firewall.create_rule"),
        (GatewayUniFiTrafficService, "unifi.traffic.create_rule"),
        (GatewayUniFiTrafficService, "unifi.traffic.create_route"),
    ],
)
def test_a_name_alone_is_refused_where_the_controller_refuses_it(cls: type, feature: str) -> None:
    # The firewall and traffic tabs stage exactly this.
    assert "not only a name" in _refused(cls, feature, {"site": "default", "name": "x"})
    assert "not only a name" in _refused(cls, feature, {"site": "default", "data": {"name": "x"}})
    body = {"site": "default", "name": "x", "action": "BLOCK"}
    assert _stage(cls, feature, body) == (body, None)


def test_a_firewall_policy_needs_what_the_console_names() -> None:
    # The firewall tab stages a name; the console named each missing field in turn.
    detail = _refused(
        GatewayUniFiFirewallService, "unifi.firewall.create_policy", {"site": "d", "name": "p"}
    )
    assert "needs action, ip_version, source, destination, schedule" in detail
    policy = {
        "site": "d",
        "name": "p",
        "action": "BLOCK",
        "ip_version": "BOTH",
        "source": {"zone_id": "z1", "matching_target": "ANY"},
        "destination": {"zone_id": "z2", "matching_target": "ANY"},
        "schedule": {"mode": "ALWAYS"},
    }
    assert _stage(GatewayUniFiFirewallService, "unifi.firewall.create_policy", policy)[0] == policy


NAT = {
    "site": "d",
    "description": "n",
    "type": "DNAT",
    "ip_version": "IPV4",
    "protocol": "tcp_udp",
    "ip_address": "192.0.2.50",
    "source_filter": {"filter_type": "NONE"},
    "destination_filter": {"filter_type": "ADDRESS_AND_PORT", "port": "8080"},
}


def test_a_nat_rule_needs_its_type_protocol_and_filters() -> None:
    # The console's 500 names nothing; staging names what it needs.
    detail = _refused(GatewayUniFiFirewallService, "unifi.firewall.create_nat", {"site": "d"})
    assert "needs type, ip_version, protocol, source_filter, destination_filter" in detail
    assert _stage(GatewayUniFiFirewallService, "unifi.firewall.create_nat", NAT)[0] == NAT
    masquerade = {k: v for k, v in NAT.items() if k != "ip_address"} | {"type": "MASQUERADE"}
    assert _stage(GatewayUniFiFirewallService, "unifi.firewall.create_nat", masquerade)[0] == (
        masquerade
    )


@pytest.mark.parametrize("address", [None, ""])
def test_a_port_forward_needs_the_address_it_forwards_to(address: str | None) -> None:
    rule = {k: v for k, v in NAT.items() if k != "ip_address"}
    if address is not None:
        rule["ip_address"] = address
    for body in (rule, {"site": "d", "data": {k: v for k, v in rule.items() if k != "site"}}):
        detail = _refused(GatewayUniFiFirewallService, "unifi.firewall.create_nat", body)
        assert "needs ip_address" in detail


def test_a_vpn_needs_its_purpose() -> None:
    # The VPN tab's {name, vpn_type}: refused for three of its five types (not Network 11
    # values) and stored as a network with no purpose for the WireGuard ones.
    detail = _refused(
        GatewayUniFiVpnService,
        "unifi.vpn.create",
        {"site": "d", "name": "v", "vpn_type": "wireguard-server"},
    )
    assert "needs purpose" in detail
    vpn = {"site": "d", "name": "v", "purpose": "remote-user-vpn", "vpn_type": "wireguard-server"}
    assert _stage(GatewayUniFiVpnService, "unifi.vpn.create", vpn)[0] == vpn


def test_a_firewall_group_needs_its_type() -> None:
    detail = _refused(
        GatewayUniFiFirewallService, "unifi.firewall.create_group", {"site": "d", "name": "g"}
    )
    assert "needs group_type" in detail
    group = {"site": "d", "name": "g", "group_type": "address-group", "group_members": []}
    assert _stage(GatewayUniFiFirewallService, "unifi.firewall.create_group", group)[0] == group


def test_a_dynamic_dns_entry_needs_its_service_and_login() -> None:
    # The DNS tab's dynamic form: the controller stored only the host name.
    detail = _refused(
        GatewayUniFiDnsService,
        "unifi.dns.create_dynamic",
        {"site": "d", "host_name": "h.example.invalid", "value": "192.0.2.10"},
    )
    assert "needs service, login, x_password" in detail
    entry = {
        "site": "d",
        "service": "dyndns",
        "host_name": "h.example.invalid",
        "login": "u",
        "x_password": "p",
    }
    assert _stage(GatewayUniFiDnsService, "unifi.dns.create_dynamic", entry)[0] == entry


@pytest.mark.parametrize(
    ("cls", "feature", "body"),
    [
        (
            GatewayUniFiDnsService,
            "unifi.dns.create_static",
            {"enabled": True, "key": "h.lab.invalid", "record_type": "A", "value": "192.0.2.10"},
        ),
        (GatewayUniFiPortProfilesService, "unifi.portprofiles.create", {"name": "p"}),
    ],
)
def test_what_the_controller_takes_from_the_tab_is_staged_as_given(
    cls: type, feature: str, body: dict
) -> None:
    payload = {"site": "default", **body}
    assert _stage(cls, feature, payload) == (payload, None)


def test_updates_and_deletes_are_not_checked_as_creates() -> None:
    svc = GatewayUniFiFirewallService.__new__(GatewayUniFiFirewallService)
    assert svc.prepare_staged_change(
        feature="unifi.firewall.delete_policy",
        operation="delete",
        payload={"site": "d"},
        target_id="t",
    ) == ({"site": "d"}, "t")
