# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""MikroTik edits that empty a field RouterOS cannot clear are refused, with the reason.

Checked on the lab CHR (RouterOS 7.25.2, 2026-12-08), field by field: RouterOS refuses an
empty time or number, takes an empty reference as a name prefix (ambiguous, or quietly
the only match), and has no ``unset`` for those fields; a comment and a few hotspot
fields clear with "" to RouterOS's own "none". Before, FreeSDN staged such an edit and
sent the empty value as given. The UI agent's a3c33bee0 and f0332152e stop the pages
sending one; this covers API callers and changes already staged
(``app/services/adapter_mikrotik_clears.py``).
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.services.adapter_mikrotik_clears import (
    NO_CLEAR_FEATURES,
    clearable,
    emptied_fields,
    refuse_odd_names,
    refuse_other_ports,
)
from app.services.adapter_mikrotik_dhcp import GatewayMikrotikDHCPService
from app.services.adapter_mikrotik_dns import GatewayMikrotikDNSService
from app.services.adapter_mikrotik_hotspot import GatewayMikrotikHotspotService
from app.services.adapter_mikrotik_interfaces import GatewayMikrotikInterfacesService
from app.services.adapter_mikrotik_ip import GatewayMikrotikIPService
from app.services.adapter_mikrotik_queues import GatewayMikrotikQueuesService
from app.services.adapter_mikrotik_routing import GatewayMikrotikRoutingService
from app.services.adapter_mikrotik_system import GatewayMikrotikSystemService

# feature, service, client method, a field the lab CHR refused empty, a value it takes
CASES: list[tuple[str, type[Any], str, str, str]] = [
    ("mikrotik.dhcp.server", GatewayMikrotikDHCPService, "update_dhcp_server", "lease-time", "1h"),
    (
        "mikrotik.dhcp.lease_static",
        GatewayMikrotikDHCPService,
        "update_dhcp_static_lease",
        "server",
        "lan-dhcp",
    ),
    ("mikrotik.dns.static", GatewayMikrotikDNSService, "update_dns_static_entry", "ttl", "1h"),
    ("mikrotik.ip.pool", GatewayMikrotikIPService, "update_ip_pool", "next-pool", "spare"),
    (
        "mikrotik.routing.static_route",
        GatewayMikrotikRoutingService,
        "update_route",
        "distance",
        "5",
    ),
    (
        "mikrotik.hotspot.server",
        GatewayMikrotikHotspotService,
        "update_hotspot_server",
        "address-pool",
        "guests",
    ),
    (
        "mikrotik.hotspot.user_profile",
        GatewayMikrotikHotspotService,
        "update_hotspot_user_profile",
        "session-timeout",
        "1h",
    ),
    (
        "mikrotik.queues.simple",
        GatewayMikrotikQueuesService,
        "update_simple_queue",
        "parent",
        "all",
    ),
    (
        "mikrotik.interfaces.bridge",
        GatewayMikrotikInterfacesService,
        "update_bridge_interface",
        "mtu",
        "1500",
    ),
    (
        "mikrotik.system.neighbor.settings",
        GatewayMikrotikSystemService,
        "update_neighbor_discovery_settings",
        "discover-interface-list",
        "static",
    ),
]
IDS = [c[0].split(".", 1)[1] for c in CASES]


def test_every_case_is_a_listed_feature() -> None:
    assert {c[0] for c in CASES} == set(NO_CLEAR_FEATURES)


def test_emptied_fields_leaves_out_what_the_router_clears() -> None:
    assert emptied_fields(
        "mikrotik.dns.static", {"comment": "", "ttl": "", "address": None, "name": "x"}
    ) == ["address", "ttl"]
    # Checked on the router: these become "none" / "unlimited" / no limit.
    assert (
        emptied_fields(
            "mikrotik.hotspot.user_profile",
            {"rate-limit": "", "idle-timeout": "", "shared-users": "", "comment": ""},
        )
        == []
    )
    assert (
        emptied_fields("mikrotik.hotspot.server", {"idle-timeout": "", "addresses-per-mac": ""})
        == []
    )
    # An empty protocol list switches discovery off.
    assert emptied_fields("mikrotik.system.neighbor.settings", {"protocol": ""}) == []


@pytest.mark.parametrize("name", ["!ttl", "!!ttl", "! ttl", "ttl ", "t tl", "ttl\t"])
@pytest.mark.parametrize(
    "feature", ["mikrotik.dns.static", "mikrotik.ppp.secret", "mikrotik.system.identity"]
)
def test_a_key_that_is_no_property_s_name_is_refused(feature: str, name: str) -> None:
    """E753: for every MikroTik feature, whatever the key's value and the change's kind."""
    with pytest.raises(HTTPException) as refused:
        refuse_odd_names(feature, {"comment": "x", name: "1h"}, staged=False)
    assert refused.value.status_code == 400
    assert repr(name) in refused.value.detail and "nothing was written" in refused.value.detail


@pytest.mark.parametrize("name", ["numbers", "Numbers", ".id", ".proplist", ".query"])
@pytest.mark.parametrize("staged", [True, False])
def test_a_key_that_names_rows_is_refused(name: str, staged: bool) -> None:
    """E844: RouterOS changed the row ``numbers`` names, not the one the change is for."""
    with pytest.raises(HTTPException) as refused:
        refuse_odd_names("mikrotik.ppp.secret", {"comment": "x", name: "*4"}, staged=staged)
    assert refused.value.status_code == 400
    assert f"{name!r} is no property" in refused.value.detail
    assert ("nothing was staged" if staged else "nothing was written") in refused.value.detail


def test_a_plain_name_and_another_vendor_s_key_are_left_alone() -> None:
    # A value may start with "!" (not that list) and hold a space.
    refuse_odd_names(
        "mikrotik.firewall.filter_rule",
        {"src-address-list": "!mgmt", "comment": "a b", "dst-port": "", "_opened": {".id": "*1"}},
        staged=True,
    )
    refuse_odd_names("openwrt.uci.set", {"a b": "1", "!x": "", ".id": "x"}, staged=True)


INTERFACE, PEER = "mikrotik.vpn.wireguard.interface", "mikrotik.vpn.wireguard.peer"


@pytest.mark.parametrize("value", ["1", 51820, "65535", "", None])
@pytest.mark.parametrize(("feature", "name"), [(INTERFACE, "listen-port"), (PEER, "endpoint-port")])
def test_a_port_the_router_takes_as_sent_is_left_alone(feature: str, name: str, value: Any) -> None:
    """E870: an empty value too, which is the router's to answer."""
    refuse_other_ports(feature, {name: value}, staged=True)
    refuse_other_ports(feature, {"comment": "x"}, staged=True)


def test_a_peer_without_an_endpoint_port_has_port_0() -> None:
    """E870: RouterOS stores it as sent, and takes no empty value for it."""
    refuse_other_ports(PEER, {"endpoint-port": "0"}, staged=True)
    refuse_other_ports(PEER, {"endpoint-port": 0}, staged=False)


@pytest.mark.parametrize("value", ["65536", "99999", "4294967295", "-1", "abc", "1-2", "+80", True])
@pytest.mark.parametrize(("feature", "name"), [(INTERFACE, "listen-port"), (PEER, "endpoint-port")])
def test_a_wireguard_port_that_is_none_is_refused(feature: str, name: str, value: Any) -> None:
    """E870."""
    with pytest.raises(HTTPException) as refused:
        refuse_other_ports(feature, {name: value}, staged=True)
    assert refused.value.status_code == 400
    assert name in refused.value.detail and repr(str(value)) in refused.value.detail


def test_the_ports_of_other_menus_are_the_routers_to_refuse() -> None:
    """E870: it does, and takes lists and ranges there."""
    refuse_other_ports("mikrotik.firewall.filter_rule", {"dst-port": "80,99999"}, staged=True)
    refuse_other_ports("openwrt.uci.set", {"listen-port": "99999"}, staged=True)


def _stage(cls: type[Any], feature: str, payload: dict[str, Any]) -> Any:
    svc = cls.__new__(cls)
    return svc.prepare_staged_change(
        feature=feature, operation="update", payload=payload, target_id="*1"
    )


@pytest.mark.parametrize(("feature", "cls", "method", "field", "value"), CASES, ids=IDS)
@pytest.mark.parametrize("empty", ["", None])
def test_an_emptied_field_is_refused_when_staged(
    feature: str, cls: type[Any], method: str, field: str, value: str, empty: Any
) -> None:
    with pytest.raises(HTTPException) as exc:
        _stage(cls, feature, {field: empty})
    assert exc.value.status_code == 400
    assert f"cannot clear {field} of a MikroTik {NO_CLEAR_FEATURES[feature]}" in str(
        exc.value.detail
    )
    assert "nothing was staged" in str(exc.value.detail)


def _clearing_edit(feature: str, field: str, value: str) -> dict[str, Any]:
    """Every field the router clears with "", emptied, and ``field`` set."""
    return {**dict.fromkeys(clearable(feature), ""), field: value}


@pytest.mark.parametrize(("feature", "cls", "method", "field", "value"), CASES, ids=IDS)
def test_what_the_router_clears_and_a_value_are_staged(
    feature: str, cls: type[Any], method: str, field: str, value: str
) -> None:
    payload = _clearing_edit(feature, field, value)
    assert _stage(cls, feature, payload) == (payload, "*1")


def test_a_create_and_another_feature_are_not_this_checks_business() -> None:
    svc = GatewayMikrotikDHCPService.__new__(GatewayMikrotikDHCPService)
    # A create has nothing to clear (RouterOS answers an empty value itself).
    svc.prepare_staged_change(
        feature="mikrotik.dhcp.server",
        operation="create",
        payload={"name": "lan", "interface": "ether2", "lease-time": ""},
        target_id=None,
    )
    # A DHCP network's list fields were not checked on the router: left as they were.
    svc.prepare_staged_change(
        feature="mikrotik.dhcp.network",
        operation="update",
        payload={"dns-server": ""},
        target_id="*1",
    )


def _applier(cls: type[Any], client: Any) -> Any:
    svc = cls.__new__(cls)
    svc._resolve_controller_or_gateway = AsyncMock(return_value=SimpleNamespace())
    svc._get_client = AsyncMock(return_value=client)
    svc._management_address = AsyncMock(return_value="")  # the hotspot lockout check
    return svc


def _change(feature: str, payload: dict[str, Any]) -> Any:
    return SimpleNamespace(
        controller_id=uuid4(),
        organization_id=uuid4(),
        feature=feature,
        operation="update",
        payload=payload,
        target_id="*1",
    )


@pytest.mark.parametrize(("feature", "cls", "method", "field", "value"), CASES, ids=IDS)
async def test_a_stored_change_that_empties_a_field_writes_nothing(
    feature: str, cls: type[Any], method: str, field: str, value: str
) -> None:
    client = AsyncMock()
    svc = _applier(cls, client)
    change = _change(feature, {field: ""})
    with pytest.raises(HTTPException) as exc:
        await svc.build_applier(change)(change)
    assert exc.value.status_code == 400
    assert "nothing was written" in str(exc.value.detail)
    getattr(client, method).assert_not_awaited()


@pytest.mark.parametrize(("feature", "cls", "method", "field", "value"), CASES, ids=IDS)
async def test_a_stored_edit_the_router_takes_reaches_it(
    feature: str, cls: type[Any], method: str, field: str, value: str
) -> None:
    client = AsyncMock()
    svc = _applier(cls, client)
    change = _change(feature, _clearing_edit(feature, field, value))
    await svc.build_applier(change)(change)
    getattr(client, method).assert_awaited_once()
