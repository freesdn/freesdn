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

from app.services.adapter_mikrotik_clears import NO_CLEAR_FEATURES, clearable, emptied_fields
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
