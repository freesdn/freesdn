# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""UniFi gateway services refuse at stage time what their applier cannot apply.

Eight UniFi services (DNS, firewall, port profiles, RADIUS, routing, traffic, VPN, WLAN
groups) dispatch through the UniFi base's applier and their ``APPLY_MAP``, but did not
declare it: the first stage-time ratchet looked only at classes with their own
``build_applier`` and missed them, so each still staged any ``unifi.<area>.<name>``.
Radios, hotspot and switch dispatch by hand and had no table; they have one now. Every
pair the UniFi tabs stage is still accepted, and each table entry reaches its adapter
method.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.unifi.adapter import UniFiAdapter
from app.services.adapter_unifi_dns import GatewayUniFiDnsService
from app.services.adapter_unifi_firewall import GatewayUniFiFirewallService
from app.services.adapter_unifi_hotspot import GatewayUniFiHotspotService
from app.services.adapter_unifi_port_profiles import GatewayUniFiPortProfilesService
from app.services.adapter_unifi_radios import GatewayUniFiRadiosService
from app.services.adapter_unifi_radius import GatewayUniFiRadiusService
from app.services.adapter_unifi_routing import GatewayUniFiRoutingService
from app.services.adapter_unifi_switch import GatewayUniFiSwitchService
from app.services.adapter_unifi_traffic import GatewayUniFiTrafficService
from app.services.adapter_unifi_vpn import GatewayUniFiVpnService
from app.services.adapter_unifi_wlan_groups import GatewayUniFiWlanGroupsService

# What the UniFi tabs stage (frontend/src/pages/firewall/unifi-tabs/*.tsx).
UI_PAIRS: list[tuple[type, str, str]] = [
    (GatewayUniFiDnsService, "unifi.dns.create_static", "create"),
    (GatewayUniFiDnsService, "unifi.dns.create_dynamic", "create"),
    (GatewayUniFiDnsService, "unifi.dns.delete_static", "delete"),
    (GatewayUniFiDnsService, "unifi.dns.delete_dynamic", "delete"),
    *[
        (GatewayUniFiFirewallService, f"unifi.firewall.{verb}_{noun}", verb)
        for noun in ("policy", "zone", "nat", "group", "rule")
        for verb in ("create", "delete")
    ],
    *[
        (GatewayUniFiTrafficService, f"unifi.traffic.{verb}_{noun}", verb)
        for noun in ("rule", "route", "qos")
        for verb in ("create", "delete")
    ],
    (GatewayUniFiRadiusService, "unifi.radius.create_user", "create"),
    (GatewayUniFiRadiusService, "unifi.radius.delete_user", "delete"),
    (GatewayUniFiRoutingService, "unifi.routing.create", "create"),
    (GatewayUniFiRoutingService, "unifi.routing.delete", "delete"),
    (GatewayUniFiVpnService, "unifi.vpn.create", "create"),
    (GatewayUniFiVpnService, "unifi.vpn.delete", "delete"),
    (GatewayUniFiPortProfilesService, "unifi.portprofiles.create", "create"),
    (GatewayUniFiPortProfilesService, "unifi.portprofiles.delete", "delete"),
    (GatewayUniFiWlanGroupsService, "unifi.wlangroups.create", "create"),
    (GatewayUniFiWlanGroupsService, "unifi.wlangroups.delete", "delete"),
    (GatewayUniFiRadiosService, "unifi.radios.update", "update"),
    (GatewayUniFiHotspotService, "unifi.hotspot.create_voucher", "create"),
    (GatewayUniFiHotspotService, "unifi.hotspot.create_operator", "create"),
    (GatewayUniFiHotspotService, "unifi.hotspot.revoke_voucher", "delete"),
    (GatewayUniFiHotspotService, "unifi.hotspot.delete_operator", "delete"),
    (GatewayUniFiSwitchService, "unifi.switch.update_port", "update"),
    (GatewayUniFiSwitchService, "unifi.switch.set_poe", "update"),
    (GatewayUniFiSwitchService, "unifi.switch.port_profile", "update"),
    (GatewayUniFiSwitchService, "unifi.switch.power_cycle", "update"),
]

INHERITED = [
    GatewayUniFiDnsService,
    GatewayUniFiFirewallService,
    GatewayUniFiPortProfilesService,
    GatewayUniFiRadiusService,
    GatewayUniFiRoutingService,
    GatewayUniFiTrafficService,
    GatewayUniFiVpnService,
    GatewayUniFiWlanGroupsService,
]
BY_HAND = [GatewayUniFiRadiosService, GatewayUniFiHotspotService, GatewayUniFiSwitchService]


# A create the controller refuses without its settings is refused when staged
# (tests/services/test_unifi_create_bodies.py); these carry them.
CREATE_BODIES: dict[str, dict[str, Any]] = {
    "unifi.dns.create_dynamic": {
        "service": "dyndns",
        "host_name": "h.example.invalid",
        "login": "u",
        "x_password": "p",
    },
    "unifi.firewall.create_policy": {
        "name": "p",
        "action": "BLOCK",
        "ip_version": "BOTH",
        "source": {"zone_id": "z1", "matching_target": "ANY"},
        "destination": {"zone_id": "z2", "matching_target": "ANY"},
        "schedule": {"mode": "ALWAYS"},
    },
    "unifi.firewall.create_rule": {"name": "r", "action": "drop"},
    "unifi.firewall.create_nat": {
        "description": "n",
        "type": "MASQUERADE",
        "ip_version": "IPV4",
        "protocol": "all",
        "source_filter": {"filter_type": "NONE"},
        "destination_filter": {"filter_type": "NONE"},
    },
    "unifi.firewall.create_group": {"name": "g", "group_type": "address-group"},
    "unifi.firewall.create_zone": {"name": "z", "network_ids": []},
    "unifi.traffic.create_rule": {"name": "t", "matching_target": "INTERNET"},
    "unifi.traffic.create_route": {"name": "t", "matching_target": "INTERNET"},
    "unifi.routing.create": {"name": "r", "type": "static-route"},
    "unifi.vpn.create": {"name": "v", "purpose": "remote-user-vpn"},
}


def _stage(cls: type, feature: str, operation: str) -> Any:
    payload = {"site": "default", **CREATE_BODIES.get(feature, {})}
    return cls.__new__(cls).prepare_staged_change(
        feature=feature, operation=operation, payload=payload, target_id="x"
    )


@pytest.mark.parametrize(("cls", "feature", "operation"), UI_PAIRS)
def test_what_the_ui_stages_is_still_accepted(cls: type, feature: str, operation: str) -> None:
    payload = {"site": "default", **CREATE_BODIES.get(feature, {})}
    assert _stage(cls, feature, operation) == (payload, "x")


@pytest.mark.parametrize("cls", INHERITED + BY_HAND, ids=lambda c: c.__name__)
def test_an_area_name_the_applier_lacks_is_refused(cls: type) -> None:
    feature = f"{cls.FEATURE_PREFIX}zz_not_real"
    with pytest.raises(HTTPException) as exc:
        _stage(cls, feature, "create")
    assert exc.value.status_code == 400
    assert "nothing was staged" in str(exc.value.detail)


@pytest.mark.parametrize("cls", INHERITED, ids=lambda c: c.__name__)
def test_the_inherited_applier_and_the_stage_check_share_one_table(cls: type) -> None:
    assert cls.STAGED_WRITES is cls.APPLY_MAP


def test_a_known_feature_under_another_operation_is_refused() -> None:
    with pytest.raises(HTTPException) as exc:
        _stage(GatewayUniFiSwitchService, "unifi.switch.power_cycle", "delete")
    assert exc.value.status_code == 400
    assert "it takes update" in str(exc.value.detail)


class _Recorder:
    """A UniFi adapter stand-in: each call is recorded by method name."""

    _default_site = "default"

    def __init__(self) -> None:
        self.calls: list[str] = []

    def __getattr__(self, name: str) -> Any:
        async def _call(*args: Any, **kwargs: Any) -> dict[str, Any]:
            self.calls.append(name)
            assert kwargs.get("force") is True
            return {"ok": True}

        return _call


PAYLOADS: dict[str, dict[str, Any]] = {
    "unifi.radios.update": {"radio": "na", "channel": 36},
    "unifi.switch.update_port": {"port_idx": 3, "settings": {"name": "x"}},
    "unifi.switch.set_poe": {"port_idx": 3, "poe_mode": "off"},
    "unifi.switch.port_profile": {"port_idx": 3, "profile_id": "p1"},
    "unifi.switch.power_cycle": {"port_idx": 3},
}


@pytest.mark.parametrize(
    ("cls", "feature", "operation", "method"),
    [(cls, f, op, m) for cls in BY_HAND for (f, op), m in (cls.STAGED_WRITES or {}).items()],
)
async def test_each_table_entry_reaches_its_adapter_method(
    cls: type, feature: str, operation: str, method: str
) -> None:
    assert callable(getattr(UniFiAdapter, method, None)), method
    recorder = _Recorder()
    svc = cls.__new__(cls)

    async def _resolve(*_: Any, **__: Any) -> Any:
        return SimpleNamespace(id=uuid4())

    async def _adapter(_: Any) -> Any:
        return recorder

    svc._resolve_controller_or_gateway = _resolve
    svc._get_adapter = _adapter
    change = SimpleNamespace(
        controller_id=uuid4(),
        organization_id=uuid4(),
        feature=feature,
        operation=operation,
        target_id="aa:bb:cc:dd:ee:ff",
        payload={"site": "default", **PAYLOADS.get(feature, {})},
    )
    await svc.build_applier(change)(change)
    assert recorder.calls == [method]
