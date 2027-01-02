# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Omada firmware, profiles, switch ports and VPN refuse at stage time what they cannot apply.

Their appliers dispatched by hand with no declared table, so each staged any feature and
operation with 201, to fail at apply. The firmware and VPN services also override
``stage_change`` and never ran the shared stage-time check. A profile change staged with
``operation="feature"`` even reached the applier, which looked up the operation as a key
of the profile type's metadata and found the feature name.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.services import (
    adapter_omada_firmware,
    adapter_omada_profiles,
    adapter_omada_switch_ports,
    adapter_omada_vpn,
)
from app.services.adapter_omada_firmware import GatewayFirmwareService
from app.services.adapter_omada_profiles import GatewayProfilesService
from app.services.adapter_omada_switch_ports import GatewaySwitchPortsService
from app.services.adapter_omada_vpn import GatewayVPNService

SERVICES = [
    (GatewayFirmwareService, adapter_omada_firmware),
    (GatewayProfilesService, adapter_omada_profiles),
    (GatewaySwitchPortsService, adapter_omada_switch_ports),
    (GatewayVPNService, adapter_omada_vpn),
]
PAIRS = [(cls, f, op) for cls, mod in SERVICES for (f, op) in getattr(mod, "_APPLY", {})]


def _payload(cls: type, feature: str) -> dict[str, Any]:
    """With the fields this change is refused without (E1729)."""
    return {"a": 1, **dict.fromkeys(getattr(cls, "NEEDS_FIELDS", {}).get(feature, ()), "x")}


def _stage(cls: type, feature: str, operation: str) -> Any:
    return cls.__new__(cls).prepare_staged_change(
        feature=feature, operation=operation, payload=_payload(cls, feature), target_id="t"
    )


def test_each_service_declares_its_table() -> None:
    for cls, mod in SERVICES:
        assert cls.STAGED_WRITES is mod._APPLY


def test_the_tables_hold_what_the_appliers_took() -> None:
    assert len(adapter_omada_firmware._APPLY) == 5
    # 6.3 WireGuard interfaces (create, update, delete) joined the VPN table.
    assert len(adapter_omada_vpn._APPLY) == 30
    # The restart of a port joined its two states.
    assert len(adapter_omada_switch_ports._APPLY) == 3
    # Every profile type takes create, update and delete.
    assert len(adapter_omada_profiles._APPLY) == 3 * len(adapter_omada_profiles._PROFILE_TYPES)


@pytest.mark.parametrize(("cls", "feature", "operation"), PAIRS)
def test_a_pair_in_the_table_is_staged(cls: type, feature: str, operation: str) -> None:
    assert _stage(cls, feature, operation) == (_payload(cls, feature), "t")


@pytest.mark.parametrize(
    ("cls", "feature", "operation"),
    [
        (GatewayFirmwareService, "firmware.downgrade", "create"),
        (GatewayFirmwareService, "firmware.upgrade", "delete"),
        (GatewayVPNService, "vpn.ipsec.config", "delete"),
        (GatewayVPNService, "vpn.zerotier.peer", "create"),
        (GatewayProfilesService, "profile.mac_group", "feature"),
        (GatewayProfilesService, "profile.zz", "create"),
        (GatewaySwitchPortsService, "switch.port.enabled", "delete"),
        (GatewaySwitchPortsService, "switch.port.config", "update"),
    ],
)
def test_a_pair_outside_the_table_is_refused(cls: type, feature: str, operation: str) -> None:
    with pytest.raises(HTTPException) as exc:
        _stage(cls, feature, operation)
    assert exc.value.status_code == 400
    assert "nothing was staged" in str(exc.value.detail)


@pytest.mark.parametrize("cls", [GatewayFirmwareService, GatewayVPNService])
async def test_the_stage_change_override_refuses_before_anything_is_read(cls: type) -> None:
    svc = cls.__new__(cls)
    looked_up: list[Any] = []

    async def _controller(*args: Any) -> Any:
        looked_up.append(args)
        raise AssertionError("the controller was resolved for a change that cannot apply")

    svc._get_controller = _controller
    with pytest.raises(HTTPException) as exc:
        await svc.stage_change(
            feature=f"{'firmware' if cls is GatewayFirmwareService else 'vpn'}.zz.not_real",
            operation="create",
            payload={},
            controller_id=uuid4(),
            organization_id=uuid4(),
            site_id=None,
        )
    assert exc.value.status_code == 400
    assert looked_up == []


class _Client:
    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[Any, ...]]] = []


def _wire(svc: Any) -> _Client:
    client = _Client()

    async def _controller(*_: Any) -> Any:
        return SimpleNamespace(id=uuid4())

    async def _client(_: Any) -> Any:
        return client

    def _method(_ctrl: Any, _cl: Any, name: str) -> Any:
        async def _call(*args: Any, **kwargs: Any) -> dict[str, Any]:
            client.calls.append((name, args))
            return {"ok": True}

        return _call

    svc._get_controller = _controller
    svc._get_client = _client
    svc._client_method = _method
    return client


def _change(feature: str, operation: str, target_id: str | None, payload: dict[str, Any]) -> Any:
    return SimpleNamespace(
        controller_id=uuid4(),
        organization_id=uuid4(),
        site_id=None,
        omada_site_id="s1",
        feature=feature,
        operation=operation,
        target_id=target_id,
        payload=payload,
    )


@pytest.mark.parametrize(
    ("cls", "feature", "operation", "target", "payload", "call"),
    [
        (
            GatewayVPNService,
            "vpn.gre.tunnel",
            "delete",
            "t1",
            {},
            ("delete_gre_tunnel", ("s1", "t1")),
        ),
        (
            GatewayVPNService,
            "vpn.ipsec.config",
            "update",
            None,
            {"x": 1},
            ("update_ipsec_config", ("s1", {"x": 1})),
        ),
        (
            GatewayVPNService,
            "vpn.wireguard.interface",
            "create",
            None,
            {"name": "wg0"},
            ("create_wireguard_interface", ("s1", {"name": "wg0"})),
        ),
        (
            GatewayVPNService,
            "vpn.wireguard.interface",
            "update",
            "wg1",
            {"name": "wg0"},
            ("update_wireguard_interface", ("s1", "wg1", {"name": "wg0"})),
        ),
        (
            GatewayVPNService,
            "vpn.wireguard.interface",
            "delete",
            "wg1",
            {},
            ("delete_wireguard_interface", ("s1", "wg1")),
        ),
        (
            GatewayFirmwareService,
            "firmware.schedule",
            "update",
            "sch1",
            {"x": 1},
            ("update_firmware_upgrade_schedule", ("s1", "sch1", {"x": 1})),
        ),
        (
            GatewayFirmwareService,
            "firmware.upgrade",
            "create",
            None,
            {"device_mac": "aa-bb"},
            ("upgrade_device_firmware", ("s1", "aa-bb")),
        ),
    ],
)
async def test_the_applier_dispatches_through_the_table(
    cls: type,
    feature: str,
    operation: str,
    target: str | None,
    payload: dict[str, Any],
    call: tuple[str, tuple[Any, ...]],
) -> None:
    svc = cls.__new__(cls)
    client = _wire(svc)
    change = _change(feature, operation, target, payload)
    await svc.build_applier(change)(change)
    assert client.calls == [call]


@pytest.mark.parametrize("cls", [GatewayFirmwareService, GatewayVPNService])
async def test_the_applier_still_refuses_a_pair_outside_the_table(cls: type) -> None:
    svc = cls.__new__(cls)
    client = _wire(svc)
    change = _change("vpn.zz" if cls is GatewayVPNService else "firmware.zz", "create", None, {})
    with pytest.raises(HTTPException) as exc:
        await svc.build_applier(change)(change)
    assert exc.value.status_code == 400
    assert client.calls == []


@pytest.mark.parametrize(
    ("feature", "operation"),
    [
        ("vpn.wireguard.interface", "update"),
        ("vpn.wireguard.interface", "delete"),
        ("vpn.wireguard.peer", "update"),
        ("vpn.ipsec.policy", "delete"),
    ],
)
@pytest.mark.parametrize("target", [None, "", " "])
def test_a_vpn_change_of_one_object_names_it(feature: str, operation: str, target: Any) -> None:
    """Without a target an interface update reached the applier as a setting and failed
    there; it is refused when staged."""
    service = GatewayVPNService.__new__(GatewayVPNService)
    with pytest.raises(HTTPException) as exc:
        service.prepare_staged_change(
            feature=feature, operation=operation, payload={"a": 1}, target_id=target
        )
    assert exc.value.status_code == 400
    assert "nothing was staged" in str(exc.value.detail)


def test_a_vpn_setting_needs_no_target() -> None:
    service = GatewayVPNService.__new__(GatewayVPNService)
    assert service.prepare_staged_change(
        feature="vpn.ipsec.config", operation="update", payload={"a": 1}, target_id=None
    ) == ({"a": 1}, None)
