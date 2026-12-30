# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a staged change is for: named when its applier needs it, and only then.

E1726: an edit or a delete that named nothing was stored, and could only fail when it was
applied. E1727, on the lab's OPNsense: the IDS settings are one object, and staging a change
of them asked for an id, so it was only possible with one that was made up.
"""

from __future__ import annotations

import importlib
import inspect
import pkgutil
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

import app.services
from app.api.v1.endpoints import adapter_opnsense_ids
from app.schemas.gateway_vpn import PendingChangeRequest
from app.services.adapter_base import GatewayServiceBase
from app.services.adapter_mikrotik_firewall import (
    GatewayMikrotikFirewallService as MikrotikFirewall,
)
from app.services.adapter_mikrotik_interfaces import (
    GatewayMikrotikInterfacesService as MikrotikInterfaces,
)
from app.services.adapter_mikrotik_system import GatewayMikrotikSystemService as MikrotikSystem
from app.services.adapter_opnsense_ids import GatewayOpnsenseIdsService
from app.services.adapter_opnsense_system import GatewayOpnsenseSystemService as OpnsenseSystem
from app.services.adapter_opnsense_vpn import GatewayOpnsenseVpnService
from app.services.adapter_unifi_radios import GatewayUniFiRadiosService as UniFiRadios
from app.services.adapter_unifi_switch import GatewayUniFiSwitchService as UniFiSwitch


def _prepare(
    service: type[GatewayServiceBase],
    feature: str,
    operation: str,
    target: str | None = None,
    **payload: Any,
) -> Any:
    svc = service(SimpleNamespace())  # type: ignore[arg-type]
    return svc.prepare_staged_change(
        feature=feature, operation=operation, payload=payload, target_id=target
    )


NEEDS_ONE = [
    (MikrotikInterfaces, "mikrotik.interfaces.bridge", "update"),
    (MikrotikInterfaces, "mikrotik.interfaces.bridge", "delete"),
    (MikrotikInterfaces, "mikrotik.interfaces.toggle", "create"),
    (MikrotikSystem, "mikrotik.system.backup.restore", "create"),
    (GatewayOpnsenseIdsService, "opnsense.ids.rule_disable", "create"),
    (GatewayOpnsenseVpnService, "opnsense.vpn.wireguard.peer", "delete"),
    (GatewayOpnsenseVpnService, "opnsense.vpn.ipsec.connect", "create"),
    (OpnsenseSystem, "opnsense.system.backup_delete", "create"),
    (UniFiRadios, "unifi.radios.update", "update"),
    (UniFiSwitch, "unifi.switch.set_poe", "update"),
]


@pytest.mark.parametrize(("service", "feature", "operation"), NEEDS_ONE)
def test_a_change_of_nothing_in_particular_is_not_staged(
    service: type[GatewayServiceBase], feature: str, operation: str
) -> None:
    for target in (None, "", "  "):
        with pytest.raises(HTTPException) as caught:
            _prepare(service, feature, operation, target)
        assert caught.value.status_code == 400
        assert "requires target_id" in caught.value.detail


@pytest.mark.parametrize(
    ("service", "feature", "operation", "payload"),
    [
        (MikrotikFirewall, "mikrotik.firewall.filter_reorder", "update", {"order": ["*1"]}),
        (MikrotikSystem, "mikrotik.system.identity", "update", {"name": "edge"}),
        (MikrotikSystem, "mikrotik.system.backup.restore", "create", {"name": "a.backup"}),
        (GatewayOpnsenseIdsService, "opnsense.ids.settings", "update", {"enabled": "1"}),
        (OpnsenseSystem, "opnsense.system.backup_delete", "create", {"filename": "a.xml"}),
        (UniFiRadios, "unifi.radios.update", "update", {"mac": "00:00:5e:00:53:01"}),
    ],
)
def test_a_change_of_the_only_one_or_named_in_the_payload_is(
    service: type[GatewayServiceBase], feature: str, operation: str, payload: dict[str, Any]
) -> None:
    assert _prepare(service, feature, operation, **payload)


@pytest.mark.parametrize("what", ["update_port", "set_poe", "port_profile", "power_cycle"])
async def test_a_unifi_switch_may_be_named_in_the_payload(what: str) -> None:
    """beta.8 took such a change, and its applier reads the switch from there."""
    mac = "00:00:5e:00:53:01"
    payload = {"mac": mac, "port_idx": 3, "poe_mode": "off", "profile_id": "p-1"}
    stored, target = _prepare(UniFiSwitch, f"unifi.switch.{what}", "update", **payload)
    assert (stored, target) == (payload, None)

    svc: Any = UniFiSwitch(SimpleNamespace())  # type: ignore[arg-type]
    device = AsyncMock()
    svc._resolve_controller_or_gateway = AsyncMock()
    svc._get_adapter = AsyncMock(return_value=device)
    row = SimpleNamespace(
        feature=f"unifi.switch.{what}",
        operation="update",
        payload={**stored, "site": "default"},
        target_id=target,
        controller_id=uuid4(),
        organization_id=uuid4(),
    )
    await svc.build_applier(row)(row)
    ((_name, sent, _kw),) = device.mock_calls
    assert sent[:3] == ("default", mac, 3)


def test_the_tables_name_only_features_that_exist() -> None:
    """A name that no longer exists would quietly ask nothing, or everything."""
    services = set()
    for found in pkgutil.iter_modules(app.services.__path__, "app.services."):
        if found.name.startswith("app.services.adapter_"):
            for _name, kind in inspect.getmembers(importlib.import_module(found.name)):
                if inspect.isclass(kind) and issubclass(kind, GatewayServiceBase):
                    services.add(kind)
    assert len(services) > 40
    for kind in services:
        offered = {feature for feature, _op in kind.STAGED_WRITES or {}}
        assert set(kind.NO_TARGET) | set(kind.ACTS_ON_TARGET) <= offered, kind
        assert set(kind.TARGET_IN_PAYLOAD) <= offered, kind


# ─── the IDS route (E1727) ───────────────────────────────────────────────────


@pytest.fixture
def staged(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """The changes that the IDS route stores."""
    kept: list[dict[str, Any]] = []
    ctrl = SimpleNamespace(id=uuid4(), controller_type="opnsense", name="edge", host="192.0.2.1")

    async def _keep(**fields: Any) -> Any:
        kept.append(fields)
        return SimpleNamespace()

    for name in ("_get_controller", "_resolve_controller_or_gateway"):
        monkeypatch.setattr(
            GatewayOpnsenseIdsService, name, AsyncMock(return_value=ctrl), raising=False
        )
    real = GatewayOpnsenseIdsService.__init__

    def _init(self: Any, db: Any) -> None:
        real(self, db)
        self.staging = SimpleNamespace(stage_change=_keep)

    monkeypatch.setattr(GatewayOpnsenseIdsService, "__init__", _init)
    monkeypatch.setattr(
        adapter_opnsense_ids.PendingChangeResponse, "from_model", lambda change: change
    )
    return kept


async def _stage_ids(feature: str, operation: str, target_id: str | None, **payload: Any) -> Any:
    return await adapter_opnsense_ids.stage_opnsense_ids_change(
        uuid4(),
        feature,
        operation,
        PendingChangeRequest(payload=payload, target_id=target_id),
        SimpleNamespace(id=uuid4(), organization_id=uuid4()),  # type: ignore[arg-type]
        SimpleNamespace(),  # type: ignore[arg-type]
    )


async def test_the_ids_settings_need_no_id(staged: list[dict[str, Any]]) -> None:
    await _stage_ids("opnsense.ids.settings", "update", None, enabled="1")
    await _stage_ids("opnsense.ids.settings", "update", "settings", enabled="1")  # as before
    assert [change["target_id"] for change in staged] == [None, "settings"]


async def test_an_ids_rule_needs_its_sid(staged: list[dict[str, Any]]) -> None:
    for sid in (None, "../../x"):
        with pytest.raises(HTTPException) as caught:
            await _stage_ids("opnsense.ids.rule_disable", "create", sid)
        assert caught.value.status_code == 400
    assert staged == []
    await _stage_ids("opnsense.ids.rule_disable", "create", "2006446")
    assert [change["target_id"] for change in staged] == ["2006446"]


# ─── a backup OPNsense cannot make (E1723) ───────────────────────────────────


async def test_a_backup_opnsense_cannot_make_is_refused_when_it_is_staged() -> None:
    with pytest.raises(HTTPException) as caught:
        _prepare(OpnsenseSystem, "opnsense.system.backup_create", "create")
    assert caught.value.status_code == 400
    assert "OPNsense backup creation is not supported by its API" in caught.value.detail
    assert "nothing was staged" in caught.value.detail

    # One stored before that ends in the same words.
    svc = OpnsenseSystem(SimpleNamespace())  # type: ignore[arg-type]
    svc._resolve_controller_or_gateway = AsyncMock()  # type: ignore[method-assign]
    svc._get_client = AsyncMock()  # type: ignore[method-assign]
    row = SimpleNamespace(
        feature="opnsense.system.backup_create",
        operation="create",
        payload={},
        target_id=None,
        controller_id=uuid4(),
        organization_id=uuid4(),
    )
    with pytest.raises(HTTPException) as caught:
        await svc.build_applier(row)(row)
    assert caught.value.status_code == 400
    assert "not supported by its API" in caught.value.detail
    assert "nothing was sent" in caught.value.detail
