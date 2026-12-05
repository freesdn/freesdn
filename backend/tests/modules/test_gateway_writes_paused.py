# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""26.12.0: gateway-page writes that are not translated yet are paused.

Except for firewall rules, the gateway page's bodies reach the firewall in the
API's own names (the per-vendor translations come with 27.01, verified on real
devices), and OpenWrt's mapping still lost a limit in places. Creating or
editing those kinds, and every write to an OpenWrt gateway, is refused before
it is staged. Rules, deletes and operational actions are not affected, nor are
the vendor tabs' staged changes, which use each vendor's own names.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException

import app.services.device_writes as device_writes
from app.modules.firewall.gateway_service import GatewayService


@pytest.mark.parametrize("vendor", ["openwrt", "OpenWrt"])
async def test_gateway_page_writes_to_openwrt_are_refused_before_staging(
    monkeypatch, vendor: str
) -> None:
    service = GatewayService(db=None)  # type: ignore[arg-type]
    staged: list[Any] = []

    async def get_gw(*_a: Any) -> Any:
        return SimpleNamespace(id=uuid4(), vendor=vendor, org_id=uuid4(), site_id=None)

    async def write_through_staging(*a: Any, **kw: Any) -> Any:
        staged.append(kw)

    monkeypatch.setattr(service, "_get_gw", get_gw)
    monkeypatch.setattr(device_writes, "write_through_staging", write_through_staging)
    with pytest.raises(HTTPException) as refused:
        await service._gateway_write(
            uuid4(),
            uuid4(),
            feature="wireguard.peer",
            operation="update",
            payload={"public_key": "k"},
            perform=lambda _gw, _adapter: None,  # type: ignore[arg-type,return-value]
        )
    assert refused.value.status_code == 501
    assert "paused" in str(refused.value.detail)
    assert staged == []


async def test_other_vendors_still_reach_staging(monkeypatch) -> None:
    service = GatewayService(db=None)  # type: ignore[arg-type]
    staged: list[Any] = []

    async def get_gw(*_a: Any) -> Any:
        return SimpleNamespace(id=uuid4(), vendor="opnsense", org_id=uuid4(), site_id=None)

    async def write_through_staging(*a: Any, **kw: Any) -> Any:
        staged.append(kw["feature"])
        return SimpleNamespace(success=True)

    monkeypatch.setattr(service, "_get_gw", get_gw)
    monkeypatch.setattr(device_writes, "write_through_staging", write_through_staging)
    await service._gateway_write(
        uuid4(),
        uuid4(),
        feature="firewall_rule",
        operation="create",
        payload={},
        perform=lambda _gw, _adapter: None,  # type: ignore[arg-type,return-value]
    )
    assert staged == ["gateway.firewall_rule"]


async def _write(monkeypatch, vendor: str, feature: str, operation: str) -> list[Any]:
    service = GatewayService(db=None)  # type: ignore[arg-type]
    staged: list[Any] = []

    async def get_gw(*_a: Any) -> Any:
        return SimpleNamespace(id=uuid4(), vendor=vendor, org_id=uuid4(), site_id=None)

    async def write_through_staging(*a: Any, **kw: Any) -> Any:
        staged.append(kw["feature"])
        return SimpleNamespace(success=True)

    monkeypatch.setattr(service, "_get_gw", get_gw)
    monkeypatch.setattr(device_writes, "write_through_staging", write_through_staging)
    await service._gateway_write(
        uuid4(),
        uuid4(),
        feature=feature,
        operation=operation,
        payload={},
        perform=lambda _gw, _adapter: None,  # type: ignore[arg-type,return-value]
    )
    return staged


@pytest.mark.parametrize("vendor", ["opnsense", "pfsense", "mikrotik"])
@pytest.mark.parametrize("feature", ["nat.port_forward", "wireguard.peer", "alias", "ids.settings"])
@pytest.mark.parametrize("operation", ["create", "update"])
async def test_untranslated_writes_are_paused(monkeypatch, vendor, feature, operation) -> None:
    with pytest.raises(HTTPException) as refused:
        await _write(monkeypatch, vendor, feature, operation)
    assert refused.value.status_code == 501 and "paused" in str(refused.value.detail)


@pytest.mark.parametrize(
    ("feature", "operation"),
    [
        ("firewall_rule", "create"),
        ("firewall_rule", "update"),
        ("nat.port_forward", "delete"),
        ("wireguard.peer", "delete"),
        ("backup.revert", "update"),
        ("ids.rule", "update"),
    ],
)
async def test_rules_deletes_and_actions_still_reach_staging(
    monkeypatch, feature, operation
) -> None:
    assert await _write(monkeypatch, "opnsense", feature, operation) == [f"gateway.{feature}"]
