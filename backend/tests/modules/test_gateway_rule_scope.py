# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A rule pushed from the gateway API is never wider on the device than asked.

MikroTik: the translation dropped the source port and the interface, so a rule
for one source port on one interface matched every port on every interface,
and ``chain`` came through as None (the API body always carries it). OpenWrt:
the rule reached UCI in the API's own names (``action``, ``source_address``
...), which fw4 does not read; an fw4 rule goes between zones, which the form
does not have, so the write is refused before anything is staged.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.modules.firewall.gateway_service import GatewayService
from app.modules.firewall.schemas import GatewayRulePushRequest


def _rule(**fields: Any) -> dict[str, Any]:
    return GatewayRulePushRequest(action="allow", **fields).model_dump()


def test_mikrotik_keeps_the_source_port_and_interface() -> None:
    body = GatewayService._translate_rule_to_vendor(
        "mikrotik",
        _rule(
            protocol="tcp",
            source_address="192.0.2.0/24",
            source_port="1024",
            dest_address="198.51.100.10",
            dest_port="443",
            interface="ether1",
        ),
    )
    assert body["chain"] == "forward"
    assert (body["src-address"], body["src-port"]) == ("192.0.2.0/24", "1024")
    assert (body["dst-address"], body["dst-port"]) == ("198.51.100.10", "443")
    assert body["in-interface"] == "ether1"
    assert "out-interface" not in body


@pytest.mark.parametrize(("chain", "key"), [("input", "in-interface"), ("output", "out-interface")])
def test_mikrotik_interface_follows_the_chain(chain: str, key: str) -> None:
    body = GatewayService._translate_rule_to_vendor(
        "mikrotik", _rule(chain=chain, interface="bridge")
    )
    assert body["chain"] == chain
    assert body[key] == "bridge"


def test_mikrotik_rule_without_restrictions_stays_without_them() -> None:
    body = GatewayService._translate_rule_to_vendor("mikrotik", _rule())
    assert not {"src-port", "in-interface", "out-interface", "src-address"} & set(body)


def _service(monkeypatch, vendor: str) -> tuple[GatewayService, list[str]]:
    service = GatewayService(db=None)  # type: ignore[arg-type]
    writes: list[str] = []

    async def get_gw(*_a: Any) -> Any:
        return SimpleNamespace(id=uuid4(), vendor=vendor)

    async def gateway_write(*_a: Any, operation: str, **_kw: Any) -> Any:
        writes.append(operation)
        return SimpleNamespace(success=True, data={}, error=None, message="ok")

    monkeypatch.setattr(service, "_get_gw", get_gw)
    monkeypatch.setattr(service, "_gateway_write", gateway_write)
    monkeypatch.setattr(service, "_write_result", lambda _result: {"success": True})
    return service, writes


@pytest.mark.parametrize("method", ["push", "update"])
async def test_openwrt_rules_are_refused_before_staging(monkeypatch, method: str) -> None:
    service, writes = _service(monkeypatch, "openwrt")
    with pytest.raises(HTTPException) as refused:
        if method == "push":
            await service.push_firewall_rule(uuid4(), uuid4(), _rule())
        else:
            await service.update_live_firewall_rule(uuid4(), uuid4(), "cfg0a", _rule())
    assert refused.value.status_code == 501
    assert "zones" in str(refused.value.detail)
    assert writes == []


@pytest.mark.parametrize("vendor", ["opnsense", "pfsense", "mikrotik"])
async def test_other_vendors_still_write(monkeypatch, vendor: str) -> None:
    service, writes = _service(monkeypatch, vendor)
    await service.update_live_firewall_rule(uuid4(), uuid4(), "r-1", _rule())
    assert writes == ["update"]
