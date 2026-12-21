# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The gateway page's ping and log reads reach every gateway vendor's adapter.

The service called ``run_ping(host, count)``; MikroTik and pfSense take the count in
``**kwargs``, so the page's ping answered 500 on both (lab, 2026-12-06). MikroTik's
``get_system_log()`` took no limit (500 again) and it had no ``get_firewall_log``. Each
case binds the service's call to the real adapter class's signature, as Python does on
the call.
"""

from __future__ import annotations

import inspect
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.adapters.base import AdapterResult
from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.openwrt.adapter import OpenWRTAdapter
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.pfsense.adapter import PfSenseAdapter
from app.modules.firewall.gateway_service import GatewayLogReadError, GatewayService
from app.modules.firewall.models import GatewayVendor

ADAPTERS: dict[str, type] = {
    "opnsense": OPNsenseAdapter,
    "pfsense": PfSenseAdapter,
    "mikrotik": MikroTikAdapter,
    "openwrt": OpenWRTAdapter,
}


def test_every_gateway_vendor_is_covered() -> None:
    assert set(ADAPTERS) == {vendor.value for vendor in GatewayVendor}


class _Probe:
    """Stands in for one vendor's adapter with that adapter's own signatures."""

    def __init__(self, cls: type, answer: AdapterResult | None = None) -> None:
        self.cls = cls
        self.answer = answer
        self.calls: dict[str, dict[str, Any]] = {}

    def _bind(self, name: str, *args: Any, **kwargs: Any) -> None:
        # Own methods only: BaseAdapter's __getattr__ would answer any name.
        assert name in vars(self.cls), f"{self.cls.__name__} has no {name}"
        bound = inspect.signature(getattr(self.cls, name)).bind(self, *args, **kwargs)
        given = dict(bound.arguments)
        given.update(given.pop("kwargs", {}))
        self.calls[name] = given

    async def run_ping(self, *args: Any, **kwargs: Any) -> AdapterResult:
        self._bind("run_ping", *args, **kwargs)
        return self.answer or AdapterResult.ok(data={"target": args[0]})

    async def get_system_log(self, *args: Any, **kwargs: Any) -> AdapterResult:
        self._bind("get_system_log", *args, **kwargs)
        return self.answer or AdapterResult.ok(data=[{"message": "system"}])

    async def get_firewall_log(self, *args: Any, **kwargs: Any) -> AdapterResult:
        self._bind("get_firewall_log", *args, **kwargs)
        return self.answer or AdapterResult.ok(data=[{"message": "firewall"}])


def _service(vendor: str, probe: _Probe, monkeypatch: pytest.MonkeyPatch) -> GatewayService:
    class _Ctx:
        async def __aenter__(self) -> tuple[Any, Any]:
            return SimpleNamespace(id=uuid4(), vendor=vendor), probe

        async def __aexit__(self, *exc: Any) -> None:
            return None

    svc = GatewayService.__new__(GatewayService)

    async def adapter_for(gw_id: Any, org_id: Any) -> _Ctx:
        return _Ctx()

    monkeypatch.setattr(svc, "_adapter_for", adapter_for, raising=False)
    return svc


@pytest.mark.parametrize("vendor", sorted(ADAPTERS))
async def test_the_page_ping_reaches_the_adapter_with_its_count(vendor, monkeypatch) -> None:
    probe = _Probe(ADAPTERS[vendor])
    ping = await _service(vendor, probe, monkeypatch).run_live_ping(
        uuid4(), uuid4(), "192.0.2.10", 3
    )
    assert ping["vendor"] == vendor
    assert ping["result"] == {"target": "192.0.2.10"}
    assert probe.calls["run_ping"]["count"] == 3


@pytest.mark.parametrize("vendor", sorted(ADAPTERS))
async def test_the_page_logs_reach_the_adapter_with_their_limit(vendor, monkeypatch) -> None:
    probe = _Probe(ADAPTERS[vendor])
    svc = _service(vendor, probe, monkeypatch)
    system = await svc.get_live_system_log(uuid4(), uuid4(), 200)
    firewall = await svc.get_live_firewall_log(uuid4(), uuid4(), 200)
    assert system["logs"] == [{"message": "system"}]
    assert firewall["logs"] == [{"message": "firewall"}]
    assert probe.calls["get_system_log"]["limit"] == 200
    assert probe.calls["get_firewall_log"]["limit"] == 200


async def test_a_log_the_gateway_lacks_is_501_and_a_failed_read_502(monkeypatch) -> None:
    from fastapi import HTTPException

    from app.adapters.exceptions import CapabilityNotSupportedError

    lacks = _Probe(OPNsenseAdapter, AdapterResult.fail("no firewall log", "NOT_SUPPORTED"))
    with pytest.raises((CapabilityNotSupportedError, HTTPException)) as info:
        await _service("opnsense", lacks, monkeypatch).get_live_firewall_log(uuid4(), uuid4(), 5)
    assert getattr(info.value, "status_code", 501) == 501
    broken = _Probe(OPNsenseAdapter, AdapterResult.fail("timed out"))
    with pytest.raises(GatewayLogReadError):
        await _service("opnsense", broken, monkeypatch).get_live_system_log(uuid4(), uuid4(), 5)
