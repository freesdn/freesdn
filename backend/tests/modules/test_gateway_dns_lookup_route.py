# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E121: ``POST /gateway/diagnostics/dns-lookup`` answers on every vendor.

The route passed a record type, which OPNsense's and OpenWrt's lookups do not take: a
TypeError, so a 500, on both.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import create_autospec
from uuid import uuid4

import pytest

from app.adapters.base import AdapterResult
from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.openwrt.adapter import OpenWRTAdapter
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.pfsense.adapter import PfSenseAdapter
from app.modules.gateway.api import passthrough_api


@pytest.mark.parametrize(
    "vendor", [MikroTikAdapter, OpenWRTAdapter, OPNsenseAdapter, PfSenseAdapter]
)
async def test_a_lookup_reaches_the_gateway(monkeypatch, vendor: type) -> None:
    # The adapter's own signature, checked on the call.
    lookup = create_autospec(vendor, instance=True).run_dns_lookup
    lookup.return_value = AdapterResult.ok(data={"answer": "192.0.2.53"})

    class _Box:
        run_dns_lookup = staticmethod(lookup)

        async def __aenter__(self) -> Any:
            return self

        async def __aexit__(self, *_exc: Any) -> bool:
            return False

    async def gateway(*_args: Any, **_kwargs: Any) -> Any:
        return SimpleNamespace(id=uuid4())

    monkeypatch.setattr(passthrough_api, "get_gateway", gateway)
    monkeypatch.setattr(passthrough_api, "build_adapter", lambda _gw: _Box())

    body = passthrough_api.DNSLookupRequest(
        gateway_id=uuid4(), hostname="ns.example", record_type="AAAA"
    )
    reply = await passthrough_api.dns_lookup(body, SimpleNamespace(organization_id=uuid4()), None)

    assert reply == {"answer": "192.0.2.53"}
    lookup.assert_awaited_once_with("ns.example")
