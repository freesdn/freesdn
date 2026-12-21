# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A gateway limb is written with a method every real gateway adapter has.

The reconciliation lane wrote a gateway limb with ``create_vlan_device``, which no
production adapter implements, so its preflight refused every gateway limb; the tests
used a fake that had the method (gate 10 follow-up). It now calls ``create_vlan``,
the limb entrypoint the distribution engine uses. These check the real classes.
"""

from __future__ import annotations

import inspect

import pytest

from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.openwrt.adapter import OpenWRTAdapter
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.pfsense.adapter import PfSenseAdapter
from app.services.device_writes import adapter_implements

GATEWAYS = [OPNsenseAdapter, PfSenseAdapter, MikroTikAdapter, OpenWRTAdapter]


@pytest.mark.parametrize("cls", GATEWAYS, ids=lambda c: c.__name__)
def test_every_gateway_adapter_takes_the_limb_call(cls) -> None:
    adapter = cls.__new__(cls)
    assert adapter_implements(adapter, "create_vlan")
    # The lane calls create_vlan(vlan_id=..., name=...).
    inspect.signature(cls.create_vlan).bind(adapter, vlan_id=30, name="guests")


def test_the_lane_calls_only_what_the_adapters_have() -> None:
    from app.modules.gateway.services import reconciliation_service

    source = inspect.getsource(reconciliation_service.ReconciliationService._gateway_limb_member)
    assert "create_vlan_device" not in source.replace("``create_vlan_device``", "")
    for cls in GATEWAYS:
        assert not adapter_implements(cls.__new__(cls), "create_vlan_device")
