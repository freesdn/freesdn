# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E682: whether an adapter has a method, asked of the real adapters.

``BaseAdapter`` answers a missing ``get_*``, ``apply_*``... with a stub that says
NOT_SUPPORTED, so ``hasattr`` and ``getattr(adapter, name, None)`` found every method on
every vendor's adapter.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.openwrt.adapter import OpenWRTAdapter
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.pfsense.adapter import PfSenseAdapter
from app.services.controller_sync import _ReplayAdapter
from app.services.device_writes import adapter_has

LOAD = "apply_firewall_changes"


@pytest.mark.parametrize(
    ("cls", "loads"),
    [
        (OPNsenseAdapter, True),
        (OpenWRTAdapter, True),
        (MikroTikAdapter, False),
        (PfSenseAdapter, False),
    ],
)
def test_only_the_vendors_with_a_load_step_have_one(cls: type, loads: bool) -> None:
    adapter = cls.__new__(cls)
    assert hasattr(adapter, LOAD), "the base adapter's stub"
    assert adapter_has(adapter, LOAD) is loads


def test_what_stands_in_for_an_adapter_is_taken_at_its_word() -> None:
    replaced = MikroTikAdapter.__new__(MikroTikAdapter)
    replaced.apply_firewall_changes = AsyncMock()
    for double in (replaced, MagicMock(), SimpleNamespace(apply_firewall_changes=AsyncMock())):
        assert adapter_has(double, LOAD)
    assert not adapter_has(SimpleNamespace(), LOAD)

    replay = _ReplayAdapter({}, {"get_vlans"})
    assert adapter_has(replay, "get_vlans") and not adapter_has(replay, "get_ssids")
