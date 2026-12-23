# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E527: a new DHCP scope gets the same lease time from every vendor.

A distribution sends a lease time of None for a VLAN nobody set one on. A scope that is
there keeps its own; a new one gets the day the VLAN page shows, not the router's default
(30 minutes on RouterOS, 12 hours on OpenWrt, 2 hours on pfSense).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from app.adapters.apply_context import apply_window
from tests.adapters import test_mikrotik_dhcp_scope_answers as mikrotik
from tests.adapters import test_openwrt_dhcp_scope_answers as openwrt
from tests.adapters import test_opnsense_scope_of_freesdn_changed as opnsense
from tests.adapters import test_pfsense_v2_contract as pfsense

NOBODY_SET: dict[str, Any] = {"dns_servers": None, "domain_name": None, "lease_time": None}


async def _on_mikrotik() -> tuple[Any, Any]:
    adapter, api = mikrotik._adapter(pools=[], networks=[])
    result = await mikrotik._create(adapter, **NOBODY_SET)
    return result, api.add_dhcp_server.await_args.args[0]["lease-time"]


async def _on_openwrt() -> tuple[Any, Any]:
    box = openwrt._Fw4Box()
    with apply_window():
        adapter = await openwrt._vlan40(box)
        result = await adapter.create_dhcp_scope(**openwrt._SCOPE, **NOBODY_SET)
    return result, box.config["dhcp"][openwrt.SECTION]["leasetime"]


async def _on_pfsense() -> tuple[Any, Any]:
    box = pfsense._lab_box()
    box.indexed["/interface/vlans"] = [pfsense._vlan("igb1", 100)]
    box.keyed["/interfaces"]["opt1"] = pfsense._iface("igb1.100", "Guest_WiFi")
    result = await pfsense.make_adapter(box).create_dhcp_scope(
        "vlan100", "10.100.0.10", "10.100.0.200", **NOBODY_SET
    )
    return result, box.last("POST", "/services/dhcp_server").body["defaultleasetime"]


async def _on_opnsense(kea: bool) -> tuple[Any, Any]:
    api = opnsense._Api(kea_on=kea, dnsmasq_on=not kea)
    result = await opnsense._adapter(api).create_dhcp_scope(
        "opt1", "198.18.98.100", "198.18.98.200", gateway="198.18.98.1", **NOBODY_SET
    )
    return result, api.writes[0][1]["valid_lifetime" if kea else "lease_time"]


@pytest.mark.parametrize(
    ("create", "a_day"),
    [
        (_on_mikrotik, "24h"),
        (_on_openwrt, "24h"),
        (_on_pfsense, 86400),
        (lambda: _on_opnsense(kea=True), "86400"),
        (lambda: _on_opnsense(kea=False), "86400"),
    ],
    ids=["mikrotik", "openwrt", "pfsense", "opnsense-kea", "opnsense-dnsmasq"],
)
async def test_a_new_scope_nobody_set_a_lease_time_on_gets_a_day(
    monkeypatch: pytest.MonkeyPatch,
    create: Callable[[], Awaitable[tuple[Any, Any]]],
    a_day: Any,
) -> None:
    for vendor in ("openwrt", "pfsense"):
        monkeypatch.setattr(f"app.adapters.{vendor}.client._is_adapter_read_only", lambda: False)

    result, lease = await create()

    assert result.success, result.error
    assert lease == a_day
