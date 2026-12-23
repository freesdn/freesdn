# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A distribution create that meets what the device already has says so.

Undoing a VLAN distribution deletes what its steps created; a step whose device already
had the VLAN, DHCP scope or alias reports ``already_existed`` and its undo leaves it in
place. pfSense, MikroTik and OpenWrt said "already exists" only in words (or OpenWrt's
own ``existing``), which the engine did not read; MikroTik's limb VLAN added a bridge
entry beside one that carried the tag, its alias merged into the router's list, pfSense
replaced a running DHCP server's range, and OpenWrt added a second DHCP section for an
interface. Checked on the lab boxes 2026-12-07 (CHR 7.25.2, pfSense 2.8.1, OpenWrt
25.12.6, OPNsense 26.7): each create twice, the second ``already_existed``; the refusals
changed nothing.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.adapters.base import AdapterResult, already_existed, same_addresses
from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.mikrotik.client import MikroTikAPIError
from app.adapters.openwrt.adapter import OpenWRTAdapter
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.pfsense.adapter import PfSenseAdapter


def test_the_flag_is_read_from_the_data_only() -> None:
    assert already_existed(AdapterResult.ok({"already_existed": True}))
    assert already_existed(AdapterResult.ok({"existing": True}))  # OpenWrt before 27.01
    assert not already_existed(AdapterResult.ok({"existing": {"tag": 10}}))  # a row, not a flag
    assert not already_existed(AdapterResult.ok(None, message="VLAN 10 already exists"))
    assert not already_existed(AdapterResult.ok({"already_existed": "yes"}))
    assert not already_existed(None)


# ─── MikroTik limb VLAN: the bridge's entries ──────────────────────────────────


def _mikrotik(entries: list[dict[str, Any]]) -> tuple[MikroTikAdapter, MagicMock]:
    adapter = MikroTikAdapter(host="192.0.2.1", username="admin", password="x")
    api = MagicMock()
    api.get_bridge_interfaces = AsyncMock(return_value=[{"name": "bridge1"}])
    api.get_bridge_vlans = AsyncMock(return_value=entries)
    api.add_bridge_vlan = AsyncMock(return_value={".id": "*9"})
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


@pytest.mark.parametrize("spec", ["20", "10,20,30", "15-25"])
async def test_a_bridge_entry_that_carries_the_tag_is_left_alone(spec: str) -> None:
    adapter, api = _mikrotik([{"bridge": "bridge1", "vlan-ids": spec, ".id": "*1"}])
    result = await adapter.create_vlan(20, name="guest")
    assert result.success and result.data["already_existed"] is True
    assert result.data["matched_spec"] == spec
    api.add_bridge_vlan.assert_not_awaited()


async def test_the_tag_on_another_bridge_does_not_count() -> None:
    adapter, api = _mikrotik([{"bridge": "bridge2", "vlan-ids": "20", ".id": "*1"}])
    result = await adapter.create_vlan(20, name="guest")
    assert result.success and not result.data.get("already_existed")
    api.add_bridge_vlan.assert_awaited_once()
    assert api.add_bridge_vlan.await_args.args == ("bridge1", "20")


async def test_a_failed_listing_creates_nothing() -> None:
    adapter, api = _mikrotik([])
    api.get_bridge_vlans.side_effect = MikroTikAPIError("timeout")
    result = await adapter.create_vlan(20)
    assert not result.success
    api.add_bridge_vlan.assert_not_awaited()


async def test_a_tag_that_is_not_one_creates_nothing() -> None:
    adapter, api = _mikrotik([])
    result = await adapter.create_vlan("guest")  # type: ignore[arg-type]
    assert not result.success and result.error_code == "INVALID_IDENTIFIER"
    api.add_bridge_vlan.assert_not_awaited()


# ─── OpenWrt DHCP scope: the router's dhcp sections ───────────────────────────


def _openwrt(sections: dict[str, Any]) -> tuple[OpenWRTAdapter, MagicMock]:
    adapter = OpenWRTAdapter("192.0.2.1", "root", "x")
    api = MagicMock()

    async def get_all(config: str) -> dict[str, Any]:
        return {"values": sections if config == "dhcp" else {}}

    api.uci_get_all = AsyncMock(side_effect=get_all)
    for name in ("uci_add", "uci_commit", "restart_service", "uci_revert"):
        setattr(api, name, AsyncMock(return_value={}))
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


#: 10.20.0.100-10.20.0.150 in 10.20.0.0/24 is dnsmasq's start 100, limit 51.
_SCOPE = {".type": "dhcp", "interface": "vlan20", "start": "100", "limit": "51"}


@pytest.mark.parametrize(
    ("sections", "outcome"),
    [
        ({"dhcp_vlan20": _SCOPE}, "existed"),
        ({"guest": _SCOPE}, "existed"),  # the operator's own name for it
        ({"dhcp_vlan20": {**_SCOPE, "ignore": "1"}}, "refused"),  # DHCP off there
        # Off the other way the scope reader counts it off.
        ({"dhcp_vlan20": {**_SCOPE, "dhcpv4": "disabled"}}, "refused"),
        ({"dhcp_vlan20": {**_SCOPE, "dhcpv4": "Disabled"}}, "refused"),
        ({"dhcp_vlan20": {**_SCOPE, "dhcpv4": "server"}}, "existed"),
        # UCI's other true spellings of ignore, and leases to static hosts only.
        ({"dhcp_vlan20": {**_SCOPE, "ignore": "yes"}}, "refused"),
        ({"dhcp_vlan20": {**_SCOPE, "ignore": "on"}}, "refused"),
        ({"dhcp_vlan20": {**_SCOPE, "ignore": "true"}}, "refused"),
        ({"dhcp_vlan20": {**_SCOPE, "ignore": "0"}}, "existed"),
        ({"dhcp_vlan20": {**_SCOPE, "dynamicdhcp": "0"}}, "refused"),
        ({"dhcp_vlan20": {**_SCOPE, "dynamicdhcp": "off"}}, "refused"),
        ({"dhcp_vlan20": {**_SCOPE, "dynamicdhcp": "1"}}, "existed"),
        ({"dhcp_vlan20": {**_SCOPE, "start": "50"}}, "refused"),
        ({"a": _SCOPE, "b": _SCOPE}, "refused"),
        ({"lan": {**_SCOPE, "interface": "lan"}}, "created"),
        # FreeSDN's name serving another interface, or none, is not this VLAN's scope
        # (G10-14: it was taken for it when its offsets matched).
        ({"dhcp_vlan20": {**_SCOPE, "interface": "lan"}}, "refused"),
        ({"dhcp_vlan20": {k: v for k, v in _SCOPE.items() if k != "interface"}}, "refused"),
    ],
)
async def test_an_openwrt_scope_meets_the_routers_sections(
    sections: dict[str, Any], outcome: str
) -> None:
    adapter, api = _openwrt(sections)
    result = await adapter.create_dhcp_scope(
        "vlan20", "10.20.0.100", "10.20.0.150", subnet="10.20.0.0/24"
    )
    if outcome == "existed":
        assert result.success and result.data["already_existed"] is True
    elif outcome == "refused":
        assert not result.success and result.error_code == "DHCP_EXISTS"
    else:
        assert result.success and not result.data.get("already_existed")
        assert api.uci_add.await_args.kwargs["name"] == "dhcp_vlan20"
    if outcome != "created":
        api.uci_add.assert_not_awaited()
        api.uci_commit.assert_not_awaited()
        api.uci_revert.assert_not_awaited()
        api.restart_service.assert_not_awaited()


# ─── Aliases: one of this name is there already ───────────────────────────────
# A retried distribution runs ``create_alias`` again for the alias its first run
# made: OPNsense, pfSense and OpenWrt refused the name, so the retry stopped there.
# The same entries are reported, other entries refused, nothing changed.

MEMBERS = ["10.40.0.0/24", "192.0.2.10"]


def test_addresses_compare_in_one_form() -> None:
    assert same_addresses("10.40.0.0/24\n192.0.2.10/32", MEMBERS)
    assert same_addresses("192.0.2.10,10.40.0.0/24", MEMBERS)
    assert same_addresses(["10.40.0.7/24", "192.0.2.10"], MEMBERS)  # a network, as written
    assert not same_addresses("10.40.0.0/24", MEMBERS)
    assert not same_addresses(None, MEMBERS)


def _opnsense(rows: list[dict[str, Any]]) -> tuple[OPNsenseAdapter, MagicMock]:
    adapter = OPNsenseAdapter(host="192.0.2.1", username="k", password="s")
    api = MagicMock()
    api.get_aliases = AsyncMock(return_value={"rows": rows})
    api.add_alias = AsyncMock(return_value={"result": "saved", "uuid": "u1"})
    api.config_restore_point = AsyncMock(return_value=None)
    api.apply_alias_changes = AsyncMock(return_value={})
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


def _pfsense(rows: list[dict[str, Any]]) -> tuple[PfSenseAdapter, MagicMock]:
    adapter = PfSenseAdapter(host="192.0.2.1", username="k", password="s")
    api = MagicMock()
    api.get_aliases = AsyncMock(return_value=rows)
    api.add_alias = AsyncMock(return_value={"id": 3})
    api.apply_firewall_changes = AsyncMock(return_value={})
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


def _openwrt_sets(sets: dict[str, Any]) -> tuple[OpenWRTAdapter, MagicMock]:
    adapter = OpenWRTAdapter("192.0.2.1", "root", "x")
    api = MagicMock()

    async def get_all(config: str) -> dict[str, Any]:
        return {"values": sets if config == "firewall" else {}}

    api.uci_get_all = AsyncMock(side_effect=get_all)
    for name in ("uci_add", "uci_commit", "restart_service", "uci_revert"):
        setattr(api, name, AsyncMock(return_value={}))
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


_NAME = "FreeSdn_VLAN40_net"


@pytest.mark.parametrize(
    ("there", "outcome"),
    [
        ({"name": _NAME, "enabled": "1", "content": "10.40.0.0/24\n192.0.2.10"}, "existed"),
        ({"name": _NAME, "enabled": "1", "content": "10.40.0.0/24,192.0.2.10"}, "existed"),
        ({"name": _NAME, "enabled": "1", "content": "10.41.0.0/24"}, "refused"),
        ({"name": _NAME, "enabled": "0", "content": "10.40.0.0/24\n192.0.2.10"}, "refused"),
        ({"name": "FreeSdn_VLAN40_net_old", "enabled": "1", "content": "x"}, "created"),
    ],
)
async def test_an_opnsense_alias_meets_the_one_there(there: dict[str, Any], outcome: str) -> None:
    adapter, api = _opnsense([there])
    result = await adapter.create_alias(name=_NAME, type="network", members=MEMBERS)
    _check(result, outcome, api.add_alias)


@pytest.mark.parametrize(
    ("there", "outcome"),
    [
        ({"name": _NAME, "address": ["192.0.2.10/32", "10.40.0.0/24"]}, "existed"),
        ({"name": _NAME, "address": ["10.41.0.0/24"]}, "refused"),
        ({"name": "other", "address": MEMBERS}, "created"),
    ],
)
async def test_a_pfsense_alias_meets_the_one_there(there: dict[str, Any], outcome: str) -> None:
    adapter, api = _pfsense([there])
    result = await adapter.create_alias(name=_NAME, type="network", members=MEMBERS)
    _check(result, outcome, api.add_alias)


@pytest.mark.parametrize(
    ("there", "outcome"),
    [
        ({"s1": {".type": "ipset", "name": _NAME, "entry": MEMBERS}}, "existed"),
        ({"s1": {".type": "ipset", "name": _NAME, "entry": ["10.41.0.0/24"]}}, "refused"),
        ({"s1": {".type": "ipset", "name": _NAME, "entry": MEMBERS, "enabled": "0"}}, "refused"),
        (
            {
                "s1": {".type": "ipset", "name": _NAME, "entry": MEMBERS},
                "s2": {".type": "ipset", "name": _NAME, "entry": MEMBERS},
            },
            "refused",
        ),
        ({"s1": {".type": "ipset", "name": "other", "entry": MEMBERS}}, "created"),
    ],
)
async def test_an_openwrt_set_meets_the_one_there(there: dict[str, Any], outcome: str) -> None:
    adapter, api = _openwrt_sets(there)
    result = await adapter.create_alias(name=_NAME, type="network", members=MEMBERS)
    _check(result, outcome, api.uci_add)


def _check(result: AdapterResult, outcome: str, add: AsyncMock) -> None:
    if outcome == "existed":
        assert result.success and already_existed(result)
        add.assert_not_awaited()
    elif outcome == "refused":
        assert not result.success and result.error_code == "ALIAS_EXISTS"
        add.assert_not_awaited()
    else:
        assert result.success and not already_existed(result)
        add.assert_awaited_once()


# the create read an
# empty or unreadable bridge listing as "no bridge" and made an L3 interface, and a
# bridge VLAN row it could not read as "not this VLAN" and added a second entry.


@pytest.mark.parametrize("listing", [{}, [{"name": " "}], [{}]], ids=["empty", "blank", "none"])
async def test_an_unreadable_bridge_listing_makes_no_l3_interface(listing: Any) -> None:
    adapter = MikroTikAdapter(host="192.0.2.1", username="admin", password="x")
    api = MagicMock()
    api.get_bridge_interfaces = AsyncMock(return_value=listing)
    api.get_vlan_interfaces = AsyncMock(return_value=[])
    api.add_vlan_interface = AsyncMock(return_value={".id": "*B"})
    adapter._api = api  # type: ignore[assignment]

    result = await adapter.create_vlan(20, parent_if="ether1")

    assert not result.success
    api.add_vlan_interface.assert_not_awaited()


@pytest.mark.parametrize(
    "row",
    [
        {".id": "*1", "vlan-ids": "20"},
        {".id": "*1", "bridge": "bridge1", "vlan-ids": "2 0"},
        {"bridge": "bridge1", "vlan-ids": "20"},
    ],
    ids=["no bridge", "unreadable list", "no id"],
)
async def test_a_bridge_vlan_row_it_cannot_read_adds_nothing(row: dict[str, Any]) -> None:
    adapter, api = _mikrotik([row])

    result = await adapter.create_vlan(20, name="guest")

    assert not result.success
    api.add_bridge_vlan.assert_not_awaited()
