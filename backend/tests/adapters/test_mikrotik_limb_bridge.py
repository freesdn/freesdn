# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A limb's VLAN goes on the bridge the gateway's settings name (E262).

A distribution put the VLAN on the first bridge RouterOS listed, whatever the gateway's
``parent_interface`` setting said, and turned DHCP off there. On a router with a LAN and a
guest bridge that is the wrong segment half the time.

No page can set ``parent_interface``, and a brain's names a port. So with several bridges
the router's own rows decide: the bridge the named port is in, the one that has the VLAN,
the only one that carries VLANs. When it stays open the distribution's check says so,
before the brain has its VLAN, DHCP scope and alias (``vlan_placement_problem``).
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.openwrt.adapter import OpenWRTAdapter

LAN = {".id": "*B1", "name": "bridge"}
GUEST = {".id": "*B2", "name": "bridge-guest"}


def _adapter(
    bridges: list[dict[str, Any]],
    parent: str | None,
    ports: list[dict[str, Any]] | None = None,
    entries: list[dict[str, Any]] | None = None,
) -> tuple[MikroTikAdapter, Any]:
    adapter = MikroTikAdapter(host="192.0.2.1", username="admin", password="x")
    if parent is not None:
        adapter.config["parent_interface"] = parent
    api = MagicMock()
    api.get_bridge_interfaces = AsyncMock(return_value=bridges)
    api.get_bridge_ports = AsyncMock(return_value=ports or [])
    api.get_bridge_vlans = AsyncMock(return_value=entries or [])
    api.add_bridge_vlan = AsyncMock(return_value={".id": "*V9"})
    api.get_vlan_interfaces = AsyncMock(
        return_value=[
            {".id": "*V1", "name": "lan20", "vlan-id": "20", "interface": "bridge"},
            {".id": "*V2", "name": "guest20", "vlan-id": "20", "interface": "bridge-guest"},
        ]
    )
    api.get_dhcp_servers = AsyncMock(
        return_value=[
            {".id": "*S1", "name": "d1", "interface": "lan20"},
            {".id": "*S2", "name": "d2", "interface": "guest20"},
        ]
    )
    api.update_dhcp_server = AsyncMock(return_value={})
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


async def test_the_vlan_goes_on_the_bridge_the_settings_name() -> None:
    """E262: it went on ``bridge``, the first one listed."""
    adapter, api = _adapter([LAN, GUEST], "bridge-guest")
    made = await adapter.create_vlan(20, name="guest")
    assert made.success, made.error
    assert api.add_bridge_vlan.await_args.args == ("bridge-guest", "20")
    assert made.data["bridge"] == "bridge-guest"


async def test_dhcp_goes_off_on_the_bridge_the_settings_name() -> None:
    """E262: the LAN's DHCP server went off instead."""
    adapter, api = _adapter([LAN, GUEST], "bridge-guest")
    result = await adapter.suppress_dhcp(20)
    assert result.success, result.error
    api.update_dhcp_server.assert_awaited_once_with("*S2", {"disabled": "true"}, force=False)


async def test_several_bridges_and_none_named_changes_nothing() -> None:
    """E262: which one is meant cannot be told; the first one was taken. What to do is
    something the operator can do."""
    adapter, api = _adapter([LAN, GUEST], None)
    problem = await adapter.vlan_placement_problem(20)
    assert "add VLAN 20 to that bridge's VLAN table" in (problem or "")
    for result in (await adapter.create_vlan(20), await adapter.suppress_dhcp(20)):
        assert not result.success and result.error_code == "AMBIGUOUS_BRIDGE"
        assert "bridge, bridge-guest" in (result.error or "")
        assert "Nothing was" in (result.error or "")
    api.add_bridge_vlan.assert_not_awaited()
    api.update_dhcp_server.assert_not_awaited()


@pytest.mark.parametrize(
    ("bridges", "entries"),
    [
        ([LAN, GUEST], [{".id": "*E1", "bridge": "bridge-guest", "vlan-ids": "20"}]),
        ([LAN, {**GUEST, "vlan-filtering": "true"}], []),
        ([LAN], []),
    ],
    ids=["another has the VLAN", "another filters VLANs", "another is the only one"],
)
async def test_a_name_the_router_does_not_know_is_not_another_bridge(
    bridges: list[dict[str, Any]], entries: list[dict[str, Any]]
) -> None:
    """E262: the setting names a bridge that was renamed, or a port that is in none. The
    VLAN went on, and DHCP off, another bridge than the one named."""
    adapter, api = _adapter(bridges, "bridge-iot", PORTS, entries)
    problem = await adapter.vlan_placement_problem(20)
    assert "names bridge-iot" in (problem or "")
    for result in (await adapter.create_vlan(20), await adapter.suppress_dhcp(20)):
        assert not result.success and result.error_code == "AMBIGUOUS_BRIDGE"
        assert "names bridge-iot" in (result.error or "")
        assert ", ".join(b["name"] for b in bridges) in (result.error or "")
        assert "Nothing was" in (result.error or "")
    api.add_bridge_vlan.assert_not_awaited()
    api.update_dhcp_server.assert_not_awaited()


def _entry(bridge: str, tags: str, **more: str) -> dict[str, Any]:
    return {".id": f"*E{tags[:1]}{len(bridge)}", "bridge": bridge, "vlan-ids": tags, **more}


PORTS = [
    {".id": "*P1", "bridge": "bridge", "interface": "ether2"},
    {".id": "*P2", "bridge": "bridge-guest", "interface": "ether3"},
]


@pytest.mark.parametrize(
    ("bridges", "parent", "ports", "entries"),
    [
        ([LAN, GUEST], "ether3", PORTS, []),
        ([LAN, {**GUEST, "vlan-filtering": "true"}], None, [], []),
        ([LAN, GUEST], None, [], [_entry("bridge-guest", "30-40")]),
        (
            [LAN, GUEST],
            None,
            [],
            [_entry("bridge-guest", "30"), _entry("bridge", "1", dynamic="true")],
        ),
        (
            [{**LAN, "vlan-filtering": "true"}, {**GUEST, "vlan-filtering": "true"}],
            None,
            [],
            [_entry("bridge", "30"), _entry("bridge-guest", "10,20")],
        ),
    ],
    ids=[
        "the named port is in it",
        "it filters VLANs",
        "it carries others",
        "the other has only RouterOS's own entry",
        "it has this one",
    ],
)
async def test_the_router_says_which_bridge(
    bridges: list[dict[str, Any]],
    parent: str | None,
    ports: list[dict[str, Any]],
    entries: list[dict[str, Any]],
) -> None:
    """E262: refused, after the brain had been written, with a setting no page has."""
    adapter, api = _adapter(bridges, parent, ports, entries)
    made = await adapter.create_vlan(20)
    assert made.success, made.error
    assert made.data["bridge"] == "bridge-guest"
    assert (await adapter.suppress_dhcp(20)).success
    api.update_dhcp_server.assert_awaited_once_with("*S2", {"disabled": "true"}, force=False)
    assert await adapter.vlan_placement_problem(20) is None


async def test_the_check_before_the_first_write_says_what_it_could_not_read() -> None:
    """E262: a list that was not read is not "no problem", and the check writes nothing."""
    adapter, api = _adapter([LAN, GUEST], None)
    api.get_bridge_vlans = AsyncMock(side_effect=TimeoutError("192.0.2.1 did not answer"))
    problem = await adapter.vlan_placement_problem(20) or ""
    assert "could not be read (TimeoutError)" in problem and "192.0.2.1" not in problem
    api.add_bridge_vlan.assert_not_awaited()


@pytest.mark.parametrize("bridges", [[], [LAN]])
async def test_one_bridge_or_none_is_no_problem(bridges: list[dict[str, Any]]) -> None:
    adapter, _ = _adapter(bridges, None)
    assert await adapter.vlan_placement_problem(20) is None


@pytest.mark.parametrize("parent", [None, "bridge", "ether2"])
async def test_the_only_bridge_is_the_limb_s(parent: str | None) -> None:
    """A router with one bridge works as before, also where the setting names a port of
    it."""
    adapter, api = _adapter([LAN], parent, PORTS[:1])
    assert (await adapter.create_vlan(20)).success
    assert api.add_bridge_vlan.await_args.args == ("bridge", "20")


def test_only_an_adapter_that_can_tell_has_the_check() -> None:
    """The base adapter answers any ``create_*`` name with a refusal of its own, so a
    distribution that asks whether the check is there must be told no for the others."""
    assert hasattr(MikroTikAdapter, "vlan_placement_problem")
    assert not hasattr(OpenWRTAdapter("192.0.2.1", "root", "x"), "vlan_placement_problem")
