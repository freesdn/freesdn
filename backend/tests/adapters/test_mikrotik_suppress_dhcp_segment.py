# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Turning DHCP off for a limb's VLAN leaves another segment's server alone (G10-7).

A MikroTik limb with a bridge gets the VLAN on that bridge (``create_vlan``; with several,
on the one the gateway's ``parent_interface`` names, ``test_mikrotik_limb_bridge``). Its
DHCP suppression took the one VLAN interface carrying the tag, wherever it was: an L3
interface with that tag on another bridge (another segment, which only shares the
number) had its DHCP server turned off. Only an interface on the limb's bridge is the
VLAN's now; a router without a bridge keeps its one interface (``create_vlan`` puts the
VLAN there), and a listing it cannot read changes nothing.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.modules.gateway.schemas import DistributionStepResult
from app.modules.gateway.services.distribution_service import (
    DistributionError,
    DistributionService,
)

BRIDGE = {".id": "*B1", "name": "bridge"}
OTHER = {".id": "*B2", "name": "bridge-guest"}


def _vlan(row_id: str, parent: str | None) -> dict[str, Any]:
    row = {".id": row_id, "name": f"vlan20-{row_id[1:]}", "vlan-id": "20"}
    if parent is not None:
        row["interface"] = parent
    return row


def _server(row_id: str, interface: str) -> dict[str, str]:
    return {".id": row_id, "name": f"dhcp{row_id[1:]}", "interface": interface}


def _adapter(
    bridges: Any, vlans: list[dict[str, Any]], servers: list[dict[str, str]]
) -> tuple[MikroTikAdapter, MagicMock]:
    adapter = MikroTikAdapter(host="192.0.2.1", username="admin", password="x")
    api = MagicMock()
    api.get_bridge_interfaces = AsyncMock(return_value=bridges)
    api.get_vlan_interfaces = AsyncMock(return_value=vlans)
    api.get_dhcp_servers = AsyncMock(return_value=servers)
    api.update_dhcp_server = AsyncMock(return_value={})
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


async def test_a_server_on_another_bridge_is_left_alone() -> None:
    adapter, api = _adapter(
        [BRIDGE, OTHER], [_vlan("*V1", "bridge-guest")], [_server("*S1", "vlan20-V1")]
    )
    adapter.config["parent_interface"] = "bridge"

    result = await adapter.suppress_dhcp(20)

    assert result.success, result.error
    assert "another segment" in (result.message or "")
    api.update_dhcp_server.assert_not_awaited()


async def test_the_server_on_the_limb_s_bridge_is_turned_off() -> None:
    adapter, api = _adapter(
        [BRIDGE, OTHER],
        [_vlan("*V1", "bridge-guest"), _vlan("*V2", "bridge")],
        [_server("*S1", "vlan20-V1"), _server("*S2", "vlan20-V2")],
    )
    adapter.config["parent_interface"] = "bridge"

    result = await adapter.suppress_dhcp(20)

    assert result.success, result.error
    assert result.data["interface"] == "vlan20-V2"
    api.update_dhcp_server.assert_awaited_once_with("*S2", {"disabled": "true"}, force=False)


async def test_a_router_without_a_bridge_keeps_its_one_interface() -> None:
    adapter, api = _adapter([], [_vlan("*V1", "ether2")], [_server("*S1", "vlan20-V1")])

    result = await adapter.suppress_dhcp(20)

    assert result.success, result.error
    api.update_dhcp_server.assert_awaited_once_with("*S1", {"disabled": "true"}, force=False)


@pytest.mark.parametrize(
    ("bridges", "vlans"),
    [
        pytest.param({}, [_vlan("*V1", "bridge")], id="bridge listing unreadable"),
        pytest.param([BRIDGE], [_vlan("*V1", None)], id="interface without its parent"),
        pytest.param([BRIDGE], [_vlan("*V1", " ")], id="blank parent"),
    ],
)
async def test_what_it_cannot_read_changes_nothing(bridges: Any, vlans: Any) -> None:
    adapter, api = _adapter(bridges, vlans, [_server("*S1", "vlan20-V1")])

    result = await adapter.suppress_dhcp(20)

    assert not result.success
    api.update_dhcp_server.assert_not_awaited()


# the suppression chose the first bridge again, apart from
# the create. A bridge added or removed between the two steps moved the first one: the
# server on the bridge the VLAN was made on stayed on, and another bridge's went off.


async def test_the_server_on_the_bridge_the_vlan_was_made_on_is_turned_off() -> None:
    adapter, api = _adapter(
        [OTHER, BRIDGE],  # listed in another order than when the VLAN was made
        [_vlan("*V1", "bridge-guest"), _vlan("*V2", "bridge")],
        [_server("*S1", "vlan20-V1"), _server("*S2", "vlan20-V2")],
    )

    result = await adapter.suppress_dhcp(20, bridge="bridge")

    assert result.success, result.error
    assert result.data["interface"] == "vlan20-V2"
    api.update_dhcp_server.assert_awaited_once_with("*S2", {"disabled": "true"}, force=False)


async def test_a_bridge_no_longer_on_the_router_changes_nothing() -> None:
    adapter, api = _adapter([OTHER], [_vlan("*V1", "bridge-guest")], [_server("*S1", "vlan20-V1")])

    result = await adapter.suppress_dhcp(20, bridge="bridge")

    assert not result.success
    assert "no longer on the router" in (result.error or "")
    api.update_dhcp_server.assert_not_awaited()


# a router without a bridge has the VLAN on an L3
# interface. A bridge added before the suppression, with its own VLAN interface and
# server, was taken for the VLAN's.


async def test_the_server_on_the_interface_the_vlan_was_made_on_is_turned_off() -> None:
    adapter, api = _adapter(
        [BRIDGE],  # added after the VLAN was made on ether2
        [_vlan("*V1", "ether2"), _vlan("*V2", "bridge")],
        [_server("*S1", "vlan20-V1"), _server("*S2", "vlan20-V2")],
    )

    result = await adapter.suppress_dhcp(20, interface_id="*V1")

    assert result.success, result.error
    assert result.data["interface"] == "vlan20-V1"
    api.update_dhcp_server.assert_awaited_once_with("*S1", {"disabled": "true"}, force=False)


async def test_an_interface_no_longer_on_the_router_changes_nothing() -> None:
    adapter, api = _adapter([BRIDGE], [_vlan("*V2", "bridge")], [_server("*S2", "vlan20-V2")])

    result = await adapter.suppress_dhcp(20, interface_id="*V1")

    assert not result.success
    assert "no longer on the router" in (result.error or "")
    api.update_dhcp_server.assert_not_awaited()


# a create on a router without a bridge took any interface with
# the tag for the VLAN, on whatever parent; the suppression then turned off that other
# segment's DHCP server.

_ETHER2 = [{"name": "ether2", "type": "ether", "running": "true"}]


async def test_a_tag_on_another_parent_is_not_taken_for_the_vlan() -> None:
    adapter, api = _adapter([], [_vlan("*V9", "ether3")], [])
    api.get_interfaces = AsyncMock(return_value=_ETHER2)
    api.add_vlan_interface = AsyncMock()

    result = await adapter.create_vlan_interface(20)

    assert not result.success
    assert "another parent" in (result.error or "")
    api.add_vlan_interface.assert_not_awaited()


async def test_a_tag_on_the_parent_the_vlan_goes_on_is_the_vlan() -> None:
    adapter, api = _adapter([], [_vlan("*V9", "ether3"), _vlan("*V8", "ether2")], [])
    api.get_interfaces = AsyncMock(return_value=_ETHER2)

    result = await adapter.create_vlan_interface(20)

    assert result.success, result.error
    assert (result.data["id"], result.data["already_existed"]) == ("*V8", True)


async def test_without_a_bridge_an_interface_listed_without_its_parent_changes_nothing() -> None:
    """the parent check applied only with a bridge."""
    adapter, api = _adapter([], [_vlan("*V1", None)], [_server("*S1", "vlan20-V1")])

    result = await adapter.suppress_dhcp(20)

    assert not result.success
    assert "without its parent" in (result.error or "")
    api.update_dhcp_server.assert_not_awaited()


async def test_an_interface_named_by_its_id_needs_no_parent() -> None:
    adapter, api = _adapter([], [_vlan("*V1", None)], [_server("*S1", "vlan20-V1")])

    result = await adapter.suppress_dhcp(20, interface_id="*V1")

    assert result.success, result.error
    api.update_dhcp_server.assert_awaited_once_with("*S1", {"disabled": "true"}, force=False)


async def test_the_parent_the_gateway_settings_name_takes_the_vlan() -> None:
    """12-17 evening logic review (Medium): the gateway's parent_interface setting was
    dropped for RouterOS; the tag on the parent it names was taken for another segment."""
    adapter, api = _adapter([], [_vlan("*V9", "ether3")], [])
    adapter.config["parent_interface"] = "ether3"
    api.get_interfaces = AsyncMock(return_value=_ETHER2)

    result = await adapter.create_vlan_interface(20)

    assert result.success, result.error
    assert (result.data["id"], result.data["already_existed"]) == ("*V9", True)


async def test_the_dhcp_step_takes_the_tag_on_the_configured_parent() -> None:
    """12-18 review (High): VLAN 20 is ``guest`` on ether3, the parent the gateway names,
    and another segment's ``vlan20`` on ether4 shares the tag. Tier 1 took ``guest``; the
    DHCP step resolved ``vlan20`` by its name and put the scope on ether4."""
    guest = {".id": "*G", "name": "guest", "vlan-id": "20", "interface": "ether3"}
    other = {".id": "*O", "name": "vlan20", "vlan-id": "20", "interface": "ether4"}
    adapter, api = _adapter([], [guest, other], [])
    adapter.config["parent_interface"] = "ether3"
    api.get_interfaces = AsyncMock(return_value=[{"name": "vlan20"}, {"name": "guest"}])

    assert await adapter._resolve_dhcp_interface("vlan20") == "guest"


async def test_no_tag_on_the_configured_parent_changes_nothing() -> None:
    from app.adapters.mikrotik.adapter import _AmbiguousVlanError

    other = {".id": "*O", "name": "vlan20", "vlan-id": "20", "interface": "ether4"}
    adapter, api = _adapter([], [other], [])
    adapter.config["parent_interface"] = "ether3"
    api.get_interfaces = AsyncMock(return_value=[{"name": "vlan20"}])

    with pytest.raises(_AmbiguousVlanError, match="0 VLAN interfaces carry VLAN 20 on ether3"):
        await adapter._resolve_dhcp_interface("vlan20")


def _segments_sharing_vlan20() -> tuple[MikroTikAdapter, MagicMock]:
    """VLAN 20 is ``guest`` on ether3, the parent the gateway names; another segment's
    ``vlan20`` on ether4 shares the tag, and its server uses ``FreeSdn_vlan20_pool``."""
    guest = {".id": "*G", "name": "guest", "vlan-id": "20", "interface": "ether3"}
    other = {".id": "*O", "name": "vlan20", "vlan-id": "20", "interface": "ether4"}
    served = {
        ".id": "*S1",
        "name": "FreeSdn_vlan20",
        "interface": "vlan20",
        "address-pool": "FreeSdn_vlan20_pool",
    }
    adapter, api = _adapter([], [guest, other], [served])
    adapter.config["parent_interface"] = "ether3"
    api.get_interfaces = AsyncMock(return_value=[{"name": "vlan20"}, {"name": "guest"}])
    pool = {".id": "*P1", "name": "FreeSdn_vlan20_pool", "ranges": "10.40.0.10-10.40.0.20"}
    api.get_ip_pools = AsyncMock(return_value=[pool])
    network = {".id": "*N1", "address": "10.40.0.0/24", "comment": "FreeSdn managed vlan20"}
    api.get_dhcp_networks = AsyncMock(return_value=[network])
    for name in (
        "add_ip_pool",
        "update_ip_pool",
        "add_dhcp_network",
        "update_dhcp_network",
        "add_dhcp_server",
        "delete_ip_pool",
        "delete_dhcp_network",
        "delete_dhcp_server",
    ):
        setattr(api, name, AsyncMock(return_value={}))
    return adapter, api


async def test_a_scope_does_not_take_up_the_pool_another_segment_serves() -> None:
    """12-18 recheck (High): the DHCP step took ``guest``, but the pool keeps the engine's
    name; the pool of that name serving the other segment's server was taken up, and its
    range changed to this scope's."""
    adapter, api = _segments_sharing_vlan20()

    result = await adapter.create_dhcp_scope(
        "vlan20", "10.20.0.100", "10.20.0.200", subnet="10.20.0.0/24"
    )

    assert not result.success
    assert result.error_code == "AMBIGUOUS_DHCP_SERVER"
    assert "FreeSdn_vlan20_pool serves the DHCP server on vlan20" in (result.error or "")
    for name in ("add_ip_pool", "update_ip_pool", "add_dhcp_network", "add_dhcp_server"):
        getattr(api, name).assert_not_awaited()


async def test_a_removal_of_a_server_here_keeps_the_pool_it_shares() -> None:
    """12-18 (High): ``guest`` has its own server, on the pool the ``vlan20``
    segment's server uses too. The guard ran only with no server here, so the removal
    took the shared pool and the networks named ``vlan20``, the other segment's."""
    adapter, api = _segments_sharing_vlan20()
    here = {
        ".id": "*S2",
        "name": "FreeSdn_guest",
        "interface": "guest",
        "address-pool": "FreeSdn_vlan20_pool",
    }
    served = (await api.get_dhcp_servers())[0]
    api.get_dhcp_servers = AsyncMock(return_value=[served, here])

    result = await adapter.delete_dhcp_scope("vlan20")

    assert result.success, result.error
    api.delete_dhcp_server.assert_awaited_once()
    assert api.delete_dhcp_server.await_args.args[0] == "*S2"
    api.delete_ip_pool.assert_not_awaited()
    api.delete_dhcp_network.assert_not_awaited()
    assert "left alone" in (result.message or "")
    assert [d["kind"] for d in result.data["deleted"]] == ["server"]


async def _static_only_segments(
    networks: list[dict[str, str]], addresses: Any
) -> tuple[MikroTikAdapter, MagicMock]:
    """Both segments' servers are ``static-only`` (no pool): ``vlan20`` on ether4
    holds 10.40.0.1/24, ``guest`` on ether3 holds 10.20.0.1/24."""
    adapter, api = _segments_sharing_vlan20()
    served = {**(await api.get_dhcp_servers())[0], "address-pool": "static-only"}
    here = {
        ".id": "*S2",
        "name": "FreeSdn_guest",
        "interface": "guest",
        "address-pool": "static-only",
    }
    api.get_dhcp_servers = AsyncMock(return_value=[served, here])
    api.get_dhcp_networks = AsyncMock(return_value=networks)
    api.get_ip_addresses = AsyncMock(return_value=addresses)
    return adapter, api


_ADDRESSES = [
    {".id": "*A1", "address": "10.20.0.1/24", "interface": "guest"},
    {".id": "*A2", "address": "10.40.0.1/24", "interface": "vlan20"},
]
_OTHERS = {".id": "*N1", "address": "10.40.0.0/24", "comment": "FreeSdn managed vlan20"}
_GUESTS = {".id": "*N2", "address": "10.20.0.0/24", "comment": "FreeSdn managed vlan20"}


async def test_static_only_is_no_pool_another_segment_shares() -> None:
    """two servers whose ``address-pool`` is ``static-only`` (no pool) were
    read as sharing one, so removing this scope left its own DHCP networks behind and
    still reported the scope removed. its own is the one an address on
    ``guest`` lies in; the other segment's, of the same name, stays."""
    adapter, api = await _static_only_segments([_OTHERS, _GUESTS], _ADDRESSES)

    result = await adapter.delete_dhcp_scope("vlan20")

    assert result.success, result.error
    assert api.delete_dhcp_server.await_args.args[0] == "*S2"
    api.delete_dhcp_network.assert_awaited_once()
    assert api.delete_dhcp_network.await_args.args[0] == "*N2"
    assert "(*N1) were left alone" in (result.message or "")
    # ``static-only`` names no pool on the router: none is removed for it.
    api.delete_ip_pool.assert_not_awaited()


async def test_a_network_of_the_name_on_another_segment_is_left_alone() -> None:
    """(High)``guest`` on ether3 and ``vlan20`` on ether4 share tag 20 and
    no pool. Removing guest's scope took every network named ``vlan20``, the one
    ``vlan20`` on ether4 serves included."""
    adapter, api = await _static_only_segments([_OTHERS], _ADDRESSES)

    result = await adapter.delete_dhcp_scope("vlan20")

    assert result.success, result.error
    assert api.delete_dhcp_server.await_args.args[0] == "*S2"
    api.delete_dhcp_network.assert_not_awaited()
    assert "that are not the subnet of an address on guest (*N1) were left alone" in (
        result.message or ""
    )


@pytest.mark.parametrize("flag", [{"disabled": "true"}, {"invalid": "true"}, {"disabled": True}])
async def test_a_disabled_or_invalid_address_places_no_network(flag: dict[str, Any]) -> None:
    """(High)``guest`` keeps a disabled (or invalid) address from the other
    segment's subnet; it was taken as held, and the other segment's network of the same
    name was removed with this scope."""
    kept = {".id": "*A3", "address": "10.40.0.5/24", "interface": "guest", **flag}
    adapter, api = await _static_only_segments([_OTHERS, _GUESTS], [*_ADDRESSES, kept])

    result = await adapter.delete_dhcp_scope("vlan20")

    assert result.success, result.error
    api.delete_dhcp_network.assert_awaited_once()
    assert api.delete_dhcp_network.await_args.args[0] == "*N2"
    assert "(*N1) were left alone" in (result.message or "")


async def test_a_wider_network_of_the_other_segment_is_not_this_one_s() -> None:
    """(High)10.20.0.1/24 on ``guest`` also lies in the other segment's
    10.20.0.0/16. A network is this interface's only when it is the subnet of an
    address there; the wider one stays."""
    wider = {".id": "*N3", "address": "10.20.0.0/16", "comment": "FreeSdn managed vlan20"}
    adapter, api = await _static_only_segments([wider, _GUESTS], _ADDRESSES)

    result = await adapter.delete_dhcp_scope("vlan20")

    assert result.success, result.error
    api.delete_dhcp_network.assert_awaited_once()
    assert api.delete_dhcp_network.await_args.args[0] == "*N2"
    assert "(*N3) were left alone" in (result.message or "")


async def test_the_networks_it_kept_reach_the_removal_step() -> None:
    """(Medium)the networks a removal kept were named only in the adapter's
    message, which a distribution step does not keep: the removal read done with
    another segment's networks kept and named nowhere. The step's reason says it."""
    adapter, _api = await _static_only_segments([_OTHERS, _GUESTS], _ADDRESSES)
    result = await adapter.delete_dhcp_scope("vlan20")
    assert result.success, result.error
    step = {
        "tier": 2,
        "device_id": str(uuid4()),
        "action": "delete_dhcp_scope",
        "params": {"interface": "vlan20"},
    }
    member = SimpleNamespace(key="k1", status="applied", result=result, reason=None)
    outcome = SimpleNamespace(members=[member], applied=True, preflight_refused=False)
    recorded: list[dict[str, Any]] = []

    DistributionService(MagicMock())._take_outcome(
        [step],
        outcome,
        {id(step): "k1"},
        {"k1": 3},
        {},
        {},
        recorded,
        [],
        has_members=True,
        carried=None,
        carried_all=None,
        identities={"k1": None},
    )

    assert recorded[0]["status"] == "success"
    assert "(*N1) were left alone" in recorded[0]["reason"]
    shown = DistributionStepResult.model_validate(recorded[0])
    assert shown.reason == recorded[0]["reason"]


async def test_networks_it_cannot_place_are_left_alone() -> None:
    """An address listing it cannot read places no network: kept, and said so."""
    adapter, api = await _static_only_segments([_OTHERS, _GUESTS], {})

    result = await adapter.delete_dhcp_scope("vlan20")

    assert result.success, result.error
    api.delete_dhcp_network.assert_not_awaited()
    assert "the addresses on guest could not be read" in (result.message or "")


async def test_one_segment_on_the_tag_removes_its_named_network_unread() -> None:
    """No other interface carries the tag: the network of the scope's name is its own,
    and no address listing is read for it."""
    adapter, api = _segments_sharing_vlan20()
    guest = {".id": "*G", "name": "guest", "vlan-id": "20", "interface": "ether3"}
    api.get_vlan_interfaces = AsyncMock(return_value=[guest])
    here = {
        ".id": "*S2",
        "name": "FreeSdn_guest",
        "interface": "guest",
        "address-pool": "static-only",
    }
    api.get_dhcp_servers = AsyncMock(return_value=[here])
    api.get_ip_addresses = AsyncMock(return_value=_ADDRESSES)

    result = await adapter.delete_dhcp_scope("vlan20")

    assert result.success, result.error
    assert api.delete_dhcp_network.await_args.args[0] == "*N1"
    api.get_ip_addresses.assert_not_awaited()


def _scope_named_as_the_engine_does(vlans: Any) -> tuple[MikroTikAdapter, MagicMock]:
    """The router's interface has the engine's own name, ``vlan3999``, and no address; the
    LAN has a DHCP server of its own (the lab CHR, 2026-12-22)."""
    adapter, api = _adapter([], [], [])
    api.get_vlan_interfaces = (
        AsyncMock(side_effect=vlans)
        if isinstance(vlans, Exception)
        else AsyncMock(return_value=vlans)
    )
    api.get_interfaces = AsyncMock(
        return_value=[
            {".id": f"*{n}", "name": name}
            for n, name in enumerate(("bridge", "guest", "vlan3999"), 1)
        ]
    )
    pool = "FreeSdn_vlan3999_pool"
    api.get_dhcp_servers = AsyncMock(
        return_value=[
            {".id": "*S1", "name": "lan", "interface": "bridge", "address-pool": "lan"},
            {
                ".id": "*S2",
                "name": "FreeSdn_vlan3999",
                "interface": "vlan3999",
                "address-pool": pool,
            },
        ]
    )
    api.get_ip_pools = AsyncMock(return_value=[{".id": "*P1", "name": pool}])
    api.get_ip_addresses = AsyncMock(
        return_value=[{".id": "*A1", "address": "10.0.0.1/24", "interface": "bridge"}]
    )
    api.get_dhcp_networks = AsyncMock(
        return_value=[
            {".id": "*N1", "address": "10.0.0.0/24", "comment": "LAN"},
            {
                ".id": "*N2",
                "address": "192.0.2.0/24",
                "comment": "FreeSdn managed \u2013 vlan3999",
            },
        ]
    )
    for name in ("delete_dhcp_server", "delete_ip_pool", "delete_dhcp_network"):
        setattr(api, name, AsyncMock(return_value=[]))
    return adapter, api


_OURS = {".id": "*V1", "name": "vlan3999", "vlan-id": "3999", "interface": "ether2"}
_THEIRS = {".id": "*V2", "name": "guest", "vlan-id": "3999", "interface": "ether3"}


async def test_a_scope_on_an_interface_of_the_engines_name_goes_whole() -> None:
    """Lab CHR, 2026-12-22: FreeSDN's own network stayed on the router, and the reason
    given was not so. With the interface found by its name, which others carry the tag was
    never read, and any other DHCP server counted as one of another segment."""
    adapter, api = _scope_named_as_the_engine_does([_OURS])

    result = await adapter.delete_dhcp_scope("vlan3999")

    assert result.success, result.error
    assert [(d["kind"], d["id"]) for d in result.data["deleted"]] == [
        ("server", "*S2"),
        ("pool", "*P1"),
        ("network", "*N2"),
    ]
    assert "left_in_place" not in result.data


@pytest.mark.parametrize(
    ("vlans", "reason"),
    [
        ([_OURS, _THEIRS], "another interface carries the same VLAN"),
        (
            RuntimeError("busy"),
            "the VLAN interfaces could not be read, and another interface has DHCP",
        ),
    ],
)
async def test_a_network_it_leaves_there_has_the_true_reason(vlans: Any, reason: str) -> None:
    """The same removal with another segment on the tag, and with that not known."""
    adapter, api = _scope_named_as_the_engine_does(vlans)

    result = await adapter.delete_dhcp_scope("vlan3999")

    assert result.success, result.error
    api.delete_dhcp_network.assert_not_awaited()
    assert result.data["left_in_place"].endswith(f"(*N2) were left alone: {reason}")


async def test_a_removal_leaves_the_pool_another_segment_serves() -> None:
    """12-18 recheck (High): with no server on ``guest``, the removal fell back to the
    pool of the engine's name, the other segment's, and removed it with its networks."""
    adapter, api = _segments_sharing_vlan20()

    result = await adapter.delete_dhcp_scope("vlan20")

    assert result.success, result.error
    assert "left alone" in (result.message or "")
    for name in ("delete_ip_pool", "delete_dhcp_network", "delete_dhcp_server"):
        getattr(api, name).assert_not_awaited()


async def test_the_networks_it_kept_reach_a_removal_step_that_failed_part_way() -> None:
    """(Medium, SORT F75)the server went, this segment's network was refused,
    and the networks kept for another segment were named in the adapter's data only:
    the failed step said nothing of them."""
    adapter, api = await _static_only_segments([_OTHERS, _GUESTS], _ADDRESSES)
    api.delete_dhcp_network = AsyncMock(side_effect=RuntimeError("refused"))
    result = await adapter.delete_dhcp_scope("vlan20")
    assert result.error_code == "PARTIAL_DELETE", result.error
    step = {
        "tier": 2,
        "device_id": str(uuid4()),
        "action": "delete_dhcp_scope",
        "params": {"interface": "vlan20"},
    }
    member = SimpleNamespace(
        key="k1", status="reconciliation_required", result=result, reason=result.error
    )
    outcome = SimpleNamespace(members=[member], applied=False, preflight_refused=False)
    recorded: list[dict[str, Any]] = []

    # The step is recorded, then the run's failure raised.
    with pytest.raises(DistributionError, match="only partly removed"):
        DistributionService(MagicMock())._take_outcome(
            [step],
            outcome,
            {id(step): "k1"},
            {"k1": 3},
            {},
            {},
            recorded,
            [],
            has_members=True,
            carried=None,
            carried_all=None,
            identities={"k1": None},
        )

    assert recorded[0]["status"] == "failed"
    assert "(*N1) were left alone" in recorded[0]["reason"]
    shown = DistributionStepResult.model_validate(recorded[0])
    assert shown.reason == recorded[0]["reason"]
