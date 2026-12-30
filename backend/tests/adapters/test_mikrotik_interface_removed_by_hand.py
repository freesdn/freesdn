# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1539: a VLAN interface that was removed on the MikroTik by hand.

RouterOS keeps the VLAN's address and FreeSDN's DHCP server, and names the interface they
were on by its old id (lab CHR, 2026-12-26: ``interface=*A``). They do nothing, and an
interface made again does not get them back. A drift reapply made the VLAN and then failed:
"the address pool serves the DHCP server on *A, another interface". The next check found the
dead server and said that there is no drift: the VLAN had no DHCP, and nothing said so.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest

from app.adapters.base import OUTCOME_UNKNOWN
from app.adapters.mikrotik import dhcp_scopes
from app.adapters.mikrotik.client import MikroTikAPIError
from tests.adapters.test_mikrotik_dhcp_scope_leftovers import NETWORK, POOL, _adapter, _create

SERVER = {
    ".id": "*S",
    "name": "FreeSdn_vlan3992",
    "interface": "*A",
    "address-pool": "FreeSdn_vlan3992_pool",
    "lease-time": "2h",
    "disabled": "false",
}
ADDRESS = {".id": "*D", "address": "10.239.92.1/24", "interface": "*A", "invalid": "true"}


def _router(servers: list[dict[str, Any]], addresses: list[dict[str, Any]]) -> tuple[Any, Any]:
    """The router after the VLAN's interface went (``*A``) and, for a scope, came back."""
    adapter, api = _adapter(pools=[POOL], networks=[NETWORK])
    api.get_dhcp_servers = AsyncMock(return_value=servers)
    api.get_ip_addresses = AsyncMock(return_value=addresses)
    for name in ("update_dhcp_server", "update_ip_address", "delete_ip_address"):
        setattr(api, name, AsyncMock(return_value={}))
    return adapter, api


@pytest.mark.parametrize(
    ("interface", "gone"),
    [("*A", True), ("*1f", True), ("ether1", False), ("vlan*A", False), ("", False), (None, False)],
)
def test_a_removed_interface_is_told_by_its_id(interface: Any, gone: bool) -> None:
    assert dhcp_scopes.interface_is_gone(interface) is gone


async def test_a_server_on_a_removed_interface_serves_nobody() -> None:
    adapter, _ = _router([SERVER, {**SERVER, ".id": "*T", "interface": "fsdn-e2e-chr"}], [])
    scopes = (await adapter.get_dhcp_scopes()).data["scopes"]
    assert [(s["interface"], s["enabled"]) for s in scopes] == [
        ("*A", False),
        ("fsdn-e2e-chr", True),
    ]


async def test_the_server_goes_onto_the_interface_made_again() -> None:
    adapter, api = _router([SERVER], [])
    result = await _create(adapter)
    assert result.success, result.error
    assert result.data["reused"] == ["pool", "network", "server"]
    assert "already_existed" not in result.data  # its undo removes the scope
    api.add_dhcp_server.assert_not_awaited()
    [row_id, sent] = api.update_dhcp_server.await_args.args
    assert row_id == "*S"
    assert (sent["interface"], sent["disabled"], sent["lease-time"]) == (
        "fsdn-e2e-chr",
        "false",
        "2h",  # nobody set one: it keeps its own
    )


async def test_a_lease_time_that_was_set_goes_with_it() -> None:
    adapter, api = _router([SERVER], [])
    result = await adapter.create_dhcp_scope(
        "vlan3992", "10.239.92.100", "10.239.92.150", subnet="10.239.92.0/24", lease_time=5400
    )
    assert result.success, result.error
    assert api.update_dhcp_server.await_args.args[1]["lease-time"] == "90m"


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (MikroTikAPIError("no such item", 404), None),
        (TimeoutError("no answer"), OUTCOME_UNKNOWN),
    ],
    ids=["refused", "lost"],
)
async def test_a_move_that_failed_says_so(error: Exception, code: str | None) -> None:
    adapter, api = _router([SERVER], [])
    api.update_dhcp_server = AsyncMock(side_effect=error)
    result = await _create(adapter)
    assert not result.success
    assert result.error_code == code


@pytest.mark.parametrize(
    "servers",
    [
        [{**SERVER, "name": "guests"}],
        [SERVER, {**SERVER, ".id": "*T", "interface": "*B"}],
        [{**SERVER, "interface": "ether5"}],
    ],
    ids=["another name", "two of them", "another segment"],
)
async def test_a_server_that_is_not_plainly_ours_stays(servers: list[dict[str, Any]]) -> None:
    adapter, api = _router(servers, [])
    result = await _create(adapter)
    assert not result.success
    assert "nothing was changed" in result.error
    api.update_dhcp_server.assert_not_awaited()
    api.add_dhcp_server.assert_not_awaited()


async def test_an_interface_that_really_has_such_a_name_is_not_gone() -> None:
    adapter, api = _router([SERVER], [])
    api.get_interfaces = AsyncMock(
        return_value=[{".id": "*1", "name": "*A"}, {".id": "*7", "name": "fsdn-e2e-chr"}]
    )
    assert not (await _create(adapter)).success
    api.update_dhcp_server.assert_not_awaited()


async def test_the_scope_is_removed_with_its_dead_server() -> None:
    """The pool "served another interface" and all of the scope was left on the router."""
    adapter, api = _router([SERVER], [])
    api.get_vlan_interfaces = AsyncMock(return_value=[])
    result = await adapter.delete_dhcp_scope("vlan3992")
    assert result.success, result.error
    assert "left_in_place" not in result.data
    api.delete_dhcp_server.assert_awaited_once_with("*S", force=False)
    api.delete_ip_pool.assert_awaited_once_with("*P", force=False)
    api.delete_dhcp_network.assert_awaited_once_with("*N", force=False)


async def _make_vlan(adapter: Any) -> Any:
    adapter.config["parent_interface"] = "bridge"
    return await adapter.create_vlan_interface(
        3992, "fsdn-e2e-chr", subnet="10.239.92.0/24", gateway_ip="10.239.92.1"
    )


async def test_the_address_goes_onto_the_interface_made_again() -> None:
    others = [{".id": "*1", "address": "192.0.2.14/24", "interface": "ether1"}]
    adapter, api = _router([], [*others, ADDRESS])
    api.get_vlan_interfaces = AsyncMock(return_value=[])
    api.add_vlan_interface = AsyncMock(return_value={".id": "*E"})
    api.add_ip_address = AsyncMock(return_value={".id": "*F"})
    result = await _make_vlan(adapter)
    assert result.success, result.error
    api.add_ip_address.assert_not_awaited()
    api.update_ip_address.assert_awaited_once_with(
        "*D", {"interface": "fsdn-e2e-chr", "disabled": "false"}, force=False
    )


async def test_another_address_on_a_removed_interface_stays() -> None:
    adapter, api = _router([], [{**ADDRESS, "address": "10.239.93.1/24"}])
    api.get_vlan_interfaces = AsyncMock(return_value=[])
    api.add_vlan_interface = AsyncMock(return_value={".id": "*E"})
    api.add_ip_address = AsyncMock(return_value={".id": "*F"})
    result = await _make_vlan(adapter)
    assert result.success, result.error
    api.add_ip_address.assert_awaited_once()
    api.update_ip_address.assert_not_awaited()


async def test_addresses_that_cannot_be_read_keep_no_vlan_from_being_made() -> None:
    adapter, api = _router([], [])
    api.get_ip_addresses = AsyncMock(side_effect=TimeoutError("no answer"))
    api.get_vlan_interfaces = AsyncMock(return_value=[])
    api.add_vlan_interface = AsyncMock(return_value={".id": "*E"})
    api.add_ip_address = AsyncMock(return_value={".id": "*F"})
    result = await _make_vlan(adapter)
    assert result.success, result.error
    api.add_ip_address.assert_awaited_once()


@pytest.mark.parametrize(
    ("on", "tag", "said"),
    [("bridge", "3992", True), ("ether2", "3992", False), ("bridge", "3993", False)],
    ids=["made again", "on another parent", "another VLAN"],
)
async def test_an_undo_says_that_the_vlan_is_there_again(on: str, tag: str, said: bool) -> None:
    """E1641 (lab, 2026-12-29): the interface was removed by hand and a drift reapply made
    it again. Rolling back the first distribution read as done, with the VLAN still there."""
    from app.modules.gateway.services.distribution_service import _left_in_place

    adapter, api = _router([], [])
    made_again = {".id": "*B", "name": "fsdn-vlan", "vlan-id": tag, "interface": on}
    api.get_vlan_interfaces = AsyncMock(return_value=[made_again])
    result = await adapter.delete_vlan_interface(3992, iface_id="*a", parent="bridge")
    assert result.success, result.error
    assert result.data["already_absent"] is True
    api.delete_vlan_interface.assert_not_called()
    note = _left_in_place(result)  # what the step shows as its reason
    if said:
        assert note and "VLAN 3992 again (fsdn-vlan)" in note and "roll that one back" in note
    else:
        assert note is None


async def test_an_undo_takes_the_addresses_of_the_removed_interface() -> None:
    other = {".id": "*1", "address": "192.0.2.14/24", "interface": "*B"}
    adapter, api = _router([], [other, ADDRESS])
    api.get_vlan_interfaces = AsyncMock(return_value=[])
    result = await adapter.delete_vlan_interface(3992, iface_id="*a", parent="bridge")
    assert result.success, result.error
    assert result.data == {"vlan_id": 3992, "already_absent": True, "addresses_deleted": 1}
    api.delete_ip_address.assert_awaited_once_with("*D", force=False)
