# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A MikroTik DHCP scope whose server alone was removed on the router.

Winbox "remove" on a DHCP server row leaves the engine's pool and DHCP network
behind. The drift check reports the scope missing and "reapply" re-runs the VLAN's
distribution, but the scope's create added the pool again and the lab CHR refused it:
"failure: pool with such name exists" (2026-12-10). The create takes those rows up
again, and the delete removes the engine's pool even when no server points at it
any more (it stayed on the router for good).
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.adapters.base import OUTCOME_UNKNOWN
from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.mikrotik.client import MikroTikAPIError

POOL = {".id": "*P", "name": "FreeSdn_vlan3992_pool", "ranges": "10.239.92.100-10.239.92.150"}
NETWORK = {
    ".id": "*N",
    "address": "10.239.92.0/24",
    "gateway": "10.239.92.1",
    "comment": "FreeSdn managed – vlan3992",
}
VLAN = {".id": "*7", "name": "fsdn-e2e-chr", "vlan-id": "3992"}


def _adapter(*, pools: list[dict[str, Any]], networks: list[dict[str, Any]]):
    adapter = MikroTikAdapter(
        host="10.0.0.1",
        username="admin",
        password="x",
        port=80,
        use_ssl=False,
        verify_ssl=False,
    )
    api = MagicMock()
    api.get_interfaces = AsyncMock(
        return_value=[{".id": "*1", "name": "ether1"}, {".id": "*7", "name": "fsdn-e2e-chr"}]
    )
    api.get_vlan_interfaces = AsyncMock(return_value=[VLAN])
    api.get_dhcp_servers = AsyncMock(return_value=[])
    api.get_ip_pools = AsyncMock(return_value=pools)
    api.get_dhcp_networks = AsyncMock(return_value=networks)
    for name in ("add_ip_pool", "add_dhcp_network", "add_dhcp_server"):
        setattr(api, name, AsyncMock(return_value={".id": "*new"}))
    for name in (
        "update_ip_pool",
        "update_dhcp_network",
        "delete_ip_pool",
        "delete_dhcp_network",
        "delete_dhcp_server",
    ):
        setattr(api, name, AsyncMock(return_value={}))
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


async def _create(adapter: MikroTikAdapter) -> Any:
    return await adapter.create_dhcp_scope(
        "vlan3992",
        "10.239.92.100",
        "10.239.92.150",
        gateway="10.239.92.1",
        subnet="10.239.92.0/24",
    )


async def test_the_pool_and_network_left_behind_are_taken_up() -> None:
    adapter, api = _adapter(pools=[POOL], networks=[NETWORK])
    result = await _create(adapter)
    assert result.success, result.error
    assert result.data["reused"] == ["pool", "network"]
    api.add_ip_pool.assert_not_awaited()
    api.add_dhcp_network.assert_not_awaited()
    api.update_ip_pool.assert_not_awaited()  # as canonical already
    api.update_dhcp_network.assert_not_awaited()
    server = api.add_dhcp_server.await_args.args[0]
    assert (server["name"], server["interface"], server["address-pool"]) == (
        "FreeSdn_vlan3992",
        "fsdn-e2e-chr",
        "FreeSdn_vlan3992_pool",
    )


async def test_the_engines_rows_are_brought_back_to_the_canonical_values() -> None:
    adapter, api = _adapter(
        pools=[{**POOL, "ranges": "10.239.92.10-10.239.92.20"}],
        networks=[{**NETWORK, "gateway": "10.239.92.254"}],
    )
    assert (await _create(adapter)).success
    api.update_ip_pool.assert_awaited_once_with(
        "*P", {"ranges": "10.239.92.100-10.239.92.150"}, force=False
    )
    api.update_dhcp_network.assert_awaited_once_with("*N", {"gateway": "10.239.92.1"}, force=False)


async def test_a_subnet_given_by_a_host_reuses_the_network_unchanged() -> None:
    """10.239.92.7/24 found the engine's network listed
    as 10.239.92.0/24, then patched its address to the text given; a refused server
    add after it read as an unknown outcome."""
    adapter, api = _adapter(pools=[POOL], networks=[NETWORK])
    result = await adapter.create_dhcp_scope(
        "vlan3992",
        "10.239.92.100",
        "10.239.92.150",
        gateway="10.239.92.1",
        subnet="10.239.92.7/24",
    )
    assert result.success, result.error
    assert result.data["reused"] == ["pool", "network"]
    api.add_dhcp_network.assert_not_awaited()
    api.update_dhcp_network.assert_not_awaited()


async def test_someone_elses_network_for_the_subnet_is_left_as_it_is() -> None:
    theirs = {**NETWORK, "gateway": "10.239.92.254", "comment": "made by hand"}
    adapter, api = _adapter(pools=[], networks=[theirs])
    result = await _create(adapter)
    assert result.success and result.data["reused"] == ["network"]
    api.add_dhcp_network.assert_not_awaited()
    api.update_dhcp_network.assert_not_awaited()
    api.add_ip_pool.assert_awaited_once()


async def test_a_failed_server_rolls_back_only_what_this_call_added() -> None:
    adapter, api = _adapter(pools=[POOL], networks=[NETWORK])
    api.add_dhcp_server = AsyncMock(side_effect=MikroTikAPIError("no"))
    assert not (await _create(adapter)).success
    api.delete_ip_pool.assert_not_awaited()
    api.delete_dhcp_network.assert_not_awaited()


async def test_the_delete_takes_the_pool_a_removed_server_left() -> None:
    adapter, api = _adapter(pools=[POOL, {".id": "*Q", "name": "lan-pool"}], networks=[NETWORK])
    result = await adapter.delete_dhcp_scope("vlan3992")
    assert result.success, result.error
    assert sorted(d["kind"] for d in result.data["deleted"]) == ["network", "pool"]
    api.delete_ip_pool.assert_awaited_once_with("*P", force=False)
    api.delete_dhcp_server.assert_not_awaited()


#: A pool someone made on the router, under another name.
THEIRS = {".id": "*A", "name": "office", "ranges": "10.9.9.10-10.9.9.20"}


@pytest.mark.parametrize(
    "answer",
    [
        pytest.param(THEIRS, id="another pool's row"),
        pytest.param({**THEIRS, "name": "FreeSdn_vlan3992_pool"}, id="an id it had before"),
        pytest.param({"ret": "*A"}, id="an id it had before, alone"),
        # RouterOS reads an id's hex digits in either case.
        pytest.param({"ret": "*a"}, id="an id it had before, in lower case"),
    ],
)
async def test_a_pool_add_answered_with_a_row_it_did_not_make_is_not_rolled_back(
    answer: dict[str, Any],
) -> None:
    """the add answered with a row the router had
    before, and the scope took it for the pool it made; the server's refusal then rolled
    it back, and someone's pool was removed. The add's outcome is unknown, and nothing
    of the router's is removed."""
    adapter, api = _adapter(pools=[THEIRS], networks=[])
    api.add_ip_pool = AsyncMock(return_value=answer)

    result = await _create(adapter)

    assert not result.success and result.error_code == OUTCOME_UNKNOWN, result
    api.delete_ip_pool.assert_not_awaited()
    api.add_dhcp_server.assert_not_awaited()


async def test_a_server_add_answered_with_another_server_is_not_taken_for_made() -> None:
    """The same for the server: a row of another name is not the one the add made, and
    the pool and network this call made are rolled back."""
    adapter, api = _adapter(pools=[], networks=[])
    api.add_dhcp_server = AsyncMock(return_value={".id": "*S", "name": "office-dhcp"})

    result = await _create(adapter)

    assert not result.success and result.error_code == OUTCOME_UNKNOWN, result
    api.delete_dhcp_server.assert_not_awaited()
    api.delete_ip_pool.assert_awaited_once_with("*new", force=False)


async def test_a_refused_update_of_a_pool_taken_up_changed_nothing() -> None:
    """the update was counted as made before it was
    sent, so the router's refusal of it read as an unknown outcome."""
    adapter, api = _adapter(
        pools=[{**POOL, "ranges": "10.239.92.10-10.239.92.20"}], networks=[NETWORK]
    )
    api.update_ip_pool = AsyncMock(side_effect=MikroTikAPIError("failure: bad range"))

    result = await _create(adapter)

    assert not result.success and result.error_code != OUTCOME_UNKNOWN, result


@pytest.mark.parametrize(
    ("seconds", "sent"), [(86400, "24h"), (5400, "90m"), (1800, "30m"), (90, "90s")]
)
async def test_the_lease_time_goes_out_as_it_was_asked(seconds: int, sent: str) -> None:
    """Review of E121: it was cut to whole hours or minutes, so 90 minutes was 1h."""
    adapter, api = _adapter(pools=[], networks=[])
    result = await adapter.create_dhcp_scope(
        "vlan3992",
        "10.239.92.100",
        "10.239.92.150",
        gateway="10.239.92.1",
        subnet="10.239.92.0/24",
        lease_time=seconds,
    )
    assert result.success, result.error
    assert api.add_dhcp_server.await_args.args[0]["lease-time"] == sent
