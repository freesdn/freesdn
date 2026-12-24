# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A write refused part way whose own rows went again changed nothing.

The OPNsense, pfSense and RouterOS tunnel pushes make a side's server or interface,
then its peer; when the device refuses the peer they delete the server or interface
again and answer a plain refusal. RouterOS's DHCP scope create does the same with
the pool and network it made when the server is refused. The staged apply's write
ledger counted both the creates and the deletes as writes the device took, and
turned the refusal into an unknown outcome: the change waited for reconciliation,
and the other gateway's side of a change group was never undone (gate 10, tracked
Mediums of rounds 21 and 34). A delete that removes what the same apply made now
takes that write off the ledger (``undoing_own_writes``).
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest

from app.adapters.apply_context import (
    count_device_write,
    counting_device_writes,
    undoing_own_writes,
)
from app.adapters.base import OUTCOME_UNKNOWN
from app.adapters.exceptions import AdapterRefusedError
from tests.adapters.test_mikrotik_adapter_fixes import _make_adapter_with_mock_api
from tests.adapters.test_tunnel_push_unsettled import _mikrotik, _opnsense, _pfsense, _push


def _counted(answer: Any = None, exc: BaseException | None = None) -> AsyncMock:
    async def send() -> Any:
        if exc is not None:
            raise exc
        return answer

    async def call(*_a: Any, **_k: Any) -> Any:
        return await count_device_write(send())

    return AsyncMock(side_effect=call)


def _made_removal(cleanup: BaseException | None = None) -> AsyncMock:
    """The cleanup after the refused peer: it deletes the side this push made (the
    removal of an earlier side, before the push, finds nothing)."""

    async def remove(*_a: Any, **_k: Any) -> None:
        await _counted({}, cleanup)()

    return AsyncMock(side_effect=remove)


def _refused() -> AdapterRefusedError:
    return AdapterRefusedError("refused")


def _opnsense_box(cleanup: BaseException | None = None) -> Any:
    return _opnsense(
        add_wireguard_server=_counted({"uuid": "server-1"}),
        add_wireguard_peer=_counted(exc=_refused()),
        delete_wireguard_server=_counted({"result": "deleted"}, cleanup),
    )


def _pfsense_box(cleanup: BaseException | None = None) -> Any:
    adapter = _pfsense(
        add_wireguard_tunnel=_counted({"name": "tun_wg0"}),
        add_wireguard_peer=_counted(exc=_refused()),
    )
    adapter._remove_wireguard_side = AsyncMock()
    adapter._remove_made_side = _made_removal(cleanup)
    return adapter


def _routeros_box(cleanup: BaseException | None = None) -> Any:
    adapter = _mikrotik(
        add_wireguard_interface=_counted({".id": "*21"}),
        add_wireguard_peer=_counted(exc=_refused()),
    )
    adapter._remove_wireguard_side = AsyncMock()
    adapter._remove_made_side = _made_removal(cleanup)
    return adapter


_BOXES = [
    pytest.param(_opnsense_box, id="opnsense"),
    pytest.param(_pfsense_box, id="pfsense"),
    pytest.param(_routeros_box, id="routeros"),
]


@pytest.mark.parametrize("box", _BOXES)
async def test_a_refused_peer_whose_side_went_again_took_nothing(box: Any) -> None:
    adapter = box()
    with counting_device_writes() as ledger:
        result = await _push(adapter)

    assert result.success is False
    assert result.error_code != OUTCOME_UNKNOWN
    assert not ledger.took_any()


@pytest.mark.parametrize("box", _BOXES)
async def test_a_side_whose_removal_was_refused_is_still_taken(box: Any) -> None:
    adapter = box(cleanup=_refused())
    with counting_device_writes() as ledger:
        await _push(adapter)

    assert ledger.took_any()


async def test_an_undo_takes_back_no_more_than_it_names() -> None:
    answered = _counted({})
    with counting_device_writes() as ledger:
        await answered()  # a create
        with undoing_own_writes(1):
            await answered()  # its delete
            await answered()  # another write: counted
    assert ledger.accepted == 1


async def test_an_undo_with_nothing_made_before_it_counts() -> None:
    with counting_device_writes() as ledger, undoing_own_writes(1):
        await _counted({})()
    assert ledger.accepted == 1


async def test_what_is_put_back_in_more_writes_than_it_took_is_no_write_taken() -> None:
    """E1065: a pfSense peer changed in one write goes back in two, or the other way round.
    One of them refused: each counts."""
    from app.adapters.apply_context import putting_back, writes_taken

    answered = _counted({})
    with counting_device_writes() as ledger:
        await answered()  # an earlier write, which stays
        taken = writes_taken()
        await answered()
        with putting_back(taken):
            await answered()
            await answered()
        assert ledger.accepted == 1

        await answered()
        with pytest.raises(AdapterRefusedError), putting_back(taken):
            await answered()
            await _counted(exc=_refused())()
    assert (ledger.accepted, ledger.refused) == (3, 1)


def _routeros_scope(*, pool_delete: BaseException | None = None) -> Any:
    adapter, api = _make_adapter_with_mock_api()
    api.get_interfaces = AsyncMock(return_value=[{".id": "*1", "name": "ether2"}])
    api.get_vlan_interfaces = AsyncMock(return_value=[])
    api.get_dhcp_servers = AsyncMock(return_value=[])
    api.get_ip_pools = AsyncMock(return_value=[])
    api.get_dhcp_networks = AsyncMock(return_value=[])
    api.add_ip_pool = _counted({".id": "*P"})
    api.add_dhcp_network = _counted({".id": "*N"})
    api.add_dhcp_server = _counted(exc=_refused())
    api.delete_dhcp_network = _counted({})
    api.delete_ip_pool = _counted({}, pool_delete)
    return adapter, api


async def _scope(adapter: Any) -> Any:
    return await adapter.create_dhcp_scope(
        "ether2", "10.30.0.100", "10.30.0.150", gateway="10.30.0.1", subnet="10.30.0.0/24"
    )


async def test_a_dhcp_scope_whose_server_was_refused_and_rows_went_took_nothing() -> None:
    adapter, api = _routeros_scope()
    with counting_device_writes() as ledger:
        result = await _scope(adapter)

    assert result.success is False
    assert result.error_code != OUTCOME_UNKNOWN
    api.delete_ip_pool.assert_awaited_once()
    api.delete_dhcp_network.assert_awaited_once()
    assert not ledger.took_any()


async def test_a_dhcp_scope_whose_pool_stayed_is_still_taken() -> None:
    adapter, _api = _routeros_scope(pool_delete=_refused())
    with counting_device_writes() as ledger:
        result = await _scope(adapter)

    assert result.error_code == OUTCOME_UNKNOWN
    assert ledger.took_any()
