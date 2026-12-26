# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A VLAN interface that is on the MikroTik already needs the VLAN's address (E1481).

Any interface with the tag on the right parent answered "already exists", whatever address
it had, or none. The distribution read completed while the VLAN's DHCP server handed out a
gateway the router was not. OPNsense, pfSense (E214) and OpenWrt compare the address.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.adapters.base import already_existed
from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.mikrotik.client import MikroTikAPIError
from app.modules.gateway.services.distribution_service import DistributionService

VLAN = {".id": "*V", "name": "guest", "vlan-id": "20", "interface": "ether2"}
WANTED = {"vlan_id": 20, "name": "vlan20", "subnet": "192.0.2.0/24", "gateway_ip": "192.0.2.1"}


def _address(address: str, interface: str = "guest", **more: str) -> dict[str, str]:
    return {".id": f"*{address[:9]}", "address": address, "interface": interface, **more}


def _adapter(addresses: Any) -> tuple[MikroTikAdapter, MagicMock]:
    adapter = MikroTikAdapter(host="192.0.2.250", username="admin", password="x")
    adapter.config["parent_interface"] = "ether2"
    api = MagicMock()
    api.get_vlan_interfaces = AsyncMock(return_value=[VLAN])
    api.get_ip_addresses = AsyncMock(return_value=addresses)
    api.add_vlan_interface = AsyncMock()
    api.delete_ip_address = AsyncMock()
    api.add_ip_address = AsyncMock(
        return_value={".id": "*A9", "address": "192.0.2.1/24", "interface": "guest"}
    )
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


def _untouched(api: MagicMock) -> None:
    for write in (api.add_vlan_interface, api.add_ip_address, api.delete_ip_address):
        write.assert_not_awaited()


async def test_the_vlan_with_its_address_is_there_already() -> None:
    """Another segment's address is not the VLAN's, and a second one on it is no matter."""
    adapter, api = _adapter(
        [
            _address("198.51.100.1/24", "ether3"),
            _address("203.0.113.1/24"),
            _address("192.0.2.1/24"),
        ]
    )

    result = await adapter.create_vlan_interface(**WANTED)

    assert result.success and already_existed(result), result
    assert "left_in_place" not in result.data
    api.get_ip_addresses.assert_awaited_once()
    _untouched(api)


async def test_a_vlan_without_an_address_gets_it() -> None:
    """A run whose address the router refused left the interface; the next one said done."""
    adapter, api = _adapter([_address("192.0.2.1/24", "ether3")])

    result = await adapter.create_vlan_interface(**WANTED)

    assert result.success and already_existed(result), result  # its undo leaves the interface
    api.add_ip_address.assert_awaited_once_with("192.0.2.1/24", "guest", force=False)
    api.add_vlan_interface.assert_not_awaited()
    assert "had no address and now has 192.0.2.1/24" in result.data["left_in_place"]


@pytest.mark.parametrize(
    ("held", "named"),
    [
        pytest.param([_address("203.0.113.1/24")], "203.0.113.1/24", id="another subnet"),
        pytest.param([_address("192.0.2.1/25")], "192.0.2.1/25", id="another prefix"),
        pytest.param([_address("192.0.2.9/24")], "192.0.2.9/24", id="another host"),
        pytest.param(
            [_address("192.0.2.1/24", disabled="true")], "192.0.2.1/24 (not in use)", id="off"
        ),
    ],
)
async def test_another_address_is_named_and_left(held: Any, named: str) -> None:
    adapter, api = _adapter(held)

    result = await adapter.create_vlan_interface(**WANTED)

    assert not result.success and result.error_code == "VLAN_EXISTS", result
    assert f"with {named}, not 192.0.2.1/24" in result.error
    assert "nothing was changed" in result.error
    _untouched(api)


@pytest.mark.parametrize(
    "unread", [{}, [{".id": "*1", "address": "192.0.2.1/24"}]], ids=["none", "no interface"]
)
async def test_addresses_it_cannot_read_change_nothing(unread: Any) -> None:
    adapter, api = _adapter(unread)

    result = await adapter.create_vlan_interface(**WANTED)

    assert not result.success and result.error_code != "OUTCOME_UNKNOWN", result
    _untouched(api)


async def test_an_address_the_router_refuses_is_a_failure() -> None:
    adapter, api = _adapter([])
    api.add_ip_address.side_effect = MikroTikAPIError("failure: already have such address")

    result = await adapter.create_vlan_interface(**WANTED)

    assert not result.success and "already have such address" in result.error


@pytest.mark.parametrize(
    ("addresses", "writes_nothing"),
    [
        pytest.param([_address("192.0.2.1/24")], True, id="its address"),
        pytest.param([_address("203.0.113.1/24")], True, id="another: refused"),
        pytest.param([_address("192.0.2.1/24", "ether3")], False, id="none: it is added"),
    ],
)
async def test_an_address_that_is_added_is_checked_for_a_lockout(
    addresses: Any, writes_nothing: bool
) -> None:
    """The check whether a distribution cuts FreeSDN off passed over a VLAN that is there."""
    _, api = _adapter(addresses)

    said = await DistributionService._is_there_already(api, "create_vlan_interface", WANTED)

    assert said is writes_nothing
