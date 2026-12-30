# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A change of a VPN reaches no ordinary network (lab Network 11.1.61, E1731).

The console keeps its VPNs and its networks in one list. With the id of a network, the VPN
change renamed it or deleted it, and with ``purpose: corporate`` it made one.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

from app.adapters.unifi.adapter import UniFiAdapter
from app.adapters.unifi.exceptions import UniFiInputError

_LAN = "6600000000000000000000a1"
_VPN = "6600000000000000000000a2"
_GONE = "6600000000000000000000a3"
_ROWS = [
    {"_id": _LAN, "name": "Office", "purpose": "corporate"},
    {"_id": _VPN, "name": "Road", "purpose": "remote-user-vpn"},
]


@pytest.fixture
def adapter() -> Any:
    adapter = UniFiAdapter(host="192.0.2.1", username="admin", password="x", verify_ssl=False)
    adapter._verify_site_owned = AsyncMock()  # type: ignore[method-assign]
    adapter._api.get_networks = AsyncMock(return_value={"data": _ROWS})  # type: ignore[method-assign]
    for write in ("create_network", "update_network", "delete_network"):
        setattr(adapter._api, write, AsyncMock(return_value={"data": []}))
    with patch("app.adapters.unifi.adapter._is_adapter_read_only", lambda: False):
        yield adapter


@pytest.mark.parametrize("network_id", [_LAN, _GONE])
async def test_another_network_is_neither_changed_nor_deleted(
    adapter: Any, network_id: str
) -> None:
    with pytest.raises(UniFiInputError, match="no VPN with this id"):
        await adapter.update_vpn("default", network_id, {"name": "x"}, force=True)
    with pytest.raises(UniFiInputError, match="no VPN with this id"):
        await adapter.delete_vpn("default", network_id, force=True)
    adapter._api.update_network.assert_not_awaited()
    adapter._api.delete_network.assert_not_awaited()


async def test_a_vpn_is_made_changed_and_deleted(adapter: Any) -> None:
    body = {"name": "Road", "purpose": "remote-user-vpn"}
    await adapter.create_vpn("default", body, force=True)
    await adapter.update_vpn("default", _VPN, {"name": "x"}, force=True)
    await adapter.delete_vpn("default", _VPN, force=True)
    adapter._api.create_network.assert_awaited_once_with(body)
    adapter._api.update_network.assert_awaited_once_with(_VPN, {"name": "x"})
    adapter._api.delete_network.assert_awaited_once_with(_VPN)


async def test_no_network_of_another_kind_is_made(adapter: Any) -> None:
    body = {"name": "x", "purpose": "corporate"}
    with pytest.raises(UniFiInputError, match="purpose must be one of"):
        await adapter.create_vpn("default", body, force=True)
    with pytest.raises(UniFiInputError, match="purpose must be one of"):
        await adapter.update_vpn("default", _VPN, body, force=True)
    adapter._api.create_network.assert_not_awaited()
    adapter._api.update_network.assert_not_awaited()
