# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""UniFi's VLAN delete takes the networkconf id the VLAN page sends.

The VLAN page deletes with the record's ``external_id`` when it has one: the
networkconf ``_id`` a controller sync stored (and, since 2026-12-10, the one a
create stored). UniFi's ``delete_vlan`` read every value as a tag, so ``int()``
of the id raised and the page's delete of a UniFi VLAN always failed. A tag (the
distribution engine's teardown) still finds the network by its VLAN.
"""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from app.adapters.unifi import UniFiAdapter

_NET_30 = {"_id": "507f1f77bcf86cd799439030", "vlan": 30, "name": "cameras"}
_NET_40 = {"_id": "507f1f77bcf86cd799439040", "vlan": 40, "name": "phones"}


def _adapter() -> UniFiAdapter:
    adapter = UniFiAdapter(
        host="192.0.2.1", username="admin", password="x", port=8443, verify_ssl=False
    )
    adapter._api.get_networks = AsyncMock(  # type: ignore[method-assign]
        return_value={"meta": {"rc": "ok"}, "data": [_NET_30, _NET_40]}
    )
    adapter._api.delete_network = AsyncMock(  # type: ignore[method-assign]
        return_value={"meta": {"rc": "ok"}, "data": []}
    )
    return adapter


async def test_the_page_deletes_by_the_network_id() -> None:
    adapter = _adapter()
    result = await adapter.delete_vlan(_NET_40["_id"], force=True)
    assert result.success, result.error
    adapter._api.delete_network.assert_awaited_once_with(_NET_40["_id"])


@pytest.mark.parametrize("tag", [30, "30"])
async def test_a_tag_still_finds_the_network_by_its_vlan(tag) -> None:
    adapter = _adapter()
    result = await adapter.delete_vlan(tag, force=True)
    assert result.success, result.error
    adapter._api.delete_network.assert_awaited_once_with(_NET_30["_id"])


async def test_an_id_that_is_gone_deletes_nothing() -> None:
    adapter = _adapter()
    result = await adapter.delete_vlan("507f1f77bcf86cd799439099", force=True)
    assert result.success
    adapter._api.delete_network.assert_not_awaited()


@pytest.mark.parametrize("value", ["not-an-id", "0", "4095", ""])
async def test_neither_a_tag_nor_an_id_is_refused(value) -> None:
    adapter = _adapter()
    result = await adapter.delete_vlan(value, force=True)
    assert not result.success and result.error_code == "INVALID_CONFIG"
    adapter._api.get_networks.assert_not_awaited()
    adapter._api.delete_network.assert_not_awaited()
