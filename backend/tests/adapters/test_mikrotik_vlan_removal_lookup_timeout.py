# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A VLAN interface removal whose address lookup times out sent nothing: a plain failure.

The RouterOS VLAN interface removal reads the IP addresses on the interface before it
deletes anything. A read timeout there was taken as a write whose answer was lost, so
a removal that had sent nothing was recorded as an unknown outcome (gate 10,
Medium). Both ways in (by the interface's id, by its tag) fail plainly; a delete whose
answer was lost is still unknown.
"""

from __future__ import annotations

from unittest.mock import AsyncMock

import httpx

from app.adapters.base import OUTCOME_UNKNOWN
from tests.adapters.test_mikrotik_adapter_fixes import _make_adapter_with_mock_api

_VLAN = {".id": "*1A", "name": "vlan10", "vlan-id": "10", "interface": "ether1"}


async def test_by_its_id_a_timed_out_address_lookup_is_a_plain_failure() -> None:
    adapter, api = _make_adapter_with_mock_api()
    api.get_vlan_interfaces = AsyncMock(return_value=[_VLAN])
    api.get_ip_addresses = AsyncMock(side_effect=httpx.ReadTimeout("no answer"))
    api.delete_ip_address = AsyncMock()
    api.delete_vlan_interface = AsyncMock()

    result = await adapter.delete_vlan_interface(10, iface_id="*1A", parent="ether1")

    assert result.success is False
    assert result.error_code != OUTCOME_UNKNOWN
    api.delete_ip_address.assert_not_awaited()
    api.delete_vlan_interface.assert_not_awaited()


async def test_by_its_tag_a_timed_out_address_lookup_is_a_plain_failure() -> None:
    adapter, api = _make_adapter_with_mock_api()
    api.get_vlan_interfaces = AsyncMock(return_value=[_VLAN])
    api.get_ip_addresses = AsyncMock(side_effect=httpx.ReadTimeout("no answer"))
    api.delete_ip_address = AsyncMock()
    api.delete_vlan_interface = AsyncMock()

    result = await adapter.delete_vlan_interface(10)

    assert result.success is False
    assert result.error_code != OUTCOME_UNKNOWN
    api.delete_ip_address.assert_not_awaited()
    api.delete_vlan_interface.assert_not_awaited()


async def test_a_delete_whose_answer_was_lost_is_unknown() -> None:
    adapter, api = _make_adapter_with_mock_api()
    api.get_vlan_interfaces = AsyncMock(return_value=[_VLAN])
    api.get_ip_addresses = AsyncMock(return_value=[{".id": "*A1", "interface": "vlan10"}])
    api.delete_ip_address = AsyncMock(side_effect=httpx.ReadTimeout("no answer"))
    api.delete_vlan_interface = AsyncMock()

    result = await adapter.delete_vlan_interface(10)

    assert result.success is False
    assert result.error_code == OUTCOME_UNKNOWN
    api.delete_vlan_interface.assert_not_awaited()
