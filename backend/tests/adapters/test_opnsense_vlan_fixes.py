# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OPNsense VLAN deletes by text tag or uuid, on the right parent.

* The network module calls ``delete_vlan`` with text (the tag "20" or the uuid it
  stored). The tag compared as int == str and never matched, so the VLAN was
  reported "not found, nothing to delete" and stayed on the firewall.
* Delete by tag took the first VLAN with that tag on any parent. Now only the
  configured parent's VLAN is deleted, and with no parent configured a tag on
  two parents is refused.
* A failed VLAN listing was reported as "already absent".
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.adapters.base import AdapterResult
from app.adapters.opnsense.adapter import OPNsenseAdapter

U_LAN = "11111111-1111-4111-8111-111111111111"
U_OPT = "22222222-2222-4222-8222-222222222222"


def _adapter(vlans: list[dict[str, Any]], **cfg: Any) -> Any:
    a = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret", **cfg)
    a.get_vlan_devices = AsyncMock(  # type: ignore[method-assign]
        return_value=AdapterResult.ok(data={"vlans": vlans, "count": len(vlans)})
    )
    a._api = MagicMock()
    a._api.delete_vlan_item = AsyncMock(return_value={"result": "deleted"})
    a._api.apply_vlan_changes = AsyncMock(return_value={"status": "ok"})
    return a


class TestDeleteVlan:
    VLANS = [
        {"uuid": U_OPT, "tag": 20, "parent": "vtnet2", "device": "vlan02"},
        {"uuid": U_LAN, "tag": 20, "parent": "vtnet0", "device": "vlan01"},
    ]

    @pytest.mark.parametrize("ref", ["20", 20, " 20 "])
    async def test_a_tag_as_text_deletes_the_vlan_on_the_configured_parent(self, ref):
        a = _adapter(self.VLANS, parent_interface="vtnet0")
        result = await a.delete_vlan(ref)
        assert result.success is True
        a._api.delete_vlan_item.assert_awaited_once_with(U_LAN, force=False)

    async def test_the_configured_parent_picks_the_vlan(self):
        a = _adapter(self.VLANS, parent_interface="vtnet2")
        await a.delete_vlan("20")
        a._api.delete_vlan_item.assert_awaited_once_with(U_OPT, force=False)

    async def test_a_tag_on_two_parents_with_no_parent_known_is_refused(self):
        a = _adapter(self.VLANS)
        result = await a.delete_vlan("20")
        assert result.success is False and result.error_code == "AMBIGUOUS_VLAN"
        a._api.delete_vlan_item.assert_not_awaited()

    async def test_one_vlan_with_the_tag_and_no_parent_known_is_deleted(self):
        a = _adapter([self.VLANS[0]])
        result = await a.delete_vlan("20")
        assert result.success is True
        a._api.delete_vlan_item.assert_awaited_once_with(U_OPT, force=False)

    async def test_a_tag_only_on_another_parent_is_left_alone(self):
        a = _adapter([self.VLANS[0]], parent_interface="vtnet0")
        result = await a.delete_vlan("20")
        assert result.success is True and result.data["already_absent"] is True
        a._api.delete_vlan_item.assert_not_awaited()

    async def test_the_stored_uuid_deletes_that_vlan(self):
        a = _adapter(self.VLANS)
        result = await a.delete_vlan(U_OPT)
        assert result.success is True
        a._api.delete_vlan_item.assert_awaited_once_with(U_OPT, force=False)

    @pytest.mark.parametrize("ref", ["vlan20", "../x", "", "0", "4095", "²"])
    async def test_anything_else_is_refused(self, ref):
        a = _adapter(self.VLANS)
        result = await a.delete_vlan(ref)
        assert result.success is False
        a._api.delete_vlan_item.assert_not_awaited()

    async def test_a_failed_vlan_listing_is_not_reported_as_already_absent(self):
        a = _adapter(self.VLANS)
        a.get_vlan_devices = AsyncMock(return_value=AdapterResult.fail("down"))
        result = await a.delete_vlan("20")
        assert result.success is False and result.error_code == "VLAN_LOOKUP_FAILED"
