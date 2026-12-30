# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OPNsense VLANs: parent detection, deletes by text tag or uuid, the right parent.

* ``_resolve_parent_interface`` read ``get_interfaces().data`` as a list, but it
  is ``{"interfaces": [...]}``: detection never found a parent.
* Its LAN test was a substring of the description, so "VLAN 20" counted as LAN
  and a VLAN could be picked as the parent.
* The network module calls ``delete_vlan`` with text (the tag "20" or the uuid it
  stored). The tag compared as int == str and never matched, so the VLAN was
  reported "not found, nothing to delete" and stayed on the firewall.
* Delete by tag took the first VLAN with that tag on any parent.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.adapters.base import AdapterResult
from app.adapters.opnsense.adapter import OPNsenseAdapter

U_LAN = "11111111-1111-4111-8111-111111111111"
U_OPT = "22222222-2222-4222-8222-222222222222"

WAN = {
    "name": "WAN",
    "identifier": "wan",
    "device": "vtnet1",
    "link_type": "ethernet",
    "is_wan": True,
    "is_lan": False,
}
VLAN_IFACE = {
    "name": "VLAN 20",
    "identifier": "opt2",
    "device": "vlan0.20",
    "link_type": "vlan",
    "vlan_id": 20,
    "is_wan": False,
    "is_lan": True,
}
LAN = {
    "name": "LAN",
    "identifier": "lan",
    "device": "vtnet0",
    "link_type": "ethernet",
    "is_wan": False,
    "is_lan": True,
}
OPT = {
    "name": "DMZ",
    "identifier": "opt1",
    "device": "vtnet2",
    "link_type": "ethernet",
    "is_wan": False,
    "is_lan": False,
}


def _adapter(interfaces: list[dict[str, Any]], vlans: list[dict[str, Any]], **cfg: Any) -> Any:
    a = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret", **cfg)
    a.get_interfaces = AsyncMock(  # type: ignore[method-assign]
        return_value=AdapterResult.ok(data={"interfaces": interfaces})
    )
    a.get_vlan_devices = AsyncMock(  # type: ignore[method-assign]
        return_value=AdapterResult.ok(data={"vlans": vlans, "count": len(vlans)})
    )
    a._api = MagicMock()
    a._api.delete_vlan_item = AsyncMock(return_value={"result": "deleted"})
    a._api.apply_vlan_changes = AsyncMock(return_value={"status": "ok"})
    return a


class TestParentDetection:
    async def test_the_interface_called_lan_wins_and_a_vlan_never_does(self):
        a = _adapter([WAN, VLAN_IFACE, LAN], [])
        assert await a._resolve_parent_interface() == "vtnet0"

    async def test_without_lan_the_first_non_wan_ethernet(self):
        a = _adapter([WAN, VLAN_IFACE, OPT], [])
        assert await a._resolve_parent_interface() == "vtnet2"

    async def test_nothing_usable_gives_none(self):
        a = _adapter([WAN, VLAN_IFACE], [])
        assert await a._resolve_parent_interface() is None


class TestDeleteVlan:
    VLANS = [
        {"uuid": U_OPT, "tag": 20, "parent": "vtnet2", "device": "vlan02"},
        {"uuid": U_LAN, "tag": 20, "parent": "vtnet0", "device": "vlan01"},
    ]

    @pytest.mark.parametrize("ref", ["20", 20, " 20 "])
    async def test_a_tag_as_text_deletes_the_vlan_on_the_parent(self, ref):
        a = _adapter([WAN, LAN], self.VLANS)
        result = await a.delete_vlan(ref)
        assert result.success is True
        a._api.delete_vlan_item.assert_awaited_once_with(U_LAN, force=False)

    async def test_the_configured_parent_wins_over_detection(self):
        a = _adapter([WAN, LAN], self.VLANS, parent_interface="vtnet2")
        await a.delete_vlan("20")
        a._api.delete_vlan_item.assert_awaited_once_with(U_OPT, force=False)

    async def test_a_tag_on_two_parents_with_no_parent_known_is_refused(self):
        a = _adapter([WAN], self.VLANS)
        result = await a.delete_vlan("20")
        assert result.success is False and result.error_code == "AMBIGUOUS_VLAN"
        a._api.delete_vlan_item.assert_not_awaited()

    async def test_a_tag_only_on_another_parent_is_left_alone(self):
        a = _adapter([WAN, LAN], [self.VLANS[0]])
        result = await a.delete_vlan("20")
        assert result.success is True and result.data["already_absent"] is True
        a._api.delete_vlan_item.assert_not_awaited()

    async def test_the_stored_uuid_deletes_that_vlan(self):
        a = _adapter([WAN, LAN], self.VLANS)
        result = await a.delete_vlan(U_OPT)
        assert result.success is True
        a._api.delete_vlan_item.assert_awaited_once_with(U_OPT, force=False)

    @pytest.mark.parametrize("ref", ["vlan20", "../x", "", "0", "4095", "²"])
    async def test_anything_else_is_refused(self, ref):
        a = _adapter([WAN, LAN], self.VLANS)
        result = await a.delete_vlan(ref)
        assert result.success is False
        a._api.delete_vlan_item.assert_not_awaited()

    async def test_a_failed_vlan_listing_is_not_reported_as_already_absent(self):
        a = _adapter([WAN, LAN], self.VLANS)
        a.get_vlan_devices = AsyncMock(return_value=AdapterResult.fail("down"))
        result = await a.delete_vlan("20")
        assert result.success is False and result.error_code == "VLAN_LOOKUP_FAILED"


class TestUndoOfAMadeVlan:
    """a distribution's undo deleted by the tag on
    the parent the gateway was set to by then: VLAN 20 made on vtnet2, the gateway then
    set to vtnet0, where VLAN 20 was before, and the undo deleted that one. It deletes
    the item its create made, while that still has the tag on its parent, by a listing
    read whole (joint one cut short read it as gone)."""

    MADE = {"uuid": U_OPT, "tag": "20", "if": "vtnet2", "vlanif": "vlan02"}
    BEFORE = {"uuid": U_LAN, "tag": "20", "if": "vtnet0", "vlanif": "vlan01"}

    @staticmethod
    def _box(rows: list[dict[str, Any]], total: int | None = None, **cfg: Any) -> Any:
        a = _adapter([WAN, LAN], [], **cfg)
        a._api.post = AsyncMock(
            return_value={
                "rows": rows,
                "total": len(rows) if total is None else total,
                "rowCount": -1,
                "current": 1,
            }
        )
        return a

    async def test_the_item_it_made_goes_whatever_the_parent_set_now(self):
        a = self._box([self.MADE, self.BEFORE], parent_interface="vtnet0")
        result = await a.delete_vlan(20, uuid=U_OPT, parent_if="vtnet2")
        assert result.success, result.error
        a._api.delete_vlan_item.assert_awaited_once()
        assert a._api.delete_vlan_item.await_args.args[0] == U_OPT

    @pytest.mark.parametrize(
        ("tag", "parent"),
        [pytest.param("30", "vtnet2", id="tag"), pytest.param("20", "vtnet9", id="parent")],
    )
    async def test_an_item_changed_since_is_kept(self, tag, parent):
        a = self._box([{**self.MADE, "tag": tag, "if": parent}])
        result = await a.delete_vlan(20, uuid=U_OPT, parent_if="vtnet2")
        assert not result.success and result.error_code == "VLAN_CHANGED"
        a._api.delete_vlan_item.assert_not_awaited()

    async def test_an_item_made_again_is_left_and_said(self):
        """E1641: the same VLAN under another uuid, made by a later run or by hand."""
        a = self._box([{**self.MADE, "uuid": U_LAN}])
        result = await a.delete_vlan(20, uuid=U_OPT, parent_if="vtnet2")
        assert result.success and "VLAN 20 again (vlan02)" in result.data["left_in_place"]
        a._api.delete_vlan_item.assert_not_awaited()

    async def test_an_item_gone_is_nothing_to_delete(self):
        a = self._box([self.BEFORE], parent_interface="vtnet0")
        result = await a.delete_vlan(20, uuid=U_OPT, parent_if="vtnet2")
        assert result.success and (result.data or {}).get("already_absent") is True
        assert "left_in_place" not in result.data  # the other one is on another parent
        a._api.delete_vlan_item.assert_not_awaited()

    @pytest.mark.parametrize(
        "answer",
        [
            pytest.param(
                {"rows": [BEFORE], "total": 2, "rowCount": -1, "current": 1}, id="cut short"
            ),
            pytest.param({"status": "failed"}, id="no rows"),
        ],
    )
    async def test_a_listing_that_cannot_tell_deletes_nothing(self, answer):
        a = self._box([])
        a._api.post = AsyncMock(return_value=answer)
        result = await a.delete_vlan(20, uuid=U_OPT, parent_if="vtnet2")
        assert not result.success and result.error_code == "VLAN_LOOKUP_FAILED"
        a._api.delete_vlan_item.assert_not_awaited()
