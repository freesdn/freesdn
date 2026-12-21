# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Renaming a VLAN on OPNsense from the network page.

The page's edit calls ``update_vlan`` with the uuid FreeSDN stored (or the tag). The
OPNsense adapter had no such method, so every edit was answered "does not support
'update_vlan'" and the firewall kept the old name. OPNsense keeps one text per VLAN,
its description; the rename writes the name there with the mark ``create_vlan`` uses.

Lab OPNsense 26.7 (2026-12-06): ``setItem`` with a partial body keeps the other
fields; with a uuid OPNsense does not have it validates the body as a new VLAN (with a
parent and a tag it would save one), so the VLAN is looked up before anything is sent;
a description over 255 characters is refused.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.adapters.base import AdapterResult
from app.adapters.opnsense.adapter import OPNsenseAdapter

U_LAN = "11111111-1111-4111-8111-111111111111"
U_OPT = "22222222-2222-4222-8222-222222222222"
UNKNOWN = "33333333-3333-4333-8333-333333333333"

LAN = {"name": "LAN", "identifier": "lan", "device": "vtnet0", "link_type": "ethernet"}
LAN.update(is_wan=False, is_lan=True)
WAN = {"name": "WAN", "identifier": "wan", "device": "vtnet1", "link_type": "ethernet"}
WAN.update(is_wan=True, is_lan=False)


def _vlans() -> list[dict[str, Any]]:
    return [
        {
            "uuid": U_OPT,
            "tag": 20,
            "parent": "vtnet2",
            "device": "vlan02",
            "description": "operator",
        },
        {
            "uuid": U_LAN,
            "tag": 20,
            "parent": "vtnet0",
            "device": "vlan01",
            "description": "[FreeSdn:limb] Guests",
        },
    ]


def _adapter(interfaces: list[dict[str, Any]], vlans: list[dict[str, Any]]) -> Any:
    a = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    a.get_interfaces = AsyncMock(  # type: ignore[method-assign]
        return_value=AdapterResult.ok(data={"interfaces": interfaces})
    )
    a.get_vlan_devices = AsyncMock(  # type: ignore[method-assign]
        return_value=AdapterResult.ok(data={"vlans": vlans, "count": len(vlans)})
    )
    kept: dict[str, dict[str, Any]] = {v["uuid"]: dict(v) for v in vlans}

    async def _set(uuid: str, body: dict[str, Any], **_: Any) -> dict[str, Any]:
        kept[uuid]["description"] = body.get("descr", kept[uuid]["description"])
        return {"result": "saved"}

    async def _get(uuid: str) -> dict[str, Any]:
        v = kept[uuid]
        return {
            "vlan": {
                "if": {v["parent"]: {"value": v["parent"], "selected": 1}, "vtnet9": {}},
                "tag": str(v["tag"]),
                "descr": v["description"],
                "vlanif": v["device"],
            }
        }

    a._api = MagicMock()
    a._api.update_vlan_item = AsyncMock(side_effect=_set)
    a._api.apply_vlan_changes = AsyncMock(return_value={"status": "ok"})
    a._api.get_vlan_item = AsyncMock(side_effect=_get)
    return a


def test_the_adapter_has_its_own_update_vlan() -> None:
    # Not the base class's "does not support" stub.
    assert "update_vlan" in OPNsenseAdapter.__dict__


async def test_a_rename_by_the_stored_uuid_writes_the_description() -> None:
    a = _adapter([WAN, LAN], _vlans())
    result = await a.update_vlan(U_OPT, {"name": "Cameras", "description": "ignored"})
    assert result.success, result.error
    a._api.update_vlan_item.assert_awaited_once_with(
        U_OPT, {"descr": "[FreeSdn:limb] Cameras"}, force=False
    )
    a._api.apply_vlan_changes.assert_awaited_once()
    assert result.message == "Renamed VLAN vlan02 to Cameras"
    assert result.data["description"] == "[FreeSdn:limb] Cameras" and result.data["tag"] == 20


@pytest.mark.parametrize("ref", ["20", 20, " 20 "])
async def test_a_rename_by_tag_takes_the_vlan_on_this_gateways_parent(ref: Any) -> None:
    a = _adapter([WAN, LAN], _vlans())
    result = await a.update_vlan(ref, {"name": "Lobby"})
    assert result.success, result.error
    a._api.update_vlan_item.assert_awaited_once_with(
        U_LAN, {"descr": "[FreeSdn:limb] Lobby"}, force=False
    )


async def test_a_tag_on_two_parents_with_none_known_is_refused() -> None:
    a = _adapter([WAN], _vlans())
    result = await a.update_vlan("20", {"name": "Lobby"})
    assert not result.success and result.error_code == "AMBIGUOUS_VLAN"
    assert "change it by uuid" in str(result.error)
    a._api.update_vlan_item.assert_not_awaited()


@pytest.mark.parametrize("ref", [UNKNOWN, "21"])
async def test_a_vlan_opnsense_does_not_have_is_not_sent(ref: str) -> None:
    a = _adapter([WAN, LAN], _vlans())
    result = await a.update_vlan(ref, {"name": "Lobby"})
    assert not result.success and result.error_code == "NOT_FOUND"
    a._api.update_vlan_item.assert_not_awaited()


async def test_an_update_of_an_unknown_uuid_never_reaches_set_item() -> None:
    # With a parent and a tag, OPNsense's setItem would save a new VLAN.
    a = _adapter([WAN, LAN], _vlans())
    result = await a.update_vlan_interface(UNKNOWN, parent_if="vtnet0", tag=30)
    assert not result.success and result.error_code == "NOT_FOUND"
    a._api.update_vlan_item.assert_not_awaited()


async def test_the_same_name_writes_nothing() -> None:
    a = _adapter([WAN, LAN], _vlans())
    result = await a.update_vlan(U_LAN, {"name": "Guests"})
    assert result.success and result.data["unchanged"] is True
    a._api.update_vlan_item.assert_not_awaited()
    a._api.apply_vlan_changes.assert_not_awaited()


@pytest.mark.parametrize(
    ("name", "ok"), [("", False), ("   ", False), ("n" * 240, True), ("n" * 241, False)]
)
async def test_the_name_must_fit_the_description(name: str, ok: bool) -> None:
    a = _adapter([WAN, LAN], _vlans())
    result = await a.update_vlan(U_LAN, {"name": name})
    assert result.success is ok
    if not ok:
        assert result.error_code == "INVALID_CONFIG"
        a._api.update_vlan_item.assert_not_awaited()


async def test_a_name_opnsense_did_not_keep_is_not_a_rename() -> None:
    a = _adapter([WAN, LAN], _vlans())
    a._api.update_vlan_item = AsyncMock(return_value={"result": "saved"})
    result = await a.update_vlan(U_LAN, {"name": "Lobby"})
    assert not result.success and result.error_code == "NOT_APPLIED"
    assert "did not keep descr on VLAN 20 (vlan01)" in str(result.error)


async def test_a_failed_vlan_listing_is_not_a_missing_vlan() -> None:
    a = _adapter([WAN, LAN], _vlans())
    a.get_vlan_devices = AsyncMock(return_value=AdapterResult.fail("down"))
    result = await a.update_vlan(U_LAN, {"name": "Lobby"})
    assert not result.success and result.error_code == "VLAN_LOOKUP_FAILED"
    a._api.update_vlan_item.assert_not_awaited()


@pytest.mark.parametrize("ref", ["vlan20", "../x", "", "0", "4095"])
async def test_anything_else_is_refused(ref: str) -> None:
    a = _adapter([WAN, LAN], _vlans())
    result = await a.update_vlan(ref, {"name": "Lobby"})
    assert not result.success
    a._api.update_vlan_item.assert_not_awaited()
