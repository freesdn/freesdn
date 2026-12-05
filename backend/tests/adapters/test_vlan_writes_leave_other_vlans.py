# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A VLAN write touches only that VLAN (found in review for 26.12.0).

MikroTik's ``delete_vlan`` removed the first bridge VLAN entry whose VLAN-ids
contained the tag, so deleting VLAN 20 from an entry "10,20,30" took 10 and 30
too; its L3 fallback took the first of several interfaces with the tag, and
matched nothing at all for the text tag the VLAN page sends. OpenWrt's
``create_vlan`` set the protocol and device of an interface ``vlan<id>`` the
router already had, and used ``uci set`` (which changes only an existing
section) for a new one. Now a shared or ambiguous entry is refused with
nothing deleted, an existing OpenWrt interface is left as it is, and a new one
is added with its name. pfSense, like MikroTik, matched no integer tag for the
page's text tag, and took the first of several VLANs with the tag.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest

from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.mikrotik.client import MikroTikAPIError
from app.adapters.openwrt.adapter import OpenWRTAdapter
from app.adapters.pfsense.adapter import PfSenseAdapter
from app.adapters.vlan_tag import vlan_tag


def _mikrotik(
    bridge_vlans: list[dict[str, Any]], vlan_ifaces: list[dict[str, Any]] | None = None
) -> tuple[MikroTikAdapter, AsyncMock]:
    adapter = MikroTikAdapter(
        host="192.0.2.1", username="admin", password="x", port=80, use_ssl=False, verify_ssl=False
    )
    api = AsyncMock()
    api.get_bridge_vlans.return_value = bridge_vlans
    api.get_vlan_interfaces.return_value = vlan_ifaces or []
    api.get_ip_addresses.return_value = []
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


@pytest.mark.parametrize("spec", ["10,20,30", "15-25", "20,21"])
async def test_mikrotik_leaves_a_bridge_entry_shared_with_other_vlans(spec: str) -> None:
    adapter, api = _mikrotik([{".id": "*1", "vlan-ids": spec}])
    result = await adapter.delete_vlan(20)
    assert not result.success and "nothing was deleted" in (result.error or "")
    api.delete_bridge_vlan.assert_not_called()
    api.delete_vlan_interface.assert_not_called()


async def test_mikrotik_refuses_a_vlan_on_two_bridge_entries() -> None:
    adapter, api = _mikrotik([{".id": "*1", "vlan-ids": "20"}, {".id": "*2", "vlan-ids": "20"}])
    result = await adapter.delete_vlan(20)
    assert not result.success and "nothing was deleted" in (result.error or "")
    api.delete_bridge_vlan.assert_not_called()


@pytest.mark.parametrize("spec", ["20", " 20 ", "20-20"])
async def test_mikrotik_deletes_an_entry_that_carries_only_this_vlan(spec: str) -> None:
    adapter, api = _mikrotik([{".id": "*1", "vlan-ids": "10"}, {".id": "*2", "vlan-ids": spec}])
    result = await adapter.delete_vlan(20)
    assert result.success, result.error
    api.delete_bridge_vlan.assert_awaited_once()
    assert api.delete_bridge_vlan.await_args.args[0] == "*2"


@pytest.mark.parametrize("tag", [20, "20", " 20 "])
async def test_mikrotik_refuses_two_vlan_interfaces_with_the_tag(tag: Any) -> None:
    adapter, api = _mikrotik(
        [],
        [
            {".id": "*a", "name": "v20-a", "vlan-id": "20"},
            {".id": "*b", "name": "v20-b", "vlan-id": "20"},
        ],
    )
    result = await adapter.delete_vlan(tag)
    assert not result.success and "nothing was deleted" in (result.error or "")
    api.delete_vlan_interface.assert_not_called()
    api.delete_ip_address.assert_not_called()


async def test_mikrotik_the_vlan_pages_text_tag_finds_the_interface() -> None:
    """The VLAN page sends ``str(vlan_id)``; it matched no integer tag before."""
    adapter, api = _mikrotik([], [{".id": "*a", "name": "v20", "vlan-id": "20"}])
    result = await adapter.delete_vlan("20")
    assert result.success, result.error
    api.delete_vlan_interface.assert_awaited_once()
    assert api.delete_vlan_interface.await_args.args[0] == "*a"


async def test_mikrotik_refuses_what_is_not_a_tag() -> None:
    adapter, api = _mikrotik([{".id": "*1", "vlan-ids": "20"}])
    result = await adapter.delete_vlan("*1")
    assert not result.success and "nothing was deleted" in (result.error or "")
    api.delete_bridge_vlan.assert_not_called()
    api.get_bridge_vlans.assert_not_called()


def _openwrt(network: dict[str, Any]) -> tuple[OpenWRTAdapter, AsyncMock]:
    adapter = OpenWRTAdapter(host="192.0.2.1", username="k", password="s")
    api = AsyncMock()
    api.uci_get_all.return_value = {"values": network}
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


async def test_openwrt_leaves_an_existing_interface_with_other_settings() -> None:
    adapter, api = _openwrt({"vlan20": {".type": "interface", "proto": "dhcp", "device": "eth1"}})
    result = await adapter.create_vlan_interface(20, "cams", parent_if="br-lan")
    assert not result.success and "nothing was changed" in (result.error or "")
    api.uci_set.assert_not_called()
    api.uci_add.assert_not_called()
    api.uci_commit.assert_not_called()


async def test_openwrt_the_same_settings_again_change_nothing() -> None:
    adapter, api = _openwrt(
        {"vlan20": {".type": "interface", "proto": "static", "device": "br-lan.20"}}
    )
    result = await adapter.create_vlan_interface(20, "cams", parent_if="br-lan")
    assert result.success and "nothing changed" in (result.message or "")
    assert result.data["existing"] is True
    api.uci_add.assert_not_called()
    api.uci_commit.assert_not_called()


async def test_openwrt_adds_an_interface_the_router_does_not_have() -> None:
    adapter, api = _openwrt({"lan": {".type": "interface", "proto": "static", "device": "br-lan"}})
    result = await adapter.create_vlan_interface(
        20, "cams", subnet="192.0.2.0/24", gateway_ip="192.0.2.1", parent_if="br-lan"
    )
    assert result.success, result.error
    api.uci_add.assert_awaited_once_with(
        "network",
        "interface",
        name="vlan20",
        values={
            "proto": "static",
            "device": "br-lan.20",
            "ipaddr": "192.0.2.1",
            "netmask": "255.255.255.0",
        },
    )
    api.uci_set.assert_not_called()
    api.uci_commit.assert_awaited_once_with("network")


async def test_openwrt_a_failed_read_reverts_nothing() -> None:
    """A revert would drop the session's other pending network edits."""
    adapter, api = _openwrt({})
    api.uci_get_all.side_effect = RuntimeError("no answer")
    result = await adapter.create_vlan_interface(20, "cams", parent_if="br-lan")
    assert not result.success
    api.uci_revert.assert_not_called()
    api.uci_add.assert_not_called()


async def test_openwrt_a_failed_write_reverts_what_it_staged() -> None:
    adapter, api = _openwrt({})
    api.uci_commit.side_effect = RuntimeError("commit refused")
    result = await adapter.create_vlan_interface(20, "cams", parent_if="br-lan")
    assert not result.success
    api.uci_revert.assert_awaited_once_with("network")


@pytest.mark.parametrize("ref", ["0", "4095", "\u00b2", "20a"])
async def test_mikrotik_refuses_a_number_that_is_no_tag(ref: str) -> None:
    adapter, api = _mikrotik([{".id": "*1", "vlan-ids": "20"}])
    result = await adapter.delete_vlan(ref)
    assert not result.success and "nothing was deleted" in (result.error or "")
    api.get_bridge_vlans.assert_not_called()


@pytest.mark.parametrize(
    "value, tag",
    [
        (20, 20),
        ("20", 20),
        (" 20 ", 20),
        ("4094", 4094),
        (True, None),
        ("0", None),
        (4095, None),
        ("\u00b2", None),
        ("20a", None),
        (None, None),
        ("", None),
    ],
)
def test_vlan_tag_reads_only_a_real_tag(value: Any, tag: int | None) -> None:
    assert vlan_tag(value) == tag


def _pfsense(vlans: list[dict[str, Any]]) -> tuple[PfSenseAdapter, AsyncMock]:
    adapter = PfSenseAdapter(host="192.0.2.1", username="key", password="secret")
    api = AsyncMock()
    api.get_vlans.return_value = vlans
    api.get_interfaces.return_value = {"opt1": {"if": "em1.20"}, "lan": {"if": "em1"}}
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


@pytest.mark.parametrize("tag", [20, "20", " 20 "])
async def test_pfsense_the_vlan_pages_text_tag_finds_the_vlan(tag: Any) -> None:
    adapter, api = _pfsense([{"id": 0, "if": "em1", "tag": 10}, {"id": 1, "if": "em1", "tag": 20}])
    result = await adapter.delete_vlan(tag)
    assert result.success, result.error
    assert "already absent" not in (result.message or "")
    api.delete_interface.assert_awaited_once()
    assert api.delete_interface.await_args.args[0] == "opt1"
    api.delete_vlan.assert_awaited_once()
    assert api.delete_vlan.await_args.args[0] == 1


async def test_pfsense_refuses_a_tag_on_two_parents() -> None:
    adapter, api = _pfsense(
        [{"id": 0, "if": "em1", "tag": 20}, {"id": 1, "if": "em2", "tag": "20"}]
    )
    result = await adapter.delete_vlan("20")
    assert not result.success and "nothing was deleted" in (result.error or "")
    api.delete_interface.assert_not_called()
    api.delete_vlan.assert_not_called()


@pytest.mark.parametrize("ref", ["opt1", "0", "4095", "", "\u00b2"])
async def test_pfsense_refuses_what_is_not_a_tag(ref: str) -> None:
    adapter, api = _pfsense([{"id": 1, "if": "em1", "tag": 20}])
    result = await adapter.delete_vlan(ref)
    assert not result.success and "nothing was deleted" in (result.error or "")
    api.get_vlans.assert_not_called()


async def test_mikrotik_a_failed_bridge_listing_deletes_nothing() -> None:
    """A failed listing read as "no bridge VLANs" sent the delete on to an L3
    interface with the same tag."""
    adapter, api = _mikrotik([], [{".id": "*a", "name": "v20", "vlan-id": "20"}])
    api.get_bridge_vlans.side_effect = MikroTikAPIError("timeout")
    result = await adapter.delete_vlan("20")
    assert not result.success
    assert api.get_bridge_vlans.await_args.kwargs == {"strict": True}
    api.delete_bridge_vlan.assert_not_called()
    api.delete_vlan_interface.assert_not_called()
    api.delete_ip_address.assert_not_called()


@pytest.mark.parametrize("answer", [{}, None, "ok"])
async def test_mikrotik_a_strict_listing_must_be_a_list(answer: Any) -> None:
    from app.adapters.mikrotik.client import MikroTikClient

    client = MikroTikClient.__new__(MikroTikClient)
    client.get = AsyncMock(return_value=answer)  # type: ignore[method-assign]
    with pytest.raises(MikroTikAPIError):
        await client.get_bridge_vlans(strict=True)
    assert await client.get_bridge_vlans() == answer
