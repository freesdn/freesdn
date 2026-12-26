# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The distribution engine's OPNsense brain steps say what the box really has.

Found on the lab's OPNsense 26.7 (2026-12-05, ``~/lab-proof/dist_probe.py``):

* ``create_vlan_interface`` with a gateway (the brain step) created the bare VLAN
  device and answered "created" with the subnet and gateway, but nothing was assigned
  and no interface had the address. OPNsense's API cannot give an interface an
  address (the 26.7 assignment API attaches a device and nothing more), so the step
  now uses a routed VLAN the operator built (reported as already there, which undoing
  a distribution leaves in place) or refuses before writing anything, naming the
  steps. It also named the device ``vlan<tag>``; OPNsense names it (``vlan01``).
* The DHCP backend was "Kea" whenever Kea's search answered, which it does with Kea
  off; the box's DHCP is Dnsmasq's. The scope went to Kea and was refused, and its
  undo hit ISC's API (a 404). Now the server whose own switch is on gets the scope:
  on Dnsmasq a DHCP range on the VLAN's assigned interface, marked as FreeSDN's.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

from app.adapters.opnsense import vlan_l3
from app.adapters.opnsense.adapter import OPNsenseAdapter

VLAN_UUID = "1bb04a42-fbdd-4a7d-9e37-1912aff8893c"
RANGE_UUID = "2cc15b53-0cee-4b8e-8f48-2a23b0099a4d"
OTHER_UUID = "3dd26c64-1dff-4c9f-9a59-3b34c11aab5e"
LAN = {"identifier": "lan", "device": "vtnet0", "description": "LAN", "ipv4": [{"ipaddr": "10.251.1.1/24"}]}
OPT1 = {"identifier": "opt1", "device": "vlan01", "description": "guests", "ipv4": [{"ipaddr": "198.18.98.1/24"}]}
UNASSIGNED = {"identifier": "", "device": "vlan01", "ipv4": []}
VLAN_ROW = {"uuid": VLAN_UUID, "if": "vtnet0", "tag": "3998", "vlanif": "vlan01", "descr": "x"}


class _Api:
    def __init__(
        self,
        *,
        vlans: list[dict[str, Any]] | None = None,
        export: list[dict[str, Any]] | None = None,
        servers: dict[str, bool] | None = None,
        ranges: list[dict[str, Any]] | None = None,
        listening: list[str] | None = None,
    ) -> None:
        self.vlans = list(vlans or [])
        self.export = list(export or [LAN])
        self.servers = servers or {"kea_on": False, "dnsmasq_on": True}
        self.ranges = list(ranges or [])
        self.listening = list(listening or [])
        self.writes: list[tuple[str, Any]] = []

    async def post(self, path: str, body: Any = None, **_: Any) -> Any:
        assert path == "/api/interfaces/vlan_settings/searchItem", path
        return {"rows": self.vlans}

    async def get_interfaces(self) -> list[dict[str, Any]]:
        return self.export

    async def add_vlan_item(self, payload: dict[str, Any], *, force: bool = False) -> dict:
        self.writes.append(("add_vlan", payload))
        self.vlans.append({**VLAN_ROW, "tag": payload["tag"], "vlanif": "vlan01"})
        return {"result": "saved", "uuid": VLAN_UUID}

    async def apply_vlan_changes(self, *, force: bool = False) -> dict:
        return {"status": "ok"}

    async def dhcp_servers_26(self) -> dict[str, bool]:
        return self.servers

    async def get_kea_dhcpv4_subnets(self) -> dict[str, Any]:
        return {"rows": []}  # answers with Kea off, as on the lab box

    async def search_dnsmasq_ranges(self) -> dict[str, Any]:
        count = len(self.ranges)
        return {"total": count, "rowCount": count, "current": 1, "rows": self.ranges}

    async def add_dnsmasq_range(self, body: dict[str, Any], *, force: bool = False) -> dict:
        self.writes.append(("add_range", body))
        return {"result": "saved", "uuid": RANGE_UUID}

    async def del_dnsmasq_range(self, uuid: str, *, force: bool = False) -> dict:
        self.writes.append(("del_range", uuid))
        return {"result": "deleted"}

    async def get_dnsmasq_listen_interfaces(self) -> list[str]:
        return self.listening

    async def set_dnsmasq_listen_interfaces(self, names: list[str], *, force: bool = False):
        self.writes.append(("listen", names))
        return {"result": "saved"}

    async def reconfigure_dnsmasq(self, *, force: bool = False) -> dict:
        self.writes.append(("reconfigure", None))
        return {"status": "ok"}


def _adapter(api: _Api) -> OPNsenseAdapter:
    adapter = OPNsenseAdapter(
        host="192.0.2.1", username="key", password="secret", parent_interface="vtnet0"
    )
    adapter._api = api  # type: ignore[assignment]
    return adapter


async def _brain(api: _Api):
    return await _adapter(api).create_vlan_interface(
        vlan_id=3998,
        name="guests",
        subnet="198.18.98.0/24",
        gateway_ip="198.18.98.1",
        description="[FreeSdn:managed] guests",
    )


# ── helpers ─────────────────────────────────────────────────────────────────


def test_the_engines_scope_name_carries_the_tag() -> None:
    assert vlan_l3.engine_tag("vlan3998") == 3998
    assert vlan_l3.engine_tag("vlan0") is None and vlan_l3.engine_tag("opt1") is None
    assert vlan_l3.scope_marker(" vlan20 ") == "[FreeSdn:managed] vlan20"


def test_an_interface_is_found_by_name_or_device_only_when_assigned() -> None:
    assert vlan_l3.interface_named("opt1", [LAN, OPT1]) is OPT1
    assert vlan_l3.interface_named("vlan01", [LAN, OPT1]) is OPT1
    assert vlan_l3.interface_named("vlan01", [LAN, UNASSIGNED]) is None
    assert vlan_l3.carries(OPT1, "198.18.98.1") and not vlan_l3.carries(OPT1, "198.18.98.2")
    assert str(vlan_l3.network_of(OPT1, "198.18.98.100")) == "198.18.98.0/24"
    assert vlan_l3.network_of(OPT1, "10.0.0.1") is None


# ── the brain step ──────────────────────────────────────────────────────────


async def test_the_brain_step_refuses_and_writes_nothing_without_the_vlan() -> None:
    api = _Api()
    result = await _brain(api)
    assert not result.success and result.error_code == "NOT_SUPPORTED"
    assert api.writes == []
    text = result.error or ""
    assert "cannot give an interface an address" in text and "Nothing was changed" in text
    assert "add VLAN 3998 on vtnet0" in text and "198.18.98.1/24" in text


async def test_an_unassigned_vlan_is_named_in_the_steps() -> None:
    api = _Api(vlans=[VLAN_ROW], export=[LAN, UNASSIGNED])
    result = await _brain(api)
    assert not result.success and api.writes == []
    assert "assign vlan01 (Interfaces > Assignments)" in (result.error or "")
    assert "add VLAN" not in (result.error or "")


async def test_an_interface_with_another_address_is_named_with_what_it_has() -> None:
    other = {**OPT1, "ipv4": [{"ipaddr": "192.0.2.1/24"}]}
    result = await _brain(_Api(vlans=[VLAN_ROW], export=[LAN, other]))
    assert not result.success
    assert "give opt1 (guests, now 192.0.2.1/24) the static address 198.18.98.1/24" in (
        result.error or ""
    )


async def test_a_routed_vlan_the_operator_built_is_used_and_left_in_place() -> None:
    api = _Api(vlans=[VLAN_ROW], export=[LAN, OPT1])
    result = await _brain(api)
    assert result.success, result.error
    assert result.data["already_existed"] is True  # undoing the distribution keeps it
    assert result.data["interface"] == "opt1" and result.data["device"] == "vlan01"
    assert api.writes == []


async def test_a_plain_vlan_is_created_under_the_name_opnsense_gave_it() -> None:
    api = _Api()
    result = await _adapter(api).create_vlan_interface(vlan_id=3998, name="limb")
    assert result.success, result.error
    assert result.data["device"] == "vlan01"
    assert "subnet" not in result.data and "gateway_ip" not in result.data
    assert result.message == "Created VLAN 3998 on vtnet0 as vlan01"


# ── the DHCP backend ────────────────────────────────────────────────────────


async def test_the_dhcp_backend_is_the_server_that_is_switched_on() -> None:
    for servers, backend in (
        ({"kea_on": True, "dnsmasq_on": True}, "kea"),
        ({"kea_on": False, "dnsmasq_on": True}, "dnsmasq"),
        ({"kea_on": False, "dnsmasq_on": False}, "none"),
    ):
        assert await _adapter(_Api(servers=servers))._detect_dhcp_backend() == backend


async def test_with_neither_server_on_a_scope_is_refused_and_nothing_written() -> None:
    # An ISC box: ISC DHCP has no settings API on any OPNsense (its MVC API is lease
    # search and service control), so the old ISC branch posted to a path every box
    # answers with 404 (/api/dhcpv4/settings/set). The reason is said instead.
    api = _Api(servers={"kea_on": False, "dnsmasq_on": False})
    adapter = _adapter(api)
    for result in (await _scope(api), await adapter.delete_dhcp_scope("vlan3998")):
        assert not result.success and result.error_code == "CONFLICT"
        assert "Neither Dnsmasq nor Kea DHCP is switched on" in (result.error or "")
        assert "vlan3998" in (result.error or "")
    assert api.writes == []


# ── Dnsmasq scopes ──────────────────────────────────────────────────────────


async def _scope(api: _Api, start: str = "198.18.98.100", end: str = "198.18.98.200"):
    return await _adapter(api).create_dhcp_scope(
        interface="vlan3998",
        range_start=start,
        range_end=end,
        gateway="198.18.98.1",
        subnet="198.18.98.0/24",
    )


async def test_a_scope_is_a_dnsmasq_range_on_the_vlans_interface() -> None:
    api = _Api(vlans=[VLAN_ROW], export=[LAN, OPT1], listening=["lan"])
    result = await _scope(api)
    assert result.success, result.error
    assert api.writes == [
        (
            "add_range",
            {
                "interface": "opt1",
                "start_addr": "198.18.98.100",
                "end_addr": "198.18.98.200",
                "domain_type": "range",
                "description": "[FreeSdn:managed] vlan3998",
                "lease_time": "86400",
            },
        ),
        ("listen", ["lan", "opt1"]),  # a range where Dnsmasq does not listen serves nothing
        ("reconfigure", None),
    ]
    assert result.data["backend"] == "dnsmasq" and result.data["listen_added"] is True


async def test_dnsmasq_listening_everywhere_is_left_as_it_is() -> None:
    api = _Api(vlans=[VLAN_ROW], export=[LAN, OPT1], listening=[])
    result = await _scope(api)
    assert result.success and [w[0] for w in api.writes] == ["add_range", "reconfigure"]


async def test_no_scope_on_a_vlan_that_is_not_an_interface() -> None:
    api = _Api(vlans=[VLAN_ROW], export=[LAN, UNASSIGNED])
    result = await _scope(api)
    assert not result.success and result.error_code == "NOT_SUPPORTED"
    assert "Nothing was written" in (result.error or "") and api.writes == []


async def test_no_scope_outside_the_interfaces_network() -> None:
    api = _Api(vlans=[VLAN_ROW], export=[LAN, OPT1])
    result = await _scope(api, start="10.9.9.100", end="10.9.9.200")
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert api.writes == []


async def test_freesdns_range_already_there_is_not_added_twice() -> None:
    ours = {"uuid": RANGE_UUID, "interface": "opt1", "description": "[FreeSdn:managed] vlan3998"}
    api = _Api(vlans=[VLAN_ROW], export=[LAN, OPT1], ranges=[ours])
    result = await _scope(api)
    assert result.success and result.data["already_existed"] is True and api.writes == []


async def test_deleting_a_scope_deletes_only_freesdns_range() -> None:
    ours = {"uuid": RANGE_UUID, "interface": "opt1", "description": "[FreeSdn:managed] vlan3998"}
    theirs = {"uuid": OTHER_UUID, "interface": "opt1", "description": "office"}
    api = _Api(ranges=[theirs, ours])
    result = await _adapter(api).delete_dhcp_scope("vlan3998")
    assert result.success, result.error
    assert api.writes == [("del_range", RANGE_UUID), ("reconfigure", None)]


async def test_deleting_a_scope_looks_at_every_server_that_is_on() -> None:
    """E1416: with Kea and Dnsmasq on, only Kea was asked: the range on Dnsmasq stayed and
    served on, reported as already absent."""
    ours = {"uuid": RANGE_UUID, "interface": "opt1", "description": "[FreeSdn:managed] vlan3998"}
    api = _Api(ranges=[ours], servers={"kea_on": True, "dnsmasq_on": True})
    result = await _adapter(api).delete_dhcp_scope("vlan3998")
    assert result.success and not result.data.get("already_absent")
    assert api.writes == [("del_range", RANGE_UUID), ("reconfigure", None)]


async def test_deleting_a_scope_freesdn_never_made_says_so() -> None:
    api = _Api(ranges=[{"uuid": OTHER_UUID, "interface": "lan", "description": "LAN"}])
    result = await _adapter(api).delete_dhcp_scope("vlan3998")
    assert result.success and result.data["already_absent"] is True and api.writes == []


async def test_two_ranges_with_freesdns_marker_delete_nothing() -> None:
    marker = "[FreeSdn:managed] vlan3998"
    api = _Api(
        ranges=[
            {"uuid": RANGE_UUID, "description": marker},
            {"uuid": OTHER_UUID, "description": marker},
        ]
    )
    result = await _adapter(api).delete_dhcp_scope("vlan3998")
    assert not result.success and "nothing was deleted" in (result.error or "")
    assert api.writes == []


async def test_suppressing_dhcp_leaves_the_operators_range_and_says_so() -> None:
    theirs = {"uuid": OTHER_UUID, "interface": "opt1", "start_addr": "198.18.98.10",
              "end_addr": "198.18.98.20", "description": "office"}
    api = _Api(vlans=[VLAN_ROW], export=[LAN, OPT1], ranges=[theirs])
    result = await _adapter(api).suppress_dhcp(3998)
    assert not result.success and result.error_code == "CONFLICT"
    assert "198.18.98.10-198.18.98.20 on opt1" in (result.error or "") and api.writes == []


async def test_whether_an_alias_of_this_name_is_there() -> None:
    """E766: OPNsense searches the text in several fields, so the name is compared; an answer
    without every alias says nothing."""
    api = _Api()
    rows = [{"uuid": RANGE_UUID, "name": "office_net"}]
    page = {"rows": rows, "total": 1, "rowCount": 1, "current": 1}
    api.get_aliases = AsyncMock(return_value=page)  # type: ignore[attr-defined]
    assert await _adapter(api).has_alias("office_net") is True
    assert await _adapter(api).has_alias("office") is False
    for odd in ({}, [], {**page, "total": 2}):
        api.get_aliases = AsyncMock(return_value=odd)  # type: ignore[attr-defined]
        assert await _adapter(api).has_alias("office_net") is None, odd


async def test_whether_freesdn_has_a_scope_to_remove() -> None:
    """E716: only its own range counts, and one that cannot be read counts as there. So does
    an answer that does not hold every range (E765): an empty one was read as none."""
    ours = {"uuid": RANGE_UUID, "interface": "opt1", "description": "[FreeSdn:managed] vlan3998"}
    theirs = {"uuid": OTHER_UUID, "interface": "opt1", "description": "office"}
    assert await _adapter(_Api(ranges=[theirs, ours])).has_dnsmasq_scope("vlan3998") is True
    assert await _adapter(_Api(ranges=[theirs])).has_dnsmasq_scope("vlan3998") is False
    unread = _Api()
    unread.search_dnsmasq_ranges = None  # type: ignore[assignment, method-assign]
    assert await _adapter(unread).has_dnsmasq_scope("vlan3998") is True
    for odd in ({}, [], {"rows": [], "total": 1}, {"rows": [theirs], "total": 2}):
        unread.search_dnsmasq_ranges = AsyncMock(return_value=odd)  # type: ignore[method-assign]
        assert await _adapter(unread).has_dnsmasq_scope("vlan3998") is True, odd


async def test_suppressing_dhcp_on_a_bare_vlan_finds_nothing_to_do() -> None:
    api = _Api(vlans=[VLAN_ROW], export=[LAN, UNASSIGNED])
    result = await _adapter(api).suppress_dhcp(3998)
    assert result.success and result.data["already_absent"] is True and api.writes == []


async def test_an_assigned_vlans_device_drops_the_interface_label() -> None:
    # Lab 26.7: assigned, the VLAN search row says "vlan01 [FSDNPROOF]"; getItem "vlan01".
    labelled = {**VLAN_ROW, "vlanif": "vlan01 [FSDNPROOF]"}
    api = _Api(vlans=[labelled], export=[LAN, OPT1])
    listed = await _adapter(api).get_vlan_devices()
    assert listed.data["vlans"][0]["device"] == "vlan01"
    result = await _brain(api)
    assert result.success and result.data["interface"] == "opt1", result.error
