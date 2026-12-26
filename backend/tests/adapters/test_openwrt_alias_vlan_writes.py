# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OpenWrt address sets and the distribution engine's VLAN, as fw4 really loads them.

Found on the lab OpenWrt 25.12 (``fw4 check`` and ``nft list ruleset`` on the box):

* fw4 skips an ipset whose name is not an identifier (a space in it), drops every
  entry that is not an address or network of the set's family (an IPv6 address in
  the default IPv4 set, a host name), and warns on every reload about fw3's
  ``storage``. Each of those writes reported success. A rule naming a skipped set is
  dropped too ("references unknown set"): a block rule on such an alias blocked
  nothing.
* Two sets of one name are merged: two aliases would hold each other's members.
* A set whose family changes in place keeps its type in the kernel: ``fw4 reload``
  and ``fw4 restart`` then refuse the whole ruleset ("set already exists with
  different datatype") and no firewall change loads until the router reboots.
* A VLAN interface in no firewall zone met ``jump handle_reject`` for every packet,
  DHCP included: the distribution's DHCP scope could never answer.

The scenarios in ``test_openwrt_write_cassette.py`` replay these on the real box.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock

import pytest

from app.adapters.apply_context import apply_window
from app.adapters.openwrt.adapter import OpenWRTAdapter
from app.adapters.openwrt.client import OpenWRTAPIError


class _Uci:
    """UCI over ubus with state: named and anonymous sections, NOT_FOUND on a
    missing section, every call recorded."""

    def __init__(self, firewall: dict[str, dict[str, Any]] | None = None) -> None:
        self.config: dict[str, dict[str, dict[str, Any]]] = {
            "firewall": firewall
            if firewall is not None
            else {
                "cfg01e63d": {".type": "defaults", "input": "REJECT", "forward": "REJECT"},
                "cfg02dc81": {
                    ".type": "zone",
                    "name": "lan",
                    "network": ["lan"],
                    "input": "ACCEPT",
                },
                "cfg03dc81": {".type": "zone", "name": "wan", "network": ["wan", "wan6"]},
            },
            "network": {
                "lan": {".type": "interface", "device": "br-lan", "proto": "static"},
                "wan": {".type": "interface", "device": "eth1", "proto": "static"},
            },
            "dhcp": {"lan": {".type": "dhcp", "interface": "lan", "start": "100"}},
        }
        self.calls: list[tuple[str, str, dict[str, Any]]] = []
        self._next = 0x40

    async def __call__(self, path: str, method: str, params: dict[str, Any] | None = None):
        params = params or {}
        self.calls.append((path, method, params))
        if path == "network.interface" and method == "dump":
            return {
                "interface": [
                    {"interface": name, "up": True, "device": s.get("device", "")}
                    for name, s in self.config["network"].items()
                ]
            }
        if path != "uci":
            return {}
        sections = self.config.setdefault(params.get("config", ""), {})
        if method == "get":
            return {"values": {n: {".name": n, **s} for n, s in sections.items()}}
        if method == "add":
            self._next += 1
            name = params.get("name") or f"cfg{self._next:06x}"
            sections[name] = {".type": params["type"], **params.get("values", {})}
            return {"section": name}
        if method == "set":
            sections[params["section"]].update(params["values"])
            return {}
        if method == "delete":
            if "option" in params:
                sections.get(params["section"], {}).pop(params["option"], None)
                return {}
            if sections.pop(params["section"], None) is None:
                raise OpenWRTAPIError("Not found", code=4)
            return {}
        return {}  # commit, revert

    def sections(self, config: str, kind: str) -> dict[str, dict[str, Any]]:
        return {n: s for n, s in self.config[config].items() if s[".type"] == kind}

    def writes(self) -> list[tuple[str, str]]:
        return [
            (p, m)
            for p, m, params in self.calls
            if (p, m) != ("uci", "get") and params.get("command") != "/usr/sbin/nft"
        ]


def _adapter(box: _Uci) -> OpenWRTAdapter:
    adapter = OpenWRTAdapter(host="192.0.2.55", username="owned", password="synthetic")
    adapter._api._ensure_session = AsyncMock()  # type: ignore[method-assign]
    adapter._api._raw_call = box  # type: ignore[method-assign]
    return adapter


@pytest.fixture(autouse=True)
def _writable(monkeypatch):
    monkeypatch.setattr("app.adapters.openwrt.client._is_adapter_read_only", lambda: False)
    with apply_window():
        yield


# ── address sets ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize("name", ["FreeSDN cassette alias", "1st_set", "a,b", ""])
async def test_a_name_fw4_would_skip_is_refused_and_nothing_written(name: str) -> None:
    box = _Uci()
    result = await _adapter(box).create_alias({"name": name, "content": ["192.0.2.1"]})
    assert not result.success and result.error_code == "INVALID_ALIAS_NAME", result
    assert box.writes() == []


@pytest.mark.parametrize(
    "content",
    [["192.0.2.1", "2001:db8::1"], ["example.com"], ["192.0.2.1", "not-an-address"]],
)
async def test_entries_fw4_would_drop_are_refused_and_nothing_written(content) -> None:
    box = _Uci()
    result = await _adapter(box).create_alias({"name": "fsdn_set", "content": content})
    assert not result.success and result.error_code == "INVALID_ALIAS_ENTRY", result
    assert box.writes() == []


async def test_a_set_has_the_family_of_its_entries_and_no_fw3_storage() -> None:
    box = _Uci()
    adapter = _adapter(box)
    v4 = await adapter.create_alias(
        {"name": "fsdn_v4", "content": "192.0.2.1\n198.51.100.0/24\n", "enabled": True}
    )
    v6 = await adapter.create_alias(
        name="fsdn_v6", type="network", members=["2001:db8::/48"], description="d"
    )
    assert v4.success and v6.success
    sets = {s["name"]: s for s in box.sections("firewall", "ipset").values()}
    assert sets["fsdn_v4"]["family"] == "ipv4"
    assert sets["fsdn_v4"]["entry"] == ["192.0.2.1", "198.51.100.0/24"]
    assert sets["fsdn_v6"]["family"] == "ipv6" and sets["fsdn_v6"]["comment"] == "d"
    assert all("storage" not in s for s in sets.values())
    rows = {r["name"]: r for r in (await adapter.get_aliases()).data["aliases"]}
    assert (rows["fsdn_v4"]["family"], rows["fsdn_v6"]["family"]) == ("ipv4", "ipv6")


async def test_a_set_created_disabled_stays_disabled() -> None:
    box = _Uci()
    result = await _adapter(box).create_alias(
        {"name": "fsdn_off", "content": ["192.0.2.1"], "enabled": False}
    )
    assert result.success
    [section] = box.sections("firewall", "ipset").values()
    assert section["enabled"] == "0"


async def test_a_second_set_of_the_same_name_is_refused() -> None:
    box = _Uci()
    adapter = _adapter(box)
    assert (await adapter.create_alias({"name": "fsdn_set", "content": ["192.0.2.1"]})).success
    box.calls.clear()
    again = await adapter.create_alias({"name": "fsdn_set", "content": ["192.0.2.2"]})
    assert not again.success and again.error_code == "ALIAS_EXISTS"
    assert box.writes() == [] and len(box.sections("firewall", "ipset")) == 1


async def test_an_edit_keeps_the_family_and_refuses_what_fw4_drops() -> None:
    box = _Uci()
    adapter = _adapter(box)
    await adapter.create_alias({"name": "fsdn_set", "content": ["2001:db8::1"]})
    await adapter.create_alias({"name": "fsdn_other", "content": ["192.0.2.9"]})
    row = next(r for r in (await adapter.get_aliases()).data["aliases"] if r["name"] == "fsdn_set")

    edited = await adapter.update_alias(
        row["id"],
        {"name": "fsdn_set", "content": ["2001:db8::2", "2001:db8:1::/48"], "enabled": "0"},
    )
    assert edited.success, edited.error
    [section] = [s for s in box.sections("firewall", "ipset").values() if s["name"] == "fsdn_set"]
    assert (section["family"], section["entry"], section["enabled"]) == (
        "ipv6",
        ["2001:db8::2", "2001:db8:1::/48"],
        "0",
    )

    row = next(r for r in (await adapter.get_aliases()).data["aliases"] if r["name"] == "fsdn_set")
    box.calls.clear()
    for body, code in (
        ({"name": "fsdn_other"}, "ALIAS_EXISTS"),
        ({"name": "bad name"}, "INVALID_ALIAS_NAME"),
        ({"content": ["192.0.2.1", "2001:db8::2"]}, "INVALID_ALIAS_ENTRY"),
        ({"content": ["192.0.2.1"]}, "ALIAS_FAMILY_CHANGE"),
        ({"alias_type": "port", "content": ["443"]}, "INVALID_ALIAS_TYPE"),
    ):
        refused = await adapter.update_alias(row["id"], body)
        assert not refused.success and refused.error_code == code, (body, refused)
    assert box.writes() == []

    emptied = await adapter.update_alias(row["id"], {"content": []})  # keeps its family
    assert emptied.success, emptied.error
    [section] = [s for s in box.sections("firewall", "ipset").values() if s["name"] == "fsdn_set"]
    assert section["family"] == "ipv6"


# ── the distribution engine's VLAN on OpenWrt ─────────────────────────────────


async def test_a_new_vlan_gets_a_zone_of_its_own_and_its_scope_lets_dhcp_in() -> None:
    box = _Uci()
    adapter = _adapter(box)
    made = await adapter.create_vlan_interface(
        vlan_id=40, name="iot", subnet="192.0.2.0/24", gateway_ip="192.0.2.1"
    )
    assert made.success and made.data["firewall_zone"] == "vlan40", made
    zone = box.config["firewall"]["fsdn_vlan40"]
    assert (zone[".type"], zone["name"], zone["network"]) == ("zone", "vlan40", ["vlan40"])
    assert (zone["input"], zone["forward"], zone["output"]) == ("REJECT", "REJECT", "ACCEPT")

    scope = await adapter.create_dhcp_scope(
        interface="vlan40",
        range_start="192.0.2.100",
        range_end="192.0.2.150",
        gateway="192.0.2.1",
        subnet="192.0.2.0/24",
    )
    assert scope.success, scope.error
    rule = box.config["firewall"]["fsdn_dhcp_vlan40"]
    assert (rule["src"], rule["proto"], rule["dest_port"], rule["target"]) == (
        "vlan40",
        "udp",
        "67",
        "ACCEPT",
    )
    dhcp = box.config["dhcp"]["dhcp_vlan40"]
    assert (dhcp["interface"], dhcp["start"], dhcp["limit"]) == ("vlan40", "100", "51")
    restarts = [p["name"] for path, method, p in box.calls if (path, method) == ("rc", "init")]
    assert "firewall" in restarts and "dnsmasq" in restarts

    # Retraction, in the engine's order: everything the VLAN brought goes.
    assert (await adapter.delete_dhcp_scope("vlan40")).success
    assert "fsdn_dhcp_vlan40" not in box.config["firewall"]
    assert "dhcp_vlan40" not in box.config["dhcp"]
    assert (await adapter.delete_vlan_interface(vlan_id=40)).success
    assert "fsdn_vlan40" not in box.config["firewall"]
    assert "vlan40" not in box.config["network"]


async def test_an_existing_scope_whose_dhcp_rule_is_gone_gets_it_back() -> None:
    """G10-21: a scope already serving the range was
    reported as there before the firewall was looked at; its zone refuses input and the
    rule letting DHCP in was gone, so dnsmasq never answered. The rule is put back and
    the firewall restarted; with the rule there, nothing is written."""
    box = _Uci()
    adapter = _adapter(box)
    made = await adapter.create_vlan_interface(
        vlan_id=40, name="iot", subnet="192.0.2.0/24", gateway_ip="192.0.2.1"
    )
    assert made.success, made
    scope = {
        "interface": "vlan40",
        "range_start": "192.0.2.100",
        "range_end": "192.0.2.150",
        "gateway": "192.0.2.1",
        "subnet": "192.0.2.0/24",
    }
    assert (await adapter.create_dhcp_scope(**scope)).success
    del box.config["firewall"]["fsdn_dhcp_vlan40"]  # removed by hand
    box.calls.clear()

    again = await adapter.create_dhcp_scope(**scope)
    assert again.success and again.data["already_existed"] is True, again
    rule = box.config["firewall"]["fsdn_dhcp_vlan40"]
    assert (rule["src"], rule["dest_port"], rule["target"]) == ("vlan40", "67", "ACCEPT")
    restarts = [p["name"] for path, method, p in box.calls if (path, method) == ("rc", "init")]
    assert restarts == ["firewall"]

    box.calls.clear()
    third = await adapter.create_dhcp_scope(**scope)
    assert third.success and third.data["already_existed"] is True, third
    assert box.writes() == []


class _NoFirewallRestart(_Uci):
    """A router whose rpcd refuses the firewall's restart (an ACL without ``rc``)."""

    async def __call__(self, path: str, method: str, params: dict[str, Any] | None = None):
        if (path, method) == ("rc", "init") and (params or {}).get("name") == "firewall":
            self.calls.append((path, method, params or {}))
            raise OpenWRTAPIError("Access denied", code=6)
        return await super().__call__(path, method, params)


async def test_a_dhcp_rule_the_router_did_not_load_is_no_success() -> None:
    """the repair said the rule letting DHCP in
    was restored, and a new scope that needed the rule said it was created, while the
    router refused the firewall's restart, so DHCP stayed blocked. The rule is saved and
    the change says it is not loaded (an unsettled code: unresolved)."""
    box = _NoFirewallRestart()
    adapter = _adapter(box)
    made = await adapter.create_vlan_interface(
        vlan_id=40, name="iot", subnet="192.0.2.0/24", gateway_ip="192.0.2.1"
    )
    assert made.success, made
    scope = {
        "interface": "vlan40",
        "range_start": "192.0.2.100",
        "range_end": "192.0.2.150",
        "gateway": "192.0.2.1",
        "subnet": "192.0.2.0/24",
    }
    first = await adapter.create_dhcp_scope(**scope)
    assert not first.success and first.error_code == "FIREWALL_NOT_LOADED", first
    assert "dhcp_vlan40" in box.config["dhcp"]
    del box.config["firewall"]["fsdn_dhcp_vlan40"]  # removed by hand

    again = await adapter.create_dhcp_scope(**scope)
    assert not again.success and again.error_code == "FIREWALL_NOT_LOADED", again
    assert "fsdn_dhcp_vlan40" in box.config["firewall"]


class _Fw4Box(_Uci):
    """A router that runs what its last firewall restart loaded: ``nft list ruleset``
    answers fw4's table with that restart's handle and each loaded rule by fw4's
    comment (``!fw4: <name>``, as the lab OpenWrt 25.12 writes it). A restart it
    refuses (``refuse_restarts``, an ACL without ``rc``) loads nothing."""

    def __init__(self) -> None:
        super().__init__()
        self.refuse_restarts = 0
        self.handle = 1
        self.loaded: set[str] = set()

    async def __call__(self, path: str, method: str, params: dict[str, Any] | None = None):
        params = params or {}
        if (path, method) == ("rc", "init") and params.get("name") == "firewall":
            self.calls.append((path, method, params))
            if self.refuse_restarts:
                self.refuse_restarts -= 1
                raise OpenWRTAPIError("Access denied", code=6)
            self.handle += 1
            self.loaded = {
                s["name"]
                for s in self.config["firewall"].values()
                if s[".type"] == "rule" and s.get("name")
            }
            return {}
        if (path, method) == ("file", "exec") and params.get("command") == "/usr/sbin/nft":
            self.calls.append((path, method, params))
            items: list[dict[str, Any]] = [
                {"table": {"family": "inet", "name": "fw4", "handle": self.handle}}
            ]
            items += [
                {
                    "rule": {
                        "family": "inet",
                        "table": "fw4",
                        "chain": "input",
                        "comment": f"!fw4: {n}",
                    }
                }
                for n in sorted(self.loaded)
            ]
            return {"code": 0, "stdout": json.dumps({"nftables": items})}
        return await super().__call__(path, method, params)

    def restarts(self) -> list[str]:
        return [p["name"] for path, method, p in self.calls if (path, method) == ("rc", "init")]


_SCOPE = {
    "interface": "vlan40",
    "range_start": "192.0.2.100",
    "range_end": "192.0.2.150",
    "gateway": "192.0.2.1",
    "subnet": "192.0.2.0/24",
}
_DHCP_RULE = "FreeSDN: allow DHCP on vlan40"


async def _vlan40(box: _Fw4Box) -> OpenWRTAdapter:
    adapter = _adapter(box)
    made = await adapter.create_vlan_interface(
        vlan_id=40, name="iot", subnet="192.0.2.0/24", gateway_ip="192.0.2.1"
    )
    assert made.success, made
    return adapter


async def test_a_repair_whose_restart_was_refused_is_loaded_by_the_next_attempt() -> None:
    """SORT row 107: a repair whose firewall restart the router refused saved the rule
    letting DHCP in and never loaded it; the next attempt found the rule saved, said
    nothing changed and restarted nothing, and DHCP stayed blocked. It now reads the
    running ruleset and loads the rule; once loaded, nothing is written again."""
    box = _Fw4Box()
    adapter = await _vlan40(box)
    assert (await adapter.create_dhcp_scope(**_SCOPE)).success
    assert _DHCP_RULE in box.loaded
    del box.config["firewall"]["fsdn_dhcp_vlan40"]  # removed by hand
    box.loaded.discard(_DHCP_RULE)  # and the firewall restarted by hand

    box.refuse_restarts = 1
    refused = await adapter.create_dhcp_scope(**_SCOPE)
    assert not refused.success and refused.error_code == "FIREWALL_NOT_LOADED", refused
    assert "fsdn_dhcp_vlan40" in box.config["firewall"] and _DHCP_RULE not in box.loaded

    box.calls.clear()
    again = await adapter.create_dhcp_scope(**_SCOPE)
    assert again.success and again.data["already_existed"] is True, again
    assert "restored" in again.message
    assert box.restarts() == ["firewall"]
    assert _DHCP_RULE in box.loaded

    box.calls.clear()
    third = await adapter.create_dhcp_scope(**_SCOPE)
    assert third.success and "nothing changed" in third.message, third
    assert box.writes() == []


async def test_a_new_scope_loads_the_rule_an_earlier_refused_attempt_saved() -> None:
    """SORT row 107, the create path: a scope whose restart was refused left its rule
    saved and not loaded; with the scope's own section gone, a new scope found the rule
    saved and restarted nothing, so the zone still refused its DHCP."""
    box = _Fw4Box()
    adapter = await _vlan40(box)
    box.refuse_restarts = 1
    first = await adapter.create_dhcp_scope(**_SCOPE)
    assert not first.success and first.error_code == "FIREWALL_NOT_LOADED", first
    del box.config["dhcp"]["dhcp_vlan40"]  # the scope removed by hand, the rule left

    box.calls.clear()
    made = await adapter.create_dhcp_scope(**_SCOPE)
    assert made.success and not made.data.get("already_existed"), made
    assert "firewall" in box.restarts()
    assert _DHCP_RULE in box.loaded


class _SkipsDhcpRule(_Fw4Box):
    """fw4 loads its configuration and leaves FreeSDN's DHCP rule out of it (a rule it
    cannot place); the restart itself succeeds, with a new table handle."""

    async def __call__(self, path: str, method: str, params: dict[str, Any] | None = None):
        answer = await super().__call__(path, method, params)
        self.loaded.discard(_DHCP_RULE)
        return answer


async def test_a_restart_that_loads_without_the_dhcp_rule_is_no_success() -> None:
    """12-19 review: a restart that loaded counted as the rule loaded, so a new scope
    said it was created, and each repair restarted fw4 again and said the rule was
    restored, while the zone went on refusing DHCP."""
    box = _SkipsDhcpRule()
    adapter = await _vlan40(box)
    made = await adapter.create_dhcp_scope(**_SCOPE)
    assert not made.success and made.error_code == "FIREWALL_NOT_LOADED", made
    assert "without it" in (made.error or "")
    assert "dhcp_vlan40" in box.config["dhcp"]

    repaired = await adapter.create_dhcp_scope(**_SCOPE)
    assert not repaired.success and repaired.error_code == "FIREWALL_NOT_LOADED", repaired


async def test_a_saved_rule_on_an_unreadable_ruleset_claims_nothing() -> None:
    """Where the ruleset cannot be read (no ``nft`` grant), the saved rule is taken as
    loaded, as the restart check takes it: nothing is restarted for it."""
    box = _Uci()
    adapter = _adapter(box)
    made = await adapter.create_vlan_interface(
        vlan_id=40, name="iot", subnet="192.0.2.0/24", gateway_ip="192.0.2.1"
    )
    assert made.success, made
    assert (await adapter.create_dhcp_scope(**_SCOPE)).success
    box.calls.clear()
    again = await adapter.create_dhcp_scope(**_SCOPE)
    assert again.success and "nothing changed" in again.message, again
    assert box.writes() == []


async def test_a_vlan_a_zone_already_lists_gets_no_second_zone_and_no_rule_on_accept() -> None:
    """The operator's zone lists the interface (fw3's space-separated option);
    it accepts input, so DHCP needs no rule either."""
    firewall = {
        "cfg01e63d": {".type": "defaults", "input": "REJECT"},
        "cfg02dc81": {".type": "zone", "name": "lan", "network": "lan vlan40", "input": "ACCEPT"},
    }
    box = _Uci(firewall)
    adapter = _adapter(box)
    made = await adapter.create_vlan_interface(
        vlan_id=40, subnet="192.0.2.0/24", gateway_ip="192.0.2.1"
    )
    assert made.success and made.data["firewall_zone"] is None
    await adapter.create_dhcp_scope(
        interface="vlan40",
        range_start="192.0.2.100",
        range_end="192.0.2.150",
        subnet="192.0.2.0/24",
    )
    assert set(box.config["firewall"]) == set(firewall)


async def test_a_zone_that_inherits_a_rejecting_default_gets_the_dhcp_rule() -> None:
    firewall = {
        "cfg01e63d": {".type": "defaults", "input": "REJECT"},
        "cfg02dc81": {".type": "zone", "name": "guest", "network": ["vlan40"]},
    }
    box = _Uci(firewall)
    adapter = _adapter(box)
    await adapter.create_dhcp_scope(
        interface="vlan40",
        range_start="192.0.2.100",
        range_end="192.0.2.150",
        subnet="192.0.2.0/24",
    )
    assert box.config["firewall"]["fsdn_dhcp_vlan40"]["src"] == "guest"


async def test_deleting_a_vlan_already_gone_still_removes_its_leftover_zone() -> None:
    box = _Uci()
    box.config["firewall"]["fsdn_vlan40"] = {".type": "zone", "name": "vlan40"}
    adapter = _adapter(box)
    result = await adapter.delete_vlan_interface(vlan_id=40)
    assert result.success and not (result.data or {}).get("already_absent")
    assert "fsdn_vlan40" not in box.config["firewall"]
    gone = await adapter.delete_vlan_interface(vlan_id=40)
    assert gone.success and gone.data["already_absent"] is True


_SERVES = {".type": "dhcp", "interface": "vlan40", "start": "20", "limit": "9"}


async def test_removing_a_scope_takes_freesdns_section_and_says_what_still_serves() -> None:
    """Two sections for one interface: the first was deleted, whoever's it was, and the
    step said the scope was gone while the other kept serving."""
    box = _Uci()
    box.config["dhcp"] = {"by_hand": dict(_SERVES), "dhcp_vlan40": dict(_SERVES)}
    result = await _adapter(box).delete_dhcp_scope("vlan40")
    assert result.success and list(box.config["dhcp"]) == ["by_hand"]
    assert "by_hand" in result.data["left_in_place"]

    box.config["dhcp"] = {"off": {**_SERVES, "ignore": "1"}, "dhcp_vlan40": dict(_SERVES)}
    result = await _adapter(box).delete_dhcp_scope("vlan40")
    assert result.success and list(box.config["dhcp"]) == ["off"]
    assert "left_in_place" not in result.data


async def test_of_two_sections_that_are_not_freesdns_none_is_removed() -> None:
    box = _Uci()
    box.config["dhcp"] = {"by_hand": dict(_SERVES), "other": dict(_SERVES)}
    for result in (
        await _adapter(box).delete_dhcp_scope("vlan40"),
        await _adapter(box).suppress_dhcp(40),
    ):
        assert not result.success and "othing was changed" in str(result.error).replace(
            "nothing", "Nothing"
        )
        assert set(box.config["dhcp"]) == {"by_hand", "other"}


async def test_dhcp_is_off_only_when_no_section_serves() -> None:
    """FreeSDN's own section was off and one made by hand served: the idle one went, and
    the step was a success. Two that were both off stopped the step."""
    off = {**_SERVES, "ignore": "1"}
    box = _Uci()
    box.config["dhcp"] = {"by_hand": dict(_SERVES), "dhcp_vlan40": dict(off)}
    result = await _adapter(box).suppress_dhcp(40)
    assert not result.success and "by_hand" in str(result.error)
    assert set(box.config["dhcp"]) == {"by_hand", "dhcp_vlan40"}

    box.config["dhcp"] = {"by_hand": dict(off), "other": dict(off)}
    assert (await _adapter(box).suppress_dhcp(40)).success
    assert set(box.config["dhcp"]) == {"by_hand", "other"}

    box.config["dhcp"] = {"by_hand": dict(off), "dhcp_vlan40": dict(_SERVES)}
    assert (await _adapter(box).suppress_dhcp(40)).success
    assert set(box.config["dhcp"]) == {"by_hand"}
