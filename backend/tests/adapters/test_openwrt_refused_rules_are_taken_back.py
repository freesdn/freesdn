# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A firewall change that OpenWrt cannot load is refused, or taken back (E2017).

fw4 reads a section and leaves it out when it is wrong, but hands some of its values to nft as
they are. nft then refuses the whole rule set, and the entry stayed saved on the router (lab
OpenWrt 25.12).
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import HTTPException

from app.adapters.base import AdapterResult
from app.adapters.openwrt.adapter import OpenWRTAdapter
from app.services.adapter_openwrt_firewall import _unwrap
from tests.adapters.test_openwrt_alias_vlan_writes import _adapter, _Uci, _writable

__all__ = ["_writable"]

RULE = {"name": "block", "src": "wan", "proto": "tcp", "dest_port": "7788", "target": "DROP"}
FORWARD = {
    "destination_port": "7785",
    "target_ip": "192.0.2.5",
    "target_port": "80",
    "description": "camera",
}
NAT = {"interface": "wan", "source_net": "192.0.2.0/24", "target": "198.51.100.9"}
ALIAS = {"name": "office", "content": ["192.0.2.5"]}
METHOD = {
    "rule": "create_firewall_rule",
    "forward": "create_port_forward",
    "nat": "create_source_nat_rule",
    "alias": "create_alias",
}
BODY: dict[str, dict[str, Any]] = {"rule": RULE, "forward": FORWARD, "nat": NAT, "alias": ALIAS}


class _Box(_Uci):
    """A router whose nft refuses the rule set while a section holds ``poison``."""

    poison: tuple[str, Any] = ("target", "NOT A TARGET")

    def __init__(self, *sections: dict[str, Any]) -> None:
        super().__init__({f"cfg{n:02x}0000": dict(s) for n, s in enumerate(sections, 1)})
        self.handle = 7
        self.fails_at: str | None = None
        self.loads: list[bool] = []

    def _bad(self) -> bool:
        option, value = self.poison
        return any(
            s.get(option) == value and str(s.get("enabled", "1")) != "0"
            for s in self.config["firewall"].values()
        )

    async def __call__(self, path: str, method: str, params: dict[str, Any] | None = None):
        params = params or {}
        if method == self.fails_at and self.loads:
            raise RuntimeError("the router went away")
        if (path, method) == ("rc", "init") and params.get("name") == "firewall":
            self.loads.append(not self._bad())
            self.handle += self.loads[-1]
        if method == "set" and path == "uci":
            section = self.config[params["config"]][params["section"]]
            self.calls.append((path, method, params))
            for key, value in params["values"].items():
                section.pop(key, None) if value == "" else section.update({key: value})
            return {}
        return await super().__call__(path, method, params)

    def rows(self, kind: str) -> list[dict[str, Any]]:
        return list(self.sections("firewall", kind).values())


def _on(box: _Box) -> OpenWRTAdapter:
    adapter = _adapter(box)

    async def handle() -> int:
        return box.handle

    adapter._api.get_fw4_table_handle = handle  # type: ignore[method-assign]
    return adapter


async def _create(box: _Box, kind: str, **changed: Any) -> AdapterResult:
    result: AdapterResult = await getattr(_on(box), METHOD[kind])({**BODY[kind], **changed})
    return result


REFUSED: list[tuple[str, dict[str, Any], str]] = [
    ("alias", {"name": "vlan"}, "'vlan' is a word of the firewall"),
    ("alias", {"name": "devices"}, "choose another name"),
    ("alias", {"description": "x" * 129}, "128 characters"),
    ("forward", {"description": "x" * 110}, "109 characters"),
    ("nat", {"description": "x" * 123}, "122 characters"),
    ("rule", {"name": "x" * 123}, "122 characters"),
    ("rule", {"name": "é" * 62}, "accent"),
    ("rule", {"log": "x" * 128}, "log text"),
    ("rule", {"src_ip": "192.0.2.9-192.0.2.5"}, "ends before it begins"),
    ("rule", {"src_ip": ["192.0.2.1", "!192.0.2.5/33"]}, "32 at most"),
    ("rule", {"dest_ip": "2001:db8::1/129"}, "128 at most"),
    ("forward", {"source_net": "192.0.2.5/33"}, "32 at most"),
    ("forward", {"target_ip": "192.0.2.9-192.0.2.5"}, "ends before it begins"),
    ("nat", {"target": "198.51.100.9-198.51.100.5"}, "ends before it begins"),
    ("rule", {"proto": "foo"}, "protocol 'foo'"),
    ("rule", {"proto": "256"}, "protocol '256'"),
    ("rule", {"limit": "0/second"}, "limit of 0"),
    ("rule", {"log_limit": "0"}, "log_limit of 0"),
    ("rule", {"limit": "5/second", "limit_burst": "-1"}, "limit_burst"),
    ("rule", {"device": "x" * 16}, "15 characters"),
    ("rule", {"start_date": "2027-05-01", "stop_date": "2027-04-01"}, "ends before it begins"),
]


@pytest.mark.parametrize(("kind", "changed", "words"), REFUSED)
async def test_a_value_that_nft_refuses_is_not_written(
    kind: str, changed: dict[str, Any], words: str
) -> None:
    box = _Box()
    result = await _create(box, kind, **changed)
    assert (result.success, result.error_code) == (False, "INVALID_CONFIG")
    assert words in (result.error or "") and "Nothing was written" in (result.error or "")
    assert box.writes() == []


TAKEN: list[tuple[str, dict[str, Any]]] = [
    ("alias", {"name": "office", "description": "x" * 128}),
    ("forward", {"description": "x" * 109}),
    ("nat", {"description": "x" * 122}),
    ("rule", {"name": "x" * 122, "log": "1"}),
    ("rule", {"proto": "tcp udp"}),
    ("rule", {"proto": ["esp", "!47", "OSPF", "sctp", "all"]}),
    ("rule", {"src_ip": ["192.0.2.5-192.0.2.9", "!192.0.2.0/24", "0.0.0.0/0"]}),
    ("rule", {"src_ip": "192.0.2.1/255.255.0.255"}),
    ("rule", {"limit": "10/hour", "limit_burst": 5, "log_limit": "1/minute"}),
    ("rule", {"device": "br-lan", "start_date": "2027-04-01", "stop_date": "2027-04-01"}),
]


@pytest.mark.parametrize(("kind", "changed"), TAKEN)
async def test_what_nft_takes_is_written_as_before(kind: str, changed: dict[str, Any]) -> None:
    box = _Box()
    result = await _create(box, kind, **changed)
    assert result.success, result.error
    assert box.loads == [True] and len(box.config["firewall"]) == 1


@pytest.mark.parametrize("kind", ["rule", "forward", "nat", "alias"])
async def test_a_new_entry_that_the_router_refuses_is_taken_back(kind: str) -> None:
    there = {".type": "rule", "name": "older"}
    box = _Box(there)
    box.poison = {
        "rule": ("dest_port", "7788"),
        "forward": ("src_dport", "7785"),
        "nat": ("src_dip", "198.51.100.9"),
        "alias": ("name", "office"),
    }[kind]
    result = await _create(box, kind)
    assert (result.success, result.error_code) == (False, "INVALID_CONFIG")
    assert "FreeSDN took it back" in (result.error or "")
    assert list(box.config["firewall"].values()) == [there]
    assert box.loads == [False, True], "the rules from before were not loaded again"


async def test_an_edit_that_the_router_refuses_is_taken_back() -> None:
    before = {".type": "rule", **RULE, "src_ip": ["192.0.2.1", "192.0.2.2"]}
    box = _Box(before, {".type": "rule", "name": "other"})
    box.poison = ("target", "LOG")
    adapter = _on(box)
    rule_id = (await adapter.get_firewall_rules()).data["rules"][0]["id"]
    sent = {"target": "LOG", "src_ip": "192.0.2.3", "dest_ip": "192.0.2.4"}
    result = await adapter.update_firewall_rule(rule_id, sent)
    assert (result.success, result.error_code) == (False, "INVALID_CONFIG")
    assert box.rows("rule")[0] == before
    assert box.loads == [False, True]


async def test_a_change_beside_an_older_refused_entry_says_so() -> None:
    bad = {".type": "rule", "name": "older", "target": "NOT A TARGET"}
    box = _Box(bad)
    result = await _create(box, "rule")
    assert (result.success, result.error_code) == (False, "CONFLICT")
    assert "was there before" in (result.error or "") and "fw4 check" in (result.error or "")
    assert box.rows("rule") == [bad]


async def test_the_repair_of_one_of_two_refused_entries_stays() -> None:
    """Taken back, no edit could ever repair a router with two of them."""
    bad = {".type": "rule", **RULE, "target": "NOT A TARGET"}
    box = _Box(bad, {**bad, "name": "second"})
    adapter = _on(box)
    ids = [row["id"] for row in (await adapter.get_firewall_rules()).data["rules"]]
    result = await adapter.update_firewall_rule(ids[0], {"target": "DROP"})
    assert (result.success, result.error_code) == (False, "FIREWALL_NOT_LOADED")
    assert "fw4 check" in (result.error or "")
    assert [row["target"] for row in box.rows("rule")] == ["DROP", "NOT A TARGET"]
    box.loads.clear()
    ids = [row["id"] for row in (await adapter.get_firewall_rules()).data["rules"]]
    assert (await adapter.update_firewall_rule(ids[1], {"target": "DROP"})).success


@pytest.mark.parametrize("how", ["off", "deleted", "renamed"])
async def test_a_refused_alias_that_is_there_can_be_repaired(how: str) -> None:
    bad = {".type": "ipset", "name": "vlan", "match": "src_net", "entry": ["192.0.2.5"]}
    box = _Box(bad)
    box.poison = ("name", "vlan")
    adapter = _on(box)
    alias_id = (await adapter.get_aliases()).data["aliases"][0]["id"]
    edit = await adapter.update_alias(alias_id, {"description": "servers"})
    assert edit.error_code == "INVALID_CONFIG" and "'vlan'" in (edit.error or "")
    if how == "deleted":
        result = await adapter.delete_alias(alias_id)
    else:
        sent = {"enabled": False} if how == "off" else {"name": "office"}
        result = await adapter.update_alias(alias_id, sent)
    assert result.success, result.error
    assert box.loads == [True]


@pytest.mark.parametrize("lost", ["get", "delete", "commit"])
async def test_a_change_that_cannot_be_taken_back_is_told_as_saved(lost: str) -> None:
    box = _Box()
    box.poison, box.fails_at = ("dest_port", "7788"), lost
    result = await _create(box, "rule")
    assert (result.success, result.error_code) == (False, "FIREWALL_NOT_LOADED")
    assert "could not take the change back: correct or delete it" in (result.error or "")


def _answer(code: str) -> SimpleNamespace:
    return SimpleNamespace(success=False, error="the reason", error_code=code, data=None)


@pytest.mark.parametrize(
    ("code", "status"), [("INVALID_CONFIG", 400), ("CONFLICT", 409), ("UCI_ERROR", 502)]
)
def test_pending_changes_gives_the_reason_and_not_an_unknown_outcome(
    code: str, status: int
) -> None:
    with pytest.raises(HTTPException) as told:
        _unwrap(_answer(code))
    assert (told.value.status_code, told.value.detail) == (status, "the reason")


def test_pending_changes_says_that_a_saved_change_is_not_loaded() -> None:
    """The chokepoint keeps the reason of a failed result it is given, not of an error."""
    saved = _answer("FIREWALL_NOT_LOADED")
    assert _unwrap(saved) is saved
