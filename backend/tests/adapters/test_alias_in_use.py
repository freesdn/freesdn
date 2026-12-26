# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An address list that firewall rules match by is not taken away from them (E1486).

fw4 leaves a rule out that names a set it does not have; RouterOS matches nothing by a list
without entries. A block rule then blocked nothing, and the change said success. OPNsense
and pfSense refuse it themselves.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.mikrotik.client import MikroTikAPIError
from tests.adapters.test_openwrt_alias_vlan_writes import _adapter, _Uci, _writable  # noqa: F401

# ---- OpenWrt ----------------------------------------------------------------


def _box(*rules: dict[str, Any], **sets: dict[str, Any]) -> _Uci:
    one = {".type": "ipset", "name": "bad_hosts", "family": "ipv4", "entry": ["192.0.2.1"]}
    named = {f"r{n}": {".type": "rule", **rule} for n, rule in enumerate(rules)}
    return _Uci(firewall={"bad": one, **sets, **named})


async def _change(box: _Uci, change: str) -> Any:
    adapter = _adapter(box)
    (row,) = [a for a in (await adapter.get_aliases()).data["aliases"] if a["uci_name"] == "bad"]
    if change == "delete by name":
        return await adapter.delete_alias(name="bad_hosts")
    if change == "delete":
        return await adapter.delete_alias(row["id"])
    return await adapter.update_alias(
        row["id"], {"name": "worse_hosts"} if change == "rename" else {"enabled": False}
    )


CHANGES = ["delete", "delete by name", "rename", "turn off"]


@pytest.mark.parametrize("change", CHANGES)
@pytest.mark.parametrize(
    "option", ["bad_hosts", "bad_hosts src_net", "!bad_hosts src", "! bad_hosts"]
)
async def test_an_openwrt_set_a_rule_names_stays(change: str, option: str) -> None:
    box = _box({"name": "Block bad", "ipset": option}, {"ipset": option, "enabled": "0"})

    result = await _change(box, change)

    assert not result.success and result.error_code == "CONFLICT", result
    assert "used by 'Block bad', 'r1' in" in result.error
    assert "Nothing was changed" in result.error
    assert box.writes() == []


@pytest.mark.parametrize("change", CHANGES)
async def test_an_openwrt_set_no_rule_names_is_changed(change: str) -> None:
    """A set of a longer name is another one."""
    box = _box({"name": "Other", "ipset": "bad_hosts_2 src"}, {"name": "None"})

    assert (await _change(box, change)).success
    assert ("uci", "commit") in box.writes()


async def test_an_openwrt_set_made_twice_can_lose_one() -> None:
    """fw4 merges two sets of a name: the rule keeps its set."""
    twin = {".type": "ipset", "name": "bad_hosts", "entry": ["192.0.2.2"]}
    box = _box({"name": "Block bad", "ipset": "bad_hosts"}, twin=twin)

    assert (await _change(box, "delete")).success


async def test_an_openwrt_set_in_use_can_get_other_entries() -> None:
    box = _box({"name": "Block bad", "ipset": "bad_hosts"})
    adapter = _adapter(box)
    (row,) = (await adapter.get_aliases()).data["aliases"]

    page = {"name": "bad_hosts", "enabled": True, "content": ["192.0.2.9"]}
    result = await adapter.update_alias(row["id"], page)

    assert result.success, result.error
    assert box.config["firewall"]["bad"]["entry"] == ["192.0.2.9"]


# ---- MikroTik ---------------------------------------------------------------

ENTRIES = [
    {".id": "*1", "list": "bad", "address": "192.0.2.1"},
    {".id": "*2", "list": "bad", "address": "192.0.2.2"},
    {".id": "*3", "list": "alone", "address": "192.0.2.3"},
]


def _router(**rules: Any) -> tuple[MikroTikAdapter, MagicMock]:
    adapter = MikroTikAdapter(host="192.0.2.250", username="admin", password="x")
    api = MagicMock()

    async def lists(*, list_name: str | None = None) -> list[dict[str, str]]:
        return [e for e in ENTRIES if list_name in (None, e["list"])]

    async def entry(eid: str) -> dict[str, str]:
        return next(e for e in ENTRIES if e[".id"] == eid)

    api.get_firewall_address_lists = lists
    api.get_firewall_address_list = entry
    api.delete_firewall_address_list = AsyncMock(return_value={})
    for menu in ("filter", "nat", "mangle", "raw"):
        read = AsyncMock(return_value=[])
        if menu in rules:
            read = AsyncMock(**{"side_effect" if menu == "raw" else "return_value": rules[menu]})
        setattr(api, f"get_firewall_{menu}_rules", read)
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


@pytest.mark.parametrize("side", ["src-address-list", "dst-address-list"])
@pytest.mark.parametrize("value", ["bad", "!bad"])
@pytest.mark.parametrize(
    ("menu", "kind"), [("filter", "filter"), ("nat", "NAT"), ("mangle", "mangle")]
)
async def test_a_routeros_list_a_rule_names_stays(
    menu: str, kind: str, value: str, side: str
) -> None:
    rules = [{".id": "*A", side: value, "comment": "block them"}, {".id": "*B", side: "bad2"}]
    adapter, api = _router(**{menu: rules})

    result = await adapter.delete_alias(name="bad")

    assert not result.success and result.error_code == "CONFLICT", result
    assert f"used by {kind} rule *A (block them) on the router" in result.error
    api.delete_firewall_address_list.assert_not_awaited()


async def test_a_routeros_list_no_rule_names_is_deleted() -> None:
    adapter, api = _router(filter=[{".id": "*A", "src-address-list": "alone"}])

    result = await adapter.delete_alias(name="bad")

    assert result.success, result.error
    assert [c.args[0] for c in api.delete_firewall_address_list.await_args_list] == ["*1", "*2"]


async def test_one_address_is_taken_off_a_routeros_list_in_use() -> None:
    """Its last one too: a rule for a list with nobody in it is what was asked for."""
    adapter, api = _router(filter=[{".id": "*A", "src-address-list": "alone"}])

    result = await adapter.delete_alias("*3")

    assert result.success, result.error
    api.delete_firewall_address_list.assert_awaited_once()


async def test_rules_the_router_does_not_answer_keep_the_list() -> None:
    adapter, api = _router(raw=MikroTikAPIError("busy", 500))

    result = await adapter.delete_alias(name="bad")

    assert not result.success and result.error_code != "OUTCOME_UNKNOWN", result
    api.delete_firewall_address_list.assert_not_awaited()
