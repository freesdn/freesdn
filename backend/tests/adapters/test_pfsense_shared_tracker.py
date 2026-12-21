# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""pfSense rules that share a tracker.

FreeSDN addresses a pfSense rule by its ``tracker`` (REST API v2 ids are list
positions that shift). pfSense makes a tracker from the clock in seconds, so
rules made in the same second share it: the lab's 2.8.1 has two EasyRule pass
rules on WAN, tracker 1796430674, that differ only in destination port (443 and
22). Such a rule could not be edited or deleted from FreeSDN (409 "refusing to
guess"). The rules read now gives those rows a ``rule_ref`` (the tracker plus
the fields that tell them apart), the page sends it, and the client resolves it
on a fresh list; a rule with a tracker of its own is addressed as before.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.adapters.pfsense import refs
from app.adapters.pfsense.client import PfSenseAPIError
from app.modules.firewall.gateway_tables import pfsense_rule_refs
from tests.adapters.test_pfsense_apply import _make_change, _make_service
from tests.adapters.test_pfsense_v2_contract import (
    FakePfSense,
    _rule,
    make_adapter,
    make_client,
    writes_on,  # noqa: F401 - fixture
)

TRACKER = 1796430674


def _easyrule(dport: str) -> dict[str, Any]:
    # The lab box's two rules: identical but for the destination port.
    return _rule(
        TRACKER,
        "Passed via EasyRule",
        interface=["wan"],
        source="10.250.0.0/16",
        destination="10.250.0.12",
        destination_port=dport,
    )


def _box() -> FakePfSense:
    return FakePfSense(
        indexed={"/firewall/rules": [_easyrule("443"), _rule(100, "own"), _easyrule("22")]}
    )


def _ref(box: FakePfSense, dport: str) -> str:
    rows = pfsense_rule_refs(box.indexed["/firewall/rules"])
    return next(r["rule_ref"] for r in rows if r["destination_port"] == dport)


def test_only_rules_sharing_a_tracker_get_a_rule_ref() -> None:
    rows = pfsense_rule_refs(_box().indexed["/firewall/rules"])
    assert [("rule_ref" in r) for r in rows] == [True, False, True]
    fields = refs.decode(rows[2]["rule_ref"], "firewall_rules")
    assert fields["tracker"] == TRACKER and fields["destination_port"] == "22"
    assert fields["interface"] == "wan"  # a one-entry list as its entry
    assert rows[0]["rule_ref"] != rows[2]["rule_ref"]


async def test_the_page_reference_edits_the_rule_it_names(writes_on) -> None:  # noqa: F811
    box = _box()
    adapter = make_adapter(box)
    result = await adapter.toggle_firewall_rule(_ref(box, "22"), enabled=False)
    assert result.success, result.error
    assert box.last("PATCH", "/firewall/rule").body == {"disabled": True, "id": 2}
    rules = box.indexed["/firewall/rules"]
    assert [r["disabled"] for r in rules] == [False, False, True]


async def test_the_page_reference_deletes_the_rule_it_names(writes_on) -> None:  # noqa: F811
    box = _box()
    result = await make_adapter(box).delete_firewall_rule(_ref(box, "443"))
    assert result.success, result.error
    left = box.indexed["/firewall/rules"]
    assert [(r["tracker"], r["destination_port"]) for r in left] == [
        (100, "443"),
        (TRACKER, "22"),
    ]


async def test_the_tracker_alone_still_refuses_and_says_why(writes_on) -> None:  # noqa: F811
    box = _box()
    with pytest.raises(PfSenseAPIError) as caught:
        await make_client(box).delete_firewall_rule(TRACKER)
    assert caught.value.status_code == 409
    assert "same second" in str(caught.value)
    assert box.writes() == []


async def test_a_rule_with_its_own_tracker_is_addressed_as_before(writes_on) -> None:  # noqa: F811
    box = _box()
    await make_client(box).update_firewall_rule(100, {"descr": "renamed"})
    assert box.last("PATCH", "/firewall/rule").body == {"descr": "renamed", "id": 1}


async def test_a_reference_the_box_no_longer_matches_writes_nothing(writes_on) -> None:  # noqa: F811
    box = _box()
    ref = _ref(box, "22")
    box.indexed["/firewall/rules"][2]["destination_port"] = "2222"  # changed meanwhile
    result = await make_adapter(box).delete_firewall_rule(ref)
    assert not result.success and result.error_code == "NOT_FOUND"
    assert box.writes() == []


async def test_identical_rules_are_never_guessed(writes_on) -> None:  # noqa: F811
    box = FakePfSense(indexed={"/firewall/rules": [_easyrule("22"), _easyrule("22")]})
    key = refs.decode(_ref(box, "22"), "firewall_rules")
    with pytest.raises(PfSenseAPIError) as caught:
        await make_client(box).delete_firewall_rule(key)
    assert caught.value.status_code == 409
    assert box.writes() == []


async def test_a_floating_rule_on_several_interfaces_is_found(writes_on) -> None:  # noqa: F811
    box = FakePfSense(
        indexed={
            "/firewall/rules": [
                _easyrule("443"),
                {**_easyrule("22"), "interface": ["wan", "lan"], "floating": True},
            ]
        }
    )
    result = await make_adapter(box).delete_firewall_rule(_ref(box, "22"))
    assert result.success, result.error
    assert [r["destination_port"] for r in box.indexed["/firewall/rules"]] == ["443"]


async def test_another_table_s_reference_is_refused_before_any_request() -> None:
    box = _box()
    alias_ref = refs.encode({"name": "lan_hosts"})
    result = await make_adapter(box).delete_firewall_rule(alias_ref)
    assert not result.success and result.error_code == "INVALID_IDENTIFIER"
    assert box.calls == []


async def test_a_staged_rule_change_takes_the_reference_too() -> None:
    svc, client = _make_service()
    ref = _ref(_box(), "22")
    change = _make_change("pfsense.firewall.rule", "update", target_id=ref, payload={"descr": "x"})
    await svc.build_applier(change)(change)
    (key, payload), kwargs = client.update_firewall_rule.await_args
    assert key == refs.decode(ref, "firewall_rules") and payload == {"descr": "x"}
    assert kwargs == {"force": True}
