# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E527: an OpenWrt DHCP scope hands out the DNS servers, domain and lease time asked for.

A distributed VLAN's DNS servers and domain were left out of the section and the step read
done. Changing only these, or the lease time, on a scope that was there answered "already
hands out ...; nothing changed" and kept the old ones. dnsmasq reads them from the
section's ``dhcp_option`` list: ``6,<servers>`` and ``15,<domain>``.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from app.adapters.apply_context import apply_window
from app.adapters.base import already_existed
from app.modules.gateway.services.distribution_service import _left_in_place
from tests.adapters.test_openwrt_alias_vlan_writes import _SCOPE, _Fw4Box, _vlan40

SECTION = "dhcp_vlan40"
ASKED = {
    **_SCOPE,
    "dns_servers": ["192.0.2.53", "198.51.100.53"],
    "domain_name": "iot.example.test",
    "lease_time": 7200,
}


@pytest.fixture(autouse=True)
def _writable(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr("app.adapters.openwrt.client._is_adapter_read_only", lambda: False)
    with apply_window():
        yield


def _dhcp_writes(box: _Fw4Box) -> list[str]:
    return [m for p, m, params in box.calls if p == "uci" and m != "get" and "dhcp" in str(params)]


async def test_a_new_scope_hands_out_what_was_asked() -> None:
    """E527: the section had neither option."""
    box = _Fw4Box()
    made = await (await _vlan40(box)).create_dhcp_scope(**ASKED)
    assert made.success and not already_existed(made)
    stored = box.config["dhcp"][SECTION]
    assert stored.get("dhcp_option") == ["6,192.0.2.53,198.51.100.53", "15,iot.example.test"]
    assert stored["leasetime"] == "2h"


async def test_a_lease_that_is_no_whole_hour_is_not_cut() -> None:
    """E527: 5400 seconds was written as one hour."""
    box = _Fw4Box()
    await (await _vlan40(box)).create_dhcp_scope(**{**ASKED, "lease_time": 5400})
    assert box.config["dhcp"][SECTION]["leasetime"] == "5400s"


@pytest.mark.parametrize(
    ("change", "option", "value", "said"),
    [
        (
            {"dns_servers": ["192.0.2.54"]},
            "dhcp_option",
            ["42,192.0.2.1", "6,192.0.2.54", "15,iot.example.test"],
            "DNS servers now 192.0.2.54 (before: 192.0.2.53,198.51.100.53)",
        ),
        (
            {"domain_name": "new.example.test"},
            "dhcp_option",
            ["42,192.0.2.1", "6,192.0.2.53,198.51.100.53", "15,new.example.test"],
            "domain now new.example.test (before: iot.example.test)",
        ),
        ({"lease_time": 3600}, "leasetime", "1h", "lease time now 3600 s (before: 7200 s)"),
        (
            {"dns_servers": [], "domain_name": ""},
            "dhcp_option",
            ["42,192.0.2.1"],
            "DNS servers now the router itself",
        ),
    ],
)
async def test_a_changed_answer_reaches_freesdns_own_scope(
    change: dict[str, Any], option: str, value: Any, said: str
) -> None:
    """E527: nothing was written and the answer was "nothing changed". The scope's other
    options stay. It was there before, so an undo of this step must not delete it; what
    was changed is in the step's reason."""
    box = _Fw4Box()
    adapter = await _vlan40(box)
    assert (await adapter.create_dhcp_scope(**ASKED)).success
    stored = box.config["dhcp"][SECTION]
    stored["dhcp_option"] = ["42,192.0.2.1", *stored.get("dhcp_option", [])]
    box.calls.clear()

    result = await adapter.create_dhcp_scope(**{**ASKED, **change})
    assert result.success, result
    assert box.config["dhcp"][SECTION][option] == value
    assert _dhcp_writes(box)[-1] == "commit"
    assert already_existed(result)
    assert said in (_left_in_place(result) or "") and said in result.message


async def test_the_same_scope_again_changes_nothing() -> None:
    box = _Fw4Box()
    adapter = await _vlan40(box)
    assert (await adapter.create_dhcp_scope(**ASKED)).success
    box.calls.clear()
    again = await adapter.create_dhcp_scope(**ASKED)
    assert already_existed(again) and _left_in_place(again) is None
    assert "nothing changed" in again.message
    assert _dhcp_writes(box) == []


@pytest.mark.parametrize(
    "unsaid", [{}, {"dns_servers": None, "domain_name": None, "lease_time": None}]
)
async def test_a_call_that_does_not_say_leaves_what_is_there(unsaid: dict[str, Any]) -> None:
    """A caller that names no servers, no domain and no lease time (None) is not one that
    asks for none, or for the lease time a new scope gets."""
    box = _Fw4Box()
    adapter = await _vlan40(box)
    assert (await adapter.create_dhcp_scope(**ASKED)).success
    box.calls.clear()
    again = await adapter.create_dhcp_scope(**{**_SCOPE, **unsaid})
    assert already_existed(again) and _dhcp_writes(box) == []


@pytest.mark.parametrize(
    ("asked", "left"),
    [
        ({"dns_servers": None, "domain_name": ""}, ["6,192.0.2.53,198.51.100.53"]),
        ({"dns_servers": [], "domain_name": None}, ["15,iot.example.test"]),
        (
            {"dns_servers": ["192.0.2.54"], "domain_name": None},
            ["15,iot.example.test", "6,192.0.2.54"],
        ),
        (
            {"dns_servers": None, "domain_name": "new.example.test"},
            ["6,192.0.2.53,198.51.100.53", "15,new.example.test"],
        ),
    ],
    ids=["no domain", "no servers", "other servers", "another domain"],
)
async def test_what_is_not_said_stays_and_what_is_empty_goes(
    asked: dict[str, Any], left: list[str]
) -> None:
    """E527: each by itself. An empty domain beside servers left unsaid kept the old
    domain, and servers named without a word on the domain took the domain out."""
    box = _Fw4Box()
    adapter = await _vlan40(box)
    assert (await adapter.create_dhcp_scope(**ASKED)).success
    result = await adapter.create_dhcp_scope(**{**ASKED, **asked})
    assert result.success, result
    assert box.config["dhcp"][SECTION]["dhcp_option"] == left


SERVERS = {"unset": None, "cleared": [], "set": ["192.0.2.54"]}
DOMAINS = {"unset": None, "cleared": "", "set": "new.example.test"}


@pytest.mark.parametrize("domain", DOMAINS)
@pytest.mark.parametrize("servers", SERVERS)
async def test_servers_and_domain_are_each_judged_by_itself(servers: str, domain: str) -> None:
    """E527: None keeps what a scope has, empty clears it, a value is set, in every pair,
    and a new scope is sent only what has a value."""
    asked = {"dns_servers": SERVERS[servers], "domain_name": DOMAINS[domain]}
    new = {"unset": "", "cleared": ""}
    old = {"cleared": ""}
    for kept, there in ((new, False), (old, True)):
        box = _Fw4Box()
        adapter = await _vlan40(box)
        if there:
            assert (await adapter.create_dhcp_scope(**ASKED)).success
        result = await adapter.create_dhcp_scope(**{**_SCOPE, **asked})
        assert result.success and already_existed(result) is there, result
        options = dict(
            entry.split(",", 1) for entry in box.config["dhcp"][SECTION].get("dhcp_option", [])
        )
        had = {"unset": "192.0.2.53,198.51.100.53", "set": "192.0.2.54", **kept}
        assert options.get("6", "") == had[servers]
        had = {"unset": "iot.example.test", "set": "new.example.test", **kept}
        assert options.get("15", "") == had[domain]


#: How each value is cleared: a lease time has no empty value, a day takes another back.
CLEARS = {"dns_servers": [], "domain_name": "", "lease_time": 86400}
UNSAID = {"dns_servers": None, "domain_name": None, "lease_time": None}


async def _scope(box: _Fw4Box, there: dict[str, Any] | None, *, by_hand: bool = False) -> Any:
    """The box's adapter, with a scope on it that hands out ``there``; None: no scope."""
    adapter = await _vlan40(box)
    if there is not None:
        assert (await adapter.create_dhcp_scope(**{**_SCOPE, **there})).success
        if by_hand:
            box.config["dhcp"]["things"] = box.config["dhcp"].pop(SECTION)
    return adapter


@pytest.mark.parametrize("name", CLEARS)
@pytest.mark.parametrize(
    ("there", "by_hand"),
    [(ASKED, False), (UNSAID, False), (UNSAID, True), (None, False)],
    ids=["had them", "had none", "someone else's that had none", "new"],
)
async def test_the_answer_names_what_the_scope_does_not_have_any_more(
    there: dict[str, Any] | None, by_hand: bool, name: str
) -> None:
    """E527: the distribution sends a clear again until the gateway says it did it, and
    the adapter never said so. Each stands for itself, and also when there was none."""
    adapter = await _scope(_Fw4Box(), there, by_hand=by_hand)
    result = await adapter.create_dhcp_scope(**_SCOPE, **CLEARS)
    assert result.success and result.data.get("cleared") == list(CLEARS), result

    adapter = await _scope(_Fw4Box(), there, by_hand=by_hand)
    result = await adapter.create_dhcp_scope(**_SCOPE, **{**UNSAID, name: CLEARS[name]})
    assert result.success and result.data.get("cleared") == [name], result


async def test_a_value_that_was_set_is_not_named_as_cleared() -> None:
    adapter = await _scope(_Fw4Box(), ASKED)
    result = await adapter.create_dhcp_scope(**{**ASKED, "domain_name": ""})
    assert result.data.get("cleared") == ["domain_name"], result
    for asked in ({}, UNSAID, {"dns_servers": ["192.0.2.54"], "lease_time": 3600}):
        assert "cleared" not in (await adapter.create_dhcp_scope(**_SCOPE, **asked)).data


async def test_what_is_still_there_is_not_named_as_cleared() -> None:
    """E527: it goes out again, and the step says what was left."""
    adapter = await _scope(_Fw4Box(), ASKED, by_hand=True)
    result = await adapter.create_dhcp_scope(**_SCOPE, **CLEARS)
    assert result.success and result.data.get("cleared") == [], result
    note = _left_in_place(result) or ""
    assert "left as it is: DNS servers 192.0.2.53" in note
    assert "domain iot.example.test" in note and "lease time 7200 s" in note

    adapter = await _scope(_Fw4Box(), {**ASKED, "dns_servers": None}, by_hand=True)
    result = await adapter.create_dhcp_scope(**_SCOPE, **CLEARS)
    assert result.data.get("cleared") == ["dns_servers"], result


async def test_a_new_scope_with_nothing_said_has_the_router_s_answers() -> None:
    """E527: no DNS servers and no domain are sent. The lease is a day, as the VLAN page
    says; it was OpenWrt's 12 hours. A scope that is there keeps its own, below."""
    box = _Fw4Box()
    adapter = await _vlan40(box)
    unsaid = {"dns_servers": None, "domain_name": None, "lease_time": None}
    made = await adapter.create_dhcp_scope(**_SCOPE, **unsaid)
    assert made.success and not already_existed(made)
    assert "dhcp_option" not in box.config["dhcp"][SECTION]
    assert box.config["dhcp"][SECTION].get("leasetime") == "24h"


async def test_a_section_someone_else_made_is_left_and_the_step_says_so() -> None:
    """E527: "already hands out", with other DNS servers and not a word about it."""
    box = _Fw4Box()
    adapter = await _vlan40(box)
    assert (await adapter.create_dhcp_scope(**ASKED)).success
    theirs = box.config["dhcp"].pop(SECTION)
    box.config["dhcp"]["things"] = {**theirs, "dhcp_option": ["option:dns-server,192.0.2.9"]}
    box.calls.clear()
    result = await adapter.create_dhcp_scope(**ASKED)
    assert already_existed(result) and _dhcp_writes(box) == []
    note = _left_in_place(result) or ""
    assert "left as it is" in note
    assert "DNS servers 192.0.2.9 (asked for: 192.0.2.53,198.51.100.53)" in note
    assert "lease time" not in note


@pytest.mark.parametrize(
    "bad",
    [
        {"dns_servers": ["2001:db8::53"]},
        {"dns_servers": ["192.0.2.53\ndhcp-script=/tmp/x"]},
        {"domain_name": "iot test"},
        {"domain_name": "iot\nserver=192.0.2.66"},
    ],
)
async def test_what_a_scope_cannot_hand_out_is_refused(bad: dict[str, Any]) -> None:
    """These values go into dnsmasq's own file: only an address and a name may."""
    box = _Fw4Box()
    adapter = await _vlan40(box)
    box.calls.clear()
    result = await adapter.create_dhcp_scope(**{**ASKED, **bad})
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert _dhcp_writes(box) == []
