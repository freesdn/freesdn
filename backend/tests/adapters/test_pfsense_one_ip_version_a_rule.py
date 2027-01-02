# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A pfSense rule holds addresses of its own IP version only.

Measured on the lab boxes on 2027-01-01 with an IPv6 source in an IPv4 rule. OPNsense 26.7
refuses it ("Source address type should match selected TCP/IP protocol version."), as a new
rule, as an edit and as a block from Fabric, and its rules still load. pfSense 2.8.1 answers
200 and says "applied". Its log then says "There were error(s) loading the rules:
/tmp/rules.debug:187: rule expands to no valid combination", the old rules stay in force, and
a correct rule made after it has no effect until the first one is gone. A port forward for
IPv4 with an IPv6 source does the same, and so does a rule for both versions with one
address; a forward for IPv6 to an IPv6 target loads.
"""

from __future__ import annotations

import inspect
import re
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.adapters.pfsense.client import PfSenseClient, PfSenseRefusedError
from app.services.adapter_pfsense_firewall import GatewayPfsenseFirewallService
from app.services.adapter_pfsense_nat import GatewayPfsenseNatService
from tests.adapters.test_pfsense_apply import _make_change
from tests.adapters.test_pfsense_v2_contract import (
    FakePfSense,
    _rule,
    make_adapter,
    make_client,
    writes_on,  # noqa: F401 - fixture
)

pytestmark = pytest.mark.usefixtures("writes_on")
FOUR, SIX = "192.0.2.7", "2001:db8::7"

MIXED = [
    {"source": SIX},
    {"ipprotocol": "inet", "source": "2001:db8::/32"},
    {"ipprotocol": "inet", "source": FOUR, "destination": SIX},
    {"ipprotocol": "inet", "source": f"!{SIX}"},
    {"ipprotocol": "inet", "src": SIX},
    {"ipprotocol": "inet6", "source": SIX, "destination": "192.0.2.0/24"},
    {"ipprotocol": "inet46", "source": FOUR},
]
FINE = [
    {"source": FOUR, "destination": "any"},
    {"ipprotocol": "inet6", "source": SIX, "destination": "lan"},
    {"ipprotocol": "inet6", "source": "fe80::1%igb0", "destination": "wan:ip"},
    {"ipprotocol": "inet46", "source": "any", "destination": "web_servers"},
    {"ipprotocol": "inet", "source": SIX, "disabled": True},
]


def _box(**rule: Any) -> FakePfSense:
    forward = {
        "interface": "wan",
        "ipprotocol": "inet",
        "protocol": "tcp",
        "source": "any",
        "destination": "wan:ip",
        "destination_port": "8443",
        "target": "192.0.2.20",
        "local_port": "443",
        "descr": "web",
        "disabled": False,
    }
    return FakePfSense(
        indexed={
            "/firewall/rules": [_rule(100, "one", **rule)],
            "/firewall/nat/port_forwards": [forward],
        }
    )


@pytest.mark.parametrize("rule", MIXED)
async def test_a_new_rule_of_two_versions_is_refused(rule: dict[str, Any]) -> None:
    box = FakePfSense()

    with pytest.raises(PfSenseRefusedError, match="load no change of its rules. Nothing was"):
        await make_client(box).add_firewall_rule({"type": "block", **rule}, force=True)

    assert box.writes() == []


@pytest.mark.parametrize("rule", FINE)
async def test_a_new_rule_of_one_version_is_written(rule: dict[str, Any]) -> None:
    box = FakePfSense()

    await make_client(box).add_firewall_rule({"type": "block", **rule}, force=True)

    assert box.writes() == [("POST", "/firewall/rule")]


async def test_the_refusal_names_the_address_and_the_version() -> None:
    with pytest.raises(PfSenseRefusedError) as refused:
        await make_client(FakePfSense()).add_firewall_rule({"source": SIX}, force=True)

    assert refused.value.status_code == 409
    assert str(refused.value).endswith(
        "2001:db8::7 is an IPv6 address and this rule is for IPv4 only. pfSense would store it "
        "and then load no change of its rules. Nothing was written: this address needs a "
        "rule of its own"
    )


@pytest.mark.parametrize(
    ("held", "edit", "written"),
    [
        ({}, {"source": SIX}, False),
        ({}, {"destination": "2001:db8::/32"}, False),
        ({"ipprotocol": "inet6"}, {"source": "192.0.2.0/24"}, False),
        ({"source": FOUR}, {"ipprotocol": "inet6"}, False),
        ({}, {"ipprotocol": "inet6", "source": SIX}, True),
        ({"source": FOUR}, {"descr": "renamed"}, True),
        # One that pfSense holds already: it can be put right and switched off, not on.
        ({"source": SIX}, {"source": FOUR}, True),
        ({"source": SIX}, {"disabled": True}, True),
        ({"source": SIX, "disabled": True}, {"disabled": False}, False),
    ],
)
async def test_an_edit_is_judged_with_what_the_rule_holds(
    held: dict[str, Any], edit: dict[str, Any], written: bool
) -> None:
    box = _box(**held)
    call = make_client(box).update_firewall_rule(100, edit, force=True)

    if written:
        await call
    else:
        with pytest.raises(PfSenseRefusedError):
            await call

    assert box.writes() == ([("PATCH", "/firewall/rule")] if written else [])


async def test_a_port_forward_is_held_to_it_too() -> None:
    box = _box()
    client = make_client(box)
    new = {"interface": "wan", "protocol": "tcp", "destination_port": "80", "local_port": "80"}

    for mixed in ({"source": SIX, "target": FOUR}, {"ipprotocol": "inet6", "target": FOUR}):
        with pytest.raises(PfSenseRefusedError):
            await client.add_port_forward({**new, **mixed}, force=True)
    with pytest.raises(PfSenseRefusedError):
        await client.update_port_forward({"destination_port": "8443"}, {"source": SIX}, force=True)
    assert box.writes() == []

    await client.add_port_forward({**new, "ipprotocol": "inet6", "target": SIX}, force=True)
    assert ("POST", "/firewall/nat/port_forward") in box.writes()


@pytest.mark.parametrize(
    ("held", "edit", "taken"),
    [
        # A forward for both versions: each line measured on the lab box.
        ({"target": FOUR}, {"disabled": False}, True),
        ({"target": FOUR, "associated_rule_id": "pass"}, {"source": "192.0.2.0/24"}, True),
        ({"target": "HOSTS", "associated_rule_id": "nat_1"}, {"destination": FOUR}, True),
        ({"target": "HOSTS", "associated_rule_id": "nat_1"}, {"source": "192.0.2.0/24"}, False),
        ({"target": "HOSTS", "associated_rule_id": "nat_1"}, {"target": FOUR}, False),
        ({"target": FOUR, "associated_rule_id": "nat_1"}, {"disabled": False}, False),
        ({"target": "HOSTS"}, {"target": SIX}, False),
        ({"target": FOUR}, {"source": "2001:db8::/32"}, False),
    ],
)
async def test_a_forward_for_both_versions(
    held: dict[str, Any], edit: dict[str, Any], taken: bool
) -> None:
    """pfSense loads it as an IPv4 forward, and its own firewall rule for both versions."""
    row = {"interface": "wan", "ipprotocol": "inet46", "source": "any", "disabled": True}
    rows = [{**row, "destination_port": "8443", **held}]
    box = FakePfSense(indexed={"/firewall/nat/port_forwards": rows})

    call = make_client(box).update_port_forward(
        {"destination_port": "8443"}, {"disabled": False, **edit}, force=True
    )
    if taken:
        await call
        assert ("PATCH", FORWARD) in box.writes()
    else:
        with pytest.raises(PfSenseRefusedError, match="for IPv4 and IPv6"):
            await call
        assert box.writes() == []


# ── Every way to such a rule ────────────────────────────────────────────

RULE, FORWARD = "/firewall/rule", "/firewall/nat/port_forward"
NEW_FORWARD = {"interface": "wan", "destination_port": "80", "target": FOUR, "source": SIX}


@pytest.mark.parametrize(
    "way",
    [
        lambda a: a.create_firewall_rule({"type": "block", "source": SIX}),
        lambda a: a.update_firewall_rule(100, {"source": SIX}),
        lambda a: a.create_port_forward(NEW_FORWARD),
        lambda a: a.update_port_forward({"destination_port": "8443"}, {"source": SIX}),
    ],
    ids=["new rule", "edit of a rule", "new forward", "edit of a forward"],
)
async def test_a_page_is_told_and_nothing_is_written(way: Any) -> None:
    box = _box()

    result = await way(make_adapter(box))

    assert (result.success, result.error_code) == (False, "CONFLICT")
    assert "load no change of its rules" in result.error
    assert box.writes() == []


async def test_a_mixed_rule_is_switched_off_but_not_on_again() -> None:
    """One by one and in bulk: both are this call for each rule."""
    box = _box(source=SIX)
    adapter = make_adapter(box)

    assert (await adapter.toggle_firewall_rule(100, enabled=False)).success
    written = box.writes()
    assert not (await adapter.toggle_firewall_rule(100, enabled=True)).success

    assert written == [("PATCH", RULE), ("POST", "/firewall/apply")] == box.writes()


@pytest.mark.parametrize(
    ("service", "feature", "operation", "target", "payload"),
    [
        (GatewayPfsenseFirewallService, "pfsense.firewall.rule", "create", None, {"source": SIX}),
        (GatewayPfsenseFirewallService, "pfsense.firewall.rule", "update", "100", {"source": SIX}),
        (GatewayPfsenseNatService, "pfsense.nat.port_forward", "create", None, NEW_FORWARD),
    ],
)
async def test_a_staged_change_is_refused_when_it_is_applied(
    service: Any, feature: str, operation: str, target: str | None, payload: dict[str, Any]
) -> None:
    box = _box()
    svc = service(MagicMock())
    svc._resolve_controller_or_gateway = AsyncMock()
    svc._get_client = AsyncMock(return_value=make_client(box))
    svc.unless_changed = lambda apply: apply
    change = _make_change(feature, operation, target_id=target, payload=payload)

    with pytest.raises(PfSenseRefusedError):
        await svc.build_applier(change)(change)

    assert box.writes() == []


def test_no_other_method_writes_a_rule_without_the_check() -> None:
    """A new writer for rules or NAT (outbound, 1:1) has to ask too."""
    writes = re.compile(r"self\.(post|patch|put)\(\s*\"/firewall/(rule|nat/)")
    found = {
        name: "_refuse_mixed_versions(" in source
        for name, method in inspect.getmembers(PfSenseClient, inspect.isfunction)
        if writes.search(source := inspect.getsource(method))
    }

    assert found == {
        "add_firewall_rule": True,
        "update_firewall_rule": True,
        "add_port_forward": True,
        "update_port_forward": True,
    }
