# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Clearing what a RouterOS firewall rule matches (``app.adapters.mikrotik.rule_clears``).

The expectations are RouterOS 7.25.2's answers on the lab CHR (2026-12-10, throwaway
rules on TEST-NET addresses): an empty PATCH value is refused, ``unset`` takes one
property per call, a protocol cannot go while a port stays (nor a PATCH to a protocol
without ports), a NAT ``to-ports`` needs tcp, udp, sctp or dccp, a dst-nat rule keeps
``to-addresses`` or ``to-ports``, and chain, action and disabled cannot be unset.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.adapters.mikrotik.client import MikroTikClient
from app.adapters.mikrotik.rule_clears import (
    PartialRuleEdit,
    apply_rule_edit,
    edit_problem,
    split_edit,
)


def test_an_edit_splits_into_values_and_clears() -> None:
    sets, clears = split_edit({"dst-port": "", "protocol": None, "action": "drop", "comment": ""})
    assert sets == {"action": "drop", "comment": ""}  # a comment clears with ""
    assert clears == ["dst-port", "protocol"]


@pytest.mark.parametrize(
    ("current", "sets", "clears", "words"),
    [
        # A port stays while the protocol goes, or moves to one without ports.
        ({"protocol": "tcp", "dst-port": "9"}, {}, ["protocol"], "only with protocol"),
        ({"protocol": "tcp", "src-port": "9"}, {"protocol": "icmp"}, [], "only with protocol"),
        # NAT to-ports needs tcp, udp, sctp or dccp (not udp-lite).
        ({"protocol": "tcp", "to-ports": "9"}, {}, ["protocol"], "translates to-ports"),
        ({"protocol": "tcp", "to-ports": "9"}, {"protocol": "udp-lite"}, [], "to-ports"),
        # A dst-nat rule needs a target.
        (
            {"action": "dst-nat", "protocol": "tcp", "to-addresses": "192.0.2.3"},
            {},
            ["to-addresses"],
            "needs to-addresses or to-ports",
        ),
        # Required by RouterOS.
        ({"chain": "forward"}, {}, ["chain"], "RouterOS requires chain"),
        ({}, {}, ["action", "disabled"], "requires action and disabled"),
    ],
)
def test_a_rule_routeros_would_refuse_is_named(
    current: dict[str, Any], sets: dict[str, Any], clears: list[str], words: str
) -> None:
    problem = edit_problem(current, sets, clears)
    assert problem is not None and words in problem and "nothing was written" in problem


@pytest.mark.parametrize(
    ("current", "sets", "clears"),
    [
        ({"protocol": "tcp", "dst-port": "9"}, {}, ["dst-port", "protocol"]),
        ({"protocol": "tcp", "dst-port": "9"}, {"protocol": "icmp"}, ["dst-port"]),
        ({"protocol": "tcp", "dst-port": "9"}, {"protocol": "udp"}, []),
        ({"src-address": "192.0.2.1"}, {}, ["src-address", "in-interface"]),
        (
            {"action": "dst-nat", "to-addresses": "192.0.2.3", "to-ports": "9", "protocol": "tcp"},
            {},
            ["to-ports", "protocol"],
        ),
        ({"protocol": "6", "dst-port": "9"}, {}, []),  # a number is a protocol too
    ],
)
def test_a_rule_routeros_takes_is_not_refused(
    current: dict[str, Any], sets: dict[str, Any], clears: list[str]
) -> None:
    assert edit_problem(current, sets, clears) is None


class _Router:
    """Records each call; ``refuse`` names a step to fail."""

    def __init__(self, refuse: str | None = None) -> None:
        self.calls: list[tuple[str, Any]] = []
        self.refuse = refuse

    async def patch(self, path: str, body: dict[str, Any], *, force: bool = False) -> Any:
        self.calls.append(("patch", dict(body)))
        if self.refuse == "patch":
            raise RuntimeError("Bad Request: value of range expects range of ip addresses")
        return {"patched": path}

    async def unset_firewall_rule_property(
        self, menu: str, rid: str, name: str, *, force: bool = False
    ) -> Any:
        self.calls.append(("unset", name))
        if self.refuse == name:
            raise RuntimeError("Bad Request: failure: ports can be specified if proto is tcp")
        return {}


async def test_the_patch_goes_first_and_the_protocol_is_cleared_last() -> None:
    router = _Router()
    out = await apply_rule_edit(
        router, "filter", "*5", {"action": "drop"}, ["protocol", "dst-port", "src-address"]
    )
    assert router.calls == [
        ("patch", {"action": "drop"}),
        ("unset", "dst-port"),
        ("unset", "src-address"),
        ("unset", "protocol"),
    ]
    assert out == {"patched": "/ip/firewall/filter/*5"}


async def test_ports_go_before_a_move_to_a_protocol_without_ports() -> None:
    router = _Router()
    await apply_rule_edit(router, "filter", "*5", {"protocol": "icmp"}, ["dst-port", "src-port"])
    assert router.calls == [
        ("unset", "dst-port"),
        ("unset", "src-port"),
        ("patch", {"protocol": "icmp"}),
    ]


async def test_clears_alone_answer_what_was_cleared() -> None:
    router = _Router()
    out = await apply_rule_edit(router, "nat", "*7", {}, ["to-ports"])
    assert router.calls == [("unset", "to-ports")]
    assert out == {"cleared": ["to-ports"]}


async def test_a_refused_first_step_is_the_router_s_own_error() -> None:
    router = _Router(refuse="patch")
    with pytest.raises(RuntimeError) as refused:
        await apply_rule_edit(router, "filter", "*5", {"src-address": "192.0.2.300"}, ["dst-port"])
    assert not isinstance(refused.value, PartialRuleEdit)
    assert router.calls == [("patch", {"src-address": "192.0.2.300"})]


async def test_a_step_refused_after_another_says_what_was_done() -> None:
    router = _Router(refuse="protocol")
    with pytest.raises(PartialRuleEdit) as partial:
        await apply_rule_edit(router, "filter", "*5", {"comment": "x"}, ["protocol"])
    text = str(partial.value)
    assert "set comment" in text and "clearing protocol" in text
    assert "Check the rule on the router" in text


async def test_the_client_unsets_one_property_on_a_firewall_menu() -> None:
    seen: list[tuple[str, Any]] = []

    class _Client(MikroTikClient):
        def __init__(self) -> None:  # no connection
            pass

        async def post(self, path: str, data: Any = None, *, force: bool = False) -> Any:
            seen.append((path, data))
            return {}

    client = _Client()
    await client.unset_firewall_rule_property("nat", "*7", "to-ports", force=True)
    assert seen == [("/ip/firewall/nat/unset", {".id": "*7", "value-name": "to-ports"})]
    with pytest.raises(ValueError):
        await client.unset_firewall_rule_property("raw", "*7", "to-ports")
