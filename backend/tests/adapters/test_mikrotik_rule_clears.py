# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Clearing what a RouterOS firewall rule matches (``app.adapters.mikrotik.rule_clears``).

The expectations are the lab CHR's answers (RouterOS 7.25.2 on 2026-12-10, 7.25.3 on
2026-12-22, throwaway rules on TEST-NET addresses): a PATCH is made whole or not at all,
``"!name": ""`` in it clears a property, also one the rule never had, an empty value is
refused for an address, a protocol, ``log`` and ``to-ports``, a port needs a protocol with
ports, a NAT ``to-ports`` needs tcp, udp, sctp or dccp, a dst-nat rule keeps
``to-addresses`` or ``to-ports``, and ``!name`` is answered 200 and does nothing for the
comment, the log prefix, ``log``, the chain, the action and ``disabled``.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import pytest

from app.adapters.apply_context import apply_window
from app.adapters.base import OUTCOME_UNKNOWN, AdapterPartsResult
from app.adapters.exceptions import (
    AdapterAuthenticationError,
    AdapterPartlyDoneError,
    AdapterReadOnlyError,
    AdapterTimeoutError,
)
from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.mikrotik.client import MikroTikAPIError, MikroTikClient
from app.adapters.mikrotik.rule_clears import apply_rule_edit, edit_problem, split_edit


def test_an_edit_splits_into_values_and_clears() -> None:
    sets, clears = split_edit({"dst-port": "", "protocol": None, "action": "drop", "comment": ""})
    assert sets == {"action": "drop", "comment": ""}  # a comment clears with ""
    assert clears == ["dst-port", "protocol"]


@pytest.mark.parametrize("empty", ["", None])
def test_what_no_name_clears_is_a_value(empty: Any) -> None:
    """E753: RouterOS answers 200 to ``!log-prefix`` and ``!log`` and leaves them, so FreeSDN
    said "applied" for nothing. An empty prefix clears it; ``log`` takes yes or no only."""
    edit = {"comment": empty, "log-prefix": empty, "log": empty, "dst-port": empty}
    assert split_edit(edit) == ({"comment": "", "log-prefix": "", "log": "no"}, ["dst-port"])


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
        # An empty port the router still lists is none.
        ({"protocol": "icmp", "dst-port": "", "src-address": "192.0.2.1"}, {}, ["src-address"]),
        # RouterOS refuses the word itself, and then nothing of the edit is made (E753).
        ({"protocol": "tcp", "dst-port": "9"}, {"protocol": "icpm"}, ["dst-port"]),
    ],
)
def test_a_rule_routeros_takes_is_not_refused(
    current: dict[str, Any], sets: dict[str, Any], clears: list[str]
) -> None:
    assert edit_problem(current, sets, clears) is None


#: RouterOS answers 200 to ``!name`` of these and leaves them as they were.
NOT_CLEARED_BY_NAME = {"comment", "log-prefix", "log", "chain", "action", "disabled"}


class _Rule:
    """A router with one rule, which takes and refuses edits of it as RouterOS does.
    ``lost``: its answer to an edit is, and whether the edit was "made" or "not made"."""

    def __init__(self, row: dict[str, str], lost: str = "") -> None:
        self.row = row
        self.lost = lost
        self.sent: list[dict[str, str]] = []

    async def get(self, path: str) -> dict[str, str]:
        return {".id": path.rpartition("/")[2], **self.row}

    async def patch(self, _path: str, body: dict[str, str], *, force: bool = False) -> Any:
        self.sent.append(dict(body))
        gone = {key[1:] for key in body if key.startswith("!")} - NOT_CLEARED_BY_NAME
        sets = {key: value for key, value in body.items() if not key.startswith("!")}
        for key, value in sets.items():
            if not value and key not in ("dst-port", "src-port", "comment", "log-prefix"):
                raise RuntimeError(f"Bad Request: invalid value for argument {key}")
        if sets.get("protocol") == "icpm":
            raise RuntimeError("Bad Request: input does not match any value of protocol")
        if sets.get("src-address") == "192.0.2.300":
            raise RuntimeError("Bad Request: value of range expects range of ip addresses")
        new = {key: value for key, value in {**self.row, **sets}.items() if key not in gone}
        ported = new.get("protocol") in ("tcp", "udp", "udp-lite")
        if not ported and (new.get("dst-port") or new.get("src-port")):
            raise RuntimeError("Bad Request: failure: ports can be specified if proto is tcp")
        if new.get("protocol") not in ("tcp", "udp") and "to-ports" in new:
            raise RuntimeError("Bad Request: to-ports valid only for tcp/udp/sctp/dccp")
        if self.lost != "not made":
            self.row = new
        if self.lost:
            raise AdapterTimeoutError("no answer") from httpx.ReadTimeout("")
        return []


WEB = {"action": "accept", "protocol": "tcp", "src-port": "1024-65535", "dst-port": "443"}
FORWARD = {
    "action": "dst-nat",
    "protocol": "tcp",
    "dst-port": "8080",
    "to-addresses": "192.0.2.3",
    "to-ports": "80",
}

#: The rule, what the edit sets and clears, and the rule after it.
EDITS: dict[str, tuple[dict[str, str], dict[str, str], list[str], dict[str, str]]] = {
    "a protocol without ports": (
        WEB,
        {"protocol": "icmp"},
        ["dst-port", "src-port"],
        {"action": "accept", "protocol": "icmp"},
    ),
    "any protocol": (WEB, {}, ["dst-port", "protocol", "src-port"], {"action": "accept"}),
    "a port that stays off": (
        {"action": "drop", "protocol": "tcp"},
        {"protocol": "icmp"},
        ["dst-port"],
        {"action": "drop", "protocol": "icmp"},
    ),
    "a forward of a protocol without ports": (
        FORWARD,
        {"protocol": "icmp"},
        ["dst-port", "to-ports"],
        {"action": "dst-nat", "protocol": "icmp", "to-addresses": "192.0.2.3"},
    ),
    # Ports to match, and none that RouterOS translates.
    "a forward of udp-lite": (
        FORWARD,
        {"protocol": "udp-lite"},
        ["to-ports"],
        {key: value for key, value in FORWARD.items() if key != "to-ports"}
        | {"protocol": "udp-lite"},
    ),
    "a comment too": (
        {**WEB, "comment": "web"},
        {"comment": ""},
        ["src-port"],
        {"action": "accept", "protocol": "tcp", "dst-port": "443", "comment": ""},
    ),
}


@pytest.mark.parametrize("name", EDITS)
async def test_an_edit_is_one_request(name: str) -> None:
    """E753: what an edit clears went in requests of its own, before or after the rest. In
    between the rule was one for every port of tcp, or did not translate its port."""
    before, sets, clears, after = EDITS[name]
    router = _Rule(dict(before))
    out, note = await apply_rule_edit(router, "nat", "*5", sets, clears)
    assert router.sent == [{**sets, **{f"!{name}": "" for name in clears}}]
    assert router.row == after
    assert (out, note) == ([], "")


@pytest.mark.parametrize("row", [WEB, FORWARD])
@pytest.mark.parametrize(
    ("wrong", "said"),
    [
        ({"src-address": "192.0.2.300"}, "expects range of ip addresses"),
        ({"protocol": "icpm"}, "does not match any value of protocol"),
    ],
)
async def test_a_mistyped_value_leaves_the_rule_as_it_was(
    row: dict[str, str], wrong: dict[str, str], said: str
) -> None:
    """E753: the ports were gone by the time the router refused it, or the port a forward
    translates to: it then forwarded each port to the same one."""
    router = _Rule(dict(row))
    clears = [key for key in row if key.endswith(("port", "ports"))]
    with pytest.raises(RuntimeError, match=said):
        await apply_rule_edit(router, "nat", "*5", {"protocol": "icmp", **wrong}, clears)
    assert router.row == row
    assert len(router.sent) == 1


@pytest.mark.parametrize("lost", ["made", "not made"])
async def test_a_lost_answer_leaves_the_old_rule_or_the_new_one(lost: str) -> None:
    """E753: with its answer lost, the rule may have been one for every port of tcp."""
    router = _Rule(dict(WEB), lost)
    with pytest.raises(AdapterTimeoutError):
        await apply_rule_edit(
            router, "filter", "*5", {"protocol": "icmp"}, ["dst-port", "src-port"]
        )
    assert router.row == (WEB if lost == "not made" else {"action": "accept", "protocol": "icmp"})
    assert len(router.sent) == 1


async def test_an_emptied_log_prefix_and_log_are_off_the_rule() -> None:
    """E753: sent as ``!log-prefix`` and ``!log`` both stayed, and the edit was "applied"."""
    router = _Rule({**WEB, "log": "yes", "log-prefix": "web"})
    sets, clears = split_edit({"log": "", "log-prefix": "", "src-port": ""})
    await apply_rule_edit(router, "filter", "*5", sets, clears)
    rest = {key: value for key, value in WEB.items() if key != "src-port"}
    assert router.row == {**rest, "log": "no", "log-prefix": ""}


class _Seen:
    """A router that takes an edit, and has ``rule`` when it is read afterwards."""

    def __init__(self, rule: Any) -> None:
        self.rule = rule
        self.requests: list[str] = []

    async def patch(self, path: str, _body: dict[str, str], *, force: bool = False) -> Any:
        self.requests.append(f"PATCH {path}")
        return []

    async def get(self, path: str) -> Any:
        self.requests.append(f"GET {path}")
        if isinstance(self.rule, Exception):
            raise self.rule
        if self.rule == "silent":
            await asyncio.sleep(5)
        return self.rule


ONE_EDIT = ["PATCH /ip/firewall/filter/*5", "GET /ip/firewall/filter/*5"]


@pytest.mark.parametrize(
    ("sets", "clears", "kept"),
    [
        ({"action": "drop"}, ["dst-port", "src-port"], "dst-port"),
        ({"log-prefix": "", "comment": ""}, ["src-port"], "log-prefix"),
    ],
)
async def test_a_clear_the_router_did_not_make_is_not_applied(
    sets: dict[str, str], clears: list[str], kept: str
) -> None:
    """E753: a 200 for a property RouterOS leaves as it was read as applied. A version before
    7.25 may do so for others. The rule still has what was to go when it is read."""
    rule = {".id": "*5", "action": "drop", kept: "443", "src-port": "", "log": "false"}
    router = _Seen(rule)
    with pytest.raises(AdapterPartlyDoneError, match=f"did not clear {kept}: the rule"):
        await apply_rule_edit(router, "filter", "*5", sets, clears)
    assert router.requests == ONE_EDIT


async def test_a_rule_without_what_was_cleared_needs_no_note() -> None:
    # As the lab router has it: a cleared log prefix is there, and empty.
    rule = {".id": "*5", "action": "drop", "log": "false", "log-prefix": "", "disabled": "true"}
    router = _Seen(rule)
    sets = {"log": "no", "log-prefix": ""}
    out = await apply_rule_edit(router, "filter", "*5", sets, ["dst-port", "src-port"])
    assert out == ([], "")
    assert router.requests == ONE_EDIT


@pytest.mark.parametrize(
    "seen",
    [
        AdapterTimeoutError("no answer"),
        AdapterAuthenticationError("refused", adapter_id="mikrotik"),
        MikroTikAPIError("Internal Server Error", error_code=500),
        MikroTikAPIError("Not Found", error_code=404),  # the rule is gone
        [],  # so too
        {},
        None,
        "silent",
    ],
    ids=["no answer", "login", "500", "404", "none", "empty", "null", "silent"],
)
async def test_an_edit_that_could_not_be_looked_at_is_made(
    seen: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E753: the router has accepted the edit. A read that fails does not make it unknown,
    and nothing is sent again."""
    monkeypatch.setattr("app.adapters.mikrotik.rule_clears._LOOK_SECONDS", 0.05)
    router = _Seen(seen)
    out, note = await apply_rule_edit(
        router, "filter", "*5", {"log-prefix": ""}, ["src-port", "dst-port"]
    )
    assert out == []
    assert note == (
        "FreeSDN could not look at the rule afterwards: check on the router that dst-port and "
        "log-prefix and src-port are cleared"
    )
    assert router.requests == ONE_EDIT


async def test_a_gateway_page_s_clear_that_was_not_made_keeps_its_text() -> None:
    """E753: the change's row keeps the text of a result with parts, and has to be checked."""
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    adapter._api = _Seen({".id": "*5", "dst-port": "443"})  # type: ignore[assignment]
    out = await adapter.update_firewall_rule_clearing("*5", {"comment": "web"}, ["dst-port"])
    assert isinstance(out, AdapterPartsResult) and not out.success
    assert out.error_code == OUTCOME_UNKNOWN
    assert "did not clear dst-port" in (out.error or "")


def _on_the_wire(seen: httpx.Response) -> tuple[MikroTikAdapter, list[tuple[str, str, Any]]]:
    """An adapter with the real client, and what the router was sent. It takes each edit,
    and answers a read with ``seen``."""
    sent: list[tuple[str, str, Any]] = []

    def take(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content or b"null")
        sent.append((request.method, request.url.path, body))
        return httpx.Response(200, json=[]) if request.method == "POST" else seen

    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    client = MikroTikClient(host="192.0.2.1", username="u", password="p")
    client._client = httpx.AsyncClient(
        base_url=client.base_url, transport=httpx.MockTransport(take)
    )
    adapter._api = client
    return adapter, sent


@pytest.mark.parametrize(
    ("seen", "said"),
    [
        (httpx.Response(200, json={".id": "*5", "protocol": "icmp"}), "Rule updated"),
        (
            httpx.Response(404, json={"error": 404, "message": "Not Found"}),
            "Rule updated; FreeSDN could not look at the rule afterwards: check on the router "
            "that dst-port and src-port are cleared",
        ),
    ],
)
async def test_a_gateway_page_s_edit_on_the_wire(seen: httpx.Response, said: str) -> None:
    """E753: the page's edit, by the real client, and the look at the rule after it. The
    page shows only a message with a semicolon (``serverNote``)."""
    adapter, sent = _on_the_wire(seen)
    with apply_window():
        out = await adapter.update_firewall_rule_clearing(
            "*5", {"protocol": "icmp"}, ["dst-port", "src-port"]
        )
    assert out.success, out.error
    assert (out.data, out.message) == ([], said)
    body = {"protocol": "icmp", "!dst-port": "", "!src-port": "", ".id": "*5"}
    assert sent == [
        ("POST", "/rest/ip/firewall/filter/set", body),
        ("GET", "/rest/ip/firewall/filter/*5", None),
    ]


async def test_read_only_mode_refuses_a_clearing_edit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.adapters.mikrotik.client._is_adapter_read_only", lambda: True)
    adapter, sent = _on_the_wire(httpx.Response(200, json=[]))
    for force in (False, True):
        with pytest.raises(AdapterReadOnlyError):
            await apply_rule_edit(adapter._api, "nat", "*5", {}, ["to-ports"], force=force)
    assert sent == []
