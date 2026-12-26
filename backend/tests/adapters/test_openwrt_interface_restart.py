# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A WireGuard peer change on OpenWrt does not leave the tunnel down (E1480).

netifd applies a peer change only when the interface goes down and up. The two were two
requests: when FreeSDN reached the router through that very tunnel, ``down`` ended the
connection, ``up`` never arrived and the tunnel stayed down until someone went to the
router. When only ``up`` failed the message said that the interface was still running.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from app.adapters.openwrt import client as module
from app.adapters.openwrt.adapter import OpenWRTAdapter
from tests.adapters.test_openwrt_write_cassette import _LabOpenWrt

PEER = {"name": "p", "public_key": "cGVlcg==", "tunnel_address": "198.51.100.2/32"}
RESTART = ["network.interface.down", "network.interface.up"]


class _Router(_LabOpenWrt):
    """The lab router with a WireGuard interface that has been up for an hour.

    ``through``: FreeSDN's connection runs through it, so the answer to a request that
    takes it down is lost, and while it is down no request arrives. ``no_array``: how
    the router refuses a request with several calls in it."""

    def __init__(self, *, up: bool = True) -> None:
        super().__init__()
        self.config["network"]["wg0"] = {".type": "interface", "proto": "wireguard"}
        self.up, self.uptime = up, 3600
        self.through = self.drops_restart = False
        self.array: Any = list  # what becomes of the array of answers
        self.no_array: httpx.Response | None = None
        self.refused: dict[str, list[int]] = {}
        self.requests: list[Any] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        sent = json.loads(request.content)
        calls = sent if isinstance(sent, list) else [sent]
        names = [".".join(call["params"][1:3]) for call in calls]
        restart = bool({*names} & {*RESTART})
        if self.through and not self.up:
            raise httpx.ConnectTimeout("no route", request=request)
        if restart:
            self.requests.append(sent)
            if self.drops_restart:
                raise httpx.ReadTimeout("lost", request=request)
        if isinstance(sent, list) and self.no_array is not None:
            return self.no_array
        answer = super().__call__(request)
        if restart and self.through:
            raise httpx.ReadTimeout("lost", request=request)
        if isinstance(sent, list):
            return httpx.Response(200, json=self.array(answer.json()))
        return answer

    def _answer(self, obj: str, method: str, args: dict[str, Any]) -> list[Any]:
        if obj == "network.interface" and method in self.refused:
            return self.refused[method]
        if obj == "network.interface" and method == "dump":
            state = {"interface": "wg0", "up": self.up, "pending": False}
            return [0, {"interface": [{**state, **({"uptime": self.uptime} if self.up else {})}]}]
        if obj == "network.interface" and method in ("down", "up"):
            assert args == {"interface": "wg0"}
            self.up, self.uptime = method == "up", 0
            return [0]
        return super()._answer(obj, method, args)

    def sent(self) -> list[Any]:
        """The restart's requests: each the calls in it."""
        return [
            [".".join(c["params"][1:3]) for c in (r if isinstance(r, list) else [r])]
            for r in self.requests
        ]


async def _add_peer(router: _Router, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr("app.adapters.openwrt.client._is_adapter_read_only", lambda: False)
    monkeypatch.setattr(
        module,
        "build_async_client",
        lambda **kw: httpx.AsyncClient(**{**kw, "transport": httpx.MockTransport(router)}),
    )
    monkeypatch.setattr(module.OpenWRTClient, "RESTART_LOOK_WAIT", 0.0, raising=False)
    adapter = OpenWRTAdapter(host="192.0.2.55", username="owned", password="synthetic")
    async with adapter:
        result = await adapter.create_wireguard_peer(PEER)
    assert any(s[".type"] == "wireguard_wg0" for s in router.config["network"].values())
    return result


async def test_down_and_up_go_in_one_request(monkeypatch: pytest.MonkeyPatch) -> None:
    router = _Router()

    result = await _add_peer(router, monkeypatch)

    assert result.success, result.error
    assert router.sent() == [RESTART] and router.up
    down, up = router.requests[0]
    assert down["id"] != up["id"] and down["params"][0] == up["params"][0]  # one session


async def test_a_tunnel_that_carries_the_connection_comes_up_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The answer to the restart is lost with the old sessions. The interface has been up
    for less time than has passed since: the restart was made, and the change is done."""
    router = _Router()
    router.through = True

    result = await _add_peer(router, monkeypatch)

    assert router.up, "the tunnel stayed down"
    assert result.success, result.error


@pytest.mark.parametrize("order", [list, lambda rows: rows[::-1]], ids=["as sent", "turned"])
async def test_an_interface_that_is_down_is_called_down(
    order: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The answers are told apart by their ids: read by their place, a refused ``up`` was
    a refused ``down``, which leaves the interface running."""
    router = _Router()
    router.array = order
    router.refused = {"up": [6]}

    result = await _add_peer(router, monkeypatch)

    assert not result.success and result.error_code == "INTERFACE_DOWN", result
    assert "it is down now" in result.error and "ifup wg0" in result.error
    assert "previous peers" not in result.error


async def test_a_refused_down_leaves_the_interface_as_it_was(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    router = _Router()
    router.refused = {"down": [6]}

    result = await _add_peer(router, monkeypatch)

    assert not result.success and result.error_code == "INTERFACE_NOT_RESTARTED", result
    assert "previous peers" in result.error and router.up
    assert router.sent() == [RESTART]


NO_ARRAY = {
    "http": httpx.Response(400, text="Bad Request"),
    "json-rpc": httpx.Response(
        200, json={"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "no"}}
    ),
}


@pytest.mark.parametrize("how", sorted(NO_ARRAY))
async def test_a_router_that_takes_no_array_is_not_restarted_while_the_tunnel_runs(
    how: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Whether FreeSDN is connected through it cannot be told: nothing is taken down."""
    router = _Router()
    router.no_array = NO_ARRAY[how]

    result = await _add_peer(router, monkeypatch)

    assert router.sent() == [RESTART] and router.uptime == 3600
    assert not result.success and result.error_code == "INTERFACE_NOT_RESTARTED", result
    assert "saved on the router" in result.error and "ifup wg0" in result.error


@pytest.mark.parametrize("how", sorted(NO_ARRAY))
async def test_an_interface_that_is_down_carries_no_connection(
    how: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """There the two calls may go one by one."""
    router = _Router(up=False)
    router.no_array = NO_ARRAY[how]

    result = await _add_peer(router, monkeypatch)

    assert router.sent() == [RESTART, RESTART[:1], RESTART[1:]]
    assert result.success and router.up, result


@pytest.mark.parametrize(
    "garbled",
    [
        lambda rows: rows[:1],
        lambda rows: [rows[0], rows[0]],
        lambda rows: [{k: v for k, v in row.items() if k != "id"} for row in rows],
        lambda _rows: {"jsonrpc": "2.0", "id": None, "result": [0]},
    ],
    ids=["one answer", "one id twice", "no ids", "no array"],
)
async def test_answers_that_cannot_be_told_apart_are_settled_by_a_look(
    garbled: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    router = _Router()
    router.array = garbled

    result = await _add_peer(router, monkeypatch)

    assert result.success and router.up and router.uptime == 0, result
    assert router.sent() == [RESTART]


async def test_a_restart_that_did_not_arrive_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    """Up for an hour: longer than since the request was sent."""
    router = _Router()
    router.drops_restart = True

    result = await _add_peer(router, monkeypatch)

    assert router.sent() == [RESTART]
    assert not result.success and result.error_code == "INTERFACE_NOT_RESTARTED", result
    assert "did not reach the router" in result.error and "previous peers" in result.error


async def test_a_restart_nobody_can_look_at_is_an_unknown_outcome(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    router = _Router()
    router.drops_restart = True
    dump = router._answer

    def silent(obj: str, method: str, args: dict[str, Any]) -> list[Any]:
        return [9] if (obj, method) == ("network.interface", "dump") else dump(obj, method, args)

    router._answer = silent  # type: ignore[method-assign]

    result = await _add_peer(router, monkeypatch)

    assert not result.success and result.error_code == "OUTCOME_UNKNOWN", result
    assert "may be down" in result.error and "ifup wg0" in result.error
