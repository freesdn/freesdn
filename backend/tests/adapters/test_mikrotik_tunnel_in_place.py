# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E762: a push changes a MikroTik's side of a site-to-site tunnel in place.

It deleted the interface and its peers and made both new. RouterOS takes no address, route
or rule of the deleted interface for the new one, though it has the same name (7.25.3, lab
CHR), and peers added by hand went with it. The undo of a push took the side away by its
name, also one that had been there and worked before the push.

The interface's private key before the push is read from the router and held in memory
only, to be put back by the undo: it is in no log, answer or text.
"""

from __future__ import annotations

import copy
import json
import logging
from typing import Any

import httpx
import pytest

import app.adapters.mikrotik.client as client_module
from app.adapters.apply_context import (
    apply_window,
    count_device_write,
    counting_device_writes,
)
from app.adapters.base import OUTCOME_UNKNOWN
from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.mikrotik.client import MikroTikAPIError
from app.adapters.wireguard_link import UNSETTLED_SIDE, wireguard_public_key
from tests.adapters.test_mikrotik_wireguard import (
    HAND_KEY,
    HAND_PEER,
    NAME,
    PEER_KEY,
    TUNNEL,
    _adapter,
    _private_key,
    _RouterOS,
    _side,
)

OWN = {"private_key": _private_key()}
NEW = {"private_key": _private_key(), "peer_public_key": HAND_KEY, "listen_port": 51999}


async def _pushed(**changes: Any) -> tuple[_RouterOS, MikroTikAdapter]:
    """A router with a side pushed before, by another request, and one that is not its."""
    box = _RouterOS()
    box.interfaces.append({".id": "*1", "name": "wg-office", "listen-port": "13231"})
    box.peers.append({".id": "*2", "interface": "wg-office", "public-key": PEER_KEY})
    pushed = await _adapter(box).push_vpn_config("aa:bb", _side(**OWN, **changes))
    assert pushed.success, pushed.error
    box.writes.clear()
    return box, _adapter(box)


def _rows(box: _RouterOS) -> Any:
    return copy.deepcopy((box.interfaces, box.peers))


def _refuses(box: _RouterOS, write: str, error: Exception, *, at: int = 1) -> None:
    """The router answers the ``at``-th ``write`` with ``error``, and does nothing."""
    first, asked = getattr(box, write), []

    async def answer(*args: Any, **kwargs: Any) -> Any:
        asked.append(write)
        if len(asked) == at:
            box.writes.append(f"refused {write}")
            raise error
        return await first(*args, **kwargs)

    setattr(box, write, answer)


@pytest.mark.parametrize(
    ("changes", "sent"),
    [
        ({}, []),
        ({"listen_port": 51999}, [("interface", {"listen-port": "51999"})]),
        ({"mtu": 1380}, [("interface", {"mtu": "1380"})]),
        ({"allowed_ips": ["10.9.0.0/24"]}, [("peer", {"allowed-address": "10.9.0.0/24"})]),
        (
            {"peer_endpoint": None, "persistent_keepalive": None},
            [
                (
                    "peer",
                    {
                        "endpoint-address": "",
                        "endpoint-port": "0",
                        "persistent-keepalive": "0s",
                    },
                )
            ],
        ),
        ({"peer_public_key": HAND_KEY}, [("peer", {"public-key": HAND_KEY})]),
        (
            {"private_key": NEW["private_key"]},
            [("interface", {"private-key": NEW["private_key"]})],
        ),
    ],
)
async def test_only_what_differs_is_sent(
    changes: dict[str, Any], sent: list[tuple[str, dict[str, Any]]]
) -> None:
    box, adapter = await _pushed()
    # The networks and the time as RouterOS lists them.
    box.peers[1].update(
        {"allowed-address": "fd00:1::/64,10.251.1.0/24", "persistent-keepalive": "00:00:25"}
    )
    ids = [row[".id"] for row in (*box.interfaces, *box.peers)]
    result = await adapter.push_vpn_config("aa:bb", _side(**{**OWN, **changes}))
    assert result.success, result.error
    assert box.sent == sent
    assert [row[".id"] for row in (*box.interfaces, *box.peers)] == ids
    assert ("changed in place" if sent else "had all of this already") in result.message


async def test_a_side_without_an_endpoint_gets_one_again() -> None:
    """RouterOS lists a peer without them with an empty address and port 0."""
    box, adapter = await _pushed(peer_endpoint=None, persistent_keepalive=None)
    box.peers[1].update({"endpoint-address": "", "endpoint-port": "0"})
    same = _side(**OWN, peer_endpoint=None, persistent_keepalive=None)
    assert (await adapter.push_vpn_config("aa:bb", same)).success
    assert box.sent == []
    assert (await adapter.push_vpn_config("aa:bb", _side(**OWN))).success
    assert box.sent == [
        (
            "peer",
            {
                "endpoint-address": "198.51.100.11",
                "endpoint-port": "51820",
                "persistent-keepalive": "25s",
            },
        )
    ]


async def test_an_address_in_other_letters_is_the_same() -> None:
    box, adapter = await _pushed(peer_endpoint="[2001:DB8::7]:51820")
    box.peers[1]["endpoint-address"] = "2001:db8::7"
    same = _side(**OWN, peer_endpoint="[2001:DB8::7]:51820")
    assert (await adapter.push_vpn_config("aa:bb", same)).success
    assert box.sent == []


async def test_a_tunnel_renamed_by_hand_keeps_its_peer() -> None:
    """E1065: RouterOS peers follow a renamed interface, and FreeSDN's was deleted from it as
    one left without its interface."""
    box, adapter = await _pushed()
    box.interfaces[1]["name"] = box.peers[1]["interface"] = "to-the-branch"
    before = _rows(box)
    result = await adapter.push_vpn_config("aa:bb", _side(**NEW))
    assert _rows(box) == before and box.writes == []
    assert not result.success and result.error_code == "CONFLICT"
    assert "of this router, to-the-branch, and none is called" in result.error


async def test_a_peer_left_without_its_interface_still_goes() -> None:
    """E1065: RouterOS shows the id of an interface that is gone."""
    box, adapter = await _pushed()
    del box.interfaces[1]
    box.peers[1]["interface"] = "*21"
    result = await adapter.push_vpn_config("aa:bb", _side(**NEW))
    assert result.success, result.error
    assert [row.get("comment") for row in box.peers] == [None, NAME]


async def test_a_refused_interface_gives_the_peer_its_values_back() -> None:
    box, adapter = await _pushed()
    before = _rows(box)
    _refuses(box, "update_wireguard_interface", MikroTikAPIError("port in use", 400))
    result = await adapter.push_vpn_config("aa:bb", _side(**NEW))
    assert not result.success and result.error_code == "WIREGUARD_PUSH_FAILED"
    assert result.error.endswith("; the side pushed before is as it was")
    assert _rows(box) == before


async def test_a_push_the_router_refused_in_part_took_nothing() -> None:
    """The peer's change and what took it back are no write the router took: the change
    group's record would otherwise wait for somebody to look."""
    box, adapter = await _pushed()
    _refuses(box, "update_wireguard_interface", MikroTikAPIError("port in use", 400))
    change_peer = box.update_wireguard_peer

    async def counted(*args: Any, **kwargs: Any) -> Any:
        return await count_device_write(change_peer(*args, **kwargs))

    box.update_wireguard_peer = counted  # type: ignore[method-assign]
    with counting_device_writes() as ledger:
        result = await adapter.push_vpn_config("aa:bb", _side(**NEW))
    assert not result.success
    assert len(box.sent) == 2 and not ledger.took_any()


async def test_a_peer_that_does_not_go_back_has_to_be_looked_at() -> None:
    box, adapter = await _pushed()
    _refuses(box, "update_wireguard_interface", MikroTikAPIError("port in use", 400))
    _refuses(box, "update_wireguard_peer", MikroTikAPIError("no such item", 404), at=2)
    result = await adapter.push_vpn_config("aa:bb", _side(**NEW))
    assert not result.success and result.error_code == OUTCOME_UNKNOWN
    assert "its peer kept the new values" in result.error
    assert result.error.endswith(UNSETTLED_SIDE)


async def test_an_interface_that_does_not_answer_is_left_as_it_is() -> None:
    """The router may have taken it: with the peer's old key the tunnel would be down."""
    box, adapter = await _pushed()
    _refuses(box, "update_wireguard_interface", httpx.ReadTimeout("no answer"))
    result = await adapter.push_vpn_config("aa:bb", _side(**NEW))
    assert not result.success and result.error_code == OUTCOME_UNKNOWN
    assert result.error.endswith(UNSETTLED_SIDE)
    assert box.writes[1:] == ["refused update_wireguard_interface"]
    assert box.peers[1]["public-key"] == HAND_KEY


async def test_peers_added_by_hand_stay() -> None:
    box, adapter = await _pushed()
    by_hand = {**HAND_PEER, ".id": "*F0"}
    box.peers.insert(1, dict(by_hand))
    result = await adapter.push_vpn_config("aa:bb", _side(private_key=NEW["private_key"]))
    assert result.success, result.error
    assert box.peers[1] == by_hand
    assert not [write for write in box.writes if write.startswith("delete")]


async def test_its_peer_without_the_comment_is_told_by_its_key() -> None:
    box, adapter = await _pushed()
    box.peers[1]["comment"] = "main office"
    box.peers.append({**HAND_PEER, ".id": "*F0"})
    result = await adapter.push_vpn_config("aa:bb", _side(**OWN, allowed_ips=["10.9.0.0/24"]))
    assert result.success, result.error
    assert box.sent == [("peer", {"allowed-address": "10.9.0.0/24", "comment": NAME})]


@pytest.mark.parametrize("comments", [["by hand"], ["by hand", "laptop"], [NAME, NAME]])
async def test_a_push_that_cannot_tell_its_peer_writes_nothing(comments: list[str]) -> None:
    box, adapter = await _pushed()
    box.peers[1:] = [
        {**HAND_PEER, ".id": f"*F{n}", "comment": comment} for n, comment in enumerate(comments)
    ]
    result = await adapter.push_vpn_config("aa:bb", _side(**OWN))
    assert not result.success and box.writes == []
    assert f"which peer on the WireGuard interface {NAME} of the router is its own" in result.error
    # Its own peer with the comment would get the other gateway's key at the next push.
    assert f"or give the peer that is the other gateway the comment {NAME}; " in result.error
    assert result.error.endswith("of the peer with that comment, so give it to no other")


async def test_a_side_whose_peer_somebody_deleted_gets_it_again() -> None:
    box, adapter = await _pushed()
    before = _rows(box)[0]
    del box.peers[1]
    result = await adapter.push_vpn_config("aa:bb", _side(**OWN))
    assert result.success, result.error
    assert box.interfaces == before
    assert box.peers[1]["public-key"] == PEER_KEY and box.peers[1]["comment"] == NAME

    assert adapter.undo_ends_the_side(TUNNEL)
    assert (await adapter.undo_vpn_push("aa:bb", TUNNEL)).success
    assert box.interfaces == before and len(box.peers) == 1


@pytest.mark.parametrize("which", ["interfaces", "peers"])
async def test_a_side_that_was_switched_off_is_on_after_a_push(which: str) -> None:
    box, adapter = await _pushed()
    getattr(box, which)[1]["disabled"] = "true"
    before = _rows(box)
    result = await adapter.push_vpn_config("aa:bb", _side(**OWN))
    assert result.success, result.error
    assert getattr(box, which)[1]["disabled"] == "false"
    assert "it was switched off before and is on now" in result.message

    assert adapter.undo_ends_the_side(TUNNEL)
    assert (await adapter.undo_vpn_push("aa:bb", TUNNEL)).success
    assert _rows(box) == before


# ── the undo ────────────────────────────────────────────────────────────────


async def test_the_undo_gives_a_side_what_it_had() -> None:
    box, adapter = await _pushed()
    before = _rows(box)
    assert (await adapter.push_vpn_config("aa:bb", _side(**NEW, peer_endpoint=None))).success
    assert _rows(box) != before

    assert not adapter.undo_ends_the_side(TUNNEL)
    result = await adapter.undo_vpn_push("aa:bb", TUNNEL)
    assert result.success, result.error
    assert result.data == {"put_back": True}
    assert _rows(box) == before
    assert not [write for write in box.writes if write.startswith(("delete", "add"))]


async def test_the_undo_removes_a_side_the_push_made() -> None:
    box = _RouterOS()
    box.interfaces.append({".id": "*1", "name": "wg-office", "listen-port": "13231"})
    adapter = _adapter(box)
    assert (await adapter.push_vpn_config("aa:bb", _side())).success
    assert adapter.undo_ends_the_side(TUNNEL)
    result = await adapter.undo_vpn_push("aa:bb", TUNNEL)
    assert result.success, result.error
    assert not result.data
    assert [i["name"] for i in box.interfaces] == ["wg-office"] and box.peers == []


@pytest.mark.parametrize(
    "told", [None, "", "REDACTED", pytest.param(_private_key(), id="another key")]
)
async def test_a_key_that_was_not_read_leaves_the_side_as_pushed(told: str | None) -> None:
    """The router did not tell the private key, or told another one than the interface has:
    nothing goes back, the peer neither."""
    box, adapter = await _pushed()
    box.interfaces[1]["private-key"] = told
    assert (await adapter.push_vpn_config("aa:bb", _side(**NEW))).success
    pushed = _rows(box)
    box.writes.clear()
    result = await adapter.undo_vpn_push("aa:bb", TUNNEL)
    assert not result.success and box.writes == []
    assert "could not read the key this side had before the push" in result.error
    assert _rows(box) == pushed


@pytest.mark.parametrize(
    ("which", "change"),
    [
        ("peers", {"public-key": PEER_KEY}),
        ("peers", {"allowed-address": "10.251.1.0/24,10.77.0.0/24"}),
        ("peers", {"endpoint-address": "198.51.100.99"}),
        ("peers", {"endpoint-port": "51999"}),
        ("peers", {"persistent-keepalive": "0s"}),
        ("peers", {"disabled": "true"}),
        ("interfaces", {"public-key": PEER_KEY}),
        ("interfaces", {"listen-port": "13299"}),
        ("interfaces", {"mtu": "1300"}),
        ("interfaces", {"disabled": "true"}),
    ],
)
async def test_a_side_changed_since_the_push_is_left_alone(
    which: str, change: dict[str, str]
) -> None:
    """E762 review: only the keys were compared, and anything else somebody had set since the
    push was written over by its undo."""
    box, adapter = await _pushed()
    changed = _side(**{**NEW, "mtu": 1380, "allowed_ips": ["10.9.0.0/24"]})
    assert (await adapter.push_vpn_config("aa:bb", changed)).success
    getattr(box, which)[1].update(change)
    box.writes.clear()
    now = _rows(box)
    result = await adapter.undo_vpn_push("aa:bb", TUNNEL)
    assert not result.success and box.writes == []
    assert "changed after this push" in result.error
    assert _rows(box) == now


@pytest.mark.parametrize("added", [True, False])
async def test_a_side_with_other_peers_than_after_the_push_is_left_alone(added: bool) -> None:
    """E762 review: a peer added after the push has the new key of the interface, and the
    undo gave the interface its old one."""
    box, adapter = await _pushed()
    by_hand = {**HAND_PEER, ".id": "*F0"}
    if not added:
        box.peers.append(by_hand)
    assert (await adapter.push_vpn_config("aa:bb", _side(**NEW))).success
    if added:
        box.peers.append(by_hand)
    else:
        box.peers.remove(by_hand)
    box.writes.clear()
    result = await adapter.undo_vpn_push("aa:bb", TUNNEL)
    assert not result.success and box.writes == []
    assert "changed after this push" in result.error


async def test_a_peer_there_at_the_push_does_not_stop_the_undo() -> None:
    box, adapter = await _pushed()
    box.peers.append({**HAND_PEER, ".id": "*F0"})
    before = _rows(box)
    assert (await adapter.push_vpn_config("aa:bb", _side(**NEW))).success
    result = await adapter.undo_vpn_push("aa:bb", TUNNEL)
    assert result.success, result.error
    assert _rows(box) == before


async def test_an_undo_without_its_push_writes_nothing() -> None:
    """Another request's adapter does not know what the side was."""
    box, _first = await _pushed()
    result = await _adapter(box).undo_vpn_push("aa:bb", TUNNEL)
    assert not result.success and box.writes == []


async def test_an_undo_in_part_has_to_be_looked_at() -> None:
    box, adapter = await _pushed()
    assert (await adapter.push_vpn_config("aa:bb", _side(**NEW))).success
    _refuses(box, "update_wireguard_peer", MikroTikAPIError("no such item", 404))
    result = await adapter.undo_vpn_push("aa:bb", TUNNEL)
    assert not result.success and result.error_code == OUTCOME_UNKNOWN
    assert result.error.endswith(UNSETTLED_SIDE)


@pytest.mark.parametrize("refused", [False, True])
async def test_the_key_from_before_is_told_to_nobody(
    caplog: pytest.LogCaptureFixture, refused: bool
) -> None:
    """The private key the interface had goes back to the router and nowhere else, also when
    the router's refusal quotes what it was sent."""
    caplog.set_level(logging.DEBUG)
    box, adapter = await _pushed()
    old = OWN["private_key"]
    pushed = await adapter.push_vpn_config("aa:bb", _side(**NEW))
    assert pushed.success, pushed.error
    held = repr(adapter._sides_before)
    assert NAME in held
    if refused:
        error = MikroTikAPIError(f"invalid value {old} of private-key", 400)
        _refuses(box, "update_wireguard_interface", error)
    undone = await adapter.undo_vpn_push("aa:bb", TUNNEL)
    assert undone.success is not refused
    assert wireguard_public_key(old) == box.interfaces[1]["public-key"] or refused
    for told in (held, repr(pushed), repr(undone), str(undone.error), caplog.text):
        assert old not in told
        assert NEW["private_key"] not in told


# ── over HTTP ───────────────────────────────────────────────────────────────


def _over_http(box: _RouterOS, sent: list[tuple[str, dict[str, Any]]]) -> MikroTikAdapter:
    """The real client, with ``box`` behind RouterOS's REST answers."""
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")

    async def answer(request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/rest")
        if request.method == "GET":
            return httpx.Response(200, json=await box.get(path))
        body = json.loads(request.content)
        sent.append((f"{request.method} {path}", body))
        change = box.update_wireguard_interface
        if "/peers" in path:
            change = box.update_wireguard_peer
        await change(body[".id"], {key: body[key] for key in body if key != ".id"})
        return httpx.Response(200, json=[])

    adapter._api._client = httpx.AsyncClient(
        base_url=adapter._api.base_url, transport=httpx.MockTransport(answer)
    )
    return adapter


@pytest.mark.parametrize("written", [False, True])
async def test_a_push_whose_first_read_is_lost_changed_nothing(written: bool) -> None:
    """E1150: as on OPNsense and pfSense (``test_firewall_tunnel_in_place``)."""

    async def taken() -> None:
        return None

    def lost(_request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("no answer")

    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    adapter._api._client = httpx.AsyncClient(
        base_url=adapter._api.base_url, transport=httpx.MockTransport(lost)
    )
    with counting_device_writes():
        if written:
            await count_device_write(taken())
        result = await adapter.push_vpn_config("aa:bb", _side(**NEW))

    assert not result.success
    assert (result.error_code == OUTCOME_UNKNOWN) is written
    assert result.error.endswith(UNSETTLED_SIDE) is written


async def test_what_goes_to_the_router(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: False)
    box, _first = await _pushed()
    before = _rows(box)
    sent: list[tuple[str, dict[str, Any]]] = []
    adapter = _over_http(box, sent)
    peer, interface = box.peers[1][".id"], box.interfaces[1][".id"]
    with apply_window():
        assert (await adapter.push_vpn_config("aa:bb", _side(**NEW))).success
        pushed = list(sent)
        sent.clear()
        assert (await adapter.undo_vpn_push("aa:bb", TUNNEL)).success
    port, key = "listen-port", "private-key"
    assert pushed == [
        ("POST /interface/wireguard/peers/set", {".id": peer, "public-key": HAND_KEY}),
        (
            "POST /interface/wireguard/set",
            {".id": interface, port: "51999", key: NEW["private_key"]},
        ),
    ]
    assert sent == [
        (
            "POST /interface/wireguard/set",
            {".id": interface, port: "51822", key: OWN["private_key"]},
        ),
        ("POST /interface/wireguard/peers/set", {".id": peer, "public-key": PEER_KEY}),
    ]
    assert _rows(box) == before
