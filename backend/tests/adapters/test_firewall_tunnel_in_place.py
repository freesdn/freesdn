# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1065: a push changes an OPNsense's or a pfSense's side of a site-to-site tunnel in place.

Every push deleted the instance or tunnel an earlier one had made, with its peer, and made
both new: another id, other keys on the way, and an address, a preshared key or a peer set
by hand went with it. The undo of a push then removed a side that had worked before the
push. As on a MikroTik since E762, what differs is saved on the side that is there, and the
undo gives it its old values back.

The real adapters and clients over in-memory firewalls.
"""

from __future__ import annotations

import copy
import json
import logging
from collections.abc import Callable
from typing import Any

import httpx
import pytest

import app.adapters.opnsense.client as opn_client
import app.adapters.pfsense.client as pf_client
from app.adapters.apply_context import count_device_write, counting_device_writes
from app.adapters.base import OUTCOME_UNKNOWN
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.pfsense.client import PfSenseAPIError
from app.adapters.wireguard_link import UNSETTLED_SIDE, wireguard_public_key
from tests.adapters.test_opnsense_write_cassette import _FakeOpnsense
from tests.adapters.test_pfsense_tunnel_push import (
    NAME,
    PEER_KEY,
    TUNNEL,
    _Box,
    _private_key,
    _side,
)
from tests.adapters.test_pfsense_v2_contract import make_adapter

OWN = {"private_key": _private_key()}
OTHER_KEY = wireguard_public_key(_private_key())
HAND_KEY = wireguard_public_key(_private_key())
NEW = {"private_key": _private_key(), "peer_public_key": OTHER_KEY, "listen_port": 51999}
KEY_GONE = "its peer was made new, so a preshared key set on it by hand has to be entered again"


@pytest.fixture(autouse=True)
def _writable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(opn_client, "_is_adapter_read_only", lambda: False)
    monkeypatch.setattr(pf_client, "_is_adapter_read_only", lambda: False)


class _Firewall:
    """One in-memory firewall: ``sent`` lists its writes, and ``fails`` answers one of them."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, dict[str, Any]]] = []
        #: The write (as ``sent`` names it), how it fails, and at which time it is asked.
        self.fails: tuple[str, Callable[[], httpx.Response], int] | None = None
        self.before_write: Callable[[], None] | None = None

    def failure(self, write: str) -> httpx.Response | None:
        if self.fails is None or self.fails[0] != write:
            return None
        self.fails = (*self.fails[:2], self.fails[2] - 1)
        return self.fails[1]() if self.fails[2] == 0 else None

    async def pushed(self, **changes: Any) -> Any:
        """A side pushed before, by another request; the adapter of the next one."""
        first = await self.adapter().push_vpn_config("aa:bb", _side(**OWN, **changes))
        assert first.success, first.error
        self.by_hand()
        self.sent.clear()
        return self.adapter()


class _OPNsense(_Firewall):
    box = "OPNsense"
    changed = ("setClient", "setServer", "reconfigure")
    key_known = True

    def __init__(self) -> None:
        super().__init__()
        self.device = _FakeOpnsense()
        self.device.wg_enabled = "1"
        #: Its lists show an instance's name where 26.7 gives the uuid.
        self.lists_names = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        action = request.url.path.split("/")[4]
        if self.lists_names and action.startswith("search"):
            answer = self.device(request).json()
            for row in answer["rows"]:
                row.pop("peers", None)
                if "servers" in row:
                    row["servers"] = self.device.wg["server"][row["servers"]]["name"]
            return httpx.Response(200, json=answer)
        if action.startswith(("add", "set", "del", "reconfigure")):
            body = json.loads(request.content) if request.content else {}
            self.sent.append((action, next(iter(body.values()), {})))
            if failed := self.failure(action):
                return failed
        return self.device(request)

    def adapter(self) -> OPNsenseAdapter:
        adapter = OPNsenseAdapter(host="192.0.2.1", username="k", password="s")
        adapter._api._client = httpx.AsyncClient(
            base_url=adapter._api.base_url, transport=httpx.MockTransport(self)
        )
        return adapter

    def by_hand(self) -> None:
        """What an operator sets on the side: an address, a gateway, a preshared key and
        one more peer; and another tunnel beside it."""
        [(server, row)] = self.device.wg["server"].items()
        row.update(tunneladdress="10.255.0.1/30", gateway="10.255.0.2", disableroutes="1")
        [peer] = self.device.wg["client"].values()
        peer["psk"] = "set-by-hand"
        self.device.wg["client"]["p-hand"] = {"name": "x", "pubkey": HAND_KEY, "servers": server}
        self.device.wg["server"]["s-office"] = {"name": "office", "port": "51820"}

    def rows(self) -> Any:
        return copy.deepcopy(self.device.wg)

    def names(self) -> list[str]:
        return [*self.device.wg["server"], *self.device.wg["client"]]

    def side(self) -> tuple[str, str]:
        """The instance's private key and its peer's public one."""
        [server] = [r for r in self.device.wg["server"].values() if r["name"] == NAME]
        [peer] = [r for r in self.device.wg["client"].values() if r["name"] == NAME]
        return server["privkey"], peer["pubkey"]

    def rename_the_tunnel(self) -> None:
        [server] = [r for r in self.device.wg["server"].values() if r["name"] == NAME]
        server["name"] = "to-the-branch"

    def copy_the_tunnel(self) -> None:
        self.device.wg["server"]["s-copy"] = {"name": NAME, "port": "51830"}

    def change_the_port(self) -> None:
        [server] = [r for r in self.device.wg["server"].values() if r["name"] == NAME]
        server["port"] = "41000"


class _PfSense(_Firewall):
    box = "pfSense"
    changed = ("PATCH peer", "PATCH tunnel", "POST apply")
    key_known = False  # pfREST lists no private key

    def __init__(self) -> None:
        super().__init__()
        self.device = _Box()
        #: pfREST 2.11 lists no preshared key.
        self.lists_preshared = False
        route = self.device._route

        def recorded(method: str, path: str, params: dict[str, str], body: Any) -> Any:
            if method == "GET":
                status, rows = route(method, path, params, body)
                if path.endswith("/peers") and not self.lists_preshared:
                    rows = [{k: v for k, v in r.items() if k != "presharedkey"} for r in rows]
                return status, rows
            write = f"{method} {path.rsplit('/', 1)[1]}"
            hook, self.before_write = self.before_write, None
            if hook is not None:
                hook()
            sent = {k: v for k, v in (body or {}).items() if k != "id"}
            self.sent.append((write, sent))
            if failed := self.failure(write):
                return failed.status_code, []
            return route(method, path, params, body)

        self.device._route = recorded  # type: ignore[method-assign]

    def adapter(self) -> Any:
        return make_adapter(self.device)

    def by_hand(self) -> None:
        """What an operator sets on the side: an address on the tunnel, a preshared key, a
        note on an allowed network and one more peer; and another tunnel beside it."""
        self.device.tunnels[0]["addresses"] = [{"address": "10.255.0.1", "mask": 30}]
        peer = self.device.peers[0]
        peer["presharedkey"] = "set-by-hand"
        peer["allowedips"][0]["descr"] = "the office"
        self.device.peers.insert(0, {"tun": "tun_wg0", "descr": "x", "publickey": HAND_KEY})
        self.device.tunnels.append({"name": "tun_wg9", "descr": "office", "listenport": "51820"})

    def rows(self) -> Any:
        return copy.deepcopy((self.device.tunnels, self.device.peers))

    def names(self) -> list[str]:
        return [r["name"] for r in self.device.tunnels] + [r["descr"] for r in self.device.peers]

    def side(self) -> tuple[str, str]:
        [tunnel] = [r for r in self.device.tunnels if r["descr"] == NAME]
        [peer] = [r for r in self.device.peers if r["descr"] == NAME]
        return tunnel["privatekey"], peer["publickey"]

    def rename_the_tunnel(self) -> None:
        self.device.tunnels[0]["descr"] = "to-the-branch"

    def copy_the_tunnel(self) -> None:
        self.device.tunnels.append({"name": "tun_wg7", "descr": NAME, "listenport": "51830"})

    def change_the_port(self) -> None:
        self.device.tunnels[0]["listenport"] = "41000"


def _answers(status: int, body: Any = None) -> Callable[[], httpx.Response]:
    return lambda: httpx.Response(status, json=body or {"result": "failed"})


def _lost() -> httpx.Response:
    raise httpx.ReadTimeout("no answer")


firewalls = pytest.mark.parametrize("firewall", [_OPNsense, _PfSense], ids=["opnsense", "pfsense"])


@firewalls
async def test_a_second_push_keeps_the_side_and_what_was_set_on_it(firewall: Any) -> None:
    box = firewall()
    adapter = await box.pushed()
    names, before = box.names(), box.rows()

    result = await adapter.push_vpn_config("aa:bb", _side(**NEW))

    assert result.success, result.error
    assert box.names() == names  # the same instance or tunnel, and the same peers
    assert box.side() == (NEW["private_key"], OTHER_KEY)
    assert [write for write, _body in box.sent] == list(box.changed)
    for kept in ("set-by-hand", "10.255.0.1", HAND_KEY):
        assert repr(before).count(kept) == repr(box.rows()).count(kept) == 1
    assert result.data["replaced"] == [] and "changed in place" in result.message
    assert result.data["public_key"] == wireguard_public_key(NEW["private_key"])


@pytest.mark.parametrize(
    ("changes", "sent"),
    [
        ({}, []),
        ({"listen_port": 51999}, [("setServer", {"port": "51999"})]),
        ({"mtu": 1380}, [("setServer", {"mtu": "1380"})]),
        (
            {"private_key": NEW["private_key"]},
            [
                (
                    "setServer",
                    {
                        "privkey": NEW["private_key"],
                        "pubkey": wireguard_public_key(NEW["private_key"]),
                    },
                )
            ],
        ),
        ({"allowed_ips": ["10.9.0.0/24"]}, [("setClient", {"tunneladdress": "10.9.0.0/24"})]),
        (
            {"peer_endpoint": None, "persistent_keepalive": None},
            [("setClient", {"serveraddress": "", "serverport": "", "keepalive": ""})],
        ),
    ],
)
async def test_opnsense_gets_only_what_differs(
    changes: dict[str, Any], sent: list[tuple[str, dict[str, Any]]]
) -> None:
    """And the apply, always: an earlier push may have saved the side without it."""
    box = _OPNsense()
    adapter = await box.pushed()
    [server] = [u for u, r in box.device.wg["server"].items() if r["name"] == NAME]

    result = await adapter.push_vpn_config("aa:bb", _side(**{**OWN, **changes}))

    assert result.success, result.error
    # A changed peer names its instance, or OPNsense takes it off (the client adds that).
    for write, body in sent:
        if write == "setClient":
            body["servers"] = server
    assert box.sent == [*sent, ("reconfigure", {})]
    assert ("changed in place" if sent else "had all of this already") in result.message


@pytest.mark.parametrize(
    ("changes", "sent"),
    [
        ({}, []),
        ({"listen_port": 51999}, [("PATCH tunnel", {"listenport": "51999"})]),
        ({"mtu": 1380}, [("PATCH tunnel", {"mtu": 1380})]),
        (
            {"private_key": NEW["private_key"]},
            [("PATCH tunnel", {"privatekey": NEW["private_key"]})],
        ),
        ({"peer_endpoint": "198.51.100.12:51820"}, [("PATCH peer", {"endpoint": "198.51.100.12"})]),
        ({"persistent_keepalive": None}, [("PATCH peer", {"persistentkeepalive": None})]),
        (
            {"allowed_ips": ["10.251.1.0/24", "10.9.0.0/24"]},
            [
                (
                    "PATCH peer",
                    {
                        "allowedips": [
                            {"address": "10.251.1.0", "mask": 24, "descr": "the office"},
                            {"address": "10.9.0.0", "mask": 24},
                        ]
                    },
                )
            ],
        ),
    ],
)
async def test_pfsense_gets_only_what_differs(
    changes: dict[str, Any], sent: list[tuple[str, dict[str, Any]]]
) -> None:
    box = _PfSense()
    adapter = await box.pushed()
    result = await adapter.push_vpn_config("aa:bb", _side(**{**OWN, **changes}))
    assert result.success, result.error
    assert box.sent == [*sent, ("POST apply", {})]
    assert ("changed in place" if sent else "had all of this already") in result.message


async def test_pfsense_takes_an_endpoint_away_only_with_a_new_peer() -> None:
    """pfREST refuses an empty endpoint and ignores none, so a peer that lost its endpoint
    is deleted and added: patched, it kept the old one and the push said done."""
    box = _PfSense()
    adapter = await box.pushed()
    before = box.rows()
    away = _side(**OWN, peer_endpoint=None)

    result = await adapter.push_vpn_config("aa:bb", away)

    assert result.success, result.error
    [peer] = [r for r in box.device.peers if r["descr"] == NAME]
    assert (peer["endpoint"], peer["port"], peer["publickey"]) == (None, None, PEER_KEY)
    assert peer["allowedips"][0]["descr"] == "the office"
    assert [write for write, _body in box.sent] == ["DELETE peer", "POST peer", "POST apply"]

    undone = await adapter.undo_vpn_push("aa:bb", TUNNEL)
    assert undone.success, undone.error
    [peer] = [r for r in box.device.peers if r["descr"] == NAME]
    [was] = [r for r in before[1] if r["descr"] == NAME]
    assert (peer["endpoint"], peer["port"]) == (was["endpoint"], was["port"])


async def test_a_pfsense_peer_that_went_and_did_not_come_back_is_said() -> None:
    box = _PfSense()
    adapter = await box.pushed()
    box.fails = ("POST peer", _answers(400), 1)
    result = await adapter.push_vpn_config("aa:bb", _side(**OWN, peer_endpoint=None))
    assert not result.success and result.error_code == OUTCOME_UNKNOWN
    assert "removed the side's peer to add it changed, then did not add it" in result.error
    assert "so a preshared key set on it by hand is gone too" in result.error
    assert ("POST apply", {}) not in box.sent


async def test_a_peer_pfsense_made_new_has_to_get_its_preshared_key_again() -> None:
    """E1065: pfSense lists no preshared key, so the new peer has none (lab, 2.8.1). The
    push said "changed in place", and its undo that the side is as it was before."""
    box = _PfSense()
    adapter = await box.pushed()

    pushed = await adapter.push_vpn_config("aa:bb", _side(**OWN, peer_endpoint=None))

    assert pushed.success, pushed.error
    assert "set-by-hand" not in repr(box.rows())
    assert pushed.message.endswith(f"; {KEY_GONE}")
    # The undo gives the endpoint back, and still not the key.
    undone = await adapter.undo_vpn_push("aa:bb", TUNNEL)
    assert undone.success and undone.message.endswith(f"; {KEY_GONE}")
    assert undone.message.count(KEY_GONE) == 1
    assert "is as it was" not in undone.message


async def test_an_undo_that_makes_the_peer_new_says_so() -> None:
    """E1065: the push gave the peer an endpoint in place, and only its undo loses the key."""
    box = _PfSense()
    adapter = await box.pushed(peer_endpoint=None)
    pushed = await adapter.push_vpn_config("aa:bb", _side(**OWN))
    assert pushed.success and KEY_GONE not in pushed.message
    undone = await adapter.undo_vpn_push("aa:bb", TUNNEL)
    assert undone.success and undone.message.endswith(f"; {KEY_GONE}")
    assert "is as it was" not in undone.message


async def test_a_preshared_key_pfsense_lists_goes_to_the_new_peer() -> None:
    """E1065."""
    box = _PfSense()
    box.lists_preshared = True
    adapter = await box.pushed()
    pushed = await adapter.push_vpn_config("aa:bb", _side(**OWN, peer_endpoint=None))
    undone = await adapter.undo_vpn_push("aa:bb", TUNNEL)
    assert pushed.success and undone.success
    [added] = [body for write, body in box.sent if write == "POST peer"]
    assert added["presharedkey"] == "set-by-hand"
    assert "set-by-hand" in repr(box.rows())
    for answer in (pushed, undone):
        assert KEY_GONE not in answer.message and "set-by-hand" not in repr(answer)


@pytest.mark.parametrize(
    ("had", "gets", "sent"),
    [
        (
            {},
            {"peer_endpoint": None},
            ["DELETE peer", "POST peer", "PATCH tunnel", "PATCH peer"],
        ),
        (
            {"peer_endpoint": None},
            {},
            ["PATCH peer", "PATCH tunnel", "DELETE peer", "POST peer"],
        ),
    ],
    ids=["the-push-makes-it-new", "giving-back-makes-it-new"],
)
async def test_a_refused_tunnel_whose_peer_was_made_new_took_nothing(
    had: dict[str, Any], gets: dict[str, Any], sent: list[str]
) -> None:
    """E1065: a peer made new is two writes and one changed in place is one. Taken off the
    ledger one for one, a write was left over: the refusal was an unknown outcome, and the
    other gateway's side was not undone. The answer said "the side is as it was"."""
    box = _PfSense()
    adapter = await box.pushed(**had)
    [was] = [r for r in box.rows()[1] if r["descr"] == NAME]
    box.fails = ("PATCH tunnel", _answers(400), 1)

    with counting_device_writes() as ledger:
        result = await adapter.push_vpn_config("aa:bb", _side(**OWN, **gets, listen_port=51999))

    assert [write for write, _body in box.sent] == sent
    assert not result.success and result.error_code == "WIREGUARD_PUSH_FAILED"
    assert not ledger.took_any()
    assert result.error.endswith(f"; the side pushed before has its values back; {KEY_GONE}")
    [peer] = [r for r in box.device.peers if r["descr"] == NAME]
    assert (peer["endpoint"], peer["port"]) == (was["endpoint"], was["port"])


@firewalls
async def test_a_side_switched_off_by_hand_is_switched_on_and_said(firewall: Any) -> None:
    box = firewall()
    adapter = await box.pushed()
    rows = box.device.wg["server"].values() if box.box == "OPNsense" else box.device.tunnels
    [tunnel] = [r for r in rows if NAME in (r.get("name"), r.get("descr"))]
    off, on = ("0", "1") if box.box == "OPNsense" else (False, True)
    tunnel["enabled"] = off

    result = await adapter.push_vpn_config("aa:bb", _side(**OWN))

    assert result.success and tunnel["enabled"] == on
    assert result.message.endswith("it was switched off before and is on now")
    assert adapter.undo_ends_the_side(TUNNEL)
    assert (await adapter.undo_vpn_push("aa:bb", TUNNEL)).success
    assert tunnel["enabled"] == off


@firewalls
async def test_a_tunnel_without_a_peer_gets_one(firewall: Any) -> None:
    box = firewall()
    adapter = await box.pushed()
    if box.box == "OPNsense":
        box.device.wg["client"].clear()
    else:
        box.device.peers.clear()
    before = box.rows()

    assert (await adapter.push_vpn_config("aa:bb", _side(**OWN))).success
    assert box.side() == (OWN["private_key"], PEER_KEY)
    assert (await adapter.undo_vpn_push("aa:bb", TUNNEL)).success
    assert box.rows() == before


# ── the undo ────────────────────────────────────────────────────────────────


@firewalls
async def test_the_undo_gives_the_side_its_values_back(firewall: Any) -> None:
    box = firewall()
    adapter = await box.pushed()
    before = box.rows()
    new = {**NEW, "private_key": NEW["private_key"] if box.key_known else OWN["private_key"]}
    assert (await adapter.push_vpn_config("aa:bb", _side(**new))).success
    assert box.rows() != before
    box.sent.clear()

    assert not adapter.undo_ends_the_side(TUNNEL)
    result = await adapter.undo_vpn_push("aa:bb", TUNNEL)

    assert result.success, result.error
    assert result.data == {"put_back": True}
    assert box.rows() == before
    assert box.sent[-1][0] == box.changed[-1]  # and it is applied


async def test_pfsense_keeps_a_pushed_key_it_cannot_take_back() -> None:
    """pfREST lists no private key: the one the tunnel had before cannot be given back.
    The side was removed; it is left as it was pushed now, and the undo says so."""
    box = _PfSense()
    adapter = await box.pushed()
    assert (await adapter.push_vpn_config("aa:bb", _side(**NEW))).success
    pushed = box.rows()
    box.sent.clear()
    result = await adapter.undo_vpn_push("aa:bb", TUNNEL)
    assert not result.success and result.error_code == "WIREGUARD_UNDO_FAILED"
    assert "could not read the key this side had before the push" in result.error
    assert box.rows() == pushed and box.sent == []


@firewalls
async def test_the_undo_removes_a_side_the_push_made(firewall: Any) -> None:
    box = firewall()
    adapter = box.adapter()
    assert (await adapter.push_vpn_config("aa:bb", _side(**OWN))).success
    assert adapter.undo_ends_the_side(TUNNEL)
    result = await adapter.undo_vpn_push("aa:bb", TUNNEL)
    assert result.success, result.error
    assert box.names() == []
    assert "put_back" not in result.data


@firewalls
async def test_a_side_changed_after_the_push_is_left_alone(firewall: Any) -> None:
    box = firewall()
    adapter = await box.pushed()
    assert (await adapter.push_vpn_config("aa:bb", _side(**OWN, mtu=1380))).success
    box.change_the_port()
    box.sent.clear()
    result = await adapter.undo_vpn_push("aa:bb", TUNNEL)
    assert not result.success and box.sent == []
    assert "changed after this push" in result.error


@firewalls
async def test_an_undo_without_its_push_writes_nothing(firewall: Any) -> None:
    box = firewall()
    await box.pushed()
    result = await box.adapter().undo_vpn_push("aa:bb", TUNNEL)
    assert not result.success and box.sent == []


# ── a push that fails ───────────────────────────────────────────────────────


@firewalls
async def test_a_refused_tunnel_gives_its_peer_the_old_values_back(firewall: Any) -> None:
    """Nothing was applied: the side runs as before, and the change is a plain refusal the
    other gateway's side can be undone for."""
    box = firewall()
    adapter = await box.pushed()
    before = box.rows()
    peer, tunnel, apply = box.changed
    box.fails = (tunnel, _answers(200 if box.box == "OPNsense" else 400), 1)

    with counting_device_writes() as ledger:
        result = await adapter.push_vpn_config("aa:bb", _side(**NEW))

    assert not result.success and result.error_code == "WIREGUARD_PUSH_FAILED"
    assert result.error.endswith("the side pushed before is as it was")
    assert box.rows() == before
    assert [write for write, _body in box.sent] == [peer, tunnel, peer]
    assert not ledger.took_any()


@firewalls
async def test_after_a_lost_answer_nothing_more_is_sent(firewall: Any) -> None:
    box = firewall()
    adapter = await box.pushed()
    peer, tunnel, _apply = box.changed
    box.fails = (tunnel, _lost, 1)
    result = await adapter.push_vpn_config("aa:bb", _side(**NEW))
    assert not result.success and result.error_code == OUTCOME_UNKNOWN
    assert result.error.endswith(UNSETTLED_SIDE)
    assert [write for write, _body in box.sent] == [peer, tunnel]


@pytest.mark.parametrize("written", [False, True])
@firewalls
async def test_a_push_whose_first_read_is_lost_changed_nothing(
    firewall: Any, written: bool
) -> None:
    """E1150: it said that part of the side may be on the firewall, so the side pushed to the
    other gateway was not undone. After a write the firewall took, that is still so."""

    async def taken() -> None:
        return None

    box = firewall()
    adapter = await box.pushed()
    before = box.rows()
    adapter._api._client = httpx.AsyncClient(
        base_url=adapter._api.base_url, transport=httpx.MockTransport(lambda _request: _lost())
    )

    with counting_device_writes():
        if written:
            await count_device_write(taken())
        result = await adapter.push_vpn_config("aa:bb", _side(**NEW))

    assert not result.success
    assert (result.error_code == OUTCOME_UNKNOWN) is written
    assert (UNSETTLED_SIDE in result.error or "it: check it" in result.error) is written
    assert box.sent == [] and box.rows() == before


@firewalls
async def test_a_change_that_was_not_applied_has_to_be_looked_at(firewall: Any) -> None:
    box = firewall()
    adapter = await box.pushed()
    box.fails = (box.changed[2], _answers(500), 1)
    result = await adapter.push_vpn_config("aa:bb", _side(**NEW))
    assert not result.success and result.error_code == OUTCOME_UNKNOWN
    assert "the change is saved there, and may not be in effect" in result.error


@firewalls
async def test_two_tunnels_of_the_name_are_left_alone(firewall: Any) -> None:
    """Both were deleted, also the one an operator had copied."""
    box = firewall()
    adapter = await box.pushed()
    box.copy_the_tunnel()
    before = box.rows()
    result = await adapter.push_vpn_config("aa:bb", _side(**NEW))
    assert not result.success and result.error_code == "CONFLICT"
    assert f"has 2 WireGuard tunnels called {NAME}" in result.error
    assert box.rows() == before and box.sent == []


@pytest.mark.parametrize(
    ("firewall", "lists_names"),
    [(_OPNsense, False), (_OPNsense, True), (_PfSense, False)],
    ids=["opnsense", "opnsense-lists-names", "pfsense"],
)
async def test_a_tunnel_renamed_by_hand_keeps_its_peer(firewall: Any, lists_names: bool) -> None:
    """E1065: with no tunnel of the name, FreeSDN's peer was taken for one left behind and
    deleted from the renamed tunnel, which is running."""
    box = firewall()
    adapter = await box.pushed()
    box.rename_the_tunnel()
    box.lists_names = lists_names
    before = box.rows()

    result = await adapter.push_vpn_config("aa:bb", _side(**NEW))

    assert box.rows() == before and box.sent == []
    assert not result.success and result.error_code == "CONFLICT"
    assert "to-the-branch, and none is called" in result.error
    assert f"call it {NAME} again" in result.error


async def test_a_pfsense_peer_that_cannot_be_put_back_is_not_called_kept() -> None:
    """E1065: the peer had no endpoint. Giving that back deletes it, and pfSense then refused
    to add it: the answer said that the side's peer "kept the new values"."""
    box = _PfSense()
    adapter = await box.pushed(peer_endpoint=None)
    box.fails = ("PATCH tunnel", _answers(400), 1)
    box.device.refuse_peer = True

    result = await adapter.push_vpn_config("aa:bb", _side(**OWN, listen_port=51999))

    assert [write for write, _body in box.sent][-2:] == ["DELETE peer", "POST peer"]
    assert NAME not in [row["descr"] for row in box.device.peers]
    assert not result.success and result.error_code == OUTCOME_UNKNOWN
    assert "kept the new values" not in result.error
    assert "removed the side's peer to add it changed, then did not add it" in result.error
    assert "a preshared key set on it by hand is gone too" in result.error
    assert result.error.endswith(UNSETTLED_SIDE)


async def test_a_write_taken_by_the_refused_save_still_counts() -> None:
    """E1065: the peer goes back; what the gateway took while it refused the tunnel does not."""
    box = _PfSense()
    adapter = await box.pushed()

    async def saved_in_part(_tunnel: str, _values: dict[str, Any]) -> None:
        async def taken() -> None: ...

        await count_device_write(taken())
        raise PfSenseAPIError("refused", status_code=400)

    adapter._save_tunnel = saved_in_part
    with counting_device_writes() as ledger:
        result = await adapter.push_vpn_config("aa:bb", _side(**NEW))
    assert not result.success and box.side()[1] == PEER_KEY
    assert ledger.took_any()


@pytest.mark.parametrize("alone", [False, True])
async def test_a_pfsense_peer_moved_to_another_tunnel_is_named(alone: bool) -> None:
    """E1065: with the side's tunnel still there, a second peer was added. pfREST refuses one
    with the same key, at every push, and the answer gave an error's name only."""
    box = _PfSense()
    adapter = await box.pushed()
    [peer] = [row for row in box.device.peers if row["descr"] == NAME]
    peer["tun"] = "tun_wg9"
    if alone:  # no peer is left on the side's tunnel
        box.device.peers[:] = [peer]
    before = box.rows()

    result = await adapter.push_vpn_config("aa:bb", _side(**OWN))

    assert box.rows() == before and box.sent == []
    assert not result.success and result.error_code == "CONFLICT"
    assert f"tun_wg9 office, and not on the tunnel {NAME}" in result.error


@firewalls
async def test_a_renamed_tunnel_is_told_before_it_is_removed(firewall: Any) -> None:
    """E1102: deleting the tunnel in FreeSDN took its peer off the renamed one, left that
    running and said "removed"."""
    box = firewall()
    adapter = await box.pushed()
    assert await adapter.side_renamed(TUNNEL) is None
    box.rename_the_tunnel()

    said = await adapter.side_renamed(TUNNEL)

    assert "to-the-branch, and none is called" in said and "nothing was removed" in said
    assert f"call it {NAME} again" in said
    # A peer that is on no tunnel is removed as before.
    if box.box == "OPNsense":
        box.device.wg["server"].clear()
    else:
        box.device.tunnels.clear()
    assert await adapter.side_renamed(TUNNEL) is None
    assert box.sent == []


@pytest.mark.parametrize("other", ["s-office", ""], ids=["on-another-instance", "on-none"])
async def test_the_peer_on_the_tunnel_comes_before_one_of_the_name_elsewhere(other: str) -> None:
    """E1065: a peer with the side's name on another OPNsense instance was changed and put
    on this one, beside the peer with the right key."""
    box = _OPNsense()
    adapter = await box.pushed()
    clients = box.device.wg["client"]
    [own] = [u for u, r in clients.items() if r["name"] == NAME]
    clients[own]["name"] = "the branch"
    clients["p-other"] = {"name": NAME, "pubkey": OTHER_KEY, "servers": other}
    before = copy.deepcopy(clients["p-other"])

    result = await adapter.push_vpn_config("aa:bb", _side(**OWN, persistent_keepalive=30))

    assert result.success, result.error
    assert result.data["peer"] == own
    assert (clients[own]["name"], clients[own]["keepalive"]) == (NAME, "30")
    assert clients["p-other"] == before


@pytest.mark.parametrize("other", ["s-office", ""], ids=["on-another-instance", "on-none"])
async def test_only_a_peer_on_no_instance_is_put_on_the_tunnel(other: str) -> None:
    """E1065: the side's peer was taken off its instance by hand."""
    box = _OPNsense()
    adapter = await box.pushed()
    clients = box.device.wg["client"]
    del clients["p-hand"]
    [own] = [u for u, r in clients.items() if r["name"] == NAME]
    clients[own]["servers"] = other
    before = copy.deepcopy(clients[own])

    result = await adapter.push_vpn_config("aa:bb", _side(**OWN))

    assert result.success, result.error
    if other:
        assert clients[own] == before and result.data["peer"] != own
    else:
        assert list(clients) == [own] and result.data["peer"] == own
        assert clients[own]["servers"] == result.data["server"]


@firewalls
async def test_a_side_whose_own_peer_cannot_be_told_is_left_alone(firewall: Any) -> None:
    """The peer was given another name by hand and then the other side got new keys."""
    box = firewall()
    adapter = await box.pushed()
    peers = box.device.wg["client"].values() if box.box == "OPNsense" else box.device.peers
    for row in peers:
        row["name" if box.box == "OPNsense" else "descr"] = "renamed"
    before = box.rows()
    result = await adapter.push_vpn_config("aa:bb", _side(**NEW))
    assert not result.success and result.error_code == "CONFLICT"
    assert "cannot tell which peer" in result.error
    assert box.rows() == before and box.sent == []


async def test_a_pfsense_row_that_moved_under_the_write_is_not_called_unchanged() -> None:
    """pfREST ids are list positions. A peer deleted by hand between the lookup and the
    write moves the others, and pfSense says that it changed another one."""
    box = _PfSense()
    adapter = await box.pushed()
    box.device.peers.append({"tun": "tun_wg9", "descr": "third", "publickey": "k"})
    box.before_write = lambda: box.device.peers.pop(0) and None
    result = await adapter.push_vpn_config("aa:bb", _side(**OWN, persistent_keepalive=30))
    assert not result.success and result.error_code == OUTCOME_UNKNOWN
    assert "changed a different object" in result.error


@firewalls
@pytest.mark.parametrize("refused", [False, True])
async def test_the_key_from_before_is_told_to_nobody(
    caplog: pytest.LogCaptureFixture, firewall: Any, refused: bool
) -> None:
    caplog.set_level(logging.DEBUG)
    box = firewall()
    adapter = await box.pushed()
    pushed = await adapter.push_vpn_config("aa:bb", _side(**NEW))
    assert pushed.success, pushed.error
    held = repr(adapter._sides_before)
    assert NAME in held
    if refused:
        quoted = {"result": "failed", "validations": {"server.privkey": OWN["private_key"]}}
        box.fails = (box.changed[1], _answers(200, quoted), 1)
    undone = await adapter.undo_vpn_push("aa:bb", TUNNEL)
    assert undone.success is (box.key_known and not refused)
    for told in (held, repr(pushed), repr(undone), str(undone.error), caplog.text):
        assert OWN["private_key"] not in told
        assert NEW["private_key"] not in told
