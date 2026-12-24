# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""pfSense receives one side of a site-to-site WireGuard tunnel.

Before 27.01 pfSense had no ``push_vpn_config``: every tunnel to a pfSense gateway
answered "cannot receive a site-to-site tunnel". It now makes, from the side
``generate-keys`` stores (``app.adapters.wireguard_link``), a tunnel and a peer on
it described ``s2s-<mark>``, which ``remove_vpn_config`` finds again. The fake
pfREST below answers as the lab's pfSense 2.8.1 with ``pfSense-pkg-WireGuard``
(2026-12-06): a tunnel is named ``tun_wg<n>`` by the box, ids are list positions,
and the private key is never listed.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from typing import Any

import pytest

import app.adapters.pfsense.client as client_mod
from app.adapters.wireguard_link import side_name, wireguard_public_key
from tests.adapters.test_pfsense_v2_contract import FakePfSense, make_adapter

TUNNEL = "5d2c0c55-e7e0-4c5a-9b1d-2a7e0c55e7e1"
NAME = side_name(TUNNEL)
PEER_KEY = base64.b64encode(bytes([2]) * 32).decode()


@pytest.fixture
def writes_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_mod, "_is_adapter_read_only", lambda: False)


@pytest.fixture
def read_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_mod, "_is_adapter_read_only", lambda: True)


def _private_key() -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    raw = X25519PrivateKey.generate().private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    return base64.b64encode(raw).decode()


@dataclass
class _Box(FakePfSense):
    """The fake pfREST with WireGuard's settings, tunnels, peers and apply."""

    wg_on: bool = True
    refuse_peer: bool = False
    tunnels: list[dict[str, Any]] = field(default_factory=list)
    peers: list[dict[str, Any]] = field(default_factory=list)
    applied: int = 0

    def _route(self, method: str, path: str, params: dict[str, str], body: Any):
        if (method, path) == ("GET", "/vpn/wireguard/settings"):
            return 200, {"enable": self.wg_on, "hide_secrets": True}
        if (method, path) == ("POST", "/vpn/wireguard/apply"):
            self.applied += 1
            return 200, {}
        for single, items in (("tunnel", self.tunnels), ("peer", self.peers)):
            if (method, path) == ("GET", f"/vpn/wireguard/{single}s"):
                return 200, [
                    {k: v for k, v in o.items() if k != "privatekey"} | {"id": i}
                    for i, o in enumerate(items)
                ]
            if (method, path) == ("POST", f"/vpn/wireguard/{single}"):
                if single == "peer" and self.refuse_peer:
                    return 400, []
                made = dict(body)
                if single == "tunnel":
                    made["name"] = f"tun_wg{len(items)}"
                    made["publickey"] = wireguard_public_key(body["privatekey"])
                items.append(made)
                return 200, {k: v for k, v in made.items() if k != "privatekey"} | {
                    "id": len(items) - 1
                }
            if (method, path) == ("PATCH", f"/vpn/wireguard/{single}"):
                # pfREST refuses an empty endpoint or port and ignores a none for them.
                row = items[int(body.pop("id"))]
                if "" in (body.get("endpoint"), body.get("port")):
                    return 400, []
                kept = [k for k in ("endpoint", "port") if body.get(k, "") is None]
                row.update({k: v for k, v in body.items() if k not in kept})
                if "privatekey" in body:
                    row["publickey"] = wireguard_public_key(body["privatekey"])
                return 200, {k: v for k, v in row.items() if k != "privatekey"} | {
                    "id": items.index(row)
                }
            if (method, path) == ("DELETE", f"/vpn/wireguard/{single}"):
                return 200, items.pop(int(params["id"]))
        return super()._route(method, path, params, body)


def _side(**changes: Any) -> dict[str, Any]:
    return {
        "vpn_type": "wireguard",
        "tunnel_id": TUNNEL,
        "private_key": _private_key(),
        "listen_port": 51821,
        "peer_public_key": PEER_KEY,
        "peer_endpoint": "198.51.100.11:51820",
        "allowed_ips": ["10.251.1.0/24", "fd00:1::/64"],
        "persistent_keepalive": 25,
        **changes,
    }


async def test_a_tunnel_side_becomes_a_tunnel_and_its_peer(writes_on: None) -> None:
    box = _Box()
    adapter = make_adapter(box)
    side = _side()
    result = await adapter.push_vpn_config("aa:bb", side)
    assert result.success, result.error
    [tunnel] = box.tunnels
    assert tunnel == {
        "enabled": True,
        "descr": NAME,
        "listenport": "51821",
        "privatekey": side["private_key"],
        "mtu": 1420,
        "addresses": [],
        "name": "tun_wg0",
        "publickey": wireguard_public_key(side["private_key"]),
    }
    [peer] = box.peers
    assert peer == {
        "enabled": True,
        "tun": "tun_wg0",
        "descr": NAME,
        "publickey": PEER_KEY,
        "endpoint": "198.51.100.11",
        "port": "51820",
        "persistentkeepalive": 25,
        "allowedips": [
            {"address": "10.251.1.0", "mask": 24},
            {"address": "fd00:1::", "mask": 64},
        ],
    }
    assert box.applied == 1
    assert result.data == {
        "tunnel": "tun_wg0",
        "name": NAME,
        "public_key": wireguard_public_key(side["private_key"]),
        "replaced": [],
    }
    assert side["private_key"] not in repr(result.data) + str(result.message)


async def test_remove_takes_away_only_what_the_push_made(writes_on: None) -> None:
    box = _Box()
    box.tunnels.append({"name": "tun_wg0", "descr": "the operator's own", "listenport": "51820"})
    box.peers.append({"tun": "tun_wg0", "descr": "laptop", "publickey": PEER_KEY})
    adapter = make_adapter(box)
    assert (await adapter.push_vpn_config("aa:bb", _side())).success
    box.peers.append({"tun": "tun_wg0", "descr": "phone", "publickey": PEER_KEY})

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)
    assert result.success, result.error
    assert result.data["removed"] == ["wg_peer:tun_wg1", "wg_tunnel:tun_wg1"]
    assert [t["descr"] for t in box.tunnels] == ["the operator's own"]
    assert [p["descr"] for p in box.peers] == ["laptop", "phone"]  # ids shifted under it
    assert box.applied == 2


async def test_a_push_replaces_a_peer_left_without_its_tunnel(writes_on: None) -> None:
    """pfSense keeps a deleted tunnel's peers and gives them to the next tunnel made under
    its device name: one an earlier push left goes first. A side that is there whole is
    changed in place (test_firewall_tunnel_in_place.py)."""
    box = _Box()
    box.tunnels.append({"name": "tun_wg0", "descr": "the operator's own", "listenport": "51820"})
    adapter = make_adapter(box)
    assert (await adapter.push_vpn_config("aa:bb", _side())).success
    box.tunnels.pop()
    side = _side()  # new keys
    result = await adapter.push_vpn_config("aa:bb", side)
    assert result.success, result.error
    assert result.data["replaced"] == ["wg_peer:tun_wg1"]
    assert "replacing the side pushed before" in result.message
    assert [t["descr"] for t in box.tunnels] == ["the operator's own", NAME]
    assert box.tunnels[1]["privatekey"] == side["private_key"]
    assert [p["descr"] for p in box.peers] == [NAME]
    assert box.applied == 2


async def test_wireguard_off_keeps_the_side_pushed_before(writes_on: None) -> None:
    box = _Box()
    adapter = make_adapter(box)
    assert (await adapter.push_vpn_config("aa:bb", _side())).success
    box.wg_on = False
    result = await adapter.push_vpn_config("aa:bb", _side())
    assert not result.success and "switched off on this pfSense" in result.error
    assert [t["descr"] for t in box.tunnels] == [NAME] and len(box.peers) == 1


async def test_a_refused_replacement_says_the_side_before_is_gone(writes_on: None) -> None:
    box = _Box()
    adapter = make_adapter(box)
    assert (await adapter.push_vpn_config("aa:bb", _side())).success
    box.tunnels.clear()  # deleted by hand; its peer stays
    box.refuse_peer = True
    result = await adapter.push_vpn_config("aa:bb", _side())
    assert not result.success
    assert result.error.endswith("was removed, so this pfSense has none now")
    assert box.tunnels == box.peers == [] and box.applied == 2  # the box drops it too


async def test_remove_with_nothing_to_remove_changes_nothing(writes_on: None) -> None:
    box = _Box()
    result = await make_adapter(box).remove_vpn_config("aa:bb", TUNNEL)
    assert result.success and result.data["removed"] == [] and box.applied == 0


async def test_a_refused_peer_removes_its_tunnel_again(writes_on: None) -> None:
    box = _Box(refuse_peer=True)
    side = _side()
    result = await make_adapter(box).push_vpn_config("aa:bb", side)
    assert not result.success
    assert box.tunnels == box.peers == [] and box.applied == 0
    assert side["private_key"] not in str(result.error)


@dataclass
class _ReplacedBeforeThePeer(_Box):
    """Another push of this tunnel, with new keys, replaces this push's tunnel between
    its tunnel and its peer; the box names the new tunnel as it named this one."""

    def _route(self, method: str, path: str, params: dict[str, str], body: Any):
        if (method, path) == ("POST", "/vpn/wireguard/peer") and self.tunnels:
            mine = self.tunnels.pop()
            other = _private_key()
            self.tunnels.append(
                {**mine, "privatekey": other, "publickey": wireguard_public_key(other)}
            )
        return super()._route(method, path, params, body)


async def test_a_refused_peer_never_removes_a_side_another_push_made_meanwhile(
    writes_on: None,
) -> None:
    """12-17 evening logic review (High): the cleanup after a refused peer removed the
    side by its description, so the tunnel another push of this tunnel made in the
    meantime went too, and the apply said it made nothing."""
    box = _ReplacedBeforeThePeer(refuse_peer=True)
    result = await make_adapter(box).push_vpn_config("aa:bb", _side())
    assert not result.success and result.error_code == "OUTCOME_UNKNOWN"
    assert [t["descr"] for t in box.tunnels] == [NAME] and box.applied == 0


@dataclass
class _ReplacedWithItsPeer(_Box):
    """Another push of this tunnel, with a new local key, replaces this push's tunnel
    and adds its own peer (the same remote key) before this push's peer is refused."""

    def _route(self, method: str, path: str, params: dict[str, str], body: Any):
        if (method, path) == ("POST", "/vpn/wireguard/peer") and self.tunnels:
            mine = self.tunnels.pop()
            other = _private_key()
            self.tunnels.append(
                {**mine, "privatekey": other, "publickey": wireguard_public_key(other)}
            )
            self.peers.append(dict(body))
        return super()._route(method, path, params, body)


async def test_a_peer_of_a_side_another_push_made_stays_when_the_tunnel_is_not_ours(
    writes_on: None,
) -> None:
    """12-17 late review (High): the cleanup deleted a matching peer before it found the
    tunnel was not this push's, so the replacement lost its peer."""
    box = _ReplacedWithItsPeer(refuse_peer=True)
    result = await make_adapter(box).push_vpn_config("aa:bb", _side())
    assert not result.success and result.error_code == "OUTCOME_UNKNOWN"
    assert [t["descr"] for t in box.tunnels] == [NAME]
    assert len(box.peers) == 1 and box.applied == 0


async def test_wireguard_switched_off_writes_nothing(writes_on: None) -> None:
    box = _Box(wg_on=False)
    result = await make_adapter(box).push_vpn_config("aa:bb", _side())
    assert not result.success and "switched off on this pfSense" in result.error
    assert box.tunnels == []


@pytest.mark.parametrize("code", [404, 424])
async def test_without_the_package_it_says_so(writes_on: None, code: int) -> None:
    box = _Box(errors={("GET", "/vpn/wireguard/settings"): (code, "missing package")})
    result = await make_adapter(box).push_vpn_config("aa:bb", _side())
    assert not result.success and "pfSense-pkg-WireGuard" in result.error
    assert box.tunnels == []


async def test_a_template_config_is_not_pfsenses(writes_on: None) -> None:
    box = _Box()
    result = await make_adapter(box).push_vpn_config(
        "aa:bb", {"vpn_type": "wireguard", "tunnel_id": TUNNEL, "server": {"name": "x"}}
    )
    assert not result.success and result.error_code == "UNSUPPORTED_VPN_TYPE"
    assert box.calls == []


async def test_a_side_that_cannot_work_is_refused_before_any_call(writes_on: None) -> None:
    box = _Box()
    result = await make_adapter(box).push_vpn_config("aa:bb", _side(allowed_ips=[]))
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert box.calls == []


async def test_read_only_mode_refuses_the_write(read_only: None) -> None:
    box = _Box()
    result = await make_adapter(box).push_vpn_config("aa:bb", _side())
    assert not result.success and result.error_code == "READ_ONLY"
    assert box.tunnels == []


def test_pfsense_can_receive_a_tunnel_now() -> None:
    from app.adapters.pfsense.adapter import PfSenseAdapter
    from app.services.vpn_orchestration import _implements

    adapter = PfSenseAdapter(host="192.0.2.1", username="u", password="p")
    assert _implements(adapter, "push_vpn_config")
    assert _implements(adapter, "remove_vpn_config")


# ── recorded on the lab pfSense ─────────────────────────────────────────────

LAB_TUNNEL = "5d2c0c55-e7e0-4c5a-9b1d-2a7e0c55e7e2"
LAB_PORT = 51896


async def test_a_tunnel_side_on_the_lab_pfsense_replays() -> None:
    """One side pushed to the lab pfSense 2.8.1 (pfREST 2.11.1, ``pfSense-pkg-WireGuard``)
    with WireGuard switched on, read back through the gateway page's reads (the tunnel
    up with its peer, the peer in the live status), pushed again with new keys (the same
    tunnel and peer, changed in place), removed by its mark, and
    WireGuard switched back off. TEST-NET-2 networks and endpoint, a listen port no WAN
    rule lets in; the key pairs are new on every run and the private keys are stored
    redacted."""
    import asyncio

    from app.adapters.apply_context import apply_window
    from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
    from tests.fixtures_harness import recording_enabled, use_cassette

    require_lab_write_target()
    side = _side(
        tunnel_id=LAB_TUNNEL,
        listen_port=LAB_PORT,
        peer_endpoint="198.51.100.7:51820",
        allowed_ips=["198.51.100.0/24"],
    )
    name = side_name(LAB_TUNNEL)
    with use_cassette("pfsense/write_s2s_tunnel_push", verify_ssl=False):
        async with await cassette_adapter(
            "pfsense",
            host="pfsense.invalid",
            username="replay",
            password="replay",
            port=443,
            use_ssl=True,
            verify_ssl=False,
        ) as adapter:
            client = adapter._api
            with apply_window():
                await adapter.remove_vpn_config("lab", LAB_TUNNEL)  # an interrupted run's
                was_on = (await client.get_wireguard_settings())["enable"]
                if not was_on:
                    refused = await adapter.push_vpn_config("lab", side)
                    assert not refused.success and "switched off" in refused.error
                    await client.patch("/vpn/wireguard/settings", data={"enable": True}, force=True)
                    await client.apply_wireguard_changes(force=True)
                try:
                    pushed = await adapter.push_vpn_config("lab", side)
                    assert pushed.success, pushed.error
                    if recording_enabled():
                        await asyncio.sleep(3)
                    servers = await adapter.get_wireguard_servers()
                    peers = await adapter.get_wireguard_peers()
                    shakes = await adapter.get_wireguard_handshakes()
                    again = await adapter.push_vpn_config(
                        "lab", {**side, "private_key": _private_key()}
                    )
                    assert again.success, again.error
                    named = [
                        r for r in await client.get_wireguard_tunnels() if r.get("descr") == name
                    ]
                finally:
                    removed = await adapter.remove_vpn_config("lab", LAB_TUNNEL)
                    if not was_on:
                        await client.patch(
                            "/vpn/wireguard/settings", data={"enable": False}, force=True
                        )
                        await client.apply_wireguard_changes(force=True)
                left = [
                    r
                    for kind in ("tunnel", "peer")
                    for r in await getattr(client, f"get_wireguard_{kind}s")()
                    if r.get("descr") == name
                ]
                after = await client.get_wireguard_settings()

    [server] = [s for s in servers.data["servers"] if s["description"] == name]
    assert (server["device"], server["listen_port"], server["status"]) == (
        pushed.data["tunnel"],
        LAB_PORT,
        "up",
    )
    assert server["peers"] == [PEER_KEY] and server["public_key"]
    [peer] = [p for p in peers.data["peers"] if p["name"] == name]
    assert (peer["tunnel"], peer["endpoint_address"], peer["endpoint_port"]) == (
        pushed.data["tunnel"],
        "198.51.100.7",
        51820,
    )
    assert (peer["tunnel_address"], peer["keepalive"], peer["connected"]) == (
        "198.51.100.0/24",
        25,
        False,  # TEST-NET never answers
    )
    [live] = [h for h in shakes.data["handshakes"] if h["public_key"] == PEER_KEY]
    assert (live["interface"], live["latest_handshake"], live["status"]) == (
        pushed.data["tunnel"],
        0,
        "offline",
    )
    assert again.data["replaced"] == []
    assert again.data["tunnel"] == pushed.data["tunnel"]
    assert [r["name"] for r in named] == [again.data["tunnel"]]
    assert removed.data["removed"] == [
        f"wg_peer:{again.data['tunnel']}",
        f"wg_tunnel:{again.data['tunnel']}",
    ]
    assert left == [] and after["enable"] is was_on is False


async def test_a_cleanup_whose_turn_was_lost_removes_nothing(writes_on: None, monkeypatch) -> None:
    """E50 (12-18 security review, High): the firewall's write turn lapsed while the push
    waited on its peer, and another push may hold it: the cleanup's deletes stop."""
    from app.core import device_slot

    async def _lost() -> bool:
        return False

    monkeypatch.setattr(device_slot, "turn_still_held", _lost)
    box = _Box(refuse_peer=True)

    result = await make_adapter(box).push_vpn_config("aa:bb", _side())

    assert not result.success
    assert len(box.tunnels) == 1


# ── E50: a row moved by hand between a cleanup's read and its delete ─────────


def _hand_tunnel() -> dict[str, Any]:
    key = _private_key()
    return {
        "enabled": True,
        "descr": "office by hand",
        "listenport": "51900",
        "privatekey": key,
        "mtu": 1420,
        "addresses": [],
        "name": "tun_wg7",
        "publickey": wireguard_public_key(key),
    }


@dataclass
class _TunnelAddedFirst(_Box):
    """Someone adds a tunnel by hand at the top of the list just as the refused push's
    cleanup deletes its own: the delete by list position removes the hand-made one."""

    hand: dict[str, Any] = field(default_factory=_hand_tunnel)

    def _route(self, method: str, path: str, params: dict[str, str], body: Any):
        if (method, path) == ("DELETE", "/vpn/wireguard/tunnel") and self.hand:
            self.tunnels.insert(0, self.hand)
            self.hand = {}
        return super()._route(method, path, params, body)


async def test_a_cleanup_delete_that_removed_another_row_stops_and_names_it(
    writes_on: None,
) -> None:
    """E50: the refused push's cleanup deleted its tunnel by list position after a
    tunnel was added by hand above it; pfSense removed the hand-made tunnel and the push
    said it made nothing. pfSense's answer names the row it removed: the cleanup stops,
    and the failure names that row so it can be put back."""
    box = _TunnelAddedFirst(refuse_peer=True)
    hand = dict(box.hand)
    side = _side()

    result = await make_adapter(box).push_vpn_config("aa:bb", side)

    assert not result.success and result.error_code == "OUTCOME_UNKNOWN"
    assert "office by hand" in str(result.error) and "tun_wg7" in str(result.error)
    assert [t["descr"] for t in box.tunnels] == [NAME] and box.applied == 0
    assert hand["privatekey"] not in str(result.error)
    assert side["private_key"] not in str(result.error)


@dataclass
class _PeerAddedFirst(_Box):
    """Someone adds a peer by hand at the top of the list just as the removal deletes
    the side's peer."""

    hand_peer: dict[str, Any] = field(default_factory=dict)

    def _route(self, method: str, path: str, params: dict[str, str], body: Any):
        if (method, path) == ("DELETE", "/vpn/wireguard/peer") and self.hand_peer:
            self.peers.insert(0, self.hand_peer)
            self.hand_peer = {}
        return super()._route(method, path, params, body)


async def test_a_removal_whose_delete_removed_another_row_stops_and_names_it(
    writes_on: None,
) -> None:
    """E50: removing the tunnel deleted its peer by list position after a peer was added
    by hand above it: the hand-made peer went, and the removal went on as if it was
    the side's own."""
    box = _PeerAddedFirst()
    adapter = make_adapter(box)
    assert (await adapter.push_vpn_config("aa:bb", _side())).success
    box.hand_peer = {
        "enabled": True,
        "tun": "tun_wg0",
        "descr": "phone by hand",
        "publickey": base64.b64encode(bytes([9]) * 32).decode(),
        "allowedips": [],
    }

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)

    assert not result.success and result.error_code == "OUTCOME_UNKNOWN"
    assert "phone by hand" in str(result.error)
    assert [t["descr"] for t in box.tunnels] == [NAME]
    assert [p["descr"] for p in box.peers] == [NAME]


async def test_the_cleanup_reads_its_list_after_the_turn_check(
    writes_on: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E50: the turn check sat between the cleanup's read of a list and its delete by
    position, widening the time a hand edit could shift the row. Asked first now."""
    from app.core import device_slot

    box = _Box(refuse_peer=True)
    checked_at: list[int] = []

    async def _held() -> bool:
        checked_at.append(len(box.calls))
        return True

    monkeypatch.setattr(device_slot, "turn_still_held", _held)
    result = await make_adapter(box).push_vpn_config("aa:bb", _side())

    assert not result.success and box.tunnels == []
    calls = [(c.method, c.path) for c in box.calls]
    delete = calls.index(("DELETE", "/vpn/wireguard/tunnel"))
    assert calls[delete - 1] == ("GET", "/vpn/wireguard/tunnels")
    assert checked_at and not [at for at in checked_at if delete - 1 < at <= delete]
