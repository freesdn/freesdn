# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""MikroTik WireGuard: the gateway page's view (it answered 501) and one side of a
FreeSDN site-to-site tunnel pushed and removed (it answered "does not support").
RouterOS 7 field names and value forms as the lab CHR 7.25.2 answers them."""

from __future__ import annotations

import base64
import copy
from dataclasses import dataclass, field
from typing import Any

import pytest

from app.adapters.base import OUTCOME_UNKNOWN
from app.adapters.exceptions import AdapterReadOnlyError
from app.adapters.mikrotik import wireguard
from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.mikrotik.client import MikroTikAPIError
from app.adapters.wireguard_link import side_name, wireguard_public_key

TUNNEL = "5d2c0c55-e7e0-4c5a-9b1d-2a7e0c55e7e3"
NAME = side_name(TUNNEL)
PEER_KEY = base64.b64encode(bytes([3]) * 32).decode()
HAND_KEY = base64.b64encode(bytes([7]) * 32).decode()
NOW = 1_800_000_000.0


def _private_key() -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    raw = X25519PrivateKey.generate().private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    return base64.b64encode(raw).decode()


# ── the view ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("text", "seconds"),
    [
        ("25s", 25),
        ("1m5s", 65),
        ("2h", 7200),
        ("1w2d3h4m5s", 604800 + 2 * 86400 + 3 * 3600 + 4 * 60 + 5),
        ("1d02:03:04", 86400 + 2 * 3600 + 3 * 60 + 4),
        ("00:00:38", 38),
        ("500ms", 0.5),
        ("1s500ms", 1.5),
        ("40", 40),
        ("", None),
        (None, None),
        ("soon", None),
    ],
)
def test_routeros_durations(text: Any, seconds: float | None) -> None:
    assert wireguard.duration_seconds(text) == seconds


INTERFACE = {
    ".id": "*9",
    "name": "wg-office",
    "comment": "office link",
    "disabled": "false",
    "listen-port": "13231",
    "mtu": "1420",
    "private-key": "never-shown",
    "public-key": "office-public=",
    "running": "true",
}
PEER = {
    ".id": "*A",
    "interface": "wg-office",
    "name": "peer1",
    "disabled": "false",
    "public-key": PEER_KEY,
    "preshared-key": "never-shown-either",
    "private-key": "nor-this",
    "allowed-address": "10.20.0.0/24,fd00:20::/64",
    "endpoint-address": "198.51.100.7",
    "endpoint-port": "51820",
    "current-endpoint-address": "198.51.100.7",
    "current-endpoint-port": "51820",
    "persistent-keepalive": "25s",
    "last-handshake": "1m5s",
    "rx": "1024",
    "tx": "2048",
}


def test_interfaces_with_their_peers_and_addresses() -> None:
    addresses = [
        {"address": "10.99.0.1/30", "interface": "wg-office"},
        {"address": "10.251.4.1/24", "interface": "ether2"},
    ]
    table = wireguard.servers([INTERFACE], [PEER], addresses)
    assert table == {
        "servers": [
            {
                "name": "wg-office",
                "device": "wg-office",
                "description": "office link",
                "enabled": True,
                "public_key": "office-public=",
                "listen_port": 13231,
                "tunnel_address": "10.99.0.1/30",
                "mtu": 1420,
                "peers": [PEER_KEY],
                "status": "up",
            }
        ],
        "count": 1,
    }


def test_peers_in_the_pages_columns_without_any_key_but_the_public_one() -> None:
    [row] = wireguard.peers([PEER], NOW)["peers"]
    assert row == {
        "name": "peer1",
        "enabled": True,
        "tunnel": "wg-office",
        "public_key": PEER_KEY,
        "endpoint_address": "198.51.100.7",
        "endpoint_port": 51820,
        "tunnel_address": "10.20.0.0/24, fd00:20::/64",
        "keepalive": 25,
        "last_handshake": "2027-01-15T07:58:55+00:00",  # NOW - 65 s
        "transfer_rx": 1024,
        "transfer_tx": 2048,
        "connected": True,
    }
    assert "never-shown" not in repr(row) and "nor-this" not in repr(row)


def test_a_peer_that_never_shook_hands() -> None:
    quiet = {k: v for k, v in PEER.items() if k not in ("last-handshake", "endpoint-address")}
    quiet["endpoint-port"] = "0"
    [row] = wireguard.peers([quiet], NOW)["peers"]
    assert (row["last_handshake"], row["connected"]) == (None, False)
    assert (row["endpoint_address"], row["endpoint_port"]) == ("198.51.100.7", 51820)  # current
    [shake] = wireguard.handshakes([quiet], NOW)["handshakes"]
    assert (shake["latest_handshake"], shake["status"]) == (0, "offline")


@pytest.mark.parametrize(("age", "status"), [("2m59s", "online"), ("3m", "offline")])
def test_handshake_rows_are_online_for_one_session(age: str, status: str) -> None:
    [shake] = wireguard.handshakes([{**PEER, "last-handshake": age}], NOW)["handshakes"]
    assert shake["status"] == status


def test_handshake_rows() -> None:
    assert wireguard.handshakes([PEER, "x"], NOW) == {
        "handshakes": [
            {
                "peer": "peer1",
                "public_key": PEER_KEY,
                "interface": "wg-office",
                "endpoint": "198.51.100.7:51820",
                "latest_handshake": int(NOW) - 65,
                "transfer_rx": 1024,
                "transfer_tx": 2048,
                "status": "online",
            }
        ],
        "count": 1,
    }


# ── the push (an in-memory RouterOS) ────────────────────────────────────────


@dataclass
class _RouterOS:
    """``/interface/wireguard`` and its peers, with RouterOS's stable ``*N`` ids."""

    interfaces: list[dict[str, Any]] = field(default_factory=list)
    peers: list[dict[str, Any]] = field(default_factory=list)
    refuse_peer: bool = False
    read_only: bool = False
    next_id: int = 0x20
    writes: list[str] = field(default_factory=list)
    #: What each update sent, by the menu.
    sent: list[tuple[str, dict[str, Any]]] = field(default_factory=list)

    def _id(self) -> str:
        self.next_id += 1
        return f"*{self.next_id:X}"

    def _write(self, what: str) -> None:
        if self.read_only:
            raise AdapterReadOnlyError("ADAPTER_READ_ONLY is set — MikroTik write refused.")
        self.writes.append(what)

    async def get(self, path: str) -> list[dict[str, Any]]:
        """A login that may write reads the private keys too (RouterOS 7.25.3, lab CHR)."""
        rows = {"/interface/wireguard": self.interfaces, "/interface/wireguard/peers": self.peers}
        return [dict(row) for row in rows[path]]

    async def get_ip_addresses(self) -> list[dict[str, Any]]:
        return []

    async def add_wireguard_interface(self, data: dict[str, Any], *, force: bool = False) -> Any:
        self._write("add interface")
        made = {
            **data,
            ".id": self._id(),
            "public-key": wireguard_public_key(data["private-key"]),
            "running": "true",
        }
        self.interfaces.append(made)
        return made

    async def add_wireguard_peer(self, data: dict[str, Any], *, force: bool = False) -> Any:
        self._write("add peer")
        if self.refuse_peer:
            raise MikroTikAPIError("input does not match any value of interface", 400)
        self.peers.append({**data, ".id": self._id()})
        return self.peers[-1]

    async def update_wireguard_interface(
        self, iid: str, data: dict[str, Any], *, force: bool = False
    ) -> Any:
        self._write(f"update interface {iid}")
        [row] = [i for i in self.interfaces if i[".id"] == iid]
        self.sent.append(("interface", dict(data)))
        row.update(data)
        if "private-key" in data:
            row["public-key"] = wireguard_public_key(data["private-key"])

    async def update_wireguard_peer(
        self, pid: str, data: dict[str, Any], *, force: bool = False
    ) -> Any:
        self._write(f"update peer {pid}")
        if self.refuse_peer:
            raise MikroTikAPIError("invalid public key", 400)
        if data.get("endpoint-port") == "":
            raise MikroTikAPIError("an integer required", 400)
        [row] = [p for p in self.peers if p[".id"] == pid]
        self.sent.append(("peer", dict(data)))
        row.update(data)

    async def delete_wireguard_peer(self, pid: str, *, force: bool = False) -> Any:
        self._write(f"delete peer {pid}")
        self.peers[:] = [p for p in self.peers if p[".id"] != pid]

    async def delete_wireguard_interface(self, iid: str, *, force: bool = False) -> Any:
        self._write(f"delete interface {iid}")
        self.interfaces[:] = [i for i in self.interfaces if i[".id"] != iid]


def _adapter(box: _RouterOS) -> MikroTikAdapter:
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    adapter._api = box  # type: ignore[assignment]
    return adapter


def _side(**changes: Any) -> dict[str, Any]:
    return {
        "vpn_type": "wireguard",
        "tunnel_id": TUNNEL,
        "private_key": _private_key(),
        "listen_port": 51822,
        "peer_public_key": PEER_KEY,
        "peer_endpoint": "198.51.100.11:51820",
        "allowed_ips": ["10.251.1.0/24", "fd00:1::/64"],
        "persistent_keepalive": 25,
        **changes,
    }


async def test_a_tunnel_side_becomes_an_interface_and_its_peer() -> None:
    box = _RouterOS()
    side = _side()
    result = await _adapter(box).push_vpn_config("aa:bb", side)
    assert result.success, result.error
    [iface] = box.interfaces
    assert {k: iface[k] for k in ("name", "listen-port", "private-key", "mtu")} == {
        "name": NAME,
        "listen-port": "51822",
        "private-key": side["private_key"],
        "mtu": "1420",
    }
    [peer] = box.peers
    assert {k: v for k, v in peer.items() if k != ".id"} == {
        "interface": NAME,
        "public-key": PEER_KEY,
        "allowed-address": "10.251.1.0/24,fd00:1::/64",
        "comment": NAME,
        "endpoint-address": "198.51.100.11",
        "endpoint-port": "51820",
        "persistent-keepalive": "25s",
    }
    assert result.data == {
        "interface": NAME,
        "name": NAME,
        "public_key": wireguard_public_key(side["private_key"]),
        "replaced": [],
    }
    assert side["private_key"] not in repr(result.data) + str(result.message)


async def test_a_side_behind_nat_names_no_endpoint_and_no_keepalive() -> None:
    box = _RouterOS()
    side = _side(peer_endpoint=None, persistent_keepalive=None, mtu=1380)
    assert (await _adapter(box).push_vpn_config("aa:bb", side)).success
    assert box.interfaces[0]["mtu"] == "1380"
    assert not {"endpoint-address", "endpoint-port", "persistent-keepalive"} & set(box.peers[0])


async def test_a_push_changes_the_side_pushed_before() -> None:
    """E762: the side pushed before was deleted and made new under the same name."""
    box = _RouterOS()
    box.interfaces.append({".id": "*1", "name": "wg-office", "listen-port": "13231"})
    box.peers.append({".id": "*2", "interface": "wg-office", "public-key": PEER_KEY})
    adapter = _adapter(box)
    assert (await adapter.push_vpn_config("aa:bb", _side())).success
    old_peer, old_iface = box.peers[1][".id"], box.interfaces[1][".id"]
    side = _side(peer_public_key=HAND_KEY)  # new keys for both sides
    result = await adapter.push_vpn_config("aa:bb", side)
    assert result.success, result.error
    assert result.data["replaced"] == []
    assert "changed in place" in result.message
    assert [(i[".id"], i["name"]) for i in box.interfaces] == [
        ("*1", "wg-office"),
        (old_iface, NAME),
    ]
    assert box.interfaces[1]["private-key"] == side["private_key"]
    assert [(p[".id"], p["interface"]) for p in box.peers] == [
        ("*2", "wg-office"),
        (old_peer, NAME),
    ]
    assert box.peers[1]["public-key"] == HAND_KEY
    assert box.writes[2:] == [f"update peer {old_peer}", f"update interface {old_iface}"]


async def test_a_refused_peer_removes_its_interface_again() -> None:
    box = _RouterOS(refuse_peer=True)
    side = _side()
    result = await _adapter(box).push_vpn_config("aa:bb", side)
    assert not result.success and result.error_code == "WIREGUARD_PUSH_FAILED"
    assert result.error == "RouterOS did not take the tunnel (MikroTikAPIError)"
    assert box.interfaces == box.peers == []
    assert side["private_key"] not in result.error


async def test_a_refused_peer_never_removes_a_side_another_push_made_meanwhile() -> None:
    """12-17 evening logic review (High): the cleanup after a refused peer removed the
    side by name, so a side another push of this tunnel made under that name between
    this push's interface and its peer went too, and the apply said it made nothing."""
    box = _RouterOS(refuse_peer=True)
    add_peer = box.add_wireguard_peer

    async def _replaced_first(data: dict[str, Any], *, force: bool = False) -> Any:
        # Another push of this tunnel removes this push's interface and makes its own.
        mine = box.interfaces.pop()
        box.interfaces.append({**mine, ".id": box._id()})
        return await add_peer(data, force=force)

    box.add_wireguard_peer = _replaced_first  # type: ignore[method-assign]
    result = await _adapter(box).push_vpn_config("aa:bb", _side())
    assert not result.success and result.error_code == OUTCOME_UNKNOWN
    assert [i["name"] for i in box.interfaces] == [NAME]
    assert not [w for w in box.writes if w.startswith("delete")]


async def test_a_made_interface_listed_in_other_case_is_removed_again() -> None:
    """12-17 late review (Low): an add answering ``*1a`` and a listing naming ``*1A``
    are one row; the cleanup took the interface for gone and left it."""
    box = _RouterOS(refuse_peer=True)
    add_interface = box.add_wireguard_interface

    async def _lower_case_answer(data: dict[str, Any], *, force: bool = False) -> Any:
        answer = await add_interface(data, force=force)
        box.interfaces[-1][".id"] = "*1A"
        return {**answer, ".id": "*1a"}

    box.add_wireguard_interface = _lower_case_answer  # type: ignore[method-assign]
    result = await _adapter(box).push_vpn_config("aa:bb", _side())
    assert not result.success and result.error_code == "WIREGUARD_PUSH_FAILED"
    assert box.interfaces == box.peers == []


async def test_an_add_answering_another_rows_id_never_removes_that_row() -> None:
    """12-18 review (High): the interface add answered only an id, in other case, of an
    interface the router already had; the refused peer's cleanup found that row by its
    id and removed it with its peers."""
    box = _RouterOS(refuse_peer=True)
    box.interfaces.append({".id": "*1A", "name": "wg-office", "listen-port": "13231"})
    add_interface = box.add_wireguard_interface

    async def _another_rows_id(data: dict[str, Any], *, force: bool = False) -> Any:
        await add_interface(data, force=force)
        return {".id": "*1a"}

    box.add_wireguard_interface = _another_rows_id  # type: ignore[method-assign]
    result = await _adapter(box).push_vpn_config("aa:bb", _side())

    assert not result.success and result.error_code == OUTCOME_UNKNOWN
    assert "wg-office" in [i["name"] for i in box.interfaces]
    assert "delete interface *1A" not in box.writes


async def test_the_cleanup_leaves_an_interface_of_another_name_alone() -> None:
    box = _RouterOS()
    box.interfaces.append({".id": "*1A", "name": "wg-office", "listen-port": "13231"})
    adapter = _adapter(box)

    with pytest.raises(MikroTikAPIError, match="left alone"):
        await adapter._remove_made_side("*1a", False, NAME, PEER_KEY)
    assert not [w for w in box.writes if w.startswith("delete")]


async def test_a_refused_change_leaves_the_side_before_as_it_was() -> None:
    """E762: the refused push had taken the side before off, so the router had none."""
    box = _RouterOS()
    adapter = _adapter(box)
    assert (await adapter.push_vpn_config("aa:bb", _side())).success
    before = copy.deepcopy((box.interfaces, box.peers))
    box.refuse_peer = True
    result = await adapter.push_vpn_config("aa:bb", _side(peer_public_key=HAND_KEY))
    assert not result.success and result.error_code == "WIREGUARD_PUSH_FAILED"
    assert result.error.endswith("; the side pushed before is as it was")
    assert (box.interfaces, box.peers) == before


async def test_a_side_made_new_says_what_was_left_of_the_one_before() -> None:
    """The peers of a side whose interface somebody deleted go before it is made new."""
    box = _RouterOS(peers=[{".id": "*2", "interface": "*7", "comment": NAME}])
    result = await _adapter(box).push_vpn_config("aa:bb", _side())
    assert result.success, result.error
    assert result.data["replaced"] == ["wg_peer:*2"]
    assert "replacing the side pushed before" in result.message
    assert [p["public-key"] for p in box.peers] == [PEER_KEY]


async def test_remove_takes_away_only_what_the_push_made() -> None:
    box = _RouterOS()
    box.interfaces.append({".id": "*1", "name": "wg-office"})
    box.peers.append({".id": "*2", "interface": "wg-office", "comment": "laptop"})
    adapter = _adapter(box)
    assert (await adapter.push_vpn_config("aa:bb", _side())).success
    peer = box.peers[1][".id"]

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)
    assert result.success, result.error
    assert result.data["removed"] == [f"wg_peer:{peer}", f"wg_interface:{NAME}"]
    assert [i["name"] for i in box.interfaces] == ["wg-office"]
    assert [p["comment"] for p in box.peers] == ["laptop"]

    again = await adapter.remove_vpn_config("aa:bb", TUNNEL)
    assert again.success and again.data["removed"] == []


async def test_remove_needs_a_tunnel_id() -> None:
    result = await _adapter(_RouterOS()).remove_vpn_config("aa:bb", "")
    assert not result.success and result.error_code == "INVALID_IDENTIFIER"


async def test_a_template_config_is_not_routeros() -> None:
    box = _RouterOS()
    result = await _adapter(box).push_vpn_config(
        "aa:bb", {"vpn_type": "wireguard", "tunnel_id": TUNNEL, "server": {"name": "x"}}
    )
    assert not result.success and result.error_code == "UNSUPPORTED_VPN_TYPE"
    assert box.writes == []


@pytest.mark.parametrize(
    "changes",
    [
        {"allowed_ips": []},
        # E870: RouterOS stored 99999 as 34463, and the push said done.
        {"peer_endpoint": "198.51.100.11:99999"},
        {"peer_endpoint": "[fd00::1]:0"},
    ],
)
async def test_a_side_that_cannot_work_is_refused_before_any_write(changes: dict[str, Any]) -> None:
    box = _RouterOS()
    result = await _adapter(box).push_vpn_config("aa:bb", _side(**changes))
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert box.writes == []
    assert ("(peer_endpoint) is not one from 1 to 65535" in result.error) is (
        "peer_endpoint" in changes
    )


async def test_read_only_mode_refuses_the_write() -> None:
    box = _RouterOS(read_only=True)
    result = await _adapter(box).push_vpn_config("aa:bb", _side())
    assert not result.success and result.error_code == "READ_ONLY"
    assert box.interfaces == []


async def test_the_client_refuses_writes_as_read_only(monkeypatch: pytest.MonkeyPatch) -> None:
    """The gate raises the read-only error the app answers with 403 (it was a plain
    AdapterError, a 502), as the OPNsense and pfSense clients do."""
    import app.adapters.mikrotik.client as client_mod

    monkeypatch.setattr(client_mod, "_is_adapter_read_only", lambda: True)
    client = client_mod.MikroTikClient(host="192.0.2.1", username="u", password="p")
    with pytest.raises(AdapterReadOnlyError):
        await client.add_wireguard_interface({"name": "x"}, force=True)


def test_mikrotik_can_receive_a_tunnel_now() -> None:
    from app.services.vpn_orchestration import _implements

    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    for method in ("push_vpn_config", "remove_vpn_config", "get_wireguard_servers"):
        assert _implements(adapter, method), method


# ── recorded on the lab CHR ─────────────────────────────────────────────────

LAB_TUNNEL = "5d2c0c55-e7e0-4c5a-9b1d-2a7e0c55e7e4"
LAB_PORT = 51895
#: Of a tunnel that is there for the recording only. The same in the replay: what a push and
#: its undo do hangs on the public keys the router lists.
LAB_KEYS = [base64.b64encode(bytes([n]) * 32).decode() for n in (0x51, 0x52)]


async def test_a_tunnel_side_on_the_lab_chr_replays() -> None:
    """One side pushed to the lab CHR (RouterOS 7.25.3), read back through the
    gateway page's view (the interface with its peer, the peer's handshake row),
    pushed again with new keys for both sides (E762: the same rows, changed in place),
    once more with another port, networks and no endpoint, which is undone, and removed
    by its mark. TEST-NET-2 networks and endpoint, a port nothing answers on; the private
    keys are stored redacted, so an undo that puts one back cannot be replayed."""
    from app.adapters.apply_context import apply_window
    from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
    from tests.fixtures_harness import use_cassette

    require_lab_write_target()
    side = _side(
        tunnel_id=LAB_TUNNEL,
        private_key=LAB_KEYS[0],
        listen_port=LAB_PORT,
        peer_endpoint="198.51.100.7:51820",
        allowed_ips=["198.51.100.0/24"],
    )
    name = side_name(LAB_TUNNEL)
    with use_cassette("mikrotik/write_s2s_tunnel_push", verify_ssl=False):
        async with await cassette_adapter(
            "mikrotik",
            host="mikrotik.invalid",
            username="replay",
            password="replay",
            port=443,
            use_ssl=True,
            verify_ssl=False,
        ) as adapter:
            with apply_window():
                await adapter.remove_vpn_config("lab", LAB_TUNNEL)  # an interrupted run's
                try:
                    pushed = await adapter.push_vpn_config("lab", side)
                    assert pushed.success, pushed.error
                    servers = await adapter.get_wireguard_servers()
                    peers = await adapter.get_wireguard_peers()
                    shakes = await adapter.get_wireguard_handshakes()
                    new = {**side, "private_key": LAB_KEYS[1], "peer_public_key": HAND_KEY}
                    again = await adapter.push_vpn_config("lab", new)
                    assert again.success, again.error
                    changed = await adapter.get_wireguard_peers()
                    moved = await adapter.push_vpn_config(
                        "lab",
                        {
                            **new,
                            "listen_port": LAB_PORT + 1,
                            "allowed_ips": ["203.0.113.0/24"],
                            "peer_endpoint": None,
                            "persistent_keepalive": None,
                        },
                    )
                    assert moved.success, moved.error
                    undone = await adapter.undo_vpn_push("lab", LAB_TUNNEL)
                    assert undone.success, undone.error
                    undone_peers = await adapter.get_wireguard_peers()
                    named = [
                        s
                        for s in (await adapter.get_wireguard_servers()).data["servers"]
                        if s["name"] == name
                    ]
                finally:
                    removed = await adapter.remove_vpn_config("lab", LAB_TUNNEL)
                left = await adapter.get_wireguard_servers()

    [server] = [s for s in servers.data["servers"] if s["name"] == name]
    assert (server["listen_port"], server["peers"], server["description"]) == (
        LAB_PORT,
        [PEER_KEY],
        "FreeSDN site-to-site tunnel",
    )
    assert server["public_key"] and server["enabled"]
    [peer] = [p for p in peers.data["peers"] if p["tunnel"] == name]
    assert (peer["name"], peer["endpoint_address"], peer["endpoint_port"]) == (
        name,
        "198.51.100.7",
        51820,
    )
    assert (peer["tunnel_address"], peer["keepalive"], peer["connected"]) == (
        "198.51.100.0/24",
        25,
        False,  # TEST-NET never answers
    )
    [live] = [h for h in shakes.data["handshakes"] if h["interface"] == name]
    assert (live["latest_handshake"], live["status"]) == (0, "offline")
    assert again.data["replaced"] == moved.data["replaced"] == []
    assert "changed in place" in again.message and "changed in place" in moved.message
    [after_undo] = named
    assert (after_undo["listen_port"], after_undo["public_key"]) == (
        LAB_PORT,
        wireguard_public_key(LAB_KEYS[1]),
    )
    first = {key: peer[key] for key in peer if not key.startswith("transfer_")}
    for listed in (changed, undone_peers):
        [now] = [p for p in listed.data["peers"] if p["tunnel"] == name]
        assert {key: now[key] for key in first} == {**first, "public_key": HAND_KEY}
    assert removed.data["removed"][1:] == [f"wg_interface:{name}"]
    assert not [s for s in left.data["servers"] if s["name"] == name]


STAGED_NAME = "fsdn-cas-wg"
STAGED_PEER = "fsdn-cas-wg-peer"
STAGED_PORT = 51893
STAGED_KEY = base64.b64encode(bytes([7]) * 32).decode()


async def test_the_staged_interface_and_peer_writes_on_the_lab_chr_replay() -> None:
    """The MikroTik VPN page's staged WireGuard writes, through the applier the
    staging service runs (``GatewayMikrotikVpnService.build_applier``: the client with
    ``force=True`` inside the apply window), on the lab CHR (RouterOS 7.25.2): an
    interface created (RouterOS makes its key pair), edited, a peer added to it and
    edited, then both deleted by their RouterOS ids, nothing left. The interface's
    private key RouterOS answers with is stored redacted; TEST-NET-2 addresses."""
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    from uuid import uuid4

    from app.adapters.apply_context import apply_window
    from app.services.adapter_mikrotik_vpn import GatewayMikrotikVpnService
    from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
    from tests.fixtures_harness import use_cassette

    require_lab_write_target()
    with use_cassette("mikrotik/write_wireguard_staged", verify_ssl=False):
        async with await cassette_adapter(
            "mikrotik",
            host="mikrotik.invalid",
            username="replay",
            password="replay",
            port=443,
            use_ssl=True,
            verify_ssl=False,
        ) as adapter:
            client = adapter._api
            svc = GatewayMikrotikVpnService.__new__(GatewayMikrotikVpnService)
            svc._resolve_controller_or_gateway = AsyncMock(  # type: ignore[method-assign]
                return_value=SimpleNamespace()
            )
            svc._get_client = AsyncMock(return_value=client)  # type: ignore[method-assign]

            async def apply(
                kind: str, operation: str, payload: Any = None, target: str | None = None
            ) -> Any:
                change = SimpleNamespace(
                    controller_id=uuid4(),
                    organization_id=uuid4(),
                    feature=f"mikrotik.vpn.wireguard.{kind}",
                    operation=operation,
                    payload=payload,
                    target_id=target,
                )
                return await svc.build_applier(change)(change)

            async def mine() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
                return (
                    [
                        r
                        for r in await client.get("/interface/wireguard")
                        if r.get("name") == STAGED_NAME
                    ],
                    [
                        r
                        for r in await client.get("/interface/wireguard/peers")
                        if r.get("comment") == STAGED_PEER
                    ],
                )

            with apply_window():
                old_ifaces, old_peers = await mine()  # an interrupted run's
                for row in old_peers:
                    await apply("peer", "delete", target=row[".id"])
                for row in old_ifaces:
                    await apply("interface", "delete", target=row[".id"])
                await apply(
                    "interface",
                    "create",
                    {
                        "name": STAGED_NAME,
                        "listen-port": str(STAGED_PORT),
                        "comment": "FreeSDN cassette",
                    },
                )
                [made], _ = await mine()
                try:
                    await apply(
                        "interface",
                        "update",
                        {"listen-port": str(STAGED_PORT + 1), "mtu": "1400"},
                        made[".id"],
                    )
                    await apply(
                        "peer",
                        "create",
                        {
                            "interface": STAGED_NAME,
                            "public-key": STAGED_KEY,
                            "allowed-address": "198.51.100.0/24",
                            "endpoint-address": "198.51.100.9",
                            "endpoint-port": "51820",
                            "comment": STAGED_PEER,
                        },
                    )
                    [edited], [peer] = await mine()
                    await apply(
                        "peer",
                        "update",
                        {"persistent-keepalive": "25s", "allowed-address": "198.51.100.0/25"},
                        peer[".id"],
                    )
                    _, [peer_after] = await mine()
                    view = await adapter.get_wireguard_servers()
                finally:
                    for row in (await mine())[1]:
                        await apply("peer", "delete", target=row[".id"])
                    await apply("interface", "delete", target=made[".id"])
                left = await mine()

    assert made["listen-port"] == str(STAGED_PORT) and made["public-key"]
    assert (edited["listen-port"], edited["mtu"]) == (str(STAGED_PORT + 1), "1400")
    assert (peer["interface"], peer["endpoint-address"], peer["endpoint-port"]) == (
        STAGED_NAME,
        "198.51.100.9",
        "51820",
    )
    assert (peer_after["persistent-keepalive"], peer_after["allowed-address"]) == (
        "25s",
        "198.51.100.0/25",
    )
    [row] = [s for s in view.data["servers"] if s["name"] == STAGED_NAME]
    assert (row["listen_port"], row["peers"], row["mtu"]) == (STAGED_PORT + 1, [STAGED_KEY], 1400)
    assert "private-key" not in repr(view.data)
    assert left == ([], [])


async def test_a_cleanup_whose_turn_was_lost_removes_nothing(monkeypatch) -> None:
    """E50 (12-18 security review, High): the router's write turn lapsed while the push
    waited on its peer, and another push may hold it: the cleanup's deletes stop."""
    from app.core import device_slot

    async def _lost() -> bool:
        return False

    monkeypatch.setattr(device_slot, "turn_still_held", _lost)
    box = _RouterOS(refuse_peer=True)

    result = await _adapter(box).push_vpn_config("aa:bb", _side())

    assert not result.success and result.error_code == OUTCOME_UNKNOWN
    assert [i["name"] for i in box.interfaces] == [NAME]
    assert not [w for w in box.writes if w.startswith("delete")]


# ── E50: a peer someone adds by hand on the interface a refused push made ─────

HAND_PEER = {"interface": NAME, "public-key": HAND_KEY, "comment": "by hand"}


async def test_a_peer_added_by_hand_on_the_made_interface_stays_with_it() -> None:
    """E50: a peer added by hand on the interface this push made, before its own peer
    was refused, went with the cleanup (every peer on that interface was removed).
    With a peer there that is not this push's, nothing goes."""
    box = _RouterOS(refuse_peer=True)
    add_peer = box.add_wireguard_peer

    async def _hand_peer_first(data: dict[str, Any], *, force: bool = False) -> Any:
        box.peers.append({**HAND_PEER, ".id": box._id()})
        return await add_peer(data, force=force)

    box.add_wireguard_peer = _hand_peer_first  # type: ignore[method-assign]
    result = await _adapter(box).push_vpn_config("aa:bb", _side())

    assert not result.success and result.error_code == OUTCOME_UNKNOWN
    assert [p["comment"] for p in box.peers] == ["by hand"]
    assert [i["name"] for i in box.interfaces] == [NAME]
    assert not [w for w in box.writes if w.startswith("delete")]


def _peer_made_then_lost(box: _RouterOS) -> None:
    """The peer add makes this push's peer, then its answer is lost."""
    add_peer = box.add_wireguard_peer

    async def _lost(data: dict[str, Any], *, force: bool = False) -> Any:
        await add_peer(data, force=force)
        raise MikroTikAPIError("the connection closed before RouterOS answered")

    box.add_wireguard_peer = _lost  # type: ignore[method-assign]


async def test_a_peer_added_by_hand_while_the_cleanup_runs_keeps_the_interface() -> None:
    """E50: a peer added by hand on the made interface while the cleanup removed this
    push's own peer lost its interface. The peers are read again just before the
    interface goes."""
    box = _RouterOS()
    _peer_made_then_lost(box)
    delete_peer = box.delete_wireguard_peer

    async def _hand_peer_meanwhile(pid: str, *, force: bool = False) -> Any:
        await delete_peer(pid, force=force)
        box.peers.append({**HAND_PEER, ".id": box._id()})

    box.delete_wireguard_peer = _hand_peer_meanwhile  # type: ignore[method-assign]
    result = await _adapter(box).push_vpn_config("aa:bb", _side())

    assert not result.success and result.error_code == OUTCOME_UNKNOWN
    assert [p["comment"] for p in box.peers] == ["by hand"]
    assert [i["name"] for i in box.interfaces] == [NAME]
    assert not [w for w in box.writes if w.startswith("delete interface")]


async def test_the_cleanup_still_removes_its_own_peer_and_interface() -> None:
    box = _RouterOS()
    _peer_made_then_lost(box)

    result = await _adapter(box).push_vpn_config("aa:bb", _side())

    assert not result.success
    assert box.interfaces == box.peers == []
