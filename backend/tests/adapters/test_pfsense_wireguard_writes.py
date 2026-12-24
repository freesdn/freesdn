# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The gateway page's WireGuard writes reach pfSense (pfSense-pkg-WireGuard).

pfSense had no WireGuard writes: the page's add, edit and delete answered "not
supported", and its rows had no id to edit or delete by. A tunnel is now created
with a key pair FreeSDN makes at apply time and named by its device (``tun_wg0``,
which pfSense picks and never renumbers); a peer by its tunnel and public key
(``refs`` "wireguard_peers"), since pfREST's ids are list positions. Checked on the
lab pfSense 2.8.1 (2026-12-06): pfREST deletes a tunnel and leaves its peers on the
device name, which the next tunnel then gets, so a tunnel with peers is not
deleted; it refuses an empty peer endpoint or port and ignores a null one, so
clearing them is refused before the call.
"""

from __future__ import annotations

import base64
from typing import Any

import pytest

import app.adapters.pfsense.client as client_mod
from app.adapters.pfsense import refs
from app.adapters.wireguard_link import wireguard_public_key
from app.modules.firewall.gateway_bodies import vendor_body
from app.modules.firewall.schemas import WireGuardPeerRequest, WireGuardServerRequest
from tests.adapters.test_pfsense_tunnel_push import _Box
from tests.adapters.test_pfsense_v2_contract import make_adapter

PEER_KEY = base64.b64encode(bytes([3]) * 32).decode()
OTHER_KEY = base64.b64encode(bytes([4]) * 32).decode()
PSK = base64.b64encode(bytes([5]) * 32).decode()

SERVER = WireGuardServerRequest(
    name="Office", listen_port=51822, tunnel_address="10.9.0.1/24"
).model_dump()


def _peer(**changes: Any) -> dict[str, Any]:
    return WireGuardPeerRequest(
        **{
            "name": "laptop",
            "public_key": PEER_KEY,
            "tunnel_address": "10.9.0.2/32",
            "endpoint_address": "vpn.example.com",
            "endpoint_port": 51820,
            "keepalive": 25,
            "preshared_key": PSK,
            "server": "tun_wg0",
            **changes,
        }
    ).model_dump()


@pytest.fixture
def writes_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_mod, "_is_adapter_read_only", lambda: False)


@pytest.fixture
def read_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_mod, "_is_adapter_read_only", lambda: True)


class _Patchable(_Box):
    """The fake pfREST, with PATCH as pfREST answers it (the object after the change)."""

    def _route(self, method: str, path: str, params: dict[str, str], body: Any):
        for single, items in (("tunnel", self.tunnels), ("peer", self.peers)):
            if (method, path) == ("PATCH", f"/vpn/wireguard/{single}"):
                item = items[int(body.pop("id"))]
                item.update(body)
                return 200, {k: v for k, v in item.items() if k != "privatekey"}
        return super()._route(method, path, params, body)


# ─── Bodies ──────────────────────────────────────────────────────────────────


def test_a_tunnel_body_in_pfrests_names() -> None:
    assert vendor_body("pfsense", "wireguard_server", SERVER) == {
        "enabled": True,
        "descr": "Office",
        "listenport": "51822",
        "addresses": [{"address": "10.9.0.1", "mask": 24}],
    }


def test_a_peer_body_in_pfrests_names() -> None:
    assert vendor_body("pfsense", "wireguard_peer", _peer()) == {
        "enabled": True,
        "descr": "laptop",
        "tun": "tun_wg0",
        "publickey": PEER_KEY,
        "presharedkey": PSK,
        "allowedips": [{"address": "10.9.0.2", "mask": 32}],
        "endpoint": "vpn.example.com",
        "port": "51820",
        "persistentkeepalive": 25,
    }


def test_an_edit_sends_only_what_changed_and_clears_lists_as_empty() -> None:
    body = vendor_body(
        "pfsense",
        "wireguard_peer",
        {"keepalive": None, "tunnel_address": "", "enabled": False},
        partial=True,
    )
    assert body == {"enabled": False, "allowedips": [], "persistentkeepalive": None}
    assert vendor_body("pfsense", "wireguard_server", {"tunnel_address": ""}, partial=True) == {
        "addresses": []
    }


def test_several_addresses_and_a_bare_host() -> None:
    body = vendor_body(
        "pfsense", "wireguard_peer", {"tunnel_address": "10.9.0.3, 10.9.1.0/24, fd00::2"}
    )
    assert body["allowedips"] == [
        {"address": "10.9.0.3", "mask": 32},
        {"address": "10.9.1.0", "mask": 24},
        {"address": "fd00::2", "mask": 128},
    ]


# ─── Tunnels ─────────────────────────────────────────────────────────────────


async def test_a_tunnel_gets_its_key_pair_and_is_named_by_its_device(writes_on: None) -> None:
    box = _Patchable()
    adapter = make_adapter(box)
    result = await adapter.create_wireguard_server(
        vendor_body("pfsense", "wireguard_server", SERVER)
    )
    assert result.success, result.error
    [tunnel] = box.tunnels
    assert tunnel["descr"] == "Office" and tunnel["listenport"] == "51822"
    assert result.data == {
        "id": "tun_wg0",
        "name": "tun_wg0",
        "public_key": wireguard_public_key(tunnel["privatekey"]),
    }
    assert tunnel["privatekey"] not in repr(result) and box.applied == 1
    [row] = (await adapter.get_wireguard_servers()).data["servers"]
    assert (row["id"], row["name"], row["public_key"]) == (
        "tun_wg0",
        "Office",
        result.data["public_key"],
    )


async def test_switched_off_it_saves_and_says_so(writes_on: None) -> None:
    box = _Patchable(wg_on=False)
    result = await make_adapter(box).create_wireguard_server({"descr": "x", "listenport": "51823"})
    assert result.success and "switched off on this pfSense" in result.message
    assert len(box.tunnels) == 1


@pytest.mark.parametrize("code", [404, 424])
async def test_without_the_package_nothing_is_written(writes_on: None, code: int) -> None:
    box = _Patchable(errors={("GET", "/vpn/wireguard/settings"): (code, "missing package")})
    result = await make_adapter(box).create_wireguard_server({"descr": "x"})
    assert not result.success and result.error_code == "NOT_SUPPORTED"
    assert "pfSense-pkg-WireGuard" in result.error and box.tunnels == []


async def test_an_edit_reaches_its_tunnel_after_an_earlier_one_is_gone(writes_on: None) -> None:
    box = _Patchable()
    adapter = make_adapter(box)
    for name in ("first", "second"):
        await adapter.create_wireguard_server({"descr": name, "listenport": "51820"})
    assert (await adapter.delete_wireguard_server("tun_wg0")).success
    result = await adapter.update_wireguard_server(
        "tun_wg1", vendor_body("pfsense", "wireguard_server", {"listen_port": 51830}, partial=True)
    )
    assert result.success, result.error
    assert [(t["name"], t["listenport"]) for t in box.tunnels] == [("tun_wg1", "51830")]


async def test_a_tunnel_with_peers_is_not_deleted(writes_on: None) -> None:
    box = _Patchable()
    adapter = make_adapter(box)
    await adapter.create_wireguard_server({"descr": "x"})
    await adapter.create_wireguard_peer(vendor_body("pfsense", "wireguard_peer", _peer()))
    result = await adapter.delete_wireguard_server("tun_wg0")
    assert not result.success and result.error_code == "CONFLICT"
    assert "laptop" in result.error and "delete its peers first" in result.error
    assert len(box.tunnels) == 1 and len(box.peers) == 1


@pytest.mark.parametrize("vendor_id", ["0", "1", "wg0", "tun_wg0; x"])
async def test_a_tunnel_is_not_addressed_by_position(writes_on: None, vendor_id: str) -> None:
    box = _Patchable()
    adapter = make_adapter(box)
    await adapter.create_wireguard_server({"descr": "x"})
    for result in (
        await adapter.delete_wireguard_server(vendor_id),
        await adapter.update_wireguard_server(vendor_id, {"descr": "y"}),
    ):
        assert not result.success and result.error_code == "INVALID_IDENTIFIER"
    assert box.tunnels[0]["descr"] == "x"


async def test_an_unknown_tunnel_is_not_found(writes_on: None) -> None:
    result = await make_adapter(_Patchable()).update_wireguard_server("tun_wg7", {"descr": "y"})
    assert not result.success and result.error_code == "NOT_FOUND"


async def test_read_only_mode_refuses_every_write(read_only: None) -> None:
    box = _Patchable()
    adapter = make_adapter(box)
    for result in (
        await adapter.create_wireguard_server({"descr": "x"}),
        await adapter.create_wireguard_peer(vendor_body("pfsense", "wireguard_peer", _peer())),
    ):
        assert not result.success and result.error_code == "READ_ONLY"
    assert box.tunnels == box.peers == []


# ─── Peers ───────────────────────────────────────────────────────────────────


def _ref(tun: str, key: str) -> str:
    ref = refs.row_ref("wireguard_peers", {"tun": tun, "publickey": key})
    assert ref is not None
    return ref


async def test_a_peer_is_added_and_listed_with_its_reference(writes_on: None) -> None:
    box = _Patchable()
    adapter = make_adapter(box)
    await adapter.create_wireguard_server({"descr": "x"})
    result = await adapter.create_wireguard_peer(vendor_body("pfsense", "wireguard_peer", _peer()))
    assert result.success, result.error
    assert result.data == {"id": _ref("tun_wg0", PEER_KEY)}
    assert PSK not in repr(result)
    [row] = (await adapter.get_wireguard_peers()).data["peers"]
    assert row["id"] == result.data["id"] and "presharedkey" not in row


async def test_a_peer_edit_reaches_its_peer_after_an_earlier_one_is_gone(
    writes_on: None,
) -> None:
    box = _Patchable()
    adapter = make_adapter(box)
    await adapter.create_wireguard_server({"descr": "x"})
    for key in (OTHER_KEY, PEER_KEY):
        await adapter.create_wireguard_peer(
            vendor_body("pfsense", "wireguard_peer", _peer(public_key=key, preshared_key=None))
        )
    assert (await adapter.delete_wireguard_peer(_ref("tun_wg0", OTHER_KEY))).success
    result = await adapter.update_wireguard_peer(
        _ref("tun_wg0", PEER_KEY),
        vendor_body("pfsense", "wireguard_peer", {"keepalive": None}, partial=True),
    )
    assert result.success, result.error
    [peer] = box.peers
    assert (peer["publickey"], peer["persistentkeepalive"]) == (PEER_KEY, None)


async def test_an_edit_keeps_the_descriptions_of_the_addresses_that_stay(writes_on: None) -> None:
    """E1074: adding one network to a peer, or one address to a tunnel, wrote every row
    without its description, and pfREST emptied them all."""
    box = _Patchable()
    adapter = make_adapter(box)
    await adapter.create_wireguard_server({"descr": "x"})
    await adapter.create_wireguard_peer(vendor_body("pfsense", "wireguard_peer", _peer()))
    box.peers[0]["allowedips"] = [
        {"id": 0, "address": "10.9.0.2", "mask": 32, "descr": "laptop"},
        {"id": 1, "address": "10.8.0.0", "mask": 24, "descr": "goes"},
    ]
    box.tunnels[0]["addresses"] = [{"id": 0, "address": "fd00::1", "mask": 64, "descr": "six"}]

    peer = {"tunnel_address": "10.9.0.2/32, 10.9.0.0/24"}
    done = await adapter.update_wireguard_peer(
        _ref("tun_wg0", PEER_KEY), vendor_body("pfsense", "wireguard_peer", peer, partial=True)
    )
    assert done.success, done.error
    assert box.peers[0]["allowedips"] == [
        {"address": "10.9.0.2", "mask": 32, "descr": "laptop"},
        {"address": "10.9.0.0", "mask": 24},
    ]
    tunnel = {"tunnel_address": "10.9.0.1/24, FD00::1/64"}
    done = await adapter.update_wireguard_server(
        "tun_wg0", vendor_body("pfsense", "wireguard_server", tunnel, partial=True)
    )
    assert done.success, done.error
    assert box.tunnels[0]["addresses"] == [
        {"address": "10.9.0.1", "mask": 24},
        {"address": "FD00::1", "mask": 64, "descr": "six"},
    ]


async def test_a_stale_peer_reference_changes_nothing(writes_on: None) -> None:
    box = _Patchable()
    adapter = make_adapter(box)
    await adapter.create_wireguard_server({"descr": "x"})
    await adapter.create_wireguard_peer(vendor_body("pfsense", "wireguard_peer", _peer()))
    result = await adapter.delete_wireguard_peer(_ref("tun_wg0", OTHER_KEY))
    assert not result.success and result.error_code == "NOT_FOUND"
    assert len(box.peers) == 1


@pytest.mark.parametrize("vendor_id", ["0", "laptop", refs.encode({"name": "x"})])
async def test_a_peer_is_addressed_only_by_its_reference(writes_on: None, vendor_id: str) -> None:
    box = _Patchable()
    adapter = make_adapter(box)
    await adapter.create_wireguard_server({"descr": "x"})
    await adapter.create_wireguard_peer(vendor_body("pfsense", "wireguard_peer", _peer()))
    result = await adapter.delete_wireguard_peer(vendor_id)
    assert not result.success and result.error_code == "INVALID_IDENTIFIER"
    assert len(box.peers) == 1


@pytest.mark.parametrize("cleared", ["endpoint_address", "endpoint_port"])
async def test_clearing_the_endpoint_is_refused_before_the_call(
    writes_on: None, cleared: str
) -> None:
    box = _Patchable()
    adapter = make_adapter(box)
    await adapter.create_wireguard_server({"descr": "x"})
    await adapter.create_wireguard_peer(vendor_body("pfsense", "wireguard_peer", _peer()))
    calls = len(box.calls)
    body = vendor_body("pfsense", "wireguard_peer", {cleared: None}, partial=True)
    result = await adapter.update_wireguard_peer(_ref("tun_wg0", PEER_KEY), body)
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert "cannot clear" in result.error and len(box.calls) == calls


async def test_a_peer_needs_its_tunnel_and_key(writes_on: None) -> None:
    box = _Patchable()
    result = await make_adapter(box).create_wireguard_peer(
        vendor_body("pfsense", "wireguard_peer", _peer(server=None))
    )
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert box.calls == []


# ── recorded on the lab pfSense ─────────────────────────────────────────────

LAB_PORT = 51897
LAB_PEER_KEY = base64.b64encode(bytes([6]) * 32).decode()


async def test_the_page_writes_on_the_lab_pfsense_replay() -> None:
    """The gateway page's WireGuard writes on the lab pfSense 2.8.1 (pfREST 2.11.1,
    ``pfSense-pkg-WireGuard``, WireGuard switched off as the lab keeps it): a tunnel
    created, read back through the page's view, edited; a peer added to it and
    edited; the tunnel's delete refused while the peer is there; the peer and then
    the tunnel deleted, nothing left. TEST-NET-2 endpoint, a listen port no WAN rule
    lets in; the tunnel's key pair is new on every run and stored redacted."""
    from app.adapters.apply_context import apply_window
    from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
    from tests.fixtures_harness import recording_enabled, use_cassette

    require_lab_write_target()
    with use_cassette("pfsense/write_wireguard_page", verify_ssl=False):
        async with await cassette_adapter(
            "pfsense",
            host="pfsense.invalid",
            username="replay",
            password="replay",
            port=443,
            use_ssl=True,
            verify_ssl=False,
        ) as adapter:

            async def mine() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
                servers = (await adapter.get_wireguard_servers()).data["servers"]
                peers = (await adapter.get_wireguard_peers()).data["peers"]
                return (
                    [s for s in servers if s["description"].startswith("fsdn-page")],
                    [p for p in peers if p["name"].startswith("fsdn-page")],
                )

            with apply_window():
                left_servers, left_peers = await mine()  # an interrupted run's
                for row in left_peers:
                    await adapter.delete_wireguard_peer(row["id"])
                for row in left_servers:
                    await adapter.delete_wireguard_server(row["id"])
                made = await adapter.create_wireguard_server(
                    vendor_body(
                        "pfsense",
                        "wireguard_server",
                        {
                            "name": "fsdn-page-a",
                            "listen_port": LAB_PORT,
                            "tunnel_address": "10.252.9.1/24",
                        },
                    )
                )
                assert made.success, made.error
                device = made.data["id"]
                try:
                    [made_row], _ = await mine()
                    edited = await adapter.update_wireguard_server(
                        device,
                        vendor_body(
                            "pfsense",
                            "wireguard_server",
                            {"name": "fsdn-page-b", "listen_port": LAB_PORT + 1},
                            partial=True,
                        ),
                    )
                    peer = await adapter.create_wireguard_peer(
                        vendor_body(
                            "pfsense",
                            "wireguard_peer",
                            {
                                "name": "fsdn-page-p",
                                "public_key": LAB_PEER_KEY,
                                "tunnel_address": "10.252.9.2/32",
                                "endpoint_address": "198.51.100.9",
                                "endpoint_port": 51820,
                                "keepalive": 25,
                                "server": device,
                            },
                        )
                    )
                    [edited_row], [peer_row] = await mine()
                    peer_edit = await adapter.update_wireguard_peer(
                        peer.data["id"],
                        vendor_body(
                            "pfsense",
                            "wireguard_peer",
                            {"keepalive": None, "tunnel_address": "10.252.9.3/32, 10.252.10.0/24"},
                            partial=True,
                        ),
                    )
                    _, [peer_after] = await mine()
                    refused = await adapter.delete_wireguard_server(device)
                    peer_gone = await adapter.delete_wireguard_peer(peer.data["id"])
                finally:
                    tunnel_gone = await adapter.delete_wireguard_server(device)
                left = await mine()

    assert (made_row["id"], made_row["listen_port"], made_row["tunnel_address"]) == (
        device,
        LAB_PORT,
        "10.252.9.1/24",
    )
    # The key pair is new on every run: the box shows the one this run made only live.
    assert made_row["public_key"] and (
        made_row["public_key"] == made.data["public_key"] or not recording_enabled()
    )
    assert edited.success, edited.error
    assert (edited_row["name"], edited_row["listen_port"]) == ("fsdn-page-b", LAB_PORT + 1)
    assert peer.success, peer.error
    assert peer_row["id"] == peer.data["id"]
    assert (peer_row["tunnel"], peer_row["endpoint_address"], peer_row["keepalive"]) == (
        device,
        "198.51.100.9",
        25,
    )
    assert peer_edit.success, peer_edit.error
    assert (peer_after["tunnel_address"], peer_after["keepalive"]) == (
        "10.252.9.3/32, 10.252.10.0/24",
        None,
    )
    assert not refused.success and refused.error_code == "CONFLICT"
    assert peer_gone.success and tunnel_gone.success
    assert left == ([], [])
