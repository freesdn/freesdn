# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Gateway WireGuard writes reach OPNsense and OpenWrt in their own names.

The gateway sent the API's body (``listen_port``, ``tunnel_address``,
``endpoint_address`` ...) to both. OPNsense calls these ``port``,
``tunneladdress``, ``serveraddress`` (the names its verified readers use) and
needs the server's key pair; OpenWrt read only UCI names, created the server
with ``uci set`` on a section that did not exist ("Not found", checked on the
lab OpenWrt 25.12) and an empty private key, and put every peer on ``wg0``.
A peer can now name its server. Keys and addresses are synthetic.
"""

from __future__ import annotations

import base64
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.adapters.openwrt.adapter import OpenWRTAdapter
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.modules.firewall.gateway_bodies import vendor_body
from app.modules.firewall.gateway_service import GatewayService
from app.modules.firewall.schemas import WireGuardPeerRequest, WireGuardServerRequest
from tests.adapters.test_openwrt_section_identity import FakeUci

SERVER = WireGuardServerRequest(
    name="wg1", listen_port=51821, tunnel_address="10.9.0.1/24"
).model_dump()
PEER = WireGuardPeerRequest(
    name="laptop",
    public_key="cGVlcnB1YmxpY2tleWZvcnRlc3RzMDAwMDAwMDAwMDA=",
    tunnel_address="10.9.0.2/32",
    endpoint_address="vpn.example.com",
    endpoint_port=51820,
    keepalive=25,
    preshared_key="cHNrZm9ydGVzdHMwMDAwMDAwMDAwMDAwMDAwMDAwMDA=",
    server="wg1",
).model_dump()


def _public_of(private_b64: str) -> str:
    key = X25519PrivateKey.from_private_bytes(base64.b64decode(private_b64))
    return base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


# ─── OPNsense bodies ─────────────────────────────────────────────────────────


def test_opnsense_server_body() -> None:
    assert vendor_body("opnsense", "wireguard_server", SERVER) == {
        "enabled": "1",
        "name": "wg1",
        "port": "51821",
        "tunneladdress": "10.9.0.1/24",
    }


def test_opnsense_peer_body_links_its_server() -> None:
    assert vendor_body("opnsense", "wireguard_peer", PEER) == {
        "enabled": "1",
        "name": "laptop",
        "pubkey": PEER["public_key"],
        "psk": PEER["preshared_key"],
        "tunneladdress": "10.9.0.2/32",
        "serveraddress": "vpn.example.com",
        "serverport": "51820",
        "keepalive": "25",
        "servers": "wg1",
    }


def test_an_opnsense_edit_leaves_unsent_fields_alone() -> None:
    body = vendor_body(
        "opnsense", "wireguard_peer", {**PEER, "preshared_key": None, "server": None}
    )
    assert "psk" not in body and "servers" not in body


# ─── Address lists (a peer's allowed IPs, a server's tunnel addresses) ───────
# The single-address check refused any list (no comma or space in its allowlist),
# so a peer with two allowed IPs answered 422 on add and on edit (UI agent,
# 2026-12-07). Each item is checked; the list comes back joined by commas alone.

LIST = "10.9.0.3/32, 10.9.1.0/24  fd00::2"


def test_a_peer_takes_several_allowed_ips() -> None:
    peer = WireGuardPeerRequest(name="p", tunnel_address=LIST)
    assert peer.tunnel_address == "10.9.0.3/32,10.9.1.0/24,fd00::2"
    edit = WireGuardPeerRequest.model_validate({"name": "p", "tunnel_address": " 10.9.0.3 ,"})
    assert edit.tunnel_address == "10.9.0.3"


def test_a_server_takes_several_tunnel_addresses() -> None:
    server = WireGuardServerRequest(name="wg1", tunnel_address="10.9.0.1/24,fd00::1/64")
    assert server.tunnel_address == "10.9.0.1/24,fd00::1/64"


@pytest.mark.parametrize(
    "value",
    [
        "10.9.0.3/32, 10.9.1.0/24;reboot",
        "10.9.0.3/32, $(id)",
        "10.9.0.3/32, 10.9.1.0/24\x00",
        "10.9.0.3/32 'any'",
    ],
)
def test_each_item_is_still_checked(value: str) -> None:
    with pytest.raises(ValueError):
        WireGuardPeerRequest(name="p", tunnel_address=value)


def test_a_list_has_a_limit() -> None:
    many = ", ".join(f"10.9.{n // 250}.{n % 250}/32" for n in range(65))
    with pytest.raises(ValueError, match="too many addresses"):
        WireGuardPeerRequest(name="p", tunnel_address=many)
    assert WireGuardPeerRequest(name="p", tunnel_address=many.rsplit(",", 1)[0]).tunnel_address


def test_an_endpoint_is_still_one_address() -> None:
    with pytest.raises(ValueError):
        WireGuardPeerRequest(name="p", endpoint_address="198.51.100.9, 198.51.100.10")


def test_the_list_reaches_each_gateway_whole() -> None:
    peer = WireGuardPeerRequest(name="p", public_key="k", tunnel_address=LIST).model_dump()
    assert vendor_body("opnsense", "wireguard_peer", peer)["tunneladdress"] == (
        "10.9.0.3/32,10.9.1.0/24,fd00::2"
    )
    assert vendor_body("pfsense", "wireguard_peer", peer)["allowedips"] == [
        {"address": "10.9.0.3", "mask": 32},
        {"address": "10.9.1.0", "mask": 24},
        {"address": "fd00::2", "mask": 128},
    ]
    from app.adapters.openwrt.adapter import _peer_values

    assert _peer_values(peer)["allowed_ips"] == ["10.9.0.3/32", "10.9.1.0/24", "fd00::2"]


# ─── OPNsense: the server's key pair ─────────────────────────────────────────


def _opnsense() -> tuple[OPNsenseAdapter, AsyncMock]:
    adapter = OPNsenseAdapter(host="192.0.2.1", username="k", password="s")
    api = AsyncMock()
    api.add_wireguard_server.return_value = {"result": "saved", "uuid": "u-1"}
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


async def test_opnsense_server_gets_a_key_pair_and_returns_only_the_public_key() -> None:
    adapter, api = _opnsense()
    result = await adapter.create_wireguard_server(
        vendor_body("opnsense", "wireguard_server", SERVER)
    )
    assert result.success, result.error
    (sent,), _ = api.add_wireguard_server.await_args
    assert len(base64.b64decode(sent["privkey"])) == 32
    assert sent["pubkey"] == _public_of(sent["privkey"])
    assert result.data == {"result": "saved", "uuid": "u-1", "public_key": sent["pubkey"]}
    assert sent["privkey"] not in repr(result)
    api.apply_wireguard_changes.assert_awaited()


async def test_opnsense_server_keeps_a_given_private_key() -> None:
    adapter, api = _opnsense()
    given = {"name": "wg1", "privkey": "given", "pubkey": "givenpub"}
    assert (await adapter.create_wireguard_server(given)).success
    (sent,), _ = api.add_wireguard_server.await_args
    assert (sent["privkey"], sent["pubkey"]) == ("given", "givenpub")


# ─── OpenWrt ─────────────────────────────────────────────────────────────────


def _openwrt(*sections: dict[str, Any]) -> tuple[OpenWRTAdapter, FakeUci]:
    fake = FakeUci({"network": [dict(s) for s in sections]})
    adapter = OpenWRTAdapter(host="192.0.2.55", username="owned", password="synthetic")
    adapter._api = fake  # type: ignore[assignment]
    adapter._capabilities["wireguard"] = True
    # what the router has, already read (the adapter reads its package list once)
    adapter._capabilities_checked = True
    return adapter, fake


LAN = {".type": "interface", ".name": "lan", "proto": "static"}
WG0 = {".type": "interface", ".name": "wg0", "proto": "wireguard"}
WG1 = {".type": "interface", ".name": "wg1", "proto": "wireguard"}


async def test_openwrt_server_is_a_new_interface_with_its_key() -> None:
    adapter, fake = _openwrt(LAN)
    result = await adapter.create_wireguard_server(
        vendor_body("openwrt", "wireguard_server", SERVER)
    )
    assert result.success, result.error
    section = fake.packages["network"][-1]
    assert (section[".type"], section[".name"], section["proto"]) == (
        "interface",
        "wg1",
        "wireguard",
    )
    assert (section["listen_port"], section["addresses"]) == ("51821", ["10.9.0.1/24"])
    assert result.data == {"name": "wg1", "public_key": _public_of(section["private_key"])}
    assert section["private_key"] not in repr(result)


@pytest.mark.parametrize(
    ("name", "code"),
    [("wg-1", "INVALID_CONFIG"), ("a" * 16, "INVALID_CONFIG"), ("lan", "CONFLICT")],
)
async def test_openwrt_server_name_must_be_a_new_ifname(name: str, code: str) -> None:
    adapter, fake = _openwrt(LAN)
    result = await adapter.create_wireguard_server({**SERVER, "name": name})
    assert not result.success and result.error_code == code
    assert len(fake.packages["network"]) == 1


async def test_openwrt_server_edit_reads_the_api_names() -> None:
    adapter, fake = _openwrt(WG1)
    (row,) = (await adapter.get_wireguard_servers()).data["servers"]
    result = await adapter.update_wireguard_server(
        row["id"], vendor_body("openwrt", "wireguard_server", {**SERVER, "listen_port": 51999})
    )
    assert result.success, result.error
    assert (
        fake.packages["network"][0]["listen_port"],
        fake.packages["network"][0]["addresses"],
    ) == (
        "51999",
        ["10.9.0.1/24"],
    )


async def test_openwrt_peer_goes_on_the_named_server_with_every_field() -> None:
    adapter, fake = _openwrt(WG0, WG1)
    result = await adapter.create_wireguard_peer(vendor_body("openwrt", "wireguard_peer", PEER))
    assert result.success, result.error
    peer = fake.packages["network"][-1]
    assert peer == {
        ".type": "wireguard_wg1",
        "public_key": PEER["public_key"],
        "preshared_key": PEER["preshared_key"],
        "allowed_ips": ["10.9.0.2/32"],
        "endpoint_host": "vpn.example.com",
        "endpoint_port": "51820",
        "persistent_keepalive": "25",
        "description": "laptop",
    }


async def test_openwrt_peer_server_by_its_table_id() -> None:
    adapter, fake = _openwrt(WG0, WG1)
    ids = {s["name"]: s["id"] for s in (await adapter.get_wireguard_servers()).data["servers"]}
    assert (await adapter.create_wireguard_peer({**PEER, "server": ids["wg0"]})).success
    assert fake.packages["network"][-1][".type"] == "wireguard_wg0"


async def test_openwrt_peer_without_a_server_takes_the_only_one() -> None:
    adapter, fake = _openwrt(LAN, WG0)
    assert (await adapter.create_wireguard_peer({**PEER, "server": None})).success
    assert fake.packages["network"][-1][".type"] == "wireguard_wg0"


@pytest.mark.parametrize(
    ("sections", "server", "public_key"),
    [
        ((WG0, WG1), None, "k"),  # several: the caller must choose
        ((LAN,), None, "k"),  # none at all (the old code wrote wireguard_wg0 anyway)
        ((WG0,), "wg9", "k"),  # not on this router
        ((WG0,), None, ""),  # no public key
    ],
)
async def test_openwrt_peer_is_refused_without_a_clear_server_or_key(
    sections, server, public_key
) -> None:
    adapter, fake = _openwrt(*sections)
    result = await adapter.create_wireguard_peer(
        {**PEER, "server": server, "public_key": public_key}
    )
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert len(fake.packages["network"]) == len(sections)


async def test_openwrt_peer_edit_reads_the_api_names() -> None:
    peer = {".type": "wireguard_wg0", "public_key": "k1", "allowed_ips": ["10.9.0.2/32"]}
    adapter, fake = _openwrt(WG0, peer)
    (row,) = (await adapter.get_wireguard_peers()).data["peers"]
    result = await adapter.update_wireguard_peer(
        row["id"], {**PEER, "public_key": "k1", "tunnel_address": "10.9.0.3/32", "server": None}
    )
    assert result.success, result.error
    edited = fake.packages["network"][1]
    assert (edited["allowed_ips"], edited["endpoint_host"], edited["persistent_keepalive"]) == (
        ["10.9.0.3/32"],
        "vpn.example.com",
        "25",
    )


# ─── the gateway service translates at apply time ────────────────────────────


class _Adapter:
    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[Any, ...]]] = []

    def __getattr__(self, name: str):
        async def call(*args: Any) -> Any:
            self.calls.append((name, args))
            return SimpleNamespace(success=True, data={}, error=None, message="ok")

        return call


@pytest.mark.parametrize(
    ("method", "args", "adapter_call", "kind", "body"),
    [
        ("create_live_wireguard_server", (), "create_wireguard_server", "wireguard_server", SERVER),
        ("create_live_wireguard_peer", (), "create_wireguard_peer", "wireguard_peer", PEER),
        (
            "update_live_wireguard_server",
            ("u-1",),
            "update_wireguard_server",
            "wireguard_server",
            SERVER,
        ),
        ("update_live_wireguard_peer", ("u-2",), "update_wireguard_peer", "wireguard_peer", PEER),
    ],
)
async def test_the_service_sends_opnsense_names(
    monkeypatch, method, args, adapter_call, kind, body
) -> None:
    service = GatewayService(db=None)  # type: ignore[arg-type]
    adapter = _Adapter()
    gateway = SimpleNamespace(id=uuid4(), vendor="opnsense")

    async def gateway_write(*_a: Any, payload: dict[str, Any], perform, **_kw: Any) -> Any:
        assert payload == body  # staged and audited in the API's shape, no key in it
        return await perform(gateway, adapter)

    monkeypatch.setattr(service, "_gateway_write", gateway_write)
    monkeypatch.setattr(service, "_write_result", lambda result: result)
    await getattr(service, method)(uuid4(), uuid4(), *args, body)
    ((name, call_args),) = adapter.calls
    assert name == adapter_call
    partial = method.startswith("update")  # edits carry only the fields sent
    assert call_args[-1] == vendor_body("opnsense", kind, body, partial=partial)
