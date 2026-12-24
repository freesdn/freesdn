# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The brain lists and imports WireGuard servers from every brain type.

Discovery read the VPN status's WireGuard section, which is OPNsense's shape only,
and the import read OPNsense's ``getServer``, whose answer nests under ``server``
(checked on the lab OPNsense 26.7): every import stored ``wg0``, port 51820 and no
public key, and a pfSense, MikroTik or OpenWrt brain listed nothing or failed on a
missing method. Both now read the gateway page's WireGuard view, which all four
brains answer; the rows below are each adapter's shape."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.openwrt.adapter import OpenWRTAdapter
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.pfsense.adapter import PfSenseAdapter
from app.models.vpn import VPNType
from app.services.brain_vpn import BrainVPNService

PUBLIC = "hJ8kL2mN4pQ6rS8tU0vW2xY4zA6bC8dE0fG2hI4jK6k="

# (brain, its row, the id FreeSDN keeps, the local interface name, its subnets)
VENDOR_ROWS = [
    (
        "opnsense",
        {
            "uuid": "6f1c0e2a-1b2c-4d5e-8f90-a1b2c3d4e5f6",
            "name": "wg-office",
            "public_key": PUBLIC,
            "listen_port": 51820,
            "tunnel_address": "10.200.0.1/24",
            "peers": ["peer-uuid"],
        },
        "6f1c0e2a-1b2c-4d5e-8f90-a1b2c3d4e5f6",
        "wg-office",
        ["10.200.0.0/24"],
    ),
    (
        "pfsense",
        {
            "name": "Office tunnel",  # pfSense's description: free text
            "device": "tun_wg0",
            "public_key": PUBLIC,
            "listen_port": 51821,
            "tunnel_address": "10.201.0.1/24",
        },
        "tun_wg0",
        "tun_wg0",
        ["10.201.0.0/24"],
    ),
    (
        "mikrotik",
        {
            "name": "wg-office",
            "device": "wg-office",
            "public_key": PUBLIC,
            "listen_port": 13231,
            "tunnel_address": "10.202.0.1/24, 10.203.0.1/24",
        },
        "wg-office",
        "wg-office",
        ["10.202.0.0/24", "10.203.0.0/24"],
    ),
    (
        "openwrt",
        {
            "id": "0b7f3c1e-5a6d-4e8f-9a0b-1c2d3e4f5a6b",
            "uci_name": "wg0",
            "name": "wg0",
            "public_key": PUBLIC,
            "listen_port": 51820,
            "addresses": ["10.204.0.1/24"],
        },
        "wg0",
        "wg0",
        ["10.204.0.0/24"],
    ),
]


def _ctrl(kind: str) -> Any:
    return SimpleNamespace(
        id=uuid4(),
        name=f"{kind} brain",
        controller_type=kind,
        site_id=uuid4(),
        host="198.51.100.10",
    )


def _adapter(rows: list[dict[str, Any]], *, ok: bool = True, **extra: Any) -> Any:
    servers = SimpleNamespace(success=ok, data={"servers": rows} if ok else None, error="down")
    return SimpleNamespace(
        get_vpn_status=AsyncMock(return_value=SimpleNamespace(success=True, data={})),
        get_wireguard_servers=AsyncMock(return_value=servers),
        disconnect=AsyncMock(),
        **extra,
    )


async def _discover(monkeypatch: pytest.MonkeyPatch, kind: str, adapter: Any) -> dict[str, Any]:
    service = BrainVPNService(AsyncMock())
    monkeypatch.setattr(service, "get_brain_controller", AsyncMock(return_value=_ctrl(kind)))
    monkeypatch.setattr(
        "app.services.brain_vpn._get_adapter_for_controller", AsyncMock(return_value=adapter)
    )
    return await service.discover_vpn_servers(uuid4(), uuid4())


async def _fetch(kind: str, adapter: Any, vpn_type: str, server_id: str) -> dict[str, Any]:
    service = BrainVPNService(AsyncMock())
    return await service._fetch_vpn_server_config(adapter, vpn_type, server_id, _ctrl(kind))


@pytest.mark.parametrize(("kind", "row", "server_id", "local", "subnets"), VENDOR_ROWS)
async def test_every_brain_lists_its_wireguard_servers(
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    row: dict[str, Any],
    server_id: str,
    local: str,
    subnets: list[str],
) -> None:
    found = await _discover(monkeypatch, kind, _adapter([row]))
    [server] = found["wireguard"]
    assert server["id"] == server_id
    assert server["public_key"] == PUBLIC
    assert server["listen_port"] == row["listen_port"]
    assert server["address"] == ", ".join(subnets)


@pytest.mark.parametrize(("kind", "row", "server_id", "local", "subnets"), VENDOR_ROWS)
async def test_every_brain_imports_the_server_it_listed(
    kind: str, row: dict[str, Any], server_id: str, local: str, subnets: list[str]
) -> None:
    config = await _fetch(kind, _adapter([row]), VPNType.WIREGUARD, server_id)
    assert config == {
        "wireguard_interface": local,
        "wireguard_endpoint": f"198.51.100.10:{row['listen_port']}",
        "wireguard_peer_public_key": PUBLIC,
        "vpn_endpoint": "198.51.100.10",
        "vpn_port": row["listen_port"],
        "remote_subnets": subnets,
    }


async def test_the_import_picks_the_named_server_among_several() -> None:
    other = {**VENDOR_ROWS[2][1], "name": "wg-lab", "device": "wg-lab", "listen_port": 13232}
    config = await _fetch(
        "mikrotik", _adapter([other, VENDOR_ROWS[2][1]]), VPNType.WIREGUARD, "wg-office"
    )
    assert config["vpn_port"] == 13231


async def test_a_long_interface_name_gets_a_usable_local_name() -> None:
    """Linux names an interface in at most 15 characters; FreeSDN's own tunnel sides
    are 20 (``s2s-fsdn`` + 12 hex)."""
    row = {**VENDOR_ROWS[0][1], "name": "s2s-fsdn0123456789ab"}
    config = await _fetch("opnsense", _adapter([row]), VPNType.WIREGUARD, row["uuid"])
    assert config["wireguard_interface"] == "wg0"


@pytest.mark.parametrize(
    "change",
    [{"public_key": "***"}, {"public_key": ""}, {"listen_port": None}, {"listen_port": 0}],
)
async def test_a_server_without_a_public_key_or_port_is_refused(change: dict[str, Any]) -> None:
    row = {**VENDOR_ROWS[1][1], **change}
    with pytest.raises(ValueError, match="public key or listen port"):
        await _fetch("pfsense", _adapter([row]), VPNType.WIREGUARD, "tun_wg0")


async def test_an_unknown_server_is_not_found() -> None:
    with pytest.raises(ValueError, match="not found"):
        await _fetch("mikrotik", _adapter([VENDOR_ROWS[2][1]]), VPNType.WIREGUARD, "wg-gone")


async def test_a_failed_read_fails_the_import() -> None:
    with pytest.raises(ValueError, match="WireGuard servers"):
        await _fetch("openwrt", _adapter([], ok=False), VPNType.WIREGUARD, "wg0")


async def test_discovery_skips_rows_without_a_usable_id(monkeypatch: pytest.MonkeyPatch) -> None:
    row = {"name": "Office tunnel", "public_key": PUBLIC, "listen_port": 51820}
    found = await _discover(monkeypatch, "pfsense", _adapter([row, VENDOR_ROWS[1][1]]))
    assert [s["id"] for s in found["wireguard"]] == ["tun_wg0"]


async def test_discovery_survives_an_unreadable_wireguard_view(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    found = await _discover(monkeypatch, "openwrt", _adapter([], ok=False))
    assert found["wireguard"] == []


OPENVPN_STATUS = {"openvpn": {"instances": [{"uuid": "ovpn-1", "role": "server"}]}}


async def test_openvpn_is_listed_only_where_it_can_be_imported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    status = SimpleNamespace(success=True, data=OPENVPN_STATUS)
    without = _adapter([])
    without.get_vpn_status = AsyncMock(return_value=status)
    assert (await _discover(monkeypatch, "pfsense", without))["openvpn"] == []
    with pytest.raises(ValueError, match="not supported yet"):
        await _fetch("pfsense", without, VPNType.OPENVPN, "ovpn-1")
    able = _adapter([], get_openvpn_instance=AsyncMock())
    able.get_vpn_status = AsyncMock(return_value=status)
    assert [s["id"] for s in (await _discover(monkeypatch, "opnsense", able))["openvpn"]] == [
        "ovpn-1"
    ]


@pytest.mark.parametrize(
    ("kind", "cls", "listed"),
    [
        ("opnsense", OPNsenseAdapter, ["ovpn-1"]),
        ("pfsense", PfSenseAdapter, []),
        ("mikrotik", MikroTikAdapter, []),
        ("openwrt", OpenWRTAdapter, []),
    ],
)
async def test_the_real_adapters_offer_openvpn_only_where_it_can_be_imported(
    monkeypatch: pytest.MonkeyPatch, kind: str, cls: type, listed: list[str]
) -> None:
    """E682: the test above has a double without the method. The real adapters answered for
    it with the base adapter's stub, so every brain's OpenVPN servers were offered, and the
    import of one failed with the stub's words."""
    adapter = cls(host="198.51.100.10", username="u", password="p")
    status = SimpleNamespace(success=True, data=OPENVPN_STATUS)
    monkeypatch.setattr(adapter, "get_vpn_status", AsyncMock(return_value=status))
    none = SimpleNamespace(success=True, data={"servers": []})
    monkeypatch.setattr(adapter, "get_wireguard_servers", AsyncMock(return_value=none))

    found = await _discover(monkeypatch, kind, adapter)

    assert [server["id"] for server in found["openvpn"]] == listed
    if not listed:
        with pytest.raises(ValueError, match="not supported yet"):
            await _fetch(kind, adapter, VPNType.OPENVPN, "ovpn-1")


def test_the_remote_subnets_are_networks_not_the_servers_address() -> None:
    """A server's tunnel address is host form; the site's remote subnet is its network,
    once (it was stored as 198.18.44.1/24 on fsdn-lab, 2026-12-10)."""
    row = {"tunnel_address": "198.18.44.1/24, fd44::1/64", "allowed_ips": "198.18.44.0/24"}
    assert BrainVPNService._extract_wg_allowed_ips(row) == ["198.18.44.0/24", "fd44::/64"]
