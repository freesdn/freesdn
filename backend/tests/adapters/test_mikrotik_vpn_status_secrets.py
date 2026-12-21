# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""MikroTik's VPN status reaches the page (``GET /gateways/{id}/vpn``, Viewers
included), the gateway sync (which stores each row) and the brain. RouterOS
answers a WireGuard interface with its ``private-key``, a peer with its
``preshared-key`` and the L2TP server with its ``ipsec-secret`` (seen on the lab
CHR 7.25.2): none of them may leave the adapter."""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

from app.adapters.mikrotik.adapter import MikroTikAdapter

PRIVATE = "oK2bFzYw3mW9aQZ0bX8sNnPq7rT1uV4cD6eF8gH0iJk="
PRESHARED = "Zm9vYmFyYmF6cXV4cXV1eGZvb2JhcmJhenF1eHF1dXg="
PUBLIC = "hJ8kL2mN4pQ6rS8tU0vW2xY4zA6bC8dE0fG2hI4jK6k="


def _routeros() -> MikroTikAdapter:
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p")
    api = AsyncMock()
    api.get_ipsec_policies.return_value = []
    api.get_ipsec_peers.return_value = [{".id": "*1", "name": "office", "address": "198.51.100.7"}]
    api.get_ipsec_active.return_value = []
    api.get_wireguard_interfaces.return_value = [
        {
            ".id": "*9",
            "name": "wg-office",
            "listen-port": "13231",
            "private-key": PRIVATE,
            "public-key": PUBLIC,
            "running": "true",
        }
    ]
    api.get_wireguard_peers.return_value = [
        {
            ".id": "*A",
            "interface": "wg-office",
            "public-key": PUBLIC,
            "preshared-key": PRESHARED,
            "private-key": PRIVATE,  # RouterOS keeps a client's key for its config export
            "allowed-address": "10.20.0.0/24",
        }
    ]
    api.get_l2tp_server.return_value = {"enabled": "true", "use-ipsec": "yes", "ipsec-secret": "s3"}
    api.get_pptp_server.return_value = {"enabled": "false"}
    adapter._api = api  # type: ignore[assignment]
    return adapter


async def test_vpn_status_masks_routeros_keys_and_secrets() -> None:
    result = await _routeros().get_vpn_status()
    assert result.success, result.error
    shown = repr(result.data)
    for secret in (PRIVATE, PRESHARED, "s3"):
        assert secret not in shown
    [iface] = result.data["wireguard"]["interfaces"]
    [peer] = result.data["wireguard"]["peers"]
    assert iface["private-key"] == peer["preshared-key"] == peer["private-key"] == "***"
    assert result.data["l2tp"]["ipsec-secret"] == "***"


async def test_vpn_status_keeps_what_the_page_shows() -> None:
    data: dict[str, Any] = (await _routeros().get_vpn_status()).data
    [iface] = data["wireguard"]["interfaces"]
    [peer] = data["wireguard"]["peers"]
    assert (iface["name"], iface["listen-port"], iface["public-key"]) == (
        "wg-office",
        "13231",
        PUBLIC,
    )
    assert (peer["public-key"], peer["allowed-address"]) == (PUBLIC, "10.20.0.0/24")
    assert data["l2tp"]["use-ipsec"] == "yes"
    assert data["ipsec"]["peers"][0]["address"] == "198.51.100.7"
