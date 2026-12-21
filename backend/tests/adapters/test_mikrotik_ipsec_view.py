# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The gateway page's IPsec view on MikroTik (27.01): it answered 501.

The rows below are what RouterOS 7.25.2 on the lab CHR answered with a live IKEv2
tunnel to the lab OPNsense up (2026-12-08; the secrets replaced): two IKE SAs, because
both sides started one, one policy established with two child SAs. The live tunnel is
replayed in ``test_mikrotik_ipsec_live_cassette.py``.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock

from app.adapters.mikrotik import ipsec
from app.adapters.mikrotik.adapter import MikroTikAdapter

PEERS = [
    {
        ".id": "*1",
        "address": "10.250.0.11/32",
        "disabled": "false",
        "dynamic": "false",
        "exchange-mode": "ike2",
        "local-address": "10.250.0.14",
        "name": "to-opnsense",
        "ppk-secret": "PPK-NEVER-SHOWN",
        "profile": "strong",
        "responder": "false",
        "send-initial-contact": "true",
    },
    {
        ".id": "*2",
        "address": "198.51.100.0/24",
        "disabled": "true",
        "exchange-mode": "main",
        "name": "branches",
        "profile": "default",
        "responder": "true",
    },
]
IDENTITIES = [
    {
        ".id": "*1",
        "auth-method": "pre-shared-key",
        "peer": "to-opnsense",
        "secret": "PSK-NEVER-SHOWN",
        "generate-policy": "no",
        "disabled": "false",
    }
]
POLICIES = [
    {
        ".id": "*FFFFFF",
        "default": "true",
        "disabled": "false",
        "dst-address": "::/0",
        "src-address": "::/0",
        "template": "true",
        "group": "default",
        "proposal": "default",
        "protocol": "all",
    },
    {
        ".id": "*1000000",
        "action": "encrypt",
        "active": "true",
        "comment": "lan to opnsense lan",
        "disabled": "false",
        "dst-address": "10.251.1.0/24",
        "invalid": "false",
        "ipsec-protocols": "esp",
        "level": "require",
        "peer": "to-opnsense",
        "ph2-count": "2",
        "ph2-state": "established",
        "proposal": "strong",
        "protocol": "all",
        "sa-dst-address": "10.250.0.11",
        "sa-src-address": "10.250.0.14",
        "src-address": "10.251.4.0/24",
        "tunnel": "true",
    },
    {
        ".id": "*1000001",
        "action": "encrypt",
        "active": "false",
        "disabled": "true",
        "dst-address": "198.51.100.0/24",
        "peer": "branches",
        "ph2-state": "no-phase2",
        "proposal": "default",
        "src-address": "10.251.4.0/24",
        "tunnel": "true",
    },
]
PROPOSALS = [
    {
        "name": "default",
        "auth-algorithms": "sha1",
        "enc-algorithms": "aes-256-cbc,aes-192-cbc,aes-128-cbc",
        "pfs-group": "modp1024",
    },
    {
        "name": "strong",
        "auth-algorithms": "sha256",
        "enc-algorithms": "aes-256-cbc",
        "pfs-group": "modp2048",
    },
]
PROFILES = [
    {
        "name": "default",
        "dh-group": "modp2048,modp1024",
        "enc-algorithm": "aes-128,3des",
        "hash-algorithm": "sha1",
    },
    {
        "name": "strong",
        "dh-group": "modp2048",
        "enc-algorithm": "aes-256",
        "hash-algorithm": "sha256",
    },
]
ACTIVE = [
    {
        ".id": "*1",
        "id": "10.250.0.11",
        "last-seen": "7s",
        "local-address": "10.250.0.14",
        "ph2-total": "1",
        "port": "4500",
        "remote-address": "10.250.0.11",
        "side": "responder",
        "spii": "066bc03ab1f53171",
        "spir": "43b02a63791b0854",
        "state": "established",
        "uptime": "1m7s",
    },
    {
        ".id": "*2",
        "id": "10.250.0.11",
        "local-address": "10.250.0.14",
        "ph2-total": "1",
        "remote-address": "10.250.0.11",
        "side": "initiator",
        "state": "established",
        "uptime": "1s",
    },
]


def test_phase1_is_the_peers_with_whether_an_ike_sa_is_up() -> None:
    view = ipsec.tunnels(PEERS, IDENTITIES, POLICIES, PROPOSALS, ACTIVE)
    assert view["phase1"] == [
        {
            "description": "to-opnsense",
            "remote_gateway": "10.250.0.11",
            "ike_version": "ikev2",
            "protocol": "inet",
            "interface": "10.250.0.14",
            "mode": "ike2",
            "authentication_method": "pre-shared-key",
            "passive": False,
            "enabled": True,
            "connected": True,
        },
        {
            "description": "branches",
            "remote_gateway": "198.51.100.0/24",
            "ike_version": "ikev1",
            "protocol": "inet",
            "interface": "",
            "mode": "main",
            "authentication_method": "",
            "passive": True,
            "enabled": False,
            "connected": False,
        },
    ]


def test_phase2_is_the_policies_without_the_template() -> None:
    view = ipsec.tunnels(PEERS, IDENTITIES, POLICIES, PROPOSALS, ACTIVE)
    assert view["phase2"] == [
        {
            "description": "lan to opnsense lan",
            "peer": "to-opnsense",
            "mode": "tunnel",
            "protocol": "esp",
            "action": "encrypt",
            "level": "require",
            "proposal": "aes-256-cbc/sha256/modp2048",
            "local": "10.251.4.0/24",
            "remote": "10.251.1.0/24",
            "enabled": True,
            "connected": True,
        },
        {
            "description": "10.251.4.0/24 -> 198.51.100.0/24",
            "peer": "branches",
            "mode": "tunnel",
            "protocol": "esp",
            "action": "encrypt",
            "level": "require",
            "proposal": "aes-256-cbc,aes-192-cbc,aes-128-cbc/sha1/modp1024",
            "local": "10.251.4.0/24",
            "remote": "198.51.100.0/24",
            "enabled": False,
            "connected": False,
        },
    ]


def test_a_peer_is_down_without_an_established_ike_sa() -> None:
    connecting = [{**ACTIVE[0], "state": "message-1-sent"}]
    view = ipsec.tunnels(PEERS, IDENTITIES, POLICIES, PROPOSALS, connecting)
    assert [row["connected"] for row in view["phase1"]] == [False, False]


def test_status_is_the_ike_sas_and_the_installed_policies() -> None:
    view = ipsec.status(ACTIVE, PEERS, PROFILES, POLICIES)
    assert view["sad"][0] == {
        "connection": "to-opnsense",
        "state": "established",
        "version": 2,
        "local_host": "10.250.0.14",
        "remote_host": "10.250.0.11",
        "remote_id": "10.250.0.11",
        "encryption": "aes-256",
        "integrity": "sha256",
        "dh_group": "modp2048",
        "established": 67,
        "child_sas": 1,
    }
    assert [row["established"] for row in view["sad"]] == [67, 1]
    assert view["spd"] == [
        {
            "src": "10.251.4.0/24",
            "dst": "10.251.1.0/24",
            "proto": "all",
            "connection": "to-opnsense",
            "state": "established",
        }
    ]


def test_a_profile_offering_several_algorithms_names_none() -> None:
    """``active-peers`` does not say what was negotiated: only a profile's single
    algorithm is certain."""
    peers = [{**PEERS[0], "profile": "default"}]
    [row] = ipsec.status(ACTIVE[:1], peers, PROFILES, POLICIES)["sad"]
    assert (row["encryption"], row["integrity"], row["dh_group"]) == ("", "sha1", "")


def test_an_ike_sa_of_no_configured_peer_still_shows() -> None:
    stray = [{**ACTIVE[0], "remote-address": "203.0.113.9"}]
    [row] = ipsec.status(stray, PEERS, PROFILES, POLICIES)["sad"]
    assert (row["connection"], row["version"], row["remote_host"]) == ("", None, "203.0.113.9")


def test_no_secret_or_spi_reaches_either_view() -> None:
    text = json.dumps(
        [
            ipsec.tunnels(PEERS, IDENTITIES, POLICIES, PROPOSALS, ACTIVE),
            ipsec.status(ACTIVE, PEERS, PROFILES, POLICIES),
        ]
    )
    for value in ("PSK-NEVER-SHOWN", "PPK-NEVER-SHOWN", "066bc03ab1f53171", "*1000000"):
        assert value not in text


class _Api:
    def __init__(self, **answers: Any) -> None:
        for name, value in answers.items():
            setattr(self, name, AsyncMock(return_value=value))


def _adapter(api: Any) -> MikroTikAdapter:
    adapter = MikroTikAdapter.__new__(MikroTikAdapter)
    adapter._api = api
    return adapter


async def test_the_adapter_answers_both_views() -> None:
    api = _Api(
        get_ipsec_peers=PEERS,
        get_ipsec_identities=IDENTITIES,
        get_ipsec_policies=POLICIES,
        get_ipsec_proposals=PROPOSALS,
        get_ipsec_profiles=PROFILES,
        get_ipsec_active=ACTIVE,
    )
    adapter = _adapter(api)
    tunnels = await adapter.get_ipsec_tunnels()
    status = await adapter.get_ipsec_status()
    assert tunnels.success and status.success
    assert [r["connected"] for r in tunnels.data["phase1"]] == [True, False]
    assert len(status.data["sad"]) == 2


async def test_a_failed_read_is_a_failure_not_an_empty_view() -> None:
    api = _Api(
        get_ipsec_peers=PEERS,
        get_ipsec_identities=IDENTITIES,
        get_ipsec_proposals=PROPOSALS,
        get_ipsec_profiles=PROFILES,
        get_ipsec_active=ACTIVE,
    )
    api.get_ipsec_policies = AsyncMock(side_effect=TimeoutError())
    adapter = _adapter(api)
    for result in (await adapter.get_ipsec_tunnels(), await adapter.get_ipsec_status()):
        assert not result.success
        assert "TimeoutError" in str(result.error)
