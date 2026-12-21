# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What FreeSDN pushes to OPNsense for a site-to-site tunnel, it can find again.

``push_vpn_config`` created the WireGuard server and peer (or the OpenVPN
instance) with the names the tunnel's template gave, and ``remove_vpn_config``
looked for the tunnel's id in those names: for any template that did not put the
id there it found nothing and answered "may already be removed", so deleting a
tunnel, or undoing a push that failed on the other gateway, left it on the
firewall. Push now marks what it makes; remove finds the mark.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest

from app.adapters.opnsense.adapter import OPNsenseAdapter, _tunnel_tag

TUNNEL = "5d1a6e0c-0d0e-4b5e-9a35-0b6f2b9c1a11"
TAG = "fsdn5d1a6e0c0d0e"


def _adapter(**listed: list[dict[str, Any]]) -> tuple[OPNsenseAdapter, AsyncMock]:
    adapter = OPNsenseAdapter(host="192.0.2.1", username="k", password="s")
    api = AsyncMock()
    api.add_wireguard_server.return_value = {"result": "saved", "uuid": "s-1"}
    api.add_wireguard_peer.return_value = {"result": "saved", "uuid": "p-1"}
    api.add_openvpn_instance.return_value = {"result": "saved", "uuid": "o-1"}
    # OPNsense sends every listing with its total (the lab recordings).
    for kind in ("servers", "peers"):
        rows = listed.get(kind, [])
        getattr(api, f"get_wireguard_{kind}").return_value = {
            "rows": rows,
            "total": len(rows),
            "current": 1,
            "rowCount": -1,
        }
    instances = listed.get("instances", [])
    api.get_openvpn_instances.return_value = {
        "rows": instances,
        "total": len(instances),
        "current": 1,
        "rowCount": -1,
    }
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


def test_the_mark_fits_a_wireguard_name() -> None:
    assert _tunnel_tag(TUNNEL) == TAG
    assert _tunnel_tag("") == _tunnel_tag(None) == _tunnel_tag("not-an-id") == ""


async def test_a_pushed_wireguard_tunnel_carries_the_mark() -> None:
    adapter, api = _adapter()
    config = {
        "vpn_type": "wireguard",
        "tunnel_id": TUNNEL,
        "server": {"name": "site-a", "port": "51820"},
        "peer": {"name": "x" * 64, "pubkey": "AQEB"},
    }
    result = await adapter.push_vpn_config("aa:bb", config)
    assert result.success, result.error
    (server,) = api.add_wireguard_server.await_args.args
    (peer,) = api.add_wireguard_peer.await_args.args
    assert server == {"name": f"site-a-{TAG}", "port": "51820"}
    assert peer["name"] == "x" * (63 - len(TAG)) + f"-{TAG}" and len(peer["name"]) == 64
    assert config["server"]["name"] == "site-a"  # the template's config is left alone


async def test_a_push_without_a_tunnel_id_keeps_the_names() -> None:
    adapter, api = _adapter()
    await adapter.push_vpn_config("aa:bb", {"vpn_type": "wireguard", "server": {"name": "s"}})
    assert api.add_wireguard_server.await_args.args == ({"name": "s"},)


async def test_a_pushed_openvpn_tunnel_carries_the_id() -> None:
    adapter, api = _adapter()
    config = {"vpn_type": "openvpn", "tunnel_id": TUNNEL, "instance": {"description": "HQ"}}
    assert (await adapter.push_vpn_config("aa:bb", config)).success
    (instance,) = api.add_openvpn_instance.await_args.args
    assert instance["description"] == f"HQ [FreeSDN tunnel {TUNNEL}]"


async def test_remove_finds_what_push_made_and_nothing_else() -> None:
    adapter, api = _adapter(
        servers=[
            {"uuid": "s-1", "name": f"site-a-{TAG}"},
            {"uuid": "s-2", "name": "site-a"},  # the operator's, same template name
        ],
        peers=[{"uuid": "p-1", "name": TAG}, {"uuid": "p-2", "name": "fsdn5d1a6e0c0d0f"}],
        instances=[
            {"uuid": "o-1", "description": f"HQ [FreeSDN tunnel {TUNNEL}]"},
            {"uuid": "o-2", "description": "HQ"},
        ],
    )
    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)
    assert result.success, result.error
    assert result.data["removed"] == ["wg_server:s-1", "wg_peer:p-1", "ovpn:o-1"]
    api.delete_wireguard_server.assert_awaited_once_with("s-1", force=False)
    api.delete_wireguard_peer.assert_awaited_once_with("p-1", force=False)
    api.delete_openvpn_instance.assert_awaited_once_with("o-1", force=False)


# ── a tunnel side in FreeSDN's own shape (generate-keys) ───────────────────────


def _keys() -> tuple[str, str]:
    import base64

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    key = X25519PrivateKey.generate()
    raw = key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode(), base64.b64encode(pub).decode()


def _link(**changes: Any) -> dict[str, Any]:
    private, public = _keys()
    config = {
        "tunnel_id": TUNNEL,
        "private_key": private,
        "listen_port": 51820,
        "peer_public_key": _keys()[1],
        "peer_endpoint": "198.51.100.7:51821",
        "allowed_ips": ["10.20.0.0/24", "10.21.0.1/16"],
        "persistent_keepalive": 25,
        "generated_at": "2026-12-06T00:00:00+00:00",
        "_public": public,
    }
    return {**config, **changes}


async def test_a_tunnel_side_becomes_an_instance_and_a_peer_tied_to_it() -> None:
    """A peer no instance has never comes up; on 26.7 the peer's ``servers``
    ties them (the lab's WireGuard lifecycle recording)."""
    adapter, api = _adapter()
    config = _link()
    result = await adapter.push_vpn_config("aa:bb", config)
    assert result.success, result.error
    (peer,) = api.add_wireguard_peer.await_args.args
    (server,) = api.add_wireguard_server.await_args.args
    assert peer == {
        "enabled": "1",
        "name": f"s2s-{TAG}",
        "pubkey": config["peer_public_key"],
        "tunneladdress": "10.20.0.0/24,10.21.0.0/16",
        "serveraddress": "198.51.100.7",
        "serverport": "51821",
        "keepalive": "25",
        "servers": "s-1",
    }
    assert server == {
        "enabled": "1",
        "name": f"s2s-{TAG}",
        "privkey": config["private_key"],
        "pubkey": config["_public"],  # derived here: OPNsense keeps what it is sent
        "port": "51820",
        "mtu": "",
    }
    api.apply_wireguard_changes.assert_awaited_once()
    assert result.data == {
        "server": "s-1",
        "peer": "p-1",
        "name": f"s2s-{TAG}",
        "public_key": config["_public"],
        "replaced": [],
    }
    assert config["private_key"] not in repr(result.data) + str(result.message)


async def test_remove_finds_a_pushed_tunnel_side() -> None:
    adapter, api = _adapter(
        servers=[{"uuid": "s-1", "name": f"s2s-{TAG}"}],
        peers=[{"uuid": "p-1", "name": f"s2s-{TAG}"}],
    )
    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)
    assert result.data["removed"] == ["wg_server:s-1", "wg_peer:p-1"]


async def test_remove_leaves_what_only_holds_the_tunnels_id() -> None:
    """G10-12: an instance or peer that holds the tunnel's whole id in its name (an
    operator's "Replacement for <id>") or as its uuid is not the push's, and a full
    removal leaves it; the pushed one, by its mark, still goes."""
    adapter, api = _adapter(
        servers=[
            {"uuid": "s-1", "name": f"s2s-{TAG}"},
            {"uuid": "s-9", "name": f"Replacement for {TUNNEL}"},
            {"uuid": TUNNEL, "name": "operator-wg"},
        ],
        peers=[
            {"uuid": "p-1", "name": f"s2s-{TAG}"},
            {"uuid": "p-9", "name": f"peer of {TUNNEL}"},
        ],
    )
    result = await adapter.remove_vpn_config("aa:bb", TUNNEL)
    assert result.data["removed"] == ["wg_server:s-1", "wg_peer:p-1"]
    deleted = [c.args[0] for c in api.delete_wireguard_server.await_args_list] + [
        c.args[0] for c in api.delete_wireguard_peer.await_args_list
    ]
    assert sorted(deleted) == ["p-1", "s-1"]


@pytest.mark.parametrize(
    ("endpoint", "host", "port"),
    [
        ("[2001:db8::7]:51821", "2001:db8::7", "51821"),
        ("gw.example.net:51821", "gw.example.net", "51821"),
        ("198.51.100.7", "198.51.100.7", ""),
        (None, "", ""),  # a side behind NAT: the other side dials in
    ],
)
async def test_the_other_sides_endpoint(endpoint: Any, host: str, port: str) -> None:
    adapter, api = _adapter()
    assert (await adapter.push_vpn_config("aa:bb", _link(peer_endpoint=endpoint))).success
    (peer,) = api.add_wireguard_peer.await_args.args
    assert (peer["serveraddress"], peer["serverport"]) == (host, port)


@pytest.mark.parametrize(
    "changes",
    [
        {"tunnel_id": ""},
        {"private_key": "gAAAAABencrypted-text-not-a-key"},
        {"private_key": ""},
        {"peer_public_key": "AQEB"},
        {"allowed_ips": []},
        {"allowed_ips": ["10.20.0.0/33"]},
        {"listen_port": 0},
        {"listen_port": "x"},
        {"persistent_keepalive": "often"},
    ],
)
async def test_a_side_that_cannot_work_is_refused_before_any_write(changes: dict[str, Any]) -> None:
    adapter, api = _adapter()
    result = await adapter.push_vpn_config("aa:bb", _link(**changes))
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert "nothing was pushed" in result.error
    api.add_wireguard_peer.assert_not_awaited()
    api.add_wireguard_server.assert_not_awaited()


async def test_a_refused_peer_takes_its_instance_away_again() -> None:
    from app.adapters.opnsense.client import OPNsenseAPIError

    adapter, api = _adapter()
    api.add_wireguard_peer.side_effect = OPNsenseAPIError(
        "OPNsense rejected the request (result=failed)", status_code=200
    )
    config = _link()
    result = await adapter.push_vpn_config("aa:bb", config)
    assert not result.success and result.error_code == "WIREGUARD_PUSH_FAILED"
    api.delete_wireguard_server.assert_awaited_once_with("s-1", force=False)
    api.apply_wireguard_changes.assert_not_awaited()
    assert config["private_key"] not in result.error


async def test_a_push_replaces_the_side_pushed_before() -> None:
    """generate-keys makes new keys (or a push is retried): the side an earlier push
    made goes first, peer then instance, or a second instance would hold the same
    port. Other instances and peers stay, even one whose name ends in the mark."""
    adapter, api = _adapter(
        servers=[{"uuid": "s-0", "name": f"s2s-{TAG}"}, {"uuid": "s-9", "name": "office"}],
        peers=[{"uuid": "p-0", "name": f"s2s-{TAG}"}, {"uuid": "p-9", "name": f"x-s2s-{TAG}"}],
    )
    result = await adapter.push_vpn_config("aa:bb", _link())
    assert result.success, result.error
    api.delete_wireguard_peer.assert_awaited_once_with("p-0", force=False)
    api.delete_wireguard_server.assert_awaited_once_with("s-0", force=False)
    calls = [c[0] for c in api.mock_calls]
    assert calls.index("refuse_wireguard_off") < calls.index("delete_wireguard_peer")
    assert calls.index("delete_wireguard_server") < calls.index("add_wireguard_server")
    assert result.data["replaced"] == ["wg_peer:p-0", "wg_server:s-0"]
    assert "replacing the side pushed before" in result.message
    api.apply_wireguard_changes.assert_awaited_once()


async def test_wireguard_off_keeps_the_side_pushed_before() -> None:
    from app.adapters.opnsense.client import WireGuardOffError

    adapter, api = _adapter(
        servers=[{"uuid": "s-0", "name": f"s2s-{TAG}"}],
        peers=[{"uuid": "p-0", "name": f"s2s-{TAG}"}],
    )
    api.refuse_wireguard_off.side_effect = WireGuardOffError(
        "WireGuard is switched off on this OPNsense", status_code=409
    )
    result = await adapter.push_vpn_config("aa:bb", _link())
    assert not result.success and result.error == "WireGuard is switched off on this OPNsense"
    api.delete_wireguard_peer.assert_not_awaited()
    api.delete_wireguard_server.assert_not_awaited()
    api.add_wireguard_server.assert_not_awaited()


async def test_a_refused_replacement_says_the_side_before_is_gone() -> None:
    from app.adapters.opnsense.client import OPNsenseAPIError

    adapter, api = _adapter(
        servers=[{"uuid": "s-0", "name": f"s2s-{TAG}"}],
        peers=[{"uuid": "p-0", "name": f"s2s-{TAG}"}],
    )
    api.add_wireguard_peer.side_effect = OPNsenseAPIError(
        "OPNsense rejected the request (result=failed)", status_code=200
    )
    config = _link()
    result = await adapter.push_vpn_config("aa:bb", config)
    assert not result.success and result.error_code == "WIREGUARD_PUSH_FAILED"
    assert result.error.endswith("was removed, so this OPNsense has none now")
    assert [c.args[0] for c in api.delete_wireguard_server.await_args_list] == ["s-0", "s-1"]
    api.apply_wireguard_changes.assert_awaited_once()  # the box drops the removed side
    assert config["private_key"] not in result.error


async def test_wireguard_switched_off_says_so() -> None:
    from app.adapters.opnsense.client import WireGuardOffError

    adapter, api = _adapter()
    api.add_wireguard_server.side_effect = WireGuardOffError(
        "WireGuard is switched off on this OPNsense", status_code=409
    )
    result = await adapter.push_vpn_config("aa:bb", _link())
    assert not result.success and result.error == "WireGuard is switched off on this OPNsense"
    api.add_wireguard_peer.assert_not_awaited()


async def test_a_teardown_with_its_pushes_ids_leaves_a_copy_of_the_side() -> None:
    """a teardown took every WireGuard object carrying the tunnel's
    mark, and an operator's copy keeping the name went with the side. Given the ids
    its pushes recorded, it removes those; a copy is an error of the removal, left."""
    adapter, api = _adapter(
        servers=[
            {"uuid": "s-1", "name": f"s2s-{TAG}"},
            {"uuid": "s-7", "name": f"s2s-{TAG}"},  # the operator's copy
        ],
        peers=[{"uuid": "p-1", "name": f"s2s-{TAG}"}],
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL, made_wireguard=("s-1", "p-1"))

    assert not result.success
    assert "s-7" in (result.error or "")
    assert "no push of the side made it" in (result.error or "")
    api.delete_wireguard_server.assert_awaited_once_with("s-1", force=False)
    api.delete_wireguard_peer.assert_awaited_once_with("p-1", force=False)


async def test_a_teardown_with_its_pushes_ids_removes_them() -> None:
    adapter, api = _adapter(
        servers=[{"uuid": "s-1", "name": f"s2s-{TAG}"}],
        peers=[{"uuid": "p-1", "name": f"s2s-{TAG}"}],
    )

    result = await adapter.remove_vpn_config("aa:bb", TUNNEL, made_wireguard=("s-1", "p-1"))

    # Only WireGuard here: the mock's OpenVPN listings say nothing (as in the tests above).
    assert result.data["removed"] == ["wg_server:s-1", "wg_peer:p-1"]
    assert "WireGuard" not in (result.error or "")
