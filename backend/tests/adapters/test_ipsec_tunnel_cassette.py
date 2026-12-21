# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A live IPsec tunnel between two real firewalls, replayed: pfSense and OPNsense.

Recorded on the project lab: pfSense CE 2.8.1 with pfREST 2.11.1 (``lab-pfsense``,
10.250.0.12) and OPNsense 26.7 (10.250.0.11), both on the lab's edge network. The test
sets up an IKEv2 tunnel with a pre-shared key made at run time (LAN 10.251.2.0/24 on
pfSense, 10.251.1.0/24 on OPNsense, set up under OPNsense's IPsec Connections), waits
for it to come up, and reads it through both adapters: pfSense's tunnels, SAs and VPN
overview, OPNsense's tunnels (Connections, with whether each is up) and SAD/SPD, whose
SA keys never reach the answer. Through FreeSDN's OPNsense adapter it disconnects and
connects the tunnel, reading each back, and is refused a tunnel the box has not
loaded. Then it removes everything and switches OPNsense's IPsec back off.

Record only against the disposable lab boxes: besides ``FREESDN_RECORD_HOST`` and
``FREESDN_RECORD_WRITES`` (pfSense, same host), ``FREESDN_RECORD_PEER_HOST``,
``FREESDN_RECORD_PEER_WRITES`` (OPNsense, same host), ``FREESDN_RECORD_PEER_USERNAME``
and ``FREESDN_RECORD_PEER_PASSWORD`` (its API key and secret). The key is stored
redacted. OPNsense sends a pre-shared key back in plain text under ``Key`` when its
key list is read, a name the recorder cannot tell from a sort key: this test never
lists keys while its own exists, and clears leftovers before the cassette starts.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from app.adapters.apply_context import apply_window
from app.adapters.opnsense.adapter import OPNsenseAdapter
from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
from tests.fixtures_harness import recording_enabled, use_cassette

TAG = "fsdn-ipsec"
PF, OPN = "10.250.0.12", "10.250.0.11"
PF_LAN, OPN_LAN = "10.251.2.0/24", "10.251.1.0/24"
NOBODY = "00000000-0000-0000-0000-000000000000"
CASSETTE = "ipsec/live_tunnel"


def _opnsense() -> OPNsenseAdapter:
    host, user, secret = "opnsense.invalid", "replay", "replay"
    if recording_enabled():
        host = os.environ.get("FREESDN_RECORD_PEER_HOST", "").strip()
        if not host or os.environ.get("FREESDN_RECORD_PEER_WRITES", "").strip() != host:
            pytest.skip(
                "recording needs FREESDN_RECORD_PEER_HOST and FREESDN_RECORD_PEER_WRITES set "
                "to the same disposable lab OPNsense (never production)"
            )
        user = os.environ.get("FREESDN_RECORD_PEER_USERNAME", "")
        secret = os.environ.get("FREESDN_RECORD_PEER_PASSWORD", "")
    return OPNsenseAdapter(
        host=host, username=user, password=secret, verify_ssl=False, direct_write_force=True
    )


async def _pfsense() -> Any:
    return await cassette_adapter(
        "pfsense",
        host="pfsense.invalid",
        username="replay",
        password="replay",
        port=443,
        use_ssl=True,
        verify_ssl=False,
    )


async def _until(check: Callable[[], Awaitable[Any]], what: str) -> Any:
    """Poll ``check`` until it answers something; the replay polls exactly as often."""
    for _ in range(40):
        found = await check()
        if found:
            return found
        if recording_enabled():
            await asyncio.sleep(3)
    raise AssertionError(f"{what} never happened")


# ── pfSense side ─────────────────────────────────────────────────────────────


async def _pf_ours(client: Any, path: str) -> list[dict[str, Any]]:
    return [r for r in await client._list(path) if TAG in str(r.get("descr") or "")]


async def _pf_remove(client: Any) -> None:
    for path, item in (
        ("/vpn/ipsec/phase2s", "/vpn/ipsec/phase2"),
        ("/vpn/ipsec/phase1s", "/vpn/ipsec/phase1"),
    ):
        for row in await _pf_ours(client, path):
            await client.delete(item, params={"id": row["id"]}, force=True)
    await client.post("/vpn/ipsec/apply", data={}, force=True)


async def _pf_make(client: Any, psk: str) -> None:
    phase1 = await client.post(
        "/vpn/ipsec/phase1",
        data={
            "descr": f"{TAG} to lab OPNsense",
            "iketype": "ikev2",
            "protocol": "inet",
            "interface": "wan",
            "remote_gateway": OPN,
            "authentication_method": "pre_shared_key",
            "myid_type": "myaddress",
            "peerid_type": "peeraddress",
            "pre_shared_key": psk,
            "lifetime": 28800,
            "encryption": [
                {
                    "encryption_algorithm_name": "aes",
                    "encryption_algorithm_keylen": 256,
                    "hash_algorithm": "sha256",
                    "dhgroup": 14,
                }
            ],
        },
        force=True,
    )
    await client.post(
        "/vpn/ipsec/phase2",
        data={
            "descr": f"{TAG} LANs",
            "ikeid": phase1["ikeid"],
            "mode": "tunnel",
            "localid_type": "lan",
            "remoteid_type": "network",
            "remoteid_address": OPN_LAN.split("/")[0],
            "remoteid_netbits": 24,
            "protocol": "esp",
            "encryption_algorithm_option": [{"name": "aes", "keylen": 256}],
            "hash_algorithm_option": ["hmac_sha256"],
            "pfsgroup": 14,
            "lifetime": 3600,
        },
        force=True,
    )
    await client.post("/vpn/ipsec/apply", data={}, force=True)


# ── OPNsense side ────────────────────────────────────────────────────────────


def _saved(answer: Any) -> str:
    assert isinstance(answer, dict) and answer.get("result") == "saved", answer
    return str(answer["uuid"])


async def _opn_make(client: Any, psk: str) -> dict[str, str]:
    made = {
        "psk": _saved(
            await client.post(
                "/api/ipsec/pre_shared_keys/addItem",
                {
                    "preSharedKey": {
                        "ident": OPN,
                        "remote_ident": PF,
                        "keyType": "PSK",
                        "Key": psk,
                        "description": f"{TAG} psk",
                    }
                },
                force=True,
            )
        )
    }
    made["connection"] = conn = _saved(
        await client.post(
            "/api/ipsec/connections/addConnection",
            {
                "connection": {
                    "enabled": "1",
                    "proposals": "aes256-sha256-modp2048",
                    "version": "2",
                    "local_addrs": OPN,
                    "remote_addrs": PF,
                    "description": f"{TAG} to lab pfSense",
                }
            },
            force=True,
        )
    )
    for kind, ident in (("local", OPN), ("remote", PF)):
        made[kind] = _saved(
            await client.post(
                f"/api/ipsec/connections/add{kind.title()}",
                {
                    kind: {
                        "enabled": "1",
                        "connection": conn,
                        "round": "0",
                        "auth": "psk",
                        "id": ident,
                        "description": f"{TAG} {kind}",
                    }
                },
                force=True,
            )
        )
    made["child"] = _saved(
        await client.post(
            "/api/ipsec/connections/addChild",
            {
                "child": {
                    "enabled": "1",
                    "connection": conn,
                    "esp_proposals": "aes256-sha256-modp2048",
                    "start_action": "start",
                    "mode": "tunnel",
                    "local_ts": OPN_LAN,
                    "remote_ts": PF_LAN,
                    "description": f"{TAG} child",
                }
            },
            force=True,
        )
    )
    # OPNsense 26.7: settings/set answers "saved" but ignores general.enabled; toggle
    # is IPsec's on switch.
    assert (await client.post("/api/ipsec/connections/toggle/1", force=True)) == {"status": "ok"}
    await client.post("/api/ipsec/service/reconfigure", force=True)
    return made


async def _opn_remove(client: Any, made: dict[str, str]) -> None:
    for kind in ("child", "local", "remote", "connection"):
        if kind in made:
            await client.post(f"/api/ipsec/connections/del{kind.title()}/{made[kind]}", force=True)
    if "psk" in made:
        await client.post(f"/api/ipsec/pre_shared_keys/delItem/{made['psk']}", force=True)
    await client.post("/api/ipsec/connections/toggle/0", force=True)
    await client.post("/api/ipsec/service/reconfigure", force=True)


async def _opn_leftovers(client: Any) -> dict[str, str]:
    """Rows a cut-short recording left, by kind (the key list is read only here,
    before the cassette starts)."""
    found: dict[str, str] = {}
    for kind, path in (
        ("child", "/api/ipsec/connections/searchChild"),
        ("local", "/api/ipsec/connections/searchLocal"),
        ("remote", "/api/ipsec/connections/searchRemote"),
        ("connection", "/api/ipsec/connections/searchConnection"),
        ("psk", "/api/ipsec/pre_shared_keys/searchItem"),
    ):
        for row in (await client.get(path)).get("rows", []):
            if TAG in str(row.get("description")):
                found[kind] = str(row["uuid"])
    return found


async def _clear_leftovers() -> None:
    """Recording only, outside the cassette: remove what an interrupted run left."""
    async with await _pfsense() as pf, _opnsense() as opn:
        with apply_window():
            await _pf_remove(pf._api)
            while leftovers := await _opn_leftovers(opn._api):
                await _opn_remove(opn._api, leftovers)


# ── the test ─────────────────────────────────────────────────────────────────


def _tunnel_up(pf_tunnels: Any, opn_tunnels: Any) -> bool:
    rows = [
        *pf_tunnels.data["phase1"],
        *pf_tunnels.data["phase2"],
        *[r for r in opn_tunnels.data["phase1"] if TAG in r["description"]],
        *[r for r in opn_tunnels.data["phase2"] if TAG in r["description"]],
    ]
    return len(rows) == 4 and all(r["connected"] for r in rows)


async def test_a_live_tunnel_between_pfsense_and_opnsense_replays() -> None:
    require_lab_write_target()
    psk = secrets.token_hex(32)
    if recording_enabled():
        _opnsense()  # skips here unless the OPNsense side is named too
        await _clear_leftovers()
    reads: dict[str, Any] = {}
    with use_cassette(CASSETTE, verify_ssl=False) as cassette:
        async with await _pfsense() as pf, _opnsense() as opn:
            with apply_window():
                made: dict[str, str] = {}
                try:
                    await _pf_make(pf._api, psk)
                    made = await _opn_make(opn._api, psk)

                    async def up() -> Any:
                        pf_tunnels = await pf.get_ipsec_tunnels()
                        opn_tunnels = await opn.get_ipsec_tunnels()
                        if pf_tunnels.success and opn_tunnels.success:
                            if _tunnel_up(pf_tunnels, opn_tunnels):
                                return pf_tunnels, opn_tunnels
                        return None

                    reads["pf_tunnels"], reads["opn_tunnels"] = (
                        r.data for r in await _until(up, "the tunnel coming up")
                    )
                    for side, adapter, methods in (
                        ("pf", pf, ("get_ipsec_status", "get_vpn_status")),
                        ("opn", opn, ("get_ipsec_status",)),
                    ):
                        for method in methods:
                            result = await getattr(adapter, method)()
                            assert result.success, (side, method, result.error)
                            reads[f"{side}_{method}"] = result.data

                    conn = made["connection"]
                    gone = await opn.disconnect_ipsec_tunnel(conn)
                    assert gone.success, gone.error

                    async def down() -> Any:
                        tunnels = await opn.get_ipsec_tunnels()
                        [row] = [r for r in tunnels.data["phase1"] if r.get("uuid") == conn]
                        return tunnels.data if not row["connected"] else None

                    reads["opn_after_disconnect"] = await _until(down, "the disconnect")
                    back = await opn.connect_ipsec_tunnel(conn)
                    assert back.success, back.error

                    async def again() -> Any:
                        tunnels = await opn.get_ipsec_tunnels()
                        rows = [
                            r
                            for r in tunnels.data["phase1"] + tunnels.data["phase2"]
                            if TAG in r["description"]
                        ]
                        return tunnels.data if all(r["connected"] for r in rows) else None

                    reads["opn_after_connect"] = await _until(again, "the reconnect")
                    reads["nobody"] = await opn.connect_ipsec_tunnel(NOBODY)
                finally:
                    await _opn_remove(opn._api, made)
                    await _pf_remove(pf._api)
                left_pf = await _pf_ours(pf._api, "/vpn/ipsec/phase1s")
                left_opn = [
                    r
                    for path in (
                        "/api/ipsec/connections/searchConnection",
                        "/api/ipsec/connections/searchChild",
                    )
                    for r in (await opn._api.get(path)).get("rows", [])
                    if TAG in str(r.get("description"))
                ]
                enabled = await opn._api.get("/api/ipsec/connections/isEnabled")
    if recording_enabled():
        assert psk not in cassette.save_path.read_text(encoding="utf-8")

    # pfSense: both phases up, the SA with its peer and algorithms, no key.
    [p1] = reads["pf_tunnels"]["phase1"]
    assert (p1["remote_gateway"], p1["ike_version"], p1["enabled"], p1["connected"]) == (
        OPN,
        "ikev2",
        True,
        True,
    )
    [p2] = reads["pf_tunnels"]["phase2"]
    assert (p2["local"], p2["remote"], p2["connected"]) == ("lan", OPN_LAN, True)
    assert p2["proposal"] == "aes256-sha256-modp2048"  # what pfSense gave strongSwan
    [sa] = reads["pf_get_ipsec_status"]["sad"]
    assert (sa["state"], sa["local_host"], sa["remote_host"], sa["child_sas"]) == (
        "ESTABLISHED",
        PF,
        OPN,
        1,
    )
    assert (sa["encryption"], sa["integrity"], sa["dh_group"]) == (
        "AES_CBC",
        "HMAC_SHA2_256_128",
        "MODP_2048",
    )
    [vpn_sa] = reads["pf_get_vpn_status"]["ipsec"]
    assert (vpn_sa["state"], vpn_sa["remote_host"]) == ("ESTABLISHED", OPN)

    # OPNsense: the Connection and its child, up; the SAs both ways, keys masked.
    [c1] = [r for r in reads["opn_tunnels"]["phase1"] if r.get("kind") == "connection"]
    assert (c1["remote_gateway"], c1["ike_version"], c1["connected"]) == (PF, "IKEv2", True)
    [c2] = [r for r in reads["opn_tunnels"]["phase2"] if r.get("kind") == "child"]
    assert (c2["local"], c2["remote"], c2["connected"]) == (OPN_LAN, PF_LAN, True)
    sad = reads["opn_get_ipsec_status"]["sad"]
    assert {(r["src"], r["dst"]) for r in sad} == {(OPN, PF), (PF, OPN)}
    assert all(r["m_enc"] == "***" and r["m_auth"] == "***" for r in sad)
    spd = reads["opn_get_ipsec_status"]["spd"]
    assert {(r["src"], r["dst"], r["dir"]) for r in spd} == {
        (PF_LAN, OPN_LAN, "in"),
        (OPN_LAN, PF_LAN, "out"),
    }

    # Disconnect and connect through FreeSDN, each read back; an unloaded tunnel refused.
    assert reads["opn_after_disconnect"]["phase1"][-1]["connected"] is False
    assert all(
        r["connected"]
        for r in reads["opn_after_connect"]["phase1"] + reads["opn_after_connect"]["phase2"]
        if TAG in r["description"]
    )
    nobody = reads["nobody"]
    assert not nobody.success and nobody.error_code == "NOT_FOUND"

    answers = json.dumps({k: v for k, v in reads.items() if k != "nobody"}, default=str)
    assert psk not in answers and 'pre_shared_key": "' not in answers
    assert left_pf == [] and left_opn == [] and enabled == {"enabled": False}
