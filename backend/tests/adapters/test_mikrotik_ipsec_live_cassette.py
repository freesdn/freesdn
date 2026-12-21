# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A live IPsec tunnel between the lab CHR and the lab OPNsense, replayed (27.01).

Recorded on the project lab: MikroTik CHR 7.25.2 (``lab-chr``, 10.250.0.14) and
OPNsense 26.7 (10.250.0.11) on the lab's edge network. The CHR side is made through
FreeSDN's staged MikroTik VPN applier (profile, proposal, peer, identity with a
pre-shared key made at run time, tunnel policy LAN 10.251.4.0/24 to 10.251.1.0/24),
so the IPsec lockout guard judges each write against the real router; the OPNsense
side under its IPsec Connections. Once both sides report the tunnel up it reads the
gateway page's IPsec view through FreeSDN's MikroTik adapter (it answered 501 before
27.01): the peer and the policy connected, the IKE SAs with their child SAs, the
installed policy, and no key. Then everything goes through the applier again in
reverse and OPNsense's IPsec is switched back off.

Record only against the disposable lab boxes: ``FREESDN_RECORD_HOST`` and
``FREESDN_RECORD_WRITES`` (the CHR, same host), ``FREESDN_RECORD_USERNAME`` /
``_PASSWORD`` (a RouterOS login), ``FREESDN_RECORD_PEER_HOST``,
``FREESDN_RECORD_PEER_WRITES`` (OPNsense, same host), ``FREESDN_RECORD_PEER_USERNAME``
and ``FREESDN_RECORD_PEER_PASSWORD`` (its API key and secret). The pre-shared key is
stored redacted; OPNsense's key list (which sends it back in plain text) is read only
before the cassette starts.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.adapters.apply_context import apply_window
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.services.adapter_mikrotik_vpn import GatewayMikrotikVpnService
from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
from tests.fixtures_harness import recording_enabled, use_cassette

TAG = "fsdn-ipsec-mk"
CHR, OPN = "10.250.0.14", "10.250.0.11"
CHR_LAN, OPN_LAN = "10.251.4.0/24", "10.251.1.0/24"
WAN = "ether1"  # FreeSDN reaches the lab CHR through this port
CASSETTE = "ipsec/live_tunnel_mikrotik"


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


async def _mikrotik() -> Any:
    return await cassette_adapter(
        "mikrotik",
        host="mikrotik.invalid",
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


# ── the CHR side, through FreeSDN's staged applier ───────────────────────────


def _applier(client: Any) -> Callable[..., Awaitable[Any]]:
    svc = GatewayMikrotikVpnService.__new__(GatewayMikrotikVpnService)
    svc._resolve_controller_or_gateway = AsyncMock(return_value=SimpleNamespace())
    svc._get_client = AsyncMock(return_value=client)

    # The guard's two addresses, from the router itself (recorded), as in
    # test_mikrotik_vpn_write_cassette.py.
    async def wan_address(_client: Any) -> str:
        [row] = [r for r in await client.get_ip_addresses() if r.get("interface") == WAN]
        return str(row["address"]).split("/")[0]

    async def session_addresses(_client: Any, _router: str) -> list[str]:
        rows = await client.get_active_sessions()
        api = [r for r in rows if r.get("via") == "rest-api" and r.get("address")]
        return sorted({str(r["address"]) for r in api})

    svc._management_address = wan_address  # type: ignore[method-assign]
    svc._freesdn_addresses = session_addresses  # type: ignore[method-assign]

    async def apply(
        feature: str, operation: str, payload: Any = None, target: str | None = None
    ) -> Any:
        change = SimpleNamespace(
            controller_id=uuid4(),
            organization_id=uuid4(),
            feature=f"mikrotik.vpn.ipsec.{feature}",
            operation=operation,
            payload=payload if payload is not None else {},
            target_id=target,
        )
        svc.prepare_staged_change(
            feature=change.feature, operation=operation, payload=change.payload, target_id=target
        )
        return await svc.build_applier(change)(change)

    return apply


_TABLES = {
    "profile": ("get_ipsec_profiles", "name"),
    "proposal": ("get_ipsec_proposals", "name"),
    "peer": ("get_ipsec_peers", "name"),
    "identity": ("get_ipsec_identities", "comment"),
    "policy": ("get_ipsec_policies", "comment"),
}


async def _chr_ours(client: Any) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for kind, (method, field) in _TABLES.items():
        rows = await getattr(client, method)()
        found[kind] = [r[".id"] for r in rows if str(r.get(field, "")).startswith(TAG)]
    return found


async def _chr_make(client: Any, apply: Callable[..., Awaitable[Any]], psk: str) -> None:
    await apply(
        "profile",
        "create",
        {
            "name": TAG,
            "hash-algorithm": "sha256",
            "enc-algorithm": "aes-256",
            "dh-group": "modp2048",
        },
    )
    await apply(
        "proposal",
        "create",
        {
            "name": TAG,
            "auth-algorithms": "sha256",
            "enc-algorithms": "aes-256-cbc",
            "pfs-group": "modp2048",
        },
    )
    await apply(
        "peer",
        "create",
        {
            "name": TAG,
            "address": f"{OPN}/32",
            "profile": TAG,
            "exchange-mode": "ike2",
            "local-address": CHR,
        },
    )
    await apply(
        "identity",
        "create",
        {"peer": TAG, "auth-method": "pre-shared-key", "secret": psk, "comment": TAG},
    )
    await apply(
        "policy",
        "create",
        {
            "peer": TAG,
            "src-address": CHR_LAN,
            "dst-address": OPN_LAN,
            "tunnel": "yes",
            "proposal": TAG,
            "comment": TAG,
        },
    )


async def _chr_remove(client: Any, apply: Callable[..., Awaitable[Any]]) -> None:
    ours = await _chr_ours(client)
    for kind in ("policy", "identity", "peer", "proposal", "profile"):
        for rid in ours[kind]:
            await apply(kind, "delete", target=rid)


# ── the OPNsense side ────────────────────────────────────────────────────────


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
                        "remote_ident": CHR,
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
                    "remote_addrs": CHR,
                    "description": f"{TAG} to lab CHR",
                }
            },
            force=True,
        )
    )
    for kind, ident in (("local", OPN), ("remote", CHR)):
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
                    "remote_ts": CHR_LAN,
                    "description": f"{TAG} child",
                }
            },
            force=True,
        )
    )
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
    async with await _mikrotik() as mk, _opnsense() as opn:
        with apply_window():
            await _chr_remove(mk._api, _applier(mk._api))
            while leftovers := await _opn_leftovers(opn._api):
                await _opn_remove(opn._api, leftovers)


# ── the test ─────────────────────────────────────────────────────────────────


def _ours(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for r in rows if TAG in str(r.get("description") or r.get("connection") or "")]


async def test_a_live_tunnel_between_mikrotik_and_opnsense_replays() -> None:
    require_lab_write_target()
    psk = secrets.token_hex(32)
    if recording_enabled():
        _opnsense()  # skips here unless the OPNsense side is named too
        await _clear_leftovers()
    reads: dict[str, Any] = {}
    with use_cassette(CASSETTE, verify_ssl=False) as cassette:
        async with await _mikrotik() as mk, _opnsense() as opn:
            apply = _applier(mk._api)
            with apply_window():
                made: dict[str, str] = {}
                try:
                    await _chr_make(mk._api, apply, psk)
                    made = await _opn_make(opn._api, psk)

                    async def up() -> Any:
                        tunnels = await mk.get_ipsec_tunnels()
                        if not tunnels.success:
                            return None
                        rows = _ours(tunnels.data["phase1"]) + _ours(tunnels.data["phase2"])
                        return (
                            tunnels.data
                            if len(rows) == 2 and all(r["connected"] for r in rows)
                            else None
                        )

                    reads["tunnels"] = await _until(up, "the tunnel coming up")
                    status = await mk.get_ipsec_status()
                    assert status.success, status.error
                    reads["status"] = status.data
                    opn_tunnels = await opn.get_ipsec_tunnels()
                    assert opn_tunnels.success, opn_tunnels.error
                    reads["opn_tunnels"] = opn_tunnels.data
                finally:
                    await _chr_remove(mk._api, apply)
                    await _opn_remove(opn._api, made)
                left_chr = await _chr_ours(mk._api)
                after = await mk.get_ipsec_tunnels()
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

    # The MikroTik side through FreeSDN: the peer and the policy up.
    [p1] = _ours(reads["tunnels"]["phase1"])
    assert (p1["remote_gateway"], p1["ike_version"], p1["authentication_method"]) == (
        OPN,
        "ikev2",
        "pre-shared-key",
    )
    assert (p1["enabled"], p1["connected"]) == (True, True)
    [p2] = _ours(reads["tunnels"]["phase2"])
    assert (p2["local"], p2["remote"], p2["mode"], p2["connected"]) == (
        CHR_LAN,
        OPN_LAN,
        "tunnel",
        True,
    )
    assert p2["proposal"] == "aes-256-cbc/sha256/modp2048"  # the staged proposal

    # The IKE SAs (both sides may start one) with their child SAs; the installed policy.
    sas = _ours(reads["status"]["sad"])
    assert sas and all(
        (sa["state"], sa["local_host"], sa["remote_host"], sa["version"])
        == ("established", CHR, OPN, 2)
        for sa in sas
    )
    assert all(
        (sa["encryption"], sa["integrity"], sa["dh_group"]) == ("aes-256", "sha256", "modp2048")
        for sa in sas
    )
    assert sum(sa["child_sas"] or 0 for sa in sas) >= 1
    [spd] = [r for r in reads["status"]["spd"] if r["connection"] == TAG]
    assert (spd["src"], spd["dst"], spd["state"]) == (CHR_LAN, OPN_LAN, "established")

    # The other side agrees.
    [c1] = [
        r
        for r in reads["opn_tunnels"]["phase1"]
        if r.get("kind") == "connection" and TAG in r["description"]
    ]
    assert (c1["remote_gateway"], c1["connected"]) == (CHR, True)

    answers = json.dumps(reads, default=str)
    assert psk not in answers
    assert left_chr == {kind: [] for kind in _TABLES}
    assert not _ours(after.data["phase1"]) and not _ours(after.data["phase2"])
    assert left_opn == [] and enabled == {"enabled": False}
