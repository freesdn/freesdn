# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""MikroTik VPN writes through the staged appliers, replayed from the REAL lab CHR.

Each scenario drives the service's ``prepare_staged_change`` and ``build_applier`` (what
``AdapterStagingService`` runs when the change is staged and, inside its apply window,
applied) against a RouterOS 7.25.2 router and reads every step back from the router's
own tables, then puts back what it changed:

``l2tp_server``: the VPN tab's L2TP dialog with IPsec required and a typed secret (a
throwaway one, stored REDACTED), then IPsec ``yes`` with the secret left untyped, the
server kept off throughout; the router's own settings put back. ``pptp_server``: the PPTP
dialog's authentication and profile changed and put back, the server kept off.
``ipsec``: a profile, a passive and disabled peer, its identity (a throwaway pre-shared
key) and a disabled tunnel policy to a TEST-NET address, each changed, read through the
service (the key masked) and deleted in reverse (API only: the UI has no IPsec forms).
``ipsec_guard``: the lockout guard on the real router (27.01). A policy from the router's
management address to anywhere is refused with nothing written; an ``action=none``
policy for the lab is applied; a ``discard`` policy for the lab is refused even below it
(the first recording, 2026-12-08, applied it there: RouterOS 7.25 dropped FreeSDN's
traffic at once, bypass or not, until the scenario's scheduler removed it); a ``discard``
policy for a TEST-NET range is applied and read back; both are removed. A scheduler on
the router removes the scenario's policies every 5 minutes while it runs, so a guard
that ever let a lockout through costs five minutes, not the router's console.

WireGuard is recorded in ``test_mikrotik_wireguard.py`` (``write_wireguard_staged``).

RECORD ONLY AGAINST THE DISPOSABLE LAB CHR (VM 1054, 10.250.0.14; recordings do not roll
it back, so every scenario puts back what it changed). Besides FREESDN_RECORD_FIXTURES=1
and FREESDN_CASSETTE_DIR (off-repo) it needs FREESDN_RECORD_HOST, FREESDN_RECORD_USERNAME /
_PASSWORD (a RouterOS login) and FREESDN_RECORD_WRITES set to the same host.

Absent cassettes skip (public CI).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.apply_context import apply_window
from app.services.adapter_mikrotik_vpn import GatewayMikrotikVpnService
from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
from tests.fixtures_harness import use_cassette

THROWAWAY = "fsdn-cassette-throwaway"  # stored REDACTED
PROFILE = "fsdn-cassette-profile"
PROPOSAL = "fsdn-cassette-proposal"
PEER = "fsdn-cassette-peer"
PEER_ADDRESS = "192.0.2.70/32"  # TEST-NET-1: nothing answers
POLICY_DST = "192.0.2.80/32"
LAN = "10.251.4.0/24"  # the lab CHR's ether2, nothing behind it
NOTE = "fsdn-cassette"
GUARD = "fsdn-cassette-guard"  # every policy the guard scenario makes
LAB_NET = "10.250.0.0/16"  # the lab: FreeSDN on the lab and the recorder on the build host
TEST_NET = "192.0.2.0/24"  # TEST-NET-1: nothing there
WAN = "ether1"  # FreeSDN reaches the lab CHR through this port

Apply = Callable[..., Awaitable[Any]]
IPSEC_TABLES = (
    "/ip/ipsec/peer",
    "/ip/ipsec/identity",
    "/ip/ipsec/policy",
    "/ip/ipsec/profile",
    "/ip/ipsec/proposal",
)


async def _ipsec_ids(client: Any) -> dict[str, set[str]]:
    return {path: {r[".id"] for r in await client.get(path)} for path in IPSEC_TABLES}


def _dialog(server: dict[str, Any]) -> dict[str, Any]:
    """The fields every L2TP/PPTP dialog save sends, from the router's current values."""
    return {
        "enabled": server["enabled"],
        "default-profile": server["default-profile"],
        "authentication": server["authentication"],
    }


async def l2tp_server_scenario(client: Any, apply: Apply, svc: Any) -> None:
    before = await client.get_l2tp_server()
    assert before["enabled"] == "false"  # the lab CHR's server stays off
    ipsec_before = await _ipsec_ids(client)
    try:
        # The dialog since 2264ef217: use-ipsec offered as no / yes / required and sent as
        # chosen, the secret only when typed.
        await apply(
            "l2tp_server",
            "update",
            {**_dialog(before), "use-ipsec": "required", "ipsec-secret": THROWAWAY},
        )
        after = await client.get_l2tp_server()
        assert (after["enabled"], after["use-ipsec"]) == ("false", "required")
        assert after["ipsec-secret"]  # set (REDACTED on replay)
        read = (await svc.get_l2tp_server(uuid4(), uuid4()))["item"]
        assert read["ipsec-secret"] == "***"
        # A server that is off makes no dynamic IPsec peer, identity or policy.
        assert await _ipsec_ids(client) == ipsec_before

        await apply("l2tp_server", "update", {**_dialog(after), "use-ipsec": "yes"})
        after = await client.get_l2tp_server()
        assert (after["enabled"], after["use-ipsec"]) == ("false", "yes")
        assert after["ipsec-secret"]  # an untyped secret keeps the stored one
    finally:
        await apply(
            "l2tp_server",
            "update",
            {
                **_dialog(before),
                "use-ipsec": before["use-ipsec"],
                "ipsec-secret": before["ipsec-secret"],
            },
        )
    restored = await client.get_l2tp_server()
    assert restored == before
    assert await _ipsec_ids(client) == ipsec_before


async def pptp_server_scenario(client: Any, apply: Apply, svc: Any) -> None:
    before = await client.get_pptp_server()
    assert before["enabled"] == "false"
    try:
        await apply(
            "pptp_server",
            "update",
            {**_dialog(before), "default-profile": "default", "authentication": "mschap2"},
        )
        after = await client.get_pptp_server()
        assert (after["enabled"], after["default-profile"], after["authentication"]) == (
            "false",
            "default",
            "mschap2",
        )
    finally:
        await apply("pptp_server", "update", _dialog(before))
    assert await client.get_pptp_server() == before


async def ipsec_scenario(client: Any, apply: Apply, svc: Any) -> None:
    def named(rows: list[dict[str, Any]], key: str, value: str) -> list[dict[str, Any]]:
        return [r for r in rows if r.get(key) == value]

    before = await _ipsec_ids(client)
    assert not named(await client.get_ipsec_peers(), "name", PEER)
    made: list[tuple[str, str]] = []
    try:
        await apply(
            "ipsec.profile",
            "create",
            {
                "name": PROFILE,
                "dh-group": "modp2048",
                "enc-algorithm": "aes-256",
                "hash-algorithm": "sha256",
            },
        )
        [profile] = named(await client.get_ipsec_profiles(), "name", PROFILE)
        made.append(("ipsec.profile", profile[".id"]))
        await apply("ipsec.profile", "update", {"lifetime": "8h"}, target=profile[".id"])
        [profile] = named(await client.get_ipsec_profiles(), "name", PROFILE)
        assert profile["lifetime"] == "8h"

        await apply(
            "ipsec.proposal",
            "create",
            {
                "name": PROPOSAL,
                "auth-algorithms": "sha256",
                "enc-algorithms": "aes-256-cbc",
                "pfs-group": "modp2048",
            },
        )
        [proposal] = named(await client.get_ipsec_proposals(), "name", PROPOSAL)
        made.append(("ipsec.proposal", proposal[".id"]))
        assert (proposal["enc-algorithms"], proposal["pfs-group"]) == ("aes-256-cbc", "modp2048")
        await apply("ipsec.proposal", "update", {"lifetime": "45m"}, target=proposal[".id"])
        [proposal] = named(await client.get_ipsec_proposals(), "name", PROPOSAL)
        assert proposal["lifetime"] == "45m"

        await apply(
            "ipsec.peer",
            "create",
            {
                "name": PEER,
                "address": PEER_ADDRESS,
                "profile": PROFILE,
                "exchange-mode": "ike2",
                "passive": "yes",
                "disabled": "yes",
                "comment": NOTE,
            },
        )
        [peer] = named(await client.get_ipsec_peers(), "name", PEER)
        made.append(("ipsec.peer", peer[".id"]))
        assert (peer["passive"], peer["disabled"], peer["profile"]) == ("true", "true", PROFILE)
        await apply("ipsec.peer", "update", {"comment": f"{NOTE} changed"}, target=peer[".id"])
        [peer] = named(await client.get_ipsec_peers(), "name", PEER)
        assert peer["comment"] == f"{NOTE} changed"

        await apply(
            "ipsec.identity",
            "create",
            {"peer": PEER, "auth-method": "pre-shared-key", "secret": THROWAWAY},
        )
        [identity] = named(await client.get_ipsec_identities(), "peer", PEER)
        made.append(("ipsec.identity", identity[".id"]))
        await apply(
            "ipsec.identity",
            "update",
            {"my-id": "fqdn:fsdn-cassette.invalid"},
            target=identity[".id"],
        )
        [identity] = named(await client.get_ipsec_identities(), "peer", PEER)
        assert identity["my-id"] == "fqdn:fsdn-cassette.invalid"
        [read] = named((await svc.list_ipsec_identities(uuid4(), uuid4()))["items"], "peer", PEER)
        assert read["secret"] == "***"

        await apply(
            "ipsec.policy",
            "create",
            {
                "peer": PEER,
                "src-address": LAN,
                "dst-address": POLICY_DST,
                "tunnel": "yes",
                "proposal": PROPOSAL,
                "disabled": "yes",
                "comment": NOTE,
            },
        )
        [policy] = named(await client.get_ipsec_policies(), "comment", NOTE)
        made.append(("ipsec.policy", policy[".id"]))
        assert (policy["peer"], policy["tunnel"], policy["disabled"]) == (PEER, "true", "true")
        assert policy["proposal"] == PROPOSAL
        await apply("ipsec.policy", "update", {"level": "unique"}, target=policy[".id"])
        [policy] = named(await client.get_ipsec_policies(), "comment", NOTE)
        assert policy["level"] == "unique"
    finally:
        for feature, rid in reversed(made):
            await apply(feature, "delete", target=rid)
    assert await _ipsec_ids(client) == before


async def ipsec_guard_scenario(client: Any, apply: Apply, svc: Any) -> None:
    def ours(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [r for r in rows if str(r.get("comment", "")).startswith(GUARD)]

    async def refused(*args: Any, **kwargs: Any) -> str:
        with pytest.raises(HTTPException) as caught:
            await apply(*args, **kwargs)
        assert caught.value.status_code == 409
        assert "could cut FreeSDN off from the router" in caught.value.detail
        return str(caught.value.detail)

    before = await _ipsec_ids(client)
    assert not ours(await client.get_ipsec_policies())
    router = await svc._management_address(client)
    freesdn = await svc._freesdn_addresses(client, router)
    assert all(ipaddress.ip_address(a) in ipaddress.ip_network(LAB_NET) for a in freesdn)
    await client.put(
        "/system/scheduler",
        {
            "name": GUARD,
            "interval": "5m",
            "on-event": f'/ip ipsec policy remove [find where comment~"^{GUARD}"]',
            "comment": GUARD,
        },
        force=True,
    )
    try:
        mine = f"{router}/32"
        detail = await refused(
            "ipsec.policy",
            "create",
            {"src-address": mine, "dst-address": "0.0.0.0/0", "comment": GUARD},
        )
        assert f"at {router} from" in detail
        assert await _ipsec_ids(client) == before

        await apply(
            "ipsec.policy",
            "create",
            {"src-address": mine, "dst-address": LAB_NET, "action": "none", "comment": GUARD},
        )
        [bypass] = ours(await client.get_ipsec_policies())
        assert (bypass.get("action"), bypass.get("disabled")) == ("none", "false")
        await refused(
            "ipsec.policy",
            "create",
            {
                "src-address": mine,
                "dst-address": LAB_NET,
                "action": "discard",
                "comment": f"{GUARD}-discard",
            },
        )
        assert [r[".id"] for r in ours(await client.get_ipsec_policies())] == [bypass[".id"]]

        # Enabled and dropping, but not FreeSDN's traffic: applied.
        await apply(
            "ipsec.policy",
            "create",
            {
                "src-address": mine,
                "dst-address": TEST_NET,
                "action": "discard",
                "comment": f"{GUARD}-testnet",
            },
        )
        rows = ours(await client.get_ipsec_policies())
        assert [(r.get("action"), r.get("disabled"), r.get("dst-address")) for r in rows] == [
            ("none", "false", LAB_NET),
            ("discard", "false", TEST_NET),
        ]
        assert not any(r.get("invalid") == "true" for r in rows)

        await apply("ipsec.policy", "delete", target=rows[1][".id"])
        await apply("ipsec.policy", "delete", target=bypass[".id"])
        assert not ours(await client.get_ipsec_policies())
    finally:
        for row in reversed(ours(await client.get_ipsec_policies())):
            await client.delete("/ip/ipsec/policy", row[".id"], force=True)
        for row in await client.get("/system/scheduler"):
            if row.get("name") == GUARD:
                await client.delete("/system/scheduler", row[".id"], force=True)
    assert await _ipsec_ids(client) == before


SCENARIOS: list[tuple[str, Callable[[Any, Apply, Any], Awaitable[None]]]] = [
    ("l2tp_server", l2tp_server_scenario),
    ("pptp_server", pptp_server_scenario),
    ("ipsec", ipsec_scenario),
    ("ipsec_guard", ipsec_guard_scenario),
]


@pytest.mark.parametrize(("name", "scenario"), SCENARIOS, ids=[n for n, _ in SCENARIOS])
async def test_vpn_staged_writes_replay(name: str, scenario: Any) -> None:
    require_lab_write_target()
    with use_cassette(f"mikrotik/write_vpn_{name}_staged", verify_ssl=False):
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
            svc._resolve_controller_or_gateway = AsyncMock(return_value=SimpleNamespace())
            svc._get_client = AsyncMock(return_value=client)

            # The guard's two addresses, from the router itself (recorded): the address on
            # the port FreeSDN comes in through, and the open API sessions' addresses.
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
                    feature=f"mikrotik.vpn.{feature}",
                    operation=operation,
                    payload=payload if payload is not None else {},
                    target_id=target,
                )
                svc.prepare_staged_change(
                    feature=change.feature,
                    operation=operation,
                    payload=change.payload,
                    target_id=target,
                )
                return await svc.build_applier(change)(change)

            with apply_window():
                await scenario(client, apply, svc)
