# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A WireGuard instance staged on the OPNsense route gets its key pair at apply time.

OPNsense refuses an instance without a private key (``{'server.privkey': 'A value
is required.'}``, lab 26.7, 2026-12-07). The gateway route made the pair at apply
time; the staged route sent the payload as it was, so a staged instance failed
unless the caller put a private key into the staged change, which FreeSDN stores.
Both routes now share ``wireguard_server_with_keys``.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

from app.adapters.opnsense.adapter import wireguard_server_with_keys
from app.adapters.wireguard_link import wireguard_public_key
from app.services.adapter_opnsense_vpn import GatewayOpnsenseVpnService

INSTANCE = {"enabled": "1", "name": "wg_lab", "port": "51898", "tunneladdress": "198.51.100.65/26"}
KEY = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="


class _Client:
    def __init__(self) -> None:
        self.sent: list[dict[str, Any]] = []

    async def add_wireguard_server(self, server: dict[str, Any], *, force: bool) -> dict[str, Any]:
        assert force is True
        self.sent.append(server)
        # OPNsense's own answer, plus a privkey to prove it never goes back out.
        return {"result": "saved", "uuid": "11111111-2222-4333-8444-555555555555", "privkey": "x"}

    async def close(self) -> None:
        pass


async def _apply(payload: dict[str, Any]) -> tuple[Any, _Client]:
    client = _Client()
    svc = GatewayOpnsenseVpnService.__new__(GatewayOpnsenseVpnService)

    async def resolve(*_a: Any, **_k: Any) -> object:
        return object()

    async def get_client(_ctrl: Any) -> _Client:
        return client

    async def no_tunnel_holds_it(_ctrl: Any) -> None:
        return None  # the hold: test_vpn_writes_wait_for_tunnel_hold.py

    svc._resolve_controller_or_gateway = resolve  # type: ignore[method-assign]
    svc._get_client = get_client  # type: ignore[method-assign]
    svc._held_by_a_tunnel = no_tunnel_holds_it  # type: ignore[method-assign]
    change = SimpleNamespace(
        feature="opnsense.vpn.wireguard.server",
        operation="create",
        payload=payload,
        target_id=None,
        controller_id=uuid4(),
        organization_id=uuid4(),
    )
    made = await svc.build_applier(change)(change)
    return made, client


async def test_a_staged_instance_gets_a_key_pair_at_apply_time() -> None:
    made, client = await _apply(dict(INSTANCE))
    [sent] = client.sent
    assert sent["privkey"] and sent["pubkey"] == wireguard_public_key(sent["privkey"])
    assert {k: sent[k] for k in INSTANCE} == INSTANCE
    assert made["public_key"] == sent["pubkey"]
    assert "privkey" not in made


async def test_a_staged_private_key_is_sent_as_given() -> None:
    made, client = await _apply({**INSTANCE, "privkey": KEY, "pubkey": "given"})
    [sent] = client.sent
    assert (sent["privkey"], sent["pubkey"]) == (KEY, "given")
    assert made["public_key"] == "given" and "privkey" not in made


def test_the_staged_change_keeps_no_key() -> None:
    staged = dict(INSTANCE)
    body, public_key = wireguard_server_with_keys(staged)
    assert "privkey" not in staged and "pubkey" not in staged
    assert body["pubkey"] == public_key
