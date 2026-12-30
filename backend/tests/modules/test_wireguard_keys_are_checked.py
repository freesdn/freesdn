# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1713: a WireGuard key that is none is refused before it is stored or sent.

OPNsense took a peer whose public key was any text, and after the next start of its
WireGuard no peer was listed any more, the good ones neither. A key is 32 bytes in base64.
An edit may still send back the key that the device has, so that the rest of an old peer can
be changed, and no refusal repeats the key.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.base import AdapterResult
from app.modules.firewall import gateway_api
from app.modules.firewall.schemas import WireGuardPeerRequest
from app.services.adapter_mikrotik_vpn import GatewayMikrotikVpnService
from app.services.adapter_omada_vpn import GatewayVPNService
from app.services.adapter_opnsense_vpn import GatewayOpnsenseVpnService
from app.services.adapter_unifi_vpn import GatewayUniFiVpnService
from tests.modules.test_gateway_writes_staged import gw, mode  # noqa: F401

KEY = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
#: Any text; one character short; 31 bytes; and bits that no tool of WireGuard writes.
BAD = ["nonsense", KEY[1:], "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ==", KEY[:-2] + "F="]


def _user(gw: Any) -> Any:  # noqa: F811
    return SimpleNamespace(id=gw.user.id, organization_id=gw.org.id)


async def _create(gw: Any, **fields: Any) -> Any:  # noqa: F811
    body = WireGuardPeerRequest(**{"name": "laptop", "tunnel_address": "192.0.2.2/32", **fields})
    return await gateway_api.create_wireguard_peer(gw.row.id, body, _user(gw), gw.svc)


async def _edit(gw: Any, **fields: Any) -> Any:  # noqa: F811
    body = WireGuardPeerRequest(**{"name": "laptop", **fields})
    return await gateway_api.update_wireguard_peer(gw.row.id, "v-1", body, _user(gw), gw.svc)


def _written(gw: Any) -> list[Any]:  # noqa: F811
    return [args for name, args, _kw in gw.box.calls if not name.startswith("get_")]


@pytest.mark.parametrize("key", BAD)
async def test_a_gateway_peer_with_a_bad_key_is_refused(gw, mode, key: str) -> None:  # noqa: F811
    for sent in ({"public_key": key}, {"public_key": KEY, "preshared_key": key}):
        for write in (_create, _edit):
            with pytest.raises(HTTPException) as caught:
                await write(gw, **sent)
            assert caught.value.status_code == 422
            assert key not in str(caught.value.detail)
    assert _written(gw) == []


async def test_a_new_peer_needs_its_public_key(gw, mode) -> None:  # noqa: F811
    with pytest.raises(HTTPException) as caught:
        await _create(gw)
    assert caught.value.status_code == 422
    assert _written(gw) == []


async def test_a_good_key_is_sent_without_the_space_around_it(gw, mode) -> None:  # noqa: F811
    await _create(gw, public_key=f" {KEY} ", preshared_key=f"{KEY}\n")
    ((sent,),) = _written(gw)
    assert (sent["pubkey"], sent["psk"]) == (KEY, KEY)


async def test_an_old_peer_can_still_be_edited(gw, mode) -> None:  # noqa: F811
    await _edit(gw, keepalive=30)
    gw.box.answer = AdapterResult.ok({"peers": [{"id": "v-1", "public_key": "nonsense"}]})
    await _edit(gw, public_key="nonsense", keepalive=25)
    assert [body["keepalive"] for _id, body in _written(gw)] == ["30", "25"]


# ─── staged changes ──────────────────────────────────────────────────────────

SERVICES = {
    "opnsense": GatewayOpnsenseVpnService,
    "mikrotik": GatewayMikrotikVpnService,
    "unifi": GatewayUniFiVpnService,
    "omada": GatewayVPNService,
}


def _staging(vendor: str, rows: list[dict[str, Any]]) -> Any:
    """The vendor's service on a controller that holds ``rows``; what it stages is kept."""
    svc = SERVICES[vendor](SimpleNamespace())  # type: ignore[arg-type]
    ctrl = SimpleNamespace(id=uuid4(), controller_type=vendor, name="edge", host="192.0.2.1")
    svc._get_controller = svc._resolve_controller_or_gateway = AsyncMock(return_value=ctrl)
    peers = {"rows": rows} if vendor == "opnsense" else rows
    device = SimpleNamespace(
        get_wireguard_peers=AsyncMock(return_value=peers),
        get_wireguard_servers=AsyncMock(return_value={"rows": rows}),
        get_wireguard_interfaces=AsyncMock(return_value=rows),
        list_vpn_networks=AsyncMock(return_value=rows),
    )
    svc._get_client = svc._get_adapter = AsyncMock(return_value=device)
    svc.refuse_lockout = AsyncMock()
    svc.staging = SimpleNamespace(stage_change=AsyncMock(return_value="staged"))
    return svc


async def _stage(svc: Any, feature: str, operation: str, payload: dict[str, Any]) -> Any:
    return await svc.stage_change(
        feature=feature,
        operation=operation,
        payload=payload,
        controller_id=uuid4(),
        organization_id=uuid4(),
        site_id=None,
        target_id=None if operation == "create" else "x-1",
    )


UNIFI = {"purpose": "vpn-client", "name": "v"}
STAGED = [
    ("opnsense", "opnsense.vpn.wireguard.peer", "pubkey"),
    ("opnsense", "opnsense.vpn.wireguard.peer", "psk"),
    ("opnsense", "opnsense.vpn.wireguard.server", "privkey"),
    ("mikrotik", "mikrotik.vpn.wireguard.peer", "public-key"),
    ("mikrotik", "mikrotik.vpn.wireguard.peer", "preshared-key"),
    ("mikrotik", "mikrotik.vpn.wireguard.interface", "private-key"),
    ("omada", "vpn.wireguard.peer", "publicKey"),
    ("omada", "vpn.wireguard.interface", "privateKey"),
    ("unifi", "unifi.vpn", "wireguard_client_peer_public_key"),
]


def _named(feature: str, operation: str) -> str:
    return f"{feature}.{operation}" if feature == "unifi.vpn" else feature


@pytest.mark.parametrize("operation", ["create", "update"])
@pytest.mark.parametrize(("vendor", "feature", "field"), STAGED)
async def test_a_bad_key_is_not_staged(
    vendor: str, feature: str, field: str, operation: str
) -> None:
    svc = _staging(vendor, [{"id": "x-1", field: KEY}])
    for key in BAD:
        payload = {**(UNIFI if vendor == "unifi" else {}), field: key}
        with pytest.raises(HTTPException) as caught:
            await _stage(svc, _named(feature, operation), operation, payload)
        assert caught.value.status_code == 422
        assert field in caught.value.detail and key not in caught.value.detail
    svc.staging.stage_change.assert_not_awaited()

    good = {**(UNIFI if vendor == "unifi" else {}), field: KEY}
    assert await _stage(svc, _named(feature, operation), operation, good) == "staged"


@pytest.mark.parametrize(("vendor", "feature", "field"), [r for r in STAGED if r[0] != "omada"])
async def test_a_key_the_device_has_may_be_sent_back(vendor: str, feature: str, field: str) -> None:
    svc = _staging(vendor, [{"id": "x-1", field: "nonsense"}])
    payload = {field: "nonsense", "name": "another name"}
    assert await _stage(svc, _named(feature, "update"), "update", payload) == "staged"


ROUTEROS_WORDS = [("preshared-key", "auto"), ("private-key", "auto"), ("private-key", "none")]


@pytest.mark.parametrize("operation", ["create", "update"])
@pytest.mark.parametrize(("field", "word"), ROUTEROS_WORDS)
async def test_a_routeros_peer_takes_the_words_of_the_router(
    field: str, word: str, operation: str
) -> None:
    """Lab router 7.25.3, 2026-12-29: it makes the key itself, or has no private one."""
    svc = _staging("mikrotik", [])
    payload = {"public-key": KEY, field: word}
    assert await _stage(svc, "mikrotik.vpn.wireguard.peer", operation, payload) == "staged"


@pytest.mark.parametrize("operation", ["create", "update"])
@pytest.mark.parametrize(
    ("vendor", "feature", "field", "word"),
    [
        ("mikrotik", "mikrotik.vpn.wireguard.peer", "preshared-key", "none"),
        ("mikrotik", "mikrotik.vpn.wireguard.peer", "public-key", "auto"),
        ("mikrotik", "mikrotik.vpn.wireguard.peer", "public-key", "none"),
        ("mikrotik", "mikrotik.vpn.wireguard.interface", "private-key", "auto"),
        ("opnsense", "opnsense.vpn.wireguard.peer", "psk", "auto"),
        ("opnsense", "opnsense.vpn.wireguard.server", "privkey", "none"),
        ("omada", "vpn.wireguard.interface", "privateKey", "auto"),
    ],
)
async def test_no_other_field_or_vendor_takes_them(
    vendor: str, feature: str, field: str, word: str, operation: str
) -> None:
    svc = _staging(vendor, [])
    with pytest.raises(HTTPException) as caught:
        await _stage(svc, feature, operation, {field: word})
    assert caught.value.status_code == 422
    svc.staging.stage_change.assert_not_awaited()


async def test_an_ipsec_secret_is_no_wireguard_key() -> None:
    svc = _staging("mikrotik", [])
    payload = {"secret": "any text", "psk": "any text"}
    assert await _stage(svc, "mikrotik.vpn.ipsec.identity", "create", payload) == "staged"
