# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""WireGuard writes while WireGuard is switched off on the OPNsense.

On the lab's 26.7, with Enable WireGuard off, a server and a peer made through
FreeSDN were saved ("saved") and no wg interface came up, while FreeSDN said
"WireGuard server created". Every create and update is now refused before
anything is written, on all three paths (gateway page, staged VPN change,
fabric tunnel push), with the box's own fix in the message. Deletes are not.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException

from app.adapters.opnsense import client as client_module
from app.adapters.opnsense.client import (
    NotInEffectError,
    OPNsenseAPIError,
    OPNsenseClient,
    SourceNatModeError,
    WireGuardOffError,
)

SETTINGS = "/api/wireguard/general/get"
WG_ID = "1ad0b6fa-03ab-4c1a-8027-bba3ea29bc09"
# /api/wireguard/general/get as the lab's 26.7 answers it.
OFF = {"general": {"enabled": "0"}}
ON = {"general": {"enabled": "1"}}
MSG = "WireGuard is switched off on this OPNsense. Nothing was written."


@pytest.fixture(autouse=True)
def _writable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: False)


def _client(settings: Any, calls: list[str]) -> OPNsenseClient:
    def answer(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path == SETTINGS:
            if isinstance(settings, httpx.Response):
                return settings
            return httpx.Response(200, json=settings)
        for kind in ("server", "client"):
            # The item a set* changes is read first (setBase creates an unknown id).
            if request.url.path.endswith(f"/get{kind.title()}/{WG_ID}"):
                return httpx.Response(200, json={kind: {"name": "wg"}})
        if "/del" in request.url.path:
            return httpx.Response(200, json={"result": "deleted"})
        return httpx.Response(200, json={"result": "saved", "uuid": WG_ID})

    client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
    client._client = httpx.AsyncClient(
        base_url="https://192.0.2.1", transport=httpx.MockTransport(answer)
    )
    return client


Write = Callable[[OPNsenseClient], Awaitable[Any]]
# Each write and what it sends after reading the switch (an update reads its item
# first).
WRITES: list[tuple[Write, tuple[str, ...]]] = [
    (
        lambda c: c.add_wireguard_server({"name": "wg"}, force=True),
        ("/api/wireguard/server/addServer",),
    ),
    (
        lambda c: c.update_wireguard_server(WG_ID, {"port": "51898"}, force=True),
        (f"/api/wireguard/server/getServer/{WG_ID}", f"/api/wireguard/server/setServer/{WG_ID}"),
    ),
    (
        lambda c: c.add_wireguard_peer({"name": "p"}, force=True),
        ("/api/wireguard/client/addClient",),
    ),
    (
        lambda c: c.update_wireguard_peer(WG_ID, {"keepalive": "30"}, force=True),
        (f"/api/wireguard/client/getClient/{WG_ID}", f"/api/wireguard/client/setClient/{WG_ID}"),
    ),
]


class TestClient:
    @pytest.mark.parametrize(("write", "sent"), WRITES)
    async def test_a_write_while_wireguard_is_off_is_refused(
        self, write: Write, sent: tuple[str, ...]
    ):
        calls: list[str] = []
        with pytest.raises(WireGuardOffError) as refused:
            await write(_client(OFF, calls))
        assert refused.value.status_code == 409
        assert "Nothing was written" in str(refused.value)
        assert "Enable WireGuard" in str(refused.value)
        assert calls == [SETTINGS]

    @pytest.mark.parametrize(("write", "sent"), WRITES)
    async def test_a_write_while_wireguard_is_on_goes_through(
        self, write: Write, sent: tuple[str, ...]
    ):
        calls: list[str] = []
        await write(_client(ON, calls))
        assert calls == [SETTINGS, *sent]

    @pytest.mark.parametrize(
        "settings",
        [
            httpx.Response(404, json={"errorMessage": "Endpoint not found"}),
            {"general": {}},
            {"general": {"enabled": ""}},
            {},
        ],
    )
    async def test_an_opnsense_that_does_not_say_is_not_checked(self, settings: Any):
        calls: list[str] = []
        await _client(settings, calls).add_wireguard_server({"name": "wg"}, force=True)
        assert calls == [SETTINGS, "/api/wireguard/server/addServer"]

    async def test_another_failure_to_read_the_switch_writes_nothing(self):
        calls: list[str] = []
        refused = httpx.Response(403, json={"message": "no privilege"})
        with pytest.raises(OPNsenseAPIError) as caught:
            await _client(refused, calls).add_wireguard_peer({"name": "p"}, force=True)
        assert not isinstance(caught.value, WireGuardOffError)
        assert calls == [SETTINGS]

    async def test_deleting_is_never_refused(self):
        """A server or peer saved while WireGuard was off must stay removable."""
        calls: list[str] = []
        client = _client(OFF, calls)
        await client.delete_wireguard_peer(WG_ID, force=True)
        await client.delete_wireguard_server(WG_ID, force=True)
        assert calls == [
            f"/api/wireguard/client/delClient/{WG_ID}",
            f"/api/wireguard/server/delServer/{WG_ID}",
        ]

    def test_both_refusals_share_one_kind(self):
        """The adapter and the staged services map every such refusal to a 409."""
        assert issubclass(WireGuardOffError, NotInEffectError)
        assert issubclass(SourceNatModeError, NotInEffectError)


def _adapter() -> Any:
    from app.adapters.opnsense.adapter import OPNsenseAdapter

    a = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    a._api = MagicMock()
    refused = AsyncMock(side_effect=WireGuardOffError(MSG, status_code=409))
    for name in (
        "add_wireguard_server",
        "update_wireguard_server",
        "add_wireguard_peer",
        "update_wireguard_peer",
    ):
        setattr(a._api, name, refused)
    a._api.apply_wireguard_changes = AsyncMock()
    return a


@pytest.mark.parametrize(
    "call",
    [
        lambda a: a.create_wireguard_server({"name": "wg"}),
        lambda a: a.update_wireguard_server(WG_ID, {"port": "51898"}),
        lambda a: a.create_wireguard_peer({"name": "p"}),
        lambda a: a.update_wireguard_peer(WG_ID, {"keepalive": "30"}),
    ],
)
async def test_the_gateway_page_says_why_as_a_conflict(call: Any) -> None:
    a = _adapter()
    result = await call(a)
    assert result.success is False
    assert result.error == MSG
    assert result.error_code == "CONFLICT"
    a._api.apply_wireguard_changes.assert_not_awaited()


async def test_the_fabric_push_names_the_refusal() -> None:
    from app.adapters.opnsense.adapter import OPNsenseAdapter

    refused = AsyncMock(side_effect=WireGuardOffError(MSG, status_code=409))
    api = SimpleNamespace(
        add_wireguard_server=refused,
        add_wireguard_peer=refused,
        apply_wireguard_changes=AsyncMock(),
    )
    fake_self = SimpleNamespace(_api=api, _direct_write_force=False, host="192.0.2.1")
    result = await OPNsenseAdapter._push_wireguard(
        fake_self, {"server": {"name": "wg0"}, "peer": {"name": "b"}}
    )
    assert result.success is False
    assert result.error_code == "WIREGUARD_PUSH_FAILED"
    # A refused server stops the peer: one refusal, named.
    assert result.error == f"Server creation failed: {MSG}"
    assert refused.await_count == 1  # the server's; the peer was never sent
    api.apply_wireguard_changes.assert_not_awaited()


@pytest.mark.parametrize(
    ("feature", "operation", "target", "method"),
    [
        ("opnsense.vpn.wireguard.server", "create", None, "add_wireguard_server"),
        ("opnsense.vpn.wireguard.server", "update", WG_ID, "update_wireguard_server"),
        ("opnsense.vpn.wireguard.peer", "create", None, "add_wireguard_peer"),
        ("opnsense.vpn.wireguard.peer", "update", WG_ID, "update_wireguard_peer"),
    ],
)
async def test_a_staged_write_is_a_409_that_says_why(
    feature: str, operation: str, target: str | None, method: str
) -> None:
    from app.services.adapter_opnsense_vpn import GatewayOpnsenseVpnService

    client = MagicMock()
    setattr(client, method, AsyncMock(side_effect=WireGuardOffError(MSG, status_code=409)))
    client.close = AsyncMock(return_value=None)
    svc = GatewayOpnsenseVpnService(MagicMock())
    svc._resolve_controller_or_gateway = AsyncMock(return_value=MagicMock())  # type: ignore[method-assign]
    svc._get_client = AsyncMock(return_value=client)  # type: ignore[method-assign]
    # No tunnel holds the box (the hold: test_vpn_writes_wait_for_tunnel_hold.py).
    svc._held_by_a_tunnel = AsyncMock(return_value=None)  # type: ignore[method-assign]
    change = SimpleNamespace(
        feature=feature,
        operation=operation,
        payload={"name": "wg"},
        target_id=target,
        controller_id=uuid4(),
        organization_id=uuid4(),
    )
    with pytest.raises(HTTPException) as caught:
        await svc.build_applier(change)(change)
    assert caught.value.status_code == 409
    assert caught.value.detail == MSG
    client.close.assert_not_awaited()  # shared with other requests (E220)
