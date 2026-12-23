# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An edit of a WireGuard peer leaves it on its server.

OPNsense keeps the link in the server and takes a peer off every server that the peer's
change does not name (``ClientController::setClientAction``, read on the lab's 26.7). The
gateway page sends the changed fields only: with a new allowed address the peer was gone
from the running tunnel, and the page said it was updated.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from app.adapters.opnsense import client as client_module
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import OPNsenseAPIError, OPNsenseClient

PEER = "0e9d8c7b-6a5f-4e3d-9c2b-1a0f9e8d7c6b"
HOME = "1c1f0a52-9d3e-4b7a-8e21-5f4d3c2b1a09"
BRANCH = "2c1f0a52-9d3e-4b7a-8e21-5f4d3c2b1a09"


@pytest.fixture(autouse=True)
def _writable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: False)


class _Box:
    """OPNsense's part: the servers and their peers, WireGuard switched on."""

    def __init__(self, *on: str) -> None:
        self.servers = {uuid: [PEER] if uuid in on else [] for uuid in (HOME, BRANCH)}
        self.peer: dict[str, Any] = {"name": "laptop", "tunneladdress": "192.0.2.130/32"}
        self.sent: list[dict[str, Any]] = []
        self.links: Callable[[], Any] | None = None  # another answer of the getter

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/wireguard/general/get":
            return httpx.Response(200, json={"general": {"enabled": "1"}})
        if path == "/api/wireguard/service/reconfigure":
            return httpx.Response(200, json={"result": "ok"})
        if path == f"/api/wireguard/client/getClient/{PEER}":
            links = {
                uuid: {"value": uuid[:4], "selected": int(PEER in peers)}
                for uuid, peers in self.servers.items()
            }
            held = self.peer | {"servers": self.links() if self.links else links}
            return httpx.Response(200, json={"client": held})
        assert path == f"/api/wireguard/client/setClient/{PEER}", path
        change = json.loads(request.content)["client"]
        self.sent.append(change)
        named = [uuid for uuid in str(change.get("servers") or "").split(",") if uuid]
        for uuid in self.servers:
            self.servers[uuid] = [PEER] if uuid in named else []
        self.peer |= {key: value for key, value in change.items() if key != "servers"}
        return httpx.Response(200, json={"result": "saved"})

    def on(self) -> list[str]:
        return [uuid for uuid, peers in self.servers.items() if PEER in peers]

    def client(self) -> OPNsenseClient:
        client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
        client._client = httpx.AsyncClient(
            base_url="https://192.0.2.1", transport=httpx.MockTransport(self)
        )
        return client


@pytest.mark.parametrize("on", [(HOME,), (HOME, BRANCH), ()], ids=["one", "two", "none"])
async def test_an_edit_that_names_no_server_leaves_the_peer_where_it_is(
    on: tuple[str, ...],
) -> None:
    box = _Box(*on)
    change = {"tunneladdress": "192.0.2.131/32"}
    await box.client().update_wireguard_peer(PEER, change, force=True)
    assert box.on() == list(on)
    assert box.peer["tunneladdress"] == "192.0.2.131/32"
    assert change == {"tunneladdress": "192.0.2.131/32"}  # the caller's own stays as it was


async def test_the_adapter_edit_leaves_the_peer_on_its_server() -> None:
    """The way of the gateway page and of a staged change."""
    box = _Box(HOME)
    adapter = OPNsenseAdapter("192.0.2.1", "owned", "synthetic", verify_ssl=True)
    adapter._api = box.client()
    result = await adapter.update_wireguard_peer(PEER, {"keepalive": "30"})
    assert result.success, result.error
    assert box.on() == [HOME]


@pytest.mark.parametrize(("named", "then"), [(BRANCH, [BRANCH]), ("", [])], ids=["moved", "off"])
async def test_an_edit_that_names_its_server_is_sent_as_it_is(named: str, then: list[str]) -> None:
    box = _Box(HOME)
    await box.client().update_wireguard_peer(PEER, {"servers": named}, force=True)
    assert box.sent == [{"servers": named}]
    assert box.on() == then


@pytest.mark.parametrize(
    "links",
    [7, None, "", HOME, [HOME], {HOME: "home"}, {HOME: {"value": "home"}}, {HOME: {"selected": 2}}],
)
async def test_a_link_in_an_unknown_form_changes_nothing(links: Any) -> None:
    """Read as "on no server", it would take the peer off its server."""
    box = _Box(HOME)
    box.links = lambda: links
    with pytest.raises(OPNsenseAPIError, match="nothing was changed"):
        await box.client().update_wireguard_peer(PEER, {"keepalive": "30"}, force=True)
    assert box.sent == []
    assert box.on() == [HOME]


@pytest.mark.parametrize(
    ("links", "sent"),
    [
        ([], ""),  # no server on the box
        ({HOME: {"selected": "1"}, BRANCH: {"selected": "0"}}, HOME),
        ({HOME: {"selected": False}, BRANCH: {"selected": True}}, BRANCH),
    ],
    ids=["no-server-on-the-box", "strings", "booleans"],
)
async def test_the_known_forms_of_the_link(links: Any, sent: str) -> None:
    box = _Box(HOME)
    box.links = lambda: links
    await box.client().update_wireguard_peer(PEER, {"keepalive": "30"}, force=True)
    assert box.sent == [{"keepalive": "30", "servers": sent}]
