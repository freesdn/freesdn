# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E258: a site-to-site tunnel and the VLAN page's delete ask before they end FreeSDN's way in.

A push of a tunnel took the side an earlier push made off the MikroTik first, its peers and
then its interface, and a teardown takes it off for good. When FreeSDN reaches the router
through that very tunnel, the connection ended midway: the old side was gone, the new one
was never made, and the router was out of reach. A push changes the side in place now
(E762), and new keys on one side end the tunnel all the same. The VLAN page's delete by tag
fell through to the VLAN interface with that tag and its addresses, FreeSDN's own among them.

Both go through the judge a staged change of the router goes through: a sure end is refused,
a possible one is the 409 ``confirmation_required`` that ``confirmed=true`` answers.

The routes, the services, the staging ledger and the MikroTik adapter are the real ones; the
routers are rows in memory (``test_mikrotik_reach``). FreeSDN comes in from 198.51.100.7.
"""

from __future__ import annotations

import asyncio
import copy
import time
from collections.abc import AsyncIterator, Callable
from datetime import timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI, HTTPException
from sqlalchemy import select

import app.core.runtime_flags as rf
import app.services.adapter_factory as adapter_factory
import app.services.adapter_mikrotik_reach as reach
import app.services.adapter_mikrotik_vpn as mikrotik_vpn
from app.adapters._response_limits import ResponseTooLargeError
from app.adapters.exceptions import AdapterTimeoutError
from app.adapters.mikrotik import wireguard
from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.mikrotik.client import MikroTikAPIError
from app.adapters.pfsense import client as pfsense_client
from app.adapters.pfsense.adapter import PfSenseAdapter
from app.adapters.wireguard_link import side_name, tunnel_side, wireguard_public_key
from app.api.v1.deps import get_db
from app.api.v1.endpoints import network
from app.api.v1.endpoints import vpn as vpn_api
from app.api.v1.endpoints import vpn_orchestration as tunnels_api
from app.core.dependencies import CurrentUser, get_current_active_user, get_current_user
from app.core.middleware import setup_exception_handlers
from app.db import get_session
from app.db.models import Controller
from app.models.core import Organization, Site, User, UserRole
from app.models.devices import Device
from app.models.staging import AdapterPendingChange
from app.models.vpn import SiteToSiteTunnel
from app.modules.network.models import Network
from app.services import vlan_records
from app.services.vpn_key_exchange import VPNKeyExchangeService
from app.services.vpn_orchestration import (
    VPNOrchestrationService,
    push_payload,
    side_identity,
)
from tests.adapters.test_firewall_tunnel_in_place import _PfSense
from tests.services.test_mikrotik_reach import Router, _behind_a_vlan, _by, _may_not_read

HOSTS = ("192.0.2.1", "192.0.2.2")


class _Box(Router):
    """A router as the adapter talks to it."""

    def __init__(self, host: str) -> None:
        super().__init__()
        self.host = host

    async def connect(self) -> None: ...

    async def close(self) -> None: ...

    async def get_system_resource(self) -> dict[str, Any]:
        return {"version": "7.25.3 (stable)"}

    async def get_ip_addresses(self) -> list[dict[str, Any]]:
        return [
            {".id": "*1", "address": f"{self.host}/24", "interface": "ether1"},
            {".id": "*2", "address": "10.0.0.1/24", "interface": "bridge"},
        ]

    async def get(self, path: str, *_args: Any, **_kw: Any) -> list[dict[str, Any]]:
        return {
            "/interface/wireguard": self.tunnels,
            "/interface/wireguard/peers": self.peers,
        }[path]

    def names(self) -> list[str]:
        return [name for name, _args in self.writes]

    def _sent(self, name: str, args: tuple[Any, ...]) -> None:
        super()._sent(name, args)
        verb, _, menu = name.partition("_wireguard_")
        if not menu:
            return
        rows = self.peers if menu == "peer" else self.tunnels
        if verb == "add":
            row: dict[str, Any] = {".id": "*99"}
            rows.append(row)
        else:
            [row] = [held for held in rows if held[".id"] == args[0]]
        if verb == "delete":
            rows.remove(row)
            return
        row.update(args[-1])
        if "private-key" in args[-1]:
            row["public-key"] = wireguard_public_key(row["private-key"])


@pytest_asyncio.fixture
async def lab(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[SimpleNamespace]:
    """Two sites with a MikroTik each, a WireGuard tunnel between them that was pushed, and
    a VLAN with the tag 99."""
    boxes = {host: _Box(host) for host in HOSTS}

    def get_adapter(controller_type: str = "", *, host: str = "", **_kw: Any) -> MikroTikAdapter:
        assert controller_type == "mikrotik"
        made = MikroTikAdapter(host=host, username="freesdn", password="", port=443)
        made._api = boxes[host]  # type: ignore[assignment]
        return made

    monkeypatch.setattr(adapter_factory, "get_adapter", get_adapter)
    monkeypatch.setattr(network, "get_adapter", get_adapter)
    monkeypatch.setattr(mikrotik_vpn, "_local_source_toward", lambda _router: None)
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)

    org = Organization(name="lockout", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    sites = [Site(name=f"s{n}", slug=uuid4().hex, organization_id=org.id) for n in (0, 1)]
    db_session.add_all(sites)
    await db_session.flush()
    controllers = [
        Controller(
            name=f"router {n}",
            site_id=site.id,
            controller_type="mikrotik",
            host=HOSTS[n],
            port=443,
        )
        for n, site in enumerate(sites)
    ]
    db_session.add_all(controllers)
    await db_session.flush()
    gateways = [
        Device(
            name=f"gw{n}",
            site_id=sites[n].id,
            controller_id=controllers[n].id,
            device_type="gateway",
            mac_address=f"aa:bb:cc:00:02:0{n}",
            status="online",
        )
        for n in (0, 1)
    ]
    vlan = Network(site_id=sites[0].id, name="mgmt", vlan_id=99)
    vlan_records.mark(vlan, vlan_records.CREATED)
    user = User(
        id=uuid4(),
        organization_id=org.id,
        email=f"{uuid4()}@example.invalid",
        username=uuid4().hex,
        hashed_password="not-a-login",
        role=UserRole.ORG_ADMIN,
        is_active=True,
    )
    db_session.add_all([*gateways, vlan, user])
    await db_session.flush()
    tunnel = SiteToSiteTunnel(
        organization_id=org.id,
        site_a_id=sites[0].id,
        site_b_id=sites[1].id,
        gateway_a_device_id=gateways[0].id,
        gateway_b_device_id=gateways[1].id,
        status="active",
        config_a={},
        config_b={},
    )
    db_session.add(tunnel)
    await db_session.flush()
    await VPNKeyExchangeService(db_session).generate_s2s_wireguard_config(
        tunnel_id=tunnel.id,
        org_id=org.id,
        site_a_endpoint="203.0.113.1",
        site_b_endpoint="203.0.113.2",
        site_a_subnets=["10.1.0.0/24", "198.51.100.0/24"],
        site_b_subnets=["10.2.0.0/24"],
    )
    tunnel.status = "active"
    await db_session.commit()

    side = side_name(str(tunnel.id))
    for box in boxes.values():
        box.tunnels.append({".id": "*20", "name": side, "listen-port": "51820"})
        box.interfaces.append({".id": "*20", "name": side, "type": "wg"})
        box.peers.append(
            {
                ".id": "*21",
                "name": "other site",
                "interface": side,
                "comment": side,
                "allowed-address": "10.1.0.0/24,198.51.100.0/24",
                "endpoint-address": "203.0.113.1",
            }
        )

    async def session() -> AsyncIterator[Any]:
        try:
            yield db_session
            await db_session.commit()
        except Exception:
            await db_session.rollback()
            await db_session.refresh(user)  # the next request signs in with it
            raise

    app = FastAPI()
    setup_exception_handlers(app)
    app.include_router(network.router, prefix="/network")
    app.include_router(vpn_api.router, prefix="/vpn")
    app.include_router(tunnels_api.router, prefix="/orchestration")
    for dependency in (get_session, get_db):
        app.dependency_overrides[dependency] = session
    for who in (get_current_user, get_current_active_user):
        app.dependency_overrides[who] = lambda: CurrentUser(user, ["*"])
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        yield SimpleNamespace(
            client=client,
            a=boxes[HOSTS[0]],
            b=boxes[HOSTS[1]],
            tunnel=tunnel,
            tunnel_id=str(tunnel.id),
            side=side,
            vlan=vlan,
            vlan_id=str(vlan.id),
            db=db_session,
        )


def _through_the_tunnel(box: _Box, side: str) -> None:
    """FreeSDN's network is on the other side of the tunnel."""
    box.routes.append(
        {
            ".id": "*4",
            "dst-address": "198.51.100.0/24",
            "gateway": side,
            "immediate-gw": side,
            "distance": "1",
            "active": "true",
        }
    )


async def _act(lab: SimpleNamespace, what: str, **params: str) -> httpx.Response:
    if what == "teardown":
        url = f"/orchestration/tunnels/{lab.tunnel_id}"
        return await lab.client.delete(url, params=params)
    if what == "reprovision":
        url = f"/orchestration/tunnels/{lab.tunnel_id}/action"
        return await lab.client.post(url, params=params, json={"action": "reprovision"})
    url = f"/vpn/tunnels/{lab.tunnel_id}/push-config/{what[-1]}"
    return await lab.client.post(url, params=params)


def _made(reply: httpx.Response) -> None:
    """The change was made; a teardown answers with nothing then."""
    assert reply.is_success, reply.text
    assert reply.status_code == 204 or reply.json()["success"] is True, reply.text


def _done(what: str) -> str:
    return f"{'delete' if what == 'teardown' else 'update'}_wireguard_interface"


#: Every way to take a side off its router, or to give it new keys.
WAYS = ("teardown", "reprovision", "push side a", "push side b")


@pytest.mark.parametrize("confirmed", ["false", "true"])
@pytest.mark.parametrize("what", WAYS)
async def test_the_tunnel_freesdn_comes_in_by_is_not_taken_off(
    lab: SimpleNamespace, what: str, confirmed: str
) -> None:
    """E258: FreeSDN is at side a's site and reaches side b's router through the tunnel. No
    side is touched, the one that is not its way in neither: that ends the tunnel too."""
    _through_the_tunnel(lab.b, lab.side)
    reply = await _act(lab, what, confirmed=confirmed)
    assert lab.a.writes == [] and lab.b.writes == []
    assert reply.status_code == (409 if what == "reprovision" else 200), reply.text
    assert "FreeSDN at 198.51.100.7 reaches this router through" in reply.text, reply.text
    assert "ide b" in reply.text
    assert "confirmation_required" not in reply.text and "confirmed=true" not in reply.text
    if what == "teardown":
        assert reply.json()["record_kept"] is True
    elif what != "reprovision":
        assert reply.json()["success"] is False
    await lab.db.refresh(lab.tunnel)
    assert lab.tunnel.status == "active", "nothing was touched, so the status stays"


@pytest.mark.parametrize("what", WAYS)
async def test_a_tunnel_it_may_come_in_by_is_asked_about(lab: SimpleNamespace, what: str) -> None:
    """E258: side b's router does not say who is signed in."""
    _may_not_read(lab.b)
    reply = await _act(lab, what)
    assert reply.status_code == 409, reply.text
    error = reply.json()["error"]
    assert error["type"] == "confirmation_required", reply.text
    assert "This could cut FreeSDN off from the router of side b: " in error["message"]
    assert "send it again with confirmed=true" in error["message"]
    assert lab.a.writes == [] and lab.b.writes == []
    await lab.db.refresh(lab.tunnel)
    assert lab.tunnel.status == "active"

    # E1001: sent again with the parameter the answer names.
    reply = await _act(lab, what, **{error["confirm_with"]: "true"})
    _made(reply)
    written = lab.a if what == "push side a" else lab.b
    assert _done(what) in written.names()


@pytest.mark.parametrize("what", WAYS)
async def test_a_side_that_does_not_answer_is_asked_about(
    lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    """E686: a side whose router did not answer was left out of the check, and new keys on
    the other side took the tunnel down that FreeSDN reaches it through. A push to the other
    side goes on once that is confirmed; what writes the silent side cannot."""

    async def silent(*_args: Any, **_kw: Any) -> Any:
        raise httpx.ConnectTimeout("no answer")

    for read in ("get_wireguard_peers", "get_wireguard_interfaces", "get", "get_system_resource"):
        monkeypatch.setattr(lab.b, read, silent, raising=False)
    reply = await _act(lab, what)
    assert reply.status_code == 409, reply.text
    error = reply.json()["error"]
    assert error["type"] == "confirmation_required", reply.text
    assert "This could cut FreeSDN off from the router of side b: " in error["message"]
    assert "FreeSDN could not read that router (" in error["message"]
    assert "whether it reaches it through this tunnel" in error["message"]
    assert lab.a.writes == [] and lab.b.writes == []

    reply = await _act(lab, what, confirmed="true")
    assert lab.b.writes == [], reply.text
    if what == "push side a":
        _made(reply)
        assert "update_wireguard_interface" in lab.a.names()
    else:
        assert reply.json()["success"] is False, reply.text
        assert lab.a.writes == []


async def _silent(*_args: Any, **_kw: Any) -> Any:
    """What the real client raises for a read without an answer."""
    raise AdapterTimeoutError("no answer from 192.0.2.2") from httpx.ReadTimeout("")


async def _server_error(*_args: Any, **_kw: Any) -> Any:
    raise MikroTikAPIError("Internal Server Error", error_code=500)


def _does_not_say(
    lab: SimpleNamespace, box: _Box, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    """The router does not answer one read of the check, answers it with an error, or does
    not answer the first one, on which all of it hangs."""
    if how != "all of it":
        read = _silent if how == "one read" else _server_error
        monkeypatch.setattr(box, "get_active_sessions", read, raising=False)
        return
    service = mikrotik_vpn.GatewayMikrotikVpnService
    first = service._management_address

    async def address(self: Any, client: Any) -> Any:
        return await (_silent() if client is box else first(self, client))

    monkeypatch.setattr(service, "_management_address", address)


HOW = ("one read", "an error", "all of it")


@pytest.mark.parametrize("how", HOW)
@pytest.mark.parametrize("what", WAYS)
async def test_a_confirmed_end_is_refused_while_the_router_does_not_say(
    lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, what: str, how: str
) -> None:
    """E692: a sure end is refused, confirmed or not. When side b's router did not answer
    what tells whether it is one, the confirmed change went ahead. A push to the other side
    goes on, as with a router that does not answer at all."""
    _through_the_tunnel(lab.b, lab.side)
    _does_not_say(lab, lab.b, monkeypatch, how)
    reply = await _act(lab, what)
    assert reply.status_code == 409, reply.text
    assert reply.json()["error"]["type"] == "confirmation_required", reply.text

    reply = await _act(lab, what, confirmed="true")
    assert lab.b.writes == [], reply.text
    if what == "push side a":
        _made(reply)
        return
    assert lab.a.writes == [], reply.text
    assert "so it cannot rule out that this surely cuts it off" in reply.text, reply.text
    assert "confirmation_required" not in reply.text
    await lab.db.refresh(lab.tunnel)
    assert lab.tunnel.status == "active", "nothing was touched, so the status stays"


async def test_a_push_is_not_undone_while_the_router_does_not_say(
    lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E692: side b refuses its push, so side a's, which that push made, is taken off again.
    By then side a's router does not answer what tells whether FreeSDN comes in by the
    tunnel."""
    _drop_side(lab.a, lab.side)

    async def refused(*_args: Any, **_kw: Any) -> Any:
        _through_the_tunnel(lab.a, lab.side)
        monkeypatch.setattr(lab.a, "get_active_sessions", _silent, raising=False)
        lab.a.writes.clear()
        raise MikroTikAPIError("no such item", error_code=400)

    monkeypatch.setattr(lab.b, "update_wireguard_peer", refused, raising=False)
    reply = await _act(lab, "reprovision")
    assert reply.json()["success"] is False, reply.text
    assert [row["name"] for row in lab.a.tunnels].count(lab.side) == 1
    assert lab.a.writes == [], reply.text
    await lab.db.refresh(lab.tunnel)
    assert "so it cannot rule out that this surely cuts it off" in lab.tunnel.error_message


def _drop_side(box: _Box, side: str) -> None:
    box.tunnels[:] = [row for row in box.tunnels if row.get("name") != side]
    box.peers[:] = [row for row in box.peers if row.get("interface") != side]


def _as_pushed(lab: SimpleNamespace) -> None:
    """Both routers have what the last push sent, and the keys of the interfaces."""
    for box, config in ((lab.a, lab.tunnel.config_a), (lab.b, lab.tunnel.config_b)):
        side = tunnel_side(push_payload(config, lab.tunnel_id))
        [interface] = [row for row in box.tunnels if row["name"] == lab.side]
        interface.update(wireguard.interface_body(side), **{"public-key": side.public_key})
        box.peers[-1].update(wireguard.peer_body(side))


def _has_the_keys(lab: SimpleNamespace, *, theirs: str | None = None) -> None:
    """Side b's router has the keys of the last push."""
    [row for row in lab.b.tunnels if row["name"] == lab.side][0]["public-key"] = (
        lab.tunnel.config_a["peer_public_key"]
    )
    lab.b.peers[-1]["public-key"] = theirs or lab.tunnel.config_b["peer_public_key"]


async def _new_config(lab: SimpleNamespace) -> None:
    """New keys, and FreeSDN's network is not one of the tunnel's any more."""
    await VPNKeyExchangeService(lab.db).generate_s2s_wireguard_config(
        tunnel_id=lab.tunnel.id,
        org_id=lab.tunnel.organization_id,
        site_a_endpoint="203.0.113.1",
        site_b_endpoint="203.0.113.2",
        site_a_subnets=["10.1.0.0/24"],
        site_b_subnets=["10.2.0.0/24"],
    )
    await lab.db.commit()


async def test_a_push_to_one_side_with_the_same_keys_asks(lab: SimpleNamespace) -> None:
    """E691: FreeSDN reaches side b's router through the tunnel. Side a pushed again with the
    keys side b has takes it down for a moment only; that was refused as its end."""
    _through_the_tunnel(lab.b, lab.side)
    _has_the_keys(lab)
    reply = await _act(lab, "push side a")
    assert reply.status_code == 409, reply.text
    error = reply.json()["error"]
    assert error["type"] == "confirmation_required", reply.text
    assert "This could cut FreeSDN off from the router of side b: " in error["message"]
    assert "the tunnel keeps its keys, so it should come back" in error["message"]
    assert "would cut FreeSDN off" not in error["message"]
    assert lab.a.writes == [] and lab.b.writes == []

    _made(await _act(lab, "push side a", confirmed="true"))
    assert "update_wireguard_peer" in lab.a.names()
    assert lab.b.writes == []


@pytest.mark.parametrize("what", ["reprovision", "push side a", "push side b"])
async def test_a_push_that_changes_nothing_asks_nothing(lab: SimpleNamespace, what: str) -> None:
    """E762: a repeated push took both sides off and made them anew, and was refused when
    FreeSDN comes in by the tunnel. Both routers have it all."""
    _through_the_tunnel(lab.b, lab.side)
    _as_pushed(lab)
    _made(await _act(lab, what))
    assert lab.a.writes == [] and lab.b.writes == []


@pytest.mark.parametrize("side", ["a", "b"])
async def test_another_port_is_asked_about(lab: SimpleNamespace, side: str) -> None:
    """E762: only the port of one side differs, and the tunnel FreeSDN comes in by keeps its
    keys. That is asked about, and nothing but the port is sent."""
    _through_the_tunnel(lab.b, lab.side)
    _as_pushed(lab)
    box = getattr(lab, side)
    [row] = [row for row in box.tunnels if row["name"] == lab.side]
    port, row["listen-port"] = row["listen-port"], "13231"
    reply = await _act(lab, "reprovision")
    assert reply.status_code == 409, reply.text
    error = reply.json()["error"]
    assert error["type"] == "confirmation_required", reply.text
    said = "This could cut FreeSDN off from the router of side b: a push changes the tunnel. "
    assert said in error["message"]
    assert lab.a.writes == [] and lab.b.writes == []

    _made(await _act(lab, "reprovision", confirmed="true"))
    assert box.writes == [("update_wireguard_interface", (row[".id"], {"listen-port": port}))]
    assert (lab.a if side == "b" else lab.b).writes == []


@pytest.mark.parametrize(
    ("by_hand", "says", "not_said"),
    [
        (
            {"allowed-address": "10.1.0.0/24,198.51.100.0/24"},
            "which does not carry it with the new allowed addresses",
            "it should come back",
        ),
        ({"endpoint-address": "203.0.113.99"}, "reaches this router through", "it should come"),
        ({}, "the tunnel keeps its keys, so it should come back", "allowed addresses"),
    ],
)
async def test_a_push_says_when_freesdn_may_not_come_back(
    lab: SimpleNamespace, by_hand: dict[str, str], says: str, not_said: str
) -> None:
    """E762 review: FreeSDN reaches side b's router by a network somebody added to its peer
    there, and the push takes it off again. Side a changes too, and all that was said is that
    the tunnel should come back: with the yes to that, FreeSDN stayed out."""
    if "allowed-address" in by_hand:
        await _new_config(lab)
    _through_the_tunnel(lab.b, lab.side)
    _as_pushed(lab)
    lab.b.peers[-1].update(by_hand)
    [row] = [row for row in lab.a.tunnels if row["name"] == lab.side]
    row["listen-port"] = "13231"
    reply = await _act(lab, "reprovision")
    assert reply.status_code == 409, reply.text
    error = reply.json()["error"]
    assert error["type"] == "confirmation_required", reply.text
    assert "This could cut FreeSDN off from the router of side b: " in error["message"]
    assert says in error["message"] and not_said not in error["message"]
    assert lab.a.writes == [] and lab.b.writes == []

    _made(await _act(lab, "reprovision", confirmed="true"))
    assert lab.a.names() == ["update_wireguard_interface"]
    assert lab.b.names() == ["update_wireguard_peer"] * len(by_hand)


async def test_a_side_switched_off_is_asked_about_when_it_brings_a_route_back(
    lab: SimpleNamespace,
) -> None:
    """E762, E713: a push switches the side on again, and with it the route to FreeSDN's
    network through the tunnel, which side a's router does not use now."""
    _as_pushed(lab)
    [row] = [row for row in lab.a.tunnels if row["name"] == lab.side]
    [listed] = [row for row in lab.a.interfaces if row["name"] == lab.side]
    row["disabled"] = listed["disabled"] = "true"
    lab.a.routes.append(
        {".id": "*9", "dst-address": "198.51.100.0/24", "gateway": lab.side, "distance": "1"}
    )
    reply = await _act(lab, "push side a")
    assert reply.status_code == 409, reply.text
    assert reply.json()["error"]["type"] == "confirmation_required", reply.text
    assert lab.a.writes == []

    reply = await _act(lab, "push side a", confirmed="true")
    _made(reply)
    assert "it was switched off before and is on now" in reply.text
    assert lab.a.writes == [("update_wireguard_interface", (row[".id"], {"disabled": "false"}))]


@pytest.mark.parametrize("action", ["reprovision", "enable"])
async def test_a_push_of_both_sides_says_which_was_switched_on(
    lab: SimpleNamespace, action: str
) -> None:
    """E1103: the answer was "Tunnel reprovisioned" only, whatever the routers had said."""
    _as_pushed(lab)
    [row] = [row for row in lab.b.tunnels if row["name"] == lab.side]
    row["disabled"] = "true"
    url = f"/orchestration/tunnels/{lab.tunnel_id}/action"
    reply = await lab.client.post(url, params={"confirmed": "true"}, json={"action": action})
    _made(reply)
    assert row["disabled"] == "false"
    done = {
        "reprovision": "Tunnel reprovisioned",
        "enable": "Tunnel pushed to its gateways and enabled",
    }[action]
    assert reply.json()["message"] == f"{done}. Side b: it was switched off before and is on now"
    assert reply.json()["error_message"] is None


async def test_a_tunnel_renamed_on_one_router_is_removed_from_neither(
    lab: SimpleNamespace,
) -> None:
    """E1102: side b's interface was renamed by hand. The delete took FreeSDN's peer off it,
    left it on the router and answered that the tunnel is gone. The record can still go
    alone."""
    _as_pushed(lab)
    [row] = [row for row in lab.b.tunnels if row["name"] == lab.side]
    row["name"] = lab.b.peers[-1]["interface"] = "to-the-branch"
    before = copy.deepcopy((lab.a.tunnels, lab.a.peers, lab.b.tunnels, lab.b.peers))

    reply = await _act(lab, "teardown", confirmed="true")

    assert lab.a.writes == [] and lab.b.writes == []
    assert (lab.a.tunnels, lab.a.peers, lab.b.tunnels, lab.b.peers) == before
    assert reply.status_code == 200 and reply.json()["record_kept"] is True, reply.text
    reason = reply.json()["reason"]
    assert f"Side b: FreeSDN's peer {lab.side} is on another WireGuard tunnel" in reason
    assert "to-the-branch, and none is called" in reason and "local_only=true" in reason

    reply = await _act(lab, "teardown", local_only="true")
    assert reply.status_code == 204, reply.text
    assert lab.a.writes == [] and lab.b.writes == []


async def test_a_side_the_other_ones_refusal_undoes_is_as_it_was(
    lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E762: side b refused new keys, and side a, which had worked with the ones before, was
    taken off its router. It gets them back, and no record holds the private key it had."""
    _as_pushed(lab)
    [row] = [row for row in lab.a.tunnels if row["name"] == lab.side]
    before, old = copy.deepcopy((lab.a.tunnels, lab.a.peers)), row["private-key"]
    await _new_config(lab)

    async def refused(*_args: Any, **_kw: Any) -> Any:
        assert row["private-key"] != old
        raise MikroTikAPIError("invalid public key", error_code=400)

    monkeypatch.setattr(lab.b, "update_wireguard_peer", refused, raising=False)
    reply = await _act(lab, "reprovision")
    assert reply.json()["success"] is False, reply.text
    assert (lab.a.tunnels, lab.a.peers) == before
    assert {name.partition("_")[0] for name in lab.a.names()} == {"update"}

    await lab.db.refresh(lab.tunnel)
    assert "still applied" not in lab.tunnel.error_message
    rows = list((await lab.db.execute(select(AdapterPendingChange))).scalars())
    held = [{c.name: getattr(r, c.name) for c in r.__table__.columns} for r in rows]
    assert len(held) == 3
    assert old not in f"{held} {reply.text} {lab.tunnel.error_message}"


@pytest.mark.parametrize("there_before", [True, False])
async def test_a_side_put_back_is_still_on_its_router(
    lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, there_before: bool
) -> None:
    """E762 review: the undo of a push counted as the side's removal from that hardware, and
    the other side could go there and replace it. A side that was there before the push is
    there again; one the push made is gone."""
    _as_pushed(lab)
    if not there_before:
        _drop_side(lab.a, lab.side)
    await _new_config(lab)

    async def refused(*_args: Any, **_kw: Any) -> Any:
        raise MikroTikAPIError("invalid public key", error_code=400)

    monkeypatch.setattr(lab.b, "update_wireguard_peer", refused, raising=False)
    reply = await _act(lab, "reprovision")
    assert reply.json()["success"] is False, reply.text
    assert (lab.side in [row["name"] for row in lab.a.tunnels]) is there_before

    # This test's one transaction gives every row the same time.
    undo = AdapterPendingChange.feature == "direct.vpn.s2s.push.compensate"
    [undone] = (await lab.db.scalars(select(AdapterPendingChange).where(undo))).all()
    assert undone.status == "applied"
    undone.created_at += timedelta(seconds=1)
    await lab.db.commit()

    device = await lab.db.get(Device, lab.tunnel.gateway_a_device_id)
    router = side_identity(await lab.db.get(Controller, device.controller_id))
    service = VPNOrchestrationService(lab.db)
    assert await service.other_side_left_on(lab.tunnel, "b", router) is there_before


@pytest.mark.parametrize("what", ["reprovision", "push side b"])
async def test_a_side_whose_peer_cannot_be_told_is_not_pushed(
    lab: SimpleNamespace, what: str
) -> None:
    """E762: only a peer added by hand is left on side b's interface. Nothing goes to side a
    first, which the refusal of side b would take back."""
    lab.b.peers[-1].update({"comment": "laptop", "public-key": "b2xk" * 10 + "b2s="})
    reply = await _act(lab, what)
    assert reply.status_code == (409 if what == "reprovision" else 200), reply.text
    assert "which peer on the WireGuard interface" in reply.text, reply.text
    assert "Remove the peers there that are not used" in reply.text
    assert "FreeSDN overwrites the key and the addresses" in reply.text
    assert "confirmation_required" not in reply.text
    assert lab.a.writes == [] and lab.b.writes == []


def _an_address(lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    rows = [{".id": "*3", "address": "10.255.0.1/30", "interface": lab.side}]
    first = lab.a.get_ip_addresses

    async def addresses() -> list[dict[str, Any]]:
        return [*await first(), *rows]

    monkeypatch.setattr(lab.a, "get_ip_addresses", addresses)


def _a_route(lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    lab.a.routes.append(
        {".id": "*9", "dst-address": "10.2.0.0/24", "gateway": lab.side, "active": "true"}
    )


def _in_a_list(lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    async def members() -> list[dict[str, Any]]:
        return [{"list": "LAN", "interface": "bridge"}, {"list": "LAN", "interface": lab.side}]

    monkeypatch.setattr(lab.a, "get_interface_list_members", members)


def _a_rule(lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    rule = {".id": "*A", "chain": "forward", "action": "accept", "out-interface": lab.side}
    lab.a.filter.insert(5, rule)


@pytest.mark.parametrize("setup", [_an_address, _a_route, _in_a_list, _a_rule])
async def test_a_push_keeps_the_interface_that_was_set_up_by_hand(
    lab: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    setup: Callable[[SimpleNamespace, pytest.MonkeyPatch], None],
) -> None:
    """E756, E762: a push made the interface of side a anew, and RouterOS took no address,
    route or rule of the one before for it, though it has the same name (lab CHR). FreeSDN
    reaches side b through the tunnel by those, so the push was refused. The interface stays
    now: it is asked about as any push that leaves the keys."""
    _through_the_tunnel(lab.b, lab.side)
    _has_the_keys(lab)
    setup(lab, monkeypatch)
    reply = await _act(lab, "push side a")
    assert reply.status_code == 409, reply.text
    assert reply.json()["error"]["type"] == "confirmation_required", reply.text
    _made(await _act(lab, "push side a", confirmed="true"))
    assert lab.a.names() == ["update_wireguard_peer", "update_wireguard_interface"]
    assert lab.b.writes == []


async def test_a_push_to_another_vendors_side_is_still_asked_about(lab: SimpleNamespace) -> None:
    """E756: what a push of an OPNsense's side changes is not looked at."""
    _through_the_tunnel(lab.b, lab.side)
    _has_the_keys(lab)
    device = await lab.db.get(Device, lab.tunnel.gateway_a_device_id)
    (await lab.db.get(Controller, device.controller_id)).controller_type = "opnsense"
    await lab.db.commit()
    service = VPNOrchestrationService(lab.db)
    with pytest.raises(HTTPException) as asked:
        await service.ask_before_cutting_off(lab.tunnel, confirmed=False, push=True, only="a")
    assert "the tunnel keeps its keys, so it should come back" in str(asked.value.detail)
    assert "needs something set by hand on the other gateway" in str(asked.value.detail)
    await service.ask_before_cutting_off(lab.tunnel, confirmed=True, push=True, only="a")


@pytest.mark.parametrize("confirmed", ["false", "true"])
async def test_a_side_is_not_pushed_when_the_keys_are_not_read(
    lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, confirmed: str
) -> None:
    """E757: that FreeSDN comes in by the tunnel was known, and the keys that tell whether
    it comes back were not read. That made a doubt of the sure end, which a confirmation
    answered. The keys are read before anything else now, and side b is not written while
    they are not."""
    _through_the_tunnel(lab.b, lab.side)
    _has_the_keys(lab)
    monkeypatch.setattr(lab.b, "get_wireguard_peers", _silent)
    reply = await _act(lab, "push side b", confirmed=confirmed)
    assert lab.a.writes == [] and lab.b.writes == [], reply.text
    said = "could not be read" if confirmed == "true" else "FreeSDN could not read that router ("
    assert said in reply.text, reply.text
    assert ("confirmation_required" in reply.text) is (confirmed == "false")


async def test_the_keys_are_not_waited_for_without_end(
    lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E785: the check itself has a limit, and the reads of the keys had none: the request
    and the tunnel's row were held for each of them."""
    _through_the_tunnel(lab.b, lab.side)
    _has_the_keys(lab)
    monkeypatch.setattr(reach, "CHECK_SECONDS", 0.5)

    async def stalls() -> Any:
        await asyncio.sleep(4)
        return lab.b.peers

    monkeypatch.setattr(lab.b, "get_wireguard_peers", stalls)
    began = time.monotonic()
    reply = await _act(lab, "push side b")
    assert time.monotonic() - began < 3
    assert "FreeSDN could not read that router (" in reply.text, reply.text
    assert lab.a.writes == [] and lab.b.writes == []


@pytest.mark.parametrize("what", ["teardown", "reprovision", "push side b"])
async def test_a_table_too_large_to_take_does_not_refuse_a_confirmed_change(
    lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    """E755: side b's routes are too many to take, now and at any other try, and the change
    was refused every time."""

    async def too_large() -> Any:
        raise ResponseTooLargeError("response body 67108865 bytes exceeds 67108864 cap")

    monkeypatch.setattr(lab.b, "get_routes", too_large)
    reply = await _act(lab, what)
    assert reply.status_code == 409, reply.text
    error = reply.json()["error"]
    assert error["type"] == "confirmation_required", reply.text
    assert "the routes (the router's answer is too large)" in error["message"], reply.text
    _made(await _act(lab, what, confirmed="true"))
    assert _done(what) in lab.b.names()


@pytest.mark.parametrize("what", ["teardown", "reprovision", "push side b"])
async def test_a_refused_change_names_what_was_not_read(
    lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    """E755: "could not read what it needs" and "try again" was all it said."""
    monkeypatch.setattr(lab.b, "get_routes", _silent)
    reply = await _act(lab, what, confirmed="true")
    assert (
        "FreeSDN could not read the routes, so it cannot rule out that this surely cuts it off. "
        "Nothing was changed; try again, or make this change on the router itself"
    ) in reply.text, reply.text


@pytest.mark.parametrize("confirmed", ["false", "true"])
@pytest.mark.parametrize("what", ["teardown", "new: reprovision", "new: push side a"])
async def test_only_a_push_that_leaves_the_tunnel_up_asks(
    lab: SimpleNamespace, what: str, confirmed: str
) -> None:
    """E691: other keys than side b has end the tunnel, and so does its teardown."""
    _through_the_tunnel(lab.b, lab.side)
    _has_the_keys(lab, theirs="b2xk" * 10 + "b2s=" if what.startswith("new") else None)
    reply = await _act(lab, what.removeprefix("new: "), confirmed=confirmed)
    assert lab.a.writes == [] and lab.b.writes == []
    assert "would cut FreeSDN off from the router" in reply.text, reply.text
    assert "confirmation_required" not in reply.text


@pytest.mark.parametrize("what", WAYS)
async def test_any_other_tunnel_is_changed_as_before(lab: SimpleNamespace, what: str) -> None:
    """E258: FreeSDN comes in by the WAN side of both."""
    _made(await _act(lab, what))
    verb = "delete" if what == "teardown" else "update"
    done = [f"{verb}_wireguard_peer", f"{verb}_wireguard_interface"]
    assert lab.a.names() == ([] if what == "push side b" else done)
    assert lab.b.names() == ([] if what == "push side a" else done)


@pytest.mark.parametrize("what", ["teardown", "reprovision"])
async def test_a_side_is_looked_at_again_when_it_is_written(
    lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    """E258: the way to a router may change after the first look."""
    first = getattr(VPNOrchestrationService, "ask_before_cutting_off", None)

    async def looked(self: Any, *args: Any, **kwargs: Any) -> None:
        assert first is not None
        await first(self, *args, **kwargs)
        _through_the_tunnel(lab.a, lab.side)

    monkeypatch.setattr(VPNOrchestrationService, "ask_before_cutting_off", looked, raising=False)
    if first is None:
        _through_the_tunnel(lab.a, lab.side)
    reply = await _act(lab, what)
    assert lab.a.writes == [], reply.text
    assert reply.json()["success"] is False, reply.text


# ── the VLAN page's delete ───────────────────────────────────────────────────


async def _delete_vlan(lab: SimpleNamespace, **params: str) -> httpx.Response:
    return await lab.client.delete(f"/network/vlans/{lab.vlan_id}", params=params)


def _in_a_bridge_that_filters(box: _Box) -> None:
    _behind_a_vlan(box)
    _an_entry(box)


def _an_entry(box: _Box) -> None:
    """The bridge filters, and an entry of its VLAN table is for VLAN 99."""
    box.bridges[0]["vlan-filtering"] = "true"
    box.bridge_vlans = [
        {".id": "*C", "bridge": "bridge", "vlan-ids": "99", "tagged": "bridge,ether3"}
    ]


@pytest.mark.parametrize("confirmed", ["false", "true"])
@pytest.mark.parametrize(
    ("setup", "way"),
    [
        (_behind_a_vlan, "through mgmt"),
        (
            _in_a_bridge_that_filters,
            "by the bridge bridge, VLAN 99, and this entry (VLAN 99) is what lets that VLAN in "
            "there: deleting it would cut FreeSDN off from the router",
        ),
    ],
)
async def test_the_vlan_freesdn_comes_in_by_is_not_deleted(
    lab: SimpleNamespace, setup: Callable[[Any], None], way: str, confirmed: str
) -> None:
    """E258: the delete by tag took the VLAN interface FreeSDN comes in by, or, once that
    was confirmed, the bridge's entry for its VLAN, whose staged delete is refused (E687).
    The record is kept, as with any refusal of the controller."""
    setup(lab.a)
    reply = await _delete_vlan(lab, confirmed=confirmed)
    assert reply.status_code == 200, reply.text
    assert reply.json()["record_kept"] is True, reply.text
    assert f"FreeSDN at 198.51.100.7 reaches this router {way}" in reply.text, reply.text
    assert "confirmed=true" not in reply.text
    assert lab.a.writes == []
    await lab.db.refresh(lab.vlan)
    assert lab.vlan.deleted_at is None


def _nobody_says_who_is_in(box: _Box) -> None:
    _behind_a_vlan(box)
    _may_not_read(box)


def _in_a_vlan_a_port_is_in(box: _Box) -> None:
    """The router keeps an entry of its own for the PVID of a port."""
    _in_a_bridge_that_filters(box)
    box.ports[0]["pvid"] = "99"


def _nobody_says_who_is_in_the_bridge(box: _Box) -> None:
    _in_a_bridge_that_filters(box)
    _may_not_read(box)


@pytest.mark.parametrize(
    ("setup", "sent"),
    [
        (_nobody_says_who_is_in, "delete_vlan_interface"),
        (_in_a_vlan_a_port_is_in, "delete_bridge_vlan"),
        (_nobody_says_who_is_in_the_bridge, "delete_bridge_vlan"),
    ],
)
async def test_a_vlan_it_may_come_in_by_is_asked_about(
    lab: SimpleNamespace, setup: Callable[[Any], None], sent: str
) -> None:
    """E258: the VLAN interface, or the bridge's entry for the VLAN FreeSDN comes in by."""
    setup(lab.a)
    reply = await _delete_vlan(lab)
    assert reply.status_code == 409, reply.text
    error = reply.json()["error"]
    assert error["type"] == "confirmation_required", reply.text
    assert error["message"].startswith("This could cut FreeSDN off from the router router 0: ")
    assert lab.a.writes == []
    await lab.db.refresh(lab.vlan)
    assert lab.vlan.deleted_at is None

    reply = await _delete_vlan(lab, confirmed="true")
    assert reply.status_code == 200 and reply.json()["success"] is True, reply.text
    assert lab.a.names() == [sent]


@pytest.mark.parametrize("confirmed", ["false", "true"])
@pytest.mark.parametrize("menu", ["get_bridge_vlans", "get_vlan_interfaces"])
async def test_a_vlan_delete_that_never_started_is_a_plain_refusal(
    lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, menu: str, confirmed: str
) -> None:
    """E690: a read before the delete got no answer, and the VLAN "may have been deleted"."""
    monkeypatch.setattr(lab.a, menu, _silent, raising=False)
    reply = await _delete_vlan(lab, confirmed=confirmed)
    assert reply.status_code == 200, reply.text
    assert reply.json()["record_kept"] is True, reply.text
    assert "FreeSDN could not read the router's VLANs" in reply.text, reply.text
    assert "Nothing was sent; try again" in reply.text
    assert "may have" not in reply.text and "outcome_unknown" not in reply.text
    assert lab.a.writes == []
    await lab.db.refresh(lab.vlan)
    assert lab.vlan.deleted_at is None


@pytest.mark.parametrize("how", HOW)
@pytest.mark.parametrize("setup", [_behind_a_vlan, _in_a_bridge_that_filters])
async def test_a_confirmed_vlan_delete_is_refused_while_the_router_does_not_say(
    lab: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    setup: Callable[[Any], None],
    how: str,
) -> None:
    """E692: the VLAN FreeSDN comes in by was deleted once that was confirmed, when the
    router did not answer what tells that it is the one."""
    setup(lab.a)
    _does_not_say(lab, lab.a, monkeypatch, how)
    reply = await _delete_vlan(lab)
    assert reply.status_code == 409, reply.text
    assert reply.json()["error"]["type"] == "confirmation_required", reply.text
    reply = await _delete_vlan(lab, confirmed="true")
    assert lab.a.writes == [], reply.text
    assert reply.status_code == 200 and reply.json()["record_kept"] is True, reply.text
    assert "so it cannot rule out that this surely cuts it off" in reply.text
    assert "may have" not in reply.text and "outcome_unknown" not in reply.text
    await lab.db.refresh(lab.vlan)
    assert lab.vlan.deleted_at is None


@pytest.mark.parametrize("elsewhere", [None, "bridge"])
async def test_any_other_vlan_is_deleted_as_before(
    lab: SimpleNamespace, elsewhere: str | None
) -> None:
    """E258: FreeSDN comes in by the WAN side, or by the bridge the VLAN is on."""
    if elsewhere is not None:
        _by(lab.a, elsewhere)
    reply = await _delete_vlan(lab)
    assert reply.status_code == 200 and reply.json()["success"] is True, reply.text
    assert lab.a.names() == ["delete_vlan_interface"]


@pytest.mark.parametrize("elsewhere", [None, "bridge"])
async def test_the_entry_of_any_other_vlan_is_deleted_as_before(
    lab: SimpleNamespace, elsewhere: str | None
) -> None:
    """E687: FreeSDN comes in by the WAN side, or by the bridge without a tag."""
    _an_entry(lab.a)
    if elsewhere is not None:
        _by(lab.a, elsewhere)
    reply = await _delete_vlan(lab)
    assert reply.status_code == 200 and reply.json()["success"] is True, reply.text
    assert lab.a.names() == ["delete_bridge_vlan"]


# ── what a person confirmed ──────────────────────────────────────────────────


@pytest.mark.parametrize("confirmed", [True, None])
@pytest.mark.parametrize("what", [*WAYS, "vlan"])
async def test_the_answer_is_in_the_record_of_the_change(
    lab: SimpleNamespace, what: str, confirmed: bool | None
) -> None:
    """E728: that a person had confirmed a change which may cut FreeSDN off was in no record.
    One nobody was asked about says nothing."""
    answer = {"confirmed": "true"} if confirmed else {}
    if confirmed:
        _may_not_read(lab.b)
    reply = await (_delete_vlan(lab, **answer) if what == "vlan" else _act(lab, what, **answer))
    _made(reply)
    rows = list((await lab.db.execute(select(AdapterPendingChange))).scalars())
    assert rows and {row.payload.get("confirmed") for row in rows} == {confirmed}


async def _pfsense_at_side_b(
    lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, *, endpoint: str | None = None
) -> _PfSense:
    """Side b's gateway is a pfSense the tunnel was pushed to before, with a preshared key set
    on the peer by hand since. The other side has the address ``endpoint`` now, or none."""
    box = _PfSense()
    monkeypatch.setattr(pfsense_client, "_is_adapter_read_only", lambda: False)
    mikrotik = adapter_factory.get_adapter

    def get_adapter(controller_type: str = "", *, host: str = "", **kw: Any) -> Any:
        if controller_type == "pfsense":
            return box.adapter()
        return mikrotik(controller_type, host=host, **kw)

    def opened_again(*, base_url: str, **_kw: Any) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=base_url,
            headers=pfsense_client.DEFAULT_HEADERS,
            transport=httpx.MockTransport(box.device),
        )

    monkeypatch.setattr(pfsense_client, "build_async_client", opened_again)
    monkeypatch.setattr(adapter_factory, "get_adapter", get_adapter)
    gateway = await lab.db.get(Device, lab.tunnel.gateway_b_device_id)
    controller = await lab.db.get(Controller, gateway.controller_id)
    controller.controller_type = "pfsense"
    before = {**push_payload(lab.tunnel.config_b, lab.tunnel_id), "vpn_type": "wireguard"}
    pushed = await box.adapter().push_vpn_config("aa:bb", before)
    assert pushed.success, pushed.error
    box.device.peers[0]["presharedkey"] = "set-by-hand"
    box.sent.clear()
    lab.tunnel.config_b = {**lab.tunnel.config_b, "peer_endpoint": endpoint}
    await lab.db.commit()
    return box


#: The pushes that write side b.
PUSHES_B = ("reprovision", "push side b")


@pytest.mark.parametrize("what", PUSHES_B)
async def test_a_push_that_may_lose_a_preshared_key_is_asked_about(
    lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    """E1574: pfSense takes the address off a peer only with a new one, which has no preshared
    key, and lists none. The push said so when the key was gone."""
    box = await _pfsense_at_side_b(lab, monkeypatch)

    reply = await _act(lab, what)

    assert reply.status_code == 409, reply.text
    error = reply.json()["error"]
    assert (error["type"], error["confirm_with"]) == ("confirmation_required", "confirmed")
    assert "Side b: this push takes the other side's address away" in error["message"]
    assert "preshared key set on the peer by hand is gone then" in error["message"]
    assert "send it again with confirmed=true" in error["message"]
    assert box.sent == [] and lab.a.writes == []
    assert "set-by-hand" in repr(box.rows())

    _made(await _act(lab, what, confirmed="true"))
    assert "POST peer" in [write for write, _body in box.sent]


@pytest.mark.parametrize("what", PUSHES_B)
async def test_a_push_whose_undo_may_lose_a_preshared_key_is_asked_about(
    lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    """E1619: the push gives the peer an address in place, and only a new peer takes it away
    again. The undo said so when the key was gone."""
    had = lab.tunnel.config_b["peer_endpoint"]
    lab.tunnel.config_b = {**lab.tunnel.config_b, "peer_endpoint": None}
    box = await _pfsense_at_side_b(lab, monkeypatch, endpoint=had)

    reply = await _act(lab, what)

    assert reply.status_code == 409, reply.text
    said = reply.json()["error"]["message"]
    assert "Side b: this push gives the other side an address, and if the push has to be" in said
    assert "preshared key set on the peer by hand is gone then" in said
    assert box.sent == [] and lab.a.writes == []

    _made(await _act(lab, what, confirmed="true"))
    assert "set-by-hand" in repr(box.rows())


@pytest.mark.parametrize("what", PUSHES_B)
@pytest.mark.parametrize("why", ["the key is listed", "the address stays", "another address"])
async def test_a_push_that_loses_no_preshared_key_does_not_ask(
    lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, what: str, why: str
) -> None:
    """E1574: a key pfSense lists is sent again with the new peer, and any other change of the
    peer keeps it."""
    before = lab.tunnel.config_b["peer_endpoint"]
    now = {"the address stays": before, "another address": "203.0.113.9:51820"}
    box = await _pfsense_at_side_b(lab, monkeypatch, endpoint=now.get(why))
    box.lists_preshared = why == "the key is listed"

    _made(await _act(lab, what))

    assert "set-by-hand" in repr(box.rows())


async def test_the_other_sides_push_does_not_ask_about_the_key(
    lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1574: that push leaves the pfSense as it is."""
    box = await _pfsense_at_side_b(lab, monkeypatch)
    _made(await _act(lab, "push side a"))
    assert box.sent == []


@pytest.mark.parametrize("what", PUSHES_B)
async def test_a_key_is_looked_for_again_before_the_push(
    lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    """E1574: the address was still there, or the pfSense did not answer, when the question
    could have been asked."""
    box = await _pfsense_at_side_b(lab, monkeypatch)

    async def nothing_to_ask(*_args: Any, **_kw: Any) -> None: ...

    monkeypatch.setattr(VPNOrchestrationService, "ask_before_cutting_off", nothing_to_ask)

    reply = await _act(lab, what)

    assert reply.json()["success"] is False, reply.text
    if what == "push side b":
        assert "preshared key set on the peer by hand is gone then" in reply.text
        assert "did not see that when it looked first; nothing was sent" in reply.text
    assert box.sent == [] and "set-by-hand" in repr(box.rows())


async def test_nothing_is_pushed_to_a_pfsense_that_does_not_say(
    lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1574: what a push would lose there is not known then."""
    box = await _pfsense_at_side_b(lab, monkeypatch)

    async def silent(*_args: Any, **_kw: Any) -> Any:
        raise AdapterTimeoutError("no answer from 192.0.2.2") from httpx.ReadTimeout("")

    monkeypatch.setattr(PfSenseAdapter, "_held_side", silent)

    reply = await _act(lab, "push side b")

    assert reply.json()["success"] is False, reply.text
    assert "cannot tell what a push would lose there; nothing was sent" in reply.text
    assert box.sent == []
