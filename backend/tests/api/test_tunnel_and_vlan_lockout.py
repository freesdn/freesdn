# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E258: a site-to-site tunnel and the VLAN page's delete ask before they end FreeSDN's way in.

A push of a tunnel takes the side an earlier push made off the MikroTik first, its peers and
then its interface, and a teardown takes it off for good. When FreeSDN reaches the router
through that very tunnel, the connection ended midway: the old side was gone, the new one
was never made, and the router was out of reach. The VLAN page's delete by tag fell through
to the VLAN interface with that tag and its addresses, FreeSDN's own among them.

Both go through the judge a staged change of the router goes through: a sure end is refused,
a possible one is the 409 ``confirmation_required`` that ``confirmed=true`` answers.

The routes, the services, the staging ledger and the MikroTik adapter are the real ones; the
routers are rows in memory (``test_mikrotik_reach``). FreeSDN comes in from 198.51.100.7.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI

import app.core.runtime_flags as rf
import app.services.adapter_factory as adapter_factory
import app.services.adapter_mikrotik_vpn as mikrotik_vpn
from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.wireguard_link import side_name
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
from app.models.vpn import SiteToSiteTunnel
from app.modules.network.models import Network
from app.services import vlan_records
from app.services.vpn_key_exchange import VPNKeyExchangeService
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
        site_a_subnets=["10.1.0.0/24"],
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


#: Every way to take a side off its router.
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

    reply = await _act(lab, what, confirmed="true")
    _made(reply)
    written = lab.a if what == "push side a" else lab.b
    assert "delete_wireguard_interface" in written.names()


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
        assert "add_wireguard_interface" in lab.a.names()
    else:
        assert reply.json()["success"] is False, reply.text
        assert lab.a.writes == []


@pytest.mark.parametrize("what", WAYS)
async def test_any_other_tunnel_is_changed_as_before(lab: SimpleNamespace, what: str) -> None:
    """E258: FreeSDN comes in by the WAN side of both."""
    _made(await _act(lab, what))
    gone = ["delete_wireguard_peer", "delete_wireguard_interface"]
    made = [] if what == "teardown" else ["add_wireguard_interface", "add_wireguard_peer"]
    assert lab.a.names() == ([] if what == "push side b" else [*gone, *made])
    assert lab.b.names() == ([] if what == "push side a" else [*gone, *made])


@pytest.mark.parametrize("what", ["teardown", "reprovision"])
async def test_a_side_is_looked_at_again_when_it_is_written(
    lab: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    """E258: the way to a router may change after the first look."""
    from app.services.vpn_orchestration import VPNOrchestrationService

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


@pytest.mark.parametrize("confirmed", ["false", "true"])
async def test_the_vlan_freesdn_comes_in_by_is_not_deleted(
    lab: SimpleNamespace, confirmed: str
) -> None:
    """E258: the delete by tag took the VLAN interface FreeSDN comes in by. The record is
    kept, as with any refusal of the controller."""
    _behind_a_vlan(lab.a)
    reply = await _delete_vlan(lab, confirmed=confirmed)
    assert reply.status_code == 200, reply.text
    assert reply.json()["record_kept"] is True, reply.text
    assert "FreeSDN at 198.51.100.7 reaches this router through mgmt" in reply.text
    assert "confirmed=true" not in reply.text
    assert lab.a.writes == []
    await lab.db.refresh(lab.vlan)
    assert lab.vlan.deleted_at is None


def _nobody_says_who_is_in(box: _Box) -> None:
    _behind_a_vlan(box)
    _may_not_read(box)


def _in_a_bridge_that_filters(box: _Box) -> None:
    _behind_a_vlan(box)
    box.bridges[0]["vlan-filtering"] = "true"
    box.bridge_vlans = [{".id": "*C", "bridge": "bridge", "vlan-ids": "99", "tagged": "bridge"}]


@pytest.mark.parametrize(
    ("setup", "sent"),
    [
        (_nobody_says_who_is_in, "delete_vlan_interface"),
        (_in_a_bridge_that_filters, "delete_bridge_vlan"),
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
