# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The VPN routes save a change, refuse nonsense, and say what they did.

A change of a site's saved VPN configuration answered 500 and stored nothing (E1700), as
did an unknown controller in one (E1701). Ports, networks, names and keys were taken as
sent (E1703), a tunnel was made with a gateway that can never get it (E1704), no network
could be asked for in the Tailscale discovery (E1705), and a plain ping passed for one
through NetBird (E1711).

Real PostgreSQL through the ``db_session`` savepoint fixture; requests go through the real
endpoints. Nothing is contacted.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.exceptions import AdapterConnectionError
from app.core.crypto import encrypt_credential
from app.core.security import create_access_token, get_password_hash
from app.db.session import get_session
from app.main import app
from app.models.core import Controller, Organization, Site, User
from app.models.devices import Device
from app.models.vpn import (
    SiteToSiteTunnel,
    SiteVPNConfiguration,
    VPNConnectionRecord,
    VPNTunnelTemplate,
)
from app.services import brain_vpn, vpn_integration

KEY = "A" * 43 + "="
WG = f"[Interface]\nPrivateKey = {KEY}\nAddress = 198.51.100.2/32\n\n[Peer]\nPublicKey = {KEY}\n"


@pytest.fixture
async def world(db_session: AsyncSession) -> AsyncIterator[Any]:
    org = Organization(id=uuid4(), name="VPN answers", slug="va-" + uuid4().hex[:10])
    db_session.add(org)
    await db_session.flush()
    sites = [
        Site(
            id=uuid4(),
            organization_id=org.id,
            name=name,
            slug=uuid4().hex,
            subnets=[{"cidr": cidr}],
        )
        for name, cidr in (("North", "198.51.100.0/25"), ("South", "198.51.100.128/25"))
    ]
    db_session.add_all(sites)
    await db_session.flush()
    admin = User(
        id=uuid4(),
        email=f"va-{uuid4().hex[:8]}@example.com",
        username=f"va-{uuid4().hex[:8]}",
        hashed_password=get_password_hash("Vpn-Answers-Passw0rd!"),
        role="org_admin",
        is_active=True,
        is_verified=True,
        organization_id=org.id,
    )
    db_session.add(admin)
    await db_session.commit()
    db_session.expunge_all()  # a request reads its own

    async def _session() -> AsyncIterator[AsyncSession]:
        # As the real one.
        try:
            yield db_session
            await db_session.commit()
        except Exception:
            await db_session.rollback()
            raise

    app.dependency_overrides[get_session] = _session
    token = create_access_token(str(admin.id), token_version=admin.token_version)

    async def _ask(method: str, path: str, body: Any = None, **sent: Any) -> Response:
        transport = ASGITransport(app=app, raise_app_exceptions=False)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            return await client.request(
                method,
                f"/api/v1/vpn{path}",
                json=body,
                **sent,
                headers={"Authorization": f"Bearer {token}"},
            )

    try:
        yield SimpleNamespace(db=db_session, org=org, sites=sites, ask=_ask)
    finally:
        app.dependency_overrides.pop(get_session, None)


async def _saved(world: Any, row: Any) -> Any:
    """``row`` as an earlier version saved it, whatever it holds."""
    world.db.add(row)
    await world.db.commit()
    world.db.expunge(row)
    return row


async def _again(world: Any, model: Any, row_id: Any) -> Any:
    found = await world.db.execute(
        select(model).where(model.id == row_id).execution_options(populate_existing=True)
    )
    return found.scalar_one()


async def _config(world: Any, **fields: Any) -> SiteVPNConfiguration:
    return await _saved(
        world,
        SiteVPNConfiguration(
            site_id=world.sites[0].id, organization_id=world.org.id, vpn_type="wireguard", **fields
        ),
    )


async def _controller(world: Any, kind: str, site: Any = None) -> Controller:
    return await _saved(
        world,
        Controller(
            name=f"{kind} box",
            site_id=(site or world.sites[0]).id,
            controller_type=kind,
            host="192.0.2.10",
            port=443,
        ),
    )


# -- a site's configuration


async def test_a_change_of_a_saved_site_configuration_is_saved(world: Any) -> None:
    """E1700: the first save worked; every later change was a 500, and was undone."""
    path = f"/sites/{world.sites[0].id}/config"
    first = await world.ask("PUT", path, {"vpn_type": "wireguard", "vpn_port": 51820})
    assert first.status_code == 200, first.text

    changed = await world.ask("PUT", path, {"vpn_port": 51821, "remote_subnets": ["192.0.2.0/24"]})

    assert changed.status_code == 200, changed.text
    assert (changed.json()["vpn_port"], changed.json()["remote_subnets"]) == (
        51821,
        ["192.0.2.0/24"],
    )
    assert changed.json()["updated_at"]
    row = await _again(world, SiteVPNConfiguration, first.json()["id"])
    assert row.vpn_port == 51821


@pytest.mark.parametrize(("method", "path"), [("PUT", "config"), ("POST", "configs")])
async def test_an_unknown_controller_in_a_site_configuration_is_not_found(
    world: Any, method: str, path: str
) -> None:
    """E1701: the database refused it, and the answer was a 500. A controller of another
    organization is as unknown."""
    other = await _saved(world, Organization(name="other", slug=uuid4().hex))
    theirs = await _saved(world, Site(name="x", slug=uuid4().hex, organization_id=other.id))
    foreign = await _controller(world, "opnsense", theirs)
    for controller_id in (uuid4(), foreign.id):
        answer = await world.ask(
            method,
            f"/sites/{world.sites[0].id}/{path}",
            {"vpn_type": "wireguard", "controller_id": str(controller_id)},
        )
        assert answer.status_code == 404, answer.text
        assert "Controller not found" in answer.text
    rows = await world.db.execute(
        select(SiteVPNConfiguration).where(SiteVPNConfiguration.site_id == world.sites[0].id)
    )
    assert rows.scalars().all() == []


@pytest.mark.parametrize(("method", "path"), [("PUT", "config"), ("POST", "configs")])
@pytest.mark.parametrize(
    "wrong",
    [
        {"vpn_port": -5},
        {"vpn_port": 70000},
        {"remote_subnets": ["192.0.2.0/24", "zz"]},
        {"local_subnets": ["192.0.2.0/33"]},
    ],
)
async def test_a_site_configuration_takes_no_nonsense(
    world: Any, method: str, path: str, wrong: dict[str, Any]
) -> None:
    """E1703."""
    answer = await world.ask(
        method, f"/sites/{world.sites[0].id}/{path}", {"vpn_type": "wireguard", **wrong}
    )

    assert answer.status_code == 422, answer.text
    assert next(iter(wrong)) in answer.text


async def test_a_site_configuration_that_holds_nonsense_can_still_be_edited(world: Any) -> None:
    """E1703: the site page sends every network back with each save."""
    gone = await _controller(world, "opnsense")
    row = await _config(world, vpn_port=-5, remote_subnets=["zz"], controller_id=gone.id)
    await world.db.execute(
        update(Controller).where(Controller.id == gone.id).values(deleted_at=datetime.now(UTC))
    )
    await world.db.commit()
    path = f"/sites/{world.sites[0].id}/config"

    kept = {"vpn_port": -5, "controller_id": str(gone.id)}
    added = await world.ask(
        "PUT", path, {**kept, "remote_subnets": ["zz", "192.0.2.0/24"], "tailscale_node": "n1"}
    )

    assert added.status_code == 200, added.text
    assert added.json()["remote_subnets"] == ["zz", "192.0.2.0/24"]
    refused = await world.ask("PUT", path, {"remote_subnets": ["zz", "yy"]})
    assert refused.status_code == 422 and "'yy'" in refused.text
    assert (await _again(world, SiteVPNConfiguration, row.id)).tailscale_node == "n1"


# -- connections


@pytest.mark.parametrize(
    "wrong",
    [
        {"port": 99999},
        {"port": -1},
        {"allowed_ips": ["nonsense"]},
        {"name": "   "},
        {"wireguard_config_content": WG.replace("PrivateKey", "# PrivateKey")},
        {"wireguard_config_content": WG.replace(f"PrivateKey = {KEY}", "PrivateKey = short")},
    ],
)
async def test_a_new_connection_takes_no_nonsense(world: Any, wrong: dict[str, Any]) -> None:
    """E1703. A key under [Peer] is none of the tunnel's own."""
    body = {"name": "Depot", "vpn_type": "wireguard", "wireguard_config_content": WG}
    fine = await world.ask("POST", "/connections", {**body, "name": "Fine", "port": 51820})
    assert fine.status_code == 201, fine.text

    answer = await world.ask("POST", "/connections", {**body, **wrong})

    assert answer.status_code == 422, answer.text
    assert next(iter(wrong)) in answer.text and KEY not in answer.text


async def test_a_connections_edit_takes_no_nonsense(world: Any) -> None:
    """E1703, and a changed type was answered 200 while nothing changed."""
    made = await world.ask(
        "POST",
        "/connections",
        {"name": "Depot", "vpn_type": "wireguard", "wireguard_config_content": WG},
    )
    assert made.status_code == 201, made.text
    path = f"/connections/{made.json()['id']}"

    for wrong in (
        {"name": ""},
        {"port": 99999},
        {"allowed_ips": ["nonsense"]},
        {"wireguard_config_content": "[Interface]\nAddress = 198.51.100.2/32\n"},
        {"vpn_type": "openvpn"},
    ):
        answer = await world.ask("PUT", path, {**wrong, "endpoint": "changed.example.com"})
        assert answer.status_code == 422, (wrong, answer.text)

    same = await world.ask("PUT", path, {"vpn_type": "wireguard", "port": 51820})
    assert same.status_code == 200, same.text
    row = await _again(world, VPNConnectionRecord, made.json()["id"])
    assert (row.name, row.port, row.endpoint) == ("Depot", 51820, None)


async def test_an_empty_wireguard_text_is_no_config(world: Any) -> None:
    """E1735: it clears the text, and a connection of another kind may send it."""
    made = await world.ask(
        "POST",
        "/connections",
        {"name": "Depot", "vpn_type": "wireguard", "wireguard_config_content": WG},
    )
    cleared = await world.ask(
        "PUT", f"/connections/{made.json()['id']}", {"wireguard_config_content": ""}
    )
    assert cleared.status_code == 200, cleared.text
    row = await _again(world, VPNConnectionRecord, made.json()["id"])
    assert row.wireguard_config_content is None

    other = {"name": "Tail", "vpn_type": "tailscale", "wireguard_config_content": ""}
    assert (await world.ask("POST", "/connections", other)).status_code == 201


async def test_a_connection_that_holds_nonsense_can_still_be_edited(world: Any) -> None:
    """E1703: a stored value sent back, or one left alone, refuses nothing."""
    row = await _saved(
        world,
        VPNConnectionRecord(
            name="Old",
            vpn_type="wireguard",
            status="disconnected",
            organization_id=world.org.id,
            port=99999,
            allowed_ips=["nonsense"],
            wireguard_config_content=encrypt_credential("[Interface]\n"),
        ),
    )

    read = await world.ask("GET", f"/connections/{row.id}")
    edited = await world.ask(
        "PUT",
        f"/connections/{row.id}",
        {
            "name": "New",
            "port": 99999,
            "allowed_ips": ["nonsense"],
            "wireguard_config_content": "[Interface]\n",
        },
    )

    assert read.status_code == 200, read.text
    assert edited.status_code == 200, edited.text
    assert edited.json()["name"] == "New"


# -- tunnels


async def test_a_tunnel_template_takes_no_nonsense(world: Any) -> None:
    """E1703. One that holds some can still be edited."""
    body = {"name": "Mesh", "vpn_type": "wireguard", "default_subnets": ["192.0.2.0/24"]}
    made = await world.ask("POST", "/templates", body)
    assert made.status_code == 201, made.text
    path = f"/templates/{made.json()['id']}"

    for wrong in ({"name": " "}, {"default_subnets": ["nonsense", 5]}, {"default_subnets": [5]}):
        for method, where in (("POST", "/templates"), ("PUT", path)):
            answer = await world.ask(method, where, {**body, "name": "Other", **wrong})
            assert answer.status_code == 422, (method, wrong, answer.text)

    old = await _saved(
        world,
        VPNTunnelTemplate(
            organization_id=world.org.id,
            name="",
            vpn_type="wireguard",
            topology="full_mesh",
            config_template={},
            default_subnets=["nonsense", 5],
        ),
    )
    edited = await world.ask(
        "PUT",
        f"/templates/{old.id}",
        {"name": "", "default_subnets": ["nonsense", 5, "192.0.2.0/24"], "mtu": 1420},
    )
    assert edited.status_code == 200, edited.text
    assert edited.json()["mtu"] == 1420


async def _template(world: Any) -> VPNTunnelTemplate:
    return await _saved(
        world,
        VPNTunnelTemplate(
            organization_id=world.org.id,
            name="wg",
            vpn_type="wireguard",
            topology="point_to_point",
            config_template={},
            default_subnets=[],
        ),
    )


async def _tunnel(world: Any) -> SiteToSiteTunnel:
    template = await _template(world)
    return await _saved(
        world,
        SiteToSiteTunnel(
            organization_id=world.org.id,
            template_id=template.id,
            site_a_id=world.sites[0].id,
            site_b_id=world.sites[1].id,
            status="pending",
        ),
    )


async def test_the_keys_of_a_tunnel_take_a_real_endpoint(world: Any) -> None:
    """E1703: "not a host" went into the other side's configuration."""
    tunnel = await _tunnel(world)
    path = f"/tunnels/{tunnel.id}/generate-keys"

    for wrong in ("not a host", "vpn.example.com:51820", "192.0.2.300"):
        answer = await world.ask("POST", path, params={"site_a_endpoint": wrong})
        assert answer.status_code == 422, (wrong, answer.text)
        assert "site_a_endpoint" in answer.text

    row = await _again(world, SiteToSiteTunnel, tunnel.id)
    assert not row.config_a and not row.config_b
    for endpoint in ("vpn.example.com", "2001:db8::1", "[2001:db8::1]"):
        good = await world.ask("POST", path, params={"site_b_endpoint": endpoint})
        assert good.status_code == 200, (endpoint, good.text)


async def _gateway(world: Any, kind: str, site: Any) -> Device:
    controller = await _controller(world, kind, site)
    return await _saved(
        world,
        Device(
            name=f"{kind} gateway",
            ip_address="192.0.2.10",
            device_type="router",
            site_id=site.id,
            controller_id=controller.id,
            external_id=f"gateway:{uuid4()}",
            status="online",
        ),
    )


async def test_a_tunnel_is_not_made_with_a_gateway_that_cannot_get_it(world: Any) -> None:
    """E1704: only the push said that an OpenWrt router takes none, and the gateway of a
    tunnel cannot be changed. The same tunnel without that gateway can be made."""
    template_id = str((await _template(world)).id)
    openwrt = await _gateway(world, "openwrt", world.sites[0])
    mikrotik = await _gateway(world, "mikrotik", world.sites[1])
    body = {
        "template_id": template_id,
        "site_a_id": str(world.sites[0].id),
        "site_b_id": str(world.sites[1].id),
        "gateway_b_device_id": str(mikrotik.id),
    }

    refused = await world.ask("POST", "/tunnels", {**body, "gateway_a_device_id": str(openwrt.id)})
    mesh = await world.ask(
        "POST",
        "/tunnels/mesh",
        {"template_id": template_id, "site_ids": [str(site.id) for site in world.sites]},
    )

    for answer in (refused, mesh):
        assert answer.status_code == 400, answer.text
        assert "openwrt gateway: a openwrt gateway cannot receive" in answer.text
    mine = SiteToSiteTunnel.organization_id == world.org.id
    assert (await world.db.execute(select(SiteToSiteTunnel).where(mine))).scalars().all() == []
    made = await world.ask("POST", "/tunnels", body)
    assert made.status_code == 201, made.text


# -- overlays


@pytest.mark.parametrize("asked", ["198.51.100.0/24", "198.51.100.0%2F24"])
async def test_the_tailscale_discovery_takes_a_network(
    world: Any, monkeypatch: pytest.MonkeyPatch, asked: str
) -> None:
    """E1705: its slash made the path another one, a 404, also when it was encoded."""
    found: list[str] = []

    async def _discover(_self: Any, subnet: str) -> list[Any]:
        found.append(subnet)
        return []

    monkeypatch.setattr(vpn_integration.TailscaleService, "discover_site_devices", _discover)

    answer = await world.ask("GET", f"/tailscale/discover/{asked}")
    wrong = await world.ask("GET", "/tailscale/discover/198.51.100.0/99")

    assert (answer.status_code, answer.json()) == (200, []), answer.text
    assert found == ["198.51.100.0/24"]
    assert wrong.status_code == 400


@pytest.mark.parametrize("connected", [True, False])
async def test_a_netbird_ping_reaches_nothing_while_netbird_is_not_connected(
    world: Any, monkeypatch: pytest.MonkeyPatch, connected: bool
) -> None:
    """E1711: the answer to a plain ping, which came by another way, read as a peer that
    is reachable through NetBird."""

    async def _status(_self: Any, refresh: bool = False) -> dict[str, Any]:
        return {"connected": connected, "peers": []}

    async def _ping(*_args: Any) -> float:
        return 1.5

    monkeypatch.setattr(vpn_integration.NetbirdService, "get_status", _status)
    monkeypatch.setattr(vpn_integration, "icmp_ping", _ping)

    answer = await world.ask("POST", "/netbird/ping?target=198.51.100.7")

    assert answer.status_code == 200, answer.text
    assert answer.json() == {
        "target": "198.51.100.7",
        "reachable": connected,
        "latency_ms": 1.5 if connected else None,
    }


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("GET", "servers", None),
        ("POST", "import", {"vpn_type": "wireguard", "vpn_server_id": "1"}),
        ("POST", "sync-subnets", None),
    ],
)
async def test_a_gateway_that_is_not_there_is_not_found(
    world: Any, method: str, path: str, body: Any
) -> None:
    """E1711: a 400. One that is there and has no VPN stays a 400."""
    omada = await _controller(world, "omada")
    if body is not None:
        body = {**body, "site_id": str(world.sites[0].id)}

    missing = await world.ask(method, f"/brain/{uuid4()}/{path}", body)
    no_vpn = await world.ask(method, f"/brain/{omada.id}/{path}", body)

    assert missing.status_code == 404, missing.text
    assert no_vpn.status_code == 400, no_vpn.text


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("GET", "servers", None),
        ("POST", "import", {"vpn_type": "wireguard", "vpn_server_id": "1"}),
        ("POST", "sync-subnets", None),
    ],
)
async def test_a_gateway_that_does_not_answer_is_no_error_of_the_server(
    world: Any, monkeypatch: pytest.MonkeyPatch, method: str, path: str, body: Any
) -> None:
    """It was a 500 "Failed to import VPN config from brain", with nothing in the log."""
    gateway = await _controller(world, "opnsense")
    if body is not None:
        body = {**body, "site_id": str(world.sites[0].id)}

    async def _no_answer(*_args: Any, **_kwargs: Any) -> Any:
        raise AdapterConnectionError("OPNsense connection error after 3 attempt(s)")

    monkeypatch.setattr(brain_vpn, "get_adapter", _no_answer)

    answer = await world.ask(method, f"/brain/{gateway.id}/{path}", body)

    assert answer.status_code == 502, answer.text
    assert "OPNsense connection error" in answer.text
