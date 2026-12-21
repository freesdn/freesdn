# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Agent WireGuard provisioning writes the agent's own config and a config the agent
can bring up.

Found on fsdn-lab (2026-12-10):

* it looked up the site's VPN config, whatever it was, and wrote the agent's key over
  its peer key: a brain import, an OpenVPN profile or FreeSDN's own WireGuard link
  lost its peer, and a site with two configs could not be provisioned at all;
* the agent's config sent the site's own subnets into the tunnel: wg-quick on the
  agent routes its own LAN away, or refuses to come up because the route exists;
* it took 0.0.0.0/0 as the agent's tunnel address, and a default route as a site
  subnet (which the hub then routes to the agent);
* the config it made was labelled ``manual``.

Real PostgreSQL through the ``db_session`` savepoint fixture; the request goes
through the real endpoint."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, get_password_hash
from app.db.session import get_session
from app.main import app
from app.models.core import Organization, Site, User
from app.models.vpn import SiteVPNConfiguration

HUB_KEY = "H" * 43 + "="
BRAIN_KEY = "B" * 43 + "="


@pytest.fixture
async def world(db_session: AsyncSession) -> AsyncIterator[Any]:
    org = Organization(id=uuid4(), name="Agent WG probe", slug="agent-wg-" + uuid4().hex[:10])
    db_session.add(org)
    await db_session.flush()
    site = Site(id=uuid4(), organization_id=org.id, name="Branch", slug="br-" + uuid4().hex[:8])
    db_session.add(site)
    await db_session.flush()
    admin = User(
        id=uuid4(),
        email=f"agent-wg-{uuid4().hex[:8]}@example.com",
        username=f"agent-wg-{uuid4().hex[:8]}",
        hashed_password=get_password_hash("Agent-WG-Passw0rd!"),
        role="org_admin",
        is_active=True,
        is_verified=True,
        organization_id=org.id,
    )
    db_session.add(admin)
    brain = SiteVPNConfiguration(
        id=uuid4(),
        site_id=site.id,
        organization_id=org.id,
        vpn_type="wireguard",
        vpn_source="brain_import",
        enabled=True,
        wireguard_interface="wg0",
        wireguard_peer_public_key=BRAIN_KEY,
        wireguard_endpoint="203.0.113.7:51820",
        status="connected",
    )
    db_session.add(brain)
    await db_session.flush()

    async def _session() -> AsyncIterator[AsyncSession]:
        yield db_session

    app.dependency_overrides[get_session] = _session
    try:
        yield type(
            "World",
            (),
            {
                "db": db_session,
                "site_id": site.id,
                "brain_id": brain.id,
                "token": create_access_token(str(admin.id), token_version=admin.token_version),
            },
        )
    finally:
        app.dependency_overrides.pop(get_session, None)


async def _provision(world: Any, **change: Any) -> Any:
    body = {
        "site_id": str(world.site_id),
        "server_public_key": HUB_KEY,
        "server_endpoint": "hub.example.net:51820",
        "agent_address": "10.100.0.5/32",
        "site_subnets": ["10.20.0.0/24"],
        **change,
    }
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        return await client.post(
            "/api/v1/vpn/wireguard/provision-agent",
            json=body,
            headers={"Authorization": f"Bearer {world.token}"},
        )


async def _configs(world: Any) -> list[SiteVPNConfiguration]:
    world.db.expire_all()
    rows = await world.db.execute(
        select(SiteVPNConfiguration).where(SiteVPNConfiguration.site_id == world.site_id)
    )
    return list(rows.scalars().all())


def _allowed(config_text: str, section: str) -> list[str]:
    """The AllowedIPs of the first [Peer] in a WireGuard config."""
    lines = config_text.split(section, 1)[1].splitlines()
    value = next(ln for ln in lines if ln.strip().startswith("AllowedIPs"))
    return [p.strip() for p in value.split("=", 1)[1].split(",")]


async def test_the_sites_other_config_keeps_its_peer(world: Any) -> None:
    response = await _provision(world)
    assert response.status_code == 200, response.text
    configs = {c.id: c for c in await _configs(world)}
    assert configs[world.brain_id].wireguard_peer_public_key == BRAIN_KEY
    [agent] = [c for c in configs.values() if c.id != world.brain_id]
    assert agent.vpn_source == "agent_provision"
    assert agent.wireguard_peer_public_key == response.json()["agent_public_key"]
    assert agent.remote_subnets == ["10.20.0.0/24"]


async def test_provisioning_again_renews_the_agents_own_config(world: Any) -> None:
    first = await _provision(world)
    second = await _provision(world, site_subnets=["10.20.0.0/24", "10.21.0.0/24"])
    assert (first.status_code, second.status_code) == (200, 200), second.text
    agents = [c for c in await _configs(world) if c.id != world.brain_id]
    assert len(agents) == 1
    assert agents[0].wireguard_peer_public_key == second.json()["agent_public_key"]
    assert agents[0].remote_subnets == ["10.20.0.0/24", "10.21.0.0/24"]


async def test_the_agent_does_not_route_its_own_lan_into_the_tunnel(world: Any) -> None:
    reply = (await _provision(world)).json()
    assert _allowed(reply["agent_config"], "[Peer]") == ["10.100.0.0/16"]
    assert _allowed(reply["server_peer_block"], "[Peer]") == ["10.100.0.5/32", "10.20.0.0/24"]


async def test_a_tunnel_outside_the_pool_is_routed_too(world: Any) -> None:
    reply = (await _provision(world, agent_address="198.18.44.20/24")).json()
    assert _allowed(reply["agent_config"], "[Peer]") == ["10.100.0.0/16", "198.18.44.0/24"]
    assert _allowed(reply["server_peer_block"], "[Peer]")[0] == "198.18.44.20/32"


@pytest.mark.parametrize(
    "change",
    [
        {"agent_address": "0.0.0.0/0"},
        {"agent_address": "127.0.0.2/32"},
        {"agent_address": "169.254.1.1/16"},
        {"agent_address": "10.100.0.0/24"},
        {"site_subnets": ["0.0.0.0/0"]},
        {"site_subnets": ["8.0.0.0/8"]},
    ],
    ids=["default", "loopback", "link-local", "network-address", "default-subnet", "public-/8"],
)
async def test_unusable_addresses_are_refused(world: Any, change: dict[str, Any]) -> None:
    response = await _provision(world, **change)
    assert response.status_code == 422, response.text
    assert [c.id for c in await _configs(world)] == [world.brain_id]
