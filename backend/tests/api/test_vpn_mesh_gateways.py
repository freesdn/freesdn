# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A tunnel mesh takes each site's gateway, and a refused tunnel says why.

Found on fsdn-lab (2026-12-10): ``POST /vpn/tunnels/mesh`` made bare records, with no
gateway on either side and nothing pushed. Nothing can set a tunnel's gateway
afterwards, so each mesh tunnel's push answered "No gateway device assigned" for good.
The mesh now goes through ``create_tunnel`` with each site's gateway; a site with
more than one is refused. Both routes answered every refusal "VPN tunnel creation
failed" ("already exists" included); the refusals written for users now reach them,
any other error keeps the generic answer. A tunnel from a site to itself was taken.

Real PostgreSQL through the ``db_session`` savepoint fixture; requests go through
the real endpoints."""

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
from app.models.devices import Device
from app.models.vpn import SiteToSiteTunnel, VPNTunnelTemplate
from app.services.vpn_orchestration import AWAITS_KEYS, VPNOrchestrationService


@pytest.fixture
async def world(db_session: AsyncSession) -> AsyncIterator[Any]:
    org = Organization(id=uuid4(), name="Mesh probe", slug="mesh-" + uuid4().hex[:10])
    db_session.add(org)
    await db_session.flush()
    sites: dict[str, Any] = {}
    for key in ("a", "b", "c", "d"):
        site = Site(
            id=uuid4(), organization_id=org.id, name=f"Site {key.upper()}",
            slug=f"{key}-" + uuid4().hex[:8],
        )  # fmt: skip
        db_session.add(site)
        sites[key] = site.id
    await db_session.flush()
    gateways: dict[str, list[Any]] = {"a": [], "b": [], "c": [], "d": []}
    for key, name in (("a", "fw-a"), ("b", "fw-b"), ("d", "fw-d1"), ("d", "fw-d2")):
        device = Device(
            id=uuid4(), name=name, ip_address="198.51.100.1", device_type="firewall",
            site_id=sites[key], external_id=f"gateway:{uuid4()}", status="online",
        )  # fmt: skip
        db_session.add(device)
        gateways[key].append(device.id)
    admin = User(
        id=uuid4(),
        email=f"mesh-{uuid4().hex[:8]}@example.com",
        username=f"mesh-{uuid4().hex[:8]}",
        hashed_password=get_password_hash("Mesh-Probe-Passw0rd!"),
        role="org_admin",
        is_active=True,
        is_verified=True,
        organization_id=org.id,
    )
    db_session.add(admin)
    template = VPNTunnelTemplate(
        id=uuid4(), organization_id=org.id, name="wg", vpn_type="wireguard",
        topology="full_mesh", config_template={}, default_subnets=[],
    )  # fmt: skip
    db_session.add(template)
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
                "org_id": org.id,
                "sites": sites,
                "gateways": gateways,
                "template_id": template.id,
                "token": create_access_token(str(admin.id), token_version=admin.token_version),
            },
        )
    finally:
        app.dependency_overrides.pop(get_session, None)


async def _post(world: Any, path: str, body: dict[str, Any]) -> Any:
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        return await client.post(
            f"/api/v1/vpn{path}", json=body, headers={"Authorization": f"Bearer {world.token}"}
        )


async def _mesh(world: Any, *keys: str) -> Any:
    return await _post(world, "/tunnels/mesh", {
        "template_id": str(world.template_id),
        "site_ids": [str(world.sites[k]) for k in keys],
    })  # fmt: skip


async def _tunnels(world: Any) -> list[SiteToSiteTunnel]:
    rows = await world.db.execute(
        select(SiteToSiteTunnel).where(SiteToSiteTunnel.organization_id == world.org_id)
    )
    return list(rows.scalars().all())


async def test_a_mesh_takes_each_sites_gateway(world: Any) -> None:
    response = await _mesh(world, "a", "b", "c")
    assert response.status_code == 201, response.text
    gw = {k: (v[0] if v else None) for k, v in world.gateways.items()}
    site_key = {v: k for k, v in world.sites.items()}
    sides = {
        (site_key[t.site_a_id], site_key[t.site_b_id]): (
            t.gateway_a_device_id, t.gateway_b_device_id, t.status, t.error_message,
        )
        for t in await _tunnels(world)
    }  # fmt: skip
    assert sides == {
        ("a", "b"): (gw["a"], gw["b"], "pending", AWAITS_KEYS),
        ("a", "c"): (gw["a"], None, "pending", AWAITS_KEYS),
        ("b", "c"): (gw["b"], None, "pending", AWAITS_KEYS),
    }


async def test_a_site_with_two_gateways_is_refused_with_its_names(world: Any) -> None:
    response = await _mesh(world, "a", "d")
    assert response.status_code == 400, response.text
    detail = response.text
    assert "Site D" in detail and "fw-d1" in detail and "fw-d2" in detail
    assert await _tunnels(world) == []


async def test_a_mesh_of_one_site_named_twice_is_refused(world: Any) -> None:
    response = await _mesh(world, "a", "a")
    assert response.status_code == 400
    assert "At least 2 sites" in response.text
    assert await _tunnels(world) == []


async def test_a_second_tunnel_between_two_sites_says_so(world: Any) -> None:
    body = {
        "template_id": str(world.template_id),
        "site_a_id": str(world.sites["a"]),
        "site_b_id": str(world.sites["b"]),
    }
    assert (await _post(world, "/tunnels", body)).status_code == 201
    again = await _post(world, "/tunnels", body)
    assert again.status_code == 400
    assert "already exists" in again.text


async def test_a_tunnel_from_a_site_to_itself_is_refused(world: Any) -> None:
    body = {
        "template_id": str(world.template_id),
        "site_a_id": str(world.sites["a"]),
        "site_b_id": str(world.sites["a"]),
    }
    response = await _post(world, "/tunnels", body)
    assert response.status_code == 400
    assert "two different sites" in response.text


async def test_any_other_error_keeps_the_generic_answer(
    world: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def broken(*args: Any, **kwargs: Any) -> Any:
        raise ValueError("internal detail that stays in the log")

    monkeypatch.setattr(VPNOrchestrationService, "create_tunnel", broken)
    body = {
        "template_id": str(world.template_id),
        "site_a_id": str(world.sites["a"]),
        "site_b_id": str(world.sites["b"]),
    }
    response = await _post(world, "/tunnels", body)
    assert response.status_code == 400
    assert "VPN tunnel creation failed" in response.text
    assert "internal detail" not in response.text
