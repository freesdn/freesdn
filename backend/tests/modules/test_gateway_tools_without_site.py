# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The gateway tools (ping, traceroute, DNS lookup, backup, firmware, service restart) reach
a gateway without a site, for the people the gateway pages show it to and no one else."""

from __future__ import annotations

from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest_asyncio
from fastapi import HTTPException

from app.core.dependencies import CurrentUser
from app.models.core import Organization, Site, User
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.adapter_helpers import get_gateway


@pytest_asyncio.fixture
async def world(db_session) -> SimpleNamespace:
    orgs = [Organization(name=f"n9 {n}", slug=uuid4().hex) for n in range(2)]
    db_session.add_all(orgs)
    await db_session.flush()
    sites = [Site(name="s", slug=uuid4().hex, organization_id=org.id) for org in orgs]
    db_session.add_all(sites)
    await db_session.flush()

    def gateway(org: Organization, site: Site | None) -> GatewayConnection:
        return GatewayConnection(
            name="gw",
            org_id=org.id,
            site_id=site.id if site else None,
            vendor="openwrt",
            host="192.0.2.80",
            port=443,
        )

    own, sited, foreign = gateway(orgs[0], None), gateway(orgs[0], sites[0]), gateway(orgs[1], None)
    crossed = gateway(orgs[0], sites[1])  # a site of the other organization
    db_session.add_all([own, sited, foreign, crossed])
    await db_session.commit()
    return SimpleNamespace(
        db=db_session,
        org=orgs[0].id,
        site=sites[0].id,
        own=own.id,
        sited=sited.id,
        foreign=foreign.id,
        crossed=crossed.id,
    )


def _user(org_id: UUID, role: str, grants: set[UUID]) -> CurrentUser:
    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        organization_id=org_id,
        role=role,
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(user=user, permissions=["gateway:read"], accessible_site_ids=grants)


async def _found(world: SimpleNamespace, gateway: UUID, user: CurrentUser) -> bool:
    try:
        gw = await get_gateway(world.db, gateway, organization_id=world.org, current_user=user)
    except HTTPException as exc:
        assert exc.status_code == 404
        return False
    assert gw.id == gateway
    return True


async def test_the_tools_find_a_gateway_without_a_site(world: SimpleNamespace) -> None:
    """E1607: the tools page answered "Gateway not found" for a gateway that the other
    gateway pages show. Another organization's stays hidden, with and without a site."""
    admin = _user(world.org, "org_admin", set())
    found = {n: await _found(world, getattr(world, n), admin) for n in ("own", "sited")}
    assert found == {"own": True, "sited": True}
    assert not await _found(world, world.foreign, admin)
    assert not await _found(world, world.crossed, admin)


async def test_a_person_limited_to_sites_does_not_reach_it(world: SimpleNamespace) -> None:
    """E1607: as on the gateway pages, which show such a person their sites' gateways only."""
    limited = _user(world.org, "site_admin", {world.site})
    assert await _found(world, world.sited, limited)
    assert not await _found(world, world.own, limited)
