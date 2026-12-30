"""A site's first role map saves (PUT /api/v1/firewall/topology/{site_id}).

Found on the lab FreeSDN (2026-12-07): the first role map of a site, sent without an
``authority_map``, failed with a 500 every time. The service called the column's default
(``SiteRoleMap.authority_map.default.arg()``), which SQLAlchemy wraps in a callable that
takes the INSERT's execution context. Once that saved, the route's answer failed too: it
read the map's assignments lazily outside the session's async context (MissingGreenlet).
Real PostgreSQL: the map and its assignments are read back from the database, and the
saved map is serialized as the route sends it.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import select

from app.core.crypto import encrypt_dict
from app.models.core import Organization, Site
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.api import role_map_api
from app.modules.gateway.models import (
    ResourceAuthority,
    SiteRoleAssignment,
    SiteRoleMap,
    default_authority_map,
)
from app.modules.gateway.schemas import SiteRoleMapResponse, SiteRoleMapUpdate
from app.modules.gateway.services.role_map_service import RoleMapError, RoleMapService


@pytest_asyncio.fixture
async def place(db_session):
    org = Organization(name="role map create", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    gw = GatewayConnection(
        org_id=org.id,
        site_id=site.id,
        name="gw",
        vendor="openwrt",
        host="192.0.2.30",
        port=443,
        verify_ssl=True,
        credentials=encrypt_dict({"username": "u", "password": "p"}),
        settings={},
        sync_enabled=False,
    )
    db_session.add(gw)
    await db_session.commit()
    return org, site, gw


async def _stored(db_session, site_id) -> tuple[SiteRoleMap, list[SiteRoleAssignment]]:
    db_session.expire_all()
    role_map = (
        await db_session.execute(select(SiteRoleMap).where(SiteRoleMap.site_id == site_id))
    ).scalar_one()
    rows = (
        await db_session.execute(
            select(SiteRoleAssignment).where(SiteRoleAssignment.role_map_id == role_map.id)
        )
    ).scalars()
    return role_map, list(rows)


async def test_a_sites_first_role_map_without_an_authority_map_saves(db_session, place) -> None:
    org, site, gw = place
    site_id, gw_id = site.id, str(gw.id)

    await RoleMapService(db_session).upsert_role_map(
        org.id, site_id, [{"gateway_id": gw_id, "device_type": "gateway", "role": "brain"}]
    )
    await db_session.commit()

    role_map, rows = await _stored(db_session, site_id)
    assert role_map.authority_map == {k: str(v) for k, v in default_authority_map().items()}
    assert role_map.authority_map["vlan_l2"] == ResourceAuthority.FREESDN
    assert [(str(r.gateway_id), r.role) for r in rows] == [(gw_id, "brain")]


async def test_a_sites_first_role_map_keeps_the_authority_map_it_was_given(
    db_session, place
) -> None:
    org, site, gw = place
    given = {"vlan_l2": "limb", "dhcp_scope": "external"}

    await RoleMapService(db_session).upsert_role_map(
        org.id,
        site.id,
        [{"gateway_id": str(gw.id), "device_type": "gateway", "role": "brain"}],
        authority_map=given,
    )
    await db_session.commit()

    role_map, _ = await _stored(db_session, site.id)
    assert role_map.authority_map == given


async def test_a_role_map_made_without_the_service_takes_the_same_default(
    db_session, place
) -> None:
    org, site, _ = place
    site_id = site.id
    db_session.add(SiteRoleMap(organization_id=org.id, site_id=site_id))
    await db_session.commit()

    role_map, _ = await _stored(db_session, site_id)
    assert role_map.authority_map == {k: str(v) for k, v in default_authority_map().items()}


async def test_the_saved_role_map_answers_as_the_route_sends_it(db_session, place) -> None:
    org, site, gw = place
    site_id, gw_id = site.id, str(gw.id)
    svc = RoleMapService(db_session)

    saved = await svc.upsert_role_map(
        org.id, site_id, [{"gateway_id": gw_id, "device_type": "gateway", "role": "brain"}]
    )
    body = SiteRoleMapResponse.model_validate(saved)
    assert [(str(a.gateway_id), a.role, a.priority) for a in body.assignments] == [
        (gw_id, "brain", 0)
    ]

    replaced = await svc.upsert_role_map(
        org.id,
        site_id,
        [{"gateway_id": gw_id, "device_type": "gateway", "role": "brain", "priority": 5}],
    )
    body = SiteRoleMapResponse.model_validate(replaced)
    assert [(str(a.gateway_id), a.role, a.priority) for a in body.assignments] == [
        (gw_id, "brain", 5)
    ]


async def test_a_gateway_of_another_site_is_not_valid(db_session, place, monkeypatch) -> None:
    """E1606: the check said "valid" and the map was saved, and then every VLAN of the site
    was refused, since a distribution writes to its own site's gateways only. Both say now
    which site the gateway is at. One without a site may be in any site's map."""
    org, site, gw = place
    monkeypatch.setattr(role_map_api, "assert_can_access_site", lambda *_a, **_kw: None)
    branch = Site(name="branch", slug=uuid4().hex, organization_id=org.id)
    db_session.add(branch)
    await db_session.flush()
    service, user = RoleMapService(db_session), SimpleNamespace(organization_id=org.id)
    assignment = {"gateway_id": str(gw.id), "device_type": "gateway", "role": "brain"}
    body = SiteRoleMapUpdate(assignments=[assignment])

    async def checked(site_id) -> dict:
        return await role_map_api.validate_role_map(site_id, body, user, service)

    said = await checked(branch.id)
    assert said["is_valid"] is False
    assert any("Gateway gw is at another site (s)" in error for error in said["errors"]), said
    with pytest.raises(RoleMapError, match=r"Gateway gw is at another site \(s\)"):
        await service.upsert_role_map(org.id, branch.id, [assignment])
    assert (await checked(site.id))["is_valid"] is True

    gw.site_id = None
    await db_session.flush()
    assert (await checked(branch.id))["is_valid"] is True

    branch.deleted_at = datetime.now(UTC)
    await db_session.flush()
    with pytest.raises(RoleMapError, match="not found"):
        await service.upsert_role_map(org.id, branch.id, [assignment])
