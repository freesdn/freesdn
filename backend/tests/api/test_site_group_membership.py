# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A site can be put in a site group (lab, 2026-12-10).

No route or schema set ``Site.site_group_id``: a site group could be made, renamed
and nested, but never hold a site, so the site-group level of config template
inheritance never applied. Real PostgreSQL.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.api.v1.endpoints import enterprise as ep
from app.models.core import Organization, Site, User
from app.models.enterprise import SiteGroup


def _user(org_id, granted=None, role="org_admin"):
    from app.core.dependencies import CurrentUser

    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        organization_id=org_id,
        role=role,
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(user=user, permissions=["*"], accessible_site_ids=set(granted or set()))


async def _org(db):
    org = Organization(name="Groups", slug=f"groups-{uuid4().hex[:8]}")
    db.add(org)
    await db.flush()
    sites = []
    for name in ("Core", "Branch", "Lab"):
        site = Site(name=name, slug=f"{name.lower()}-{uuid4().hex[:8]}", organization_id=org.id)
        db.add(site)
        sites.append(site)
    groups = [SiteGroup(organization_id=org.id, name=n) for n in ("Europe", "Office")]
    db.add_all(groups)
    await db.flush()
    return org, sites, groups


async def _members(db, group, user):
    rows = await ep.list_site_group_sites(group.id, db=db, user=user)
    return [s.name for s in rows]


async def test_a_site_joins_moves_and_leaves_a_group(db_session):
    org, (core, branch, _lab), (europe, office) = await _org(db_session)
    admin = _user(org.id)

    added = await ep.add_site_to_group(europe.id, core.id, db=db_session, user=admin)
    await ep.add_site_to_group(europe.id, branch.id, db=db_session, user=admin)
    assert added.name == "Core"
    assert await _members(db_session, europe, admin) == ["Branch", "Core"]

    # In at most one group: adding it to another moves it.
    await ep.add_site_to_group(office.id, branch.id, db=db_session, user=admin)
    assert await _members(db_session, europe, admin) == ["Core"]
    assert await _members(db_session, office, admin) == ["Branch"]

    # Taking a site out of a group it is not in changes nothing.
    await ep.remove_site_from_group(europe.id, branch.id, db=db_session, user=admin)
    assert await _members(db_session, office, admin) == ["Branch"]
    await ep.remove_site_from_group(europe.id, core.id, db=db_session, user=admin)
    assert await _members(db_session, europe, admin) == []


async def test_another_organisations_group_or_site_is_not_found(db_session):
    org, (core, _branch, _lab), (europe, _office) = await _org(db_session)
    other, (other_site, *_), (other_group, _) = await _org(db_session)
    admin = _user(org.id)

    with pytest.raises(HTTPException) as exc:
        await ep.add_site_to_group(other_group.id, core.id, db=db_session, user=admin)
    assert exc.value.status_code == 404
    with pytest.raises(HTTPException) as exc:
        await ep.add_site_to_group(europe.id, other_site.id, db=db_session, user=admin)
    assert exc.value.status_code == 404
    assert other_site.site_group_id is None


async def test_a_site_limited_operator_reaches_its_granted_sites_only(db_session):
    org, (core, branch, _lab), (europe, _office) = await _org(db_session)
    admin = _user(org.id)
    await ep.add_site_to_group(europe.id, core.id, db=db_session, user=admin)
    await ep.add_site_to_group(europe.id, branch.id, db=db_session, user=admin)

    operator = _user(org.id, granted={core.id}, role="operator")
    assert await _members(db_session, europe, operator) == ["Core"]
    with pytest.raises(HTTPException) as exc:
        await ep.remove_site_from_group(europe.id, branch.id, db=db_session, user=operator)
    assert exc.value.status_code == 404
    assert await _members(db_session, europe, admin) == ["Branch", "Core"]


async def test_an_account_limited_to_sites_leaves_the_groups_alone(db_session):
    from app.schemas.enterprise import SiteGroupCreate, SiteGroupUpdate

    org, (core, branch, _lab), (europe, office) = await _org(db_session)
    admin = _user(org.id)
    await ep.add_site_to_group(europe.id, core.id, db=db_session, user=admin)
    await ep.add_site_to_group(europe.id, branch.id, db=db_session, user=admin)

    limited = _user(org.id, granted={core.id}, role="site_admin")
    for refused in (
        ep.create_site_group(SiteGroupCreate(name="Mine"), db=db_session, user=limited),
        ep.update_site_group(
            europe.id, SiteGroupUpdate(parent_id=office.id), db=db_session, user=limited
        ),
        ep.delete_site_group(europe.id, db=db_session, user=limited),
    ):
        with pytest.raises(HTTPException) as exc:
            await refused
        assert exc.value.status_code == 403
    assert europe.parent_id is None
    assert await _members(db_session, europe, admin) == ["Branch", "Core"]

    # An account for the whole organization still can.
    everywhere = _user(org.id, role="site_admin")
    await ep.delete_site_group(europe.id, db=db_session, user=everywhere)
    assert branch.site_group_id is None


async def test_a_group_name_in_use_is_refused_in_words(db_session):
    """It was "Internal server error", on making a group and on renaming one."""
    org, (core, branch, _lab), (europe, office) = await _org(db_session)
    admin = _user(org.id)
    ids, own = (core.id, branch.id, office.id), org.id
    await db_session.commit()

    async def taken(call, words):
        with pytest.raises(HTTPException) as refused:
            await call
        assert (refused.value.status_code, refused.value.detail) == (409, words)

    words = "A site group with this name exists already."
    new = ep.SiteGroupCreate(name="Europe")
    await taken(ep.create_site_group(new, db=db_session, user=admin), words)
    rename = ep.SiteGroupUpdate(name="Europe")
    await taken(ep.update_site_group(ids[2], rename, db=db_session, user=_user(own)), words)

    words = "This site has a device group with this name already."
    admin = _user(own)
    first = await ep.create_device_group(
        ep.DeviceGroupCreate(name="Floor 1", site_id=ids[0]), db=db_session, user=admin
    )
    first_id = first.id
    again = ep.DeviceGroupCreate(name="Floor 1", site_id=ids[0])
    await taken(ep.create_device_group(again, db=db_session, user=admin), words)
    other = ep.DeviceGroupCreate(name="Floor 1", site_id=ids[1])
    moved = await ep.create_device_group(other, db=db_session, user=_user(own))
    assert moved.id != first_id
    move = ep.DeviceGroupUpdate(site_id=ids[0])
    await taken(ep.update_device_group(moved.id, move, db=db_session, user=_user(own)), words)
