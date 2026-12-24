# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E661: a site administrator edits the own site and deletes none.

The role table gave a site administrator ``site:read`` alone, while the routes went by the
role and let the account edit and delete a site. The edit asks for ``site:update`` now and
the deletion for ``site:delete``, which only an organization administrator holds.
"""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.api_keys import APIKey, generate_api_key
from app.models.core import Organization, Site, User, UserSiteAccess
from tests.account_helpers import (
    account,
    client_from,
    fresh_address,
    organization,
    signed_in,
    use_session,
)

_YES, _NO, _GONE = 200, 403, 204


async def _site(db: AsyncSession, org: Organization, name: str) -> Site:
    site = Site(id=uuid4(), organization_id=org.id, name=name, slug=uuid4().hex)
    db.add(site)
    await db.flush()
    return site


async def _grant(db: AsyncSession, user: User, site: Site, level: str) -> None:
    db.add(UserSiteAccess(user_id=user.id, site_id=site.id, access_level=level))
    await db.flush()


async def _edit_and_delete(client: Any, site: Site) -> tuple[int, int]:
    url = f"/api/v1/sites/{site.id}"
    edited = await client.patch(url, json={"description": "Second floor"})
    assert (site.description == "Second floor") is (edited.status_code == _YES)
    deleted = await client.delete(url)
    assert (site.deleted_at is not None) is (deleted.status_code == _GONE)
    return edited.status_code, deleted.status_code


@pytest.mark.parametrize(
    ("role", "grant", "expected"),
    [
        ("super_admin", None, (_YES, _GONE)),
        ("org_admin", None, (_YES, _GONE)),
        ("site_admin", None, (_YES, _NO)),
        ("site_admin", "admin", (_YES, _NO)),
        ("site_admin", "write", (_NO, _NO)),
        ("site_admin", "read", (_NO, _NO)),
        ("operator", None, (_NO, _NO)),
        ("operator", "write", (_NO, _NO)),
        ("operator", "admin", (_NO, _NO)),
        ("viewer", None, (_NO, _NO)),
        ("viewer", "write", (_NO, _NO)),
        ("guest", None, (_NO, _NO)),
    ],
)
async def test_who_edits_and_who_deletes_a_site(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    role: str,
    grant: str | None,
    expected: tuple[int, int],
) -> None:
    """``grant``: what the account holds on this site; None is no grant on any site."""
    use_session(db_session, monkeypatch)
    org = await organization(db_session)
    site = await _site(db_session, org, "Main")
    user = await account(db_session, org, role)
    if grant:
        await _grant(db_session, user, site, grant)

    async with signed_in(user) as client:
        assert await _edit_and_delete(client, site) == expected


async def test_an_edit_reaches_no_other_site(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What would move the site, or make it another one, is not part of an edit, and the
    site next door stays closed."""
    use_session(db_session, monkeypatch)
    org, elsewhere = await organization(db_session), await organization(db_session)
    own, other = await _site(db_session, org, "Own"), await _site(db_session, org, "Other")
    user = await account(db_session, org, "site_admin")
    await _grant(db_session, user, own, "admin")
    before = (own.id, own.organization_id, own.slug, own.site_group_id)

    async with signed_in(user) as client:
        edited = await client.patch(
            f"/api/v1/sites/{own.id}",
            json={
                "name": "Renamed",
                "id": str(other.id),
                "organization_id": str(elsewhere.id),
                "slug": other.slug,
                "site_group_id": str(uuid4()),
                "deleted_at": "2026-01-01T00:00:00Z",
                "voip_zero_touch_provisioning": True,
            },
        )
        refused = await client.patch(f"/api/v1/sites/{other.id}", json={"name": "Taken"})

    assert edited.status_code == _YES, edited.text
    await db_session.refresh(own)
    await db_session.refresh(other)
    assert own.name == "Renamed"
    assert (own.id, own.organization_id, own.slug, own.site_group_id) == before
    assert own.deleted_at is None and own.voip_zero_touch_provisioning is False
    assert refused.status_code == _NO and other.name == "Other"


async def test_an_administrator_is_never_limited_to_sites(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The routes of a site went by the exact role ``org_admin``: a super administrator with
    a site assigned was refused on every other one, with an API key that has scopes."""
    use_session(db_session, monkeypatch)
    org = await organization(db_session)
    site, assigned = await _site(db_session, org, "Main"), await _site(db_session, org, "Other")
    owner = await account(db_session, org, "super_admin")
    await _grant(db_session, owner, assigned, "admin")
    key, prefix, key_hash = generate_api_key()
    db_session.add(
        APIKey(
            user_id=owner.id, name="k", key_prefix=prefix, key_hash=key_hash, scopes=["site:*"]
        )
    )
    await db_session.flush()

    async with client_from(fresh_address()) as client:
        client.headers["X-API-Key"] = key
        assert (await client.get(f"/api/v1/sites/{site.id}")).status_code == _YES
        assert await _edit_and_delete(client, site) == (_YES, _GONE)


@pytest.mark.parametrize(
    ("role", "scopes", "expected"),
    [
        ("org_admin", [], (_YES, _GONE)),
        ("org_admin", ["site:*"], (_YES, _GONE)),
        ("org_admin", ["site:update"], (_YES, _NO)),
        ("org_admin", ["site:read", "device:*"], (_NO, _NO)),
        ("site_admin", [], (_YES, _NO)),
        ("site_admin", ["site:update"], (_YES, _NO)),
        ("site_admin", ["site:delete"], (_NO, _NO)),
        ("site_admin", ["site:*"], (_NO, _NO)),
        ("operator", ["site:update"], (_NO, _NO)),
    ],
)
async def test_an_api_key_does_what_its_scopes_and_its_owner_allow(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    role: str,
    scopes: list[str],
    expected: tuple[int, int],
) -> None:
    """Both routes refused every key with scopes, and a key without any had its owner's
    role. A scope counts only while the owner's role holds it."""
    use_session(db_session, monkeypatch)
    org = await organization(db_session)
    site = await _site(db_session, org, "Main")
    owner = await account(db_session, org, role)
    key, prefix, key_hash = generate_api_key()
    db_session.add(
        APIKey(user_id=owner.id, name="k", key_prefix=prefix, key_hash=key_hash, scopes=scopes)
    )
    await db_session.flush()

    async with client_from(fresh_address()) as client:
        client.headers["X-API-Key"] = key
        assert await _edit_and_delete(client, site) == expected
