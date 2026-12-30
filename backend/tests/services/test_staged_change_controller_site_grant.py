# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A staged change with no site of its own is judged by its controller's site.

Found on the lab (2026-12-10, a site_admin granted only Lab Core): the per-gateway
routes stage controller-scoped changes with ``site_id=None``, and every per-user
grant check in the staging service keyed on ``change.site_id``, so for those changes:

- a READ-only grant on the gateway's site still staged (201) and could apply;
- the site-limited user's pending list left out the change they had just staged
  (``NULL IN (granted sites)`` is never true), while the admin saw it.

Real PostgreSQL; the request user is set the way the auth dependency sets it.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.core.dependencies import CurrentUser
from app.core.site_access import current_user_var
from app.db.models import Controller
from app.models.core import Organization, Site, User
from app.services.adapter_staging import AdapterStagingService

FEATURE = "mikrotik.firewall.address_list"
PAYLOAD = {"list": "fsdn-test", "address": "192.0.2.91"}


@pytest.fixture
async def lab(db_session):
    org = Organization(name="grant lab", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    core = Site(organization_id=org.id, name="Lab Core", slug=uuid4().hex)
    main = Site(organization_id=org.id, name="Main Site", slug=uuid4().hex)
    db_session.add_all([core, main])
    await db_session.flush()
    ctrl = Controller(
        site_id=core.id, name="lab gateway", controller_type="mikrotik", host="192.0.2.60", port=443
    )
    user = User(
        username=uuid4().hex,
        email=uuid4().hex + "@grant.example.test",
        hashed_password="synthetic",
        role="site_admin",
        organization_id=org.id,
        is_active=True,
    )
    db_session.add_all([ctrl, user])
    await db_session.flush()
    return {"org": org, "core": core, "main": main, "ctrl": ctrl, "user": user}


def _as(lab, site_key: str, level: str):
    """Make the request user a site_admin holding one grant."""
    site = lab[site_key].id
    principal = CurrentUser(
        lab["user"],
        permissions=["controller:write"],
        accessible_site_ids={site},
        site_access_levels={site: level},
    )
    return current_user_var.set(principal)


async def _stage(db, lab):
    return await AdapterStagingService(db).stage_change(
        organization_id=lab["org"].id,
        controller_id=lab["ctrl"].id,
        feature=FEATURE,
        operation="create",
        payload=dict(PAYLOAD),
    )


async def test_a_read_grant_cannot_stage_on_its_sites_gateway(db_session, lab):
    token = _as(lab, "core", "read")
    try:
        with pytest.raises(HTTPException) as exc:
            await _stage(db_session, lab)
    finally:
        current_user_var.reset(token)
    assert exc.value.status_code == 403
    assert "read-only" in exc.value.detail


async def test_the_site_limited_user_sees_the_change_they_staged(db_session, lab):
    token = _as(lab, "core", "write")
    try:
        change = await _stage(db_session, lab)
        assert change.site_id is None  # controller-scoped, as the gateway routes stage
        listed = await AdapterStagingService(db_session).list_pending(
            organization_id=lab["org"].id, controller_id=lab["ctrl"].id
        )
    finally:
        current_user_var.reset(token)
    assert [c.id for c in listed] == [change.id]

    other = _as(lab, "main", "write")
    try:
        # As for a gateway that FreeSDN does not have (E1722): an empty list for this one and
        # a 404 for that one would tell which ids exist.
        with pytest.raises(HTTPException) as hidden:
            await AdapterStagingService(db_session).list_pending(
                organization_id=lab["org"].id, controller_id=lab["ctrl"].id
            )
        with pytest.raises(HTTPException) as exc:
            await AdapterStagingService(db_session).get(change.id)
    finally:
        current_user_var.reset(other)
    assert (hidden.value.status_code, hidden.value.detail) == (404, "controller not found")
    assert exc.value.status_code == 404


async def test_a_grant_reduced_to_read_cannot_apply(db_session, lab, monkeypatch):
    token = _as(lab, "core", "write")
    try:
        change = await _stage(db_session, lab)
    finally:
        current_user_var.reset(token)

    async def _writable(_self):
        return False

    monkeypatch.setattr(AdapterStagingService, "read_only_now", _writable)
    called = []

    async def applier(_change):
        called.append(_change.id)
        return {"ok": True}

    token = _as(lab, "core", "read")
    try:
        with pytest.raises(HTTPException) as exc:
            await AdapterStagingService(db_session).apply_change(
                change.id, force=True, applier=applier
            )
    finally:
        current_user_var.reset(token)
    assert exc.value.status_code == 403
    assert "read-only" in exc.value.detail
    assert called == []
