# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A zero-touch profile holds what a device is set up with, its Wi-Fi keys too (E1341).

The list needed no right at all and returned it as it was; the templates beside it ask for
``config:read`` and hide each secret. And a rule for one controller or site answered 500
when it was made (E1350).
"""

from __future__ import annotations

import inspect
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.api.v1.endpoints import ztp
from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS, CurrentUser
from app.models.core import Controller, Organization, Site, User
from app.models.ztp import ProvisioningProfile

KEY = "a-real-wifi-key"
PAYLOAD = {"wifi": [{"ssid": "office", "psk": KEY}], "vlans": [{"id": 10, "name": "voice"}]}


@pytest.fixture
async def admin(db_session: Any) -> CurrentUser:
    org = Organization(name="ztp", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    user = User(
        email=f"{uuid4().hex}@example.invalid",
        username=uuid4().hex,
        hashed_password="x",
        organization_id=org.id,
        role="org_admin",
        is_active=True,
    )
    db_session.add(user)
    await db_session.commit()
    return CurrentUser(user, permissions=DEFAULT_ROLE_PERMISSIONS["org_admin"])


async def test_a_profile_is_shown_without_its_secrets_and_edited_with_them(
    db_session: Any, admin: CurrentUser
) -> None:
    made = await ztp.create_profile(
        ztp.ProfileCreate(name="ap", device_type="access_point", config_payload=PAYLOAD),
        db_session,
        admin,
    )
    listed = await ztp.list_profiles(None, 1, 20, db_session, admin)
    for shown in (made, listed["items"][0]):
        assert shown["config_payload"]["wifi"] == [{"ssid": "office", "psk": "***REDACTED***"}]
        assert shown["config_payload"]["vlans"] == PAYLOAD["vlans"]

    # The edit sends back what it was shown.
    changed = shown["config_payload"] | {"vlans": []}
    edited = await ztp.update_profile(
        made["id"], ztp.ProfileUpdate(config_payload=changed), db_session, admin
    )

    assert KEY not in str(edited)
    stored = await db_session.get(ProvisioningProfile, made["id"])
    assert stored.config_payload == {"wifi": PAYLOAD["wifi"], "vlans": []}


async def test_the_mark_is_never_stored(db_session: Any, admin: CurrentUser) -> None:
    marked = {"wifi": [{"ssid": "office", "psk": "***REDACTED***"}]}
    with pytest.raises(HTTPException) as refused:
        await ztp.create_profile(
            ztp.ProfileCreate(name="copy", device_type="access_point", config_payload=marked),
            db_session,
            admin,
        )
    assert refused.value.status_code == 422
    made = await ztp.create_profile(
        ztp.ProfileCreate(name="ap", device_type="access_point", config_payload={}),
        db_session,
        admin,
    )
    # An edit too: it answered that it worked, and left the key out (E1688).
    with pytest.raises(HTTPException) as refused:
        await ztp.update_profile(
            made["id"], ztp.ProfileUpdate(config_payload=marked), db_session, admin
        )
    assert refused.value.status_code == 422
    stored = await db_session.get(ProvisioningProfile, made["id"])
    assert stored.config_payload == {}


def test_reading_them_needs_the_right_to_read_configurations() -> None:
    check = inspect.signature(ztp.list_profiles).parameters["user"].default.dependency
    assert "config:read" in str(inspect.getclosurevars(check).nonlocals)
    assert "config:read" not in DEFAULT_ROLE_PERMISSIONS["guest"]


@pytest.mark.parametrize("by", ["match_controller_id", "match_site_id"])
async def test_a_rule_for_one_controller_or_site_is_made(
    db_session: Any, admin: CurrentUser, by: str
) -> None:
    site = Site(name="s", slug=uuid4().hex, organization_id=admin.organization_id)
    db_session.add(site)
    await db_session.flush()
    controller = Controller(
        name="c", site_id=site.id, controller_type="omada", host="192.0.2.9", port=443, config={}
    )
    db_session.add(controller)
    await db_session.commit()
    match = {"match_controller_id": controller.id, "match_site_id": site.id}[by]

    rule = await ztp.create_rule(
        ztp.AdoptionRuleCreate(name="all of it", **{by: match}), db_session, admin
    )

    assert rule[by] == str(match)
