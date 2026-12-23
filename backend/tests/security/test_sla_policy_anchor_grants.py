# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An account limited to some sites makes and moves SLA policies at those sites only.

A new policy was checked against the organization alone, and a moved one against the site
only when it was moved to a site: an account of one site could watch another's (its cameras,
recorders and device groups too) and have the notices of it sent where it liked. Policies of
the whole organization, a site group or an SSID it could change and delete, and it could
acknowledge the breaches of all of them but those of another site itself. Real PostgreSQL
and HTTP routes.
"""

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.api.v1.endpoints import sla as sla_api
from app.core.dependencies import CurrentUser, get_current_active_user
from app.core.site_access import current_user_var, level_for_method, request_need_var
from app.db import get_session
from app.models.core import Organization, Site, User
from app.models.enterprise import DeviceGroup, SiteGroup
from app.models.sla import SLABreach, SLAPolicy
from app.modules.cameras.models import NVR, Camera

POLICIES = "/sla/policies"
# What a policy of each scope can measure. Those of groups and SSIDs measure nothing yet,
# which is said (422) only to who may make one.
HEALTH, UPTIME = {"health_score_min": 80}, {"uptime_percent_min": 99}
MEASURED = {"organization": HEALTH, "site": HEALTH, "camera": UPTIME, "nvr": UPTIME}
AT_A_SITE = ["site", "camera", "nvr", "device_group"]
NOT_FOUND = {
    "site": "Site not found",
    "camera": "Camera not found",
    "nvr": "NVR not found",
    "device_group": "Device group not found",
}


@pytest.fixture
async def place(db_session, monkeypatch):
    """Three sites with one of everything, and an account that may change the first, only
    read the second and does not see the third."""
    monkeypatch.setattr(sla_api, "_emit_sla_policy_event", AsyncMock())
    monkeypatch.setattr(sla_api, "_emit_sla_breach_event", AsyncMock())
    org, foreign = [Organization(name=name, slug=uuid4().hex) for name in ("Own", "Foreign")]
    db_session.add_all([org, foreign])
    await db_session.flush()
    sites = {
        name: Site(organization_id=owner.id, name=name, slug=uuid4().hex)
        for name, owner in (("own", org), ("read", org), ("other", org), ("foreign", foreign))
    }
    group = SiteGroup(organization_id=org.id, name="Region")
    users = [
        User(
            organization_id=org.id,
            username=uuid4().hex,
            email=uuid4().hex + "@example.test",
            hashed_password="not-a-login",
            role=role,
            is_active=True,
        )
        for role in ("site_admin", "org_admin")
    ]
    db_session.add_all([*sites.values(), group, *users])
    await db_session.flush()
    anchors = {("site", name): site.id for name, site in sites.items()}
    anchors |= {("site_group", None): group.id, ("organization", None): None, ("ssid", None): None}
    for name in ("own", "read", "other"):
        at = {"organization_id": org.id, "site_id": sites[name].id, "name": name}
        things = {
            "camera": Camera(ip_address="192.0.2.10", **at),
            "nvr": NVR(ip_address="192.0.2.20", **at),
            "device_group": DeviceGroup(**at),
        }
        db_session.add_all(things.values())
        await db_session.flush()
        anchors |= {(scope, name): thing.id for scope, thing in things.items()}
    await db_session.commit()

    permissions = ["config:read", "config:write"]
    levels = {sites["own"].id: "write", sites["read"].id: "read"}
    principals = {
        "limited": CurrentUser(
            users[0], permissions, accessible_site_ids=set(levels), site_access_levels=levels
        ),
        "administrator": CurrentUser(users[1], permissions),
    }
    app = FastAPI()
    app.include_router(sla_api.router, prefix="/sla")
    app.dependency_overrides[get_current_active_user] = lambda: current_user_var.get()
    app.dependency_overrides[get_session] = lambda: db_session

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:

        async def send(who, method, path, body=None):
            """A request as the sign-in of ``who`` leaves it to the route."""
            user = current_user_var.set(principals[who])
            need = request_need_var.set(level_for_method(method))
            try:
                return await client.request(method, path, json=body)
            finally:
                request_need_var.reset(need)
                current_user_var.reset(user)

        async def stored(scope, name=None):
            """A policy that is there already, made without the routes."""
            policy = SLAPolicy(
                organization_id=org.id,
                name="Stored",
                scope=scope,
                scope_id=anchors[scope, name],
                thresholds=MEASURED.get(scope, HEALTH),
            )
            db_session.add(policy)
            await db_session.commit()
            return f"{POLICIES}/{policy.id}"

        async def breached(scope, name=None):
            """An active breach of such a policy."""
            policy_id = (await stored(scope, name)).rsplit("/", 1)[1]
            breach = SLABreach(
                policy_id=policy_id,
                organization_id=org.id,
                status="active",
                severity="critical",
                violated_metric="health_score_min",
                threshold_value=80,
                actual_value=20,
                deviation_percent=75,
                started_at=datetime.now(UTC),
            )
            db_session.add(breach)
            await db_session.commit()
            return breach

        async def anchored():
            """What the policies of the organization watch, as the database has it."""
            found = await db_session.execute(
                select(SLAPolicy.scope, SLAPolicy.scope_id).where(
                    SLAPolicy.organization_id == org.id
                )
            )
            return [tuple(row) for row in found]

        yield SimpleNamespace(
            send=send, stored=stored, breached=breached, anchored=anchored, anchors=anchors
        )


def _body(place, scope, name=None) -> dict:
    anchor = place.anchors[scope, name]
    return {
        "name": "Uptime",
        "scope": scope,
        "scope_id": str(anchor) if anchor else None,
        "thresholds": MEASURED.get(scope, HEALTH),
    }


async def _refused_as_not_theirs(reply, scope, name) -> None:
    """A site that is not seen looks like none; one that is only read says so."""
    if name == "read":
        assert reply.status_code == 403, reply.text
        assert "read-only" in reply.json()["detail"]
    else:
        assert reply.status_code == 404, reply.text
        assert reply.json() == {"detail": NOT_FOUND[scope]}


@pytest.mark.parametrize("name", ["read", "other"])
@pytest.mark.parametrize("scope", AT_A_SITE)
async def test_a_new_policy_at_a_site_one_may_not_change(place, scope, name):
    reply = await place.send("limited", "POST", POLICIES, _body(place, scope, name))
    await _refused_as_not_theirs(reply, scope, name)
    assert await place.anchored() == []


@pytest.mark.parametrize("name", ["read", "other"])
@pytest.mark.parametrize("scope", AT_A_SITE)
async def test_a_policy_moved_to_a_site_one_may_not_change(place, scope, name):
    path = await place.stored("site", "own")
    reply = await place.send("limited", "PATCH", path, _body(place, scope, name))
    await _refused_as_not_theirs(reply, scope, name)
    assert await place.anchored() == [("site", place.anchors["site", "own"])]


@pytest.mark.parametrize("scope", ["organization", "site_group", "ssid"])
async def test_a_policy_of_more_than_ones_sites_is_not_made(place, scope):
    """Neither new nor out of one's own."""
    path = await place.stored("site", "own")
    for method, at in (("POST", POLICIES), ("PATCH", path)):
        reply = await place.send("limited", method, at, _body(place, scope))
        assert reply.status_code == 403, reply.text
        assert reply.json() == {"detail": sla_api.NOT_OF_ONE_SITE}
    assert await place.anchored() == [("site", place.anchors["site", "own"])]


@pytest.mark.parametrize(
    ("scope", "read", "changed"),
    [("organization", 200, 403), ("ssid", 200, 403), ("site_group", 404, 404)],
)
async def test_a_policy_of_more_than_ones_sites_is_only_read(place, scope, read, changed):
    """One of a site group is not shown to a site-limited account, so it is not there."""
    path = await place.stored(scope)
    assert (await place.send("limited", "GET", path)).status_code == read
    edited = await place.send("limited", "PATCH", path, {"name": "Mine", "status": "disabled"})
    assert edited.status_code == changed, edited.text
    assert (await place.send("limited", "DELETE", path)).status_code == changed
    kept = await place.send("administrator", "GET", path)
    assert (kept.json()["name"], kept.json()["status"]) == ("Stored", "active")


@pytest.mark.parametrize(
    ("who", "name"), [("limited", "other"), ("limited", "read"), ("administrator", "foreign")]
)
async def test_a_new_anchor_beside_a_null_scope_is_checked(place, who, name):
    """A null scope keeps the stored one, and the site beside it was stored unchecked, even
    that of another organization."""
    path = await place.stored("site", "own")
    body = {"scope": None, "scope_id": str(place.anchors["site", name])}
    reply = await place.send(who, "PATCH", path, body)
    assert reply.status_code == (403 if name == "read" else 404), reply.text
    assert await place.anchored() == [("site", place.anchors["site", "own"])]


@pytest.mark.parametrize("scope", ["site", "camera", "nvr"])
async def test_at_ones_own_site_nothing_changes(place, scope):
    """Made, moved, renamed and deleted as before."""
    made = await place.send("limited", "POST", POLICIES, _body(place, scope, "own"))
    assert made.status_code == 201, made.text
    path = f"{POLICIES}/{made.json()['id']}"
    for body in (_body(place, "camera", "own"), _body(place, "site", "own"), {"name": "New"}):
        reply = await place.send("limited", "PATCH", path, body)
        assert reply.status_code == 200, reply.text
    assert await place.anchored() == [("site", place.anchors["site", "own"])]
    assert (await place.send("limited", "DELETE", path)).status_code == 204
    assert await place.anchored() == []


async def test_without_a_site_limit_nothing_changes(place):
    """The administrator makes them of every site and of the whole organization."""
    for scope, name in (("organization", None), ("site", "other"), ("camera", "other")):
        made = await place.send("administrator", "POST", POLICIES, _body(place, scope, name))
        assert made.status_code == 201, made.text
    path = await place.stored("organization")
    assert (await place.send("administrator", "PATCH", path, {"name": "New"})).status_code == 200
    assert (await place.send("administrator", "DELETE", path)).status_code == 204


@pytest.mark.parametrize(
    ("scope", "name", "status"),
    [
        *((scope, "own", 200) for scope in AT_A_SITE),
        *((scope, "read", 403) for scope in AT_A_SITE),
        *((scope, "other", 404) for scope in AT_A_SITE),
        ("organization", None, 403),
        ("ssid", None, 403),
        ("site_group", None, 404),
    ],
)
async def test_a_breach_is_acknowledged_by_who_may_change_its_policy(
    place, db_session, scope, name, status
):
    """Only the breach of a site itself was checked: one of another site's camera, recorder
    or device group, and of the whole organization, was acknowledged by anybody."""
    breach = await place.breached(scope, name)
    path = f"/sla/breaches/{breach.id}/acknowledge"

    reply = await place.send("limited", "POST", path, {"notes": "seen"})

    assert reply.status_code == status, reply.text
    await db_session.refresh(breach)
    assert breach.status == ("acknowledged" if status == 200 else "active")
    if status != 200:
        assert (await place.send("administrator", "POST", path, {})).status_code == 200
