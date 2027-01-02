# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Changing the cameras of a group takes no camera out that the caller cannot see (E816),
and neither does deleting it (E835).

The page reads a group, adds a camera to the list and sends the list back. An account limited
to one site reads the cameras of that site alone, and nobody reads more than 500: whatever was
not in the list left the group, and with it whoever was given the group lost the camera.

Real PostgreSQL and the real routes; no device is contacted.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import FastAPI, Request
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import (
    DEFAULT_ROLE_PERMISSIONS,
    CurrentUser,
    get_current_active_user,
)
from app.core.middleware import setup_exception_handlers
from app.core.site_access import level_for_method, request_need_var
from app.db import get_session
from app.db.session import create_test_engine
from app.models.core import Organization, Site, User
from app.modules.cameras import api
from app.modules.cameras.models import (
    NVR,
    Camera,
    CameraAccessGrant,
    CameraGroup,
    CameraGroupMember,
)
from app.modules.cameras.service import CameraAccessService
from tests.account_helpers import account, organization

RIGHTS = ("live", "playback", "ptz", "export", "configure")


def _app(session: Any, principal: Any) -> FastAPI:
    app = FastAPI()
    setup_exception_handlers(app)
    app.include_router(api.group_router)
    app.include_router(api.access_router)
    app.dependency_overrides[get_session] = session
    app.dependency_overrides[get_current_active_user] = principal
    return app


def _principal(user: User, *sites: Site, **levels: str) -> CurrentUser:
    """``levels``: what the grant at a site allows, by the site's name."""
    return CurrentUser(
        user,
        permissions=list(DEFAULT_ROLE_PERMISSIONS[user.role]),
        accessible_site_ids={site.id for site in sites},
        site_access_levels={site.id: levels.get(site.name) for site in sites},
    )


def _camera(site: Site, name: str, **fields: Any) -> Camera:
    return Camera(
        id=uuid4(),
        organization_id=site.organization_id,
        site_id=site.id,
        name=name,
        ip_address="10.77.0.21",
        port=80,
        vendor="hikvision",
        device_type="hikvision",
        **fields,
    )


def _recorder(site: Site) -> NVR:
    return NVR(
        id=uuid4(),
        organization_id=site.organization_id,
        site_id=site.id,
        name="recorder",
        ip_address="10.77.0.8",
        port=80,
        username="admin",
        vendor="hikvision",
        device_type="hikvision",
    )


def _where(yard: Any, method: str) -> str:
    return "/groups/" if method == "POST" else f"/groups/{yard.group.id}"


@pytest.fixture
async def yard(db_session) -> Any:
    """Cameras a1 to a3 at the site of the limited account and b1, b2 at another, and a group
    with a1, b1, a2 and b2 in this order. ``reader`` only reads site a, and may change b."""
    db = db_session
    org = await organization(db)
    here, there = [Site(id=uuid4(), organization_id=org.id, name=n, slug=uuid4().hex) for n in "ab"]
    db.add_all([here, there])
    await db.flush()
    cameras = {name: _camera(here, name) for name in ("a1", "a2", "a3")}
    cameras |= {name: _camera(there, name) for name in ("b1", "b2")}
    group = CameraGroup(id=uuid4(), organization_id=org.id, name="yard")
    db.add_all([*cameras.values(), group])
    await db.flush()
    db.add_all(
        CameraGroupMember(group_id=group.id, camera_id=cameras[name].id, sort_order=place)
        for place, name in enumerate(("a1", "b1", "a2", "b2"))
    )
    limited = _principal(await account(db, org, "site_admin"), here)
    reader = _principal(await account(db, org, "site_admin"), here, there, a="read", b="write")
    admin = _principal(await account(db, org, "org_admin"))
    holder = await account(db, org, "operator")
    await db.commit()
    who = {"caller": limited}

    async def session() -> Any:
        yield db

    async def grant(to: User, may: tuple[str, ...], **target: Any) -> None:
        rights = {f"can_{right}": right in may for right in RIGHTS}
        db.add(
            CameraAccessGrant(
                user_id=to.id, organization_id=org.id, access_level="viewer", **rights, **target
            )
        )
        await db.commit()

    async def ask(method: str, path: str, caller: CurrentUser = limited, body: Any = None) -> Any:
        """A list of cameras is given by their names. What the request needs of a grant is
        recorded as the auth dependency does it."""
        if body is not None:
            body = {"name": "new", **body} if method == "POST" else dict(body)
            for field in ("camera_ids", "add_camera_ids", "remove_camera_ids"):
                if field in body:
                    body[field] = [str(cameras[n].id) if n in cameras else n for n in body[field]]
        who["caller"] = caller
        token = request_need_var.set(level_for_method(method))
        try:
            return await client.request(method, path, json=body)
        finally:
            request_need_var.reset(token)

    async def change(caller: CurrentUser = limited, **body: Any) -> Any:
        return await ask("PATCH", f"/groups/{group.id}", caller, body)

    async def shown(caller: CurrentUser = admin, group: Any = group.id) -> str:
        read = (await ask("GET", f"/groups/{group}", caller)).json()
        return " ".join(camera["name"] for camera in read["cameras"])

    transport = ASGITransport(app=_app(session, lambda: who["caller"]), raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield SimpleNamespace(
            db=db,
            org=org,
            here=here,
            there=there,
            cameras=cameras,
            group=group,
            limited=limited,
            reader=reader,
            admin=admin,
            holder=holder,
            grant=grant,
            ask=ask,
            change=change,
            shown=shown,
        )


@pytest.mark.parametrize(
    ("sent", "after"),
    [
        ("a1 a2 a3", "a1 b1 a2 b2 a3"),
        ("a2 a1", "a2 b1 a1 b2"),
        ("a2", "b1 a2 b2"),
        ("a3", "b1 b2 a3"),
        ("", "b1 b2"),
        # Twice the same one was an error of the database.
        ("a1 a1 a2", "a1 b1 a2 b2"),
    ],
)
async def test_a_new_list_leaves_the_cameras_of_other_sites_in(yard, sent: str, after: str) -> None:
    """E816: each of these took b1 and b2 out."""
    assert await yard.shown(yard.limited) == "a1 a2"

    # As the page sends it: the name of the group with the list.
    changed = await yard.change(name="yard", camera_ids=sent.split())

    assert changed.status_code == 200, changed.text
    assert await yard.shown() == after
    assert await yard.shown(yard.limited) == " ".join(dict.fromkeys(sent.split()))


async def test_who_sees_every_camera_replaces_every_camera(yard) -> None:
    changed = await yard.change(yard.admin, camera_ids=["b2", "a3"])
    assert changed.status_code == 200, changed.text
    assert await yard.shown() == "b2 a3"


async def test_cameras_are_added_and_removed_without_the_list(yard) -> None:
    """E816: one that is in the group already, one that is not in it and one that this
    account cannot see are no fault, and none of them changes anything."""
    added = await yard.change(add_camera_ids=["a3", "a1"])
    assert added.status_code == 200, added.text
    assert await yard.shown() == "a1 b1 a2 b2 a3"

    removed = await yard.change(remove_camera_ids=["a1", "b1", str(uuid4())])
    assert removed.status_code == 200, removed.text
    assert await yard.shown() == "b1 a2 b2 a3"

    both = await yard.change(add_camera_ids=["a1"], remove_camera_ids=["a2", "a3"])
    assert both.status_code == 200, both.text
    assert await yard.shown() == "b1 b2 a1"


@pytest.mark.parametrize("field", ["camera_ids", "add_camera_ids"])
async def test_a_camera_of_another_site_cannot_be_put_in(yard, field: str) -> None:
    """Not even one that is in the group: the answer would say so."""
    refused = await yard.change(**{field: ["a3", "b1"]})
    assert refused.status_code == 400, refused.text
    assert "Cameras not found" in refused.text and str(yard.cameras["b1"].id) in refused.text
    assert await yard.shown() == "a1 b1 a2 b2"


@pytest.mark.parametrize(
    "body",
    [
        {"camera_ids": ["a1"], "add_camera_ids": ["a3"]},
        {"camera_ids": ["a1"], "remove_camera_ids": []},
        {"add_camera_ids": ["a3", "a1"], "remove_camera_ids": ["a1"]},
    ],
)
async def test_a_change_says_one_thing(yard, body: dict[str, list[str]]) -> None:
    refused = await yard.change(**body)
    assert refused.status_code == 422, refused.text
    assert await yard.shown() == "a1 b1 a2 b2"


async def test_a_list_does_not_replace_more_cameras_than_are_shown(yard) -> None:
    """E816: the group's page shows 500, and sent them back; the others left the group."""
    many = [_camera(yard.there, f"c{i}") for i in range(497)]
    yard.db.add_all(many)
    await yard.db.flush()
    yard.db.add_all(
        CameraGroupMember(group_id=yard.group.id, camera_id=camera.id, sort_order=4 + place)
        for place, camera in enumerate(many)
    )
    await yard.db.commit()
    before = (await yard.shown()).split()
    assert len(before) == 500

    async def inside() -> set[Any]:
        rows = await yard.db.scalars(
            select(CameraGroupMember.camera_id).where(CameraGroupMember.group_id == yard.group.id)
        )
        return set(rows.all())

    all_of_them = {c.id for c in many} | {yard.cameras[n].id for n in ("a1", "a2", "b1", "b2")}
    names = {c.name: str(c.id) for c in [*many, *yard.cameras.values()]}
    refused = await yard.change(yard.admin, camera_ids=[names[name] for name in before])
    assert refused.status_code == 409, refused.text
    assert refused.json()["error"]["message"] == (
        "This group has more than 500 cameras and shows the first 500: a new list would drop "
        "the others. Nothing was changed. Use add_camera_ids and remove_camera_ids instead of "
        "camera_ids."
    )
    assert await inside() == all_of_them

    # Who sees two of them replaces those two; the short way is open to everybody.
    assert (await yard.change(camera_ids=["a2"])).status_code == 200
    assert (await yard.change(yard.admin, add_camera_ids=["a3"])).status_code == 200
    a1, a3 = yard.cameras["a1"].id, yard.cameras["a3"].id
    assert await inside() == all_of_them - {a1} | {a3}


async def test_a_deleted_camera_keeps_its_place_for_the_next_one(yard) -> None:
    """E594: the next camera on its channel takes the group over. No way to change the
    group takes it out."""
    recorder = _recorder(yard.here)
    yard.db.add(recorder)
    await yard.db.flush()
    deleted = yard.cameras["a1"]
    deleted.nvr_id, deleted.channel_id, deleted.deleted_at = recorder.id, 1, datetime.now(UTC)
    await yard.db.commit()

    for body in ({"camera_ids": ["a3", "a2"]}, {"remove_camera_ids": ["a2", "a1"]}):
        changed = await yard.change(**body)
        assert changed.status_code == 200, changed.text
        first = await yard.db.scalar(
            select(CameraGroupMember.camera_id)
            .where(CameraGroupMember.group_id == yard.group.id)
            .order_by(CameraGroupMember.sort_order)
            .limit(1)
        )
        assert first == deleted.id
    assert await yard.shown() == "b1 a3 b2"


# --- Rights hang on the group ---


async def test_a_camera_that_stays_refuses_nothing(yard) -> None:
    """E816: the caller's own grant keeps b1's recordings from them, and somebody plays
    them back through the group. b1 stays in it, so nobody's right on it changes: it was
    judged as if it left."""
    b1 = yard.cameras["b1"]
    await yard.grant(yard.limited.user, ("live", "configure"), camera_id=b1.id)
    await yard.grant(yard.holder, ("live", "playback"), group_id=yard.group.id)

    listed = await yard.change(camera_ids=["a1", "a2", "a3"])
    assert listed.status_code == 200, listed.text
    short = await yard.change(remove_camera_ids=["a3"])
    assert short.status_code == 200, short.text
    assert await yard.shown() == "a1 b1 a2 b2"


@pytest.mark.parametrize("body", [{"add_camera_ids": ["a3"]}, {"camera_ids": ["a1", "a2", "a3"]}])
async def test_nobody_gives_a_right_they_lack_through_the_group(
    yard, body: dict[str, list[str]]
) -> None:
    """E594: the holder would play back a3, which the caller may not."""
    a3 = yard.cameras["a3"]
    await yard.grant(yard.limited.user, ("live", "configure"), camera_id=a3.id)
    await yard.grant(yard.holder, ("live", "playback"), group_id=yard.group.id)
    refused = await yard.change(**body)
    assert refused.status_code == 403, refused.text
    assert "'playback' access" in refused.text
    assert await yard.shown() == "a1 b1 a2 b2"


@pytest.mark.parametrize(
    "body", [{"remove_camera_ids": ["a1"]}, {"camera_ids": ["a2"]}, {"camera_ids": []}]
)
async def test_nobody_lifts_a_limit_by_taking_the_camera_out(
    yard, body: dict[str, list[str]]
) -> None:
    """E594: the group's grant keeps the operator from a1's recordings, and the caller's own
    grant keeps the caller from them."""
    a1 = yard.cameras["a1"]
    await yard.grant(yard.limited.user, ("live", "configure"), camera_id=a1.id)
    await yard.grant(yard.holder, ("live",), group_id=yard.group.id)
    refused = await yard.change(**body)
    assert refused.status_code == 403, refused.text
    assert await yard.shown() == "a1 b1 a2 b2"


async def test_the_callers_own_group_is_renamed_but_not_changed(yard) -> None:
    """The page sends the cameras it shows with a new name. That changes nobody's rights."""
    changed = await yard.change(yard.admin, camera_ids=["a1", "a2"])
    assert changed.status_code == 200, changed.text
    await yard.grant(yard.limited.user, ("live",), group_id=yard.group.id)
    renamed = await yard.change(name="yard 2", camera_ids=["a1", "a2"])
    assert renamed.status_code == 200, renamed.text
    same = await yard.change(add_camera_ids=["a1"], remove_camera_ids=["a3"])
    assert same.status_code == 200, same.text

    for body in ({"add_camera_ids": ["a3"]}, {"remove_camera_ids": ["a1"]}, {"camera_ids": []}):
        refused = await yard.change(**body)
        assert refused.status_code == 403, refused.text
        assert "your own camera access" in refused.text
    assert await yard.shown() == "a1 a2"


# --- Cameras of sites the caller does not have, or only reads ---


@pytest.mark.parametrize(
    ("members", "deleted", "status"),
    [
        ("a1 b1 a2 b2", "", 403),
        ("a1 a2", "", 204),
        ("", "", 204),
        # A deleted one counts: the group's grants decide who sees what it recorded (E852).
        ("a1 b1", "b1", 403),
        ("b1", "b1", 403),
        ("a1 a2", "a2", 204),
    ],
)
async def test_a_group_with_cameras_of_another_site_is_not_deleted(
    yard, members: str, deleted: str, status: int
) -> None:
    """E835: an account limited to one site deleted it, and the cameras of the other sites
    lost their group, and whoever was given it lost them."""
    changed = await yard.change(yard.admin, camera_ids=members.split())
    assert changed.status_code == 200, changed.text
    for name in deleted.split():
        yard.cameras[name].deleted_at = datetime.now(UTC)
    await yard.db.commit()

    answer = await yard.ask("DELETE", f"/groups/{yard.group.id}")

    assert answer.status_code == status, answer.text
    if status == 403:
        # Which ones, and how many, is not for them.
        assert answer.json()["error"]["message"] == (
            "This group also holds cameras that you have no access to, so you cannot delete "
            "it. An organization administrator can."
        )
        assert (await yard.ask("GET", f"/groups/{yard.group.id}")).status_code == 200
        gone = await yard.ask("DELETE", f"/groups/{yard.group.id}", yard.admin)
        assert gone.status_code == 204, gone.text
    assert (await yard.ask("GET", f"/groups/{yard.group.id}")).status_code == 404


@pytest.mark.parametrize(
    ("members", "deleted", "status"),
    [
        ("a1 b1 a2 b2", "", 403),
        ("a1 a2", "", 200),
        ("", "", 200),
        # Its recordings are still looked at through the group.
        ("a1 b1", "b1", 403),
    ],
)
async def test_a_group_is_renamed_by_who_has_all_its_cameras(
    yard, members: str, deleted: str, status: int
) -> None:
    """E852, project decision 2026-12-29: an account limited to sites renames a group only when
    all of its cameras are at these sites."""
    changed = await yard.change(yard.admin, camera_ids=members.split())
    assert changed.status_code == 200, changed.text
    for name in deleted.split():
        yard.cameras[name].deleted_at = datetime.now(UTC)
    await yard.db.commit()

    answer = await yard.change(name="mine")

    assert answer.status_code == status, answer.text
    if status == 403:
        assert answer.json()["error"]["message"] == (
            "This group also holds cameras that you have no access to, so you cannot rename "
            "it. An organization administrator can."
        )
    read = (await yard.ask("GET", f"/groups/{yard.group.id}")).json()
    assert read["name"] == ("mine" if status == 200 else "yard")
    assert (await yard.change(yard.admin, name="theirs")).status_code == 200


@pytest.mark.parametrize(
    ("body", "said"),
    [
        ({"color": "#ff0000"}, "change its color"),
        ({"description": "ours", "icon": "door"}, "change its description and icon"),
    ],
)
async def test_nor_is_what_else_everybody_sees_of_it_changed(yard, body: Any, said: str) -> None:
    refused = await yard.change(**body)
    assert refused.status_code == 403, refused.text
    assert f"so you cannot {said}." in refused.text
    # With a refused change nothing else is saved.
    both = await yard.change(**body, add_camera_ids=["a3"])
    assert both.status_code == 403, both.text
    assert await yard.shown() == "a1 b1 a2 b2"


async def test_the_cameras_of_a_shared_group_are_changed_with_its_name_as_it_is(yard) -> None:
    """The page sends all of the group with a change of its cameras."""
    group = (await yard.ask("GET", f"/groups/{yard.group.id}")).json()
    same = {field: group[field] or "" for field in ("name", "description", "color", "icon")}
    # As the page sends a text that was stored through the API with spaces around it.
    yard.group.description = " By the door "
    await yard.db.commit()
    same["description"] = "By the door"

    changed = await yard.change(**same, camera_ids=["a1", "a2", "a3"])

    assert changed.status_code == 200, changed.text
    assert await yard.shown() == "a1 b1 a2 b2 a3"


async def test_who_only_reads_a_site_does_not_rename_a_group_with_its_cameras(yard) -> None:
    assert (await yard.change(yard.reader, name="mine")).status_code == 403
    changed = await yard.change(yard.admin, camera_ids=["b1", "b2"])
    assert changed.status_code == 200, changed.text
    assert (await yard.change(yard.reader, name="mine")).status_code == 200


async def test_an_empty_group_is_made_and_renamed_by_an_account_limited_to_sites(yard) -> None:
    made = await yard.ask("POST", "/groups/", body={"name": "empty"})
    assert made.status_code == 201, made.text
    renamed = await yard.ask("PATCH", f"/groups/{made.json()['id']}", body={"name": "still empty"})
    assert renamed.status_code == 200, renamed.text


async def test_a_deleted_camera_on_a_recorder_elsewhere_keeps_the_group(yard) -> None:
    """E852: its recorder moved to the other site. The group's grants decide who plays that
    channel back, and the live camera at the caller's site was all that was asked about."""
    changed = await yard.change(yard.admin, camera_ids=["a1", "a2"])
    assert changed.status_code == 200, changed.text
    recorder = _recorder(yard.there)
    yard.db.add(recorder)
    await yard.db.flush()
    deleted = yard.cameras["a2"]
    deleted.nvr_id, deleted.channel_id, deleted.deleted_at = recorder.id, 1, datetime.now(UTC)
    await yard.db.commit()

    refused = await yard.ask("DELETE", f"/groups/{yard.group.id}")
    assert refused.status_code == 403, refused.text
    assert "cameras that you have no access to" in refused.text
    assert await yard.shown() == "a1"


async def test_a_group_with_a_deleted_camera_the_caller_may_not_play_back_is_not_deleted(
    yard,
) -> None:
    """E852: who the group keeps from the recordings of a deleted camera got them back, and
    nobody asked whether the caller may play them back at all."""
    changed = await yard.change(yard.admin, camera_ids=["a1", "a2"])
    assert changed.status_code == 200, changed.text
    deleted = yard.cameras["a2"]
    await yard.grant(yard.limited.user, ("live", "configure"), camera_id=deleted.id)
    await yard.grant(yard.holder, ("live",), group_id=yard.group.id)
    deleted.deleted_at = datetime.now(UTC)
    await yard.db.commit()

    refused = await yard.ask("DELETE", f"/groups/{yard.group.id}")
    assert refused.status_code == 403, refused.text
    assert "access to this camera yourself" in refused.text
    assert await yard.shown() == "a1"


@pytest.mark.parametrize(("camera", "status"), [("a1", 403), ("b1", 201)])
async def test_who_only_reads_a_site_grants_nobody_its_cameras(
    yard, camera: str, status: int
) -> None:
    """E851: they could not change the new grant or take it away again."""
    body = {"user_id": str(yard.holder.id), "camera_id": str(yard.cameras[camera].id)}
    answer = await yard.ask("POST", "/access/grants", yard.reader, body)
    assert answer.status_code == status, answer.text
    given = (await yard.db.scalars(select(CameraAccessGrant))).all()
    assert len(given) == (status == 201)
    if status == 403:
        assert "read-only" in answer.text
    else:
        taken = await yard.ask("DELETE", f"/access/grants/{given[0].id}", yard.reader)
        assert taken.status_code == 204, taken.text


@pytest.mark.parametrize(
    ("method", "body"),
    [
        ("PATCH", {"camera_ids": ["a1", "a2", "a3", "b1", "b2"]}),
        ("PATCH", {"add_camera_ids": ["a3"]}),
        ("PATCH", {"camera_ids": ["a1", "b1", "b2"]}),
        ("PATCH", {"remove_camera_ids": ["b1", "a1"]}),
        ("POST", {"camera_ids": ["b1", "a3"]}),
        ("DELETE", None),
    ],
)
async def test_who_only_reads_a_site_puts_its_cameras_in_no_group(
    yard, method: str, body: dict[str, list[str]] | None
) -> None:
    """E836: a read-only account of site a put its cameras in groups and took them out."""
    refused = await yard.ask(method, _where(yard, method), yard.reader, body)
    assert refused.status_code == 403, refused.text
    assert "read-only" in refused.text
    assert await yard.shown() == "a1 b1 a2 b2"


@pytest.mark.parametrize(
    ("method", "body", "after"),
    [
        # As the page sends them back: the ones that stay are asked nothing about.
        ("PATCH", {"camera_ids": ["b2", "a1", "a2"]}, "b2 a1 a2"),
        ("PATCH", {"add_camera_ids": ["a1"], "remove_camera_ids": ["b1", "a3"]}, "a1 a2 b2"),
        ("POST", {"camera_ids": ["b2", "b1"]}, "b2 b1"),
    ],
)
async def test_the_cameras_of_a_site_they_may_change_are_changed(
    yard, method: str, body: dict[str, list[str]], after: str
) -> None:
    """E836: the same account may change site b."""
    changed = await yard.ask(method, _where(yard, method), yard.reader, body)
    assert changed.status_code == (201 if method == "POST" else 200), changed.text
    assert await yard.shown(group=changed.json()["id"]) == after


async def test_a_new_group_takes_the_same_camera_once(yard) -> None:
    """E836: twice the same one was an error of the database, a 500."""
    made = await yard.ask("POST", "/groups/", body={"camera_ids": ["a2", "a1", "a2"]})
    assert made.status_code == 201, made.text
    assert await yard.shown(group=made.json()["id"]) == "a2 a1"


async def test_nothing_tells_how_many_cameras_are_hidden(yard) -> None:
    """E837: the list counted all four, and the places had a gap for b1."""
    counts, places = [], []
    for caller in (yard.limited, yard.admin):
        (listed,) = (await yard.ask("GET", "/groups/", caller)).json()["items"]
        page = (await yard.ask("GET", f"/groups/{yard.group.id}", caller)).json()
        assert listed["camera_count"] == page["camera_count"]
        counts.append(listed["camera_count"])
        places.append([camera["sort_order"] for camera in page["cameras"]])
    assert (counts, places) == ([2, 4], [[0, 1], [0, 1, 2, 3]])


@pytest.mark.parametrize("caller", ["limited", "admin"])
async def test_a_save_does_not_lift_the_limit_on_a_deleted_camera(yard, caller: str) -> None:
    """E837: the caller's own grant on the group keeps them from the recordings. A camera
    without a recorder that was deleted left the group with the next save, even one that
    changed no camera, and the evidence kept of it was open to them."""
    await yard.grant(yard.limited.user, ("live",), group_id=yard.group.id)
    yard.cameras["a2"].deleted_at = datetime.now(UTC)
    await yard.db.commit()
    access = CameraAccessService(yard.db)

    # An administrator may change the cameras of the group too.
    cameras = ["a1"] if caller == "limited" else ["a3"]
    saved = await yard.change(getattr(yard, caller), name="yard", camera_ids=cameras)
    assert saved.status_code == 200, saved.text

    refused = await access.cameras_refused(yard.limited.user.id, "can_playback")
    assert yard.cameras["a2"].id in refused


# --- Two at once ---


@pytest.fixture
async def two_at_once() -> Any:
    """Two real transactions: ``run`` starts a change of the group's cameras by an
    administrator, holds it once it has read them, and starts the second request, until that
    one waits for the first or is through."""
    engine = create_test_engine()
    read, go_on = asyncio.Event(), asyncio.Event()
    second_name = f"group-second-{uuid4().hex}"
    org_id, tasks = None, []

    class Pausing(AsyncSession):
        async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
            result = await super().execute(statement, *args, **kwargs)
            if self.info["who"] == "first" and "camera_group_members" in str(statement):
                read.set()
                await asyncio.wait_for(go_on.wait(), timeout=20)
            return result

    try:
        async with AsyncSession(engine, expire_on_commit=False) as seed:
            org = Organization(id=uuid4(), name="Two at once", slug=uuid4().hex)
            seed.add(org)
            await seed.flush()
            org_id = org.id
            here, there = [
                Site(id=uuid4(), organization_id=org.id, name=name, slug=uuid4().hex)
                for name in ("Lab", "Yard")
            ]
            seed.add_all([here, there])
            await seed.flush()
            cameras = {name: _camera(here, name) for name in ("inside", "both", "first", "second")}
            cameras["elsewhere"] = _camera(there, "elsewhere")
            group = CameraGroup(id=uuid4(), organization_id=org.id, name="yard")
            seed.add_all([*cameras.values(), group])
            await seed.flush()
            inside = cameras["inside"].id
            seed.add(CameraGroupMember(group_id=group.id, camera_id=inside, sort_order=0))
            admin = _principal(await account(seed, org, "org_admin"))
            limited = _principal(await account(seed, org, "site_admin"), here)
            holder, new_holder = [await account(seed, org, "operator") for _ in range(2)]
            grant = CameraAccessGrant(
                id=uuid4(),
                user_id=holder.id,
                organization_id=org.id,
                access_level="viewer",
                group_id=group.id,
            )
            seed.add(grant)
            await seed.commit()

        async def session(request: Request) -> Any:
            who = request.headers["x-who"]
            # As the app's own sessions: with autoflush the group's new values were written,
            # and its row held, before the cameras were read.
            settings = {"expire_on_commit": False, "autoflush": False}
            async with Pausing(engine, info={"who": who}, **settings) as db:
                if who == "second":
                    await db.execute(
                        text("SELECT set_config('application_name', :name, true)"),
                        {"name": second_name},
                    )
                yield db

        second_caller = admin

        def principal(request: Request) -> CurrentUser:
            return admin if request.headers["x-who"] == "first" else second_caller

        transport = ASGITransport(app=_app(session, principal), raise_app_exceptions=False)
        async with AsyncClient(transport=transport, base_url="http://test") as client:

            def start(who: str, method: str, path: str, body: Any) -> asyncio.Task[Any]:
                request = client.request(method, path, headers={"x-who": who}, json=body)
                tasks.append(asyncio.create_task(request))
                return tasks[-1]

            async def run(added: Any, method: str, path: str, body: Any, caller: Any) -> Any:
                nonlocal second_caller
                second_caller = caller
                one = start("first", "PATCH", f"/groups/{group.id}", {"add_camera_ids": added})
                await asyncio.wait_for(read.wait(), timeout=10)
                two = start("second", method, path, body)
                for _ in range(500):
                    async with engine.connect() as observer:
                        waits = await observer.scalar(
                            text(
                                "SELECT count(*) FROM pg_stat_activity "
                                "WHERE application_name = :name AND wait_event_type = 'Lock'"
                            ),
                            {"name": second_name},
                        )
                    if waits or two.done():
                        break
                    await asyncio.sleep(0.02)
                go_on.set()
                answers = await asyncio.wait_for(asyncio.gather(one, two), timeout=15)
                return [answer.status_code for answer in answers], answers[1].text

            yield SimpleNamespace(
                engine=engine,
                cameras={name: camera.id for name, camera in cameras.items()},
                group=group.id,
                grant=grant.id,
                new_holder=new_holder.id,
                admin=admin,
                limited=limited,
                run=run,
            )
    finally:
        go_on.set()
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if org_id is not None:
            async with AsyncSession(engine) as cleanup:
                for model in (CameraAccessGrant, CameraGroup, Camera, User, Site):
                    await cleanup.execute(delete(model).where(model.organization_id == org_id))
                await cleanup.execute(delete(Organization).where(Organization.id == org_id))
                await cleanup.commit()
        await engine.dispose()


async def test_two_changes_at_once_lose_no_camera(two_at_once) -> None:
    """E816: two people add a camera at the same moment, and both add a third one. The second
    waits for the first, or finds what it wrote."""
    inside, both, first, second = [
        two_at_once.cameras[name] for name in ("inside", "both", "first", "second")
    ]
    answers, told = await two_at_once.run(
        [str(both), str(first)],
        "PATCH",
        f"/groups/{two_at_once.group}",
        {"add_camera_ids": [str(both), str(second)]},
        two_at_once.admin,
    )
    assert answers == [200, 200], told

    async with AsyncSession(two_at_once.engine) as check:
        rows = await check.execute(
            select(CameraGroupMember.camera_id, CameraGroupMember.sort_order)
            .where(CameraGroupMember.group_id == two_at_once.group)
            .order_by(CameraGroupMember.sort_order)
        )
        assert [tuple(row) for row in rows] == [(inside, 0), (both, 1), (first, 2), (second, 3)]


@pytest.mark.parametrize(
    ("change", "status"),
    [("give", 404), ("widen", 404), ("take away", 404), ("delete the group", 403)],
)
async def test_a_grant_is_judged_with_the_camera_that_is_just_put_in(
    two_at_once, change: str, status: int
) -> None:
    """E837: while a camera of another site is put into the group, an account limited to this
    one gives somebody the group, changes or takes away such a grant, or deletes the group. It
    was asked about the cameras of before, and the grant then covered the new one."""
    grants = "/access/grants"
    method, path, body = {
        "give": (
            "POST",
            grants,
            {"user_id": str(two_at_once.new_holder), "group_id": str(two_at_once.group)},
        ),
        "widen": ("PATCH", f"{grants}/{two_at_once.grant}", {"can_playback": True}),
        "take away": ("DELETE", f"{grants}/{two_at_once.grant}", None),
        "delete the group": ("DELETE", f"/groups/{two_at_once.group}", None),
    }[change]
    elsewhere = [str(two_at_once.cameras["elsewhere"])]

    answers, told = await two_at_once.run(elsewhere, method, path, body, two_at_once.limited)

    assert answers == [200, status], told
    async with AsyncSession(two_at_once.engine) as check:
        rows = await check.execute(
            select(CameraAccessGrant.id, CameraAccessGrant.can_playback).where(
                CameraAccessGrant.group_id == two_at_once.group
            )
        )
        assert [tuple(row) for row in rows] == [(two_at_once.grant, False)]
