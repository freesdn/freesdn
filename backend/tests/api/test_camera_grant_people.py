# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1054: a site administrator sees camera grants and takes them away, but could add none.

The form asked ``GET /users/`` for the people, which is for organization administrators.
``GET /cameras/access/people`` has them for whoever may add a grant: a name and a role, of
the people of the caller's own sites.

Real PostgreSQL and the real routes; ``yard`` has the sites a and b.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.models.core import UserSiteAccess
from app.models.security_audit import AuditLogRecord
from app.modules.cameras.models import CameraGroup, CameraGroupMember
from tests.account_helpers import account, organization
from tests.api.test_camera_group_members import RIGHTS, _principal, yard

__all__ = ["yard"]


@pytest.fixture
async def people(yard) -> dict[str, Any]:  # noqa: F811
    """Named by the sites they were given, next to the accounts of ``yard`` itself, which
    have no site grant stored: ``holder`` and the callers."""
    db = yard.db
    named = {
        "of a": await account(db, yard.org, full_name="of a"),
        "of b": await account(db, yard.org, full_name="of b"),
        "of both": await account(db, yard.org, "viewer", full_name="Of both"),
        "of none, so of all": await account(db, yard.org, full_name="of none, so of all"),
        "gone": await account(db, yard.org, full_name="gone", is_active=False),
        "boss": await account(db, yard.org, "org_admin", full_name="boss"),
        "stranger": await account(db, await organization(db), full_name="stranger"),
    }
    db.add_all(
        UserSiteAccess(user_id=named[who].id, site_id=site.id)
        for who, site in [
            ("of a", yard.here),
            ("of b", yard.there),
            ("of both", yard.here),
            ("of both", yard.there),
            ("gone", yard.here),
        ]
    )
    # The accounts of the fixture have one name in common, and are not what this is about.
    for user in (yard.holder, yard.limited.user, yard.reader.user, yard.admin.user):
        user.is_active = False
    await db.commit()
    return named


ALL = ["of a", "of b", "Of both", "of none, so of all"]


@pytest.mark.parametrize(
    ("caller", "names"),
    [
        ("limited", ["of a", "Of both", "of none, so of all"]),
        # Only reads site a, so adds no grant there.
        ("reader", ["of b", "Of both", "of none, so of all"]),
        ("admin", ALL),
        ("everywhere", ALL),
        ("only reads", []),
    ],
)
async def test_the_people_of_the_sites_the_caller_runs(
    yard,  # noqa: F811
    people,
    caller: str,
    names: list[str],
) -> None:
    who = {
        "limited": yard.limited,
        "reader": yard.reader,
        "admin": yard.admin,
        "everywhere": _principal(yard.limited.user),
        "only reads": _principal(yard.reader.user, yard.here, a="read"),
    }[caller]
    answer = await yard.ask("GET", "/access/people", who)
    assert answer.status_code == 200, answer.text
    found = answer.json()
    assert [person["name"] for person in found["items"]] == names
    assert found["total"] == len(names)
    for user in people.values():
        assert user.email not in answer.text and user.username not in answer.text
    assert all(set(person) == {"id", "name", "role"} for person in found["items"])


async def test_each_of_them_can_be_given_a_grant(yard, people) -> None:  # noqa: F811
    """And the caller is not in the list: their own grant is not theirs to add (E594)."""
    yard.limited.user.is_active = True
    await yard.db.commit()
    found = (await yard.ask("GET", "/access/people")).json()["items"]
    assert [person["id"] for person in found] == [
        str(people[name].id) for name in ("of a", "of both", "of none, so of all")
    ]
    camera = str(yard.cameras["a1"].id)
    for person in found:
        body = {"user_id": person["id"], "camera_id": camera, "can_ptz": True}
        answer = await yard.ask("POST", "/access/grants", yard.limited, body)
        assert answer.status_code == 201, answer.text
    own = {"user_id": str(yard.limited.id), "camera_id": camera}
    assert (await yard.ask("POST", "/access/grants", yard.limited, own)).status_code == 403


async def test_a_super_administrator_finds_the_people_of_their_organization(
    yard,  # noqa: F811
    people,
) -> None:
    """The people of every organization were offered, and adding a grant refused them. It
    refused those of their own too ("already exists"), and showed no grant there is."""
    root = _principal(await account(yard.db, yard.org, "super_admin"))
    await yard.db.commit()
    found = (await yard.ask("GET", "/access/people", root)).json()
    assert [person["name"] for person in found["items"]] == ALL
    camera = str(yard.cameras["b1"].id)
    for person in found["items"]:
        body = {"user_id": person["id"], "camera_id": camera}
        answer = await yard.ask("POST", "/access/grants", root, body)
        assert answer.status_code == 201, answer.text
    grants = (await yard.ask("GET", "/access/grants", root)).json()["items"]
    assert {grant["user_id"] for grant in grants} == {person["id"] for person in found["items"]}
    one = f"/access/grants/{grants[0]['id']}"
    assert (await yard.ask("PATCH", one, root, {"can_ptz": True})).status_code == 200
    assert (await yard.ask("DELETE", one, root)).status_code == 204

    # Its administrators read these in the audit log; they were stored for no organization.
    record = AuditLogRecord
    stored = await yard.db.execute(
        select(record.action, record.organization_id).where(record.actor_id == str(root.id))
    )
    assert sorted(stored.tuples().all()) == sorted(
        (action, yard.org.id) for action in ["create"] * len(ALL) + ["delete", "update"]
    )


@pytest.mark.parametrize(
    ("caller", "seen"),
    [
        ("limited", ["of a", "of both"]),
        ("reader", ["of a", "of b", "of both"]),
        ("admin", ["of a", "of b", "of both"]),
    ],
)
async def test_the_grants_of_other_sites_are_not_shown(
    yard,  # noqa: F811
    people,
    caller: str,
    seen: list[str],
) -> None:
    """A site administrator read the name and the e-mail of everybody with a grant. Now of
    those with one on a camera of their sites, or on a group with such a camera in it."""
    elsewhere = CameraGroup(id=uuid4(), organization_id=yard.org.id, name="elsewhere")
    yard.db.add(elsewhere)
    await yard.db.flush()
    yard.db.add(CameraGroupMember(group_id=elsewhere.id, camera_id=yard.cameras["b2"].id))
    await yard.grant(people["of a"], ("live",), camera_id=yard.cameras["a1"].id)
    await yard.grant(people["of both"], ("live",), group_id=yard.group.id)
    await yard.grant(people["of b"], ("live",), camera_id=yard.cameras["b1"].id)
    await yard.grant(people["of b"], ("live",), group_id=elsewhere.id)

    answer = await yard.ask("GET", "/access/grants", getattr(yard, caller))
    assert answer.status_code == 200, answer.text
    found = answer.json()
    assert {grant["user_id"] for grant in found["items"]} == {str(people[w].id) for w in seen}
    # The address goes only to somebody who may read the list of users.
    addresses = {people[w].email for w in seen} if caller == "admin" else {None}
    assert {grant["user_email"] for grant in found["items"]} == addresses
    assert found["total"] == len(found["items"]) == (2 if caller == "limited" else 4)
    of_b = f"/access/grants?user_id={people['of b'].id}"
    shown = (await yard.ask("GET", of_b, getattr(yard, caller))).json()["total"]
    assert shown == (0 if caller == "limited" else 2)


@pytest.mark.parametrize(
    ("caller", "camera", "who", "status"),
    [
        ("limited", "a1", "of a", 200),
        ("limited", "a1", "of none, so of all", 200),
        ("limited", "a1", "boss", 200),
        ("limited", "a1", "of b", 404),
        ("limited", "b1", "of both", 404),
        # A grant that only reads is enough to ask.
        ("reader", "a1", "of a", 200),
        ("admin", "b1", "of b", 200),
    ],
)
async def test_access_is_told_of_the_callers_own_sites(
    yard,  # noqa: F811
    people,
    caller: str,
    camera: str,
    who: str,
    status: int,
) -> None:
    """A site administrator was told what anybody of the organization may do on any camera."""
    path = f"/access/check/{yard.cameras[camera].id}/user/{people[who].id}"
    answer = await yard.ask("GET", path, getattr(yard, caller))
    assert answer.status_code == status, answer.text
    if status == 200:
        assert answer.json()["has_access"] is True


async def _may(yard, camera: str, caller: Any, who: Any = None) -> str:  # noqa: F811
    """What the check says they may do: of ``who``, else of the caller."""
    path = f"/access/check/{yard.cameras[camera].id}" + (f"/user/{who.id}" if who else "")
    answer = await yard.ask("GET", path, caller)
    assert answer.status_code == 200, answer.text
    said = answer.json()
    may = [right for right in RIGHTS if said[f"can_{right}"]]
    assert said["has_access"] is bool(may), said
    return " ".join(may)


async def test_a_person_without_the_cameras_site_has_no_access(
    yard,  # noqa: F811
    people,
) -> None:
    """E1278. Fails on the old check: it said "has access" of a person whose site grants do
    not include the camera's site, whose every request for that camera is answered 404."""
    await yard.grant(people["of a"], ("live",), camera_id=yard.cameras["b1"].id)
    del people["stranger"]
    said = {who: await _may(yard, "b1", yard.admin, person) for who, person in people.items()}

    assert said == {
        "of a": "",  # also with a grant on the camera itself
        "of b": "live playback ptz",
        "of both": "live",
        "of none, so of all": "live playback ptz",
        "gone": "",
        "boss": "live playback ptz export configure",
    }
    # And of the caller, as the page asks before it shows a control.
    assert await _may(yard, "a1", yard.limited) == "live playback ptz export configure"
    assert await _may(yard, "b1", yard.limited) == ""


async def test_a_person_who_only_reads_a_site_moves_no_camera_there(
    yard,  # noqa: F811
    people,
) -> None:
    """E1278. As their requests are refused: watching goes on, moving and settings do not."""
    reads = await account(yard.db, yard.org, "site_admin")
    yard.db.add(UserSiteAccess(user_id=reads.id, site_id=yard.here.id, access_level="read"))
    await yard.db.commit()

    assert await _may(yard, "a1", yard.admin, reads) == "live playback export"
    assert await _may(yard, "a1", yard.reader) == "live playback export"
    assert await _may(yard, "b1", yard.reader) == "live playback ptz export configure"


@pytest.mark.parametrize(
    ("caller", "who", "status"),
    [
        ("limited", "of b", 404),
        ("limited", "gone", 404),
        ("limited", "deleted", 404),
        ("limited", "stranger", 404),
        ("admin", "gone", 404),
        ("admin", "deleted", 404),
        ("admin", "of b", 201),
    ],
)
async def test_nobody_the_list_leaves_out_is_given_a_grant(
    yard,  # noqa: F811
    people,
    caller: str,
    who: str,
    status: int,
) -> None:
    """The list and the write went by rules of their own: a site administrator could give a
    grant to somebody of other sites only, and anybody to a closed account."""
    if who == "deleted":
        people[who] = await account(yard.db, yard.org, deleted_at=datetime.now(UTC))
        await yard.db.commit()
    body = {"user_id": str(people[who].id), "camera_id": str(yard.cameras["a1"].id)}
    answer = await yard.ask("POST", "/access/grants", getattr(yard, caller), body)
    assert answer.status_code == status, answer.text
    if status == 404:
        assert "disabled" in answer.text and "no access to a site you can change" in answer.text


async def test_page_by_page_nobody_is_missing(yard, people) -> None:  # noqa: F811
    read = []
    for page in (1, 2, 3):
        answer = await yard.ask("GET", f"/access/people?per_page=2&page={page}", yard.admin)
        read += [person["name"] for person in answer.json()["items"]]
    assert read == ALL
