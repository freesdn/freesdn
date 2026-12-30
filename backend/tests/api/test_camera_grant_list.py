# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The list of camera grants shows a site administrator the people of their own cameras.

E1125: it answered with every grant of the organization, each with the person's name and
email address, to an account limited to one site. The list of users, where an address can be
read otherwise, is an organization administrator's.

Real PostgreSQL and the real route.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from app.core.dependencies import CurrentUser
from app.modules.cameras.models import CameraGroup, CameraGroupMember
from tests.account_helpers import account
from tests.api.test_camera_group_members import _principal, yard  # noqa: F401 - a fixture


async def _grants(yard: Any, caller: CurrentUser, query: str = "") -> dict[str, Any]:  # noqa: F811
    """The grants the caller is shown, by the name of the person who holds them."""
    answer = await yard.ask("GET", f"/access/grants{query}", caller)
    assert answer.status_code == 200, answer.text
    body = answer.json()
    assert body["total"] == len(body["items"])
    return {grant["user_name"]: grant for grant in body["items"]}


async def _people(yard: Any) -> dict[str, Any]:  # noqa: F811
    """Somebody with a grant on: a camera here, a deleted one here, a camera of the other
    site, the group with cameras of both and a group of the other site alone."""
    far = CameraGroup(id=uuid4(), organization_id=yard.org.id, name="far")
    yard.db.add(far)
    await yard.db.flush()
    yard.db.add(CameraGroupMember(group_id=far.id, camera_id=yard.cameras["b1"].id, sort_order=0))
    targets = {
        "here": {"camera_id": yard.cameras["a1"].id},
        "deleted": {"camera_id": yard.cameras["a3"].id},
        "there": {"camera_id": yard.cameras["b1"].id},
        "mixed": {"group_id": yard.group.id},
        "far": {"group_id": far.id},
    }
    people = {}
    for name, target in targets.items():
        people[name] = await account(yard.db, yard.org, "operator", full_name=name)
        await yard.grant(people[name], ("live",), **target)
    yard.cameras["a3"].deleted_at = datetime.now(UTC)
    await yard.db.commit()
    return people


async def test_a_site_administrator_sees_who_sees_their_cameras(yard) -> None:  # noqa: F811
    """E1125: "there" and "far" are grants on cameras this account cannot see."""
    people = await _people(yard)

    shown = await _grants(yard, yard.limited)

    assert set(shown) == {"here", "deleted", "mixed"}
    assert {grant["user_email"] for grant in shown.values()} == {None}
    assert await _grants(yard, yard.limited, f"?user_id={people['there'].id}") == {}
    assert await _grants(yard, yard.limited, f"?camera_id={yard.cameras['b1'].id}") == {}


async def test_a_group_with_nothing_left_here_is_not_shown(yard) -> None:  # noqa: F811
    """E1125: the group's camera of this site was deleted, the one it still has is of the
    other site, and this account was shown who holds the group."""
    left = CameraGroup(id=uuid4(), organization_id=yard.org.id, name="left")
    yard.db.add(left)
    await yard.db.flush()
    yard.db.add_all(
        CameraGroupMember(group_id=left.id, camera_id=yard.cameras[name].id, sort_order=place)
        for place, name in enumerate(("a3", "b1"))
    )
    person = await account(yard.db, yard.org, "operator", full_name="left")
    await yard.grant(person, ("live",), group_id=left.id)
    await yard.db.commit()
    assert set(await _grants(yard, yard.limited)) == {"left"}

    yard.cameras["a3"].deleted_at = datetime.now(UTC)
    await yard.db.commit()

    assert set(await _grants(yard, yard.limited)) == set()
    assert set(await _grants(yard, yard.admin)) == {"left"}


async def test_who_may_read_the_users_sees_every_grant_and_address(yard) -> None:  # noqa: F811
    people = await _people(yard)

    shown = await _grants(yard, yard.admin)

    assert {name: grant["user_email"] for name, grant in shown.items()} == {
        name: person.email for name, person in people.items()
    }


async def test_who_was_deleted_is_not_shown(yard) -> None:  # noqa: F811
    """E1757: the person was named with their camera rights after the account was gone."""
    people = await _people(yard)
    people["here"].deleted_at = datetime.now(UTC)
    await yard.db.commit()

    for caller in (yard.admin, yard.limited):
        assert "here" not in await _grants(yard, caller)
    assert "mixed" in await _grants(yard, yard.limited)


async def test_without_a_site_limit_only_the_own_address_is_shown(yard) -> None:  # noqa: F811
    """E1125: the route asks for ``cameras.access``, which a site administrator holds; the
    list of users refuses them."""
    await _people(yard)
    me = await account(yard.db, yard.org, "site_admin", full_name="me")
    await yard.grant(me, ("live",), camera_id=yard.cameras["b2"].id)

    shown = await _grants(yard, _principal(me))

    assert set(shown) == {"here", "deleted", "there", "mixed", "far", "me"}
    assert {name for name, grant in shown.items() if grant["user_email"]} == {"me"}
