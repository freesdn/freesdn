# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Who may make and delete a ring group (E1545). Real PostgreSQL, real sign-ins.

The owner, 2026-12-29: site administrators may, in their own sites, as they already could
with extensions. The page's routes asked for ``voip.manage_extensions``, which only
organization administrators hold.
"""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.main import app
from app.models.core import Site, UserSiteAccess
from app.modules.voip import api as voip_api
from app.modules.voip.models import RingGroup
from tests.account_helpers import account, signed_in, use_session
from tests.modules.test_voip_hypervisor_writes_staged import mode, voip  # noqa: F401

GROUPS = "/api/v1/voip/ring-groups/"


@pytest.fixture(autouse=True)
def _served(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """The app with the module's own routes: they are mounted at its start."""
    monkeypatch.setattr(app.router, "routes", list(app.router.routes))
    for router in (voip_api.pbx_router, voip_api.ring_groups_router):
        app.include_router(router, prefix="/api/v1/voip")
    use_session(db_session, monkeypatch)


def _body(v: Any) -> dict[str, Any]:
    return {"pbx_id": str(v.pbx.id), "group_number": "610", "name": "Support", "members": ["201"]}


async def _asked(v: Any, db: Any, role: str, grants: dict[Any, str | None]) -> dict[str, int]:
    """The status of each request that changes a ring group or an extension of the PBX."""
    user = await account(db, v.org, role)
    for site_id, level in grants.items():
        db.add(UserSiteAccess(user_id=user.id, site_id=site_id, access_level=level))
    await db.flush()
    pbx = f"/api/v1/voip/pbx/{v.pbx.id}/extensions"
    async with signed_in(user) as client:
        asked = {
            "make group": await client.post(GROUPS, json=_body(v)),
            "delete group": await client.delete(f"{GROUPS}{v.rg.id}"),
            "make extension": await client.post(
                pbx, json={"extension_number": "209", "display_name": "Back office"}
            ),
            "delete extension": await client.delete(f"{pbx}/201"),
        }
    return {name: answer.status_code for name, answer in asked.items()}


def _groups(asked: dict[str, int]) -> tuple[int, int]:
    return asked["make group"], asked["delete group"]


@pytest.mark.parametrize("role", ["site_admin", "org_admin"])
async def test_who_may_change_extensions_may_change_ring_groups(
    db_session: Any,
    voip: Any,  # noqa: F811
    mode: dict[str, bool],  # noqa: F811
    role: str,
) -> None:
    asked = await _asked(voip, db_session, role, {})
    assert _groups(asked) == (201, 204)
    assert (asked["make extension"], asked["delete extension"]) == (201, 200)

    rows = (
        (await db_session.execute(select(RingGroup).where(RingGroup.deleted_at.is_(None))))
        .scalars()
        .all()
    )
    assert [row.group_number for row in rows if row.pbx_id == voip.pbx.id] == ["610"]
    sent = [name for name, _args in voip.box.calls]
    assert "create_ring_group" in sent and "delete_ring_group" in sent


@pytest.mark.parametrize("role", ["operator", "viewer", "guest"])
async def test_nobody_else_may(
    db_session: Any,
    voip: Any,  # noqa: F811
    mode: dict[str, bool],  # noqa: F811
    role: str,
) -> None:
    asked = await _asked(voip, db_session, role, {voip.site.id: "write"})
    assert set(asked.values()) == {403}
    assert voip.box.calls == []


@pytest.mark.parametrize(
    ("here", "status"),
    [("write", (201, 204)), ("admin", (201, 204)), ("read", None), (None, None)],
    ids=["write", "admin", "read only", "another site"],
)
async def test_a_site_administrator_only_where_they_may_write(
    db_session: Any,
    voip: Any,  # noqa: F811
    mode: dict[str, bool],  # noqa: F811
    here: str | None,
    status: tuple[int, int] | None,
) -> None:
    """Write access on another site is no way in."""
    other = Site(name="other", slug=uuid4().hex, organization_id=voip.org.id)
    db_session.add(other)
    await db_session.flush()
    grants = {other.id: "admin", **({voip.site.id: here} if here else {})}

    asked = await _asked(voip, db_session, "site_admin", grants)

    if status is not None:
        assert _groups(asked) == status
        return
    # Refused as an extension is, and the PBX was never asked.
    assert _groups(asked) == (asked["make extension"], asked["delete extension"])
    assert set(asked.values()) <= {403, 404} and voip.box.calls == []


async def test_read_only_mode_still_refuses(
    db_session: Any,
    voip: Any,  # noqa: F811
    mode: dict[str, bool],  # noqa: F811
) -> None:
    mode["read_only"] = True
    asked = await _asked(voip, db_session, "site_admin", {})
    assert set(asked.values()) == {403} and voip.box.calls == []
