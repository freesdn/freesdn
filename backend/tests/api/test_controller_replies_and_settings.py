# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What the controller routes show and take: the mode and the site mappings a person may see
(E1425, E1427), no login in ``config`` (E1426), no null for a field that has a value (E1429).

Real PostgreSQL; no adapter is built.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from fastapi import BackgroundTasks, HTTPException
from pydantic import ValidationError
from sqlalchemy import select

from app.api.v1.endpoints import controllers
from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS, CurrentUser
from app.models.core import Controller, Organization, Site, User
from app.schemas.core import ControllerCreate, ControllerUpdate
from app.services.organization import OrganizationService


@pytest_asyncio.fixture
async def estate(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    monkeypatch.setattr(OrganizationService, "_check_quota", AsyncMock())
    monkeypatch.setattr(controllers, "_record_controller_change", AsyncMock())
    org = Organization(name="Replies", slug="re-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    ours, theirs = (
        Site(name=name, slug=f"{name}-" + uuid4().hex, organization_id=org.id)
        for name in ("ours", "theirs")
    )
    db_session.add_all([ours, theirs])
    await db_session.flush()
    row = Controller(
        name="cloud",
        controller_type="omada",
        host="192.0.2.50",
        port=443,
        site_id=ours.id,
        config={
            "connection_mode": "cloud",
            "site_mappings": {"up-1": str(ours.id), "up-2": str(theirs.id)},
        },
    )
    db_session.add(row)
    await db_session.commit()
    await db_session.refresh(row)

    def person(role: str, *granted: UUID) -> CurrentUser:
        return CurrentUser(
            User(id=uuid4(), email="who@example.com", organization_id=org.id, role=role),
            permissions=list(DEFAULT_ROLE_PERMISSIONS[role]),
            accessible_site_ids=set(granted),
        )

    return SimpleNamespace(db=db_session, org=org, ours=ours, theirs=theirs, row=row, person=person)


async def _every_reply(estate: SimpleNamespace, who: CurrentUser) -> list[Any]:
    page = await controllers.list_controllers(
        current_user=who, session=estate.db, page=1, per_page=20
    )
    one = await controllers.get_controller(estate.row.id, who, estate.db)
    saved = await controllers.update_controller(
        estate.row.id,
        ControllerUpdate(description="seen"),
        who,
        estate.db,
        confirm_public_host=False,
    )
    [listed] = page.items
    return [listed, one, saved]


async def test_the_replies_say_the_mode_and_the_mappings(estate) -> None:
    whole = {"up-1": str(estate.ours.id), "up-2": str(estate.theirs.id)}
    for reply in await _every_reply(estate, estate.person("org_admin")):
        assert reply.connection_mode == "cloud"
        assert reply.site_mappings == whole == reply.config["site_mappings"]


async def test_the_sites_of_others_are_not_shown_to_a_person_of_one_site(estate) -> None:
    mine = {"up-1": str(estate.ours.id)}
    for reply in await _every_reply(estate, estate.person("site_admin", estate.ours.id)):
        assert reply.site_mappings == mine == reply.config["site_mappings"]
        assert str(estate.theirs.id) not in reply.model_dump_json()
    # Hidden, not removed.
    await estate.db.refresh(estate.row)
    assert set(estate.row.site_mappings) == {"up-1", "up-2"}


async def _create(estate: SimpleNamespace, **fields: Any) -> Any:
    return await controllers.create_controller(
        ControllerCreate(
            site_id=estate.ours.id,
            name="new " + uuid4().hex,
            host="192.0.2.51",
            port=8006,
            **fields,
        ),
        estate.person("org_admin"),
        estate.db,
        BackgroundTasks(),
        confirm_public_host=False,
    )


@pytest.mark.parametrize(
    ("kind", "login", "config"),
    [
        ("proxmox", {"username": "u", "password": "p"}, {"token_secret": "s3cret-value"}),
        (
            "proxmox",
            {},
            {"token_id": "a@pve!b", "token_secret": "x", "password": "s3cret-value"},
        ),
        ("omada", {"username": "u", "password": "p"}, {"api_key": "s3cret-value"}),
    ],
)
async def test_a_login_that_would_lie_there_unencrypted_is_refused(
    estate, kind, login, config
) -> None:
    with pytest.raises(HTTPException) as refused:
        await _create(estate, controller_type=kind, config=config, **login)
    assert refused.value.status_code == 422
    assert "s3cret-value" not in str(refused.value.detail)
    rows = (await estate.db.execute(select(Controller.host))).scalars().all()
    assert "192.0.2.51" not in rows


async def test_a_token_with_its_id_is_kept_encrypted(estate) -> None:
    reply = await _create(
        estate,
        controller_type="proxmox",
        config={"token_id": "a@pve!b", "token_secret": "s3cret-value", "realm": "pve"},
    )
    stored = await estate.db.get(Controller, reply.id)
    assert stored.config["token_id"] == "a@pve!b" and stored.config["realm"] == "pve"
    assert stored.config["token_secret"] not in (None, "", "s3cret-value")
    assert "s3cret-value" not in reply.model_dump_json()


@pytest.mark.parametrize(
    "field",
    [
        "name",
        "host",
        "port",
        "use_ssl",
        "verify_ssl",
        "sync_enabled",
        "sync_interval_seconds",
        "is_active",
    ],
)
def test_null_is_no_value_of_a_field_that_has_one(field: str) -> None:
    with pytest.raises(ValidationError, match="null is not one"):
        ControllerUpdate(**{field: None})
    assert ControllerUpdate().model_dump(exclude_unset=True) == {}
    assert ControllerUpdate(description=None).model_dump(exclude_unset=True) == {
        "description": None
    }
