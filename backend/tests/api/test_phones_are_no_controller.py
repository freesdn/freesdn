# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A Grandstream controller is not called connected (E1790).

FreeSDN talks to each phone by itself, under VoIP, and nothing is ever contacted through a
controller of that type. The setup wizard offered one until 27.01.0-beta.8: its test said
"Connection successful" for any address, and the entry stood on "connected" for good.
Real PostgreSQL.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import BackgroundTasks, HTTPException

from app.adapters.registry import adapter_registry
from app.api.v1.endpoints import controllers
from app.api.v1.endpoints import discovery as discovery_pages
from app.core.controller_diagnostics import public_controller_error
from app.core.dependencies import CurrentUser
from app.models.core import Controller, ControllerStatus, Organization, Site, User
from app.schemas import ControllerCreate, ControllerProbe
from app.services.import_export import DataImportExportService
from app.setup import service as setup_service
from app.setup.schemas import ControllerAddRequest
from app.tasks import discovery
from app.tasks import sync as sync_tasks

ADDRESS = "192.0.2.77"
#: Word for word: the pages translate it by this text.
NOTHING_CONTACTED = "Nothing was contacted. Phones are added under VoIP, not as a controller."


class _Same:
    """The test's session as the tasks' own."""

    def __init__(self, db: Any) -> None:
        self.db = db

    def __call__(self) -> Any:
        return self

    async def __aenter__(self) -> Any:
        return self.db

    async def __aexit__(self, *_: Any) -> None:
        return None


@pytest.fixture
async def world(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """A site with an entry of a wizard before beta.9 beside a switch controller."""
    org = Organization(name="Phones", slug="phones-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(organization_id=org.id, name="Main", slug="main-" + uuid4().hex[:8])
    db_session.add(site)
    await db_session.flush()
    rows = [
        Controller(
            site_id=site.id,
            name=kind,
            controller_type=kind,
            host=ADDRESS,
            port=443,
            status=ControllerStatus.CONNECTED,
            config={},
        )
        for kind in ("grandstream", "omada")
    ]
    db_session.add_all(rows)
    await db_session.flush()
    monkeypatch.setattr(db_session, "commit", db_session.flush)
    monkeypatch.setattr(discovery, "AsyncSessionLocal", _Same(db_session))
    monkeypatch.setattr(sync_tasks, "AsyncSessionLocal", _Same(db_session))
    user = CurrentUser(
        User(id=uuid4(), organization_id=org.id, role="org_admin", is_active=True),
        permissions=[
            "controller:read",
            "controller:create",
            "controller:update",
            "discovery:run",
        ],
    )
    phones, switch = rows
    return SimpleNamespace(
        db=db_session, org=org, site=site, phones=phones, switch=switch, user=user
    )


async def test_its_test_contacts_nothing_and_says_so() -> None:
    adapter = adapter_registry.create_adapter(
        adapter_id="grandstream", host=ADDRESS, username="admin", password="any"
    )
    async with adapter:
        result = await adapter.test_connection()
    assert (result.success, result.error) == (False, NOTHING_CONTACTED)
    # The sentence reaches the page as it is, not as "Controller operation failed".
    assert public_controller_error(result.error) == NOTHING_CONTACTED


async def test_the_page_tests_one_that_is_there(world: SimpleNamespace) -> None:
    said = await controllers.test_controller_connection(world.phones.id, world.user, world.db)
    assert (said["success"], said["error"]) == (False, NOTHING_CONTACTED)
    assert world.phones.status == ControllerStatus.DISCONNECTED
    assert world.phones.last_error == NOTHING_CONTACTED


async def test_a_new_one_is_refused(world: SimpleNamespace) -> None:
    new = {"name": "Desk phones", "controller_type": "grandstream", "host": ADDRESS, "port": 443}
    with pytest.raises(HTTPException) as refused:
        await controllers.create_controller(
            ControllerCreate(site_id=world.site.id, username="admin", password="any", **new),
            world.user,
            world.db,
            BackgroundTasks(),
            False,
            None,
        )
    assert (refused.value.status_code, refused.value.detail) == (422, NOTHING_CONTACTED)

    said = await controllers.test_connection_precreation(
        ControllerProbe(controller_type="grandstream", host=ADDRESS, username="a", password="b"),
        world.user,
        False,
    )
    assert (said["success"], said["error"]) == (False, NOTHING_CONTACTED)


async def test_the_wizard_refuses_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(setup_service, "look_up", AsyncMock(return_value=[ADDRESS]))
    asked = ControllerAddRequest(
        adapter_id="grandstream",
        name="Desk phones",
        host=ADDRESS,
        username="admin",
        password="any",
        site_id=uuid4(),
    )
    wizard = setup_service.SetupService(MagicMock())
    for answer in (
        await wizard.test_controller_connection(asked),
        await wizard.add_controller(asked),
    ):
        assert (answer.success, answer.error) == (False, NOTHING_CONTACTED)


async def test_an_import_leaves_it_out(world: SimpleNamespace) -> None:
    """Its site and the devices of the file are stored; a device without its controller."""
    site, entry = str(uuid4()), str(uuid4())
    phones = {"id": entry, "name": "Desk phones", "controller_type": "grandstream"}
    file = {
        "entities": {
            "sites": [{"id": site, "name": "Branch"}],
            "controllers": [{**phones, "host": ADDRESS, "port": 443, "site_id": site}],
            "devices": [
                {
                    "id": str(uuid4()),
                    "name": "Desk 1",
                    "device_type": "voip_phone",
                    "site_id": site,
                    "controller_id": entry,
                }
            ],
        }
    }
    result = await DataImportExportService._import_freesdn(world.db, file, "skip", world.org.id)
    assert (result["imported"], result["failed"]) == (2, 1), result["errors"]
    assert [error["error"] for error in result["errors"]] == [NOTHING_CONTACTED]


async def test_the_regular_check_corrects_it_once(world: SimpleNamespace) -> None:
    """Without an "unreachable" event: nothing went down."""
    await discovery.take_back_connected()
    await world.db.refresh(world.phones)
    await world.db.refresh(world.switch)
    assert world.phones.status == ControllerStatus.DISCONNECTED
    assert world.phones.last_error == NOTHING_CONTACTED
    assert world.switch.status == ControllerStatus.CONNECTED

    told = world.phones.updated_at
    await discovery.take_back_connected()
    await world.db.refresh(world.phones)
    assert world.phones.updated_at == told


async def test_the_regular_check_does_not_ask_it(
    world: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[str] = []

    def _build(controller: Controller, *_a: Any, **_k: Any) -> Any:
        asked.append(controller.name)
        raise RuntimeError("stop once the controller is chosen")

    monkeypatch.setattr("app.services.adapter_factory.build_adapter_for_controller", _build)
    monkeypatch.setattr(sync_tasks, "publish_controller_event", AsyncMock())
    await sync_tasks._check_controller_health()
    assert "omada" in asked and "grandstream" not in asked


async def test_there_is_nothing_to_sync(world: SimpleNamespace) -> None:
    """"Sync started" was the answer, and the run stored "connected"."""
    with pytest.raises(HTTPException) as refused:
        await controllers.sync_controller(
            world.phones.id, world.user, world.db, BackgroundTasks()
        )
    assert (refused.value.status_code, refused.value.detail) == (409, NOTHING_CONTACTED)
    for sync in (True, False):  # "started", and then no event came
        with pytest.raises(HTTPException) as refused:
            await discovery_pages.discover_controller(
                world.phones.id, world.user, world.db, BackgroundTasks(), sync
            )
        assert (refused.value.status_code, refused.value.detail) == (409, NOTHING_CONTACTED)
    run = await discovery._discover_devices_for_controller_impl(str(world.phones.id))
    assert run == {"success": False, "error": NOTHING_CONTACTED}
