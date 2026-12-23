# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Two saves of one controller do not undo each other's secret handling.

``PATCH /controllers/{id}`` read the row without a lock and
wrote its merged ``config`` back. One save moved a cloud controller to another host,
which drops the stored local password; a second save that had read the row before it
switched the mode to local and wrote its old copy of ``config``, password included,
next to the new host. The next connection test sent the password there. A save now
locks the row before deciding and holds it until it commits.

Real connections and committed rows, as in production; the rows are removed after.
"""

from __future__ import annotations

import asyncio
import os
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.api.v1.endpoints import controllers as ctl
from app.core.crypto import decrypt_credential, encrypt_credential
from app.models.core import Controller, Organization, Site
from app.schemas.core import ControllerUpdate


@pytest.fixture
async def committed_controller():
    engine = create_async_engine(os.environ["DATABASE_URL"], poolclass=NullPool)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    org_id, site_id, ctrl_id, tag = uuid4(), uuid4(), uuid4(), uuid4().hex[:10]
    async with factory() as seed:
        seed.add(Organization(id=org_id, name="Save race", slug=f"save-race-{tag}"))
        await seed.flush()
        seed.add(
            Site(id=site_id, name="Save race", slug=f"save-race-{tag}", organization_id=org_id)
        )
        await seed.flush()
        seed.add(
            Controller(
                id=ctrl_id,
                site_id=site_id,
                name="save race",
                controller_type="omada",
                host="10.0.0.5",
                port=8043,
                use_ssl=True,
                verify_ssl=False,
                config={
                    "connection_mode": "cloud",
                    "username": "admin",
                    "password": encrypt_credential("local-password"),
                    "client_id": "client",
                    "client_secret": encrypt_credential("cloud-secret"),
                },
            )
        )
        await seed.commit()
    try:
        yield factory, ctrl_id
    finally:
        async with factory() as clean:
            await clean.execute(delete(Controller).where(Controller.id == ctrl_id))
            await clean.execute(delete(Site).where(Site.id == site_id))
            await clean.execute(delete(Organization).where(Organization.id == org_id))
            await clean.commit()
        await engine.dispose()


@pytest.mark.parametrize("save", ["mode", "site mappings"])
async def test_a_save_waits_for_one_in_progress_and_decides_on_what_it_saved(
    committed_controller, monkeypatch: pytest.MonkeyPatch, save: str
) -> None:
    """The site mappings are in ``config`` as well, and have a route of their own (review of
    dcb91e0ef)."""
    factory, ctrl_id = committed_controller
    monkeypatch.setattr(ctl, "is_unscoped_superuser", MagicMock(return_value=True))
    async with factory() as first, factory() as second:
        # The first save, still open: a move to another host with a new client secret,
        # which drops the stored local password (S4).
        row = (
            await first.execute(
                select(Controller).where(Controller.id == ctrl_id).with_for_update()
            )
        ).scalar_one()
        row.host = "10.0.0.66"
        row.config = {
            **row.config,
            "client_secret": encrypt_credential("new-cloud-secret"),
            "password": None,
        }
        await first.flush()

        # The second save switches the mode only, or stores the site mappings only.
        mappings = {"remote-1": str(row.site_id)}
        switch = asyncio.create_task(
            ctl.update_controller(
                ctrl_id,
                ControllerUpdate(connection_mode="local"),
                MagicMock(),
                second,
                confirm_public_host=False,
            )
            if save == "mode"
            else ctl.update_controller_site_mappings(ctrl_id, mappings, MagicMock(), second)
        )
        await asyncio.sleep(0.5)
        assert not switch.done()
        await first.commit()
        await asyncio.wait_for(switch, 10)

    async with factory() as check:
        saved = (
            await check.execute(select(Controller).where(Controller.id == ctrl_id))
        ).scalar_one()
    assert saved.host == "10.0.0.66"
    if save == "mode":
        assert saved.config["connection_mode"] == "local"
    else:
        assert saved.site_mappings == mappings
        assert decrypt_credential(saved.config["client_secret"]) == "new-cloud-secret"
    assert not saved.config.get("password"), "the dropped password was written back"
