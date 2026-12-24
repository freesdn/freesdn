# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Moving a phone to another site with its links says which of them were kept (E897)."""

from __future__ import annotations

from types import SimpleNamespace
from uuid import uuid4

import pytest
import pytest_asyncio

from app.models.core import Organization, Site
from app.modules.voip.models import PBX, Extension, Phone
from app.services.device_migration import DeviceMigrationError, DeviceMigrationService


@pytest_asyncio.fixture
async def move(db_session) -> SimpleNamespace:
    """A phone with extension 100 on a PBX, and a site that has the same PBX."""
    org = Organization(name="Phones", slug=f"phones-{uuid4().hex[:8]}")
    db_session.add(org)
    await db_session.flush()
    here, there = (Site(name=n, slug=uuid4().hex, organization_id=org.id) for n in ("A", "B"))
    db_session.add_all([here, there])
    await db_session.flush()

    async def pbx(site: Site) -> PBX:
        row = PBX(site_id=site.id, name="Office", pbx_type="freepbx", ip_address="192.0.2.31")
        db_session.add(row)
        await db_session.flush()
        return row

    async def extension(owner: PBX, number: str) -> Extension:
        row = Extension(pbx_id=owner.id, extension_number=number, display_name=number)
        db_session.add(row)
        await db_session.flush()
        return row

    old, new = await pbx(here), await pbx(there)
    linked = await extension(old, "100")
    phone = Phone(
        site_id=here.id,
        name="Desk",
        ip_address="192.0.2.40",
        pbx_id=old.id,
        extension_id=linked.id,
    )
    db_session.add(phone)
    await db_session.flush()
    service = DeviceMigrationService(db_session, org.id)

    async def run(**kw):
        return await service.migrate_phone(phone.id, there.id, follow_links=True, **kw)

    return SimpleNamespace(
        run=run, phone=phone, new=new, there=there, pbx=pbx, extension=extension, db=db_session
    )


async def test_an_extension_the_new_site_does_not_have_is_said(move) -> None:
    result = await move.run()

    assert (move.phone.pbx_id, move.phone.extension_id) == (move.new.id, None)
    assert (result["pbx_rebound"], result["extension_rebound"]) == (True, False)
    assert "PBX/extension rebound" not in result["message"]
    assert "extension link was cleared" in result["message"]


async def test_both_links_kept(move) -> None:
    same = await move.extension(move.new, "100")

    result = await move.run()

    assert (move.phone.pbx_id, move.phone.extension_id) == (move.new.id, same.id)
    assert result["message"].endswith("PBX/extension rebound.")


async def test_a_phone_without_an_extension(move) -> None:
    move.phone.extension_id = None
    await move.db.flush()

    assert (await move.run())["message"].endswith(", PBX rebound.")


@pytest.mark.parametrize("dry_run", [True, False])
async def test_two_entries_of_one_pbx_are_named_and_nothing_moves(move, dry_run: bool) -> None:
    """It ended with a server error, in the preview too."""
    before = move.phone.site_id
    await move.pbx(move.there)

    with pytest.raises(DeviceMigrationError, match="B has 2 PBX entries with the address"):
        await move.run(dry_run=dry_run)
    assert move.phone.site_id == before
