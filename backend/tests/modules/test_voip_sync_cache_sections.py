# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A PBX sync section whose read fails keeps its last good list, and says why (SORT E99).

The sync reads some twenty sections (trunks, queues, IVRs, ...) into the PBX's
``synced_cache``. A section whose read failed became an empty list that replaced the
last good one, and its error lived only in the sync's reply: the page showed an empty
list and no reason. Now the sync's sections are merged onto the cache as it is, a
failed section is left out, and ``section_errors`` holds each failed section's error.
"""

from __future__ import annotations

import json
from typing import Any
from uuid import uuid4

from sqlalchemy import select

from app.models.core import Organization, Site
from app.modules.voip.models import PBX
from app.modules.voip.service import VoIPService, _synced_cache_patch, _synced_cache_update

FAILED = "Trunk: the read failed"


def test_a_failed_section_is_left_out_and_its_error_kept() -> None:
    patch = _synced_cache_patch({"trunks": ([], FAILED), "queues": ([{"name": "q1"}], None)})

    assert "trunks" not in patch
    assert patch["queues"] == [{"name": "q1"}]
    assert patch["section_errors"] == {"trunks": FAILED}
    assert patch["synced_at"]


def test_a_sync_where_every_section_read_clears_the_errors() -> None:
    patch = _synced_cache_patch({"trunks": ([], None)})

    assert patch["trunks"] == [] and patch["section_errors"] == {}


def test_a_read_section_is_still_scrubbed() -> None:
    patch = _synced_cache_patch({"trunks": ([{"name": "t1", "secret": "trunk-pw-31"}], None)})

    assert "trunk-pw-31" not in json.dumps(patch)


async def _pbx(db: Any, settings: dict[str, Any]) -> PBX:
    org, site = uuid4(), uuid4()
    db.add(Organization(id=org, name="E99 fixture", slug="e99-" + org.hex))
    await db.flush()
    db.add(Site(id=site, name="E99 site", slug="e99-" + site.hex, organization_id=org))
    await db.flush()
    pbx = PBX(
        id=uuid4(),
        site_id=site,
        name="pbx",
        pbx_type="freepbx",
        ip_address="192.0.2.40",
        settings=settings,
    )
    db.add(pbx)
    await db.flush()
    return pbx


async def _settings(db: Any, pbx: PBX) -> dict[str, Any]:
    return (await db.execute(select(PBX.settings).where(PBX.id == pbx.id))).scalar_one()


def _read_from(pbx: PBX) -> tuple[Any, Any, Any]:
    return (pbx.ip_address, pbx.api_port, pbx.pbx_type)


async def test_a_failed_section_keeps_its_last_good_list(db_session) -> None:
    before = {
        "api_username": "admin",
        "synced_cache": {"trunks": [{"name": "carrier"}], "queues": [{"name": "old"}]},
    }
    pbx = await _pbx(db_session, before)
    patch = _synced_cache_patch({"trunks": ([], FAILED), "queues": ([{"name": "new"}], None)})

    await db_session.execute(_synced_cache_update(pbx.id, _read_from(pbx), patch))

    settings = await _settings(db_session, pbx)
    cache = settings["synced_cache"]
    assert cache["trunks"] == [{"name": "carrier"}]
    assert cache["queues"] == [{"name": "new"}]
    assert cache["section_errors"] == {"trunks": FAILED}
    assert settings["api_username"] == "admin"


async def test_the_next_good_read_replaces_the_list_and_clears_the_error(db_session) -> None:
    pbx = await _pbx(db_session, {"synced_cache": {"section_errors": {"trunks": FAILED}}})
    patch = _synced_cache_patch({"trunks": ([{"name": "carrier-2"}], None)})

    await db_session.execute(_synced_cache_update(pbx.id, _read_from(pbx), patch))

    cache = (await _settings(db_session, pbx))["synced_cache"]
    assert cache["trunks"] == [{"name": "carrier-2"}] and cache["section_errors"] == {}


async def test_a_pbx_without_a_cache_gets_one(db_session) -> None:
    pbx = await _pbx(db_session, {"api_username": "admin"})
    patch = _synced_cache_patch({"queues": ([{"name": "q1"}], None)})

    await db_session.execute(_synced_cache_update(pbx.id, _read_from(pbx), patch))

    settings = await _settings(db_session, pbx)
    assert settings["synced_cache"]["queues"] == [{"name": "q1"}]
    assert settings["api_username"] == "admin"


async def _config(db: Any, pbx: PBX) -> dict[str, Any]:
    org = (
        await db.execute(select(Site.organization_id).where(Site.id == pbx.site_id))
    ).scalar_one()
    return await VoIPService(db, organization_id=org).get_pbx_full_config(pbx.id)


async def test_the_config_reply_shows_each_failed_sections_error(db_session) -> None:
    cache = {"trunks": [{"name": "carrier"}], "section_errors": {"trunks": FAILED}}
    pbx = await _pbx(db_session, {"synced_cache": cache})

    reply = await _config(db_session, pbx)

    assert reply["trunks"] == [{"name": "carrier"}]
    assert reply["section_errors"] == {"trunks": FAILED}


async def test_the_config_reply_of_a_pbx_never_failed_has_no_errors(db_session) -> None:
    pbx = await _pbx(db_session, {"synced_cache": {"trunks": []}})

    assert (await _config(db_session, pbx))["section_errors"] == {}


async def test_a_pbx_moved_since_the_read_is_not_written(db_session) -> None:
    before = {"synced_cache": {"trunks": [{"name": "carrier"}]}}
    pbx = await _pbx(db_session, before)
    patch = _synced_cache_patch({"trunks": ([], None)})

    moved = ("192.0.2.99", pbx.api_port, pbx.pbx_type)
    await db_session.execute(_synced_cache_update(pbx.id, moved, patch))

    assert await _settings(db_session, pbx) == before
