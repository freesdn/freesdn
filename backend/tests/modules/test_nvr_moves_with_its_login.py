# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A stored login never follows a changed address (E168).

An NVR's address could be changed without its password, as a controller's and a PBX's
cannot: a site admin who cannot read the password could point the NVR at a host of their
own, and the next live view, snapshot or poll sent the login there. The change is a 409 now
until the password comes with it. A plate reader's stored API key is dropped when its
address changes. And a real move left the cameras' stream addresses at the old host, so
live video failed until each camera was edited: they move with the NVR now.

Real PostgreSQL.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import update

from app.core.crypto import decrypt_credential, encrypt_credential
from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS, CurrentUser
from app.models.core import Organization, Site, User
from app.modules.cameras import api
from app.modules.cameras.models import NVR, Camera
from app.modules.cameras.schemas import LPRConfigRequest, NVRResponse, NVRUpdateRequest
from app.modules.cameras.service import NVRService

OLD, NEW = "192.168.50.9", "192.168.50.77"


@pytest_asyncio.fixture
async def fleet(db_session) -> Any:
    org = Organization(name="move", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        username=uuid4().hex[:12],
        organization_id=org.id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    db_session.add_all([site, user])
    await db_session.flush()
    nvr = NVR(
        organization_id=org.id,
        site_id=site.id,
        name="nvr",
        ip_address=OLD,
        port=80,
        username="admin",
        password_encrypted=encrypt_credential("stored-secret"),
        vendor="hikvision",
        device_type="hikvision",
    )
    db_session.add(nvr)
    await db_session.flush()

    def camera(name: str, **fields: Any) -> Camera:
        made = Camera(
            organization_id=org.id, site_id=site.id, nvr_id=nvr.id, name=name, port=554, **fields
        )
        db_session.add(made)
        return made

    imported = camera(
        "imported",
        channel_id=1,
        ip_address=OLD,
        rtsp_main_stream=f"rtsp://{OLD}:554/Streaming/Channels/101",
        rtsp_sub_stream=f"rtsp://{OLD}:554/Streaming/Channels/102",
        snapshot_url=f"http://{OLD}:80/ISAPI/Streaming/channels/101/picture",
    )
    elsewhere = camera(
        "elsewhere",
        channel_id=2,
        ip_address="192.168.50.12",
        rtsp_main_stream="rtsp://192.168.50.12:8554/live",
        rtsp_sub_stream=f"rtsp://viewer:own@{OLD}:554/other",
    )
    await db_session.commit()
    return SimpleNamespace(
        db=db_session,
        nvr=nvr,
        imported=imported,
        elsewhere=elsewhere,
        user=CurrentUser(user=user, permissions=list(DEFAULT_ROLE_PERMISSIONS["org_admin"])),
    )


async def _patch(fleet: Any, **fields: Any) -> Any:
    return await api.update_nvr(
        fleet.nvr.id, NVRUpdateRequest(**fields), fleet.user, NVRService(fleet.db)
    )


@pytest.mark.parametrize("change", [{"ip_address": NEW}, {"port": 8080}], ids=["host", "port"])
async def test_a_new_address_needs_the_password_again(fleet: Any, change: dict[str, Any]) -> None:
    """Fails on the old update, which stored the address and kept the login."""
    with pytest.raises(HTTPException) as refused:
        await _patch(fleet, name="renamed", **change)

    assert refused.value.status_code == 409
    assert "password" in refused.value.detail
    await fleet.db.refresh(fleet.nvr)
    assert (fleet.nvr.name, fleet.nvr.ip_address, fleet.nvr.port) == ("nvr", OLD, 80)


async def test_the_description_is_stored_and_cleared(fleet: Any) -> None:
    """E632. Fails on the old request, which had no description: the edit was dropped and
    the page said saved. The form sends an emptied one as ""."""
    for sent, stored in (("Rack 2", "Rack 2"), ("", None), ("Rack 3", "Rack 3"), (None, None)):
        reply = NVRResponse.model_validate(await _patch(fleet, description=sent))
        assert reply.description == stored
        await fleet.db.refresh(fleet.nvr)
        assert fleet.nvr.description == stored

    await _patch(fleet, description="Rack 4")
    await _patch(fleet, name="renamed")
    await fleet.db.refresh(fleet.nvr)
    assert fleet.nvr.description == "Rack 4"  # a save without it leaves it


async def test_a_save_that_repeats_the_address_needs_no_password(fleet: Any) -> None:
    """The edit form sends every field."""
    await _patch(fleet, name="renamed", ip_address=OLD, port=80)

    await fleet.db.refresh(fleet.nvr)
    assert fleet.nvr.name == "renamed"
    assert decrypt_credential(fleet.nvr.password_encrypted) == "stored-secret"


async def test_the_cameras_move_with_their_nvr(fleet: Any) -> None:
    """Fails on the old update: the addresses kept naming the old host."""
    await _patch(fleet, ip_address=NEW, port=8080, password="again")

    await fleet.db.refresh(fleet.nvr)
    assert (fleet.nvr.ip_address, fleet.nvr.port) == (NEW, 8080)
    assert decrypt_credential(fleet.nvr.password_encrypted) == "again"
    moved = fleet.imported
    await fleet.db.refresh(moved)
    assert moved.ip_address == NEW
    assert moved.rtsp_main_stream == f"rtsp://{NEW}:554/Streaming/Channels/101"
    assert moved.rtsp_sub_stream == f"rtsp://{NEW}:554/Streaming/Channels/102"
    assert moved.snapshot_url == f"http://{NEW}:8080/ISAPI/Streaming/channels/101/picture"


async def test_what_did_not_name_the_old_nvr_stays(fleet: Any) -> None:
    """A camera's own address, a stream elsewhere, and an address with a login typed into
    it: that login was given for the old host and is not sent to the new one."""
    await _patch(fleet, ip_address=NEW, password="again")

    other = fleet.elsewhere
    await fleet.db.refresh(other)
    assert other.ip_address == "192.168.50.12"
    assert other.rtsp_main_stream == "rtsp://192.168.50.12:8554/live"
    assert other.rtsp_sub_stream == f"rtsp://viewer:own@{OLD}:554/other"


async def _plates(fleet: Any, url: str, **fields: Any) -> Any:
    service = SimpleNamespace(get_camera=AsyncMock(return_value=fleet.imported))
    body = LPRConfigRequest(enabled=True, provider="custom", api_url=url, **fields)
    return await api.set_lpr_config(fleet.imported.id, body, fleet.user, service, fleet.db)


async def test_a_plate_readers_key_stays_with_its_address(fleet: Any) -> None:
    """Fails on the old save: the key was kept, and sent to the new address."""
    first = await _plates(fleet, "https://plates.example.com/v1", api_key="reader-key")
    same = await _plates(fleet, "https://plates.example.com/v2")
    assert (first.has_api_key, same.has_api_key) == (True, True)
    stored = fleet.imported.settings["lpr_config"]["api_key_encrypted"]
    assert decrypt_credential(stored) == "reader-key"

    moved = await _plates(fleet, "https://collector.example.net/v1")

    assert moved.has_api_key is False
    assert fleet.imported.settings["lpr_config"]["api_key_encrypted"] is None


def test_the_update_takes_no_empty_address() -> None:
    """An empty address would read as no change; the request model refuses it."""
    with pytest.raises(ValidationError):
        NVRUpdateRequest(ip_address="")


async def test_a_new_stream_key_keeps_what_was_stored_meanwhile(
    fleet: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1825. The settings are written back whole, from the copy read before the names of the
    request were looked up: what a poll stored in between was lost."""
    row = fleet.nvr

    async def stored_in_between(*_args: Any) -> None:
        await fleet.db.execute(
            update(NVR)
            .where(NVR.id == row.id)
            .values(settings={"stored": "meanwhile"})
            .execution_options(synchronize_session=False)
        )

    monkeypatch.setattr(api, "_refuse_public_addresses", stored_in_between)
    await _patch(fleet, stream_encryption_key="K1")
    await fleet.db.refresh(row)
    assert row.settings == {"stored": "meanwhile", "stream_encryption_key": "K1"}
