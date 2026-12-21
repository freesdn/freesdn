# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A vault brings phones and the logins kept inside settings back.

Found by the lab's ``.fsdnvault`` round trip (2026-12-10): the restored copy had every
gateway, camera and controller with a working login, but no phone, because the VoIP
contributor left phones out ("re-discovered"; a phone's saved login cannot be). And a
secret kept encrypted inside a settings blob (a phone's ``settings.web_password``, a
camera's LPR key) travelled as ciphertext under the old instance's key, which the
restored instance cannot open. Real PostgreSQL; the restore runs under a new key.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest
import pytest_asyncio
from cryptography.fernet import Fernet
from sqlalchemy import select

import app.core.crypto as crypto
from app.core.crypto import decrypt_credential, encrypt_credential
from app.models.core import Organization, Site
from app.modules.cameras.backup import CamerasBackupContributor
from app.modules.cameras.models import Camera
from app.modules.voip.backup import VoipBackupContributor
from app.modules.voip.models import PBX, Phone
from app.services.backup_contributors import ContributorPayload
from app.services.backup_contributors.vault_settings import (
    VAULT_OPEN_SECRETS,
    reseal_record_secrets,
)

MAC = "aa:bb:cc:00:03:01"


@pytest_asyncio.fixture
async def world(db_session):
    org = Organization(name="vault phones", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="vault site", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    pbx = PBX(site_id=site.id, name="pbx", ip_address="192.0.2.10")
    db_session.add(pbx)
    await db_session.flush()
    phone = Phone(
        site_id=site.id,
        pbx_id=pbx.id,
        name="desk phone",
        ip_address="192.0.2.31",
        mac_address=MAC,
        vendor="grandstream",
        settings={
            "web_username": "admin",
            "web_password": encrypt_credential("phone-login"),
            "theme": "dark",
        },
        admin_password_enc=encrypt_credential("phone-admin"),
        provisioning_open_until=datetime.now(UTC) + timedelta(hours=1),
    )
    camera = Camera(
        organization_id=org.id,
        site_id=site.id,
        name="cam",
        ip_address="192.0.2.21",
        port=80,
        username="cam-user",
        password_encrypted=encrypt_credential("cam-secret"),
        settings={
            "lpr_config": {"enabled": True, "api_key_encrypted": encrypt_credential("lpr-key")}
        },
    )
    db_session.add_all([phone, camera])
    await db_session.flush()
    return SimpleNamespace(db=db_session, org=org, site=site, pbx=pbx, phone=phone, camera=camera)


def _archived(payload: ContributorPayload) -> dict:
    """The data as an archive carries it (JSON)."""
    return json.loads(json.dumps(payload.data))


async def test_vault_brings_phones_and_settings_logins_back_under_a_new_key(world, monkeypatch):
    f = world
    voip, cams = VoipBackupContributor(), CamerasBackupContributor()
    vdata = _archived(await voip.collect(f.db, f.org.id, {"include_secrets": True}))
    cdata = _archived(await cams.collect(f.db, f.org.id, {"include_secrets": True}))

    [phone_rec] = vdata["phones"]
    assert phone_rec["admin_password_enc"] == "phone-admin"
    # The blob keeps the old ciphertext; the opened value travels in the side field.
    assert "phone-login" not in json.dumps(phone_rec["settings"])
    assert phone_rec[VAULT_OPEN_SECRETS]["settings"] == [
        {"path": ["web_password"], "value": "phone-login"}
    ]
    assert "provisioning_open_until" not in phone_rec

    phone_id, camera_id = f.phone.id, f.camera.id
    await f.db.delete(f.phone)
    await f.db.delete(f.camera)
    await f.db.flush()

    new_key = Fernet(Fernet.generate_key())
    monkeypatch.setattr(crypto, "_get_fernet", lambda: new_key)
    options = {"include_secrets": True, "overwrite_existing": False}
    vres = await voip.restore(
        f.db,
        f.org.id,
        ContributorPayload(schema_version="1.1.0", data=vdata),
        dry_run=False,
        options=options,
    )
    cres = await cams.restore(
        f.db,
        f.org.id,
        ContributorPayload(schema_version="1.1.0", data=cdata),
        dry_run=False,
        options=options,
    )
    assert vres.status == "ok", vres.errors
    assert cres.status == "ok", cres.errors
    assert vres.created["phones"] == 1

    phone = (await f.db.execute(select(Phone).where(Phone.id == phone_id))).scalar_one()
    assert decrypt_credential(phone.settings["web_password"]) == "phone-login"
    assert phone.settings["web_username"] == "admin"
    assert decrypt_credential(phone.admin_password_enc) == "phone-admin"
    assert phone.pbx_id == f.pbx.id
    assert phone.provisioning_open_until is None
    camera = (await f.db.execute(select(Camera).where(Camera.id == camera_id))).scalar_one()
    assert decrypt_credential(camera.settings["lpr_config"]["api_key_encrypted"]) == "lpr-key"
    assert decrypt_credential(camera.password_encrypted) == "cam-secret"


async def test_config_snapshot_carries_phones_without_their_logins(world):
    data = _archived(await VoipBackupContributor().collect(world.db, world.org.id, {}))
    [phone_rec] = data["phones"]
    assert phone_rec["name"] == "desk phone"
    assert "admin_password_enc" not in phone_rec
    assert "web_password" not in phone_rec["settings"]
    assert VAULT_OPEN_SECRETS not in phone_rec


async def test_a_phone_whose_mac_another_phone_has_is_skipped_not_failed(world):
    f = world
    archived = {"id": str(uuid4()), "site_id": str(f.site.id), "name": "twin", "mac_address": MAC}
    result = await VoipBackupContributor().restore(
        f.db,
        f.org.id,
        ContributorPayload(schema_version="1.1.0", data={"phones": [archived]}),
        dry_run=False,
        options={},
    )
    assert result.status == "ok", result.errors
    assert result.created["phones"] == 0
    assert any("already has this MAC" in w for w in result.warnings)


def test_reseal_only_replaces_a_value_that_is_already_there():
    rec = {
        "settings": {"kept": "x", "n": 1},
        VAULT_OPEN_SECRETS: {
            "settings": [
                {"path": ["new_key"], "value": "injected"},
                {"path": ["n"], "value": "not a string slot"},
                {"path": ["kept"], "value": "opened"},
            ]
        },
    }
    out = reseal_record_secrets(rec)
    assert VAULT_OPEN_SECRETS not in out
    assert set(out["settings"]) == {"kept", "n"}
    assert out["settings"]["n"] == 1
    assert decrypt_credential(out["settings"]["kept"]) == "opened"


async def test_a_vault_refuses_a_settings_secret_it_cannot_open(world):
    """Gate 01 follow-up: a settings secret under a key this instance no longer has was
    left as ciphertext and the vault counted as complete, though nothing could open it
    at restore. The collect now refuses and names where (never the value); a config
    snapshot, which carries no secrets, still collects."""
    f = world
    f.camera.settings = {
        "lpr_config": {
            "enabled": True,
            "api_key_encrypted": Fernet(Fernet.generate_key()).encrypt(b"lost").decode(),
        }
    }
    await f.db.flush()
    cams = CamerasBackupContributor()
    with pytest.raises(ValueError, match="cannot be opened") as caught:
        await cams.collect(f.db, f.org.id, {"include_secrets": True})
    text = str(caught.value)
    assert "settings.lpr_config.api_key_encrypted" in text
    assert str(f.camera.id) in text
    assert "lost" not in text
    snapshot = await cams.collect(f.db, f.org.id, {"include_secrets": False})
    assert snapshot.counts["cameras"] == 1
