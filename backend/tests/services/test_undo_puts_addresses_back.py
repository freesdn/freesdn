# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E614: the undo of a restore puts an address back with the login that is still its own.

A login stays with the address it is for, so a snapshot restored over a record with a login
changes neither. That also held for the snapshot taken before a restore: "undo" left every
address as the restore had written it. That snapshot, and no other, now carries a keyed hash
of each login. Where the login is still the one of that time, address and user name go back;
where the restore brought another password, they stay and the report names the record. Real
PostgreSQL.
"""

from __future__ import annotations

from functools import partialmethod
from typing import Any

import pytest
import pytest_asyncio

from app.core.crypto import decrypt_credential, decrypt_dict, encrypt_credential, is_encrypted
from app.models.core import Controller, Credential
from app.models.vpn import VPNConnectionRecord
from app.modules.backup.models import Backup, RestoreJob
from app.modules.cameras.models import NVR, Camera
from app.modules.firewall.models import FirewallDevice, GatewayConnection, VPNTunnel
from app.modules.voip.models import PBX, ConfigTemplate, Phone
from app.services.backup import BackupService, LocalStorageBackend
from app.services.backup_contributors import BackupArchive, capture_rollback_slot
from tests.services import test_backup_empty_database_round_trip as trip
from tests.services import test_backup_secrets_left_out as lost

every_collector = lost.every_collector
source = trip.source

BEFORE, AFTER = "192.0.2.10", "192.0.2.99"


def _columns(host: str, login: str) -> dict[str, dict[str, Any]]:
    """Per kind, the columns with a login and with the address it is for."""
    columns = lost._login_columns(host, encrypt_credential, login)
    del columns["extensions"]  # no address of its own: its password is for its PBX
    del columns["config_templates"]["line_key_settings"]
    secret = {"api_secret": encrypt_credential(login)}
    return {
        **columns,
        "devices": {"ip_address": host, "settings": secret},
        "vpn_tunnels": {"remote_address": host, "settings": {"psk": encrypt_credential(login)}},
    }


def _plain(value: Any) -> Any:
    """``value`` with every sealed string opened: a restore seals them again."""
    if isinstance(value, dict):
        opened = decrypt_dict(value) if "_encrypted" in value else value
        return {key: _plain(item) for key, item in opened.items()}
    return decrypt_credential(value) if isinstance(value, str) and is_encrypted(value) else value


async def snapshot_before_a_restore(f: Any, monkeypatch: Any) -> tuple[Backup, BackupArchive]:
    """The snapshot that a restore takes first, and what is in it."""
    before, _ = await trip._write(f, secrets=False)
    job = RestoreJob(backup_id=before.id, status="in_progress")
    f.db.add(job)
    await f.db.flush()
    here = partialmethod(BackupService.create_backup, storage_location_id=f.storage.id)
    monkeypatch.setattr(BackupService, "create_backup", here)
    slot = await capture_rollback_slot(
        f.db, organization_id=f.org_id, restore_job=job, created_by_id=None
    )
    raw = await LocalStorageBackend({"path": str(f.root)}).load(slot.storage_path)
    return slot, trip._open(raw, secrets=False)


@pytest_asyncio.fixture
async def world(source, monkeypatch):
    """A record of each kind, and the snapshot that a restore takes of them first."""
    f = source
    site, org = f.sites["main"].id, f.org.id
    then = _columns(BEFORE, "then")
    firewall = FirewallDevice(site_id=site, name="devices", vendor="opnsense", **then["devices"])
    f.db.add(firewall)
    await f.db.flush()
    saved = {"organization_id": org, "site_id": site}
    rows = {
        "controllers": Controller(site_id=site, controller_type="proxmox", **then["controllers"]),
        "credentials": Credential(
            organization_id=org, credential_type="password", **then["credentials"]
        ),
        "vpn_connections": VPNConnectionRecord(
            organization_id=org, vpn_type="netbird", **then["vpn_connections"]
        ),
        "gateway_connections": GatewayConnection(
            org_id=org, site_id=site, vendor="opnsense", **then["gateway_connections"]
        ),
        "vpn_tunnels": VPNTunnel(
            device_id=firewall.id, vpn_type="ipsec", auth_type="psk", **then["vpn_tunnels"]
        ),
        "nvrs": NVR(**saved, **then["nvrs"]),
        "cameras": Camera(**saved, port=554, **then["cameras"]),
        "pbx": PBX(site_id=site, **then["pbx"]),
        "config_templates": ConfigTemplate(
            site_id=site, vendor="grandstream", **then["config_templates"]
        ),
        "phones": Phone(site_id=site, **then["phones"]),
    }
    for kind, row in rows.items():
        row.name = kind
    f.db.add_all(rows.values())
    await f.db.commit()
    rows["devices"] = firewall
    f.rows = {kind: (type(row), row.id) for kind, row in rows.items()}

    f.slot, f.archive = await snapshot_before_a_restore(f, monkeypatch)
    return f


async def _write(f: Any, columns: dict[str, dict[str, Any]]) -> None:
    """What a restore of a full backup writes: another address, each secret sealed anew."""
    for kind, values in columns.items():
        model, identifier = f.rows[kind]
        row = await f.db.get(model, identifier, populate_existing=True)
        for column, value in values.items():
            setattr(row, column, value)
    await f.db.commit()
    f.db.expunge_all()


async def _undo(f: Any, archive: BackupArchive, *, dry_run: bool = False) -> list[str]:
    report = await trip._restore_archive(f, archive, users=False, dry_run=dry_run)
    assert report["summary"]["total_errors"] == 0, report
    if not dry_run:
        await f.db.commit()
    f.db.expunge_all()
    return [text for part in report["contributors"] for text in part["warnings"]]


async def _are(f: Any, columns: dict[str, dict[str, Any]]) -> None:
    for kind, values in columns.items():
        row = await f.db.get(*f.rows[kind])
        assert _plain({name: getattr(row, name) for name in values}) == _plain(values), kind


async def test_the_same_login_goes_back_to_its_address(world) -> None:
    """E614: a full backup with the same passwords and other addresses was restored. The undo
    said that it kept every address, and nothing was undone."""
    f = world
    await _write(f, _columns(AFTER, "then"))

    said = await _undo(f, f.archive)

    await _are(f, _columns(BEFORE, "then"))
    assert said == []


async def test_a_changed_login_keeps_the_address_it_came_with(world) -> None:
    """E614: the password of the restored backup must not go to the address from before. The
    preview says so too."""
    f = world
    after = _columns(AFTER, "now")
    await _write(f, after)

    preview = await _undo(f, f.archive, dry_run=True)
    said = await _undo(f, f.archive)

    await _are(f, after)
    assert preview == said and len(said) == len(f.rows)
    for kind in f.rows:
        assert any(f"for {kind}, but not the password" in text for text in said), kind


async def test_what_the_snapshot_does_not_have_counts_too(world) -> None:
    """E614: a snapshot has no user name of a controller. The restore brought another one with
    the same password, so the undo would send that name to the address from before."""
    f = world
    after = _columns(AFTER, "then")
    after["controllers"]["config"]["token_id"] = "other@pam!t"
    await _write(f, {"controllers": after["controllers"]})

    [text] = await _undo(f, f.archive)

    await _are(f, {"controllers": after["controllers"]})
    assert f"address {BEFORE} for controllers" in text


async def test_another_address_in_the_file_gets_no_login(world) -> None:
    """E614: the hash is of the login and of its address, so it says nothing of another one."""
    f = world
    f.archive.contributors["core"]["controllers"][0]["host"] = "198.51.100.7"
    f.archive.contributors["cameras"]["cameras"][0]["ip_address"] = "198.51.100.7"

    said = await _undo(f, f.archive)

    await _are(f, _columns(BEFORE, "then"))
    assert len(said) == 2 and all("address 198.51.100.7" in text for text in said)


async def test_only_that_snapshot_knows_the_logins(world) -> None:
    """E614: an ordinary configuration backup says nothing of a password, not even a hash."""
    f = world
    _, raw = await trip._write(f, secrets=False)
    ordinary = trip._open(raw, secrets=False)

    assert "login_fingerprints" in f.archive.model_dump_json()
    assert "login_fingerprints" not in ordinary.model_dump_json()
    await _write(f, _columns(AFTER, "then"))
    said = await _undo(f, ordinary)
    # A saved login has no address, and its user name is the same.
    assert len(said) == len(f.rows) - 1
    await _are(f, _columns(AFTER, "then"))


async def test_the_snapshot_says_what_the_undo_leaves(world) -> None:
    """E614: the description is what an administrator reads before the undo."""
    assert "brought another password" in world.slot.description
    assert "keeps the address the restore gave it" in world.slot.description


@pytest.mark.parametrize("login", ["viewer:same", "viewer:other"])
async def test_a_login_typed_into_a_stream_address_goes_back_with_it(
    source, monkeypatch, login
) -> None:
    """E614: the hash of such a login had its address in it, so the undo never knew it again
    and kept every address of the camera."""
    f = source

    def columns(host: str, typed: str) -> dict[str, Any]:
        stream = f"rtsp://{typed}@{host}:554/Streaming/Channels"
        streams = {"rtsp_main_stream": f"{stream}/101", "rtsp_sub_stream": f"{stream}/102"}
        return {"ip_address": host, **streams, "snapshot_url": f"http://{host}/picture"}

    before, after = columns(BEFORE, "viewer:same"), columns(AFTER, login)
    camera = Camera(
        organization_id=f.org_id, site_id=f.sites["main"].id, name="Door", port=554, **before
    )
    f.db.add(camera)
    await f.db.commit()
    f.rows = {"cameras": (Camera, camera.id)}
    _, archive = await snapshot_before_a_restore(f, monkeypatch)
    await _write(f, {"cameras": after})

    preview = await _undo(f, archive, dry_run=True)
    said = await _undo(f, archive)

    same = login == "viewer:same"
    await _are(f, {"cameras": before if same else after})
    assert "viewer:" not in archive.model_dump_json()
    assert preview == said and len(said) == int(not same)
    assert same or f"address {BEFORE}" in said[0]
