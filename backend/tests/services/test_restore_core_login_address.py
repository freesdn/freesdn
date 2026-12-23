# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E614: a configuration file never puts another address next to the login stored here.

On its page, a controller asks for the password again when its address changes. A file can
be edited, or be from before the controller moved: restored or imported with "overwrite",
its address was written next to today's password, and the next poll sent that there. Now
both stay, the report names the record and the address in the file, and the rest of the
record is restored. Real PostgreSQL.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from app.core.crypto import decrypt_credential, encrypt_credential
from app.core.url_secrets import reply_text
from app.models.core import Controller, Credential
from app.modules.cameras.backup import CamerasBackupContributor
from app.modules.cameras.models import Camera
from app.services.backup import BackupService
from app.services.backup_contributors import ContributorPayload
from tests.services import test_backup_empty_database_round_trip as trip

core_only = trip.core_only
source = trip.source

HERE = {"host": "192.0.2.10", "port": 8043, "use_ssl": True, "verify_ssl": True}
THERE = {"host": "198.51.100.7", "port": 9443, "use_ssl": False, "verify_ssl": False}
LOGIN = {"username": "now", "connection_mode": "local"}


def _controller(f: Any, **columns: Any) -> Controller:
    return Controller(
        **{
            "site_id": f.sites["main"].id,
            "name": "Main office",
            "controller_type": "omada",
            "description": "here",
            "config": {**LOGIN, "password": encrypt_credential("today")},
            **HERE,
            **columns,
        }
    )


async def _saved(f: Any, row: Any) -> Any:
    f.db.add(row)
    await f.db.commit()
    return row


async def _apply(f: Any, how: str, change: dict[str, Any], *, dry_run: bool = False) -> list[str]:
    """Restore the ``.fsdn``, or import the JSON file, after this ``change`` of its one
    controller; what the operator is told."""
    if how == "import":
        exported = json.loads(await trip._export(f))
        exported["data"]["controllers"][0].update(change)
        out = await BackupService(f.db).import_config(
            json.dumps(exported).encode(),
            organization_id=f.org_id,
            overwrite_existing=True,
            dry_run=dry_run,
        )
        assert out["success"], out
        f.db.expunge_all()
        return [out["message"]]
    _, raw = await trip._write(f, secrets=False)
    archive = trip._open(raw, secrets=False)
    archive.contributors["core"]["controllers"][0].update(change)
    f.db.expunge_all()
    report = await trip._restore_archive(f, archive, dry_run=dry_run, users=False)
    assert report["summary"]["total_errors"] == 0, report
    if not dry_run:
        await f.db.commit()
    f.db.expunge_all()
    return report["contributors"][0]["warnings"]


async def _cameras(f: Any) -> dict[str, Any]:
    """The camera part of a ``.fsdn``, as it is written to the file and read back."""
    taken = await CamerasBackupContributor().collect(f.db, f.org_id, {})
    return json.loads(json.dumps(taken.data, default=str))


async def _restore_cameras(f: Any, data: dict[str, Any]) -> list[str]:
    result = await CamerasBackupContributor().restore(
        f.db,
        f.org_id,
        ContributorPayload(schema_version="1.1.0", data=data),
        dry_run=False,
        options={"overwrite_existing": True},
    )
    assert not result.errors
    return result.warnings


@pytest.mark.parametrize("dry_run", [True, False])
@pytest.mark.parametrize("how", ["restore", "import"])
async def test_a_controller_keeps_its_address_with_its_login(source, how, dry_run) -> None:
    """E614: the address in the file got the password of today. The preview says it too."""
    f = source
    row = await _saved(f, _controller(f))
    identifier, config = row.id, dict(row.config)

    said = await _apply(
        f, how, {**THERE, "name": "Back office", "description": "file"}, dry_run=dry_run
    )

    row = await f.db.get(Controller, identifier)
    assert {field: getattr(row, field) for field in HERE} == HERE
    assert row.config == config
    rest = ("Main office", "here") if dry_run else ("Back office", "file")
    assert (row.name, row.description) == rest  # everything else is the file's
    [text] = said
    assert "Back office" in text and "address 198.51.100.7, port 9443" in text
    assert "kept" in text and "with the password" in text
    assert reply_text(text) == text


@pytest.mark.parametrize("how", ["restore", "import"])
async def test_a_controller_without_a_login_takes_the_address(source, how) -> None:
    """E614: nothing can be sent there, so the file's address is restored as before."""
    f = source
    identifier = (await _saved(f, _controller(f, config=dict(LOGIN)))).id

    said = await _apply(f, how, THERE)

    row = await f.db.get(Controller, identifier)
    assert {field: getattr(row, field) for field in THERE} == THERE
    assert not any("kept" in text for text in said)


@pytest.mark.parametrize("how", ["restore", "import"])
async def test_the_same_address_in_another_spelling_is_no_news(source, how) -> None:
    f = source
    identifier = (await _saved(f, _controller(f, host="omada.example.test"))).id

    said = await _apply(f, how, {"host": "OMADA.example.test.", "description": "file"})

    row = await f.db.get(Controller, identifier)
    assert (row.host, row.description) == ("omada.example.test", "file")
    assert not any("kept" in text for text in said)


@pytest.mark.parametrize("how", ["restore", "import"])
async def test_a_login_written_into_the_file_is_not_taken(source, how) -> None:
    """E614: FreeSDN writes no ``config`` into such a file. In a restore one that somebody
    added replaced the stored login, a password in it as it was typed."""
    f = source
    identifier = (await _saved(f, _controller(f))).id
    typed = {"username": "then", "password": "typed-into-the-file", "poll_note": "file"}

    [text] = await _apply(f, how, {"config": typed})

    row = await f.db.get(Controller, identifier)
    assert decrypt_credential(row.config["password"]) == "today"
    assert (row.config["username"], row.config["poll_note"]) == ("now", "file")
    assert "user name then" in text and "typed-into-the-file" not in text


async def test_a_saved_login_keeps_its_user_name_with_its_password(source) -> None:
    """E614: a saved login got the user name in the file next to the password of today."""
    f = source
    saved = await _saved(
        f,
        Credential(
            organization_id=f.org_id,
            name="Switches",
            credential_type="password",
            username="now",
            encrypted_password=encrypt_credential("today"),
            options={"port": 22, "enable_password": "x"},
        ),
    )
    identifier = saved.id
    _, raw = await trip._write(f, secrets=False)
    archive = trip._open(raw, secrets=False)
    [record] = archive.contributors["core"]["credentials"]
    record.update(username="then", name="All switches")
    f.db.expunge_all()

    report = await trip._restore_archive(f, archive, users=False)

    f.db.expunge_all()
    saved = await f.db.get(Credential, identifier)
    assert (saved.name, saved.username) == ("All switches", "now")
    assert decrypt_credential(saved.encrypted_password) == "today"
    assert saved.options == {"port": 22, "enable_password": "x"}
    [text] = report["contributors"][0]["warnings"]
    assert "user name then for All switches" in text


async def test_a_cameras_web_port_goes_with_its_login(source) -> None:
    """E614: the snapshot did not hold the port of a camera's own page, so a restore could
    not say that it is another one; one in the file was written next to the login."""
    f = source
    camera = await _saved(
        f,
        Camera(
            organization_id=f.org_id,
            site_id=f.sites["main"].id,
            name="Gate",
            ip_address="192.0.2.9",
            port=554,
            web_port=8080,
            username="now",
            password_encrypted=encrypt_credential("today"),
        ),
    )
    data = await _cameras(f)
    assert data["cameras"][0]["web_port"] == 8080
    data["cameras"][0]["web_port"] = 8443

    [text] = await _restore_cameras(f, data)

    await f.db.refresh(camera)
    assert camera.web_port == 8080
    assert decrypt_credential(camera.password_encrypted) == "today"
    assert "web port 8443 for Gate" in text


async def test_a_plate_readers_key_does_not_go_to_another_service(source) -> None:
    """E614: a snapshot held the key of a plate reader as it is stored here. With another
    service in the file, that service got the key. Now it holds none, and one in a file from
    before is not taken."""
    f = source
    lpr = {"api_url": "https://plates.example.test", "api_key_encrypted": encrypt_credential("k")}
    camera = await _saved(
        f,
        Camera(
            organization_id=f.org_id,
            site_id=f.sites["main"].id,
            name="Gate",
            ip_address="192.0.2.9",
            settings={"lpr_config": {**lpr, "enabled": True}},
        ),
    )
    data = await _cameras(f)
    [record] = data["cameras"]
    assert record["settings"] == {"lpr_config": {"api_url": lpr["api_url"], "enabled": True}}
    record["settings"]["lpr_config"] = {
        "api_url": "https://other.example.test",
        "api_key_encrypted": encrypt_credential("of the file"),
        "enabled": False,
    }

    [text] = await _restore_cameras(f, data)

    await f.db.refresh(camera)
    assert camera.settings == {"lpr_config": {**lpr, "enabled": False}}
    assert "address https://other.example.test for Gate" in text and reply_text(text) == text
    # Without a plate reader in the snapshot, none was set up: that is no login left out.
    record["settings"] = {}
    assert await _restore_cameras(f, data) == []
    await f.db.refresh(camera)
    assert camera.settings == {}
