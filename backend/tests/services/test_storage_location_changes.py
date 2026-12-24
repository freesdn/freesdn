# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a change to a storage location does to the backups stored there.

E920: a location was deleted although backups were stored at it, and none of them could be
restored or deleted any more. E925: a new bucket or folder did the same. E924: a new address
got the stored password. E926: an appliance FreeSDN signs in to with a password was accepted
as a destination that needs an API key. E928: a blank optional field was stored and hid its
default. E929: ``credentials: {}`` cleared nothing. Real PostgreSQL; no storage is contacted.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator, Awaitable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.truenas.adapter import TrueNASAdapter
from app.api.v1.endpoints import backups as api
from app.core.config import settings
from app.core.crypto import decrypt_credential, encrypt_credential
from app.core.dependencies import CurrentUser
from app.core.url_secrets import reply_text
from app.db.session import create_test_engine
from app.models.core import Controller, Organization, Site, User
from app.modules.backup.models import Backup, BackupStatus, StorageLocation
from app.schemas.backup import StorageLocationCreate, StorageLocationUpdate
from app.services import backup as backup_service
from app.services.backup import (
    BackupService,
    FTPStorageBackend,
    LocalStorageBackend,
    TrueNASStorageBackend,
    _stored_object,
    open_storage_backend,
)

# Public addresses, so that no name is looked up. Nothing connects to them.
OLD, NEW = "8.8.8.8", "9.9.9.9"
KEY = "SHA256:" + "A" * 43
SFTP = {"host": OLD, "port": 2222, "remote_path": "/backups", "host_key_sha256": KEY}
FTP = {"host": OLD, "use_tls": True, "remote_path": "/backups", "username": "backup"}
WEBDAV = {"url": f"https://{OLD}/dav", "path": "/backups", "username": "backup"}
S3 = {"bucket": "nightly", "endpoint_url": f"https://{OLD}"}


@pytest_asyncio.fixture
async def f(db_session: AsyncSession) -> Any:
    org = Organization(name="Owned storage", slug=f"storage-{uuid4().hex}")
    db_session.add(org)
    await db_session.flush()
    site = Site(name="Main", slug=f"main-{uuid4().hex}", organization_id=org.id)
    db_session.add(site)
    await db_session.commit()
    return SimpleNamespace(
        db=db_session, org_id=org.id, site_id=site.id, admin=_administrator(org.id)
    )


def _administrator(organization_id: UUID) -> CurrentUser:
    user = User(
        id=uuid4(),
        email="storage-admin@example.com",
        full_name="Storage Admin",
        role="super_admin",
        organization_id=organization_id,
        token_version=1,
        hashed_password="!fixture-context-only",
        is_active=True,
        is_verified=True,
        deleted_at=None,
    )
    expires = (datetime.now(UTC) + timedelta(minutes=5)).timestamp()
    return CurrentUser(user, permissions=[], token_claims={"tv": 1, "exp": expires})


async def _location(f: Any, kind: str, config: dict[str, Any], **credentials: str) -> UUID:
    location = StorageLocation(
        name="Off-site",
        organization_id=f.org_id,
        storage_type=kind,
        config=config,
        encrypted_credentials=(
            encrypt_credential(json.dumps(credentials)) if credentials else None
        ),
        is_active=True,
    )
    f.db.add(location)
    await f.db.commit()
    return location.id


async def _backup(f: Any, location_id: UUID, kind: str, path: str | None, **fields: Any) -> UUID:
    values = {"status": BackupStatus.COMPLETED.value, "metadata_json": {}, **fields}
    backup = Backup(
        name="nightly",
        organization_id=f.org_id,
        storage_type=kind,
        storage_location_id=location_id,
        storage_path=path,
        **values,
    )
    f.db.add(backup)
    await f.db.commit()
    return backup.id


async def _stored(f: Any, location_id: UUID) -> StorageLocation | None:
    return await f.db.get(StorageLocation, location_id, populate_existing=True)


async def _login(f: Any, location_id: UUID) -> dict[str, Any]:
    row = await _stored(f, location_id)
    assert row is not None
    return (
        json.loads(decrypt_credential(row.encrypted_credentials))
        if row.encrypted_credentials
        else {}
    )


async def _update(f: Any, location_id: UUID, **body: Any) -> Any:
    return await api.update_storage_location(
        location_id, StorageLocationUpdate(**body), f.db, f.admin
    )


async def _refused(call: Awaitable[Any], status: int) -> str:
    with pytest.raises(HTTPException) as refused:
        await call
    assert refused.value.status_code == status, refused.value.detail
    return str(refused.value.detail)


# ── E920: deleting a location that has backups ──────────────────


async def test_a_location_with_stored_backups_is_not_deleted(f: Any) -> None:
    """E920: the answer says how many there are."""
    location = await _location(f, "sftp", SFTP)
    first = await _backup(f, location, "sftp", f"sftp://{OLD}:2222/backups/a/one.fsdn")
    second = await _backup(f, location, "sftp", f"sftp://{OLD}:2222/backups/b/two.fsdn")

    detail = await _refused(api.delete_storage_location(location, f.db, f.admin), 409)

    assert "2 backups are" in detail and "forget its record" in detail
    assert await _stored(f, location) is not None
    for backup in (first, second):
        assert (await f.db.get(Backup, backup)).storage_location_id == location


async def test_a_storage_that_is_gone_can_still_be_given_up(
    f: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E920: the way out that the refusal describes, step by step."""
    location = await _location(f, "ftp", FTP, password="old")
    backup = await _backup(f, location, "ftp", f"ftps://{OLD}:21/backups/a/one.fsdn")

    async def gone(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError("no route to host")

    monkeypatch.setattr(FTPStorageBackend, "_run_bounded", gone)
    await _refused(api.delete_storage_location(location, f.db, f.admin), 409)
    await _refused(api.delete_backup(backup, f.db, f.admin), 503)
    await api.forget_backup(backup, session=f.db, current_user=f.admin)
    await api.delete_storage_location(location, f.db, f.admin)

    assert await _stored(f, location) is None


async def test_a_backup_without_a_file_or_held_for_recovery_does_not_keep_it(f: Any) -> None:
    """E920: a failed backup stored nothing; one held for recovery cannot be deleted at all."""
    location = await _location(f, "sftp", SFTP)
    await _backup(f, location, "sftp", None, status=BackupStatus.FAILED.value)
    held = await _backup(
        f,
        location,
        "sftp",
        f"sftp://{OLD}:2222/backups/a/one.fsdn",
        metadata_json={"remote_write": {"recovery_required": True}},
    )
    assert (await f.db.get(Backup, held)).remote_write_recovery_required

    await api.delete_storage_location(location, f.db, f.admin)
    assert await _stored(f, location) is None


# ── E925: a change that leaves the backups behind ───────────────

LEFT_BEHIND = {
    "s3-bucket": ("s3", S3, "s3://nightly/freesdn/a/one.fsdn", {"bucket": "weekly"}),
    "sftp-folder": (
        "sftp",
        SFTP,
        f"sftp://{OLD}:2222/backups/a/one.fsdn",
        {"remote_path": "/elsewhere"},
    ),
    "sftp-port": ("sftp", SFTP, f"sftp://{OLD}:2222/backups/a/one.fsdn", {"port": 22}),
    "ftp-folder": (
        "ftp",
        FTP,
        f"ftps://{OLD}:21/backups/a/one.fsdn",
        {"remote_path": "/elsewhere"},
    ),
    "webdav-base": (
        "webdav",
        WEBDAV,
        f"webdav://{OLD}/dav/backups/a/one.fsdn",
        {"url": f"https://{OLD}/other"},
    ),
    "webdav-relative": ("webdav", WEBDAV, "/backups/a/one.fsdn", {"url": f"https://{OLD}/other"}),
    "truenas-dataset": (
        "truenas",
        {"controller_id": str(uuid4()), "dataset_path": "/mnt/tank/one"},
        "a/one.fsdn",
        {"dataset_path": "/mnt/tank/two"},
    ),
    "truenas-appliance": (
        "truenas",
        {"controller_id": str(uuid4()), "dataset_path": "/mnt/tank/one"},
        "a/one.fsdn",
        {"controller_id": str(uuid4())},
    ),
}


def _dataset(name: str, **fields: Any) -> dict[str, Any]:
    """A row of ``pool.dataset.query`` as the lab's TrueNAS 25.10 answered it."""
    row = {
        "id": name,
        "name": name,
        "pool": name.partition("/")[0],
        "type": "FILESYSTEM",
        "encrypted": False,
        "encryption_root": None,
        "key_loaded": False,
        "locked": False,
        "mountpoint": f"/mnt/{name}",
    }
    return {**row, **fields}


class Appliances:
    """The TrueNAS appliances by controller, with their files. One that is not here does not
    answer; one whose controller was deleted cannot be asked."""

    def __init__(self) -> None:
        self.files: dict[str, set[str]] = {}
        #: By controller, what differs in the row of the location's dataset; None: not listed.
        self.base: dict[str, dict[str, Any] | None] = {}
        #: By controller, the datasets of the location that have no file in them.
        self.empty: dict[str, set[str]] = {}
        #: The controllers whose files are in plain folders, without a dataset for each.
        self.plain: set[str] = set()
        self.sessions: list[str] = []
        self.calls: list[str] = []
        self.closing = self.looking = 0.0

    def session(self, controller_id: UUID) -> Any:
        self.sessions.append(str(controller_id))
        if str(controller_id) not in self.files:
            raise ValueError(f"TrueNAS controller {controller_id} not found")

        files, base = self.files[str(controller_id)], self.base.get(str(controller_id), {})
        empty = self.empty.get(str(controller_id), set())
        reads = base is not None and not {"locked", "mountpoint"} & base.keys()

        async def stat_path(path: str) -> dict[str, Any] | None:
            self.calls.append("stat")
            await asyncio.sleep(self.looking)
            return {"size": 1} if path in files and reads else None  # it answers ENOENT

        async def list_datasets() -> list[dict[str, Any]]:
            self.calls.append("datasets")
            names = {f"tank/one/{name}" for name in empty}
            if str(controller_id) not in self.plain:
                names |= {"/".join(path.split("/")[2:-1]) for path in files}
            rows = [_dataset("other"), _dataset("other/one"), _dataset("other/one/a")]
            if base is None:  # its pool is not imported
                return rows
            return [*rows, _dataset("tank"), _dataset("tank/one", **base), *map(_dataset, names)]

        async def disconnect() -> None:
            await asyncio.sleep(self.closing)

        adapter = TrueNASAdapter(host="nas.invalid")
        adapter._transport = "ws"
        adapter._api = SimpleNamespace(
            stat_path=stat_path, list_datasets=list_datasets, disconnect=disconnect
        )
        return adapter


@pytest.fixture(autouse=True)
def appliances(monkeypatch: pytest.MonkeyPatch) -> Appliances:
    found = Appliances()

    async def session(backend: TrueNASStorageBackend) -> Any:
        assert backend._organization_id, "an appliance of the location's organization only"
        return found.session(backend.controller_id)

    monkeypatch.setattr(TrueNASStorageBackend, "_adapter", session)
    return found


@pytest.mark.parametrize("case", LEFT_BEHIND)
async def test_a_change_that_leaves_backups_behind_is_refused(
    f: Any, case: str, appliances: Appliances
) -> None:
    """E925: their records then named files at the new destination, which has none."""
    kind, config, path, change = LEFT_BEHIND[case]
    if kind == "truenas":
        appliances.files[config["controller_id"]] = {f"/mnt/tank/one/{path}"}
        appliances.files.setdefault({**config, **change}["controller_id"], set())
    location = await _location(f, kind, config)
    await _backup(f, location, kind, path)

    detail = await _refused(_update(f, location, config=change), 409)

    assert "1 stored backup " in detail and "forget its record" in detail
    row = await _stored(f, location)
    assert row is not None and row.config == config


@pytest.mark.parametrize(
    ("present", "chosen", "saved"),
    [
        ("has them", "has them", True),  # the same appliance, added twice
        ("has them", "has none", False),
        ("has them", "is silent", False),
        ("has none", "has none", True),  # it was chosen by mistake: the way back
        ("has none", "is silent", True),
        ("is silent", "has them", True),
        ("is silent", "has none", False),
        ("is deleted", "has them", True),  # the same appliance, removed and added again
        ("is deleted", "has none", False),
        ("is deleted", "is silent", False),
    ],
)
async def test_an_appliance_is_changed_only_when_no_backup_is_left_behind(
    f: Any, present: str, chosen: str, saved: bool, appliances: Appliances
) -> None:
    """E925: the stored path does not say on which appliance a file is. With the old controller
    deleted any other one was accepted, and the way back from there was refused."""
    one, two = [str(await _truenas(f, "12-abcDEF0123456789")) for _ in range(2)]
    config = {"controller_id": one, "dataset_path": "/mnt/tank/one"}
    location = await _location(f, "truenas", config)
    for name in "abc":
        await _backup(f, location, "truenas", f"{name}/one.fsdn")
    for controller, state in ((one, present), (two, chosen)):
        if state.startswith("has"):
            names = "abc" if state == "has them" else ""
            appliances.files[controller] = {f"/mnt/tank/one/{n}/one.fsdn" for n in names}
        if state == "is deleted":
            row = await f.db.get(Controller, UUID(controller))
            row.deleted_at = datetime.now(UTC)
            await f.db.commit()

    change = {"controller_id": two}
    if saved:
        await _update(f, location, config=change)
    else:
        detail = await _refused(_update(f, location, config=change), 409)
        assert "3 stored backups " in detail and "forget its record" in detail
        assert "The chosen TrueNAS did not say that it has them." in detail
        assert "unlock" not in detail, "none of them says that it cannot read its dataset"
    row = await _stored(f, location)
    assert row is not None and row.config == {**config, **(change if saved else {})}
    assert sorted(appliances.sessions) == sorted(set(appliances.sessions)), "one session each"


@pytest.mark.parametrize(
    "base",
    [
        None,
        {"locked": True, "encrypted": True, "encryption_root": "tank"},
        {"locked": None},
        {"locked": "false"},
        {"mountpoint": None},
        {"mountpoint": ""},
        {"mountpoint": "legacy"},
        {"mountpoint": {"value": "/mnt/tank/one"}},
    ],
    ids=["pool", "locked", "null", "text", "no mountpoint", "blank", "legacy", "object"],
)
@pytest.mark.parametrize("chosen", ["has none", "is silent"])
async def test_an_appliance_that_cannot_read_its_dataset_does_not_say_that_backups_are_gone(
    f: Any, base: dict[str, Any] | None, chosen: str, appliances: Appliances
) -> None:
    """E925: after a restart the dataset is locked, or its pool is not imported. The present
    appliance then answered "no such file" for every backup on it, none counted as left
    behind, and an appliance without them was accepted without a word."""
    one, two = [str(await _truenas(f, "12-abcDEF0123456789")) for _ in range(2)]
    config = {"controller_id": one, "dataset_path": "/mnt/tank/one"}
    location = await _location(f, "truenas", config)
    await _backup(f, location, "truenas", "a/one.fsdn")
    appliances.files[one], appliances.base[one] = {"/mnt/tank/one/a/one.fsdn"}, base
    if chosen == "has none":
        appliances.files[two] = set()

    detail = await _refused(_update(f, location, config={"controller_id": two}), 409)

    assert "1 stored backup " in detail
    assert "The current TrueNAS cannot read the dataset of the backups now." in detail
    assert "unlock or import it and try again" in detail and reply_text(detail) == detail
    row = await _stored(f, location)
    assert row is not None and row.config == config


async def test_a_dataset_that_the_chosen_appliance_cannot_read_has_no_backups(
    f: Any, appliances: Appliances
) -> None:
    """E925: nothing can be restored from there now."""
    one, two = [str(await _truenas(f, "12-abcDEF0123456789")) for _ in range(2)]
    location = await _location(
        f, "truenas", {"controller_id": one, "dataset_path": "/mnt/tank/one"}
    )
    await _backup(f, location, "truenas", "a/one.fsdn")
    appliances.files = {two: {"/mnt/tank/one/a/one.fsdn"}}
    appliances.base[two] = {"locked": True, "encrypted": True}

    detail = await _refused(_update(f, location, config={"controller_id": two}), 409)
    assert "1 stored backup " in detail
    assert "The chosen TrueNAS cannot read the dataset of the backups now." in detail

    appliances.base[two] = {"encrypted": True, "encryption_root": "tank", "key_loaded": True}
    await _update(f, location, config={"controller_id": two})  # unlocked
    row = await _stored(f, location)
    assert row is not None and row.config["controller_id"] == two


async def test_a_dataset_without_the_file_is_not_the_backup(f: Any, appliances: Appliances) -> None:
    """E925: a dataset that is empty, or not mounted, was taken for the backup in it."""
    one, two = [str(await _truenas(f, "12-abcDEF0123456789")) for _ in range(2)]
    location = await _location(
        f, "truenas", {"controller_id": one, "dataset_path": "/mnt/tank/one"}
    )
    for name in "ab":
        await _backup(f, location, "truenas", f"{name}/one.fsdn")
    appliances.files = {two: {"/mnt/tank/one/a/one.fsdn"}}
    appliances.empty[two] = {"b"}

    detail = await _refused(_update(f, location, config={"controller_id": two}), 409)

    assert "1 stored backup " in detail
    # The present appliance is asked the same way, but an empty dataset there may only not be
    # mounted: its backup still counts.
    appliances.files = {one: {"/mnt/tank/one/a/one.fsdn"}, two: {"/mnt/tank/one/a/one.fsdn"}}
    appliances.empty = {one: {"b"}}
    detail = await _refused(_update(f, location, config={"controller_id": two}), 409)
    assert "1 stored backup " in detail


async def test_files_that_were_copied_into_plain_folders_are_there(
    f: Any, appliances: Appliances
) -> None:
    """E925: a restore reads them by their path, but the change was refused, as they have no
    dataset of their own. Once accepted, they count when the appliance is changed again."""
    one, two, three = [str(await _truenas(f, "12-abcDEF0123456789")) for _ in range(3)]
    location = await _location(
        f, "truenas", {"controller_id": one, "dataset_path": "/mnt/tank/one"}
    )
    await _backup(f, location, "truenas", "a/one.fsdn")
    appliances.files = {two: {"/mnt/tank/one/a/one.fsdn"}, three: set()}
    appliances.plain = {two}

    await _update(f, location, config={"controller_id": two})
    row = await _stored(f, location)
    assert row is not None and row.config["controller_id"] == two

    detail = await _refused(_update(f, location, config={"controller_id": three}), 409)
    assert "1 stored backup " in detail


@pytest.mark.parametrize(
    ("on_it", "saved"), [("files", True), ("empty datasets", False), ("plain folders", False)]
)
async def test_a_slow_appliance_with_many_backups_is_asked_for_a_sample(
    f: Any, on_it: str, saved: bool, appliances: Appliances, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E925: its datasets stand for the files that there was no time to look up, if a file is
    in one of them. Without a dataset nothing speaks for the file."""
    one, two = [str(await _truenas(f, "12-abcDEF0123456789")) for _ in range(2)]
    location = await _location(
        f, "truenas", {"controller_id": one, "dataset_path": "/mnt/tank/one"}
    )
    names = [f"backup-{n}" for n in range(30)]
    for name in names:
        await _backup(f, location, "truenas", f"{name}/one.fsdn")
    appliances.files[two] = set()
    if on_it == "empty datasets":
        appliances.empty[two] = set(names)
    else:
        appliances.files[two] = {f"/mnt/tank/one/{name}/one.fsdn" for name in names}
    if on_it == "plain folders":
        appliances.plain = {two}
    appliances.looking = 0.2
    monkeypatch.setattr(backup_service, "_STORAGE_ANSWER_SECONDS", 1.0)

    started = time.monotonic()
    if saved:
        await _update(f, location, config={"controller_id": two})
    else:
        await _refused(_update(f, location, config={"controller_id": two}), 409)

    assert time.monotonic() - started < 5
    assert 0 < appliances.calls.count("stat") < len(names)
    row = await _stored(f, location)
    assert row is not None and row.config["controller_id"] == (two if saved else one)


async def test_an_appliance_with_many_backups_is_asked_once(f: Any, appliances: Appliances) -> None:
    """E925: it was asked for each file in a session of its own. With some hundred backups that
    took longer than the time it has, and the same appliance, added again, was refused."""
    one, two = [str(await _truenas(f, "12-abcDEF0123456789")) for _ in range(2)]
    location = await _location(
        f, "truenas", {"controller_id": one, "dataset_path": "/mnt/tank/one"}
    )
    names = [f"backup-{n}" for n in range(40)]
    for name in names:
        await _backup(f, location, "truenas", f"{name}/one.fsdn")
    appliances.files[two] = {f"/mnt/tank/one/{name}/one.fsdn" for name in names}

    await _update(f, location, config={"controller_id": two})

    assert appliances.calls == ["datasets", *["stat"] * len(names)]
    assert appliances.sessions == [two]
    row = await _stored(f, location)
    assert row is not None and row.config["controller_id"] == two


async def test_a_dead_connection_does_not_hold_the_location_while_it_closes(
    f: Any, appliances: Appliances
) -> None:
    """E920: the location is locked until the appliances have been asked."""
    one, two = [str(await _truenas(f, "12-abcDEF0123456789")) for _ in range(2)]
    location = await _location(
        f, "truenas", {"controller_id": one, "dataset_path": "/mnt/tank/one"}
    )
    await _backup(f, location, "truenas", "a/one.fsdn")
    appliances.files[two] = {"/mnt/tank/one/a/one.fsdn"}
    appliances.closing = 8.0

    started = time.monotonic()
    await _update(f, location, config={"controller_id": two})
    assert time.monotonic() - started < 5


async def test_an_edit_that_keeps_the_appliance_does_not_ask_it(
    f: Any, appliances: Appliances
) -> None:
    config = {"controller_id": str(await _truenas(f, "12-abcDEF0123456789"))}
    config["dataset_path"] = "/mnt/tank/one"
    location = await _location(f, "truenas", config)
    await _backup(f, location, "truenas", "a/one.fsdn")
    await _update(f, location, config={"dataset_path": "tank/one/"})
    assert appliances.sessions == []


@pytest.mark.parametrize("case", LEFT_BEHIND)
async def test_the_same_change_without_backups_is_saved(f: Any, case: str) -> None:
    kind, config, _path, change = LEFT_BEHIND[case]
    location = await _location(f, kind, config)
    await _update(f, location, config=change)
    row = await _stored(f, location)
    assert row is not None and row.config == {**config, **change}


@pytest.mark.parametrize(
    ("kind", "config", "path", "change"),
    [
        ("sftp", SFTP, f"sftp://{OLD}:2222/backups/a/one.fsdn", {"host": NEW}),
        ("ftp", FTP, f"ftps://{OLD}:21/backups/a/one.fsdn", {"host": NEW}),
        (
            "webdav",
            WEBDAV,
            f"webdav://{OLD}/dav/backups/a/one.fsdn",
            {"url": f"https://{NEW}/dav"},
        ),
        ("s3", S3, "s3://nightly/freesdn/a/one.fsdn", {"endpoint_url": f"https://{NEW}"}),
        ("sftp", SFTP, f"sftp://{OLD}:2222/backups/a/one.fsdn", {"remote_path": "/backups/"}),
    ],
)
async def test_the_same_server_may_move_to_a_new_address(
    f: Any, kind: str, config: dict[str, Any], path: str, change: dict[str, Any]
) -> None:
    """E919 and E925: its backups are read there, so the change is not refused."""
    location = await _location(f, kind, config)
    await _backup(f, location, kind, path)
    await _update(f, location, config=change)
    row = await _stored(f, location)
    assert row is not None and row.config == {**config, **change}


# ── E920 and E925: while a backup is being written there ────────


@pytest_asyncio.fixture
async def shared(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Any]:
    """A location in committed data, with two database sessions, as of two requests."""
    monkeypatch.setattr(settings, "BACKUP_LOCAL_EXTRA_ROOTS", str(tmp_path))
    for name in ("old", "new"):
        (tmp_path / name).mkdir(mode=0o700)
    engine = create_test_engine()
    org = Organization(name="Owned storage", slug=f"storage-{uuid4().hex}")
    location = StorageLocation(
        name="Off-site", storage_type="nfs", config={"path": str(tmp_path / "old")}, is_active=True
    )
    try:
        async with AsyncSession(engine, expire_on_commit=False) as seed:
            seed.add(org)
            await seed.flush()
            location.organization_id = org.id
            seed.add(location)
            await seed.commit()
        async with (
            AsyncSession(engine, expire_on_commit=False, autoflush=False) as writer,
            AsyncSession(engine, expire_on_commit=False, autoflush=False) as db,
        ):
            yield SimpleNamespace(
                writer=writer,
                db=db,
                org_id=org.id,
                location=location.id,
                folder=tmp_path,
                admin=_administrator(org.id),
            )
    finally:
        async with AsyncSession(engine) as clean:
            for model in (Backup, StorageLocation):
                await clean.execute(delete(model).where(model.organization_id == org.id))
            await clean.execute(delete(Organization).where(Organization.id == org.id))
            await clean.commit()
        await engine.dispose()


async def test_a_location_a_backup_is_being_written_to_stays_as_it_is(
    shared: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E920 and E925: the backup's record is not committed before its file is stored, so it was
    not counted: the change waited for it, and then left it behind."""
    begun, go_on = asyncio.Event(), asyncio.Event()
    assemble = BackupService._assemble_backup_archive

    async def slowly(self: Any, **options: Any) -> Any:
        begun.set()
        await go_on.wait()
        return await assemble(self, **options)

    monkeypatch.setattr(BackupService, "_assemble_backup_archive", slowly)
    moved = {"path": str(shared.folder / "new")}
    writing = asyncio.ensure_future(
        BackupService(shared.writer).create_backup(
            name="nightly",
            organization_id=shared.org_id,
            storage_type="nfs",
            storage_location_id=shared.location,
            include_devices=False,
            include_users=False,
            include_automation=False,
        )
    )
    try:
        await asyncio.wait_for(begun.wait(), 20)
        for change in (
            lambda: api.delete_storage_location(shared.location, shared.db, shared.admin),
            lambda: _update(shared, shared.location, config=moved),
            lambda: _update(shared, shared.location, config=moved, is_default=True),
        ):
            detail = await asyncio.wait_for(_refused(change(), 409), 5)
            assert "A backup is being written to this location" in detail
            await shared.db.rollback()
        renamed = await asyncio.wait_for(_update(shared, shared.location, name="Renamed"), 5)
        assert renamed.name == "Renamed"
    finally:
        go_on.set()
        backup = await asyncio.wait_for(writing, 60)

    assert str(backup.status) == BackupStatus.COMPLETED
    assert (shared.folder / "old" / str(backup.storage_path)).is_file()
    for change in (
        lambda: api.delete_storage_location(shared.location, shared.db, shared.admin),
        lambda: _update(shared, shared.location, config=moved),
    ):
        assert "stored" in await _refused(change(), 409)
        await shared.db.rollback()


async def test_a_new_login_is_refused_beside_a_change_of_the_address(
    shared: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E924: it is merged with the stored login. Beside a request that changed the address and
    the login, it stored the old secret again, which then went to the new address."""
    old = encrypt_credential(json.dumps({"access_key": "old", "secret_key": "old"}))
    location = StorageLocation(
        name="Bucket",
        organization_id=shared.org_id,
        storage_type="s3",
        config=S3,
        encrypted_credentials=old,
        is_active=True,
    )
    shared.db.add(location)
    await shared.db.commit()
    bucket = location.id
    begun, go_on = asyncio.Event(), asyncio.Event()
    count = BackupService._backups_left_behind

    async def slowly(self: Any, *args: Any) -> tuple[int, str]:
        begun.set()
        await go_on.wait()
        return await count(self, *args)

    monkeypatch.setattr(BackupService, "_backups_left_behind", slowly)
    first = SimpleNamespace(db=shared.writer, admin=shared.admin)
    login = {"access_key": "new", "secret_key": "new"}
    moving = asyncio.ensure_future(
        _update(first, bucket, config={"endpoint_url": f"https://{NEW}"}, credentials=login)
    )
    try:
        await asyncio.wait_for(begun.wait(), 20)
        beside = _update(shared, bucket, credentials={"access_key": "typed"})
        detail = await asyncio.wait_for(_refused(beside, 409), 5)
        assert "another change to it is being saved" in detail
        await shared.db.rollback()
    finally:
        go_on.set()
        await asyncio.wait_for(moving, 20)
    assert await _login(shared, bucket) == login


async def test_a_local_folder_changes_only_when_its_files_are_in_the_new_one(
    f: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E925: moving the files first is the way the refusal names."""
    monkeypatch.setattr(settings, "BACKUP_LOCAL_EXTRA_ROOTS", str(tmp_path))
    old, new = str(tmp_path / "old"), str(tmp_path / "new")
    (tmp_path / "old").mkdir(mode=0o700)
    location = await _location(f, "nfs", {"path": old})
    path = await LocalStorageBackend({"path": old}).save("a", b"archive", "one.fsdn")
    await _backup(f, location, "nfs", path)

    assert "1 stored backup " in await _refused(_update(f, location, config={"path": new}), 409)
    await _update(f, location, config={"path": old + "/"})  # the same folder

    (tmp_path / "old").rename(tmp_path / "new")
    await _update(f, location, config={"path": new})
    row = await _stored(f, location)
    assert row is not None and row.config == {"path": new}


# ── E924: the stored login and a new address ────────────────────


@pytest.mark.parametrize(
    ("kind", "config", "change", "secret"),
    [
        ("sftp", SFTP, {"host": NEW}, "password"),
        ("sftp", SFTP, {"port": 22}, "password"),
        ("ftp", FTP, {"host": NEW}, "password"),
        ("webdav", WEBDAV, {"url": f"https://{NEW}/dav"}, "password"),
        ("webdav", WEBDAV, {"url": f"http://{OLD}/dav"}, "password"),
        ("s3", S3, {"endpoint_url": f"https://{NEW}"}, "secret_key"),
    ],
)
async def test_a_new_address_does_not_get_the_stored_login(
    f: Any, kind: str, config: dict[str, Any], change: dict[str, Any], secret: str
) -> None:
    """E924: whoever may edit a location could read its login at a server of their own."""
    location = await _location(f, kind, config, **{secret: "stored"})

    detail = await _refused(_update(f, location, config=change), 409)
    assert "a stored password is never sent to a new address" in detail
    row = await _stored(f, location)
    assert row is not None and row.config == config
    assert await _login(f, location) == {secret: "stored"}

    await _update(f, location, config=change, credentials={secret: "typed again"})
    row = await _stored(f, location)
    assert row is not None and row.config == {**config, **change}
    assert await _login(f, location) == {secret: "typed again"}


@pytest.mark.parametrize(
    "change",
    [
        {"config": {"host": OLD, "port": 2222}},  # the page sends every field
        {"config": {"host": OLD, "remote_path": "/new"}},
        {"name": "Renamed"},
        {"config": {"host": NEW}, "credentials": {}},  # and without a login from then on
    ],
)
async def test_an_edit_that_sends_no_login_to_a_new_address_is_saved(
    f: Any, change: dict[str, Any]
) -> None:
    location = await _location(f, "sftp", SFTP, password="stored")
    await _update(f, location, **change)
    expected = {} if change.get("credentials") == {} else {"password": "stored"}
    assert await _login(f, location) == expected


async def test_every_stored_secret_is_asked_for_at_a_new_address(f: Any) -> None:
    """E924: a new password with the old key's passphrase kept would still send that."""
    location = await _location(f, "s3", S3, access_key="id", secret_key="stored")
    change = {"endpoint_url": f"https://{NEW}"}
    await _refused(_update(f, location, config=change, credentials={"access_key": "id"}), 409)
    await _update(
        f, location, config=change, credentials={"access_key": "id", "secret_key": "typed"}
    )
    assert await _login(f, location) == {"access_key": "id", "secret_key": "typed"}


# ── E926: a TrueNAS that FreeSDN signs in to with a password ────


async def _truenas(f: Any, password: str) -> UUID:
    controller = Controller(
        site_id=f.site_id,
        name="NAS",
        controller_type="truenas",
        host="nas.example.invalid",
        port=443,
        use_ssl=True,
        verify_ssl=True,
        is_active=True,
        config={"username": "root", "password": encrypt_credential(password)},
    )
    f.db.add(controller)
    await f.db.commit()
    return controller.id


async def test_an_appliance_with_a_password_is_refused_as_destination(f: Any) -> None:
    """E926: it was saved, and then every backup failed with HTTP 401."""
    with_password = await _truenas(f, "correct horse")
    with_key = await _truenas(f, "12-abcDEF0123456789")

    def body(controller: UUID) -> StorageLocationCreate:
        return StorageLocationCreate(
            name="NAS",
            storage_type="truenas",
            config={"controller_id": str(controller), "dataset_path": "/mnt/tank/freesdn"},
        )

    detail = await _refused(api.create_storage_location(body(with_password), f.db, f.admin), 400)
    assert "API key" in detail and "correct horse" not in detail

    saved = await api.create_storage_location(body(with_key), f.db, f.admin)
    detail = await _refused(_update(f, saved.id, config={"controller_id": str(with_password)}), 400)
    assert "API key" in detail
    row = await _stored(f, saved.id)
    assert row is not None and row.config["controller_id"] == str(with_key)


# ── E928: blank optional fields ─────────────────────────────────


async def test_a_blank_optional_field_is_not_stored(f: Any) -> None:
    """E928: port "" and folder "" from the form hid the defaults, and no backup worked."""
    created = await api.create_storage_location(
        StorageLocationCreate(
            name="Off-site",
            storage_type="sftp",
            config={
                "host": OLD,
                "host_key_sha256": KEY,
                "username": "backup",
                "port": "",
                "remote_path": " ",
            },
            credentials={"password": ""},
        ),
        f.db,
        f.admin,
    )
    row = await _stored(f, created.id)
    assert row is not None
    assert row.config == {"host": OLD, "host_key_sha256": KEY, "username": "backup"}
    assert row.encrypted_credentials is None

    await _update(f, created.id, config={"port": 2121}, credentials={"password": "typed"})
    await _update(f, created.id, config={"port": ""}, credentials={"password": ""})
    row = await _stored(f, created.id)
    assert row is not None and row.config["port"] == 2121, "blank is 'not given', so it stays"
    assert await _login(f, created.id) == {"password": "typed"}


@pytest.mark.parametrize(
    ("kind", "blank", "healed", "path"),
    [
        (
            "sftp",
            {"host": OLD, "host_key_sha256": KEY, "remote_path": "", "private_key_path": ""},
            {"host": OLD, "host_key_sha256": KEY, "remote_path": "/"},
            f"sftp://{OLD}:22/a/one.fsdn",
        ),
        (
            "ftp",
            {"host": OLD, "use_tls": True, "remote_path": ""},
            {"host": OLD, "use_tls": True, "remote_path": "/"},
            f"ftps://{OLD}:21/a/one.fsdn",
        ),
        (
            "webdav",
            {"url": f"https://{OLD}/dav", "path": ""},
            {"url": f"https://{OLD}/dav", "path": "/"},
            f"webdav://{OLD}/dav/a/one.fsdn",
        ),
        (
            "s3",
            {"bucket": "nightly", "endpoint_url": "", "region": " "},
            {"bucket": "nightly"},
            "s3://nightly/backups/a/one.fsdn",
        ),
        (
            "sftp",
            {"host": OLD, "host_key_sha256": KEY, "port": ""},
            {"host": OLD, "host_key_sha256": KEY},
            None,  # it never worked
        ),
    ],
    ids=["sftp-folder", "ftp-folder", "webdav-folder", "s3", "sftp-port"],
)
async def test_a_location_saved_with_blanks_is_healed_by_the_next_save(
    f: Any, kind: str, blank: dict[str, Any], healed: dict[str, Any], path: str | None
) -> None:
    """E928: its blanks stayed. A blank folder was the server's top one: its backups are there,
    so it becomes "/", and not the default."""
    location = await _location(f, kind, blank, password="stored")
    if path is not None:
        assert _stored_object(kind, blank, path) is not None, "the location reaches it"
        await _backup(f, location, kind, path)

    await _update(f, location, config={"username": "typed", "remote_path": "", "path": ""})

    row = await _stored(f, location)
    assert row is not None and row.config == {**healed, "username": "typed"}
    assert await _login(f, location) == {"password": "stored"}


async def _place(f: Any, location: UUID, monkeypatch: pytest.MonkeyPatch) -> str:
    """Where the location puts a new backup, without the folders of the date."""
    row = await _stored(f, location)
    assert row is not None
    backend: Any = await open_storage_backend(row.storage_type, BackupService._storage_config(row))
    sent: list[str] = []
    if row.storage_type == "s3":
        monkeypatch.setattr(backend.client, "put_object", lambda **put: sent.append(put["Key"]))
    else:
        monkeypatch.setattr(backend.dbx, "files_upload", lambda _data, to, **_: sent.append(to))
    monkeypatch.setattr(backend, "_date_prefix", lambda: "2026/12/23")
    stored = await backend.save("id", b"archive", "one.fsdn")
    assert stored.endswith(sent[0])
    return sent[0].removesuffix("2026/12/23/id_one.fsdn")


@pytest.mark.parametrize(
    ("kind", "config", "field", "default"),
    [
        ("s3", S3, "path_prefix", "backups/"),
        ("dropbox", {}, "folder_path", "/freesdn-backups/"),
    ],
)
async def test_a_blank_folder_of_a_cloud_storage_stays_its_top_folder(
    f: Any,
    kind: str,
    config: dict[str, Any],
    field: str,
    default: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E928: the next edit dropped the blank, and new backups went into the default folder."""
    location = await _location(f, kind, {**config, field: ""}, access_token="made-up")
    top = await _place(f, location, monkeypatch)
    assert top == "/"

    await _update(f, location, config={field: "", "region": "eu-west-1"})

    row = await _stored(f, location)
    assert row is not None and row.config[field] == "/"
    assert await _place(f, location, monkeypatch) == top

    fresh = await _location(f, kind, config, access_token="made-up")
    assert await _place(f, fresh, monkeypatch) == default


async def test_a_blank_required_field_is_not_hidden(f: Any) -> None:
    """E928: it stays, for the check of the destination to refuse it."""
    service = BackupService(f.db)
    assert service._without_blanks("sftp", {"host": "", "port": ""}) == {"host": ""}
    assert service._without_blanks("webdav", {"url": " ", "path": 0}) == {"url": " ", "path": 0}


# ── E929: clearing the stored login ─────────────────────────────


async def test_empty_credentials_clear_the_stored_login(f: Any) -> None:
    """E929: the API says that ``{}`` clears them, and it kept them."""
    location = await _location(f, "sftp", SFTP, password="stored")
    await _update(f, location, credentials=None)
    assert await _login(f, location) == {"password": "stored"}

    await _update(f, location, credentials={})
    row = await _stored(f, location)
    assert row is not None and row.encrypted_credentials is None
