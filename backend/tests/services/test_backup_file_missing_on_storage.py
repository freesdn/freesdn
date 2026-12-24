# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E919: a storage that does not have the file of a backup proves nothing about the file.

A server that was replaced, under the same name or behind a new address, has none of the
older backups. Its "not found" counted as deleted (S3 even answers the deletion of a missing
object with success), so the record went while the file stayed on the old server. A storage
that said so in an error of its own kept the record, but the cleanup asked it first again on
every run, before the backups that it can delete. Real PostgreSQL and the real backends;
their connections are stand-ins.
"""

from __future__ import annotations

import ftplib
import io
from collections.abc import Callable, Iterator
from contextlib import contextmanager, nullcontext
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import dropbox
import httplib2
import httpx
import pytest
import pytest_asyncio
from botocore.awsrequest import AWSResponse
from botocore.exceptions import ClientError, ReadTimeoutError
from fastapi import HTTPException
from googleapiclient.errors import HttpError
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.truenas.adapter import TrueNASAdapter
from app.adapters.truenas.client import TrueNASAPIError
from app.core.url_secrets import reply_text
from app.models.core import Organization
from app.modules.backup.models import Backup, BackupStatus, StorageLocation
from app.services import backup as backups
from app.services.backup import BackupService, StoredFileMissingError
from app.services.backup_retention import DELETE_UNANSWERED

HOST = "8.8.8.8"  # a public address, so that no name is looked up; nothing connects to it


class Server:
    """What the storage has, by path, and what it was asked to remove."""

    def __init__(self) -> None:
        self.files: set[str] = set()
        self.asked: list[str] = []
        #: It refuses the login its access, and so does not say what it has.
        self.refuses = False
        #: The login may write and delete, but not read (S3).
        self.write_only = False
        #: The key may read, but not list the bucket (S3).
        self.no_list = False
        #: The key may not write, or not delete (S3).
        self.no_write = False
        self.no_delete = False
        #: The look-up of these is refused, whatever the key may do else (S3).
        self.locked: set[str] = set()
        #: What the look-up of a missing file ends with, when it is neither 403 nor 404 (S3).
        self.odd: Exception | None = None
        #: What was looked up, and what was written (S3).
        self.looked: list[str] = []
        self.written: list[str] = []
        #: The files are in plain folders, without a dataset for each (TrueNAS).
        self.plain = False
        #: What differs in the row of the location's dataset; None: not listed (TrueNAS).
        self.base: dict[str, Any] | None = {}

    def remove(self, path: str) -> bool:
        self.asked.append(path)
        there = path in self.files
        self.files.discard(path)
        return there


def _s3(server: Server, monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, Any], str]:
    def error(code: int, operation: str) -> ClientError:
        answer = {"Error": {"Code": str(code)}, "ResponseMetadata": {"HTTPStatusCode": code}}
        return ClientError(answer, operation)

    class Bucket:
        def head_object(self, Bucket: str, Key: str) -> dict[str, Any]:  # noqa: N803
            server.looked.append(f"/{Key}")
            missing = f"/{Key}" not in server.files
            if server.refuses or server.write_only or (server.no_list and missing):
                raise error(403, "HeadObject")  # there or not
            if f"/{Key}" in server.locked:
                raise error(403, "HeadObject")
            if missing and server.odd is not None:
                raise server.odd
            if missing:
                server.asked.append(f"/{Key}")
                raise error(404, "HeadObject")
            return {"ContentLength": 1}

        def delete_object(self, Bucket: str, Key: str) -> dict[str, Any]:  # noqa: N803
            if server.refuses or server.no_delete:
                raise error(403, "DeleteObject")
            server.remove(f"/{Key}")
            return {"ResponseMetadata": {"HTTPStatusCode": 204}}  # there or not

        def put_object(self, Bucket: str, Key: str, Body: bytes) -> None:  # noqa: N803
            if server.refuses or server.no_write:
                raise error(403, "PutObject")
            server.written.append(f"/{Key}")
            server.files.add(f"/{Key}")
            self.body = Body

        def get_object(self, Bucket: str, Key: str) -> dict[str, Any]:  # noqa: N803
            return {"Body": io.BytesIO(self.body)}

    def connect(self: Any, config: dict[str, Any]) -> None:
        self.bucket, self.prefix, self.client = config["bucket"], "nightly", Bucket()

    monkeypatch.setattr(backups.S3StorageBackend, "__init__", connect)
    return {"bucket": "nightly"}, "s3://nightly"


def _sftp(server: Server, monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, Any], str]:
    @contextmanager
    def connected(*_args: Any, **_kwargs: Any) -> Iterator[Any]:
        def remove(path: str) -> None:
            if server.refuses:
                raise PermissionError(path)
            if not server.remove(path):
                raise FileNotFoundError(path)

        yield SimpleNamespace(remove=remove)

    monkeypatch.setattr(backups, "sftp_connection", connected)
    config = {"host": HOST, "username": "b", "host_key_sha256": "SHA256:" + "A" * 43}
    return {**config, "remote_path": "/"}, f"sftp://{HOST}:22"


def _webdav(server: Server, monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, Any], str]:
    def answer(request: httpx.Request) -> httpx.Response:
        assert request.method == "DELETE"
        if server.refuses:
            return httpx.Response(403)
        return httpx.Response(204 if server.remove(request.url.path) else 404)

    class Session:
        async def __aenter__(self) -> httpx.AsyncClient:
            self.client = httpx.AsyncClient(transport=httpx.MockTransport(answer))
            return self.client

        async def __aexit__(self, *_exc: Any) -> None:
            await self.client.aclose()

    monkeypatch.setattr(backups.WebDAVStorageBackend, "_session", lambda _self: Session())
    return {"url": f"https://{HOST}", "path": "/"}, f"webdav://{HOST}"


def _ftp(server: Server, monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, Any], str]:
    @contextmanager
    def connected(*_args: Any, **_kwargs: Any) -> Iterator[Any]:
        def remove(path: str) -> None:
            if server.refuses:
                raise ftplib.error_perm(f"550 {path}: Permission denied")
            if not server.remove(path):
                raise ftplib.error_perm(f"550 {path}: No such file or directory")

        yield SimpleNamespace(delete=remove)

    monkeypatch.setattr(backups, "ftps_connection", connected)
    config = {"host": HOST, "username": "b", "use_tls": True, "remote_path": "/"}
    return config, f"ftps://{HOST}:21"


def _drive(server: Server, monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, Any], str]:
    def delete(fileId: str) -> Any:  # noqa: N803
        def execute() -> None:
            code = 403 if server.refuses else 404
            if server.refuses or not server.remove(f"/{fileId}"):
                raise HttpError(httplib2.Response({"status": code}), b"{}")

        return SimpleNamespace(execute=execute)

    service = SimpleNamespace(files=lambda: SimpleNamespace(delete=delete))
    monkeypatch.setattr(backups.GoogleDriveStorageBackend, "_get_service", lambda _self: service)
    return {}, "gdrive:/"


def _dropbox(server: Server, monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, Any], str]:
    def delete(_self: Any, path: str) -> None:
        why = dropbox.files.LookupError.not_found
        if server.refuses:
            why = dropbox.files.LookupError.restricted_content
        if server.refuses or not server.remove(path):
            error = dropbox.files.DeleteError.path_lookup(why)
            raise dropbox.exceptions.ApiError("id", error, None, None)

    monkeypatch.setattr(dropbox.Dropbox, "files_delete_v2", delete)
    return {"access_token": "made-up"}, "dropbox://"


def _truenas(server: Server, monkeypatch: pytest.MonkeyPatch) -> tuple[dict[str, Any], str]:
    class Connection:
        async def delete_dataset(self, name: str, **_options: Any) -> bool:
            path = f"/{name.removeprefix('tank/freesdn/')}/one.fsdn"
            if server.refuses:
                raise TrueNASAPIError("[EACCES] Not authorized", errname="EACCES")
            if server.base or server.base is None:
                raise TrueNASAPIError(f"[ENOENT] {name} does not exist", errname="ENOENT")
            if server.plain or not server.remove(path):
                # Its real words are in no recording.
                raise TrueNASAPIError("Invalid params", errname="EINVAL")
            return True

        async def list_datasets(self) -> list[dict[str, Any]]:
            if server.base is None:
                return []
            files = set() if server.plain else server.files
            names = ["tank/freesdn", *(f"tank/freesdn/{p.split('/')[1]}" for p in files)]
            rows = [{"id": n, "locked": False, "mountpoint": f"/mnt/{n}"} for n in names]
            return [{**rows[0], **server.base}, *rows[1:]]

        async def stat_path(self, path: str) -> dict[str, Any] | None:
            there = path.removeprefix("/mnt/tank/freesdn") in server.files
            return {"size": 1} if there else None

        async def disconnect(self) -> None:
            pass

    async def connected(_self: Any) -> TrueNASAdapter:
        adapter = TrueNASAdapter(host="nas.invalid")
        adapter._transport, adapter._api = "ws", Connection()
        return adapter

    monkeypatch.setattr(backups.TrueNASStorageBackend, "_adapter", connected)
    return {"controller_id": str(uuid4()), "dataset_path": "/mnt/tank/freesdn"}, ""


KINDS: dict[str, Callable[..., tuple[dict[str, Any], str]]] = {
    "s3": _s3,
    "sftp": _sftp,
    "webdav": _webdav,
    "ftp": _ftp,
    "google_drive": _drive,
    "dropbox": _dropbox,
    "truenas": _truenas,
}


@pytest_asyncio.fixture(params=list(KINDS))
async def f(
    request: pytest.FixtureRequest, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> Any:
    server = Server()
    config, base = KINDS[request.param](server, monkeypatch)
    org = Organization(name="Replaced storage", slug=f"replaced-{uuid4().hex}")
    db_session.add(org)
    await db_session.flush()
    location = StorageLocation(
        name="NAS", organization_id=org.id, storage_type=request.param, config=config
    )
    db_session.add(location)
    await db_session.commit()
    return SimpleNamespace(
        db=db_session, org=org.id, kind=request.param, location=location.id, base=base, on=server
    )


async def _expired(f: Any, name: str, *, stored: bool = True, days: int = -1) -> UUID:
    path = f"/{name}/one.fsdn"
    if stored:
        f.on.files.add(path)
    backup = Backup(
        name="nightly",
        organization_id=f.org,
        storage_type=f.kind,
        storage_location_id=f.location,
        storage_path=f.base + path if f.base else path[1:],
        status=BackupStatus.COMPLETED.value,
        expires_at=datetime.now(UTC) + timedelta(days=days),
        metadata_json={"kept": True},
    )
    f.db.add(backup)
    await f.db.commit()
    return backup.id


async def _record(f: Any, backup_id: UUID) -> Backup | None:
    return await f.db.get(Backup, backup_id, populate_existing=True)


async def test_the_record_of_a_file_that_is_not_there_stays_until_it_is_forgotten(f: Any) -> None:
    """E919: the operator is told, and has a way out."""
    backup = await _expired(f, "lost", stored=False)

    for _ in range(2):  # as after a delete whose commit was lost
        with pytest.raises(HTTPException) as refused:
            await BackupService(f.db).delete_backup(backup)
        assert refused.value.status_code == 503
        assert "forget the record" in str(refused.value.detail)

    row = await _record(f, backup)
    assert row is not None
    assert row.metadata_json == {"kept": True, DELETE_UNANSWERED: True}, "nothing relies on it"

    assert await BackupService(f.db).forget_backup(backup)
    await f.db.commit()
    assert await _record(f, backup) is None


async def test_a_refused_access_is_not_taken_for_a_missing_file(f: Any) -> None:
    """E919: the file may well be there, so retention goes on relying on it."""
    backup = await _expired(f, "there")
    f.on.refuses = True

    with pytest.raises(HTTPException) as refused:
        await BackupService(f.db).delete_backup(backup)

    assert refused.value.status_code == 503
    row = await _record(f, backup)
    assert row is not None and row.metadata_json == {"kept": True}


async def test_a_file_that_is_there_is_deleted_with_its_record(f: Any) -> None:
    backup = await _expired(f, "there")
    assert await BackupService(f.db).delete_backup(backup)
    assert f.on.files == set()
    assert await _record(f, backup) is None


@pytest.mark.parametrize("f", ["truenas"], indirect=True)
@pytest.mark.parametrize(
    "base", [None, {"locked": True}, {"mountpoint": None}], ids=["pool", "locked", "no mount"]
)
async def test_an_appliance_that_cannot_read_its_dataset_does_not_say_that_a_file_is_gone(
    f: Any, base: dict[str, Any] | None
) -> None:
    """E919: "ENOENT" was enough to mark the record, also after a restart, while the dataset
    was locked or its pool not imported. Retention then no longer relied on that backup."""
    backup = await _expired(f, "there")
    f.on.base = base

    with pytest.raises(HTTPException) as refused:
        await BackupService(f.db).delete_backup(backup)

    assert refused.value.status_code == 503
    row = await _record(f, backup)
    assert row is not None and row.metadata_json == {"kept": True}


@pytest.mark.parametrize("f", ["truenas"], indirect=True)
async def test_the_word_enoent_in_an_error_does_not_make_a_dataset_gone(
    f: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E919: it was searched in the whole text of the error."""
    backup = await _expired(f, "there")

    async def busy(_self: Any, **_target: Any) -> bool:
        raise TrueNASAPIError("[EBUSY] a hook failed: [ENOENT] no key file", errname="EBUSY")

    monkeypatch.setattr(TrueNASAdapter, "remove_backup_dataset", busy)
    with pytest.raises(HTTPException) as refused:
        await BackupService(f.db).delete_backup(backup)

    assert refused.value.status_code == 503
    row = await _record(f, backup)
    assert row is not None and row.metadata_json == {"kept": True}


@pytest.mark.parametrize("f", ["s3"], indirect=True)
async def test_a_key_that_may_not_read_still_deletes(f: Any) -> None:
    """E919: S3 refuses such a key the look-up before the delete. With that every delete
    failed, and so did the cleanup by age."""
    chosen, expired = await _expired(f, "chosen"), await _expired(f, "expired")
    f.on.write_only = True

    assert await BackupService(f.db).delete_backup(chosen)
    assert await BackupService(f.db).cleanup_expired_backups() == 1

    assert f.on.files == set()
    assert await _record(f, chosen) is None and await _record(f, expired) is None


@pytest.mark.parametrize("f", ["s3"], indirect=True)
async def test_a_key_that_may_not_list_the_bucket_tells_a_missing_file_by_another_one(
    f: Any,
) -> None:
    """E1047: S3 answers 403 for a missing object then, and 204 for its deletion. After the
    bucket was replaced the records went, with the files still on the old server."""
    lost = [await _expired(f, "lost", stored=False)]
    there = await _expired(f, "there")
    await _expired(f, "kept", days=30)
    f.on.no_list = True

    with pytest.raises(HTTPException) as refused:
        await BackupService(f.db).delete_backup(lost[0])
    assert refused.value.status_code == 503
    assert "forget the record" in str(refused.value.detail)

    # Newer than the one that is kept, but about to be deleted: these are not the ones to ask.
    lost += [await _expired(f, f"lost-{n}", stored=False) for n in range(2)]
    # Marked, the one that is there is asked for last: found first, it would tell enough.
    (await f.db.get(Backup, there)).metadata_json = {DELETE_UNANSWERED: True}
    await f.db.commit()
    f.on.looked.clear()
    assert await BackupService(f.db).cleanup_expired_backups() == 1

    assert await _record(f, there) is None
    for backup in lost:
        row = await _record(f, backup)
        assert row is not None
        assert row.metadata_json == {"kept": True, DELETE_UNANSWERED: True}
    assert f.on.looked.count("/kept/one.fsdn") == 1, "one question for the whole cleanup"
    assert f.on.asked == ["/there/one.fsdn"], "no deletion of what is not there"
    place = await f.db.get(StorageLocation, f.location, populate_existing=True)
    assert place.last_test_status is None, "nothing is wrong with this key"


@pytest.mark.parametrize("f", ["s3"], indirect=True)
@pytest.mark.parametrize("beside", ["nothing", "one that is missing too", "only expired ones"])
async def test_a_test_object_tells_what_no_other_backup_can(f: Any, beside: str) -> None:
    """E1047: in a new bucket of the same name every look-up is refused. The key can read, but
    there was nothing left to show it, and the records went."""
    f.on.no_list = True
    lost = [await _expired(f, f"lost-{n}", stored=False) for n in range(2)]
    if beside == "one that is missing too":
        await _expired(f, "newest", stored=False, days=30)
    if beside != "only expired ones":
        with pytest.raises(HTTPException) as refused:
            await BackupService(f.db).delete_backup(lost[0])
        assert refused.value.status_code == 503
        f.on.written.clear()

    assert await BackupService(f.db).cleanup_expired_backups() == 0

    for backup in lost:
        row = await _record(f, backup)
        assert row is not None
        assert row.metadata_json == {"kept": True, DELETE_UNANSWERED: True}
    assert len(f.on.written) == 1, "one test object for the whole cleanup"
    assert f.on.files == set(), "and it is gone again"
    place = await f.db.get(StorageLocation, f.location, populate_existing=True)
    assert place.last_test_status is None


@pytest.mark.parametrize("f", ["s3"], indirect=True)
async def test_a_file_that_was_just_deleted_shows_that_the_key_can_read(f: Any) -> None:
    """E1047: no test object is needed when an expired backup of the same cleanup was found."""
    f.on.no_list = True
    there, lost = await _expired(f, "there"), await _expired(f, "lost", stored=False)
    # Marked, it is asked for after the other one.
    (await f.db.get(Backup, lost)).metadata_json = {DELETE_UNANSWERED: True}
    await f.db.commit()

    assert await BackupService(f.db).cleanup_expired_backups() == 1

    assert await _record(f, there) is None and await _record(f, lost) is not None
    assert f.on.written == []


@pytest.mark.parametrize("f", ["s3"], indirect=True)
async def test_a_key_that_can_confirm_nothing_is_said_at_the_location(f: Any) -> None:
    """E1047: a key that only writes proves nothing, so the backups go as before, and the
    operator reads at the location that it does not tell what is stored."""
    await _expired(f, "kept", days=30)
    f.on.write_only = True
    gone = [await _expired(f, f"gone-{n}") for n in range(3)]

    assert await BackupService(f.db).cleanup_expired_backups() == 3

    for backup in gone:
        assert await _record(f, backup) is None
    assert f.on.looked.count("/kept/one.fsdn") == len(f.on.written) == 1
    assert f.on.files == {"/kept/one.fsdn"}, "the test object is gone again"
    place = await f.db.get(StorageLocation, f.location, populate_existing=True)
    assert place.last_test_status == "failed" and place.last_test_at is not None
    assert "cannot confirm what is stored" in place.last_test_message
    assert "goes even if its file was not there" in place.last_test_message
    assert reply_text(place.last_test_message) == place.last_test_message


@pytest.mark.parametrize("f", ["s3"], indirect=True)
async def test_a_key_that_may_not_write_either_deletes_no_record(f: Any) -> None:
    """E1047: then not even a test object tells anything, and the records stay."""
    f.on.write_only = f.on.no_write = True
    backups_there = [await _expired(f, f"there-{n}") for n in range(2)]

    assert await BackupService(f.db).cleanup_expired_backups() == 0

    for backup in backups_there:
        row = await _record(f, backup)
        assert row is not None and row.metadata_json == {"kept": True}
    assert [path for path in f.on.asked if "look_up_test" not in path] == [], "no guess"
    place = await f.db.get(StorageLocation, f.location, populate_existing=True)
    assert place.last_test_status == "failed"
    assert "cannot confirm what is stored" in place.last_test_message
    assert "goes even if" not in place.last_test_message


@pytest.mark.parametrize("f", ["s3"], indirect=True)
async def test_a_key_that_may_not_delete_leaves_no_test_object(f: Any) -> None:
    """E1047: every cleanup and every click on delete left one more object in the bucket."""
    f.on.no_list = f.on.no_delete = True
    lost = await _expired(f, "lost", stored=False)

    with pytest.raises(HTTPException) as refused:
        await BackupService(f.db).delete_backup(lost)
    assert refused.value.status_code == 503
    assert await BackupService(f.db).cleanup_expired_backups() == 0

    assert f.on.files == set() and f.on.written == []
    row = await _record(f, lost)
    assert row is not None and row.metadata_json == {"kept": True}


@pytest.mark.parametrize("f", ["s3"], indirect=True)
async def test_a_key_that_is_told_what_is_missing_is_in_order(f: Any) -> None:
    """E1047: S3 says "not there" (404) only to a key that may list, so the file it refuses to
    look up is there. That one goes, but the location was said to have a key that only writes."""
    await _expired(f, "gone", stored=False, days=30)
    locked = await _expired(f, "locked")
    f.on.locked = {"/locked/one.fsdn"}

    assert await BackupService(f.db).cleanup_expired_backups() == 1

    assert await _record(f, locked) is None and f.on.files == set()
    place = await f.db.get(StorageLocation, f.location, populate_existing=True)
    assert place.last_test_status is None and place.last_test_message is None


@pytest.mark.parametrize("f", ["s3"], indirect=True)
@pytest.mark.parametrize("answer", [400, 503, "timeout"])
async def test_the_extra_look_up_does_not_fail_a_good_connection(f: Any, answer: Any) -> None:
    """E1047: the file was written, read and deleted; the look-up of a name that is not there
    only finds a hint."""
    f.on.odd = ReadTimeoutError(endpoint_url="made-up")
    if answer != "timeout":
        f.on.odd = ClientError({"ResponseMetadata": {"HTTPStatusCode": answer}}, "HeadObject")

    result = await BackupService(f.db).test_storage_location(f.location)

    assert result["success"] is True, result["message"]
    assert result["message"] == "Upload and byte-for-byte download verified."


@pytest.mark.parametrize("f", ["s3"], indirect=True)
async def test_the_connection_test_says_what_the_key_lacks(f: Any) -> None:
    """E1047: "Uploaded probe could not be found", while the file was there."""
    f.on.write_only = True
    result = await BackupService(f.db).test_storage_location(f.location)

    assert result["success"] is False and "GetObject" in result["message"]
    assert result["details"]["cleanup"] == "acknowledged" and f.on.files == set()

    # Backup, restore and deletion work without the other right: a hint, and no failure.
    f.on.write_only, f.on.no_list = False, True
    result = await BackupService(f.db).test_storage_location(f.location)
    assert result["success"] is True and "may not list the bucket" in result["message"]
    assert "cannot confirm" not in result["message"]
    assert result["details"]["cleanup"] == "acknowledged" and f.on.files == set()
    assert reply_text(result["message"]) == result["message"]

    f.on.no_list = False
    result = await BackupService(f.db).test_storage_location(f.location)
    assert result["success"] is True and "list" not in result["message"]
    place = await f.db.get(StorageLocation, f.location, populate_existing=True)
    assert place.last_test_status == "success"


def _real_s3(codes: dict[str, int], sent: list[str]) -> backups.S3StorageBackend:
    """The real S3 client; its requests are answered before they are sent."""
    config = {"bucket": "nightly", "access_key": "made-up", "secret_key": "made-up"}
    storage = backups.S3StorageBackend(config)

    def answer(request: Any, **_: Any) -> AWSResponse:
        sent.append(request.method)
        code = codes[request.method]
        return AWSResponse(request.url, code, {}, SimpleNamespace(stream=lambda: [b""]))

    storage.client.meta.events.register("before-send.s3", answer)
    return storage


@pytest.mark.parametrize(
    ("look_up", "deletion", "unseen", "refused", "asked"),
    [
        (200, 204, False, None, ["HEAD", "DELETE"]),
        (404, 204, False, StoredFileMissingError, ["HEAD"]),
        (403, 204, False, PermissionError, ["HEAD"]),
        (403, 204, True, None, ["DELETE"]),
        (403, 403, True, ClientError, ["DELETE"]),
    ],
    ids=["there", "missing", "refused", "may not read", "may do nothing"],
)
async def test_s3_deletes_only_what_it_says_it_has(
    look_up: int, deletion: int, unseen: bool, refused: type[Exception] | None, asked: list[str]
) -> None:
    """E919, E1047: "refused" is no answer about the file; the caller decides."""
    sent: list[str] = []
    storage = _real_s3({"HEAD": look_up, "DELETE": deletion}, sent)
    expected = nullcontext() if refused is None else pytest.raises(refused)
    with expected:
        assert await storage.delete("s3://nightly/there/one.fsdn", unseen=unseen)
    assert sent == asked


@pytest.mark.parametrize(
    ("codes", "may", "asked"),
    [
        ({"DELETE": 204, "PUT": 200, "HEAD": 200}, True, ["DELETE", "PUT", "HEAD", "DELETE"]),
        ({"DELETE": 204, "PUT": 200, "HEAD": 403}, False, ["DELETE", "PUT", "HEAD", "DELETE"]),
        ({"DELETE": 403}, None, ["DELETE"]),
        ({"DELETE": 204, "PUT": 403}, None, ["DELETE", "PUT"]),
        (
            {"DELETE": 204, "PUT": 200, "HEAD": 404},
            RuntimeError,
            ["DELETE", "PUT", "HEAD", "DELETE"],
        ),
        ({"DELETE": 400}, ClientError, ["DELETE"]),
        ({"DELETE": 204, "PUT": 400}, ClientError, ["DELETE", "PUT"]),
    ],
)
async def test_what_a_key_may_do_is_found_out_with_an_object_of_its_own(
    codes: dict[str, int], may: Any, asked: list[str]
) -> None:
    """E1047: the real S3 client. Only a clear answer counts, and the object goes again."""
    sent: list[str] = []
    storage = _real_s3(codes, sent)
    if may in (RuntimeError, ClientError):
        with pytest.raises(may):
            await storage.may_look_up()
    else:
        assert await storage.may_look_up() is may
    assert sent == asked


@pytest.mark.parametrize(
    ("look_up", "there"), [(200, True), (404, False), (403, None), (400, None)]
)
async def test_s3_says_not_there_only_when_it_knows(look_up: int, there: bool | None) -> None:
    """E1041: every refusal and every error was "not there"."""
    storage = _real_s3({"HEAD": look_up}, [])
    if there is None:
        with pytest.raises((PermissionError, ClientError)):
            await storage.exists("s3://nightly/there/one.fsdn")
    else:
        assert await storage.exists("s3://nightly/there/one.fsdn") is there


@pytest.mark.parametrize("f", ["truenas"], indirect=True)
async def test_a_copy_in_a_plain_folder_is_not_called_missing(f: Any) -> None:
    """E925: files that were copied to the appliance by hand have no dataset that could be
    deleted, but they can be restored. Retention goes on relying on them."""
    backup = await _expired(f, "there")
    f.on.plain = True

    with pytest.raises(HTTPException) as refused:
        await BackupService(f.db).delete_backup(backup)

    assert refused.value.status_code == 503
    row = await _record(f, backup)
    assert row is not None and row.metadata_json == {"kept": True}


async def test_retention_goes_on_after_a_file_that_is_not_there(f: Any) -> None:
    """E919: it keeps that record, deletes the others, and asks for it last from then on."""
    lost = [await _expired(f, f"lost-{n}", stored=False) for n in range(3)]
    there = await _expired(f, "there")

    assert await BackupService(f.db).cleanup_expired_backups() == 1
    assert await _record(f, there) is None
    for backup in lost:
        assert await _record(f, backup) is not None

    f.on.asked.clear()
    later = await _expired(f, "later")
    assert await BackupService(f.db).cleanup_expired_backups() == 1
    assert await _record(f, later) is None
    assert f.on.asked[0] == "/later/one.fsdn" and len(f.on.asked) == 4
