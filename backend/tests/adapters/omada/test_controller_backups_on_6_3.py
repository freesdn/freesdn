"""Omada 6.3's controller backups (lab 6.3.0.111, 2026-12-16).

6.3 keeps no backup made on request: its web UI prepares one
(``maintenance/backup/prepare``, polled at ``maintenance/backup/result``) and downloads
it at once (``files/backup`` with the retain flags). The backups it stores are its
automatic ones: a paged list at ``autoBackup/gridAutoBackupFiles``, each named by its
file name, exported (``GET autoBackup/autoBackupFile?fileName=``), deleted (``DELETE``
at the same path and query) and restored (``POST autoBackup/restore {fileName,
skipDevice}``). While the schedule is off, export and delete answer -30313 "Backup
Schedule is disabled."; with no file name, -1001. The web UI names a row by its
``fileName`` (``nodeId`` too in a cluster) and restores with ``skipDevice`` false unless
"keep device settings" is cleared. The row's other fields are not seen yet: the lab's
software controller turns its schedule off again within a minute (its log: "Auto
backup default path is null"), so it made no file. Every path FreeSDN used,
``/maintenance/backup`` and ``/cmd/backup`` with its download, restore and delete,
answers -1600. A backup holds the controller's whole configuration, secrets included:
no recording keeps its bytes."""

from __future__ import annotations

import gzip
import json
import logging
from typing import Any

import httpx
import pytest

from app.adapters.omada.exceptions import (
    OmadaApiError,
    OmadaUnsettledWriteError,
    OmadaUnsupportedEndpointError,
)
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_mail_server_on_6_3 import (
    _forget_unsupported_endpoints,  # noqa: F401
)
from tests.adapters.omada.test_real_controller_semantics import (
    API,
    CID,
    FakeOmadaController,
    _err,
    _ok,
)
from tests.adapters.omada.test_snmp_syslog_on_6_3 import UNSUPPORTED, _install

FILES = "/autoBackup/gridAutoBackupFiles"
FILE = "/autoBackup/autoBackupFile"
RESTORE = "/autoBackup/restore"
#: A file name of the web UI's kind (the row's other fields are not seen yet).
NAME = "autobackup_fake_20261216.cfg"
#: Stands for a backup's bytes; a real one is never recorded.
BYTES = b"\x00fake-omada-backup\x01" * 8
DISABLED = (-30313, "Backup Schedule is disabled.")


def _row(name: str) -> dict[str, Any]:
    return {"fileName": name}


class FakeBackupController(FakeOmadaController):
    """A 6.3 controller's automatic backups, as the lab answered."""

    def __init__(self) -> None:
        super().__init__()
        self.files: dict[str, bytes] = {NAME: BYTES}
        self.schedule_on = True
        self.writes: list[tuple[str, str, Any, dict[str, str]]] = []
        self.refuse_writes: tuple[int, str] | None = None
        #: An answer to send instead of the file or a write's envelope.
        self.answer_instead: httpx.Response | None = None
        self.row_extra: dict[str, Any] = {}
        self.unsupported: set[str] = set()
        #: Pages after the first come back empty, whatever ``totalRows`` says.
        self.short_pages = False

    def _signed_in(self, request: httpx.Request) -> bool:
        sid = request.headers.get("cookie", "").partition("TPOMADA_SESSIONID=")[2]
        sid = sid.split(";")[0]
        return sid in self.sessions and self.sessions[sid] == request.headers.get("Csrf-Token")

    async def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix(API)
        if not request.url.path.startswith(API) or not (
            path.startswith(("/autoBackup/", "/cmd/backup", "/maintenance/backup"))
        ):
            return await super().handler(request)
        self.requests.append(request)
        if not self._signed_in(request):
            return httpx.Response(302, headers={"location": f"/{CID}/login"})
        params = dict(request.url.params)
        body = json.loads(request.content) if request.content else None
        if request.method != "GET":
            self.writes.append((request.method, path, body, params))
        return self.answer(request.method, path, params, body)

    def answer(self, method: str, path: str, params: dict[str, str], body: Any) -> httpx.Response:
        if (method, path) in {tuple(u.split(" ", 1)) for u in self.unsupported}:
            return _err(*UNSUPPORTED)
        if path.startswith("/cmd/backup") and method != "GET":
            return _ok(None)
        if method == "GET" and path == FILES:
            if "currentPage" not in params:
                return _err(-1001, "Invalid request parameters.")
            rows = [{**_row(name), **self.row_extra} for name in self.files]
            page, size = int(params["currentPage"]), int(params["currentPageSize"])
            data = rows[(page - 1) * size : page * size]
            if self.short_pages and page > 1:
                data = []
            return _ok(
                {"totalRows": len(rows), "currentPage": page, "currentSize": size, "data": data}
            )
        if path == FILE and self.answer_instead is not None:
            return self.answer_instead
        if path == FILE:
            if "fileName" not in params:
                return _err(-1001, "Invalid request parameters.")
            if not self.schedule_on:
                return _err(*DISABLED)
            if method == "GET":
                data = self.files.get(params["fileName"])
                if data is None:
                    return _err(-30314, "The backup file does not exist.")
                return httpx.Response(
                    200, content=data, headers={"content-type": "application/octet-stream"}
                )
            if method == "DELETE":
                if self.refuse_writes is not None:
                    return _err(*self.refuse_writes)
                self.files.pop(params["fileName"], None)
                return _ok(None)
        if method == "POST" and path == RESTORE:
            if self.refuse_writes is not None:
                return _err(*self.refuse_writes)
            return _ok(None)
        return _err(*UNSUPPORTED)


class FakeOlderBackupController(FakeBackupController):
    """A firmware without the automatic-backup paths: ``/cmd/backup`` answers."""

    def answer(self, method: str, path: str, params: dict[str, str], body: Any) -> httpx.Response:
        if path.startswith("/autoBackup/"):
            return _err(*UNSUPPORTED)
        if method == "GET" and path == "/cmd/backup":
            # An older row is named by its id, whatever else it carries.
            row = {"id": "bk-1", "fileName": "daily.cfg", "createdAt": 1700000000000, "size": 10}
            return _ok([row])
        if method == "GET" and path == "/cmd/backup/bk-1/download":
            return httpx.Response(
                200, content=BYTES, headers={"content-type": "application/octet-stream"}
            )
        if path.startswith("/cmd/backup/bk-1"):
            return _ok(None)
        return _err(*UNSUPPORTED)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeBackupController:
    ctrl = FakeBackupController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakeOlderBackupController:
    ctrl = FakeOlderBackupController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


def _sent(ctrl: FakeBackupController, path: str) -> list[httpx.Request]:
    return [r for r in ctrl.requests if r.url.path == API + path]


async def test_the_stored_backups_are_the_automatic_ones_named_by_file(fake):
    client = (await _adapter())._client

    (row,) = await client.list_controller_backups()

    assert row["id"] == row["fileName"] == NAME
    # No time or size the controller did not give.
    assert "createdAt" not in row
    assert "size" not in row
    (listed,) = _sent(fake, FILES)
    assert listed.url.params["currentPage"] == "1"
    assert _sent(fake, "/cmd/backup") == []


async def test_a_list_of_more_than_one_page_is_read_whole(fake):
    fake.files = {f"autobackup_fake_{n:03}.cfg": BYTES for n in range(150)}
    client = (await _adapter())._client

    rows = await client.list_controller_backups()

    assert [r["id"] for r in rows] == sorted(fake.files)
    assert [r.url.params["currentPage"] for r in _sent(fake, FILES)] == ["1", "2"]


async def test_a_list_cut_short_is_refused_not_read_in_part(fake):
    fake.files = {f"autobackup_fake_{n:03}.cfg": BYTES for n in range(150)}
    fake.short_pages = True
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="holds 150 rows"):
        await client.list_controller_backups()


async def test_a_row_is_named_by_its_file_name_whatever_else_it_carries(fake):
    fake.row_extra = {"id": "42"}
    client = (await _adapter())._client

    (row,) = await client.list_controller_backups()

    assert row["id"] == NAME


async def test_a_backup_is_downloaded_by_its_file_name(fake):
    client = (await _adapter())._client

    assert await client.download_controller_backup(NAME) == BYTES
    (request,) = _sent(fake, FILE)
    assert request.url.params["fileName"] == NAME
    assert request.headers.get("Csrf-Token")


async def test_a_download_whose_session_ended_logs_in_once_and_gets_the_file(fake):
    client = (await _adapter())._client
    await client.list_controller_backups()
    fake.end_all_sessions()

    assert await client.download_controller_backup(NAME) == BYTES
    assert fake.logins == 2


@pytest.mark.parametrize(
    "instead",
    [
        httpx.Response(
            200, text="<!DOCTYPE html><html>login</html>", headers={"content-type": "text/html"}
        ),
        httpx.Response(200, text="not a backup", headers={"content-type": "text/plain"}),
        httpx.Response(200, content=b"", headers={"content-type": "application/octet-stream"}),
        httpx.Response(
            200,
            content=BYTES[:10],
            headers={"content-type": "application/octet-stream", "content-length": "999"},
        ),
    ],
    ids=["html", "text", "empty", "short"],
)
async def test_a_page_an_empty_or_a_short_body_is_not_a_backup(fake, instead):
    fake.answer_instead = instead
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError) as caught:
        await client.download_controller_backup(NAME)

    assert not isinstance(caught.value, OmadaUnsupportedEndpointError)
    assert _sent(fake, f"/cmd/backup/{NAME}/download") == []


async def test_a_compressed_backup_is_measured_once_decoded(fake):
    packed = gzip.compress(BYTES)
    fake.answer_instead = httpx.Response(
        200,
        content=packed,
        headers={
            "content-type": "application/octet-stream",
            "content-encoding": "gzip",
            "content-length": str(len(packed)),
        },
    )
    client = (await _adapter())._client

    assert await client.download_controller_backup(NAME) == BYTES


@pytest.mark.parametrize(
    ("schedule_on", "name", "code"),
    [(False, NAME, -30313), (True, "fsdn-none.cfg", -30314)],
)
async def test_a_refusal_answered_instead_of_the_file_is_an_error(fake, schedule_on, name, code):
    fake.schedule_on = schedule_on
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError) as caught:
        await client.download_controller_backup(name)

    assert caught.value.omada_error_code == code
    assert not isinstance(caught.value, OmadaUnsupportedEndpointError)
    assert _sent(fake, "/cmd/backup/" + name + "/download") == []


async def test_a_backup_is_deleted_by_its_file_name(fake):
    client = (await _adapter())._client

    await client.delete_controller_backup(NAME)

    assert fake.writes == [("DELETE", FILE, None, {"fileName": NAME})]
    assert fake.files == {}


async def test_a_restore_sends_the_file_name_and_keeps_the_devices_settings(fake):
    client = (await _adapter())._client

    await client.restore_controller_backup(NAME)

    assert fake.writes == [("POST", RESTORE, {"fileName": NAME, "skipDevice": False}, {})]


@pytest.mark.parametrize(
    "refusal", [(-30313, "Backup Schedule is disabled."), (-1, "General error.")]
)
async def test_a_backup_write_refused_at_the_6_3_path_is_not_sent_at_the_older_one(fake, refusal):
    fake.refuse_writes = refusal
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError) as caught:
        await client.delete_controller_backup(NAME)

    # -1 does not say whether the file went; -30313 is a refusal, nothing done.
    assert isinstance(caught.value, OmadaUnsettledWriteError) is (refusal[0] == -1)
    assert [w[1] for w in fake.writes] == [FILE]
    assert fake.files == {NAME: BYTES}


@pytest.mark.parametrize("operation", ["delete", "restore"])
async def test_a_write_answered_http_404_is_not_sent_at_the_older_path(fake, operation):
    real = fake.answer

    def answer(method: str, path: str, params: dict[str, str], body: Any) -> httpx.Response:
        if method != "GET" and path in (FILE, RESTORE):
            return httpx.Response(404, json={"status": 404, "error": "Not Found"})
        return real(method, path, params, body)

    fake.answer = answer  # type: ignore[method-assign]
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError):
        await getattr(client, f"{operation}_controller_backup")(NAME)

    assert [w[1] for w in fake.writes] == [FILE if operation == "delete" else RESTORE]


async def test_a_firmware_lacking_one_backup_operation_keeps_the_others(fake):
    fake.unsupported = {f"POST {RESTORE}"}
    client = (await _adapter())._client

    await client.restore_controller_backup(NAME)
    assert [w[1] for w in fake.writes] == [RESTORE, f"/cmd/backup/{NAME}/restore"]
    await client.restore_controller_backup(NAME)  # known now: asked at the older path only
    assert [w[1] for w in fake.writes][2:] == [f"/cmd/backup/{NAME}/restore"]

    (row,) = await client.list_controller_backups()
    assert row["id"] == NAME
    assert await client.download_controller_backup(NAME) == BYTES
    await client.delete_controller_backup(NAME)
    assert [w[1] for w in fake.writes][3:] == [FILE]


async def test_a_backup_made_on_request_is_refused_in_plain_words(fake):
    client = (await _adapter())._client

    with pytest.raises(OmadaUnsupportedEndpointError) as caught:
        await client.create_controller_backup()

    assert "automatic backups" in str(caught.value)
    assert [w[1] for w in fake.writes] == ["/maintenance/backup"]


async def test_the_adapter_says_why_a_backup_on_request_is_not_made(fake):
    result = await (await _adapter()).create_controller_backup()

    assert result.success is False
    assert "automatic backups" in (result.message or "") + str(result.error or "")


async def test_a_firmware_without_the_automatic_backups_uses_cmd_backup(older):
    client = (await _adapter())._client

    for _ in range(2):
        (row,) = await client.list_controller_backups()
        assert row["id"] == "bk-1"
        assert await client.download_controller_backup("bk-1") == BYTES
        await client.delete_controller_backup("bk-1")
        await client.restore_controller_backup("bk-1")

    asked = [r.url.path.removeprefix(API) for r in older.requests]
    # Each automatic-backup operation is asked once, then known to be missing.
    assert [p for p in asked if p.startswith("/autoBackup/")] == [FILES, FILE, FILE, RESTORE]
    assert [(w[0], w[1]) for w in older.writes][2:] == [
        ("POST", RESTORE),
        ("POST", "/cmd/backup/bk-1/restore"),
        ("DELETE", "/cmd/backup/bk-1"),
        ("POST", "/cmd/backup/bk-1/restore"),
    ]


async def test_a_firmware_without_the_automatic_backups_sends_writes_to_cmd_backup(older):
    client = (await _adapter())._client

    # No list read first: each write learns from its own -1600.
    await client.delete_controller_backup("bk-1")
    await client.restore_controller_backup("bk-1")

    assert [(w[0], w[1]) for w in older.writes] == [
        ("DELETE", FILE),
        ("DELETE", "/cmd/backup/bk-1"),
        ("POST", RESTORE),
        ("POST", "/cmd/backup/bk-1/restore"),
    ]


async def test_a_backups_bytes_never_reach_the_log(fake, caplog):
    caplog.set_level(logging.DEBUG)
    client = (await _adapter())._client

    assert await client.download_controller_backup(NAME) == BYTES

    assert "fake-omada-backup" not in caplog.text
