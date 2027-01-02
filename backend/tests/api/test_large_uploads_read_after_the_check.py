# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A firmware image and the backup of a first install: how much is read, when, and to where.

E1910: a backup can have 200 MB, its restore read 64. E1911: an image can have 500 MB, and
was held three times in the memory of the API. The web server let 50 MB of both through. It
may let the whole file through only while the routes check the caller first.

E1915: five more routes had their file read before anybody asked who sent it, 50 MB each.
E1925: and one its JSON, 7 MB, which can take 150 MB once it is parsed.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI, HTTPException
from starlette.datastructures import Headers

from app.api.v1.endpoints import backups as backups_api
from app.api.v1.endpoints import data as data_api
from app.api.v1.endpoints import firmware as firmware_api
from app.api.v1.endpoints import plugins as plugins_api
from app.core.dependencies import CurrentUser, get_current_active_user
from app.core.security_utils import MAX_BACKUP_IMPORT_BYTES
from app.core.upload_form import read_upload_form
from app.db.session import get_session
from app.models.core import User
from app.modules.hypervisor import api as hypervisor_api
from app.services import firmware as firmware_service
from app.setup import api as setup_api

MB = 1024**2
FORM = {"content-type": "multipart/form-data; boundary=x"}
IMAGE = {"vendor": "MikroTik", "model": "CCR2004", "version": "7.16.1"}


def _part(name: str, value: bytes, filename: str = "") -> bytes:
    of_a_file = f'; filename="{filename}"' if filename else ""
    head = f'--x\r\nContent-Disposition: form-data; name="{name}"{of_a_file}\r\n\r\n'
    return head.encode() + value + b"\r\n"


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Any:
    """Both routes, with a stand-in for the database that says who was there first."""
    temp, volume = tmp_path / "tmp", tmp_path / "firmware"
    temp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp))
    monkeypatch.setattr(firmware_service, "FIRMWARE_DIR", volume)
    now = SimpleNamespace(
        administrators=0, order=[], restored=[], temp=temp, volume=volume, user=None
    )

    class Database:
        async def execute(self, _query: Any) -> Any:
            return SimpleNamespace(scalar=lambda: now.administrators)

        async def commit(self) -> None:
            now.order.append("transaction ended")

        rollback = commit

    async def code(supplied: str) -> None:
        if supplied != "right":
            raise HTTPException(403, detail="The setup code is not right")

    async def rebuild(raw: bytes, passphrase: str, org_name: str | None, _service: Any) -> Any:
        now.restored.append((len(raw), passphrase, org_name, list(temp.iterdir())))
        return {"success": True}

    async def database() -> Any:
        yield Database()

    def caller() -> Any:
        if now.user is None:
            raise HTTPException(401, detail="Not authenticated")
        return now.user

    monkeypatch.setattr(setup_api, "verify_setup_code", code)
    monkeypatch.setattr(setup_api, "_rebuild_from_vault", rebuild, raising=False)
    monkeypatch.setattr(
        setup_api, "supplied_setup_code", lambda request: request.headers.get("code", "")
    )
    app = FastAPI()
    app.include_router(setup_api.router)
    app.include_router(firmware_api.router, prefix="/firmware")
    app.include_router(backups_api.router, prefix="/backups")
    app.include_router(data_api.router, prefix="/data")
    app.include_router(plugins_api.router, prefix="/plugins")
    app.include_router(hypervisor_api.router, prefix="/hypervisor")
    app.dependency_overrides[get_session] = database
    app.dependency_overrides[firmware_api.get_session] = database
    app.dependency_overrides[hypervisor_api.get_db] = database
    app.dependency_overrides[get_current_active_user] = caller

    async def send(path: str, *parts: bytes, **more: Any) -> httpx.Response:
        async def body() -> Any:
            for part in (*parts, b"--x--\r\n"):
                now.order.append("read")
                yield part

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            headers = {**FORM, **more.pop("headers", {})}
            return await client.post(path, content=body(), headers=headers, **more)

    now.send = send
    return now


def _vault(size: int = 11) -> tuple[bytes, ...]:
    return (_part("passphrase", b"owned words"), _part("file", b"v" * size, "a.fsdnvault"))


# --- the backup of a first install (E1910) ---


@pytest.mark.parametrize(("administrators", "code"), [(1, "right"), (0, "wrong")])
async def test_a_stranger_has_no_backup_read(world, administrators: int, code: str) -> None:
    world.administrators = administrators
    answer = await world.send("/setup/restore", *_vault(), headers={"code": code})
    assert answer.status_code == 403
    assert (world.order, world.restored) == ([], [])


async def test_a_backup_of_more_than_64_mb_is_restored(world) -> None:
    """All that a backup can have. Its copy in the temp directory, which is memory, is gone
    before the decryption needs it."""
    size = 65 * MB
    answer = await world.send(
        "/setup/restore", *_vault(size), _part("org_name", b""), headers={"code": "right"}
    )
    assert answer.status_code == 200, answer.text
    assert world.restored == [(size, "owned words", None, [])]
    # A slow upload holds no transaction.
    assert world.order.index("transaction ended") < world.order.index("read")


@pytest.mark.parametrize(
    ("size", "headers", "read"),
    [
        (2 * MB + 1, {}, True),  # a little more than the limit
        (4 * MB, {}, True),  # no length given: stopped on the way
        (4 * MB, {"content-length": str(4 * MB)}, False),
    ],
)
async def test_a_backup_that_is_too_large_is_told_the_limit(
    world, monkeypatch, size: int, headers: dict[str, str], read: bool
) -> None:
    monkeypatch.setattr(setup_api, "MAX_BACKUP_IMPORT_BYTES", 2 * MB)
    answer = await world.send("/setup/restore", *_vault(size), headers={"code": "right", **headers})
    assert answer.status_code == 413
    assert "Maximum size is 2 MB" in answer.text
    assert ("read" in world.order, world.restored) == (read, [])
    assert list(world.temp.iterdir()) == []


def test_the_restore_reads_what_a_backup_can_have() -> None:
    from app.services import backup

    assert setup_api.MAX_BACKUP_IMPORT_BYTES == backup.MAX_BACKUP_IMPORT_BYTES
    assert MAX_BACKUP_IMPORT_BYTES == 200 * MB


async def test_a_restore_without_its_fields_is_told_so(world) -> None:
    for parts in ((_part("file", b"v", "a.fsdnvault"),), (_part("passphrase", b"words"),)):
        answer = await world.send("/setup/restore", *parts, headers={"code": "right"})
        assert answer.status_code == 422, answer.text
    assert world.restored == []


# --- a firmware image (E1911) ---


@pytest.mark.parametrize("role", [None, "viewer"])
async def test_a_stranger_has_no_image_read(world, role: str | None) -> None:
    if role:
        world.user = CurrentUser(User(id=uuid4(), organization_id=uuid4(), role=role), ["*"])
    answer = await world.send("/firmware/upload", _part("file", b"i", "a.npk"), params=IMAGE)
    assert answer.status_code == (403 if role else 401)
    assert world.order == []


async def test_an_image_is_written_to_its_volume_as_it_arrives(world, monkeypatch) -> None:
    """In the temp directory, which is memory, and then as a whole in the program, a large
    one ran the API out of its memory."""
    world.user = CurrentUser(User(id=uuid4(), organization_id=uuid4(), role="org_admin"), ["*"])
    seen: dict[str, Any] = {}

    async def keep(_session: Any, received: Path, **_fields: Any) -> Any:
        seen["file"] = (received.parent, received.stat().st_size)
        seen["temp"] = list(world.temp.iterdir())
        raise ValueError("enough")

    async def nothing(*_args: Any) -> None:
        world.order.append("looked for a second entry")

    monkeypatch.setattr(firmware_service.PersistentFirmwareService, "upload_firmware", keep)
    monkeypatch.setattr(firmware_api, "_refuse_a_second_entry", nothing)
    size = 3 * MB
    await world.send("/firmware/upload", _part("file", b"i" * size, "a.npk"), params=IMAGE)
    assert seen == {"file": (world.volume, size), "temp": []}
    assert list(world.volume.iterdir()) == []
    # Asked before the file is read, and once more: another one can have come in meanwhile.
    asked = [index for index, what in enumerate(world.order) if what.startswith("looked")]
    assert len(asked) == 2
    assert asked[0] < world.order.index("transaction ended") < world.order.index("read") < asked[1]


async def test_an_image_that_is_too_large_is_told_the_limit(world, monkeypatch) -> None:
    async def nothing(*_args: Any) -> None:
        return None

    world.user = CurrentUser(User(id=uuid4(), organization_id=uuid4(), role="org_admin"), ["*"])
    monkeypatch.setattr(firmware_api, "MAX_FIRMWARE_UPLOAD_BYTES", MB)
    monkeypatch.setattr(firmware_api, "_refuse_a_second_entry", nothing)
    answer = await world.send(
        "/firmware/upload", _part("file", b"i" * (MB + 1), "a.npk"), params=IMAGE
    )
    assert (answer.status_code, "Maximum size is 1 MB" in answer.text) == (413, True), answer.text
    assert list(world.volume.iterdir()) == []


@pytest.mark.parametrize("told", [True, False])
async def test_an_image_that_the_volume_has_no_room_for_is_not_read(
    world, monkeypatch, told: bool
) -> None:
    """E1917: it was written until the volume was full, for everybody else who writes there."""

    async def nothing(*_args: Any) -> None:
        return None

    world.user = _an("org_admin")
    monkeypatch.setattr(firmware_api, "_refuse_a_second_entry", nothing)
    room = SimpleNamespace(free=100 * MB)
    monkeypatch.setattr(shutil, "disk_usage", lambda _where: room)
    size = {"content-length": str(50 * MB)} if told else {}
    answer = await world.send(
        "/firmware/upload", _part("file", b"i", "a.npk"), params=IMAGE, headers=size
    )
    assert (answer.status_code, "read" in world.order) == (507, False), answer.text
    assert list(world.volume.iterdir()) == []


async def test_a_file_in_the_temp_directory_has_no_name() -> None:
    """E1921: that directory is memory in the container, and a process that was killed left
    its file there until the next start. Without a name it goes with the process."""

    class Told:
        headers = Headers(FORM)

        async def stream(self) -> Any:
            yield _part("file", b"f" * 10, "a.bin")
            yield b"--x--\r\n"

    form = await read_upload_form(Told(), None, limit=MB)  # type: ignore[arg-type]
    file = form["file"]
    assert os.fstat(file.file.fileno()).st_nlink == 0
    assert await file.read() == b"f" * 10
    await form.close()


# --- the uploads of up to 50 MB (E1915) ---

SMALLER = ["/backups/import", "/data/imports", "/data/imports/validate"]
SMALLER += ["/plugins/install", "/plugins/acme/upgrade"]


def _an(role: str) -> CurrentUser:
    return CurrentUser(User(id=uuid4(), organization_id=uuid4(), role=role), ["*"])


@pytest.mark.parametrize("path", SMALLER)
@pytest.mark.parametrize("role", [None, "operator"])
async def test_a_stranger_has_no_file_read(world, path: str, role: str | None) -> None:
    world.user = _an(role) if role else None
    answer = await world.send(path, _part("file", b"f", "a.bin"))
    assert (answer.status_code, world.order) == (403 if role else 401, [])


async def test_a_stranger_has_no_large_json_read(world) -> None:
    """E1925."""
    path = f"/hypervisor/controllers/{uuid4()}/nodes/pve1/qemu/101/agent/file-write"
    answer = await world.send(path, b"[]", headers={"content-type": "application/json"})
    assert (answer.status_code, world.order) == (401, [])


async def test_uploads_that_are_off_read_no_plugin(world, monkeypatch) -> None:
    monkeypatch.setattr(plugins_api.settings, "PLUGIN_ENABLE_UPLOADS", False)
    world.user = _an("super_admin")
    for path in SMALLER[-2:]:
        answer = await world.send(path, _part("file", b"f", "a.zip"))
        assert (answer.status_code, "turned off" in answer.text) == (403, True)
    assert world.order == []


@pytest.mark.parametrize("path", SMALLER)
async def test_who_may_upload_is_told_what_is_wrong(world, path: str) -> None:
    """After the transaction of the check is ended: a slow upload holds no connection."""
    world.user = _an("super_admin")
    missing = await world.send(path, _part("source_format", b"freesdn"))
    assert (missing.status_code, "Field required" in missing.text) == (422, True)
    assert world.order[:2] == ["transaction ended", "read"]
    declared = {"content-length": str(60 * MB)}
    large = await world.send(path, _part("file", b"f", "a.bin"), headers=declared)
    assert (large.status_code, "Maximum size is 50 MB" in large.text) == (413, True)
    assert list(world.temp.iterdir()) == []


async def test_the_fields_of_an_import_arrive(world, monkeypatch) -> None:
    seen: list[Any] = []

    async def look(path: str, source_format: str) -> Any:
        seen.append((Path(path).read_bytes(), source_format))
        return {"is_valid": True, "errors": [], "warnings": [], "preview": {}}

    monkeypatch.setattr(data_api, "DATA_DIR", world.temp / "data")
    monkeypatch.setattr(data_api.Svc, "validate_import_file", look)
    world.user = _an("org_admin")
    file = _part("file", b"a file", "a.json")
    await world.send("/data/imports/validate", file)
    await world.send("/data/imports/validate", file, _part("source_format", b"csv"))
    assert seen == [(b"a file", "freesdn"), (b"a file", "csv")]
