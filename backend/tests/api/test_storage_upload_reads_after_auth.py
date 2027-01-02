# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A Proxmox ISO upload is read only once its caller is authenticated.

Release gate 20: the web edge capped every body at 50 MB, below any real ISO, and the
upload route could not be let past it: declared with File and Form parameters, its
body was parsed, and the ISO spooled to disk, before authentication ran. The route
now reads its form itself, after its dependencies.
"""

from __future__ import annotations

import errno
import io
import os
import pathlib
import shutil
import tempfile
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI, HTTPException
from starlette.requests import ClientDisconnect, Request

from app.core.config import settings
from app.core.dependencies import CurrentUser, get_current_active_user
from app.core.upload_form import read_upload_form
from app.models.core import User
from app.modules.hypervisor import api
from app.services.hypervisor_storage_operations import HypervisorStorageOperationService

DIGEST = "a" * 64
FIELDS = {
    "content": "iso",
    "size": "4",
    "request_id": str(uuid4()),
    "expected_digest": DIGEST,
    "force": "false",
    "confirmed": "true",
}


class _Session:
    """The request's session: it records when its transaction was ended."""

    def __init__(self, events: list[str]) -> None:
        self.events = events

    async def commit(self) -> None:
        self.events.append("commit")


#: The real check, before the stand-in below replaces it in each test.
_REAL_CHECK_TARGET = getattr(HypervisorStorageOperationService, "check_target", None)


@pytest.fixture(autouse=True)
def checked(monkeypatch) -> list[object]:
    """The controllers whose target check ran (its database read is not these tests')."""
    seen: list[object] = []

    async def _check(self, controller_id):
        seen.append(controller_id)

    monkeypatch.setattr(HypervisorStorageOperationService, "check_target", _check, raising=False)
    return seen


@pytest.fixture(autouse=True)
def _upload_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "PROXMOX_UPLOAD_DIR", str(tmp_path / "uploads"))
    return tmp_path / "uploads" / "reviewed-v1"


def _app(auth, events: list[str] | None = None) -> FastAPI:
    app = FastAPI()
    app.include_router(api.router, prefix="/hypervisor")
    app.dependency_overrides[get_current_active_user] = auth
    session = _Session(events if events is not None else [])

    async def _db():
        yield session

    app.dependency_overrides[api.get_db] = _db
    return app


def _url() -> str:
    return f"/hypervisor/controllers/{uuid4()}/nodes/pve1/storage/local/upload"


async def _admin():
    return CurrentUser(
        User(id=uuid4(), organization_id=uuid4(), role="org_admin"), ["*"], scoped=False
    )


async def test_an_unauthenticated_upload_is_refused_before_its_body_is_read():
    async def _nobody():
        raise HTTPException(401, detail="Not authenticated")

    read: list[int] = []

    async def _body():
        read.append(1)
        yield (
            b'--x\r\nContent-Disposition: form-data; name="file"; filename="a.iso"\r\n'
            b"Content-Type: application/octet-stream\r\n\r\n" + b"0" * 65536 + b"\r\n--x--\r\n"
        )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=_app(_nobody)), base_url="http://test"
    ) as client:
        response = await client.post(
            _url(), content=_body(), headers={"content-type": "multipart/form-data; boundary=x"}
        )

    assert response.status_code == 401
    assert read == []


async def test_an_upload_reaches_the_review_with_its_fields_and_file(monkeypatch):
    seen = {}

    async def _submit(self, controller_id, node, storage, body, file):
        seen.update(body=body, data=await file.read(), node=node, storage=storage)
        raise HTTPException(418, detail="stop here")

    monkeypatch.setattr(HypervisorStorageOperationService, "submit", _submit)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=_app(_admin)), base_url="http://test"
    ) as client:
        response = await client.post(
            _url(), data=FIELDS, files={"file": ("debian.iso", io.BytesIO(b"ISO!"))}
        )

    assert response.status_code == 418
    body = seen["body"]
    assert (body.action, body.filename, body.content, body.size) == (
        "upload",
        "debian.iso",
        "iso",
        4,
    )
    assert (body.expected_digest, body.force, body.confirmed) == (DIGEST, False, True)
    assert str(body.request_id) == FIELDS["request_id"]
    assert (seen["data"], seen["node"], seen["storage"]) == (b"ISO!", "pve1", "local")


@pytest.mark.parametrize(
    "field,value",
    [
        ("expected_digest", "not-a-digest"),
        ("content", "qcow2"),
        ("size", "0"),
        ("size", str(4 * 1024**3 + 1)),
        ("request_id", "nope"),
    ],
)
async def test_a_malformed_field_is_refused_as_before(field, value, monkeypatch):
    async def _never(*_args, **_kwargs):
        raise AssertionError("a malformed upload reached the review")

    monkeypatch.setattr(HypervisorStorageOperationService, "submit", _never)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=_app(_admin)), base_url="http://test"
    ) as client:
        response = await client.post(
            _url(),
            data={**FIELDS, field: value},
            files={"file": ("debian.iso", io.BytesIO(b"ISO!"))},
        )

    assert response.status_code == 422
    assert [e["loc"] for e in response.json()["detail"]] == [["body", field]]


async def test_an_upload_without_a_file_is_refused(monkeypatch):
    monkeypatch.setattr(HypervisorStorageOperationService, "submit", None)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=_app(_admin)), base_url="http://test"
    ) as client:
        response = await client.post(_url(), data=FIELDS, files={"other": ("x", b"x")})

    assert response.status_code == 422
    assert [e["loc"] for e in response.json()["detail"]] == [["body", "file"]]


async def test_a_field_sent_twice_is_refused(monkeypatch):
    """A repeated field took its last value: a size of 5 then 4 reached the review
    as 4."""

    async def _never(*_args, **_kwargs):
        raise AssertionError("an upload with a repeated field reached the review")

    monkeypatch.setattr(HypervisorStorageOperationService, "submit", _never)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=_app(_admin)), base_url="http://test"
    ) as client:
        response = await client.post(
            _url(),
            data={**FIELDS, "size": ["5", "4"]},
            files={"file": ("debian.iso", io.BytesIO(b"ISO!"))},
        )

    assert response.status_code == 422
    assert [(e["type"], e["loc"]) for e in response.json()["detail"]] == [
        ("duplicate", ["body", "size"])
    ]


async def test_a_file_sent_as_text_is_not_reported_missing(monkeypatch):
    monkeypatch.setattr(HypervisorStorageOperationService, "submit", None)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=_app(_admin)), base_url="http://test"
    ) as client:
        response = await client.post(
            _url(), data={**FIELDS, "file": "debian.iso"}, files={"other": ("x", b"x")}
        )

    assert response.status_code == 422
    assert [(e["type"], e["loc"]) for e in response.json()["detail"]] == [
        ("file_type", ["body", "file"])
    ]


async def test_the_callers_transaction_ends_before_the_body_is_read(monkeypatch):
    """PgBouncer ends a transaction idle for five minutes: a slow upload held one."""
    events: list[str] = []

    async def _submit(self, controller_id, node, storage, body, file):
        raise HTTPException(418, detail="stop here")

    async def _body():
        events.append("body")
        yield (
            b'--x\r\nContent-Disposition: form-data; name="file"; filename="a.iso"\r\n'
            b"Content-Type: application/octet-stream\r\n\r\nISO!\r\n--x--\r\n"
        )

    monkeypatch.setattr(HypervisorStorageOperationService, "submit", _submit)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=_app(_admin, events)), base_url="http://test"
    ) as client:
        await client.post(
            _url(),
            content=_body(),
            headers={"content-type": "multipart/form-data; boundary=x", "content-length": "128"},
        )

    assert events == ["commit", "body"]


async def test_a_large_file_is_written_to_the_upload_volume_not_the_temp_dir(
    _upload_dir, monkeypatch
):
    """The API container's temp dir is a tmpfs counted against its memory limit."""
    seen = {}
    data = b"\x01" * (3 * 1024**2)  # past Starlette's 1 MiB in-memory spool

    async def _submit(self, controller_id, node, storage, body, file):
        seen.update(name=pathlib.Path(file.file.name), data=await file.read())
        seen["listed"] = sorted(p.name.startswith("incoming-form-") for p in _upload_dir.iterdir())
        raise HTTPException(418, detail="stop here")

    monkeypatch.setattr(HypervisorStorageOperationService, "submit", _submit)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=_app(_admin)), base_url="http://test"
    ) as client:
        response = await client.post(
            _url(),
            data={**FIELDS, "size": str(len(data))},
            files={"file": ("debian.iso", io.BytesIO(data))},
        )

    assert response.status_code == 418
    assert seen["name"].parent == _upload_dir
    assert seen["name"].parent != pathlib.Path(tempfile.gettempdir())
    assert seen["data"] == data
    assert seen["listed"] == [True]
    assert list(_upload_dir.iterdir()) == []  # removed once the request is done


async def test_a_body_the_volume_cannot_hold_is_refused_before_it_is_read(monkeypatch):
    read: list[int] = []

    async def _body():
        read.append(1)
        yield b"--x--\r\n"

    class _Usage:  # a 3 GiB upload (within the body limit) needs 6 GiB and its reserve
        free = 5 * 1024**3

    monkeypatch.setattr(shutil, "disk_usage", lambda _path: _Usage)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=_app(_admin)), base_url="http://test"
    ) as client:
        response = await client.post(
            _url(),
            content=_body(),
            headers={
                "content-type": "multipart/form-data; boundary=x",
                "content-length": str(3 * 1024**3),
            },
        )

    assert response.status_code == 507
    assert read == []


async def test_a_missing_file_and_a_malformed_field_are_reported_together(monkeypatch):
    monkeypatch.setattr(HypervisorStorageOperationService, "submit", None)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=_app(_admin)), base_url="http://test"
    ) as client:
        response = await client.post(
            _url(), data={**FIELDS, "size": "0"}, files={"other": ("x", b"x")}
        )

    assert response.status_code == 422
    assert [e["loc"] for e in response.json()["detail"]] == [["body", "file"], ["body", "size"]]


async def test_a_body_that_is_not_a_form_reports_every_field_missing(monkeypatch):
    monkeypatch.setattr(HypervisorStorageOperationService, "submit", None)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=_app(_admin)), base_url="http://test"
    ) as client:
        response = await client.post(_url(), json={"file": "x"})

    assert response.status_code == 422
    assert ["body", "file"] in [e["loc"] for e in response.json()["detail"]]
    assert ["body", "size"] in [e["loc"] for e in response.json()["detail"]]


async def test_a_form_without_a_boundary_is_a_bad_request(monkeypatch):
    monkeypatch.setattr(HypervisorStorageOperationService, "submit", None)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=_app(_admin)), base_url="http://test"
    ) as client:
        response = await client.post(
            _url(), content=b"x", headers={"content-type": "multipart/form-data"}
        )

    assert response.status_code == 400


_PART = (
    b'--x\r\nContent-Disposition: form-data; name="file"; filename="a.iso"\r\n'
    b"Content-Type: application/octet-stream\r\n\r\n"
)


async def test_an_upload_cut_off_midway_leaves_no_file_on_the_volume(_upload_dir, monkeypatch):
    _upload_dir.mkdir(parents=True, mode=0o700)
    # Held here, the files outlive the parser: only closing one removes it.
    made: list = []
    real = tempfile.NamedTemporaryFile

    def _record(**kwargs):
        made.append(real(**kwargs))
        return made[-1]

    monkeypatch.setattr(tempfile, "NamedTemporaryFile", _record)
    messages = [
        {"type": "http.request", "body": _PART + b"0" * (2 * 1024**2), "more_body": True},
        {"type": "http.disconnect"},
    ]

    async def _receive():
        return messages.pop(0)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/",
        "query_string": b"",
        "headers": [(b"content-type", b"multipart/form-data; boundary=x")],
    }
    with pytest.raises(ClientDisconnect):
        await read_upload_form(Request(scope, _receive), str(_upload_dir))

    assert len(made) == 1 and made[0].closed
    assert list(_upload_dir.iterdir()) == []


async def test_a_full_volume_is_insufficient_storage_and_leaves_no_file(_upload_dir, monkeypatch):
    made = tempfile.NamedTemporaryFile

    class _Full:
        def __init__(self, **kwargs):
            self.inner = made(**kwargs)
            self.name = self.inner.name

        def write(self, _data):
            raise OSError(errno.ENOSPC, "No space left on device")

        def close(self):
            self.inner.close()

    monkeypatch.setattr(tempfile, "NamedTemporaryFile", _Full)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=_app(_admin)), base_url="http://test"
    ) as client:
        response = await client.post(
            _url(), data=FIELDS, files={"file": ("debian.iso", io.BytesIO(b"ISO!"))}
        )

    assert response.status_code == 507
    assert list(_upload_dir.iterdir()) == []


async def test_a_file_a_stopped_worker_left_is_removed_by_the_next_upload(_upload_dir, monkeypatch):
    _upload_dir.mkdir(parents=True, mode=0o700)
    left = _upload_dir / "incoming-form-left"
    fresh = _upload_dir / "incoming-fresh"
    kept = _upload_dir / "0b7e.sha256"
    for path in (left, fresh, kept):
        path.write_bytes(b"x")
    two_days_ago = 1_000_000_000
    os.utime(left, (two_days_ago, two_days_ago))
    os.utime(kept, (two_days_ago, two_days_ago))
    monkeypatch.setattr(HypervisorStorageOperationService, "submit", None)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=_app(_admin)), base_url="http://test"
    ) as client:
        await client.post(_url(), data=FIELDS, files={"other": ("x", b"x")})

    assert sorted(p.name for p in _upload_dir.iterdir()) == [kept.name, fresh.name]




async def test_a_body_of_unknown_length_is_refused_before_it_is_read(checked):
    """Sent in chunks, its size could not be checked against the volume, and the
    parser filled the volume before the copy found it too small."""
    read: list[int] = []

    async def _body():
        read.append(1)
        yield b"--x--\r\n"

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=_app(_admin)), base_url="http://test"
    ) as client:
        response = await client.post(
            _url(), content=_body(), headers={"content-type": "multipart/form-data; boundary=x"}
        )

    assert response.status_code == 411
    assert read == [] and checked == []


async def test_a_controller_out_of_reach_is_refused_before_the_body_is_read(monkeypatch):
    """A site-limited admin naming a controller they cannot reach had the whole file
    read and stored before the refusal."""
    read: list[int] = []

    async def _body():
        read.append(1)
        yield b"--x--\r\n"

    async def _not_yours(self, controller_id):
        raise HTTPException(404, detail="site not found")

    monkeypatch.setattr(HypervisorStorageOperationService, "check_target", _not_yours)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=_app(_admin)), base_url="http://test"
    ) as client:
        response = await client.post(
            _url(),
            content=_body(),
            headers={"content-type": "multipart/form-data; boundary=x", "content-length": "9"},
        )

    assert response.status_code == 404
    assert read == []


async def test_the_target_check_is_the_reviews(monkeypatch):
    """The check run before the body: the role, read-only mode, the controller and its
    site's grant."""
    from types import SimpleNamespace

    from app.services import hypervisor_storage_operations as ops_module

    real = _REAL_CHECK_TARGET
    assert real is not None
    service = object.__new__(HypervisorStorageOperationService)
    site = SimpleNamespace(id=uuid4())
    targets: list[object] = []

    async def _target(controller_id):
        targets.append(controller_id)
        return object(), site

    service.ops = SimpleNamespace(
        user=SimpleNamespace(is_scoped=False, has_min_role=lambda _role: True),
        staging=SimpleNamespace(is_read_only=lambda: False),
        _target=_target,
    )
    granted: list[object] = []

    def _no_grant(site_id, *, detail):
        granted.append(site_id)
        raise HTTPException(404, detail=detail)

    monkeypatch.setattr(ops_module, "assert_site_access_for_request", _no_grant)
    controller = uuid4()
    with pytest.raises(HTTPException) as refused:
        await real(service, controller)
    assert refused.value.status_code == 404
    assert targets == [controller] and granted == [site.id]

    service.ops.staging = SimpleNamespace(is_read_only=lambda: True)
    with pytest.raises(HTTPException) as read_only:
        await real(service, controller)
    assert read_only.value.status_code == 403
    assert targets == [controller]  # refused before the controller is read


# SORT row 113: each upload checked the volume's free space alone, so two at once both
# passed and filled it mid-upload. A running upload holds what it may write.


def _free(monkeypatch, free: int) -> None:
    class _Usage:
        pass

    _Usage.free = free  # type: ignore[attr-defined]
    monkeypatch.setattr(shutil, "disk_usage", lambda _path: _Usage)


def test_a_reservation_is_counted_until_it_is_released(monkeypatch):
    from app.services import hypervisor_upload_blobs as blobs

    root = blobs._root()
    _free(monkeypatch, 150)
    first = blobs.reserve(root, 100)
    assert first is not None
    assert blobs.reserve(root, 100) is None  # 150 free, 100 of it held
    first.release()
    second = blobs.reserve(root, 100)
    assert second is not None
    second.release()


def test_a_reservation_whose_file_cannot_be_removed_still_lets_go(monkeypatch):
    """12-18 review: an unlink refused skipped the close, so the lock was held until the
    process ended, and the error replaced the request's answer. The release now never
    raises, and the space is free again."""
    from app.services import hypervisor_upload_blobs as blobs

    root = blobs._root()
    _free(monkeypatch, 150)
    held = blobs.reserve(root, 100)
    assert held is not None
    real_unlink = os.unlink

    def _refused(path, *args, **kwargs):
        raise PermissionError(errno.EROFS, "read-only file system")

    monkeypatch.setattr(blobs.os, "unlink", _refused)
    held.release()
    held.release()
    monkeypatch.setattr(blobs.os, "unlink", real_unlink)

    again = blobs.reserve(root, 100)
    assert again is not None
    again.release()


async def test_a_request_cancelled_while_its_space_is_held_lets_it_go(monkeypatch):
    """12-18 review: a request cancelled while its reservation was being taken left the
    thread's reservation held, and every later upload was refused as if it ran."""
    import asyncio
    import threading

    from app.services import hypervisor_upload_blobs as blobs

    root = blobs._root()
    _free(monkeypatch, 150)
    taking = threading.Event()
    go_on = threading.Event()
    real_reserve = blobs.reserve

    def _slow_reserve(where, need):
        taking.set()
        go_on.wait(10)
        return real_reserve(where, need)

    monkeypatch.setattr(blobs, "reserve", _slow_reserve)
    request = asyncio.create_task(blobs.hold(root, 100))
    while not taking.is_set():
        await asyncio.sleep(0.01)
    request.cancel()
    go_on.set()
    with pytest.raises(asyncio.CancelledError):
        await request
    for _ in range(200):
        await asyncio.sleep(0.01)
        if not [p for p in blobs.reservations(root).iterdir() if p.name != ".lock"]:
            break

    monkeypatch.setattr(blobs, "reserve", real_reserve)
    again = blobs.reserve(root, 100)
    assert again is not None
    again.release()


def test_a_reservation_left_by_a_stopped_upload_is_removed(monkeypatch):
    from app.services import hypervisor_upload_blobs as blobs

    root = blobs._root()
    stale = blobs.reservations(root) / "reserve-1000-abandoned"
    stale.write_bytes(b"")  # nothing holds its lock: its process is gone
    _free(monkeypatch, 150)

    held = blobs.reserve(root, 100)

    assert held is not None
    assert not stale.exists()
    held.release()
    assert [p.name for p in blobs.reservations(root).iterdir() if p.name != ".lock"] == []


def test_a_reservation_ended_while_it_is_scanned_is_passed_over(monkeypatch):
    """12-18 review (Medium): a scan opened a reservation just before its upload removed
    and closed it, took the then free lock, and its unlink of the path already gone
    failed the incoming upload."""
    from app.services import hypervisor_upload_blobs as blobs

    root = blobs._root()
    _free(monkeypatch, 300)
    ending = blobs.reserve(root, 100)
    assert ending is not None
    real_open = os.open

    def _ended_after_the_open(path, flags, *args, **kwargs):
        fd = real_open(path, flags, *args, **kwargs)
        if str(path) == ending._path:
            ending.release()  # its upload ends between the scan's open and its lock
        return fd

    monkeypatch.setattr(blobs.os, "open", _ended_after_the_open)
    incoming = blobs.reserve(root, 100)
    monkeypatch.setattr(blobs.os, "open", real_open)

    assert incoming is not None
    incoming.release()


async def test_a_second_upload_while_the_first_runs_is_refused(monkeypatch):
    import asyncio

    from app.services import hypervisor_upload_blobs as blobs

    entered = asyncio.Event()
    finish = asyncio.Event()

    async def _submit(self, controller_id, node, storage, body, file):
        entered.set()
        await finish.wait()
        raise HTTPException(418, detail="stop here")

    monkeypatch.setattr(HypervisorStorageOperationService, "submit", _submit)
    files = {"file": ("debian.iso", io.BytesIO(b"ISO!"))}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=_app(_admin)), base_url="http://test"
    ) as client:
        # Room for one upload and its reserve, not two.
        probe = client.build_request("POST", _url(), data=FIELDS, files=files)
        need = 2 * int(probe.headers["content-length"]) + blobs.RESERVE_BYTES
        _free(monkeypatch, need + need // 2)

        first = asyncio.ensure_future(
            client.post(_url(), data=FIELDS, files={"file": ("a.iso", io.BytesIO(b"ISO!"))})
        )
        try:
            await asyncio.wait_for(entered.wait(), 10)
            # Bounded: one let through waits for the first to finish (before the fix).
            second = await asyncio.wait_for(
                client.post(_url(), data=FIELDS, files={"file": ("b.iso", io.BytesIO(b"ISO!"))}),
                10,
            )
        finally:
            finish.set()
        first_response = await asyncio.wait_for(first, 10)
        third_response = await client.post(
            _url(), data=FIELDS, files={"file": ("c.iso", io.BytesIO(b"ISO!"))}
        )

    assert second.status_code == 507
    assert first_response.status_code == 418
    assert third_response.status_code == 418  # the first's hold ended with its request
    where = blobs.reservations(blobs._root())
    assert [p.name for p in where.iterdir() if p.name != ".lock"] == []


async def test_the_transaction_ends_before_the_volume_is_reserved(monkeypatch):
    """12-18 review (Medium): the reservation's lock was awaited with the target check's
    transaction open, holding its connection and the controller's and site's locks."""
    from app.services import hypervisor_upload_blobs as blobs

    events: list[str] = []
    real_hold = blobs.hold

    async def _hold(root, needed):
        events.append("hold")
        return await real_hold(root, needed)

    async def _submit(self, controller_id, node, storage, body, file):
        raise HTTPException(418, detail="stop here")

    monkeypatch.setattr(blobs, "hold", _hold)
    monkeypatch.setattr(HypervisorStorageOperationService, "submit", _submit)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=_app(_admin, events)), base_url="http://test"
    ) as client:
        await client.post(
            _url(),
            content=(
                b'--x\r\nContent-Disposition: form-data; name="file"; filename="a.iso"\r\n'
                b"Content-Type: application/octet-stream\r\n\r\nISO!\r\n--x--\r\n"
            ),
            headers={"content-type": "multipart/form-data; boundary=x"},
        )

    assert events[:2] == ["commit", "hold"]
