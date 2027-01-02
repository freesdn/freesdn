# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What the firmware pages may send, and the answer they get. Over HTTP, real PostgreSQL.

E1676: a new upgrade job, and one tried again, answered 500 after it was stored. E1679: the
catalogue and the schedules took values nobody can use, and an upload showed the folder of
the server.
"""

from __future__ import annotations

import asyncio
import os
import threading
from hashlib import sha256
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.api.v1.endpoints import firmware as firmware_api
from app.core.dependencies import CurrentUser, get_current_active_user
from app.core.middleware import setup_exception_handlers
from app.db import get_session
from app.models.core import Site
from app.models.devices import Device
from app.models.firmware import FirmwareImage, FirmwareSchedule, FirmwareUpgradeJob
from app.services import firmware as firmware_service
from tests.account_helpers import account, organization

IMAGE = {"vendor": "MikroTik", "model": "CCR2004", "version": "7.16.1"}


@pytest.fixture
async def page(db_session, monkeypatch: pytest.MonkeyPatch, tmp_path) -> Any:
    db = db_session
    org, other = await organization(db), await organization(db)
    sites, devices = [], []
    for owner in (org, org, other):
        site = Site(id=uuid4(), organization_id=owner.id, name="Lab", slug=uuid4().hex)
        db.add(site)
        await db.flush()
        device = Device(id=uuid4(), site_id=site.id, name="AP", device_type="access_point")
        db.add(device)
        sites.append(site.id)
        devices.append(device.id)
    user = await account(db, org, "org_admin")
    await db.commit()
    monkeypatch.setattr(firmware_service, "FIRMWARE_DIR", tmp_path)

    app = FastAPI()
    setup_exception_handlers(app)
    app.include_router(firmware_api.router, prefix="/firmware")

    async def session() -> Any:
        yield db

    app.dependency_overrides[get_session] = session
    app.dependency_overrides[get_current_active_user] = lambda: CurrentUser(user, ["*"])
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield SimpleNamespace(
            db=db, org_id=org.id, sites=sites, devices=devices, client=client, folder=tmp_path
        )


def _said(answer: Any) -> str:
    error = answer.json()["error"]
    return " ".join([str(error["message"]), *(d["message"] for d in error.get("details") or [])])


# --- E1676 ---


async def test_an_upgrade_job_is_answered_with_its_reason(page) -> None:
    """E1676: the job was stored as failed, and the page got 500 without the reason."""
    device = str(page.devices[0])
    made = await page.client.post("/firmware/jobs", json={"device_ids": [device]})
    assert made.status_code == 201, made.text
    again = await page.client.post(f"/firmware/jobs/{made.json()['id']}/retry")
    assert again.status_code == 200, again.text
    assert again.json()["id"] != made.json()["id"]
    for job in (made.json(), again.json()):
        assert (job["status"], job["device_ids"]) == ("failed", [device])
        assert job["error_message"] == firmware_service.CATALOG_EXECUTION_UNAVAILABLE
        assert job["devices"][0]["operation_attempted"] is False
        assert job["updated_at"]
        read = await page.client.get(f"/firmware/jobs/{job['id']}")
        assert read.json() == job


async def test_a_job_still_takes_only_what_is_the_callers(page) -> None:
    """E1679: the check of a job is now that of a schedule too, and it stays as it was."""
    for body, said in (
        ({"device_ids": [str(page.devices[2])]}, "Device not found"),
        ({"device_ids": [str(page.devices[0])], "site_id": str(page.sites[2])}, "Site not found"),
        ({"device_ids": [str(page.devices[0])], "site_id": str(page.sites[1])}, "Device not found"),
    ):
        answer = await page.client.post("/firmware/jobs", json=body)
        assert (answer.status_code, _said(answer)) == (404, said)
    assert await page.db.scalar(select(FirmwareUpgradeJob.id)) is None


# --- E1679: the catalogue ---


@pytest.mark.parametrize(
    "wrong",
    [
        {"vendor": ""},
        {"model": "  "},
        {"version": ""},
        {"release_type": ""},
        {"download_url": "file:///etc/passwd"},
        {"release_notes_url": "javascript:alert(1)"},
        {"download_url": "https:///no-host"},
        {"checksum_md5": "abc"},
        {"checksum_sha256": "z" * 64},
    ],
    ids=str,
)
async def test_the_catalogue_refuses_what_nobody_can_use(page, wrong: dict[str, str]) -> None:
    """E1679."""
    answer = await page.client.post("/firmware/", json={**IMAGE, **wrong})
    assert answer.status_code == 422, answer.text
    assert await page.db.scalar(select(FirmwareImage.id)) is None


async def test_one_version_is_in_the_catalogue_once(page) -> None:
    """E1679: also when it is written another way, and when the second one is a file."""
    whole = {
        **IMAGE,
        "release_type": "hotfix",
        "release_notes_url": "https://vendor.example/notes",
        "download_url": "http://192.0.2.7/ccr.npk",
        "checksum_md5": "A" * 32,
        "checksum_sha256": "b" * 64,
    }
    first = await page.client.post("/firmware/", json=whole)
    assert first.status_code == 201, first.text
    assert {key: first.json()[key] for key in whole} == whole

    second = await page.client.post("/firmware/", json={**IMAGE, "vendor": " mikrotik"})
    assert second.status_code == 409, second.text
    assert "is in the catalogue already" in _said(second)
    file = {"file": ("ccr.npk", b"bytes")}
    second = await page.client.post("/firmware/upload", params=IMAGE, files=file)
    assert second.status_code == 409, second.text
    assert list(page.folder.iterdir()) == []

    next_one = {**IMAGE, "version": "7.16.2"}
    assert (await page.client.post("/firmware/", json=next_one)).status_code == 201


async def test_an_upload_needs_its_fields_and_shows_no_folder(page) -> None:
    """E1679: a blank vendor answered 500, and the reply had the path on the server."""
    file = {"file": ("ccr.npk", b"bytes")}
    for wrong in ({"vendor": ""}, {"model": " "}, {"release_type": "odd"}, {"version": "/"}):
        params = {**IMAGE, **wrong}
        answer = await page.client.post("/firmware/upload", params=params, files=file)
        assert answer.status_code == 422, answer.text
    empty = {"file": ("ccr.npk", b"")}
    answer = await page.client.post("/firmware/upload", params=IMAGE, files=empty)
    assert (answer.status_code, "empty" in _said(answer)) == (422, True), answer.text
    assert list(page.folder.iterdir()) == []

    made = await page.client.post("/firmware/upload", params=IMAGE, files=file)
    assert made.status_code == 201, made.text
    [stored] = page.folder.iterdir()
    assert made.json()["file_path"] == stored.name
    # The file itself is kept, with its size and its checksum (E1911).
    assert stored.read_bytes() == b"bytes"
    assert made.json()["file_size_bytes"] == 5
    assert made.json()["checksum_sha256"] == sha256(b"bytes").hexdigest()
    assert str(page.folder) not in (await page.client.get("/firmware/")).text
    # The record keeps the whole path: with it the file is found, and deleted.
    assert (await page.client.delete(f"/firmware/{made.json()['id']}")).status_code == 204
    assert list(page.folder.iterdir()) == []


async def test_an_entry_that_is_not_made_leaves_no_file(page, monkeypatch) -> None:
    """E1917: up to 500 MB that no entry names and nothing ever removes."""
    save, asked = page.db.commit, []

    async def commit() -> None:
        asked.append(len(list(page.folder.iterdir())))
        if len(asked) == 2:
            raise RuntimeError("the database is gone")
        await save()

    monkeypatch.setattr(page.db, "commit", commit)
    file = {"file": ("ccr.npk", b"bytes")}
    answer = await page.client.post("/firmware/upload", params=IMAGE, files=file)
    assert (answer.status_code, asked) == (500, [0, 1]), answer.text
    assert list(page.folder.iterdir()) == []


async def _entries(page) -> list[str]:
    return list((await page.db.scalars(select(FirmwareImage.file_path))).all())


async def test_an_entry_whose_saving_got_no_answer_keeps_its_file(page, monkeypatch) -> None:
    """E1926: the database had stored it. The entry then named a file that was gone."""
    save, asked = page.db.commit, []

    async def commit() -> None:
        asked.append(await save())
        if len(asked) == 2:
            raise ConnectionError("no answer")

    monkeypatch.setattr(page.db, "commit", commit)
    file = {"file": ("ccr.npk", b"bytes")}
    answer = await page.client.post("/firmware/upload", params=IMAGE, files=file)
    assert answer.status_code == 500, answer.text
    assert [str(path) for path in page.folder.iterdir()] == await _entries(page) != []


@pytest.mark.parametrize("during", ["the check of the file", "the saving"])
async def test_an_upload_that_is_broken_off_is_finished(page, monkeypatch, during: str) -> None:
    """E1926: else an entry stays without its file, or 500 MB without an entry."""
    there, on = asyncio.Event(), threading.Event()
    loop, save, sync = asyncio.get_running_loop(), page.db.commit, os.fsync

    def reach() -> None:
        loop.call_soon_threadsafe(there.set)
        assert on.wait(20)

    async def commit() -> None:
        await save()
        await asyncio.to_thread(reach)

    if during == "the saving":
        monkeypatch.setattr(page.db, "commit", commit)
    else:
        monkeypatch.setattr(os, "fsync", lambda file: (sync(file), reach()))
    received = page.folder / "incoming-form-x"
    received.write_bytes(b"bytes")
    work = asyncio.create_task(
        firmware_service.PersistentFirmwareService.upload_firmware(
            page.db, received, "ccr.npk", organization_id=page.org_id, **IMAGE
        )
    )
    await asyncio.wait_for(there.wait(), 10)
    work.cancel()
    await asyncio.sleep(0.1)
    on.set()
    with pytest.raises(asyncio.CancelledError):
        await work
    await asyncio.sleep(0.2)
    assert [str(path) for path in page.folder.iterdir()] == await _entries(page) != []


async def test_an_old_entry_is_read_and_edited(page) -> None:
    """E1679: what was stored before the check does not fail a read or another edit."""
    old = FirmwareImage(
        vendor="",
        model="",
        version="",
        organization_id=page.org_id,
        release_notes_url="javascript:alert(1)",
        checksum_md5="abc",
    )
    page.db.add(old)
    await page.db.commit()
    url = f"/firmware/{old.id}"
    assert (await page.client.get(url)).status_code == 200
    saved = await page.client.put(url, json={"description": "Old"})
    assert (saved.status_code, saved.json()["description"]) == (200, "Old")
    refused = await page.client.put(url, json={"download_url": "javascript:alert(2)"})
    assert refused.status_code == 422, refused.text


# --- E1679: the schedules ---


async def test_a_schedule_refuses_what_no_run_can_use(page) -> None:
    """E1679: a null name was dropped with "saved", the others were stored."""
    row = FirmwareSchedule(
        name="Sunday",
        organization_id=page.org_id,
        site_id=page.sites[0],
        device_ids=[str(page.devices[0])],
        is_enabled=False,
        batch_size=-5,
    )
    page.db.add(row)
    await page.db.commit()
    url = f"/firmware/schedules/{row.id}"
    for wrong, status in (
        ({"name": None}, 422),
        ({"name": " "}, 422),
        ({"batch_size": -5}, 422),
        ({"max_concurrent": 0}, 422),
        ({"delay_between_batches": -1}, 422),
        ({"timezone": "Mars/Base"}, 422),
        ({"time_of_day": "25:00"}, 422),
        ({"time_of_day": "at night"}, 422),
        ({"day_of_week": 7}, 422),
        ({"day_of_month": 32}, 422),
        ({"site_id": str(page.sites[2])}, 404),
        ({"device_ids": [str(page.devices[2])]}, 404),
        ({"device_ids": [str(page.devices[1])]}, 404),
    ):
        answer = await page.client.put(url, json=wrong)
        assert answer.status_code == status, (wrong, answer.text)
    new = await page.client.post(
        "/firmware/schedules", json={"name": "New", "site_id": str(page.sites[2])}
    )
    assert (new.status_code, _said(new)) == (404, "Site not found")

    timed = {"timezone": " Europe/Berlin ", "time_of_day": "2:30:00", "day_of_month": 31}
    saved = await page.client.put(url, json=timed)
    assert saved.status_code == 200, saved.text
    kept = {k: saved.json()[k] for k in timed}
    assert kept == {"timezone": "Europe/Berlin", "time_of_day": "02:30", "day_of_month": 31}

    # Another site, and none of the devices of the old one (E1736).
    moved = {"site_id": str(page.sites[1]), "device_ids": []}
    saved = await page.client.put(url, json=moved)
    assert saved.status_code == 200, saved.text
    assert (saved.json()["site_id"], saved.json()["device_ids"]) == (moved["site_id"], [])
    back = {"site_id": str(page.sites[0]), "device_ids": [str(page.devices[0])]}
    assert (await page.client.put(url, json=back)).status_code == 200

    # The odd batch size that is stored is no reason to refuse another change, and neither is
    # a device that is gone by now.
    await page.db.delete(await page.db.get(Device, page.devices[0]))
    await page.db.commit()
    same = {
        "name": "Monday",
        "site_id": str(page.sites[0]),
        "device_ids": [str(page.devices[0])],
    }
    saved = await page.client.put(url, json=same)
    assert saved.status_code == 200, saved.text
    assert (saved.json()["name"], saved.json()["batch_size"]) == ("Monday", -5)
