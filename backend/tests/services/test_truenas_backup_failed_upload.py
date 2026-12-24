# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A backup to a TrueNAS whose upload failed leaves nothing there that no record names (E905).

Each backup gets a dataset of its own, made before the upload. When the upload then failed,
the failed backup had no location: deleting it removed the row and left the dataset on the
appliance, listed nowhere. Real PostgreSQL and the real adapter; the appliance's API is a
stand-in.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import select

from app.adapters.exceptions import AdapterError, AdapterTimeoutError
from app.adapters.truenas.adapter import TrueNASAdapter
from app.adapters.truenas.client import TrueNASAPIError
from app.modules.backup.models import Backup, BackupStatus, StorageLocation
from app.services.backup import BackupService, TrueNASStorageBackend
from tests.services import test_backup_empty_database_round_trip as trip

source = trip.source
core_only = trip.core_only
BASE = "tank/owned"


class _Appliance:
    """The datasets of a TrueNAS; ``create`` and ``job`` say how it answers."""

    def __init__(self) -> None:
        self.datasets: set[str] = set()
        self.files: dict[str, bytes] = {}
        self.create: Exception | None = None
        self.makes_it = True
        self.job = "SUCCESS"

    async def create_dataset(self, name: str, *, comments: str | None = None) -> dict[str, Any]:
        if self.makes_it:
            self.datasets.add(name)
        if self.create is not None:
            raise self.create
        return {"id": name}

    async def upload_blob(self, *, dest_path: str, blob: bytes, mode: int | None = None) -> int:
        if self.job == "SUCCESS":
            self.files[dest_path] = blob
        return 7

    async def job_wait(self, job_id: int) -> dict[str, Any]:
        return {"id": job_id, "state": self.job, "error": "[EDQUOT] quota exceeded"}

    async def download_blob(self, path: str) -> bytes:
        return self.files[path]

    async def delete_dataset(self, name: str, *, recursive: bool, force: bool) -> bool:
        self.datasets.remove(name)
        return True


@pytest_asyncio.fixture
async def nas(source: Any, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    api = _Appliance()

    async def _adapter(_backend: Any) -> TrueNASAdapter:
        adapter = TrueNASAdapter(host="nas.lab", api_key="k", verify_ssl=False)
        adapter._transport = "ws"
        adapter._api = api  # type: ignore[assignment]

        async def _nothing_to_close() -> None:
            return None

        monkeypatch.setattr(adapter, "disconnect", _nothing_to_close)
        return adapter

    monkeypatch.setattr(TrueNASStorageBackend, "_adapter", _adapter)
    storage = StorageLocation(
        name="nas",
        organization_id=source.org_id,
        storage_type="truenas",
        config={"controller_id": str(uuid4()), "dataset_path": BASE},
        is_active=True,
    )
    source.db.add(storage)
    await source.db.commit()
    return SimpleNamespace(db=source.db, org_id=source.org_id, api=api, storage_id=storage.id)


async def _back_up(nas: Any) -> Backup:
    return await BackupService(nas.db).create_backup(
        name="to the nas",
        organization_id=nas.org_id,
        storage_type="truenas",
        storage_location_id=nas.storage_id,
        is_encrypted=True,
    )


async def _row(nas: Any) -> Backup:
    return (
        await nas.db.execute(
            select(Backup)
            .where(Backup.organization_id == nas.org_id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()


async def test_deleting_a_backup_whose_upload_failed_removes_its_dataset(nas) -> None:
    """E905: the row went and the dataset stayed."""
    nas.api.job = "FAILED"
    with pytest.raises(AdapterError):
        await _back_up(nas)
    row = await _row(nas)
    assert row.status == BackupStatus.FAILED
    # Nothing is removed from the appliance by itself.
    assert nas.api.datasets == {f"{BASE}/{row.id}"}
    assert str(row.storage_path).startswith(f"{row.id}/")
    assert row.storage_location_id == nas.storage_id

    assert await BackupService(nas.db).delete_backup(row.id) is True

    assert nas.api.datasets == set()
    left = await nas.db.scalars(select(Backup.id).where(Backup.organization_id == nas.org_id))
    assert left.all() == []


async def test_a_dataset_the_appliance_may_have_made_is_named_too(nas) -> None:
    """E905: it was asked for one and the answer never came."""
    nas.api.create = AdapterTimeoutError("no answer")
    with pytest.raises(AdapterTimeoutError):
        await _back_up(nas)
    row = await _row(nas)
    assert nas.api.datasets == {f"{BASE}/{row.id}"}
    assert str(row.storage_path).startswith(f"{row.id}/")


async def test_a_dataset_the_appliance_refused_is_not_named(nas) -> None:
    """Named, the failed backup could be deleted only by forgetting it."""
    nas.api.create, nas.api.makes_it = TrueNASAPIError("[EACCES] not allowed"), False
    with pytest.raises(TrueNASAPIError):
        await _back_up(nas)
    row = await _row(nas)
    assert row.status == BackupStatus.FAILED
    assert row.storage_path is None
    assert await BackupService(nas.db).delete_backup(row.id) is True


async def test_a_backup_that_arrives_is_complete(nas) -> None:
    done = await _back_up(nas)
    assert done.status == BackupStatus.COMPLETED
    assert list(nas.api.files) == [f"/mnt/{BASE}/{done.storage_path}"]


async def test_a_failed_test_of_the_location_names_what_it_left(nas) -> None:
    """E905: the test of a storage location makes a dataset in the same way."""
    nas.api.job = "FAILED"
    answer = await BackupService(nas.db).test_storage_location(nas.storage_id)
    [left] = nas.api.datasets
    assert answer["success"] is False
    assert left.rsplit("/", 1)[1] in answer["message"]
    assert answer["details"]["cleanup"] == "unknown"
