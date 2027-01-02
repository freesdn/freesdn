# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E1914: a large backup took more memory than the container of the API has.

The kernel then ended the API in the middle of it, and the backup stayed "running". An
archive is packed a record at a time now, and one that does not fit is refused before its
records are read, with a sentence and a failed row. Real PostgreSQL.
"""

from __future__ import annotations

import gzip
import ipaddress
import json
import os
import re
import tracemalloc
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select

import app.models as core_models
import app.modules.cameras.models as camera_models
import app.modules.firewall.models as firewall_models
import app.modules.voip.models as voip_models
import app.services.backup_contributors as contributors
from app.core.security_utils import MAX_BACKUP_IMPORT_BYTES
from app.models import automation, sso, vpn
from app.models.devices import Device
from app.modules.backup.models import Backup, BackupStatus
from app.modules.voip.backup import VoipBackupContributor
from app.modules.voip.models import ConfigTemplate
from app.services import backup as backups
from app.services.backup import BackupInputError, BackupRecoveryError, BackupService
from app.services.backup_contributors import (
    BackupArchive,
    BackupContributorRegistry,
    BackupManifest,
    CoreBackupContributor,
)
from tests.services import test_backup_empty_database_round_trip as trip

source = trip.source
APP = Path(backups.__file__).parents[1]
MB = 1024 * 1024


@pytest.fixture(autouse=True)
def two_collectors(monkeypatch: pytest.MonkeyPatch) -> None:
    registry = BackupContributorRegistry()
    registry.register(CoreBackupContributor())
    registry.register(VoipBackupContributor())
    monkeypatch.setattr(contributors, "get_registry", lambda: registry)
    monkeypatch.setattr(contributors.completeness, "absent_contributors", lambda _tried: [])
    monkeypatch.setattr(BackupService, "_contributors_initialized", True)


def _room(monkeypatch: pytest.MonkeyPatch, *answers: int | None) -> None:
    """What the container has free, each time it is asked; the last answer stays."""
    left = list(answers)
    monkeypatch.setattr(
        backups, "memory_room", lambda: left.pop(0) if len(left) > 1 else left[0], raising=False
    )


async def _template(f: Any, size: int) -> None:
    f.db.add(
        ConfigTemplate(
            site_id=f.sites["main"].id,
            name="Owned large template",
            vendor="grandstream",
            raw_overrides={f"P{n}": os.urandom(460).hex() for n in range(size // 930)},
        )
    )
    await f.db.commit()


async def _refused(f: Any) -> tuple[str, Backup]:
    with pytest.raises(BackupInputError) as told:
        await trip._write(f, secrets=True)
    rows = (await f.db.execute(select(Backup).where(Backup.organization_id == f.org_id))).scalars()
    return str(told.value), rows.one()


async def test_a_backup_that_does_not_fit_is_refused_before_it_is_read(source, monkeypatch) -> None:
    await _template(source, 20 * MB)

    async def read(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("the records were read")

    monkeypatch.setattr(VoipBackupContributor, "collect", read)
    _room(monkeypatch, 100 * MB)
    said, row = await _refused(source)

    assert re.match(
        r"This backup needs about 1[45]\d MB of free memory, and there are 100 MB, so nothing "
        r"was stored\. Back up one site at a time, or raise API_MEM_LIMIT ",
        said,
    ), said
    assert (row.status, row.error_message) == (BackupStatus.FAILED, said)
    assert row.completed_at and row.storage_path is None
    assert not [path for path in source.root.rglob("*") if path.is_file()]


async def test_a_backup_that_does_not_fit_when_it_is_packed_is_refused(source, monkeypatch) -> None:
    await _template(source, 40 * MB)
    _room(monkeypatch, 900 * MB, 90 * MB)
    said, row = await _refused(source)
    assert "there are 90 MB, so nothing was stored" in said
    assert (row.status, row.error_message) == (BackupStatus.FAILED, said)
    assert not [path for path in source.root.rglob("*") if path.is_file()]


async def test_a_restore_without_room_for_its_undo_point_says_so(source, monkeypatch) -> None:
    """It said that the snapshot failed and to try again, which failed the same way (E1943)."""
    backup, _raw = await trip._write(source, secrets=False)
    await _template(source, 20 * MB)
    _room(monkeypatch, 100 * MB)
    with pytest.raises(BackupRecoveryError) as told:
        await BackupService(source.db).restore_from_backup(
            backup_id=backup.id, organization_id=source.org_id, dry_run=False
        )
    assert re.match(
        r"Nothing was restored: the snapshot that would undo the restore could not be stored\. "
        r"This backup needs about 1[45]\d MB of free memory, and there are 100 MB, so it was "
        r"not stored\. Raise API_MEM_LIMIT in the env file, ",
        str(told.value),
    ), told.value


@pytest.mark.parametrize("room", [None, 4096 * MB])
async def test_a_backup_that_fits_is_written(source, monkeypatch, room: int | None) -> None:
    await _template(source, 20 * MB)
    _room(monkeypatch, room)
    _backup, raw = await trip._write(source, secrets=True)
    (template,) = trip._open(raw, secrets=True).contributors["voip"]["config_templates"]
    assert len(template["raw_overrides"]) == 20 * MB // 930


async def test_a_small_backup_asks_for_no_memory(source, monkeypatch) -> None:
    """Also on a machine that is short of it: a backup before an update or a restore."""
    _room(monkeypatch, 0)
    await trip._write(source, secrets=True)


async def test_the_backup_of_a_site_counts_that_site(source) -> None:
    await _template(source, 5 * MB)
    service = BackupService(source.db)
    main, branch = source.sites["main"].id, source.sites["branch"].id
    of_all = await service._size_of_the_records(source.org_id, {"site_id": None})
    of_it = await service._size_of_the_records(source.org_id, {"site_id": main})
    of_another = await service._size_of_the_records(source.org_id, {"site_id": branch})
    assert of_all >= of_it > 5 * MB > of_another


async def test_a_backup_of_some_devices_counts_those(source) -> None:
    """E1927: one of three small devices was refused for the size of all the others."""
    large, small = (
        Device(site_id=source.sites["main"].id, name=name, device_type="switch", capabilities=has)
        for name, has in (("large", {"text": os.urandom(MB).hex()}), ("small", {}))
    )
    source.db.add_all([large, small])
    await source.db.commit()

    async def size(**options: Any) -> int:
        return await BackupService(source.db)._size_of_the_records(source.org_id, options)

    without = await size(include_devices=False)
    assert await size() > without + 2 * MB
    assert await size(device_ids=[large.id, small.id]) > without + 2 * MB
    assert without < await size(device_ids=[str(small.id)]) < without + MB


def test_every_table_of_an_archive_is_counted() -> None:
    """A new kind of record in a backup needs its table in the list."""
    places = (camera_models, firewall_models, voip_models, core_models, automation, sso, vpn)
    files = [
        *(APP / "services" / "backup_contributors").glob("*.py"),
        *(APP / "modules").glob("*/backup.py"),
    ]
    texts = [path.read_text(encoding="utf-8") for path in files]
    whole = (APP / "services" / "backup.py").read_text(encoding="utf-8")
    core = whole.partition("async def collect_backup_data(")[2]
    texts.append(core.partition("\n    async def ")[0])
    names = {name for text in texts for name in re.findall(r"select\(\s*([A-Z]\w+)\)", text)}
    assert len(names) >= 20, names
    tables = {
        next(getattr(place, name) for place in places if hasattr(place, name)).__table__.fullname
        for name in names
    }
    assert sorted(tables - set(backups.ARCHIVED_TABLES)) == []


def _archive(sections: dict[str, dict[str, Any]]) -> BackupArchive:
    manifest = BackupManifest(
        backup_id=str(uuid4()), created_at=datetime.now(UTC), organization_id=str(uuid4())
    )
    return BackupArchive(manifest=manifest, contributors=sections)


@pytest.mark.parametrize(
    "sections",
    [
        {},
        {"core": {}},
        {
            "core": {"sites": [], "account_security_format": 3, "nothing": None},
            "voip": {
                "phones": [
                    {"id": uuid4(), "at": datetime.now(UTC), "price": Decimal("1.50")},
                    {"ip": ipaddress.ip_address("192.0.2.1"), "ms": float("nan"), "on": True},
                    {"name": 'Łódź "1"\u2028\n', "deep": {"a": [1, {"b": None}]}},
                ],
                "pbx": [{}],
            },
        },
    ],
)
def test_an_archive_packed_in_pieces_holds_the_same(sections: dict[str, dict[str, Any]]) -> None:
    archive = _archive(sections)
    packed = json.loads(gzip.decompress(backups._packed(archive)))
    assert packed == json.loads(archive.model_dump_json())
    BackupArchive.model_validate(packed)


def test_packing_takes_little_beside_the_records() -> None:
    row = {f"field_{n}": f"value {n} of a record" for n in range(40)}
    archive = _archive({"core": {"rows": [dict(row, name=f"row {n}") for n in range(8000)]}})
    tracemalloc.start()
    try:
        packed = backups._packed(archive)
        _now, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    size = len(gzip.decompress(packed))
    assert size > 8 * MB
    assert peak < size / 4


def test_an_archive_that_no_restore_reads_is_not_packed() -> None:
    text = "0123456789abcdef" * (MB // 16)
    many = MAX_BACKUP_IMPORT_BYTES // MB + 5
    with pytest.raises(BackupInputError, match=rf"data is {many} MB, over the 200 MB a restore"):
        backups._packed(_archive({"core": {"rows": [{"text": text} for _ in range(many)]}}))


def test_no_message_sends_to_a_restart_after_a_change_of_the_env_file() -> None:
    """E1930: a container keeps the values it was made with, so a restart changes nothing."""
    app = Path(backups.__file__).parents[1]
    told = [
        str(file.relative_to(app))
        for file in sorted(app.rglob("*.py"))
        if "start FreeSDN again" in file.read_text("utf-8")
    ]
    assert told == []


def test_a_backup_too_large_to_open_here_is_refused(monkeypatch) -> None:
    text = json.dumps([{f"P{n}": f"value {n}" for n in range(1000)}] * 1500).encode()
    packed = gzip.compress(text)
    _room(monkeypatch, 150 * MB)
    with pytest.raises(BackupInputError) as told:
        backups._bounded_gunzip(packed)
    assert re.match(
        r"This backup needs about 1[67]\d MB of free memory, and there are 150 MB, so it was not "
        r"opened\. Raise API_MEM_LIMIT \(for the monthly check WORKER_MEM_LIMIT\) in the env file, "
        r"then run install\.sh again or docker compose up -d\. A restart does not read the file\.$",
        str(told.value),
    ), told.value
    _room(monkeypatch, 400 * MB)
    assert backups._bounded_gunzip(packed) == text
