# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Who may read data exports and imports, and what the audit log says of them.

E952: making an export asked for an administrator, reading one did not. An export holds
the email and role of every user and the address of every controller and device, and a
viewer without site grants could list and download it.
E955: an export made or downloaded and an import run or rolled back left no record.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.api.v1.endpoints import data
from app.core.private_files import write_private
from app.models.api_keys import APIKey, generate_api_key
from app.models.core import Site, User, UserSiteAccess
from app.models.import_export import ImportJob, JobStatus
from app.models.security_audit import AuditLogRecord
from app.tasks import import_export as tasks
from tests.account_helpers import (
    account,
    client_from,
    fresh_address,
    organization,
    signed_in,
    use_session,
)

CONTENT = b'{"entities": {"users": [{"email": "somebody@example.com"}]}}'


@pytest.fixture
async def w(db_session, monkeypatch: pytest.MonkeyPatch, tmp_path) -> Any:
    """An organization with an administrator, a finished export and a finished import."""
    use_session(db_session, monkeypatch)
    monkeypatch.setattr(data, "DATA_DIR", tmp_path)
    for name in ("run_export_job", "run_import_job"):
        monkeypatch.setattr(getattr(tasks, name), "delay", lambda _id: SimpleNamespace(id="task-1"))
    org = await organization(db_session)
    admin = await account(db_session, org, "org_admin")
    file = tmp_path / "export.json"
    write_private(file, CONTENT)
    export = await data.Svc.create_export_job(
        db_session, organization_id=org.id, created_by=admin.id
    )
    export.status = JobStatus.COMPLETED
    export.file_path = str(file)
    done = ImportJob(
        organization_id=org.id, status=JobStatus.COMPLETED, can_rollback=True, rollback_data={}
    )
    db_session.add(done)
    await db_session.flush()
    return SimpleNamespace(db=db_session, org=org, admin=admin, export=export, done=done)


def _reads(w: Any) -> list[str]:
    return [
        "/api/v1/data/summary",
        "/api/v1/data/exports",
        f"/api/v1/data/exports/{w.export.id}",
        f"/api/v1/data/exports/{w.export.id}/download",
        "/api/v1/data/imports",
        f"/api/v1/data/imports/{w.done.id}",
    ]


async def _records(w: Any) -> list[AuditLogRecord]:
    rows = await w.db.scalars(
        select(AuditLogRecord)
        .where(AuditLogRecord.organization_id == w.org.id, AuditLogRecord.action.like("data\\_%"))
        .order_by(AuditLogRecord.timestamp)
    )
    return list(rows)


@pytest.mark.parametrize("role", ["viewer", "operator", "site_admin"])
async def test_only_an_administrator_reads_exports_and_imports(w: Any, role: str) -> None:
    """E952: every one of these answered a viewer with 200."""
    user = await account(w.db, w.org, role)
    async with signed_in(user) as client:
        answers = {path: (await client.get(path)).status_code for path in _reads(w)}
    assert set(answers.values()) == {403}, answers


async def test_a_grant_for_a_site_does_not_open_its_export(w: Any) -> None:
    """E952: a site-limited caller who is no administrator read the exports of its sites."""
    site = Site(id=uuid4(), organization_id=w.org.id, name="Branch", slug=uuid4().hex)
    user = await account(w.db, w.org, "operator")
    w.db.add(site)
    await w.db.flush()
    w.db.add(UserSiteAccess(user_id=user.id, site_id=site.id, access_level="read"))
    w.export.site_ids = [str(site.id)]
    await w.db.flush()
    async with signed_in(user) as client:
        answers = {path: (await client.get(path)).status_code for path in _reads(w)}
    assert set(answers.values()) == {403}, answers


async def test_an_administrators_narrow_key_does_not_read_them(w: Any) -> None:
    """E952: a key made for the devices alone downloaded the users too."""
    raw, prefix, key_hash = generate_api_key()
    w.db.add(
        APIKey(
            id=uuid4(),
            user_id=w.admin.id,
            name="monitoring",
            key_prefix=prefix,
            key_hash=key_hash,
            scopes=["device:read"],
            is_active=True,
        )
    )
    await w.db.flush()
    async with client_from(fresh_address()) as client:
        client.headers["X-API-Key"] = raw
        answers = {path: (await client.get(path)).status_code for path in _reads(w)}
    assert set(answers.values()) == {403}, answers


async def test_an_administrator_still_reads_them(w: Any) -> None:
    async with signed_in(w.admin) as client:
        answers = {path: await client.get(path) for path in _reads(w)}
    assert {path: a.status_code for path, a in answers.items()} == dict.fromkeys(answers, 200)
    assert answers[f"/api/v1/data/exports/{w.export.id}/download"].content == CONTENT


async def test_each_step_of_an_export_and_an_import_is_recorded(w: Any) -> None:
    """E955: who made and downloaded an export, and who started and rolled back an import."""
    address = fresh_address()
    async with signed_in(w.admin, address) as client:
        made = await client.post("/api/v1/data/exports", json={"scope": "sites"})
        read = await client.get(f"/api/v1/data/exports/{w.export.id}/download")
        started = await client.post(
            "/api/v1/data/imports",
            files={"file": ("x.json", b"{}")},
            data={"conflict_resolution": "merge"},
        )
        undone = await client.post(f"/api/v1/data/imports/{w.done.id}/rollback")
    codes = [a.status_code for a in (made, read, started, undone)]
    assert codes == [201, 200, 201, 200], undone.text

    rows = await _records(w)
    assert [(row.action, row.resource_id) for row in rows] == [
        ("data_export.create", made.json()["id"]),
        ("data_export.download", str(w.export.id)),
        ("data_import.create", started.json()["id"]),
        ("data_import.rollback", str(w.done.id)),
    ]
    assert {(row.actor_id, row.actor_email, row.ip_address) for row in rows} == {
        (str(w.admin.id), w.admin.email, address)
    }
    assert rows[0].changes["scope"] == "sites"
    assert rows[2].changes["conflict_resolution"] == "merge"


async def test_a_download_does_not_wait_for_its_record(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E955: a record that cannot be written holds no file back."""

    async def broken(*_args: Any, **_kwargs: Any) -> None:
        raise ConnectionError("the audit log")

    monkeypatch.setattr(data, "log_request_change", broken)
    async with signed_in(w.admin) as client:
        answer = await client.get(f"/api/v1/data/exports/{w.export.id}/download")
    assert (answer.status_code, answer.content) == (200, CONTENT)


async def test_a_refused_read_is_not_recorded_as_a_download(w: Any) -> None:
    user: User = await account(w.db, w.org, "viewer")
    async with signed_in(user) as client:
        await client.get(f"/api/v1/data/exports/{w.export.id}/download")
    assert await _records(w) == []
