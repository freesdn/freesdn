# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What an import says about a file and a choice it cannot use, before it starts.

E1193: the preview called a UniFi, Meraki, CSV or YAML file valid, and the import of it
always failed.
E1192: any text was taken as the format and as the conflict handling. One the import does
not know changed nothing and was not counted; one too long for its column got an answer
that named neither, and the uploaded file stayed behind.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from sqlalchemy import func, select

from app.api.v1.endpoints import data
from app.models.import_export import ImportJob
from app.services.import_export import DataImportExportService
from app.tasks import import_export as tasks
from tests.account_helpers import account, organization, signed_in, use_session

EXPORT = {"format_version": "2.0", "entities": {"sites": [{"name": "Branch"}]}}
#: A file of each format that the preview reads without an error.
REFUSED = {
    "unifi": json.dumps({"data": [{"name": "ap", "mac": "AA:BB:CC:00:00:01"}]}),
    "meraki": json.dumps([{"name": "ap", "serial": "Q2XX"}]),
    "generic_csv": "name,mac\nap,AA:BB:CC:00:00:01\n",
    "generic_json": json.dumps(EXPORT),
    "yaml": "format_version: '2.0'\nentities:\n  sites:\n  - name: Branch\n",
}


@pytest.fixture
async def w(db_session: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Any:
    use_session(db_session, monkeypatch)
    monkeypatch.setattr(data, "DATA_DIR", tmp_path)
    queued = SimpleNamespace(id="task-1")
    monkeypatch.setattr(tasks.run_import_job, "apply_async", lambda *_a, **_kw: queued)
    org = await organization(db_session)
    admin = await account(db_session, org, "org_admin")
    return SimpleNamespace(db=db_session, org=org, admin=admin, uploads=tmp_path / "uploads")


async def _post(w: Any, path: str, content: str, **form: str) -> httpx.Response:
    name = form.pop("filename", "x.json")
    async with signed_in(w.admin) as client:
        return await client.post(
            f"/api/v1/data/{path}", files={"file": (name, content.encode())}, data=form
        )


def _left(w: Any) -> list[Path]:
    return list(w.uploads.iterdir()) if w.uploads.exists() else []


async def _jobs(w: Any) -> int:
    return await w.db.scalar(
        select(func.count(ImportJob.id)).where(ImportJob.organization_id == w.org.id)
    )


@pytest.mark.parametrize("source_format", list(REFUSED))
async def test_the_preview_says_what_the_import_will_not_take(w: Any, source_format: str) -> None:
    """E1193: "valid" for a file whose import always failed. The reason is the import's."""
    seen = await _post(w, "imports/validate", REFUSED[source_format], source_format=source_format)

    assert seen.status_code == 200, seen.text
    preview = seen.json()
    assert preview["valid"] is False
    [reason] = preview["errors"]
    assert ("as JSON" if source_format == "yaml" else "takes no target site") in reason
    # A YAML file is refused before it is read (E1330).
    entities = 0 if source_format == "yaml" else 1
    assert (preview["source_format"], preview["total_entities"]) == (source_format, entities)


async def test_the_preview_of_a_freesdn_export_is_valid(w: Any) -> None:
    seen = await _post(w, "imports/validate", json.dumps(EXPORT))
    assert (seen.json()["valid"], seen.json()["errors"]) == (True, [])


@pytest.mark.parametrize("length", ["short", "too long for the column"])
@pytest.mark.parametrize("field", ["source_format", "conflict_resolution"])
async def test_an_unknown_choice_is_refused_by_name(w: Any, field: str, length: str) -> None:
    """E1192: a typing error was taken and did nothing. A long one was "a supplied value is
    out of range", and the file stayed on the disk."""
    value = "replace" if length == "short" else "x" * 30

    answer = await _post(w, "imports", json.dumps(EXPORT), **{field: value})

    assert answer.status_code == 422, answer.text
    assert ("overwrite" if field == "conflict_resolution" else "freesdn") in answer.text
    assert (await _jobs(w), _left(w)) == (0, [])


async def test_a_long_file_name_is_no_error(w: Any) -> None:
    """E1192: the name's column has an end too."""
    answer = await _post(w, "imports", json.dumps(EXPORT), filename="n" * 300 + ".json")
    assert answer.status_code == 201, answer.text
    assert answer.json()["original_filename"] == "n" * 255


async def test_a_job_that_cannot_be_stored_leaves_no_file(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1192: the upload stayed on the disk, and no job named it."""

    async def _refused(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("the database")

    monkeypatch.setattr(DataImportExportService, "create_import_job", _refused)
    answer = await _post(w, "imports", json.dumps(EXPORT))
    assert (answer.status_code, _left(w)) == (500, [])


async def test_a_known_choice_is_kept(w: Any) -> None:
    answer = await _post(w, "imports", json.dumps(EXPORT), conflict_resolution="merge")
    assert (answer.status_code, answer.json()["conflict_resolution"]) == (201, "merge")
    assert len(_left(w)) == 1
