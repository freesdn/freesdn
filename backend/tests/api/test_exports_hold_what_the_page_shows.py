# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The files the server writes: the audit log with the filters of its page and the name of
each resource, no cell a spreadsheet runs, and a time in the file name that says it is UTC."""

import csv
import io
import json
import re
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.api.v1.endpoints.audit import AuditExportRequest, export_audit_logs
from app.core.security_utils import csv_safe
from app.models.core import Organization, Site
from app.services.security_audit import PersistentSecurityAuditService

APP = Path(__file__).parents[2] / "app"


@pytest.fixture
async def log(db_session):
    """Three records: one at each of two sites, and one of the organization itself."""
    org = Organization(id=uuid4(), name="Files", slug=f"files-{uuid4().hex}")
    db_session.add(org)
    await db_session.flush()
    sites = [
        Site(id=uuid4(), organization_id=org.id, name=n, slug=f"s-{uuid4().hex}") for n in "AB"
    ]
    db_session.add_all(sites)
    await db_session.flush()
    for name, site in (("core-switch", sites[0]), ("core-router", sites[1]), ("backup", None)):
        await PersistentSecurityAuditService.create_audit_log(
            db_session,
            action="update",
            resource_type="device",
            resource_id=str(uuid4()),
            resource_name=name,
            organization_id=org.id,
            site_id=site and site.id,
        )
    await db_session.flush()

    async def export(**filters):
        answer = await export_audit_logs(
            AuditExportRequest(**filters),
            db_session,
            SimpleNamespace(role="org_admin", organization_id=org.id),
        )
        raw = b"".join([part async for part in answer.body_iterator]).decode()
        return answer.headers, raw

    return SimpleNamespace(export=export, sites=sites)


def _rows(raw):
    return list(csv.DictReader(io.StringIO(raw)))


async def test_the_audit_file_follows_the_search_and_the_site(log):
    async def names(**filters):
        _, raw = await log.export(format="json", **filters)
        return sorted(row["resource_name"] for row in json.loads(raw))

    assert await names() == ["backup", "core-router", "core-switch"]
    assert await names(search="core") == ["core-router", "core-switch"]
    assert await names(site_id=log.sites[0].id) == ["core-switch"]
    assert await names(site_id=log.sites[1].id, search="switch") == []


async def test_a_cut_audit_file_counts_what_the_filter_leaves(log, monkeypatch):
    """The two headers behind "first 10000 of ..." are of the same rows as the file."""
    from app.services import audit

    asked = []
    real = audit.AuditService.query

    async def query(self, query):
        asked.append((query.search, query.site_id))
        return await real(self, query)

    monkeypatch.setattr(audit.AuditService, "query", query)
    await log.export(format="csv", search="core", site_id=log.sites[0].id)
    assert asked == [("core", log.sites[0].id)] * 2


async def test_the_audit_csv_names_the_resource(log):
    _, raw = await log.export(format="csv", search="core-switch")
    assert [row["resource_name"] for row in _rows(raw)] == ["core-switch"]


async def test_the_name_of_the_audit_file_says_utc(log):
    headers, _ = await log.export(format="csv")
    name = headers["content-disposition"].partition("filename=")[2]
    stamp = re.fullmatch(r"audit_export_(\d{8}_\d{6}Z)\.csv", name)
    assert stamp, name
    written = datetime.strptime(stamp[1], "%Y%m%d_%H%M%SZ").replace(tzinfo=UTC)
    assert abs(datetime.now(UTC) - written) < timedelta(minutes=5)


def test_a_time_with_another_zone_is_turned_into_utc():
    from app.core.file_names import utc_stamp

    there = datetime(2026, 12, 31, 23, 30, 5, tzinfo=timezone(timedelta(hours=-5)))
    assert utc_stamp(there) == "20270101_043005Z"
    assert utc_stamp(datetime(2026, 12, 31, 23, 30, 5)) == "20261231_233005Z"


def test_no_file_name_holds_a_time_without_its_zone():
    """What is left reads a time that somebody else wrote, or names a file nobody sees. A
    time with a fraction is the number of a change, no file name."""
    found = {
        path.relative_to(APP).as_posix()
        for path in APP.rglob("*.py")
        if re.search(r"%Y%m%d[-_]?%H%M%S(?![Z.])", path.read_text(encoding="utf-8"))
    }
    assert found == {"services/sso.py", "services/import_export.py"}


@pytest.mark.parametrize(
    "text, cell",
    [
        (" =1+1", "' =1+1"),
        ("\u00a0@SUM(A1)", "'\u00a0@SUM(A1)"),
        ("\u200b=1+1", "'\u200b=1+1"),
        ("\uff1d1+1", "'\uff1d1+1"),
        ("\uff20SUM(A1)", "'\uff20SUM(A1)"),
        ("\n=1+1", "'\n=1+1"),
        ("a;=1+1;b", "a;'=1+1;b"),
        ("a; +1+1;@x", "a;' +1+1;'@x"),
    ],
)
def test_a_hidden_formula_is_text(text, cell):
    """The cases of the pages (frontend/src/lib/__tests__/files.test.ts)."""
    assert csv_safe(text) == cell


@pytest.mark.parametrize("text", ["a;b", "plain", "x = y", "a-b", "a; b", "交换机", " two"])
def test_other_text_stays_as_it_is(text):
    assert csv_safe(text) == text


async def test_a_name_that_is_a_formula_is_text_in_the_audit_csv(db_session, log):
    await PersistentSecurityAuditService.create_audit_log(
        db_session,
        action="update",
        resource_type="device",
        resource_id=" =1+1",
        resource_name="\uff1dHYPERLINK(1)",
        organization_id=(await db_session.get(Site, log.sites[0].id)).organization_id,
    )
    await db_session.flush()
    _, raw = await log.export(format="csv", search="HYPERLINK")
    row = _rows(raw)[0]
    assert (row["resource_id"], row["resource_name"]) == ("' =1+1", "'\uff1dHYPERLINK(1)")
