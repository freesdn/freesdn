# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Every log entry is on exactly one page and once in the export (E285, E300, E466, E467).

The page's offset was applied to the audit logs and to the security events separately,
so from the second page on entries were missing or came twice, in the export too. The
level filter did not find the rows shown with that level, and the hourly chart threw the
same hour of every day into one bar.
"""

from __future__ import annotations

import csv
import io
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import insert, literal
from sqlalchemy.dialects import postgresql

from app.api.v1.endpoints import logs
from app.core.config import settings
from app.models.core import Site
from app.models.security_audit import AuditLogRecord, SecurityEventRecord
from app.services.audit import AuditService
from tests.account_helpers import (
    account,
    client_from,
    fresh_address,
    organization,
    sign_in_as,
    use_session,
)

START = datetime(2026, 11, 3, 12, 0, tzinfo=UTC)


@pytest.fixture
async def log(db_session, monkeypatch: pytest.MonkeyPatch) -> Any:
    """Write log rows of one organization, and read them as its administrator."""
    use_session(db_session, monkeypatch)
    org = await organization(db_session)
    sign_in_as(await account(db_session, org, "org_admin"), monkeypatch, "audit:read")

    class Log:
        organization_id = org.id

        async def audit(self, at: datetime, action: str = "update", **fields: Any) -> str:
            row = AuditLogRecord(
                timestamp=at,
                action=action,
                organization_id=org.id,
                **{"status": "success", "resource_type": "device", **fields},
            )
            # Audit rows are signed into the chain; a plain INSERT is refused.
            await AuditService(db_session).persist_record(row)
            return str(row.id)

        async def events(self, times: list[datetime], event_type: str = "logout") -> list[str]:
            rows = [
                {
                    "id": uuid4(),
                    "timestamp": at,
                    "event_type": event_type,
                    "category": "authentication",
                    "severity": "info",
                    "success": True,
                    "outcome": "success",
                    "risk_score": 0,
                    "reviewed": False,
                    "organization_id": org.id,
                }
                for at in times
            ]
            await db_session.execute(insert(SecurityEventRecord), rows)
            return [str(row["id"]) for row in rows]

        async def get(self, path: str, **params: Any) -> Any:
            async with client_from(fresh_address()) as client:
                answer = await client.get("/api/v1/logs" + path, params=params)
            assert answer.status_code == 200, answer.text
            return answer

        async def ids(self, **params: Any) -> list[str]:
            """The entries of all pages, in the order an operator turns them."""
            found: list[str] = []
            page = pages = 1
            while page <= pages:
                answer = (await self.get("/", page=page, per_page=7, **params)).json()
                pages = answer["pages"]
                found += [entry["id"] for entry in answer["items"]]
                page += 1
            assert len(found) == answer["total"]
            return found

    return Log()


async def _mixed(log: Any) -> list[tuple[datetime, str]]:
    """Both kinds, unevenly mixed, and several of each at the very same moment."""
    rows = [
        (START + timedelta(minutes=5 * n), await log.audit(START + timedelta(minutes=5 * n)))
        for n in range(20)
    ]
    rows += [(START, await log.audit(START)) for _ in range(5)]
    times = [START + timedelta(minutes=2 * n) for n in range(25)] + [START] * 6
    rows += list(zip(times, await log.events(times), strict=True))
    return rows


async def test_turning_the_pages_shows_every_entry_once_and_in_order(log: Any) -> None:
    """E285."""
    rows = await _mixed(log)

    shown = await log.ids()

    assert sorted(shown) == sorted(row_id for _at, row_id in rows)
    when = {row_id: at for at, row_id in rows}
    assert [when[row_id] for row_id in shown] == sorted(when.values(), reverse=True)


@pytest.mark.parametrize("batch", [1000, 4])
async def test_the_export_holds_every_entry_once(
    log: Any, monkeypatch: pytest.MonkeyPatch, batch: int
) -> None:
    """E285: also when it is read in several batches that end within one moment."""
    monkeypatch.setattr(logs, "_EXPORT_BATCH", batch, raising=False)
    rows = await _mixed(log)
    # More than the 200 entries per page the export used to be put together from.
    times = [START - timedelta(minutes=n) for n in range(1, 180)]
    rows += list(zip(times, await log.events(times), strict=True))

    exported = (await log.get("/export/json")).json()

    assert sorted(entry["id"] for entry in exported) == sorted(row_id for _at, row_id in rows)
    listed = [entry["timestamp"] for entry in exported]
    assert listed == sorted(listed, reverse=True)

    text = (await log.get("/export/csv")).text
    table = list(csv.DictReader(io.StringIO(text)))
    assert [row["timestamp"] for row in table] == listed
    assert set(table[0]) == {
        "timestamp",
        "level",
        "source",
        "message",
        "user_email",
        "ip_address",
        "request_id",
        "duration_ms",
        "site_name",
        "device_name",
    }


async def test_an_export_of_nothing_is_a_valid_file(log: Any) -> None:
    assert (await log.get("/export/json")).json() == []
    text = (await log.get("/export/csv")).text
    assert text.startswith("timestamp,level,source") and len(text.splitlines()) == 1


@pytest.mark.parametrize(
    ("limit", "value", "rows"),
    [("_EXPORT_MAX_ROWS", 20, 20), ("_EXPORT_MAX_BYTES", 200, 10), ("_EXPORT_MAX_SECONDS", 0, 0)],
)
async def test_an_export_that_reaches_a_limit_is_a_complete_file_that_says_so(
    log: Any, monkeypatch: pytest.MonkeyPatch, limit: str, value: int, rows: int
) -> None:
    """E285: without the old limit of 10,000 rows an export could use up the memory of the
    server, whose /tmp counts as such, and answer only after the proxy had given up."""
    monkeypatch.setattr(logs, "_EXPORT_BATCH", 10)
    ids = await log.events([START - timedelta(minutes=n) for n in range(35)])

    whole = await log.get("/export/json")
    assert "x-export-truncated" not in whole.headers
    assert [entry["id"] for entry in whole.json()] == ids

    monkeypatch.setattr(logs, limit, value, raising=False)
    cut = await log.get("/export/json")
    assert cut.headers.get("x-export-truncated") == "true"
    assert [entry["id"] for entry in cut.json()] == ids[:rows]
    table = await log.get("/export/csv")
    assert table.headers.get("x-export-truncated") == "true"
    assert len(list(csv.DictReader(io.StringIO(table.text)))) == rows


async def test_a_page_of_another_origin_may_read_that_an_export_was_cut() -> None:
    """A browser hides every header of such an answer that is not on this list."""
    async with client_from(fresh_address()) as client:
        answer = await client.get("/health", headers={"Origin": settings.CORS_ORIGINS[0]})
    exposed = answer.headers["access-control-expose-headers"].lower().split(", ")
    assert "x-export-truncated" in exposed


async def test_an_export_of_exactly_the_limit_is_not_cut(
    log: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(logs, "_EXPORT_BATCH", 10)
    monkeypatch.setattr(logs, "_EXPORT_MAX_ROWS", 20, raising=False)
    await log.events([START - timedelta(minutes=n) for n in range(20)])

    answer = await log.get("/export/json")

    assert "x-export-truncated" not in answer.headers
    assert len(answer.json()) == 20


@pytest.mark.parametrize("kind", [0, 1])
async def test_the_next_batch_starts_at_its_place_in_the_index(db_session, kind: int) -> None:
    """E285: each batch read the table from its newest row on, so an export of many rows
    took longer with every batch."""
    seen: list[Any] = []

    class Noted:
        async def execute(self, statement: Any) -> Any:
            seen.append(statement)
            return await db_session.execute(statement)

    after = SimpleNamespace(at=START, kind=kind, row_id=uuid4())
    await logs._places(Noted(), literal(True), literal(True), limit=5, after=after)  # type: ignore[arg-type]

    sql = seen[0].compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True})
    connection = await db_session.connection()
    await connection.exec_driver_sql("SET LOCAL enable_seqscan = off")
    plan = [row[0] for row in await connection.exec_driver_sql(f"EXPLAIN {sql}")]
    starts = [line for line in plan if "Index Cond" in line and "timestamp" in line]
    assert len(starts) == 2, "\n".join(plan)


async def test_an_entry_shows_the_name_of_its_site(db_session, log: Any) -> None:
    site = Site(id=uuid4(), organization_id=log.organization_id, name="Harbour", slug=uuid4().hex)
    db_session.add(site)
    await db_session.flush()
    await log.audit(START, site_id=site.id)
    await log.audit(START - timedelta(minutes=1))

    entries = (await log.get("/")).json()["items"]

    assert [entry.get("site_name") for entry in entries] == ["Harbour", None]


async def test_a_level_finds_the_entries_shown_with_it(log: Any) -> None:
    """E285: "warning" found only failures and "info" everything, so an operator who
    looked for warnings did not see the deletes and reboots shown as warnings."""
    written = {}
    for action, fields in [
        ("delete", {}),
        ("reboot", {}),
        ("create", {}),
        ("login", {}),
        ("update", {}),
        ("something_new", {}),
        ("update", {"status": "failure"}),
        ("create", {"status": "failure"}),
        ("update", {"status": "error"}),
        ("update", {"error_message": "it broke"}),
        ("update", {"error_message": ""}),
    ]:
        written[await log.audit(START, action, **fields)] = action
    for event_type in ("login_failed", "account_locked", "api_key_used", "a_new_type"):
        written[(await log.events([START], event_type))[0]] = event_type

    shown: dict[str, set[str]] = {level: set() for level in logs._LEVELS}
    for entry in (await log.get("/", per_page=200)).json()["items"]:
        shown[entry["level"]].add(entry["id"])
    assert {"delete", "reboot"} <= {written[row_id] for row_id in shown["warning"]}
    assert sum(map(len, shown.values())) == len(written)

    for level in logs._LEVELS:
        assert set(await log.ids(level=level)) == shown[level], level


async def test_a_source_finds_the_entries_shown_with_it(log: Any) -> None:
    """E466: "api" missed the rows that are API because nothing else fits, and a sign-in,
    shown as auth, was found under "user" too."""
    for action, resource in [
        ("login", "user"),
        ("reboot", "device"),
        ("update", "device"),
        ("update", "user"),
        ("update", "site"),
        ("update", "something_new"),
        ("something_new", "network"),
        ("sync", "controller"),
        ("backup", "device"),
    ]:
        await log.audit(START, action, resource_type=resource)
    await log.events([START])

    shown: dict[str, set[str]] = {}
    for entry in (await log.get("/", per_page=200)).json()["items"]:
        shown.setdefault(entry["source"], set()).add(entry["id"])
    assert len(shown["api"]) == 2 and len(shown["auth"]) == 2

    for source in ("api", "auth", "device", "database", "system", "user", "network", "scheduler"):
        assert set(await log.ids(source=source)) == shown.get(source, set()), source


async def test_the_overview_counts_both_kinds_over_the_same_time(log: Any) -> None:
    """E467: the seven days had the security events of one, and the trend compared a day
    with security events to a day without."""
    now = datetime.now(UTC)
    for days_ago, audits, events in ((0, 1, 3), (1, 1, 3), (5, 2, 4)):
        at = now - timedelta(days=days_ago, hours=1)
        for _ in range(audits):
            await log.audit(at)
        await log.events([at] * events)

    overview = (await log.get("/health")).json()

    assert overview["total_events_24h"] == 4
    assert overview["total_events_7d"] == 14
    assert overview["event_trend"] == 0.0
    assert overview["total_events_7d"] == sum(d["total"] for d in overview["daily_histogram"])


async def test_the_numbers_of_a_site_are_those_of_its_list(db_session, log: Any) -> None:
    """E467: a security event belongs to no site. The list left them out, and the numbers
    above it counted those of the whole organization."""
    site = Site(id=uuid4(), organization_id=log.organization_id, name="Harbour", slug=uuid4().hex)
    db_session.add(site)
    await db_session.flush()
    now = datetime.now(UTC)
    await log.audit(now, site_id=site.id)
    await log.audit(now)
    await log.events([now] * 3)

    stats = (await log.get("/stats", site_id=str(site.id))).json()

    assert stats["total"] == len(await log.ids(site_id=str(site.id))) == 1
    assert sum(stats["by_level"].values()) == sum(stats["by_source"].values()) == 1
    assert sum(bar["count"] for bar in stats["by_hour"]) == 1
    assert (await log.get("/stats")).json()["total"] == 5


async def test_the_level_counts_are_those_of_the_list(log: Any) -> None:
    """E285: the numbers above the list agree with the levels in it."""
    now = datetime.now(UTC)
    await log.audit(now, "delete")
    await log.audit(now, "update", status="failure")
    await log.audit(now, "update", error_message="it broke")
    await log.events([now], "a_new_type")

    stats = (await log.get("/stats")).json()

    counted = {level: count for level, count in stats["by_level"].items() if count}
    assert counted == {"warning": 3, "error": 1}


async def test_each_hour_of_each_day_is_a_bar_of_its_own(log: Any) -> None:
    """E300: the last 48 hours were 24 bars, sorted by clock time from midnight."""
    now = datetime.now(UTC)
    for hours_ago, count in ((30, 3), (6, 1)):  # the same clock hour, a day apart
        for _ in range(count):
            await log.audit(now - timedelta(hours=hours_ago))
    await log.events([now - timedelta(hours=1)] * 2)

    bars = (await log.get("/stats", hours=48)).json()["by_hour"]

    assert [bar["count"] for bar in bars] == [3, 1, 2]
    assert bars[0]["hour"] == bars[1]["hour"] == (now - timedelta(hours=6)).strftime("%H:00")
