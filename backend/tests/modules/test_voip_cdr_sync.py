# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Stored call history is filled by a scheduled, bounded, incremental CDR sync.

``voip.sync_cdr`` was registered and never scheduled, the FreePBX client's CDR
read returned ``[]`` in every auth mode, and the task logged in with an empty
password, so voip.call_logs stayed empty on every install: the Call History
page and its stats showed nothing, indistinguishable from "nobody called".

Runs the real task body against the real database with only the PBX transport
replaced: PBX + extensions rows -> ``voip.sync_cdr`` -> CallLog rows (direction
and status normalised) -> a second run re-reads from the newest stored call and
adds nothing -> the outcome is recorded on the PBX row. A PBX connected without
an Admin API application is recorded as unsupported without being contacted.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from uuid import uuid4
from zoneinfo import ZoneInfo

import pytest
from sqlalchemy import delete, select, update

from app.adapters.base import AdapterResult
from app.core.crypto import encrypt_credential
from app.db.session import CelerySessionLocal
from app.models.core import Organization, Site
from app.modules.voip import tasks
from app.modules.voip.models import PBX, CallLog, Extension


class _FakeCdrAdapter:
    """Stands in for FreePBXAdapter; serves CDR rows by day."""

    by_day: dict[str, list[dict]] = {}
    requested: list[str] = []
    pages: list[tuple[str, int]] = []
    connected = 0

    def __init__(self, **_kwargs):
        pass

    async def __aenter__(self):
        type(self).connected += 1
        return self

    async def __aexit__(self, *_exc):
        return False

    async def search_call_logs(self, *, start_date, end_date, limit, offset=0):
        assert start_date == end_date and limit == tasks.CDR_PAGE_SIZE
        if not offset:
            type(self).requested.append(start_date)
        type(self).pages.append((start_date, offset))
        rows = type(self).by_day.get(start_date, [])[offset : offset + limit]
        return AdapterResult.ok(data=[dict(r) for r in rows])


def _cdr(uniqueid, when, src, dst, disposition="ANSWERED", duration=60):
    return {
        "uniqueid": uniqueid,
        "calldate": when.strftime("%Y-%m-%d %H:%M:%S"),
        "src": src,
        "cnum": src,
        "dst": dst,
        "disposition": disposition,
        "duration": str(duration),
        "billsec": str(max(duration - 5, 0)),
    }


@pytest.fixture
def pbx(monkeypatch):
    import app.adapters.freepbx as freepbx_pkg

    org, site, pbx_id, bare_id = uuid4(), uuid4(), uuid4(), uuid4()
    _FakeCdrAdapter.by_day, _FakeCdrAdapter.requested, _FakeCdrAdapter.connected = {}, [], 0
    _FakeCdrAdapter.pages = []
    monkeypatch.setattr(freepbx_pkg, "FreePBXAdapter", _FakeCdrAdapter)

    async def _create():
        async with CelerySessionLocal() as db:
            db.add(Organization(id=org, name="CDR fixture", slug="cdr-" + org.hex))
            await db.flush()
            db.add(Site(id=site, name="CDR site", slug="cdr-" + site.hex, organization_id=org))
            await db.flush()
            db.add_all(
                [
                    PBX(
                        id=pbx_id,
                        site_id=site,
                        name="pbx",
                        pbx_type="freepbx",
                        ip_address="192.0.2.30",
                        settings={"api_username": "admin"},
                        web_password_enc=encrypt_credential("web"),
                        api_client_id="client-id",
                        api_client_secret_enc=encrypt_credential("client-secret"),
                    ),
                    # Connected with a web session only: cannot serve CDR.
                    PBX(
                        id=bare_id,
                        site_id=site,
                        name="bare",
                        pbx_type="freepbx",
                        ip_address="192.0.2.31",
                        settings={"api_username": "admin"},
                        web_password_enc=encrypt_credential("web"),
                    ),
                ]
            )
            await db.flush()
            db.add_all(
                [
                    Extension(pbx_id=pbx_id, extension_number=n, display_name=n)
                    for n in ("101", "102")
                ]
            )
            await db.commit()

    async def _drop():
        async with CelerySessionLocal() as db:
            await db.execute(delete(CallLog).where(CallLog.pbx_id.in_([pbx_id, bare_id])))
            await db.execute(delete(Extension).where(Extension.pbx_id == pbx_id))
            await db.execute(delete(PBX).where(PBX.id.in_([pbx_id, bare_id])))
            await db.execute(delete(Site).where(Site.id == site))
            await db.execute(delete(Organization).where(Organization.id == org))
            await db.commit()

    asyncio.run(_create())
    try:
        yield {"id": pbx_id, "bare": bare_id, "org": org}
    finally:
        asyncio.run(_drop())


def _read(pbx_id):
    async def _go():
        async with CelerySessionLocal() as db:
            calls = list(
                (await db.execute(select(CallLog).where(CallLog.pbx_id == pbx_id))).scalars()
            )
            row = await db.get(PBX, pbx_id)
            return calls, dict(row.settings or {})

    return asyncio.run(_go())


def test_call_records_are_imported_once_and_resumed_from_the_newest(pbx):
    now = datetime.now(UTC).replace(microsecond=0)
    today, yesterday = now.date().isoformat(), (now - timedelta(days=1)).date().isoformat()
    _FakeCdrAdapter.by_day = {
        yesterday: [_cdr("u1", now - timedelta(days=1), "+15550100", "101")],
        today: [
            _cdr("u2", now - timedelta(minutes=30), "101", "+15550199", "NO ANSWER", 0),
            _cdr("u3", now - timedelta(minutes=5), "101", "102"),
        ],
    }

    first = tasks.sync_cdr.run(str(pbx["id"]))

    assert first["status"] == "ok" and first["new_records"] == 3, first
    # First sync of a PBX: bounded backfill, one request per day, oldest first.
    assert (
        _FakeCdrAdapter.requested[0]
        == (now.date() - timedelta(days=tasks.CDR_BACKFILL_DAYS)).isoformat()
    )
    # And the day after, which a PBX east of UTC may be in already (E1503).
    tomorrow = (now.date() + timedelta(days=1)).isoformat()
    assert _FakeCdrAdapter.requested[-2:] == [today, tomorrow]
    calls, settings = _read(pbx["id"])
    shape = {c.unique_id: (c.direction, c.status, c.caller_number, c.callee_number) for c in calls}
    assert shape == {
        "u1": ("inbound", "completed", "+15550100", "101"),
        "u2": ("outbound", "no_answer", "101", "+15550199"),
        "u3": ("internal", "completed", "101", "102"),
    }
    assert settings["cdr_sync"]["status"] == "ok"
    assert settings["cdr_sync"]["imported"] == 3

    # Second run: resumes from the last day read (today), reads the day before it
    # again, and stores nothing twice.
    assert settings["cdr_sync"]["read_through"] == today
    _FakeCdrAdapter.requested = []
    second = tasks.sync_cdr.run(str(pbx["id"]))

    assert second["status"] == "ok" and second["new_records"] == 0, second
    assert _FakeCdrAdapter.requested == [yesterday, today, tomorrow]
    calls, settings = _read(pbx["id"])
    assert sorted(c.unique_id for c in calls) == ["u1", "u2", "u3"]
    assert settings["cdr_sync"]["imported"] == 0


def test_a_pbx_without_an_admin_api_app_is_recorded_unsupported_not_contacted(pbx):
    result = tasks.sync_cdr.run(str(pbx["bare"]))

    assert result["status"] == "unsupported"
    assert _FakeCdrAdapter.connected == 0
    calls, settings = _read(pbx["bare"])
    assert calls == []
    assert settings["cdr_sync"]["status"] == "unsupported"
    assert "OAuth2" in settings["cdr_sync"]["error"]


def test_the_beat_fan_out_queues_every_active_pbx(pbx, monkeypatch):
    queued: list[str] = []
    monkeypatch.setattr(tasks.sync_cdr, "apply_async", lambda args, **_kw: queued.append(args[0]))

    tasks.sync_all_cdr.run()

    assert {str(pbx["id"]), str(pbx["bare"])} <= set(queued)


def test_an_organization_that_disabled_voip_is_not_polled(pbx, monkeypatch):
    from app.modules.models import OrganizationModule

    async def _disable():
        async with CelerySessionLocal() as db:
            db.add(
                OrganizationModule(organization_id=pbx["org"], module_id="voip", is_enabled=False)
            )
            await db.commit()

    asyncio.run(_disable())
    queued: list[str] = []
    monkeypatch.setattr(tasks.sync_cdr, "apply_async", lambda args, **_kw: queued.append(args[0]))
    try:
        tasks.sync_all_cdr.run()
    finally:

        async def _enable():
            async with CelerySessionLocal() as db:
                await db.execute(
                    delete(OrganizationModule).where(
                        OrganizationModule.organization_id == pbx["org"]
                    )
                )
                await db.commit()

        asyncio.run(_enable())

    assert not {str(pbx["id"]), str(pbx["bare"])} & set(queued)


def test_the_cdr_sync_is_on_the_beat_schedule():
    from app.core.celery_app import celery_app

    entries = [
        e for e in celery_app.conf.beat_schedule.values() if e["task"] == "voip.sync_all_cdr"
    ]
    assert len(entries) == 1
    assert entries[0]["options"]["queue"] == "default"


# --------------------------------------------------------------------------
# The FreePBX client's CDR read: honest about what it cannot do
# --------------------------------------------------------------------------


def _client(mode):
    from app.adapters.freepbx.rest_client import FreePBXRestClient

    client = FreePBXRestClient("192.0.2.30", "admin", "pw")
    client._auth_mode = mode
    return client


async def test_a_web_session_cannot_read_cdr_and_says_so():
    from app.adapters.freepbx.exceptions import FreePBXApiError

    with pytest.raises(FreePBXApiError, match="OAuth2"):
        await _client("session").search_cdr(start_date="2026-11-01")


async def test_the_admin_api_read_sends_validated_literals_and_parses_rows(monkeypatch):
    client = _client("oauth2")
    sent: list[str] = []

    async def _graphql(query, variables=None, **_kw):
        sent.append(query)
        return {
            "fetchAllCdrs": {
                "cdrs": [{"uniqueid": "a", "src": "101"}, {"uniqueid": "b", "src": "102"}],
                "totalCount": 2,
                "status": True,
            }
        }

    monkeypatch.setattr(client, "_graphql", _graphql)

    rows = await client.search_cdr(start_date="2026-11-01", end_date="2026-11-01", src="102")

    assert rows == [{"uniqueid": "b", "src": "102"}]
    assert 'startDate: "2026-11-01"' in sent[0] and "fetchAllCdrs(" in sent[0]
    assert " calldate timestamp " in sent[0]  # the instant, not only the PBX's local time


async def test_a_malformed_date_never_reaches_the_query(monkeypatch):
    from app.adapters.freepbx.exceptions import FreePBXApiError

    client = _client("oauth2")
    monkeypatch.setattr(client, "_graphql", lambda *_a, **_k: pytest.fail("query sent"))
    with pytest.raises(FreePBXApiError, match="YYYY-MM-DD"):
        await client.search_cdr(start_date='2026-11-01") { injected }')


def test_the_import_gets_past_a_quiet_stretch_longer_than_a_run(pbx):
    """Release gate 09: each run resumed from the newest stored call's day and read
    CDR_MAX_DAYS_PER_RUN days from there; after a quieter stretch than that, every run
    read the same empty days, and later calls were never imported."""
    now = datetime.now(UTC).replace(microsecond=0)
    quiet = tasks.CDR_MAX_DAYS_PER_RUN + 4
    long_ago = now - timedelta(days=quiet)
    today = now.date().isoformat()

    async def _stored_long_ago():
        from app.modules.voip.service import VoIPService

        async with CelerySessionLocal() as db:
            await VoIPService(db).create_call_log(
                pbx_id=pbx["id"], direction="inbound", **_cdr("old", long_ago, "+15550100", "101")
            )
            await db.commit()

    asyncio.run(_stored_long_ago())  # the last call, a quiet stretch ago
    _FakeCdrAdapter.by_day = {today: [_cdr("new", now - timedelta(minutes=5), "101", "102")]}
    for _ in range(3):
        _FakeCdrAdapter.requested = []
        tasks.sync_cdr.run(str(pbx["id"]))
        if today in _FakeCdrAdapter.requested:
            break

    calls, settings = _read(pbx["id"])
    assert sorted(c.unique_id for c in calls) == ["new", "old"]
    assert settings["cdr_sync"]["through"] == today


def test_a_run_that_stops_records_the_last_day_it_read(pbx, monkeypatch):
    """Release gate 09: ``through`` named the run's last day even when a read failed
    before it, so the sync said it had read days it never asked for."""
    now = datetime.now(UTC).replace(microsecond=0)
    first = now.date() - timedelta(days=tasks.CDR_BACKFILL_DAYS)
    broken = (first + timedelta(days=2)).isoformat()
    real = _FakeCdrAdapter.search_call_logs

    async def _fails_on_the_third_day(self, *, start_date, end_date, limit, offset=0):
        if start_date == broken:
            type(self).requested.append(start_date)
            return AdapterResult.fail(error="CDR read failed", error_code="QUERY_FAILED")
        return await real(
            self, start_date=start_date, end_date=end_date, limit=limit, offset=offset
        )

    monkeypatch.setattr(_FakeCdrAdapter, "search_call_logs", _fails_on_the_third_day)
    result = tasks.sync_cdr.run(str(pbx["id"]))

    assert result["status"] == "error"
    _calls, settings = _read(pbx["id"])
    assert settings["cdr_sync"]["through"] == (first + timedelta(days=1)).isoformat()
    assert settings["cdr_sync"]["read_through"] == (first + timedelta(days=1)).isoformat()


def _set_state(pbx_id, state):
    async def _go():
        async with CelerySessionLocal() as db:
            row = await db.get(PBX, pbx_id)
            row.settings = {**(row.settings or {}), "cdr_sync": state}
            await db.commit()

    asyncio.run(_go())


def _store_call(pbx_id, uniqueid, when):
    async def _go():
        from app.modules.voip.service import VoIPService

        async with CelerySessionLocal() as db:
            await VoIPService(db).create_call_log(
                pbx_id=pbx_id, direction="internal", **_cdr(uniqueid, when, "101", "102")
            )
            await db.commit()

    asyncio.run(_go())


def _days(first, last):
    return [(first + timedelta(days=i)).isoformat() for i in range((last - first).days + 1)]


def test_a_failed_run_keeps_the_checkpoint_it_started_from(pbx, monkeypatch):
    """of gate 09: a failed run replaced the state, and only a successful
    run's checkpoint was trusted, so the next run started over from the stored calls."""
    today = datetime.now(UTC).date()
    tasks.sync_cdr.run(str(pbx["id"]))  # reads the backfill through today

    async def _down(self, *, start_date, end_date, limit, offset=0):
        return AdapterResult.fail(error="PBX unreachable", error_code="CONNECTION_FAILED")

    with monkeypatch.context() as m:
        m.setattr(_FakeCdrAdapter, "search_call_logs", _down)
        assert tasks.sync_cdr.run(str(pbx["id"]))["status"] == "error"
    _calls, settings = _read(pbx["id"])
    assert settings["cdr_sync"]["read_through"] == today.isoformat()

    _FakeCdrAdapter.requested = []
    assert tasks.sync_cdr.run(str(pbx["id"]))["status"] == "ok"
    assert _FakeCdrAdapter.requested == _days(today - timedelta(days=1), today + timedelta(days=1))


def test_a_record_the_pbx_dates_on_a_day_already_read_is_imported(pbx):
    """of gate 09: a PBX dates its records in its own time zone, up to a day
    behind UTC's date, and can write one late; the day before the checkpoint is read
    again."""
    now = datetime.now(UTC).replace(microsecond=0)
    yesterday = (now - timedelta(days=1)).date().isoformat()
    tasks.sync_cdr.run(str(pbx["id"]))  # reads through today: nothing yet
    _FakeCdrAdapter.by_day = {yesterday: [_cdr("late", now - timedelta(days=1), "101", "102")]}

    tasks.sync_cdr.run(str(pbx["id"]))

    calls, _settings = _read(pbx["id"])
    assert [c.unique_id for c in calls] == ["late"]


def test_a_call_is_stored_at_the_instant_the_pbx_stamps_not_its_local_clock(pbx):
    """FreePBX's `calldate` is the PBX's local time with no zone: the lab PBX (US/Eastern)
    wrote 01:25:12 for a call at 06:25:12 UTC, and it was stored as 01:25:12 UTC, five
    hours early. The Admin API's `timestamp` is the instant; a row without one keeps
    its `calldate` as before."""
    now = datetime.now(UTC).replace(microsecond=0)
    eastern = now - timedelta(hours=5)  # the wall clock an Eastern PBX writes
    stamped = {**_cdr("stamped", eastern, "101", "102"), "timestamp": int(now.timestamp())}
    _FakeCdrAdapter.by_day = {
        now.date().isoformat(): [stamped, _cdr("unstamped", eastern, "101", "102")]
    }

    assert tasks.sync_cdr.run(str(pbx["id"]))["new_records"] == 2

    calls, _settings = _read(pbx["id"])
    assert {c.unique_id: c.start_time for c in calls} == {
        "stamped": now,
        "unstamped": eastern,
    }


def test_a_call_imported_at_the_pbx_clock_is_restamped_when_read_again(pbx):
    """SORT row 112: a call imported before the import read `timestamp` was stored at
    its `calldate` read as UTC; the next run that reads it again stores the instant
    the PBX stamped. Nothing new is imported."""
    now = datetime.now(UTC).replace(microsecond=0)
    eastern = now - timedelta(hours=5)
    before_the_fix = _cdr("restamped", eastern, "101", "102")  # imported without it
    _FakeCdrAdapter.by_day = {now.date().isoformat(): [before_the_fix]}
    assert tasks.sync_cdr.run(str(pbx["id"]))["new_records"] == 1
    stamped = {**before_the_fix, "timestamp": int(now.timestamp())}
    _FakeCdrAdapter.by_day = {now.date().isoformat(): [stamped]}

    assert tasks.sync_cdr.run(str(pbx["id"]))["new_records"] == 0

    calls, _settings = _read(pbx["id"])
    assert {c.unique_id: c.start_time for c in calls} == {"restamped": now}


def test_a_call_stored_with_a_later_date_does_not_move_the_checkpoint(pbx):
    """of gate 09: the newest stored call set the resume point, so a call
    stored with a wrong (current) date skipped every day between."""
    now = datetime.now(UTC).replace(microsecond=0)
    checkpoint = now.date() - timedelta(days=12)
    _set_state(
        pbx["id"],
        {"status": "ok", "through": checkpoint.isoformat(), "read_through": checkpoint.isoformat()},
    )
    _store_call(pbx["id"], "misdated", now)

    tasks.sync_cdr.run(str(pbx["id"]))

    first = checkpoint - timedelta(days=tasks.CDR_REREAD_DAYS)
    assert _FakeCdrAdapter.requested == _days(
        first, first + timedelta(days=tasks.CDR_MAX_DAYS_PER_RUN - 1)
    )


def test_a_failed_run_state_from_before_the_checkpoint_is_not_trusted(pbx):
    """Before gate 09 a failed run set ``through`` to its whole window's last day,
    days it never read; such a state resumes from the stored calls."""
    today = datetime.now(UTC).date()
    _set_state(pbx["id"], {"status": "error", "through": today.isoformat()})

    tasks.sync_cdr.run(str(pbx["id"]))

    assert (
        _FakeCdrAdapter.requested[0]
        == (today - timedelta(days=tasks.CDR_BACKFILL_DAYS)).isoformat()
    )


def _set_app(pbx_id, client_id):
    async def _go():
        async with CelerySessionLocal() as db:
            row = await db.get(PBX, pbx_id)
            row.api_client_id = client_id
            await db.commit()

    asyncio.run(_go())


def test_a_pbx_without_its_api_app_for_a_while_keeps_its_checkpoint(pbx):
    """of gate 09: the unsupported state replaced the checkpoint, so the import
    started a new backfill once the application was back and skipped the days between."""
    today = datetime.now(UTC).date()
    checkpoint = today - timedelta(days=12)
    _set_state(pbx["id"], {"status": "ok", "read_through": checkpoint.isoformat()})
    _set_app(pbx["id"], None)
    assert tasks.sync_cdr.run(str(pbx["id"]))["status"] == "unsupported"
    _set_app(pbx["id"], "client-id")

    tasks.sync_cdr.run(str(pbx["id"]))

    assert (
        _FakeCdrAdapter.requested[0]
        == (checkpoint - timedelta(days=tasks.CDR_REREAD_DAYS)).isoformat()
    )


def test_a_day_past_the_cap_stays_shown_through_a_while_without_the_api_app(pbx):
    """the unsupported state replaced the whole sync state, so
    the days imported in part went with it, and the next run with the application
    back answered ok: the import looked whole."""
    today = datetime.now(UTC).date()
    busy = today - timedelta(days=5)
    _set_state(
        pbx["id"],
        {
            "status": "partial",
            "read_through": (today - timedelta(days=1)).isoformat(),
            "truncated_days": [busy.isoformat()],
        },
    )
    _set_app(pbx["id"], None)
    assert tasks.sync_cdr.run(str(pbx["id"]))["status"] == "unsupported"
    _calls, settings = _read(pbx["id"])
    assert settings["cdr_sync"]["truncated_days"] == [busy.isoformat()]
    _set_app(pbx["id"], "client-id")

    result = tasks.sync_cdr.run(str(pbx["id"]))

    assert result["status"] == "partial"
    assert busy.isoformat() in result["error"]


def test_a_first_import_that_read_nothing_anchors_its_start(pbx, monkeypatch):
    """of gate 09: a first import that failed on its first day left no
    checkpoint, so the backfill window moved forward with the date and its first day
    was never read."""
    today = datetime.now(UTC).date()

    async def _down(self, *, start_date, end_date, limit, offset=0):
        return AdapterResult.fail(error="PBX unreachable", error_code="CONNECTION_FAILED")

    monkeypatch.setattr(_FakeCdrAdapter, "search_call_logs", _down)
    assert tasks.sync_cdr.run(str(pbx["id"]))["status"] == "error"

    _calls, settings = _read(pbx["id"])
    first = today - timedelta(days=tasks.CDR_BACKFILL_DAYS)
    assert settings["cdr_sync"]["read_through"] == (first - timedelta(days=1)).isoformat()
    assert settings["cdr_sync"]["through"] is None


def test_a_checkpoint_after_today_is_held_to_today(pbx):
    """of gate 09: a checkpoint written under a clock set ahead outlived the
    correction and, after a pause, skipped the days up to it."""
    today = datetime.now(UTC).date()
    _set_state(
        pbx["id"],
        {"status": "ok", "read_through": (today + timedelta(days=7)).isoformat()},
    )

    tasks.sync_cdr.run(str(pbx["id"]))

    assert _FakeCdrAdapter.requested == _days(today - timedelta(days=1), today + timedelta(days=1))
    _calls, settings = _read(pbx["id"])
    assert settings["cdr_sync"]["read_through"] == today.isoformat()


def test_a_successful_state_from_before_resumes_from_its_through(pbx):
    today = datetime.now(UTC).date()
    _set_state(pbx["id"], {"status": "ok", "through": (today - timedelta(days=5)).isoformat()})

    tasks.sync_cdr.run(str(pbx["id"]))

    assert _FakeCdrAdapter.requested == _days(today - timedelta(days=6), today + timedelta(days=1))


def _busy_day(day, count):
    """``count`` calls on ``day``, newest first as the PBX returns them."""
    start = datetime(day.year, day.month, day.day, 9, tzinfo=UTC)
    return [
        _cdr(f"busy-{day.isoformat()}-{i}", start + timedelta(seconds=count - i), "101", "555")
        for i in range(count)
    ]


def test_a_day_with_more_calls_than_a_page_is_read_in_full(pbx, monkeypatch):
    """Tracked High of release gate 09: one request per day stopped at its 2000-record
    cap and the checkpoint moved past the rest of that day, so those calls were never
    imported. The day is now read page by page."""
    monkeypatch.setattr(tasks, "CDR_PAGE_SIZE", 3)
    today = datetime.now(UTC).date()
    busy = today - timedelta(days=2)
    _FakeCdrAdapter.by_day = {busy.isoformat(): _busy_day(busy, 7)}

    result = tasks.sync_cdr.run(str(pbx["id"]))

    assert result["status"] == "ok" and result["new_records"] == 7
    assert [o for d, o in _FakeCdrAdapter.pages if d == busy.isoformat()] == [0, 3, 6]
    calls, settings = _read(pbx["id"])
    assert len(calls) == 7
    assert settings["cdr_sync"]["truncated_days"] == []
    assert settings["cdr_sync"]["read_through"] == today.isoformat()


def test_a_day_past_the_safety_cap_is_imported_in_part_and_says_so(pbx, monkeypatch):
    monkeypatch.setattr(tasks, "CDR_PAGE_SIZE", 3)
    monkeypatch.setattr(tasks, "CDR_MAX_RECORDS_PER_DAY", 6)
    today = datetime.now(UTC).date()
    busy = today - timedelta(days=2)
    _FakeCdrAdapter.by_day = {busy.isoformat(): _busy_day(busy, 8)}

    result = tasks.sync_cdr.run(str(pbx["id"]))

    assert result["status"] == "partial" and result["new_records"] == 6
    assert busy.isoformat() in result["error"]
    _calls, settings = _read(pbx["id"])
    assert settings["cdr_sync"]["truncated_days"] == [busy.isoformat()]
    # Not a run that is stuck on one day for good: the import moves on.
    assert settings["cdr_sync"]["read_through"] == today.isoformat()


def test_a_day_past_the_cap_stays_shown_after_a_later_run(pbx, monkeypatch):
    """the next run, reading only later days, answered ok and cleared
    the day imported in part, and the import looked whole. It stays in the state, and
    the runs say partial, for CDR_TRUNCATED_SHOWN_DAYS."""
    today = datetime.now(UTC).date()
    busy = today - timedelta(days=5)
    aged = today - timedelta(days=tasks.CDR_TRUNCATED_SHOWN_DAYS + 1)
    _set_state(
        pbx["id"],
        {
            "read_through": (today - timedelta(days=1)).isoformat(),
            "truncated_days": [aged.isoformat(), busy.isoformat()],
        },
    )

    result = tasks.sync_cdr.run(str(pbx["id"]))

    assert busy.isoformat() not in _FakeCdrAdapter.requested  # not read again
    assert result["status"] == "partial"
    assert busy.isoformat() in result["error"]
    _calls, settings = _read(pbx["id"])
    assert settings["cdr_sync"]["truncated_days"] == [busy.isoformat()]


def test_a_page_that_fails_leaves_its_day_unread(pbx, monkeypatch):
    """A day whose second page failed was not read through: the next run reads it again
    and imports the rest; the calls of its first page are not stored twice."""
    monkeypatch.setattr(tasks, "CDR_PAGE_SIZE", 3)
    today = datetime.now(UTC).date()
    busy = today - timedelta(days=2)
    _FakeCdrAdapter.by_day = {busy.isoformat(): _busy_day(busy, 5)}
    real = _FakeCdrAdapter.search_call_logs

    async def _second_page_fails(self, *, start_date, end_date, limit, offset=0):
        if start_date == busy.isoformat() and offset:
            return AdapterResult.fail(error="PBX timed out", error_code="TIMEOUT")
        return await real(
            self, start_date=start_date, end_date=end_date, limit=limit, offset=offset
        )

    with monkeypatch.context() as m:
        m.setattr(_FakeCdrAdapter, "search_call_logs", _second_page_fails)
        assert tasks.sync_cdr.run(str(pbx["id"]))["status"] == "error"
    calls, settings = _read(pbx["id"])
    assert len(calls) == 3
    assert settings["cdr_sync"]["read_through"] == (busy - timedelta(days=1)).isoformat()

    assert tasks.sync_cdr.run(str(pbx["id"]))["status"] == "ok"
    calls, _settings = _read(pbx["id"])
    assert sorted(c.unique_id for c in calls) == sorted(r["uniqueid"] for r in _busy_day(busy, 5))


async def test_the_admin_api_pages_on_the_server(monkeypatch):
    """``after`` is the server's row offset within the dates (FreePBX 16 and 17); a
    client-side offset over ``first: limit + offset`` rows could never get past the
    request's own cap."""
    client = _client("oauth2")
    sent: list[str] = []

    async def _graphql(query, variables=None, **_kw):
        sent.append(query)
        return {"fetchAllCdrs": {"cdrs": [{"uniqueid": "c"}], "totalCount": 9, "status": True}}

    monkeypatch.setattr(client, "_graphql", _graphql)

    rows = await client.search_cdr(
        start_date="2026-11-01", end_date="2026-11-01", limit=1000, offset=4000
    )
    first_page = await client.search_cdr(start_date="2026-11-01", end_date="2026-11-01")
    filtered = await client.search_cdr(start_date="2026-11-01", end_date="2026-11-01", src="1")

    assert rows == [{"uniqueid": "c"}] and first_page == [{"uniqueid": "c"}]
    assert "first: 1000, after: 4000," in sent[0]
    assert "after" not in sent[1] and "first: 100," in sent[1]
    assert "after" not in sent[2] and filtered == []


def test_an_import_keeps_a_login_saved_while_it_ran(pbx, monkeypatch):
    """E181: an import can take minutes; its outcome was written back together with the
    PBX settings read before it, so a login saved meanwhile was undone."""
    real = _FakeCdrAdapter.search_call_logs

    async def _a_login_is_saved_now(self, **kwargs):
        async with CelerySessionLocal() as db:
            await db.execute(
                update(PBX)
                .where(PBX.id == pbx["id"])
                .values(settings={"api_username": "admin", "ami_secret": "new"})
            )
            await db.commit()
        return await real(self, **kwargs)

    monkeypatch.setattr(_FakeCdrAdapter, "search_call_logs", _a_login_is_saved_now)

    assert tasks.sync_cdr.run(str(pbx["id"]))["status"] == "ok"

    _calls, settings = _read(pbx["id"])
    assert settings["ami_secret"] == "new"
    assert settings["cdr_sync"]["status"] == "ok"


def test_calls_imported_before_the_extensions_were_known_are_corrected(pbx):
    """E194: without extensions every call was stored as inbound, and stayed so: a call
    read again kept its row, and older days are not read again at all."""
    now = datetime.now(UTC).replace(microsecond=0)
    today = now.date().isoformat()

    async def _imported_without_extensions():
        from app.modules.voip.service import VoIPService

        async with CelerySessionLocal() as db:
            service = VoIPService(db)
            for uid, days, src, dst in (
                ("old-out", 5, "101", "+15550199"),
                ("old-internal", 5, "101", "102"),
                ("old-in", 5, "+15550100", "101"),
                ("new-out", 0, "+15550111", "+15550199"),
            ):
                record = _cdr(uid, now - timedelta(days=days), src, dst)
                await service.create_call_log(pbx_id=pbx["id"], direction="inbound", **record)
            await db.commit()

    asyncio.run(_imported_without_extensions())
    _set_state(pbx["id"], {"status": "ok", "read_through": today})
    # An outgoing call shows the trunk's number as ``src``; ``cnum`` is the extension.
    again = {**_cdr("new-out", now, "+15550111", "+15550199"), "cnum": "102"}
    _FakeCdrAdapter.by_day = {today: [again]}

    tasks.sync_cdr.run(str(pbx["id"]))

    calls, _settings = _read(pbx["id"])
    assert {c.unique_id: c.direction for c in calls} == {
        "old-out": "outbound",
        "old-internal": "internal",
        "old-in": "inbound",
        "new-out": "outbound",
    }


@pytest.mark.parametrize(
    ("times", "ringing"),
    [
        ({"duration": "75", "billsec": "60"}, 15),
        ({"duration": "20", "billsec": "0"}, 20),
        ({"duration": "5", "billsec": "9"}, 0),
        ({"duration": "75"}, 0),
        ({"duration": "75", "ring_duration_seconds": 4}, 4),
    ],
)
async def test_the_ring_time_is_the_part_before_the_answer(times, ringing):
    """E202: ``billsec``, the time talked, was stored as the time the phone rang."""
    from types import SimpleNamespace

    from app.modules.voip.service import VoIPService

    service = VoIPService(SimpleNamespace(add=lambda _row: None))

    call = await service.create_call_log(pbx_id=uuid4(), src="101", dst="102", **times)

    assert call.ring_duration_seconds == ringing


def test_a_page_that_overlaps_the_one_before_stores_no_call_twice(pbx, monkeypatch):
    """E1498: a call written while a busy day is read pushes the end of one page onto the
    next, and that call was stored twice. The legs of one call, which share its id, stay."""
    monkeypatch.setattr(tasks, "CDR_PAGE_SIZE", 3)
    busy = datetime.now(UTC).date() - timedelta(days=2)
    rows = _busy_day(busy, 5)
    rows[4] = {**rows[4], "uniqueid": rows[3]["uniqueid"], "dst": "102"}  # another leg
    real = _FakeCdrAdapter.search_call_logs

    async def _one_more_call_meanwhile(self, *, start_date, end_date, limit, offset=0):
        got = await real(self, start_date=start_date, end_date=end_date, limit=limit, offset=offset)
        if start_date == busy.isoformat() and not offset:
            when = datetime(busy.year, busy.month, busy.day, 10, tzinfo=UTC)
            _FakeCdrAdapter.by_day = {start_date: [_cdr("meanwhile", when, "101", "555"), *rows]}
        return got

    _FakeCdrAdapter.by_day = {busy.isoformat(): rows}
    monkeypatch.setattr(_FakeCdrAdapter, "search_call_logs", _one_more_call_meanwhile)

    result = tasks.sync_cdr.run(str(pbx["id"]))

    calls, _settings = _read(pbx["id"])
    assert sorted((c.unique_id, c.callee_number) for c in calls) == sorted(
        (r["uniqueid"], r["dst"]) for r in rows
    )
    assert result["new_records"] == 5


def test_the_legs_of_a_call_on_two_pages_are_both_stored(pbx, monkeypatch):
    """The legs of a call have one id, and those of a queue call start together: each stays,
    also when the day is read again."""
    monkeypatch.setattr(tasks, "CDR_PAGE_SIZE", 3)
    busy = datetime.now(UTC).date() - timedelta(days=2)
    rows = _busy_day(busy, 7)
    rows[3] = {**rows[3], "uniqueid": rows[2]["uniqueid"], "dst": "103"}
    rows[6] = {**rows[5], "dst": "104", "duration": "7"}  # the same start too
    _FakeCdrAdapter.by_day = {busy.isoformat(): rows}
    wanted = sorted((r["uniqueid"], r["dst"]) for r in rows)

    assert tasks.sync_cdr.run(str(pbx["id"]))["new_records"] == 7
    for _again in range(2):
        calls, _settings = _read(pbx["id"])
        assert sorted((c.unique_id, c.callee_number) for c in calls) == wanted
        assert tasks.sync_cdr.run(str(pbx["id"]))["new_records"] == 0


def test_a_leg_that_comes_after_the_first_one_was_stored_is_kept(pbx):
    """E1816: it was taken for the stored one, by the id they share, now and in every later
    run, and never kept."""
    busy = datetime.now(UTC).date()
    rows = _busy_day(busy, 2)
    rows[1] = {**rows[1], "uniqueid": rows[0]["uniqueid"], "dst": "103"}
    _FakeCdrAdapter.by_day = {busy.isoformat(): rows[1:]}
    assert tasks.sync_cdr.run(str(pbx["id"]))["new_records"] == 1

    _FakeCdrAdapter.by_day = {busy.isoformat(): rows}
    assert tasks.sync_cdr.run(str(pbx["id"]))["new_records"] == 1
    calls, _settings = _read(pbx["id"])
    assert sorted(c.callee_number for c in calls) == sorted(r["dst"] for r in rows)


def test_calls_are_not_stored_again_after_the_time_zone_of_the_pbx_was_changed(pbx):
    """E1824: FreePBX works its ``timestamp`` out of the local ``calldate`` and its own zone, so
    a corrected zone moves the calls of before too, and the days read again were stored a
    second time. They keep the time they had; another leg is still another call."""
    busy = datetime.now(UTC).date() - timedelta(days=1)
    rows = _busy_day(busy, 3)
    rows[1] = {**rows[1], "uniqueid": rows[0]["uniqueid"], "dst": "103"}
    for row in rows:  # a PBX five hours behind UTC, and later one an hour ahead of it
        local = datetime.fromisoformat(row["calldate"]).replace(tzinfo=UTC)
        row["timestamp"] = int(local.timestamp()) + 5 * 3600
    _FakeCdrAdapter.by_day = {busy.isoformat(): rows}
    assert tasks.sync_cdr.run(str(pbx["id"]))["new_records"] == 3
    before = sorted((c.unique_id, c.callee_number, c.start_time) for c in _read(pbx["id"])[0])

    moved = [{**row, "timestamp": row["timestamp"] - 6 * 3600} for row in rows]
    leg = {**moved[0], "timestamp": moved[0]["timestamp"] + 7, "dst": "104"}
    _FakeCdrAdapter.by_day = {busy.isoformat(): [leg, *moved]}
    assert tasks.sync_cdr.run(str(pbx["id"]))["new_records"] == 1
    after = sorted((c.unique_id, c.callee_number, c.start_time) for c in _read(pbx["id"])[0])
    assert [call for call in after if call[1] != "104"] == before
    assert tasks.sync_cdr.run(str(pbx["id"]))["new_records"] == 0


def test_a_leg_a_quarter_of_an_hour_later_is_not_taken_for_the_stored_one(pbx):
    """A queue that rings the same extension again, as long as before: the leg read first took
    the row of the other one, which was stored a second time, and was not stored itself."""
    busy = datetime.now(UTC).date() - timedelta(days=1)
    first = _busy_day(busy, 1)[0]
    start = datetime.fromisoformat(first["calldate"]).replace(tzinfo=UTC)
    first["timestamp"] = int(start.timestamp())
    _FakeCdrAdapter.by_day = {busy.isoformat(): [first]}
    assert tasks.sync_cdr.run(str(pbx["id"]))["new_records"] == 1

    later = start + timedelta(minutes=15)
    second = {
        **first,
        "calldate": later.strftime("%Y-%m-%d %H:%M:%S"),
        "timestamp": int(later.timestamp()),
    }
    _FakeCdrAdapter.by_day = {busy.isoformat(): [second, first]}
    assert tasks.sync_cdr.run(str(pbx["id"]))["new_records"] == 1
    assert sorted(c.start_time for c in _read(pbx["id"])[0]) == [start, later]
    assert tasks.sync_cdr.run(str(pbx["id"]))["new_records"] == 0


def test_stored_calls_are_looked_up_a_page_at_a_time(pbx, monkeypatch):
    """E1499: each record read had a query of its own over a table that only grows and has
    no index for it, so a busy PBX's import took longer every week, then its whole time."""
    from sqlalchemy import event
    from sqlalchemy.engine import Engine

    monkeypatch.setattr(tasks, "CDR_PAGE_SIZE", 4)
    busy = datetime.now(UTC).date() - timedelta(days=2)
    _FakeCdrAdapter.by_day = {busy.isoformat(): _busy_day(busy, 10)}
    looked_up: list[str] = []

    def _count(_conn, _cursor, statement, *_a):
        by_id = ("call_logs.unique_id =", "call_logs.unique_id IN")
        if statement.startswith("SELECT") and any(where in statement for where in by_id):
            looked_up.append(statement)

    event.listen(Engine, "before_cursor_execute", _count)
    try:
        assert tasks.sync_cdr.run(str(pbx["id"]))["new_records"] == 10
    finally:
        event.remove(Engine, "before_cursor_execute", _count)

    assert len(looked_up) == 3
    indexed = [[c.name for c in index.columns] for index in CallLog.__table__.indexes]
    assert ["pbx_id", "unique_id"] in indexed


def test_a_run_that_is_cut_off_goes_on_where_it_stopped(pbx, monkeypatch):
    """E1499: nothing was committed before the last day, so a run stopped at its time limit
    kept nothing, and every later run began at the same day and was stopped again."""
    today = datetime.now(UTC).date()
    first = today - timedelta(days=tasks.CDR_BACKFILL_DAYS)
    second, third = first + timedelta(days=1), first + timedelta(days=2)
    _set_state(pbx["id"], {"status": "error", "error": "the run before"})
    _FakeCdrAdapter.by_day = {second.isoformat(): _busy_day(second, 2)}
    real = _FakeCdrAdapter.search_call_logs

    async def _stopped(self, *, start_date, end_date, limit, offset=0):
        if start_date == third.isoformat():
            raise asyncio.CancelledError  # what the time limit does to the running read
        return await real(
            self, start_date=start_date, end_date=end_date, limit=limit, offset=offset
        )

    with monkeypatch.context() as m:
        m.setattr(_FakeCdrAdapter, "search_call_logs", _stopped)
        with pytest.raises(asyncio.CancelledError):
            tasks.sync_cdr.run(str(pbx["id"]))

    calls, settings = _read(pbx["id"])
    assert len(calls) == 2
    assert settings["cdr_sync"]["read_through"] == second.isoformat()
    # The run before is still the last one that ended.
    assert settings["cdr_sync"]["error"] == "the run before"

    _FakeCdrAdapter.requested = []
    assert tasks.sync_cdr.run(str(pbx["id"]))["status"] == "ok"
    assert _FakeCdrAdapter.requested[0] == first.isoformat()  # the day before it, as always
    assert len(_read(pbx["id"])[0]) == 2


def test_a_call_that_cannot_be_stored_leaves_the_days_before_and_says_so(pbx):
    """E1499: the failed write left the session unusable, and the run ended with neither the
    calls it had read nor an outcome."""
    today = datetime.now(UTC).date()
    good, bad = today - timedelta(days=4), today - timedelta(days=3)
    broken = {**_busy_day(bad, 1)[0], "src": "10\x001"}  # no text column takes it
    _FakeCdrAdapter.by_day = {good.isoformat(): _busy_day(good, 2), bad.isoformat(): [broken]}

    result = tasks.sync_cdr.run(str(pbx["id"]))

    assert (result["status"], result["new_records"]) == ("error", 2)
    calls, settings = _read(pbx["id"])
    assert len(calls) == 2
    assert settings["cdr_sync"]["status"] == "error"
    assert settings["cdr_sync"]["read_through"] == good.isoformat()


def test_todays_calls_of_a_pbx_east_of_utc_are_imported(pbx):
    """E1503: such a PBX is in the next day already for up to fourteen hours; its calls of
    that day came in only once UTC reached it."""
    now = datetime.now(UTC).replace(microsecond=0)
    today = now.date()
    tomorrow = (today + timedelta(days=1)).isoformat()
    _FakeCdrAdapter.by_day = {tomorrow: [_cdr("east", now, "101", "102")]}

    assert tasks.sync_cdr.run(str(pbx["id"]))["new_records"] == 1

    calls, settings = _read(pbx["id"])
    assert [c.unique_id for c in calls] == ["east"]
    # A day that is not over is not read through: it is read again.
    assert settings["cdr_sync"]["read_through"] == today.isoformat()


def test_a_pbx_that_gives_nothing_for_tomorrow_has_been_read(pbx, monkeypatch):
    """E1503: the extra day is only a look ahead; what it answers is no fault of the run."""
    today = datetime.now(UTC).date()
    tomorrow = (today + timedelta(days=1)).isoformat()
    real = _FakeCdrAdapter.search_call_logs
    asked: list[str] = []

    async def _no_future(self, *, start_date, end_date, limit, offset=0):
        asked.append(start_date)
        if start_date == tomorrow:
            return AdapterResult.fail(error="No Data Found")
        return await real(
            self, start_date=start_date, end_date=end_date, limit=limit, offset=offset
        )

    monkeypatch.setattr(_FakeCdrAdapter, "search_call_logs", _no_future)

    assert tasks.sync_cdr.run(str(pbx["id"]))["status"] == "ok"

    assert asked[-1] == tomorrow
    _calls, settings = _read(pbx["id"])
    assert settings["cdr_sync"]["read_through"] == today.isoformat()


def _a_zone_in_another_day():
    """A time zone whose date is not UTC's now, and the time there."""
    now = datetime.now(UTC)
    name = "Etc/GMT-14" if now.hour >= 10 else "Etc/GMT+12"
    there = now.astimezone(ZoneInfo(name))
    assert there.date() != now.date()
    return name, there


def _put_site_in(pbx_id, zone):
    async def _go():
        async with CelerySessionLocal() as db:
            row = await db.get(PBX, pbx_id)
            await db.execute(update(Site).where(Site.id == row.site_id).values(timezone=zone))
            await db.commit()

    asyncio.run(_go())


def test_the_days_read_are_those_of_the_pbxs_site(pbx):
    """E1503: "today" was UTC's, whatever the site's clock said."""
    zone, there = _a_zone_in_another_day()
    _put_site_in(pbx["id"], zone)

    tasks.sync_cdr.run(str(pbx["id"]))

    assert _FakeCdrAdapter.requested == _days(
        there.date() - timedelta(days=tasks.CDR_BACKFILL_DAYS), there.date() + timedelta(days=1)
    )
    _calls, settings = _read(pbx["id"])
    assert settings["cdr_sync"]["read_through"] == there.date().isoformat()


def test_calls_today_begin_at_the_sites_midnight(pbx, monkeypatch):
    """E1503: the PBX page counted from UTC's midnight."""
    from app.modules.voip.service import VoIPService

    zone, there = _a_zone_in_another_day()
    _put_site_in(pbx["id"], zone)
    midnight = there.replace(hour=0, minute=0, second=0, microsecond=0).astimezone(UTC)
    _store_call(pbx["id"], "last night", midnight - timedelta(minutes=1))
    _store_call(pbx["id"], "today", midnight + timedelta(minutes=1))

    async def _count():
        async with CelerySessionLocal() as db:
            row = await db.get(PBX, pbx["id"])
            row.pbx_type = "other"  # counted here only, no PBX is asked
            return (await VoIPService(db).get_pbx_dashboard(pbx["id"]))["calls_today"]

    assert asyncio.run(_count()) == 1
