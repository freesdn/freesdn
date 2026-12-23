# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A scheduled run is recorded against its own schedule, with the times it ran.

The server found the schedule of a reported run by name and wrote the time it
received the report as both start and end (baseline review B34). A schedule renamed
while a run was in progress lost the run, and a schedule given the old name
afterwards got it; a run reported after a reconnect read as zero-length and as late
as the reconnect; and a report sent twice was recorded twice. The agent now sends its
schedule's id and the run's own id: the run is found by the schedule's id (the name
only for an agent that sends none), keeps the start and end the agent measured when
they are plausible (the receipt time stays as the row's ``created_at``), and its id is
the run row's, so a replay is recorded once.

Each test here fails on the old code: the run went to the schedule holding the name,
its times were the receipt time, and the replay added a second row.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest

from app.services import remote_agent as ra
from app.services.remote_agent import AgentReport, AgentReportType

AGENT_ID = str(uuid4())


class _Db:
    """Sites, schedules and runs, answering a query by the values it binds: a
    schedule matches a query that names its id, or its name."""

    def __init__(self, site, schedules) -> None:
        self.site = site
        self.schedules = schedules
        self.runs: list = []
        self.info: dict = {}
        self._pending: list = []

    async def execute(self, stmt):
        tables = {getattr(t, "name", "") for t in stmt.get_final_froms()}
        bound = set(stmt.compile().params.values())
        if "agent_schedule_runs" in tables:
            found = next((r.schedule_id for r in self.runs if r.id in bound), None)
        elif "agent_schedules" in tables:
            found = next(
                (
                    s
                    for s in self.schedules
                    if s.site_id in bound and (s.id in bound or s.name in bound)
                ),
                None,
            )
        else:
            found = self.site
        return SimpleNamespace(scalar_one_or_none=lambda: found)

    def add(self, obj) -> None:
        self._pending.append(obj)

    async def commit(self) -> None:
        self.runs.extend(self._pending)
        self._pending.clear()

    async def rollback(self) -> None:
        self._pending.clear()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_a):
        return False


def _schedule(site_id: UUID, name: str):
    return SimpleNamespace(id=uuid4(), site_id=site_id, name=name, last_fired_at=None)


@pytest.fixture
def world(monkeypatch):
    site = SimpleNamespace(id=uuid4(), organization_id=uuid4())
    renamed = _schedule(site.id, "nightly-renamed")  # was "nightly" when its run began
    newcomer = _schedule(site.id, "nightly")  # took the old name afterwards
    db = _Db(site, [renamed, newcomer])
    notify = AsyncMock()
    monkeypatch.setattr("app.db.async_session_factory", lambda: db)
    monkeypatch.setattr(ra, "_maybe_notify_schedule_run", notify)
    # The devices a run missed are counted in tests/tasks/test_stale_sweep_and_agent_scans.py.
    monkeypatch.setattr("app.services.scan_sightings.count_misses", AsyncMock())
    registry = ra.AgentRegistryService.__new__(ra.AgentRegistryService)
    registry._connections = {AGENT_ID: SimpleNamespace(info=SimpleNamespace(site_id=site.id))}
    return SimpleNamespace(
        registry=registry, db=db, renamed=renamed, newcomer=newcomer, notify=notify
    )


async def _report(registry, payload: dict) -> None:
    report = AgentReport(type=AgentReportType.SCAN_RESULT, payload=payload)
    report.agent_id = AGENT_ID
    await registry._persist_scan_result(report)


def _payload(world, **extra) -> dict:
    now = datetime.now(UTC)
    payload = {
        "schedule_id": str(world.renamed.id),
        "run_id": str(uuid4()),
        "schedule_name": "nightly",
        "status": "completed",
        "duration_seconds": 3600.0,
        "started_at": (now - timedelta(hours=3)).isoformat(),
        "timestamp": (now - timedelta(hours=2)).isoformat(),
    }
    payload.update(extra)
    return payload


async def test_a_run_stays_with_its_schedule_across_a_rename_and_a_reused_name(world):
    await _report(world.registry, _payload(world))

    (run,) = world.db.runs
    assert run.schedule_id == world.renamed.id, "the run went to the schedule holding the name"
    assert world.newcomer.last_fired_at is None


async def test_the_measured_start_and_end_are_kept(world):
    payload = _payload(world)
    await _report(world.registry, payload)

    (run,) = world.db.runs
    assert run.started_at == datetime.fromisoformat(payload["started_at"])
    assert run.completed_at == datetime.fromisoformat(payload["timestamp"])
    assert run.duration_seconds == 3600.0
    assert world.renamed.last_fired_at == run.started_at


async def test_a_report_sent_again_after_a_reconnect_is_recorded_once(world):
    payload = _payload(world)
    await _report(world.registry, payload)
    await _report(world.registry, payload)

    assert len(world.db.runs) == 1
    assert world.db.runs[0].id == UUID(payload["run_id"])
    world.notify.assert_awaited_once()


async def test_a_report_sent_again_saves_its_hosts_once(world, monkeypatch):
    """R8: the replay check came after the report's hosts were saved, so a report the
    agent sent again after a reconnect saved every host a second time (stamped with
    the replay's time, and back again where the operator had removed one since)."""
    saved: list = []

    async def _upsert_batch(_session, **kwargs):
        saved.append(kwargs["hosts"])
        return {"created": len(kwargs["hosts"]), "updated": 0, "skipped": 0, "routed": {}}

    monkeypatch.setattr("app.services.discovered_hosts.upsert_batch", _upsert_batch)
    payload = _payload(world, devices=[{"ip_address": "192.0.2.5"}, {"ip_address": "192.0.2.6"}])

    await _report(world.registry, payload)
    await _report(world.registry, payload)

    assert len(saved) == 1, "the replay saved the report's hosts again"
    assert len(world.db.runs) == 1


async def test_a_new_run_still_saves_its_hosts_with_its_run(world, monkeypatch):
    saved: list = []

    async def _upsert_batch(_session, **kwargs):
        saved.append(kwargs["hosts"])
        return {"created": 1, "updated": 0, "skipped": 0, "routed": {}}

    monkeypatch.setattr("app.services.discovered_hosts.upsert_batch", _upsert_batch)
    await _report(world.registry, _payload(world, devices=[{"ip_address": "192.0.2.5"}]))
    await _report(world.registry, _payload(world, devices=[{"ip_address": "192.0.2.5"}]))

    assert len(saved) == 2, "two runs, each with its own id, save their hosts each"
    assert len(world.db.runs) == 2


async def test_a_run_id_another_schedule_holds_is_not_taken(world):
    payload = _payload(world)
    held = SimpleNamespace(id=UUID(payload["run_id"]), schedule_id=world.newcomer.id)
    world.db.runs.append(held)

    await _report(world.registry, payload)

    assert len(world.db.runs) == 2
    assert world.db.runs[1].schedule_id == world.renamed.id
    assert world.db.runs[1].id != held.id


async def test_an_agent_that_sends_no_ids_is_still_found_by_name(world):
    payload = _payload(world)
    del payload["schedule_id"], payload["run_id"]
    await _report(world.registry, payload)

    (run,) = world.db.runs
    assert run.schedule_id == world.newcomer.id
    assert run.started_at == datetime.fromisoformat(payload["started_at"])


async def test_an_unknown_schedule_id_is_not_matched_by_name(world):
    await _report(world.registry, _payload(world, schedule_id=str(uuid4())))
    assert world.db.runs == []


async def test_an_implausible_agent_clock_falls_back_to_the_receipt_time(world):
    future = datetime.now(UTC) + timedelta(days=2)
    await _report(
        world.registry,
        _payload(
            world,
            started_at=future.isoformat(),
            timestamp=(future + timedelta(hours=1)).isoformat(),
            duration_seconds=None,
        ),
    )

    (run,) = world.db.runs
    assert abs(run.completed_at - datetime.now(UTC)) < timedelta(minutes=1)
    assert run.started_at == run.completed_at


# ── the time rules on their own ──────────────────────────────────

_NOW = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("start", "end", "duration", "expected"),
    [
        # Measured start and end, reported an hour after the run ended.
        (_NOW - timedelta(hours=3), _NOW - timedelta(hours=2), 3600, (-3 * 60, -2 * 60)),
        # No end: the end is the receipt, the start as measured.
        (_NOW - timedelta(hours=1), None, None, (-60, 0)),
        # No start: the end less the duration.
        (None, _NOW - timedelta(minutes=10), 300, (-15, -10)),
        # A start after the end, or a day before it, is not taken.
        (_NOW + timedelta(minutes=1), None, 120, (-2, 0)),
        (_NOW - timedelta(days=2), None, 60, (-1, 0)),
        # An end ahead of the server by more than the skew, or a month old.
        (None, _NOW + timedelta(minutes=30), None, (0, 0)),
        (None, _NOW - timedelta(days=40), None, (0, 0)),
        # Nothing at all: the receipt time, as before.
        (None, None, None, (0, 0)),
        (None, None, 10 * 86400.0, (0, 0)),
    ],
)
def test_run_times(start, end, duration, expected) -> None:
    started, ended = ra._run_times(start, end, duration, _NOW)
    assert (started - _NOW, ended - _NOW) == tuple(timedelta(minutes=m) for m in expected)


@pytest.mark.parametrize("value", ["2026-12-19T10:00:00", "yesterday", 1734600000, None, "9" * 80])
async def test_a_start_time_without_a_zone_or_not_a_time_is_ignored(world, value) -> None:
    await _report(
        world.registry, _payload(world, started_at=value, duration_seconds=None, timestamp=None)
    )
    (run,) = world.db.runs
    assert run.started_at == run.completed_at
