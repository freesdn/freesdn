# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1380: reports, notifications, runs and resolved alerts are kept one year.

Nothing deleted them, so the tables grew for the life of the install. Project decision
2026-12-26: one year, adjustable, never the audit log or evidence; incidents were not named
and stay. On real PostgreSQL: some of these rows are referred to by others.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from sqlalchemy import delete, select

from app.core.celery_app import celery_app
from app.core.config import Settings, settings
from app.db.session import CelerySessionLocal
from app.models.agents import AgentSchedule, AgentScheduleRun, RemoteAgent
from app.models.alert_rules import Alert, AlertRule
from app.models.analytics import AnalyticsAlert
from app.models.automation import AutomationExecutionRecord
from app.models.core import Organization, Site, User
from app.models.correlation import Incident, IncidentEvent
from app.models.fabric import Connection, ConnectionRun
from app.models.notification import InAppNotification, NotificationDelivery
from app.models.notification_outbox import InAppNotificationEvent
from app.models.sla import SLAPolicy, SLAReport, SLAReportDelivery, SLASnapshot
from app.modules.cameras.models import CameraReport
from app.services import history_retention, sla_reports
from app.services.history_retention import KEPT, prune_history

NOW = datetime.now(UTC)
OLD = NOW - timedelta(days=370)
RECENT = NOW - timedelta(days=360)


@pytest_asyncio.fixture
async def owner() -> AsyncIterator[Any]:
    """What the rows belong to: an organization with a person, a site and a rule of each kind."""
    ids = SimpleNamespace(
        org=uuid4(), user=uuid4(), site=uuid4(), rule=uuid4(), connection=uuid4(),
        schedule=uuid4(), policy=uuid4(), metric_alerts=[],
    )  # fmt: skip
    async with CelerySessionLocal() as db:
        db.add(Organization(id=ids.org, name="History", slug="hist-" + ids.org.hex))
        await db.flush()
        db.add_all(
            [
                User(
                    id=ids.user,
                    email=f"{ids.user.hex}@example.com",
                    username=ids.user.hex,
                    hashed_password="!",
                    organization_id=ids.org,
                ),
                Site(id=ids.site, organization_id=ids.org, name="Main", slug="main"),
                AlertRule(id=ids.rule, organization_id=ids.org, name="Offline"),
                Connection(
                    id=ids.connection, organization_id=ids.org, name="Chat", source_event="a.b"
                ),
                SLAPolicy(id=ids.policy, organization_id=ids.org, name="Uptime"),
            ]
        )
        await db.flush()
        db.add(
            AgentSchedule(
                id=ids.schedule,
                organization_id=ids.org,
                site_id=ids.site,
                name="Nightly",
                cron="0 2 * * *",
            )
        )
        await db.commit()
    try:
        yield ids
    finally:
        async with CelerySessionLocal() as db:
            for model in (AutomationExecutionRecord, NotificationDelivery):
                await db.execute(delete(model).where(model.organization_id == ids.org))
            await db.execute(delete(AnalyticsAlert).where(AnalyticsAlert.id.in_(ids.metric_alerts)))
            await db.execute(delete(User).where(User.id == ids.user))
            await db.execute(delete(Organization).where(Organization.id == ids.org))
            await db.commit()
        from app.db.session import engine

        await engine.dispose()


def _rows(o: Any, at: datetime) -> dict[str, Any]:
    """One row that was over at this time, of every kind that is cleaned."""
    period = {"period_start": at - timedelta(days=30), "period_end": at}
    alert = {"severity": "warning", "title": "Down", "message": "Down", "fired_at": at}
    return {
        "bell_messages": InAppNotification(user_id=o.user, title="A", body="B", created_at=at),
        "notification_deliveries": NotificationDelivery(
            organization_id=o.org, channel="email", sent_at=at
        ),
        "connection_runs": ConnectionRun(
            connection_id=o.connection,
            organization_id=o.org,
            source_event_type="a.b",
            created_at=at,
        ),
        "automation_runs": AutomationExecutionRecord(organization_id=o.org, triggered_at=at),
        "scan_runs": AgentScheduleRun(schedule_id=o.schedule, status="completed", started_at=at),
        "alerts": Alert(
            organization_id=o.org,
            rule_id=o.rule,
            fingerprint=uuid4().hex,
            status="resolved",
            resolved_at=at,
            **alert,
        ),
        "metric_alerts": AnalyticsAlert(
            title="High", status="resolved", triggered_at=at, resolved_at=at
        ),
        "camera_reports": CameraReport(
            organization_id=o.org, report_type="daily_summary", generated_at=at, **period
        ),
        "sla_report_deliveries": SLAReportDelivery(
            organization_id=o.org,
            recipient_email="ops@example.com",
            approval_revision="1",
            state="accepted",
            created_at=at,
        ),
        "sla_reports": SLAReport(
            organization_id=o.org, title="December", generated_at=at, **period
        ),
        "sla_values": SLASnapshot(
            policy_id=o.policy,
            compliance_percent=99.9,
            recorded_at=at - history_retention.MEASURED_VALUES_LONGER,
        ),
    }


async def _add(o: Any, *rows: Any) -> list[UUID]:
    async with CelerySessionLocal() as db:
        db.add_all(rows)
        await db.flush()
        ids = [row.id for row in rows]
        o.metric_alerts += [row.id for row in rows if isinstance(row, AnalyticsAlert)]
        await db.commit()
    return ids


async def _left(model: Any, *ids: UUID) -> set[UUID]:
    async with CelerySessionLocal() as db:
        return set((await db.scalars(select(model.id).where(model.id.in_(ids)))).all())


async def test_every_kind_is_deleted_after_a_year_and_not_before(owner: Any) -> None:
    old, recent = _rows(owner, OLD), _rows(owner, RECENT)
    assert set(old) == {kept.name for kept in KEPT}, "a row of every kind"
    old_ids = dict(zip(old, await _add(owner, *old.values()), strict=True))
    recent_ids = dict(zip(recent, await _add(owner, *recent.values()), strict=True))

    result = await prune_history(CelerySessionLocal, 365)

    for kept in KEPT:
        both = (old_ids[kept.name], recent_ids[kept.name])
        assert await _left(kept.model, *both) == {recent_ids[kept.name]}, kept.name
        assert result["deleted"][kept.name] >= 1, kept.name
    assert result["complete"] is True and result["failed"] == []


async def test_an_open_alert_stays_and_its_year_begins_when_it_is_resolved(owner: Any) -> None:
    alert = {
        "organization_id": owner.org,
        "rule_id": owner.rule,
        "severity": "critical",
        "title": "Down",
        "message": "Down",
        "fired_at": OLD,
        "last_occurrence_at": OLD,
    }
    still_open = ("firing", "acknowledged", "suppressed")
    alerts = await _add(
        owner,
        *(Alert(status=s, fingerprint=s, **alert) for s in still_open),
        Alert(status="resolved", fingerprint="late", resolved_at=RECENT, **alert),
    )

    await prune_history(CelerySessionLocal, 365)

    assert await _left(Alert, *alerts) == set(alerts)


async def test_incidents_stay_with_what_belongs_to_them(owner: Any) -> None:
    """The owner's yes does not name them, not even closed ones."""
    ended = {"opened_at": OLD, "resolved_at": OLD, "closed_at": OLD}
    incidents = await _add(
        owner,
        *(
            Incident(organization_id=owner.org, title="Outage", status=s, **ended)
            for s in ("open", "resolved", "closed")
        ),
    )
    async with CelerySessionLocal() as db:
        db.add(IncidentEvent(incident_id=incidents[2], event_id=uuid4()))
        await db.commit()

    await prune_history(CelerySessionLocal, 365)

    assert await _left(Incident, *incidents) == set(incidents)
    async with CelerySessionLocal() as db:
        link = select(IncidentEvent.id).where(IncidentEvent.incident_id == incidents[2])
        assert await db.scalar(link) is not None


async def test_the_outbox_row_of_a_bell_message_goes_with_it(owner: Any) -> None:
    rows = _rows(owner, OLD)
    (message,) = await _add(owner, rows["bell_messages"])
    async with CelerySessionLocal() as db:
        db.add(InAppNotificationEvent(notification_id=message, user_id=owner.user))
        await db.commit()

    await prune_history(CelerySessionLocal, 365)

    async with CelerySessionLocal() as db:
        event = InAppNotificationEvent
        assert await db.scalar(select(event).where(event.notification_id == message)) is None


async def test_a_report_goes_with_its_file_and_no_other_file(
    owner: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sla_reports, "REPORTS_BASE_DIR", str(tmp_path))
    folder = tmp_path / str(owner.org)
    folder.mkdir()
    files = [folder / "old.pdf", folder / "recent.pdf", tmp_path / "elsewhere.pdf"]
    for file in files:
        file.write_bytes(b"%PDF-")
    # A path that leaves the folder (it was another one then), and files that are gone.
    gone = [folder / "gone.pdf", tmp_path / "gone.pdf"]
    paths = [files[0], files[1], folder / ".." / "elsewhere.pdf", *gone]
    reports = [
        SLAReport(
            organization_id=owner.org,
            title="Report",
            period_start=OLD,
            period_end=OLD,
            generated_at=RECENT if path == files[1] else OLD,
            file_path=str(path),
        )
        for path in paths
    ]
    ids = await _add(owner, *reports)

    result = await prune_history(CelerySessionLocal, 365)

    # The file that is not in the folder stays, and its report, which says where it is.
    assert await _left(SLAReport, *ids) == {ids[1], ids[2]}
    assert [file.exists() for file in files] == [False, True, True]
    assert result["remaining_expired"] == ["sla_reports"]


async def test_a_report_whose_file_cannot_be_deleted_is_tried_again(
    owner: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1587: its row went, and nothing knew of the file any more. Two such reports are a whole
    batch here: those behind them go all the same."""
    monkeypatch.setattr(sla_reports, "REPORTS_BASE_DIR", str(tmp_path))
    monkeypatch.setattr(history_retention, "BATCH_SIZE", 2)
    folder = tmp_path / str(owner.org)
    folder.mkdir()
    ids = sorted(uuid4() for _ in range(5))
    files = {i: folder / f"{i}.pdf" for i in ids}
    for file in files.values():
        file.write_bytes(b"%PDF-")
    reports = [_rows(owner, OLD)["sla_reports"] for _ in ids]
    for report, i in zip(reports, ids, strict=True):
        report.id, report.file_path = i, str(files[i])
    await _add(owner, *reports)
    unlink, held = Path.unlink, {files[i] for i in ids[:2]}

    def refused(self: Path, missing_ok: bool = False) -> None:
        if self in held:
            raise PermissionError("synthetic")
        unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", refused)

    result = await prune_history(CelerySessionLocal, 365)

    assert await _left(SLAReport, *ids) == set(ids[:2])
    assert {i for i in ids if files[i].exists()} == set(ids[:2])
    assert result["remaining_expired"] == ["sla_reports"] and result["complete"] is False

    held.clear()
    result = await prune_history(CelerySessionLocal, 365)
    assert await _left(SLAReport, *ids) == set() and not any(folder.iterdir())
    assert result["complete"] is True


async def test_a_report_stays_while_its_mail_waits_or_is_being_sent(owner: Any) -> None:
    """E1585: with one day set, both went while the mail was being sent, and its link led
    nowhere. A mail may wait for seven days."""
    at = NOW - timedelta(days=3)
    states = ("pending", "retry", "sending", "accepted", "failed", "unknown")
    reports = await _add(owner, *(_rows(owner, at)["sla_reports"] for _ in states))
    mails = [_rows(owner, at)["sla_report_deliveries"] for _ in states]
    for mail, report, state in zip(mails, reports, states, strict=True):
        mail.report_id, mail.state = report, state
    ids = await _add(owner, *mails)

    result = await prune_history(CelerySessionLocal, 1)

    assert await _left(SLAReportDelivery, *ids) == set(ids[:3])
    assert await _left(SLAReport, *reports) == set(reports[:3])
    assert result["complete"] is True, "they are not old"


async def test_a_scan_run_stays_while_its_agent_may_send_it_again(owner: Any) -> None:
    """E1585: an agent holds a report until the server has said that it is saved, however long
    it is away. Its run was deleted meanwhile, and the old sightings counted as new."""
    away, back = (
        RemoteAgent(
            organization_id=owner.org, site_id=owner.site, name=name, agent_key=uuid4().hex
        )
        for name in ("away", "back")
    )
    await _add(owner, away, back)

    def run(agent: RemoteAgent, at: datetime) -> AgentScheduleRun:
        row = _rows(owner, at)["scan_runs"]
        row.agent_id, row.created_at = agent.id, at
        return row

    day = timedelta(days=1)
    runs = [
        *(run(away, OLD + n * day / 2) for n in (0, 1, 2, 3)),
        *(run(back, at) for at in (OLD, NOW - 3 * day)),
    ]
    ids = await _add(owner, *runs)

    result = await prune_history(CelerySessionLocal, 7)

    # Of the one that is away the last day before it went; of the other what is not old.
    assert await _left(AgentScheduleRun, *ids) == {*ids[1:4], ids[5]}
    assert result["complete"] is True


async def test_it_goes_on_batch_by_batch_and_leaves_the_rest_for_the_next_day(
    owner: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(history_retention, "BATCH_SIZE", 2)
    monkeypatch.setattr(history_retention, "MAX_BATCHES", 2)
    ids = await _add(owner, *(_rows(owner, OLD)["bell_messages"] for _ in range(5)))

    first = await prune_history(CelerySessionLocal, 365)
    assert len(await _left(InAppNotification, *ids)) == 1
    assert first["remaining_expired"] == ["bell_messages"] and first["complete"] is False

    second = await prune_history(CelerySessionLocal, 365)
    assert await _left(InAppNotification, *ids) == set()
    assert second["complete"] is True


async def test_a_table_that_fails_does_not_stop_the_others(
    owner: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    prune = history_retention._prune

    async def fails(session: Any, kept: Any, *args: Any) -> int:
        if kept.name == "bell_messages":
            raise RuntimeError("the disk is slow")
        return await prune(session, kept, *args)

    monkeypatch.setattr(history_retention, "_prune", fails)
    rows = _rows(owner, OLD)
    message, run = await _add(owner, rows["bell_messages"], rows["connection_runs"])

    result = await prune_history(CelerySessionLocal, 365)

    assert await _left(InAppNotification, message) == {message}
    assert await _left(ConnectionRun, run) == set()
    assert result["failed"] == ["bell_messages"] and result["success"] is False


def test_never_incidents_the_audit_log_security_events_or_evidence() -> None:
    tables = {kept.model.__table__.fullname for kept in KEPT}
    assert tables == {
        "analytics.alerts",
        "analytics.sla_report_deliveries",
        "analytics.sla_reports",
        "cameras.camera_reports",
        "core.automation_executions",
        "core.in_app_notifications",
        "core.notification_deliveries",
        "core.sla_snapshots",
        "events.alerts",
        "agents.agent_schedule_runs",
        "fabric.connection_runs",
    }


def test_it_runs_once_a_day_with_the_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.tasks import maintenance

    assert Settings.model_fields["HISTORY_RETENTION_DAYS"].default == 365
    entries = [
        e
        for e in celery_app.conf.beat_schedule.values()
        if e["task"] == "app.tasks.maintenance.cleanup_old_history"
    ]
    assert len(entries) == 1 and entries[0]["options"]["queue"] == "default"

    seen: list[int] = []

    async def prune(_factory: Any, days: int) -> dict[str, Any]:
        seen.append(days)
        return {"complete": True, "remaining_expired": [], "failed": []}

    monkeypatch.setattr(history_retention, "prune_history", prune)
    for days in (365, 730):
        monkeypatch.setattr(settings, "HISTORY_RETENTION_DAYS", days)
        maintenance.cleanup_old_history.run()  # what the timetable sends: no arguments
    assert seen == [365, 730]


@pytest.mark.parametrize("days", [0, -1, True, "365"])
def test_a_setting_that_is_no_number_of_days_deletes_nothing(
    monkeypatch: pytest.MonkeyPatch, days: Any
) -> None:
    from app.tasks import maintenance

    async def never(*_a: Any) -> None:
        raise AssertionError("deleted")

    monkeypatch.setattr(history_retention, "prune_history", never)
    monkeypatch.setattr(settings, "HISTORY_RETENTION_DAYS", days)
    with pytest.raises(ValueError, match="retention days"):
        maintenance.cleanup_old_history.run()
