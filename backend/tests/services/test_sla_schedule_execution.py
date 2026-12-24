# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise schedule authorization and DB failures against real PostgreSQL."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock
from uuid import uuid4
from zoneinfo import ZoneInfo

import pytest
from sqlalchemy import delete, select, text

from app.core.dependencies import CurrentUser, _load_user_permissions
from app.core.site_access import current_user_var
from app.models.core import Organization, Site, User, UserSiteAccess
from app.models.sla import SLAPolicy, SLAReport
from app.services.sla_calendar import ReportCalendar
from app.services.sla_reports import SLAReportGenerator


@pytest.fixture
async def schedule_fixture(db_session, tmp_path, monkeypatch):
    monkeypatch.setattr("app.services.sla_reports.REPORTS_BASE_DIR", str(tmp_path))
    org = Organization(name="Schedule execution", slug="schedule-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    user = User(
        organization_id=org.id,
        email=uuid4().hex + "@example.test",
        username=uuid4().hex,
        hashed_password="not-a-login",
        role="site_admin",
        is_active=True,
    )
    sites = [Site(organization_id=org.id, name=f"Site {i}", slug=str(i)) for i in range(2)]
    db_session.add_all([user, *sites])
    await db_session.flush()
    grant = UserSiteAccess(user_id=user.id, site_id=sites[0].id)
    policies = [
        SLAPolicy(organization_id=org.id, scope="site", scope_id=s.id, name=s.name) for s in sites
    ]
    db_session.add_all([grant, *policies])
    await db_session.flush()
    principal = CurrentUser(
        user, await _load_user_permissions(user), accessible_site_ids={sites[0].id}
    )
    assert principal.has_permission("config:write")
    gen = SLAReportGenerator(db_session)
    schedule = await gen.create_schedule(
        org.id,
        {
            "name": "Customer report",
            "sla_policy_ids": [policies[0].id],
            "next_run_at": datetime.now(UTC) - timedelta(days=1),
        },
        created_by=user.id,
        current_user=principal,
    )
    return gen, schedule, user, sites, policies, principal, tmp_path


async def test_live_actor_is_recorded_and_request_context_restored(db_session, schedule_fixture):
    gen, schedule, user, _, policies, _, tmp_path = schedule_fixture
    sentinel = object()
    token = current_user_var.set(sentinel)
    try:
        reports = await gen.generate_scheduled()
        assert current_user_var.get() is sentinel
    finally:
        current_user_var.reset(token)
    assert len(reports) == 1
    assert reports[0].generated_by == user.id
    assert [p["id"] for p in reports[0].report_data["policies"]] == [str(policies[0].id)]
    assert Path(reports[0].file_path).read_bytes().startswith(b"%PDF-")
    assert schedule.next_run_at > datetime.now(UTC)
    assert await gen.generate_scheduled() == []
    assert len(list(tmp_path.rglob("*.pdf"))) == 1


@pytest.mark.parametrize(
    "change",
    [
        "disabled",
        "soft_deleted",
        "deleted",
        "demoted",
        "organization",
        "last_grant_revoked",
        "policy_moved",
        "policy_became_org_wide",
        "policy_deleted",
        "legacy",
        "credential_ceiling",
        "promoted_scope_moved",
        "corrupt_filter",
    ],
)
async def test_changed_authority_pauses_without_rendering(
    db_session, schedule_fixture, monkeypatch, change
):
    gen, schedule, user, sites, policies, _, _ = schedule_fixture
    due = schedule.next_run_at
    if change == "disabled":
        user.is_active = False
    elif change == "soft_deleted":
        user.deleted_at = datetime.now(UTC)
    elif change == "deleted":
        await db_session.execute(delete(UserSiteAccess).where(UserSiteAccess.user_id == user.id))
        await db_session.execute(delete(User).where(User.id == user.id))
    elif change == "demoted":
        user.role = "viewer"
    elif change == "organization":
        user.organization_id = None
    elif change == "last_grant_revoked":
        await db_session.execute(delete(UserSiteAccess).where(UserSiteAccess.user_id == user.id))
    elif change in {"policy_moved", "promoted_scope_moved"}:
        policies[0].scope_id = sites[1].id
        if change == "promoted_scope_moved":
            user.role = "org_admin"
    elif change == "policy_became_org_wide":
        policies[0].scope = "organization"
        policies[0].scope_id = schedule.organization_id
    elif change == "policy_deleted":
        await db_session.delete(policies[0])
    elif change == "legacy":
        schedule.execution_scope = None
    elif change == "credential_ceiling":
        user.role = "super_admin"
        schedule.execution_scope = {**schedule.execution_scope, "permissions": ["config:read"]}
    else:
        schedule.sla_policy_ids = ["not-a-uuid"]
    await db_session.flush()
    render = AsyncMock()
    monkeypatch.setattr(gen, "generate_report", render)
    assert await gen.generate_scheduled() == []
    render.assert_not_awaited()
    assert not schedule.enabled
    assert schedule.execution_error
    assert schedule.next_run_at == due
    assert schedule.last_generated_at is None


async def test_one_database_error_does_not_poison_other_schedules(
    db_session, schedule_fixture, monkeypatch
):
    gen, bad, user, _, policies, principal, _ = schedule_fixture
    good = await gen.create_schedule(
        bad.organization_id,
        {
            "name": "Healthy schedule",
            "sla_policy_ids": [policies[0].id],
            "next_run_at": bad.next_run_at + timedelta(seconds=1),
        },
        created_by=user.id,
        current_user=principal,
    )
    original = gen.generate_report

    async def injected(**kwargs):
        if kwargs["title"].startswith("Customer report"):
            await db_session.execute(text("SELECT 1 / 0"))
        return await original(**kwargs)

    monkeypatch.setattr(gen, "generate_report", injected)
    reports = await gen.generate_scheduled()
    assert len(reports) == 1
    assert reports[0].title.startswith("Healthy schedule")
    assert bad.enabled and bad.execution_error == "generation_failed"
    assert bad.last_generated_at is None
    assert good.last_generated_at is not None
    assert await db_session.scalar(select(SLAReport.id).where(SLAReport.id == reports[0].id))


async def test_reapproval_records_the_new_responsible_operator(db_session, schedule_fixture):
    gen, schedule, user, _, _, _, _ = schedule_fixture
    schedule.execution_scope = None
    await db_session.flush()
    assert await gen.generate_scheduled() == []
    admin = User(
        organization_id=schedule.organization_id,
        email=uuid4().hex + "@example.test",
        username=uuid4().hex,
        hashed_password="not-a-login",
        role="org_admin",
        is_active=True,
    )
    db_session.add(admin)
    await db_session.flush()
    principal = CurrentUser(admin, await _load_user_permissions(admin))
    await gen.update_schedule(
        schedule.id, {"enabled": True}, schedule.organization_id, current_user=principal
    )
    assert schedule.execution_scope["actor_id"] == str(admin.id)
    assert schedule.created_by == user.id
    assert schedule.updated_by == admin.id
    assert schedule.execution_error is None
    schedule.next_run_at = datetime.now(UTC) - timedelta(seconds=1)
    await db_session.flush()
    assert (await gen.generate_scheduled())[0].generated_by == admin.id


async def test_concurrent_workers_cannot_generate_the_same_due_schedule(tmp_path, monkeypatch):
    from sqlalchemy.ext.asyncio import async_sessionmaker

    from app.db.session import create_test_engine
    from app.models.sla import SLAReportSchedule

    monkeypatch.setattr("app.services.sla_reports.REPORTS_BASE_DIR", str(tmp_path))
    engine = create_test_engine()
    factory = async_sessionmaker(engine, expire_on_commit=False)
    org_id = uuid4()
    try:
        async with factory() as seed:
            org = Organization(
                id=org_id, name="Concurrent reports", slug="concurrent-" + uuid4().hex
            )
            user = User(
                organization_id=org_id,
                email=uuid4().hex + "@example.test",
                username=uuid4().hex,
                hashed_password="not-a-login",
                role="org_admin",
                is_active=True,
            )
            seed.add(org)
            await seed.flush()
            seed.add(user)
            await seed.flush()
            principal = CurrentUser(user, await _load_user_permissions(user))
            await SLAReportGenerator(seed).create_schedule(
                org_id,
                {"name": "Concurrent", "next_run_at": datetime.now(UTC) - timedelta(days=1)},
                created_by=user.id,
                current_user=principal,
            )
            await seed.commit()
        # These sessions acquire independent pooled connections. Sharing the
        # db_session fixture's connection would not exercise PostgreSQL row locks.
        async with factory() as first, factory() as second:
            first_pid = await first.scalar(text("SELECT pg_backend_pid()"))
            second_pid = await second.scalar(text("SELECT pg_backend_pid()"))
            assert first_pid != second_pid
            await second.execute(text("SET LOCAL statement_timeout = '2s'"))
            assert len(await SLAReportGenerator(first).generate_scheduled()) == 1
            assert await SLAReportGenerator(second).generate_scheduled() == []
            assert (
                await second.execute(select(SLAReport).where(SLAReport.organization_id == org_id))
            ).scalars().all() == []
            await first.commit()
            await second.commit()
        async with factory() as restarted:
            assert await SLAReportGenerator(restarted).generate_scheduled() == []
            rows = (
                (
                    await restarted.execute(
                        select(SLAReport).where(SLAReport.organization_id == org_id)
                    )
                )
                .scalars()
                .all()
            )
            assert len(rows) == 1
        assert len(list(tmp_path.rglob("*.pdf"))) == 1
    finally:
        async with factory() as cleanup:
            for model in [SLAReport, SLAReportSchedule, SLAPolicy, User]:
                await cleanup.execute(delete(model).where(model.organization_id == org_id))
            await cleanup.execute(delete(Organization).where(Organization.id == org_id))
            await cleanup.commit()
        await engine.dispose()


async def test_unrestricted_approver_still_cannot_reference_missing_policies(
    db_session, schedule_fixture
):
    from fastapi import HTTPException

    from app.api.v1.endpoints.sla_reports import _assert_schedule_policies_accessible

    _, schedule, user, _, _, principal, _ = schedule_fixture
    user.role = "org_admin"
    with pytest.raises(HTTPException) as exc:
        await _assert_schedule_policies_accessible(
            db_session, principal, schedule.organization_id, [uuid4()]
        )
    assert exc.value.status_code == 404


async def test_invalid_timing_pauses_without_generating(schedule_fixture):
    gen, schedule, _, _, _, _, tmp_path = schedule_fixture
    schedule.timezone = "No/Such_Zone"
    due = schedule.next_run_at
    assert await gen.generate_scheduled() == []
    assert schedule.enabled is False
    assert schedule.execution_error == "invalid_schedule_timing"
    assert schedule.next_run_at == due
    assert not list(tmp_path.rglob("*.pdf"))


async def test_timing_edit_is_persisted_and_changes_next_run(schedule_fixture):
    from app.services.sla_calendar import ReportCalendar

    gen, schedule, _, _, _, principal, _ = schedule_fixture
    updated = await gen.update_schedule(
        schedule.id,
        {
            "frequency": "weekly",
            "day_of_week": 4,
            "timezone": "Asia/Kathmandu",
            "time_of_day": "08:15",
        },
        org_id=schedule.organization_id,
        current_user=principal,
    )
    await gen.db.refresh(updated)
    assert updated.timezone == "Asia/Kathmandu"
    assert updated.time_of_day == "08:15"
    local = updated.next_run_at.astimezone(ReportCalendar.from_schedule(updated).timezone)
    assert (local.weekday(), local.hour, local.minute) == (4, 8, 15)
    assert updated.next_run_at > datetime.now(UTC)


async def test_late_worker_uses_complete_period_and_does_not_repeat(schedule_fixture):
    from app.services.sla_calendar import ReportCalendar

    gen, schedule, _, _, _, _, _ = schedule_fixture
    schedule.timezone = "America/New_York"
    schedule.frequency = "monthly"
    schedule.day_of_month = 1
    schedule.next_run_at = datetime.now(UTC) - timedelta(days=95)
    expected = ReportCalendar.from_schedule(schedule).report_period(datetime.now(UTC))
    reports = await gen.generate_scheduled()
    assert len(reports) == 1
    assert (reports[0].period_start, reports[0].period_end) == expected
    assert await gen.generate_scheduled() == []


async def test_reenable_preserves_explicit_first_run(schedule_fixture):
    gen, schedule, _, _, _, principal, _ = schedule_fixture
    explicit = datetime.now(UTC) + timedelta(hours=2)
    updated = await gen.update_schedule(
        schedule.id,
        {"enabled": True, "next_run_at": explicit},
        org_id=schedule.organization_id,
        current_user=principal,
    )
    assert updated.next_run_at == explicit


# ── E899: a run that was missed is still made after the approval ─────────────


def _form(schedule, **changes):
    """What the page's form sends: every field, changed or not."""
    fields = (
        "name",
        "frequency",
        "day_of_week",
        "day_of_month",
        "timezone",
        "time_of_day",
        "enabled",
        "recipients",
        "sla_policy_ids",
        "delivery_enabled",
        "delivery_provider_id",
    )
    return {**{field: getattr(schedule, field) for field in fields}, **changes}


async def _paused(gen, schedule):
    """A schedule that a lost approval paused on the day its report was due."""
    schedule.execution_scope = None
    await gen.db.flush()
    assert await gen.generate_scheduled() == []
    assert not schedule.enabled and schedule.execution_error == "approval_required"
    return schedule.next_run_at


@pytest.mark.parametrize("saved", ["form", "approve", "form_then_approve"])
async def test_the_run_a_paused_schedule_missed_is_made_after_the_approval(schedule_fixture, saved):
    """E899: saving or approving it moved the missed run on to the next period, and nobody
    got the report of this one."""
    gen, schedule, _, _, _, principal, _ = schedule_fixture
    due = await _paused(gen, schedule)
    steps = {
        "form": [_form(schedule, enabled=True)],
        "approve": [{"enabled": True}],
        # The form opens with the box off, as the schedule is; the button comes after it.
        "form_then_approve": [_form(schedule, name="Reviewed"), {"enabled": True}],
    }[saved]
    for data in steps:
        await gen.update_schedule(
            schedule.id, data, schedule.organization_id, current_user=principal
        )
    assert schedule.enabled and schedule.execution_error is None
    assert schedule.next_run_at == due
    assert len(await gen.generate_scheduled()) == 1
    assert schedule.next_run_at > datetime.now(UTC)
    assert await gen.generate_scheduled() == []


@pytest.mark.parametrize("error", ["generation_failed", None])
async def test_saving_a_schedule_that_is_due_does_not_skip_its_report(schedule_fixture, error):
    """E899: the same for one that is on: its report failed and is tried again, or its time
    has just come."""
    gen, schedule, _, _, _, principal, _ = schedule_fixture
    schedule.execution_error = error
    await gen.db.flush()
    due = schedule.next_run_at
    await gen.update_schedule(
        schedule.id,
        _form(schedule, name="Renamed"),
        schedule.organization_id,
        current_user=principal,
    )
    assert schedule.next_run_at == due
    assert len(await gen.generate_scheduled()) == 1


@pytest.mark.parametrize("error", ["generation_failed", None])
async def test_a_schedule_a_person_switched_off_sends_nothing_late(schedule_fixture, error):
    """Its run came while it was off, by choice: switched on again, it waits for the next."""
    gen, schedule, _, _, _, principal, _ = schedule_fixture
    schedule.execution_error = error
    schedule.next_run_at = datetime.now(UTC) - timedelta(days=95)
    await gen.db.flush()
    for enabled in (False, True):
        await gen.update_schedule(
            schedule.id,
            _form(schedule, enabled=enabled),
            schedule.organization_id,
            current_user=principal,
        )
    assert schedule.next_run_at > datetime.now(UTC)
    assert await gen.generate_scheduled() == []


def _clock_at(monkeypatch, moment):
    """The report generator's clock stands at ``moment``."""

    class _Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return moment

    monkeypatch.setattr("app.services.sla_reports.datetime", _Clock)


async def _missed_in_december(gen, schedule, monkeypatch, **timing):
    """November's report, due on 1 December at 09:00 UTC and missed by a pause; it is
    10:00 now, and the approval changes ``timing``."""
    _clock_at(monkeypatch, datetime(2026, 12, 1, 10, 0, tzinfo=UTC))
    due = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
    schedule.frequency, schedule.day_of_month, schedule.time_of_day = "monthly", 1, "09:00"
    schedule.timezone, schedule.next_run_at = "UTC", due
    await _paused(gen, schedule)
    return due, _form(schedule, enabled=True, **timing)


@pytest.mark.parametrize("timing", [{"time_of_day": "08:15"}, {"timezone": "Asia/Tokyo"}])
async def test_a_new_time_keeps_the_missed_run_of_the_same_period(
    schedule_fixture, monkeypatch, timing
):
    """E899: with the new timing November's report would have been made by now as well. The
    next run was moved to January, whose report is December's."""
    gen, schedule, _, _, _, principal, _ = schedule_fixture
    due, form = await _missed_in_december(gen, schedule, monkeypatch, **timing)
    await gen.update_schedule(schedule.id, form, schedule.organization_id, current_user=principal)
    assert schedule.next_run_at == due
    [report] = await gen.generate_scheduled()
    zone = ZoneInfo(schedule.timezone)
    assert report.period_start.astimezone(zone).date().isoformat() == "2026-11-01"
    assert schedule.next_run_at.astimezone(zone).strftime("%m-%d %H:%M") == (
        "01-01 " + schedule.time_of_day
    )


@pytest.mark.parametrize(
    ("timing", "moved_to"),
    [
        ({"time_of_day": "18:00"}, datetime(2026, 12, 1, 18, 0, tzinfo=UTC)),
        ({"day_of_month": 15}, datetime(2026, 12, 15, 9, 0, tzinfo=UTC)),
        ({"frequency": "quarterly"}, datetime(2027, 1, 1, 9, 0, tzinfo=UTC)),
    ],
)
async def test_a_new_time_moves_the_next_run_of_a_paused_schedule(
    schedule_fixture, monkeypatch, timing, moved_to
):
    """A timing value that changed counts, an error or not: with the first two November's
    report is still to come at the new time, and the last wants another report."""
    gen, schedule, _, _, _, principal, _ = schedule_fixture
    _, form = await _missed_in_december(gen, schedule, monkeypatch, **timing)
    await gen.update_schedule(schedule.id, form, schedule.organization_id, current_user=principal)
    assert schedule.next_run_at == moved_to
    assert await gen.generate_scheduled() == []


async def _made(gen, schedule, monkeypatch, due, frequency="monthly"):
    """The report due at ``due``, made an hour later; the next one is planned."""
    schedule.frequency, schedule.day_of_month, schedule.time_of_day = frequency, 1, "09:00"
    schedule.day_of_week, schedule.timezone, schedule.next_run_at = 0, "UTC", due
    await gen.db.flush()
    _clock_at(monkeypatch, due + timedelta(hours=1))
    [report] = await gen.generate_scheduled()
    assert schedule.next_run_at > due + timedelta(days=6)
    return report


@pytest.mark.parametrize(
    ("changes", "next_run"),
    [
        ([{"day_of_month": 15}], datetime(2027, 1, 15, 9, 0, tzinfo=UTC)),
        ([{"day_of_month": 15}, {"day_of_month": 20}], datetime(2027, 1, 20, 9, 0, tzinfo=UTC)),
        ([{"time_of_day": "18:00"}], datetime(2027, 1, 1, 18, 0, tzinfo=UTC)),
        ([{"frequency": "weekly"}], datetime(2026, 12, 7, 9, 0, tzinfo=UTC)),
    ],
)
async def test_a_new_time_does_not_make_the_last_report_again(
    schedule_fixture, monkeypatch, changes, next_run
):
    """E899: November's report was made on 1 December. Moved to the 15th, and to the 20th
    after that, or to a later hour of the same day, the schedule made November's again.
    Another frequency is another report, and comes as soon as it is due."""
    gen, schedule, _, _, _, principal, _ = schedule_fixture
    await _made(gen, schedule, monkeypatch, datetime(2026, 12, 1, 9, 0, tzinfo=UTC))
    _clock_at(monkeypatch, datetime(2026, 12, 1, 12, 0, tzinfo=UTC))
    for timing in changes:
        await gen.update_schedule(
            schedule.id,
            _form(schedule, **timing),
            schedule.organization_id,
            current_user=principal,
        )
    assert schedule.next_run_at == next_run
    _clock_at(monkeypatch, next_run - timedelta(minutes=1))
    assert await gen.generate_scheduled() == []


@pytest.mark.parametrize(
    ("timing", "next_run"),
    [
        ({"time_of_day": "18:00"}, datetime(2026, 12, 14, 18, 0, tzinfo=UTC)),
        ({"day_of_week": 2}, datetime(2026, 12, 9, 9, 0, tzinfo=UTC)),
    ],
)
async def test_a_new_time_of_a_weekly_report_leaves_no_day_out(
    schedule_fixture, monkeypatch, timing, next_run
):
    """E899: a week ends on the day of its report. At a later hour of the same day it is the
    week that was made; from Monday to Wednesday it is one with two days that no other
    report has."""
    gen, schedule, _, _, _, principal, _ = schedule_fixture
    await _made(gen, schedule, monkeypatch, datetime(2026, 12, 7, 9, 0, tzinfo=UTC), "weekly")
    _clock_at(monkeypatch, datetime(2026, 12, 7, 12, 0, tzinfo=UTC))
    await gen.update_schedule(
        schedule.id, _form(schedule, **timing), schedule.organization_id, current_user=principal
    )
    assert schedule.next_run_at == next_run


async def _approved(gen, schedule, principal, **changes):
    form = _form(schedule, **changes)
    await gen.update_schedule(schedule.id, form, schedule.organization_id, current_user=principal)


async def test_a_month_that_was_planned_gets_its_report_before_an_earlier_day(
    schedule_fixture, monkeypatch
):
    """E989: October's report was made on 20 November. Moved to the 5th on 10 December, the
    next run was 5 January, whose report is December's: November had none."""
    gen, schedule, _, _, _, principal, _ = schedule_fixture
    await _made(gen, schedule, monkeypatch, datetime(2026, 11, 1, 9, 0, tzinfo=UTC))
    _clock_at(monkeypatch, datetime(2026, 11, 2, 9, 0, tzinfo=UTC))
    await _approved(gen, schedule, principal, day_of_month=20)
    planned = datetime(2026, 12, 20, 9, 0, tzinfo=UTC)
    assert schedule.next_run_at == planned
    _clock_at(monkeypatch, datetime(2026, 12, 10, 12, 0, tzinfo=UTC))
    # As the API takes it: an empty next run is one to compute.
    await _approved(gen, schedule, principal, day_of_month=5, next_run_at=None)
    assert schedule.next_run_at == planned
    _clock_at(monkeypatch, planned + timedelta(hours=1))
    [report] = await gen.generate_scheduled()
    assert report.period_start.date().isoformat() == "2026-11-01"
    assert schedule.next_run_at == datetime(2027, 1, 5, 9, 0, tzinfo=UTC)


async def test_a_week_is_not_reported_twice_after_two_changes(schedule_fixture, monkeypatch):
    """E989 is for months and quarters. A Wednesday's report moved to Monday, and then to a
    later hour of Wednesday, does not make the week again that was made."""
    gen, schedule, _, _, _, principal, _ = schedule_fixture
    await _made(gen, schedule, monkeypatch, datetime(2026, 11, 30, 9, 0, tzinfo=UTC), "weekly")
    _clock_at(monkeypatch, datetime(2026, 11, 30, 12, 0, tzinfo=UTC))
    await _approved(gen, schedule, principal, day_of_week=2)
    _clock_at(monkeypatch, datetime(2026, 12, 2, 10, 0, tzinfo=UTC))
    assert len(await gen.generate_scheduled()) == 1
    _clock_at(monkeypatch, datetime(2026, 12, 8, 12, 0, tzinfo=UTC))
    await _approved(gen, schedule, principal, day_of_week=0)
    await _approved(gen, schedule, principal, day_of_week=2, time_of_day="18:00")
    _clock_at(monkeypatch, datetime(2026, 12, 9, 10, 0, tzinfo=UTC))
    assert await gen.generate_scheduled() == []


@pytest.mark.parametrize("day", [2, 1], ids=["Wednesday", "Tuesday"])
async def test_a_weekly_report_moved_to_another_day_leaves_no_day_out(
    schedule_fixture, monkeypatch, day
):
    """E1020: the week to Monday, 30 November, was made. Moved on Saturday to Wednesday, the
    next run was 9 December, whose week begins on the 2nd: two days were in no report."""
    gen, schedule, _, _, _, principal, _ = schedule_fixture
    monday = datetime(2026, 11, 30, 9, 0, tzinfo=UTC)
    made = [await _made(gen, schedule, monkeypatch, monday, "weekly")]
    _clock_at(monkeypatch, datetime(2026, 12, 5, 12, 0, tzinfo=UTC))
    await _approved(gen, schedule, principal, day_of_week=day)
    for _ in range(3):
        _clock_at(monkeypatch, schedule.next_run_at + timedelta(hours=1))
        made += await gen.generate_scheduled()
    assert len(made) == 4
    for before, after in zip(made, made[1:], strict=False):
        assert after.period_start <= before.period_end < after.period_end
    # From the second one on they are the weeks of the new day.
    assert {report.period_end.weekday() for report in made[1:]} == {day}


async def test_an_emptied_next_run_does_not_make_the_last_report_again(
    schedule_fixture, monkeypatch
):
    """E1020: November's report was made on 1 December, and the day moved to the 15th: the
    next run is January's. Emptied, for the server to compute it, it was 15 December, and
    November's report was made again."""
    gen, schedule, _, _, _, principal, _ = schedule_fixture
    await _made(gen, schedule, monkeypatch, datetime(2026, 12, 1, 9, 0, tzinfo=UTC))
    _clock_at(monkeypatch, datetime(2026, 12, 2, 12, 0, tzinfo=UTC))
    await _approved(gen, schedule, principal, day_of_month=15)
    january = datetime(2027, 1, 15, 9, 0, tzinfo=UTC)
    assert schedule.next_run_at == january
    await _approved(gen, schedule, principal, next_run_at=None)
    assert schedule.next_run_at == january


async def test_an_emptied_next_run_keeps_the_month_that_was_planned(schedule_fixture, monkeypatch):
    """E1020: as E989, when the run is emptied after the day was changed."""
    gen, schedule, _, _, _, principal, _ = schedule_fixture
    await _made(gen, schedule, monkeypatch, datetime(2026, 11, 1, 9, 0, tzinfo=UTC))
    _clock_at(monkeypatch, datetime(2026, 11, 2, 9, 0, tzinfo=UTC))
    await _approved(gen, schedule, principal, day_of_month=20)
    _clock_at(monkeypatch, datetime(2026, 12, 10, 12, 0, tzinfo=UTC))
    await _approved(gen, schedule, principal, day_of_month=5)
    planned = datetime(2026, 12, 20, 9, 0, tzinfo=UTC)
    assert schedule.next_run_at == planned
    await _approved(gen, schedule, principal, next_run_at=None)
    assert schedule.next_run_at == planned


async def test_an_emptied_next_run_goes_back_to_the_calendar(schedule_fixture, monkeypatch):
    """A run a person had set for the summer is taken back: the calendar's next one counts."""
    gen, schedule, _, _, _, principal, _ = schedule_fixture
    await _made(gen, schedule, monkeypatch, datetime(2026, 12, 1, 9, 0, tzinfo=UTC))
    _clock_at(monkeypatch, datetime(2026, 12, 2, 12, 0, tzinfo=UTC))
    summer = datetime(2027, 7, 1, 9, 0, tzinfo=UTC)
    await _approved(gen, schedule, principal, next_run_at=summer)
    assert schedule.next_run_at == summer
    await _approved(gen, schedule, principal, next_run_at=None)
    assert schedule.next_run_at == datetime(2027, 1, 1, 9, 0, tzinfo=UTC)


async def test_a_planned_run_that_passed_while_switched_off_is_not_made(
    schedule_fixture, monkeypatch
):
    """E989 keeps the planned run only where it is still to come, or was missed by a pause."""
    gen, schedule, _, _, _, principal, _ = schedule_fixture
    await _made(gen, schedule, monkeypatch, datetime(2026, 11, 1, 9, 0, tzinfo=UTC))
    _clock_at(monkeypatch, datetime(2026, 11, 2, 9, 0, tzinfo=UTC))
    await _approved(gen, schedule, principal, enabled=False)
    _clock_at(monkeypatch, datetime(2027, 1, 10, 9, 0, tzinfo=UTC))
    await _approved(gen, schedule, principal, enabled=True, day_of_month=5)
    assert schedule.next_run_at == datetime(2027, 2, 5, 9, 0, tzinfo=UTC)
    assert await gen.generate_scheduled() == []


async def test_a_month_that_was_not_planned_stays_so(schedule_fixture, monkeypatch):
    """A quarterly report, made on 1 October, then a monthly one from 1 November on. Moved to
    the 15th, it does not begin with September after all."""
    gen, schedule, _, _, _, principal, _ = schedule_fixture
    due = datetime(2026, 10, 1, 9, 0, tzinfo=UTC)
    await _made(gen, schedule, monkeypatch, due, "quarterly")
    _clock_at(monkeypatch, datetime(2026, 10, 5, 12, 0, tzinfo=UTC))
    for day in (1, 15):
        form = _form(schedule, frequency="monthly", day_of_month=day)
        await gen.update_schedule(
            schedule.id, form, schedule.organization_id, current_user=principal
        )
        assert schedule.next_run_at == datetime(2026, 11, day, 9, 0, tzinfo=UTC)


async def test_a_report_of_a_new_frequency_that_was_not_made_is_not_skipped(
    schedule_fixture, monkeypatch
):
    """A monthly report, made on 1 October, is not the third quarter's: that one is still to
    come, though the day is changed once more after the frequency was."""
    gen, schedule, _, _, _, principal, _ = schedule_fixture
    await _made(gen, schedule, monkeypatch, datetime(2026, 10, 1, 9, 0, tzinfo=UTC))
    for day in (15, 20):
        _clock_at(monkeypatch, datetime(2026, 10, 5, 12, 0, tzinfo=UTC))
        form = _form(schedule, frequency="quarterly", day_of_month=day)
        await gen.update_schedule(
            schedule.id, form, schedule.organization_id, current_user=principal
        )
        assert schedule.next_run_at == datetime(2026, 10, day, 9, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("due", "frequency", "timing", "next_run"),
    [
        (
            datetime(2026, 10, 1, 9, 0, tzinfo=UTC),
            "monthly",
            {"day_of_month": 15},
            datetime(9999, 12, 15, 9, 0, tzinfo=UTC),
        ),
        (
            datetime(2026, 10, 5, 9, 0, tzinfo=UTC),
            "weekly",
            {"day_of_week": 2},
            datetime(9999, 12, 22, 9, 0, tzinfo=UTC),
        ),
    ],
)
async def test_a_run_set_for_the_year_9999_does_not_hold_the_worker(
    schedule_fixture, monkeypatch, due, frequency, timing, next_run
):
    """E988: a change of the day looked at every period from today to the planned one, for
    many seconds in which the worker answered nobody."""
    gen, schedule, _, _, _, principal, _ = schedule_fixture
    await _made(gen, schedule, monkeypatch, due, frequency)
    schedule.next_run_at = datetime(9999, 12, 31, 9, 0, tzinfo=UTC)
    await gen.db.flush()
    looked_up = []
    occurrence = ReportCalendar._occurrence

    def _counted(self, reference, *, forward):
        looked_up.append(reference)
        assert len(looked_up) < 30, "every period from today on is looked at"
        return occurrence(self, reference, forward=forward)

    monkeypatch.setattr(ReportCalendar, "_occurrence", _counted)
    await gen.update_schedule(
        schedule.id, _form(schedule, **timing), schedule.organization_id, current_user=principal
    )
    assert schedule.next_run_at == next_run


async def test_a_run_set_for_the_last_day_of_the_calendar_can_be_saved(schedule_fixture):
    """E988: that day has no date in a time zone ahead of UTC, and every save of the form
    ended in a 500."""
    gen, schedule, _, _, _, principal, _ = schedule_fixture
    last = datetime(9999, 12, 31, 20, 0, tzinfo=UTC)
    schedule.timezone, schedule.last_generated_at = "Asia/Tokyo", datetime.now(UTC)
    schedule.next_run_at = last
    await gen.db.flush()
    form = _form(schedule, name="Renamed")
    await gen.update_schedule(schedule.id, form, schedule.organization_id, current_user=principal)
    assert (schedule.name, schedule.next_run_at) == ("Renamed", last)


async def test_saving_the_form_keeps_a_first_run_that_was_set(schedule_fixture):
    """E899: any save of the form replaced it by the calendar's."""
    gen, schedule, _, _, _, principal, _ = schedule_fixture
    explicit = datetime.now(UTC) + timedelta(hours=2)
    schedule.next_run_at = explicit
    await gen.db.flush()
    await gen.update_schedule(
        schedule.id,
        _form(schedule, name="Renamed"),
        schedule.organization_id,
        current_user=principal,
    )
    assert schedule.next_run_at == explicit


@pytest.mark.parametrize(
    ("zone", "day"), [("Asia/Tokyo", "2026-12-23"), ("America/New_York", "2026-12-22")]
)
async def test_a_scheduled_report_has_the_date_of_its_own_zone(
    schedule_fixture, monkeypatch, zone, day
):
    """E907: its title had the UTC date, a day off around the schedule's midnight."""
    now = datetime(2026, 12, 22, 23, 30, tzinfo=UTC)
    gen, schedule, _, _, _, _, _ = schedule_fixture
    schedule.timezone = zone
    schedule.next_run_at = now - timedelta(minutes=5)
    await gen.db.flush()
    _clock_at(monkeypatch, now)
    [report] = await gen.generate_scheduled()
    assert report.title.endswith(day)
