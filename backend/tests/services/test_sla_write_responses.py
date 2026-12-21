# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Editing an SLA policy and making or editing a report schedule answer with the row.

On the lab (2026-12-10) all three saved and then answered 500: the flush of the
changed row expired its onupdate ``updated_at``, and the endpoint built its response
after commit, where the lazy load cannot run (MissingGreenlet). The request after
each one, on the connection the proxy reused, answered 502. These build the
responses exactly as the endpoints do, on real PostgreSQL.
"""

from __future__ import annotations

from uuid import uuid4

from app.api.v1.endpoints.sla_reports import SLAReportScheduleResponse
from app.models.core import Organization
from app.schemas.sla import SLAPolicyResponse
from app.services.sla import SLAMonitoringService
from app.services.sla_reports import SLAReportGenerator


async def _org(db):
    org = Organization(name="sla responses", slug=uuid4().hex)
    db.add(org)
    await db.flush()
    return org


async def test_an_edited_policy_answers_with_the_row(db_session):
    org = await _org(db_session)
    service = SLAMonitoringService(db_session)
    policy = await service.create_policy(
        organization_id=org.id,
        data={
            "name": "Main Site uptime",
            "scope": "organization",
            "thresholds": {"uptime_percent_min": 99},
        },
    )
    await db_session.commit()

    edited = await service.update_policy(policy.id, {"description": "edited"})
    await db_session.commit()

    response = SLAPolicyResponse.model_validate(edited)
    assert response.description == "edited"
    assert response.updated_at is not None


async def test_a_new_and_an_edited_schedule_answer_with_the_row(db_session):
    org = await _org(db_session)
    reports = SLAReportGenerator(db_session)
    schedule = await reports.create_schedule(
        org.id,
        {
            "name": "Weekly",
            "frequency": "weekly",
            "day_of_week": 1,
            "time_of_day": "08:30",
            "timezone": "Europe/London",
        },
    )
    await db_session.commit()
    made = SLAReportScheduleResponse.model_validate(schedule)
    assert made.name == "Weekly"
    assert made.updated_at is not None

    edited = await reports.update_schedule(schedule.id, {"time_of_day": "09:15"}, org_id=org.id)
    await db_session.commit()
    response = SLAReportScheduleResponse.model_validate(edited)
    assert response.time_of_day == "09:15"
    assert response.next_run_at is not None
