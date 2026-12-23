# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The Log Explorer's numbers add up (lab, 2026-12-10).

- The source breakdown counted every audit row twice, by its action and again by
  its resource type: ``api`` alone (967) exceeded the total (966).
- An unknown ``level`` added no condition, so ``level=bogus`` listed every row.
- The timeline put the same hour of every day into one bucket (E631).

Real PostgreSQL, through the router.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.api.v1.endpoints.logs import router
from app.core.dependencies import CurrentUser, get_current_active_user
from app.db import get_session
from app.models.core import Organization, User
from app.models.security_audit import AuditLogRecord, SecurityEventRecord
from app.services.audit import AuditService

ROWS = [
    # (action, resource_type, the source the list shows)
    ("login", "user", "auth"),  # action wins over resource
    ("reboot", "device", "device"),
    ("update", "device", "device"),  # no action source: resource
    ("update", "user", "user"),
    ("update", "something_else", "api"),  # neither: api
    ("sync", "controller", "scheduler"),
]


@pytest.fixture
async def client(db_session):
    org = Organization(name="log stats", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    user = User(
        username=uuid4().hex,
        email=uuid4().hex + "@logs.example.test",
        hashed_password="synthetic",
        role="org_admin",
        organization_id=org.id,
        is_active=True,
    )
    db_session.add(user)
    now = datetime.now(UTC)
    for action, resource, _ in ROWS:
        # Audit rows are signed into the chain; a plain INSERT is refused.
        await AuditService(db_session).persist_record(
            AuditLogRecord(
                timestamp=now,
                action=action,
                resource_type=resource,
                organization_id=org.id,
                status="success",
            )
        )
    await db_session.flush()
    principal = CurrentUser(user, permissions=["audit:read"])
    app = FastAPI()
    app.include_router(router, prefix="/logs")
    app.dependency_overrides[get_current_active_user] = lambda: principal

    async def _session():
        yield db_session

    app.dependency_overrides[get_session] = _session
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
        yield c


async def test_each_row_counts_once_under_the_source_the_list_shows(client):
    stats = (await client.get("/logs/stats")).json()
    expected: dict[str, int] = {}
    for _, _, source in ROWS:
        expected[source] = expected.get(source, 0) + 1
    assert stats["by_source"] == expected
    assert sum(stats["by_source"].values()) == stats["total"] == len(ROWS)

    listed = (await client.get("/logs/?per_page=50")).json()
    shown: dict[str, int] = {}
    for row in listed["items"]:
        shown[row["source"]] = shown.get(row["source"], 0) + 1
    assert shown == stats["by_source"]


async def test_the_timeline_has_a_bucket_for_each_hour_of_seven_days(client, db_session):
    """E631: keyed by HH:MM, 09:00 of seven days was one bucket with the sum of all."""
    newest = select(AuditLogRecord.organization_id).order_by(AuditLogRecord.append_sequence.desc())
    org_id = await db_session.scalar(newest.limit(1))
    now = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
    # The same hour on six days before today, and one an hour earlier three days ago.
    hours = [now - timedelta(days=days) for days in range(1, 7)]
    hours.append(now - timedelta(days=3, hours=1))
    for hour in hours:
        await AuditService(db_session).persist_record(
            AuditLogRecord(
                timestamp=hour + timedelta(minutes=20),
                action="update",
                resource_type="device",
                organization_id=org_id,
                status="error" if hour == hours[0] else "success",
            )
        )
    # A security event joins the bucket of its own hour, not that of another day.
    db_session.add(
        SecurityEventRecord(
            timestamp=hours[1] + timedelta(minutes=40),
            event_type="login_success",
            organization_id=org_id,
            success=True,
        )
    )
    await db_session.flush()

    stats = (await client.get("/logs/stats?hours=168")).json()

    buckets = stats["by_hour"]
    assert len(buckets) == len(hours) + 1  # and the one of the fixture's rows
    starts = [datetime.fromisoformat(bucket["start"]) for bucket in buckets]
    assert all(start.tzinfo is not None for start in starts)
    assert starts == sorted(starts) and len(set(starts)) == len(starts)
    found = {start: (b["count"], b["errors"]) for start, b in zip(starts, buckets, strict=True)}
    expected = dict.fromkeys(hours, (1, 0)) | {hours[0]: (1, 1), hours[1]: (2, 0)}
    assert {start: found.get(start) for start in hours} == expected
    assert sum(bucket["count"] for bucket in buckets) == stats["total"] == len(ROWS) + 8
    # The label stays what it was, the hour alone.
    assert [b["hour"] for b in buckets] == [start.strftime("%H:%M") for start in starts]


async def test_an_unknown_level_is_refused(client):
    response = await client.get("/logs/?level=bogus")
    assert response.status_code == 422
    assert "level must be one of" in response.text
    assert (await client.get("/logs/?level=error")).status_code == 200
