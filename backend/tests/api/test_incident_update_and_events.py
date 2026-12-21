# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Updating an incident answers with the incident; its linked events come from the LogDB.

Found on the lab (2026-12-10):
- every PATCH /correlation/incidents/{id} answered 500 (then 502) although the change
  was saved: the flush expired ``updated_at`` and the response read it outside the
  async session;
- every GET /correlation/incidents/{id}/events answered 500: it joined
  ``events.event_records``, which lives in the LogDB, on the main database.

Real PostgreSQL for the incident and its links; the LogDB is a recorder.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest_asyncio

from app.api.v1.endpoints import correlation as endpoint
from app.core.dependencies import CurrentUser
from app.models.core import Organization, User
from app.models.correlation import IncidentEvent
from app.schemas.correlation import (
    CorrelationRuleResponse,
    CorrelationRuleUpdate,
    IncidentEventResponse,
    IncidentResponse,
    IncidentUpdate,
)
from app.services.correlation import EventCorrelationService


@pytest_asyncio.fixture
async def admin(db_session):
    org = Organization(name="incident lab", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        username=f"inc-{uuid4().hex[:8]}",
        organization_id=org.id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    db_session.add(user)
    await db_session.flush()
    return CurrentUser(user=user, permissions=["*"], scoped=False)


async def _incident(db_session, admin):
    return await EventCorrelationService(db_session).create_incident(
        admin.organization_id,
        {"title": "lab incident", "description": "test", "severity": "low"},
        created_by=admin.id,
    )


async def test_an_update_answers_with_the_updated_incident(db_session, admin):
    incident = await _incident(db_session, admin)
    for state in ("investigating", "resolved"):
        result = await endpoint.update_incident(
            incident.id, IncidentUpdate(status=state), db=db_session, user=admin
        )
        # What FastAPI does with the return value, outside the async session.
        body = IncidentResponse.model_validate(result)
        assert body.status == state
        assert body.updated_at is not None
    assert body.acknowledged_at is not None and body.resolved_at is not None


async def test_linked_events_are_read_from_the_logdb(db_session, admin, monkeypatch):
    incident = await _incident(db_session, admin)
    kept, pruned = uuid4(), uuid4()
    for event_id in (kept, pruned):
        db_session.add(IncidentEvent(incident_id=incident.id, event_id=event_id))
    await db_session.flush()

    stamp = datetime.now(UTC) - timedelta(minutes=5)
    event = SimpleNamespace(
        id=kept,
        event_type="device.offline",
        category=SimpleNamespace(value="device"),
        timestamp=stamp,
        payload={"device": "lab"},
    )
    asked: list[str] = []

    class _LogDB:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def execute(self, statement):
            asked.append(str(statement))
            return SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: [event]))

    monkeypatch.setattr("app.db.session.get_logdb_factory", lambda: _LogDB)

    rows = await endpoint.get_incident_events(incident.id, db=db_session, user=admin)
    body = [IncidentEventResponse.model_validate(r) for r in rows]
    assert [b.event_id for b in body] == [kept, pruned]
    assert body[0].event_type == "device.offline"
    assert body[0].event_category == "device"
    assert body[0].event_timestamp == stamp
    assert body[1].event_type is None  # retention removed it; the link stays
    assert len(asked) == 1 and "event_records" in asked[0]


async def test_a_rule_update_answers_with_the_updated_rule(db_session, admin):
    """Every PATCH /correlation/rules/{id} answered 500 on the lab (2026-12-11): the
    same expired ``updated_at`` as the incident update above."""
    rule = await EventCorrelationService(db_session).create_rule(
        admin.organization_id,
        {"name": "lab rule", "event_patterns": [{"event_type": "camera.*", "min_count": 1}]},
        created_by=admin.id,
    )
    for change in (
        CorrelationRuleUpdate(severity="high", time_window_seconds=900),
        CorrelationRuleUpdate(status="disabled"),
    ):
        result = await endpoint.update_correlation_rule(rule.id, change, db=db_session, user=admin)
        # What FastAPI does with the return value, outside the async session.
        body = CorrelationRuleResponse.model_validate(result)
        assert body.updated_at is not None
    assert (body.severity, body.time_window_seconds, body.status) == ("high", 900, "disabled")
