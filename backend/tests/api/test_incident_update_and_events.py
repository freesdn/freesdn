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

import pytest
import pytest_asyncio
from fastapi import HTTPException
from pydantic import ValidationError

from app.api.v1.endpoints import correlation as endpoint
from app.core.dependencies import CurrentUser
from app.models.core import Organization, User
from app.models.correlation import IncidentEvent
from app.schemas.correlation import (
    CorrelationRuleCreate,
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


# ── patterns no stored event matches (E965) ─────────────────────────────────


@pytest.mark.parametrize(
    "patterns",
    [
        [{"event_type": "device.offline"}],
        [{"event_type": "device.status.changed"}, {"event_type": "client.roamed"}],
    ],
    ids=["none stored", "one of two"],
)
async def test_a_rule_over_events_nobody_stores_is_refused(db_session, admin, patterns):
    """E965: only a few events are stored, and every pattern has to match one. The rule
    was saved, shown as active and never opened an incident; the API's own example
    ("device.offline") was one."""
    with pytest.raises(HTTPException) as refused:
        await endpoint.create_correlation_rule(
            CorrelationRuleCreate(name="dead", event_patterns=patterns), db=db_session, user=admin
        )
    assert refused.value.status_code == 422
    assert f'"{patterns[-1]["event_type"]}"' in refused.value.detail
    assert "device.status.changed" in refused.value.detail  # what it can use instead


@pytest.mark.parametrize("kind", ["device.status.changed", "device.*", "camera.alert.*", "*"])
async def test_a_rule_over_stored_events_is_saved(db_session, admin, kind):
    rule = await endpoint.create_correlation_rule(
        CorrelationRuleCreate(name="live", event_patterns=[{"event_type": kind}]),
        db=db_session,
        user=admin,
    )
    assert rule.event_patterns[0]["event_type"] == kind


async def test_a_dead_rule_stored_before_can_still_be_changed(db_session, admin):
    """E965: refused only when the patterns change: it can be switched off, renamed (the
    page sends the patterns along with every edit) or given patterns that work."""
    rule = await EventCorrelationService(db_session).create_rule(
        admin.organization_id,
        {"name": "dead", "event_patterns": [{"event_type": "device.offline", "min_count": 1}]},
        created_by=admin.id,
    )

    async def edit(**change):
        return await endpoint.update_correlation_rule(
            rule.id, CorrelationRuleUpdate(**change), db=db_session, user=admin
        )

    assert (await edit(status="disabled", name="off")).status == "disabled"
    stored = [{"event_type": "device.offline", "min_count": 1}]
    assert (await edit(name="old", event_patterns=stored)).name == "old"
    with pytest.raises(HTTPException) as refused:
        await edit(name="new", event_patterns=[{"event_type": "device.offline", "min_count": 2}])
    assert refused.value.status_code == 422
    saved = await edit(event_patterns=[{"event_type": "device.status.changed"}])
    assert (saved.name, saved.event_patterns[0]["event_type"]) == ("old", "device.status.changed")


# ── a null clears a field (E971) ────────────────────────────────────────────


async def test_a_null_clears_what_can_be_empty(db_session, admin):
    """E971: a null was dropped and the edit answered 200 with the old value, so an
    assignee, a note or an automatic resolve could never be taken off again."""
    service = EventCorrelationService(db_session)
    rule = await service.create_rule(
        admin.organization_id,
        {
            "name": "keep",
            "description": "old",
            "event_patterns": [{"event_type": "camera.*", "min_count": 1}],
            "auto_resolve_seconds": 600,
        },
        created_by=admin.id,
    )
    edited = CorrelationRuleResponse.model_validate(
        await endpoint.update_correlation_rule(
            rule.id,
            CorrelationRuleUpdate(auto_resolve_seconds=None, description=None, name=None),
            db=db_session,
            user=admin,
        )
    )
    assert (edited.auto_resolve_seconds, edited.description) == (None, None)
    assert edited.name == "keep"  # a rule always has one

    incident = await _incident(db_session, admin)
    for change in (
        IncidentUpdate(assigned_to=admin.id, resolution_notes="n"),
        IncidentUpdate(assigned_to=None, resolution_notes=None, title=None),
    ):
        result = await endpoint.update_incident(incident.id, change, db=db_session, user=admin)
    body = IncidentResponse.model_validate(result)
    assert (body.assigned_to, body.resolution_notes) == (None, None)
    assert body.title == "lab incident"


def test_an_edit_takes_the_same_shortest_resolve_time_as_a_new_rule():
    """E971: a new rule needs a minute at least, an edit took less. Zero is how an edit
    switches it off."""
    assert CorrelationRuleUpdate(auto_resolve_seconds=0).auto_resolve_seconds == 0
    for seconds in (-5, 1, 59):
        with pytest.raises(ValidationError):
            CorrelationRuleUpdate(auto_resolve_seconds=seconds)
    assert CorrelationRuleUpdate(auto_resolve_seconds=60).auto_resolve_seconds == 60
