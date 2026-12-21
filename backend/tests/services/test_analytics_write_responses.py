# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Editing a widget, an alert or a metric definition answers with the row.

On the lab (2026-12-10) every widget edit saved and then answered 500: the flush of
the changed row expired its onupdate ``updated_at``, and the endpoint built its
response after commit, where the lazy load cannot run (MissingGreenlet). The alert
and metric definition edits had the same shape. These build the responses as the
endpoints do, on real PostgreSQL. A widget edit also takes the bounds a new widget
has.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.models.core import Organization
from app.schemas.analytics import (
    AlertResponse,
    MetricDefinitionResponse,
    WidgetResponse,
    WidgetUpdateRequest,
)
from app.services.analytics import PersistentAnalyticsService as svc


async def _org(db):
    org = Organization(name="analytics responses", slug=uuid4().hex)
    db.add(org)
    await db.flush()
    return org


async def test_an_edited_widget_answers_with_the_row(db_session):
    org = await _org(db_session)
    widget = await svc.create_widget(
        db_session,
        {"dashboard_name": "e2e", "title": "Health", "widget_type": "line_chart"},
        organization_id=org.id,
    )
    await db_session.commit()

    edited = await svc.update_widget(db_session, widget.id, {"title": "Health 24h", "width": 12})
    await db_session.commit()

    response = WidgetResponse.model_validate(edited)
    assert (response.title, response.width) == ("Health 24h", 12)
    assert response.updated_at is not None


async def test_an_edited_alert_answers_with_the_row(db_session):
    org = await _org(db_session)
    alert = await svc.create_alert(
        db_session, {"title": "CPU high", "organization_id": org.id, "severity": "warning"}
    )
    await db_session.commit()

    edited = await svc.update_alert(db_session, alert.id, {"status": "acknowledged"})
    await db_session.commit()

    response = AlertResponse.model_validate(edited)
    assert response.status == "acknowledged"
    assert response.updated_at is not None


async def test_an_edited_metric_definition_answers_with_the_row(db_session):
    name = "e2e_metric_" + uuid4().hex[:8]
    await svc.create_metric_definition(db_session, {"name": name, "display_name": "E2E"})
    await db_session.commit()

    edited = await svc.update_metric_definition(db_session, name, {"unit": "ms"})
    await db_session.commit()

    response = MetricDefinitionResponse.model_validate(edited)
    assert response.unit == "ms"
    assert response.updated_at is not None


@pytest.mark.parametrize(
    "body",
    [
        {"width": 1000},
        {"width": -5},
        {"height": 0},
        {"position_x": -1},
        {"refresh_interval_seconds": 1},
        {"title": ""},
    ],
)
def test_a_widget_edit_takes_the_bounds_of_a_new_widget(body):
    with pytest.raises(ValidationError):
        WidgetUpdateRequest(**body)
    assert WidgetUpdateRequest(width=24, height=1, position_x=0, refresh_interval_seconds=10)
