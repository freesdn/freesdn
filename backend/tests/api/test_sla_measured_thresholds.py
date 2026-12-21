# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An SLA policy names only thresholds its scope measures (lab, 2026-12-10).

Evaluation measures the health score for organization and site policies and the
uptime for camera and NVR policies; nothing for site groups, device groups or SSIDs.
Any other threshold was accepted and never evaluated, so the policy showed no data
forever. Real PostgreSQL for the endpoint cases.
"""

from __future__ import annotations

from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.api.v1.endpoints import sla as sla_api
from app.core.dependencies import CurrentUser
from app.models.core import Organization, Site, User
from app.schemas.sla import SLAPolicyCreate, SLAPolicyUpdate
from app.services.sla import unmeasured_threshold_error


@pytest.mark.parametrize(
    ("scope", "thresholds"),
    [
        ("site", {"health_score_min": 80}),
        ("organization", {"health_score_min": 90}),
        ("camera", {"uptime_percent_min": 99}),
        ("nvr", {"uptime_percent_min": 99.5}),
    ],
)
def test_measured_thresholds_pass(scope, thresholds):
    assert unmeasured_threshold_error(scope, thresholds) is None


@pytest.mark.parametrize(
    ("scope", "thresholds", "says"),
    [
        ("site", {"uptime_percent_min": 99}, "uptime_percent_min is not measured"),
        ("site", {"health_score_min": 80, "latency_ms_max": 50}, "latency_ms_max is not measured"),
        ("organization", {"packet_loss_percent_max": 1}, "packet_loss_percent_max"),
        ("camera", {"health_score_min": 80}, "health_score_min is not measured"),
        ("site_group", {"health_score_min": 80}, "site_group policies are not measured yet"),
        ("device_group", {"health_score_min": 80}, "not measured yet"),
        ("ssid", {"uptime_percent_min": 99}, "not measured yet"),
        ("site", {}, "Set a threshold"),
        ("site", {"latency_ms_max": None}, "Set a threshold"),
    ],
)
def test_unmeasured_thresholds_say_why(scope, thresholds, says):
    assert says in (unmeasured_threshold_error(scope, thresholds) or "")


@pytest.fixture
async def lab(db_session, monkeypatch):
    monkeypatch.setattr(sla_api, "_emit_sla_policy_event", AsyncMock())
    org = Organization(name="sla scopes", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(organization_id=org.id, name="Main", slug=uuid4().hex)
    user = User(
        username=uuid4().hex,
        email=uuid4().hex + "@sla.example.test",
        hashed_password="synthetic",
        role="org_admin",
        organization_id=org.id,
        is_active=True,
    )
    db_session.add_all([site, user])
    await db_session.flush()
    return {"site": site, "user": CurrentUser(user, permissions=["config:write", "config:read"])}


async def test_create_refuses_an_unmeasured_threshold(db_session, lab):
    body = SLAPolicyCreate(
        name="Main uptime",
        scope="site",
        scope_id=lab["site"].id,
        thresholds={"uptime_percent_min": 99},
    )
    with pytest.raises(HTTPException) as exc:
        await sla_api.create_sla_policy(body=body, db=db_session, user=lab["user"])
    assert exc.value.status_code == 422
    assert "uptime_percent_min is not measured" in exc.value.detail


async def test_edit_checks_only_what_changes_what_is_measured(db_session, lab):
    body = SLAPolicyCreate(
        name="Main health",
        scope="site",
        scope_id=lab["site"].id,
        thresholds={"health_score_min": 80},
    )
    policy = await sla_api.create_sla_policy(body=body, db=db_session, user=lab["user"])

    renamed = await sla_api.update_sla_policy(
        policy_id=policy.id,
        body=SLAPolicyUpdate(description="renamed"),
        db=db_session,
        user=lab["user"],
    )
    assert renamed.description == "renamed"

    with pytest.raises(HTTPException) as exc:
        await sla_api.update_sla_policy(
            policy_id=policy.id,
            body=SLAPolicyUpdate(thresholds={"latency_ms_max": 20}),
            db=db_session,
            user=lab["user"],
        )
    assert exc.value.status_code == 422

    # A scope change is checked against the thresholds the policy already has.
    moved = await sla_api.update_sla_policy(
        policy_id=policy.id,
        body=SLAPolicyUpdate(scope="organization", scope_id=None),
        db=db_session,
        user=lab["user"],
    )
    assert moved.scope == "organization"
