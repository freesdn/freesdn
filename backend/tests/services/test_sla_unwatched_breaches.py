# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An SLA breach ends with what measured it, and a site shows its camera policies (E138).

Only an evaluation closes a breach, and only active policies are evaluated, on the
thresholds they have: disabling a policy, or taking a threshold off it, left its breach
open for ever. And with a site chosen, the policy list, the breach list and the summary
kept organization and site policies only: camera and recorder policies vanished.

Real PostgreSQL; the bus is a recorder.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio

from app.models.core import Organization, Site
from app.models.enterprise import DeviceGroup
from app.models.sla import SLABreach, SLAPolicy
from app.modules.cameras.models import NVR, Camera
from app.services.sla import SLAMonitoringService


@pytest.fixture
def published(monkeypatch) -> list[Any]:
    events: list[Any] = []

    async def _publish(event: Any) -> None:
        events.append(event)

    monkeypatch.setattr("app.services.sla.get_event_bus", lambda: SimpleNamespace(publish=_publish))
    return events


@pytest_asyncio.fixture
async def org(db_session):
    row = Organization(name="SLA scope", slug="sla-scope-" + uuid4().hex)
    db_session.add(row)
    await db_session.flush()
    return row


async def _policy(db, org, **values: Any) -> SLAPolicy:
    row = SLAPolicy(
        **{
            "organization_id": org.id,
            "name": "Health",
            "scope": "organization",
            "thresholds": {"health_score_min": 80},
            "breach_after_consecutive": 1,
            **values,
        }
    )
    db.add(row)
    await db.flush()
    return row


async def _breach(db, policy: SLAPolicy, **values: Any) -> SLABreach:
    row = SLABreach(
        **{
            "policy_id": policy.id,
            "organization_id": policy.organization_id,
            "status": "active",
            "severity": "critical",
            "violated_metric": "health_score_min",
            "threshold_value": 80,
            "actual_value": 20,
            "deviation_percent": 75,
            "started_at": datetime.now(UTC) - timedelta(minutes=4),
            **values,
        }
    )
    db.add(row)
    await db.flush()
    return row


@pytest.mark.parametrize("status", ["active", "acknowledged"])
@pytest.mark.parametrize(
    ("change", "why"),
    [
        ({"status": "disabled"}, "no longer active"),
        ({"thresholds": {"uptime_percent_min": 99}}, "no longer has this threshold"),
    ],
    ids=["disabled", "threshold-removed"],
)
async def test_a_breach_nothing_measures_any_more_is_closed(
    db_session, org, published, status, change, why
):
    policy = await _policy(db_session, org)
    breach = await _breach(db_session, policy, status=status, notes="on it")
    service = SLAMonitoringService(db_session)
    await service.update_policy(policy.id, dict(change))

    done = await service.evaluate_all_policies(org.id)

    assert done["breaches_resolved"] == 1
    await db_session.refresh(breach)
    assert breach.status == "resolved" and breach.duration_minutes == 4
    assert breach.notes.startswith("on it") and why in breach.notes
    assert (await service.get_compliance_summary(org.id))["active_breaches"] == 0
    assert [(e.event_type, e.organization_id) for e in published] == [
        ("sla.breach.resolved", str(org.id))
    ]
    assert (await service.evaluate_all_policies(org.id))["breaches_resolved"] == 0


async def test_a_breach_still_measured_stays_without_new_data(db_session, org, published):
    """No reading now is not a recovery."""
    policy = await _policy(db_session, org)
    breach = await _breach(db_session, policy)
    service = SLAMonitoringService(db_session)
    service._gather_health_data = AsyncMock(return_value={})  # type: ignore[method-assign]

    assert (await service.evaluate_all_policies(org.id))["breaches_resolved"] == 0
    await db_session.refresh(breach)
    assert breach.status == "active" and published == []


async def test_a_sites_camera_and_recorder_policies_are_listed_with_it(db_session, org):
    sites = [
        Site(id=uuid4(), name=name, slug=name + uuid4().hex, organization_id=org.id)
        for name in ("here", "elsewhere")
    ]
    db_session.add_all(sites)
    await db_session.flush()
    expected: dict[str, set[Any]] = {}
    org_wide = await _policy(db_session, org)
    for site in sites:
        camera = Camera(
            id=uuid4(),
            site_id=site.id,
            organization_id=org.id,
            name="Entrance",
            ip_address="192.0.2.20",
        )
        nvr = NVR(
            id=uuid4(),
            site_id=site.id,
            organization_id=org.id,
            name="Recorder",
            ip_address="192.0.2.21",
        )
        db_session.add_all([camera, nvr])
        await db_session.flush()
        uptime = {"thresholds": {"uptime_percent_min": 99}}
        policies = [
            await _policy(db_session, org, scope="site", scope_id=site.id),
            await _policy(db_session, org, scope="camera", scope_id=camera.id, **uptime),
            await _policy(db_session, org, scope="nvr", scope_id=nvr.id, **uptime),
        ]
        for policy in policies:
            await _breach(db_session, policy)
        expected[site.name] = {policy.id for policy in policies}
    here = sites[0].id
    service = SLAMonitoringService(db_session)

    listed, total = await service.list_policies(org.id, site_id=here)
    breaches, open_breaches = await service.list_breaches(org.id, site_id=here)
    summary = await service.get_compliance_summary(org.id, site_id=here)

    assert {p.id for p in listed} == expected["here"] | {org_wide.id} and total == 4
    assert {b.policy_id for b in breaches} == expected["here"] and open_breaches == 3
    assert (summary["total_policies"], summary["active_policies"]) == (4, 4)
    assert (summary["active_breaches"], summary["breaches_last_24h"]) == (3, 3)


@pytest.mark.parametrize("scope", ["site", "camera", "nvr", "device_group"])
async def test_a_breach_of_what_was_deleted_is_closed(db_session, org, published, scope):
    """E1403: a camera's breach stood as active for ever once the camera was deleted, and
    the last readings of it could still open one."""
    site = Site(name="s", slug="s-" + uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    where = {"site_id": site.id, "organization_id": org.id}
    subjects = {
        "site": [site],
        "camera": [Camera(name=n, ip_address="192.0.2.20", **where) for n in ("gone", "kept")],
        "nvr": [NVR(name=n, ip_address="192.0.2.21", **where) for n in ("gone", "kept")],
        "device_group": [DeviceGroup(name=n, **where) for n in ("gone", "kept")],
    }[scope]
    db_session.add_all(subjects)
    await db_session.flush()
    policies = [
        await _policy(
            db_session,
            org,
            scope=scope,
            scope_id=subject.id,
            thresholds={"uptime_percent_min": 99},
            current_compliance_percent=40.0,
        )
        for subject in subjects
    ]
    uptime = {"violated_metric": "uptime_percent_min"}
    breaches = [await _breach(db_session, policy, **uptime) for policy in policies]
    if scope == "device_group":
        await db_session.delete(subjects[0])
    else:
        subjects[0].deleted_at = datetime.now(UTC)
    await db_session.flush()
    service = SLAMonitoringService(db_session)
    # The readings of its last hour are still there, and bad.
    service._gather_health_data = AsyncMock(  # type: ignore[method-assign]
        return_value={"uptime_percent": 10.0}
    )

    done = await service.evaluate_all_policies(org.id)

    assert (done["breaches_resolved"], done["breaches_created"]) == (1, 0)
    for breach in breaches:
        await db_session.refresh(breach)
    assert [b.status for b in breaches] == ["resolved", "active"][: len(breaches)]
    assert "was deleted" in breaches[0].notes
    await db_session.refresh(policies[0])
    assert policies[0].current_compliance_percent is None
