# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What the alert and metric routes take is what they do (E1404 to E1406, E1409, E1411).

Real PostgreSQL.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import select

from app.api.v1.endpoints import analytics as routes
from app.core.dependencies import CurrentUser
from app.db.session import get_logdb_celery_factory
from app.models.alert_rules import Alert, AlertRule
from app.models.analytics import AnalyticsAlert, MetricDataPoint, MetricDefinitionRecord
from app.models.core import Organization, Site, User
from app.models.devices import Device
from app.schemas.analytics import (
    AlertUpdateRequest,
    MetricDefinitionCreate,
    MetricDefinitionUpdate,
    MetricRecordRequest,
)
from app.services.alert_rules import AlertRuleService
from app.services.analytics import PersistentAnalyticsService
from tests.tasks.test_metric_thresholds_per_series import _ensure_metric_table


@pytest_asyncio.fixture
async def estate(db_session: Any) -> SimpleNamespace:
    org = Organization(name="Metric routes", slug="mr-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="Metric routes", slug="mr-" + uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    user = User(
        email=f"{uuid4().hex}@example.com",
        username=uuid4().hex,
        full_name="Owner",
        hashed_password="x",
        organization_id=org.id,
        role="org_admin",
    )
    db_session.add(user)
    await db_session.flush()
    who = CurrentUser(user, permissions=["analytics:read", "analytics:write"])
    return SimpleNamespace(db=db_session, org=org, site=site, user=user, who=who)


async def test_the_open_alerts_of_a_deleted_rule_are_closed(estate) -> None:
    rules = [
        AlertRule(
            organization_id=estate.org.id,
            name=name,
            rule_type="device_offline",
            severity="warning",
            conditions={},
        )
        for name in ("noisy", "kept")
    ]
    estate.db.add_all(rules)
    await estate.db.flush()
    noisy, kept = rules
    before = datetime.now(UTC) - timedelta(days=1)

    def alert(rule: AlertRule, status: str, **more: Any) -> Alert:
        return Alert(
            organization_id=estate.org.id,
            rule_id=rule.id,
            severity="warning",
            title="offline",
            message="offline",
            details={},
            status=status,
            fingerprint=uuid4().hex,
            **more,
        )

    alerts = [
        alert(noisy, "firing", extra_metadata={"seen": 3}),
        alert(noisy, "acknowledged"),
        alert(noisy, "resolved", resolved_at=before),
        alert(kept, "firing"),
    ]
    estate.db.add_all(alerts)
    await estate.db.flush()

    assert await AlertRuleService(estate.db).delete_rule(noisy.id, estate.user.id)

    for row in alerts:
        await estate.db.refresh(row)
    firing, taken, old, other = alerts
    assert [a.status for a in alerts] == ["resolved", "resolved", "resolved", "firing"]
    assert firing.extra_metadata == {"seen": 3, "resolution_note": "The alert rule was deleted"}
    assert taken.resolved_by == estate.user.id and taken.resolved_at is not None
    assert old.resolved_at == before and "resolution_note" not in old.extra_metadata
    assert other.resolved_at is None


def _metric_alert(estate: SimpleNamespace, status: str) -> AnalyticsAlert:
    return AnalyticsAlert(
        organization_id=estate.org.id,
        severity="critical",
        status=status,
        alert_type="threshold",
        title="CPU above 90",
        metric_name="cpu",
        triggered_at=datetime.now(UTC),
    )


async def test_a_resolved_metric_alert_is_not_opened_again(estate) -> None:
    alert = _metric_alert(estate, "resolved")
    estate.db.add(alert)
    await estate.db.flush()
    for status in ("active", "acknowledged"):
        with pytest.raises(HTTPException) as refused:
            await routes.update_alert(
                alert.id, AlertUpdateRequest(status=status), estate.db, estate.who
            )
        assert refused.value.status_code == 409
    noted = await routes.update_alert(
        alert.id, AlertUpdateRequest(notes="was the fan"), estate.db, estate.who
    )
    assert (noted.status, noted.notes) == ("resolved", "was the fan")


def test_a_metric_alert_is_not_suppressed() -> None:
    with pytest.raises(ValidationError, match="not suppressed"):
        AlertUpdateRequest(status="suppressed")
    assert AlertUpdateRequest(status="acknowledged").status == "acknowledged"


@pytest.mark.parametrize(
    "threshold",
    [
        {"operator": "==", "value": 0},
        {"operator": ">"},
        {"value": "high"},
        {"value": True},
        {"value": float("nan")},
        {},
    ],
)
@pytest.mark.parametrize("which", ["warning_threshold", "critical_threshold"])
def test_a_threshold_that_is_never_checked_is_refused(threshold, which) -> None:
    with pytest.raises(ValidationError):
        MetricDefinitionCreate(name="m", display_name="M", **{which: threshold})
    with pytest.raises(ValidationError):
        MetricDefinitionUpdate(**{which: threshold})


@pytest.mark.parametrize("threshold", [{"value": 90}, {"operator": "<=", "value": "1.5"}])
def test_a_threshold_the_check_reads_is_taken(threshold) -> None:
    made = MetricDefinitionCreate(name="m", display_name="M", critical_threshold=threshold)
    assert made.critical_threshold == threshold


async def test_a_threshold_is_taken_back_with_null(estate) -> None:
    name = "test.null." + uuid4().hex
    estate.db.add(
        MetricDefinitionRecord(
            name=name,
            display_name="M",
            category="custom",
            metric_type="gauge",
            default_aggregation="avg",
            critical_threshold={"operator": ">", "value": 1},
        )
    )
    await estate.db.flush()
    changes = MetricDefinitionUpdate(critical_threshold=None, display_name=None, unit="%")
    await PersistentAnalyticsService.update_metric_definition(
        estate.db, name, changes.model_dump(exclude_unset=True)
    )
    # As the check asks for it: SQL's NULL, not the JSON word.
    row = await estate.db.execute(
        select(MetricDefinitionRecord.display_name, MetricDefinitionRecord.unit).where(
            MetricDefinitionRecord.name == name, MetricDefinitionRecord.critical_threshold.is_(None)
        )
    )
    assert row.one() == ("M", "%")


async def test_two_devices_with_one_metric_at_one_time_are_two_points(estate) -> None:
    await _ensure_metric_table()
    devices = [
        Device(site_id=estate.site.id, name=name, device_type="switch") for name in ("a", "b")
    ]
    estate.db.add_all(devices)
    await estate.db.flush()
    at, name = datetime.now(UTC) - timedelta(minutes=1), "test.rec." + uuid4().hex

    async with get_logdb_celery_factory()() as logdb:

        async def record(device: Device, when: datetime) -> Any:
            return await routes.record_metric(
                MetricRecordRequest(metric_name=name, value=1, timestamp=when, device_id=device.id),
                estate.db,
                logdb,
                estate.who,
            )

        for device in devices:
            await record(device, at)
        points = (
            await logdb.scalars(select(MetricDataPoint).where(MetricDataPoint.metric_name == name))
        ).all()
        assert {p.device_id for p in points} == {d.id for d in devices}
        assert all(p.labels == {"device_id": str(p.device_id)} for p in points)

        with pytest.raises(HTTPException) as ahead:
            await record(devices[0], datetime.now(UTC) + timedelta(days=365))
        assert ahead.value.status_code == 422
        with pytest.raises(HTTPException) as again:
            await record(devices[0], at)
        assert again.value.status_code == 409


@pytest.mark.parametrize(
    "wrong", [{"metric_name": ""}, {"metric_name": "m" * 256}, {"value": "inf"}]
)
def test_a_reading_that_cannot_be_kept_is_refused(wrong) -> None:
    with pytest.raises(ValidationError):
        MetricRecordRequest(**({"metric_name": "m", "value": 1} | wrong))
