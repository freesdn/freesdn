# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The message of an alert names its device, or its site (E1754).

It goes out alone, by mail, chat or bell, under the title of the rule. A threshold rule
fires once for each device, so three devices offline were three equal messages.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import delete, select, text

from app.db.base import LogBase
from app.db.session import CelerySessionLocal, get_logdb_celery_factory
from app.models.alert_rules import Alert, AlertRule, AlertStatus
from app.models.analytics import MetricDataPoint
from app.models.core import Site
from app.models.devices import Device
from app.models.events import EventRecord
from app.services.alert_rules import FIRED, RESOLVED, AlertRuleService
from tests.services.test_threshold_rules_read_metrics import fleet  # noqa: F401


@pytest.fixture
async def world(fleet):  # noqa: F811
    async with get_logdb_celery_factory()() as logdb:
        await logdb.execute(text("CREATE SCHEMA IF NOT EXISTS events"))
        await logdb.commit()
        conn = await logdb.connection()
        await conn.run_sync(
            lambda sync: LogBase.metadata.create_all(sync, tables=[EventRecord.__table__])
        )
        await logdb.commit()
    try:
        yield fleet
    finally:
        async with get_logdb_celery_factory()() as logdb:
            await logdb.execute(
                delete(EventRecord).where(EventRecord.organization_id == fleet["org"])
            )
            await logdb.commit()


async def _reading(world, metric: str, value: float, device: Any = None, ago: float = 30) -> None:
    async with get_logdb_celery_factory()() as logdb:
        logdb.add(
            MetricDataPoint(
                time=datetime.now(UTC) - timedelta(seconds=ago),
                metric_name=metric,
                labels_hash=(str(device or world["site"])).replace("-", "")[:16],
                value=value,
                labels={},
                organization_id=world["org"],
                site_id=world["site"],
                device_id=device,
            )
        )
        await logdb.commit()


async def _event(world, event_type: str, payload: dict[str, Any]) -> None:
    async with get_logdb_celery_factory()() as logdb:
        logdb.add(
            EventRecord(
                id=uuid4(),
                event_type=event_type,
                category="device",
                priority="normal",
                source="test",
                timestamp=datetime.now(UTC) - timedelta(seconds=20),
                organization_id=world["org"],
                site_id=world["site"],
                payload=payload,
            )
        )
        await logdb.commit()


async def _fired(world, rule_type: str = "threshold", **conditions: Any) -> list[Alert]:
    async with CelerySessionLocal() as db:
        db.add(
            AlertRule(
                organization_id=world["org"],
                name="Device offline",
                rule_type=rule_type,
                severity="critical",
                conditions=conditions,
                check_interval_seconds=300,
                # A rule that counts events counts none from before it was made.
                created_at=datetime.now(UTC) - timedelta(days=1),
            )
        )
        await db.flush()
        await AlertRuleService(db).evaluate_all_rules(world["org"])
        await db.commit()
        stmt = select(Alert).where(Alert.organization_id == world["org"]).order_by(Alert.message)
        return list((await db.scalars(stmt)).all())


async def test_two_devices_offline_are_two_different_messages(world):
    for device in (world["hot"], world["cool"]):
        await _reading(world, "device.status", 0, device)

    alerts = await _fired(world, metric="device.status", operator="<", value=1)

    assert [(a.device_id, a.message, a.details["device"]) for a in alerts] == [
        (world["cool"], "cool: The device is offline", "cool"),
        (world["hot"], "hot: The device is offline", "hot"),
    ]
    assert not [a for a in alerts if "site" in a.details]


@pytest.mark.parametrize(
    ("metric", "value", "operator", "limit", "said"),
    [
        ("device.cpu_usage", 93.5, ">", 90, "CPU usage is 93.5% (threshold: > 90%)"),
        ("device.memory_usage", 97, ">=", 95.5, "Memory usage is 97% (threshold: >= 95.5%)"),
        ("device.temperature", 71, ">", 70, "Temperature is 71 °C (threshold: > 70 °C)"),
        ("device.clients", 120, ">", 100, "Number of clients is 120 (threshold: > 100)"),
        (
            "device.uptime",
            1_234_567,
            ">",
            1_000_000,
            "Uptime is 1234567 seconds (threshold: > 1000000 seconds)",
        ),
        ("device.status", 1, ">", 0, "The device is online"),
        ("rack.humidity", 0.25, "<", 0.3, "rack.humidity is 0.25 (threshold: < 0.3)"),
    ],
)
async def test_a_recorded_metric_is_named_in_words(world, metric, value, operator, limit, said):
    """A mail said "device.cpu_usage is 93.5 (threshold: > 90)" (E1796)."""
    await _reading(world, metric, value, world["hot"])

    (alert,) = await _fired(world, metric=metric, operator=operator, value=limit)

    assert alert.message == f"hot: {said}"
    assert alert.details["metric"] == metric  # what an integration reads stays


async def test_a_reading_of_the_site_itself_names_the_site(world):
    await _reading(world, "site.health_score", 40)

    (alert,) = await _fired(world, metric="site.health_score", operator="<", value=50)

    assert alert.message == "Threshold site: site.health_score is 40 (threshold: < 50)"
    assert alert.details["site"] == "Threshold site"
    assert "device" not in alert.details


async def test_a_device_of_another_organization_is_not_named(world):
    """Its reading would have to carry a wrong organization; its name stays its own."""
    org, site, device = uuid4(), uuid4(), uuid4()
    from app.models.core import Organization

    async with CelerySessionLocal() as db:
        db.add(Organization(id=org, name="Other", slug="oth-" + org.hex))
        await db.flush()
        db.add(Site(id=site, name="Other site", slug="oth-" + site.hex, organization_id=org))
        await db.flush()
        db.add(Device(id=device, site_id=site, name="secret-name", device_type="switch"))
        await db.commit()
        rule = AlertRule(organization_id=world["org"], name="r", rule_type="threshold")
        try:
            names = await AlertRuleService(db)._names_of(
                rule, {(device, world["site"]), (None, site), (None, world["site"])}
            )
        finally:
            await db.execute(delete(Device).where(Device.id == device))
            await db.execute(delete(Site).where(Site.id == site))
            await db.execute(delete(Organization).where(Organization.id == org))
            await db.commit()

    assert names == {
        (device, world["site"]): {},
        (None, site): {},
        (None, world["site"]): {"site": "Threshold site"},
    }


async def test_a_reading_from_an_event_names_its_device(world):
    await _event(
        world, "ups.battery", {"device_id": str(world["hot"]), "value": 5, "unit": "%"}
    )

    (alert,) = await _fired(world, metric="ups.battery", operator="<", value=20)

    assert alert.message == "hot: ups.battery is 5 (threshold: < 20)"
    assert (alert.device_id, alert.details["device"]) == (world["hot"], "hot")


async def test_an_alert_that_counts_events_names_its_site(world):
    for _ in range(2):
        await _event(world, "device.status.changed", {"device_id": str(world["hot"])})

    (alert,) = await _fired(
        world, "pattern", event_type="device.status.changed", min_count=2, time_window_seconds=300
    )

    assert alert.message == (
        "Threshold site: 2 events matching 'device.status.changed' (threshold: 2)"
    )
    assert alert.details["site"] == "Threshold site"


@pytest.mark.parametrize("unsettled", [False, True])
async def test_the_message_that_it_is_over_says_what_is_over(world, monkeypatch, unsettled):
    said: list[tuple[str, str]] = []

    async def _dispatch(**call: Any) -> list[Any]:
        said.append((call["title"], call["body"]))
        return []

    monkeypatch.setattr("app.services.notification_helpers.dispatch_notifications", _dispatch)
    monkeypatch.setattr(Alert, "still_to_settle", property(lambda _alert: unsettled))
    async with CelerySessionLocal() as db:
        rule = AlertRule(
            organization_id=world["org"],
            name="Device offline",
            rule_type="threshold",
            severity="critical",
            conditions={"metric": "device.status", "operator": "<", "value": 1},
            notification_channels={"in_app": {"enabled": True}},
            notify_on_resolve=True,
        )
        db.add(rule)
        await db.flush()
        alert = Alert(
            organization_id=world["org"],
            rule_id=rule.id,
            site_id=world["site"],
            device_id=world["hot"],
            severity="critical",
            title="[CRITICAL] Device offline",
            message="hot: The device is offline",
            fingerprint=uuid4().hex,
            status=AlertStatus.RESOLVED,
        )
        db.add(alert)
        await db.flush()
        service = AlertRuleService(db)
        await service._notify_announced(alert, alert.id, [], FIRED)
        await service._notify_announced(alert, alert.id, [], RESOLVED)
        await db.rollback()

    assert said[0] == ("[CRITICAL] Device offline", "hot: The device is offline")
    over = (
        "Alert has been resolved: [CRITICAL] Device offline. "
        "The alert was: hot: The device is offline"
    )
    if unsettled:
        assert said[1][0] == "[RESOLVED, NOT SETTLED] [CRITICAL] Device offline"
        assert said[1][1].startswith(over + ". ")
    else:
        assert said[1] == ("[RESOLVED] [CRITICAL] Device offline", over)
