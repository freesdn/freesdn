# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
# ruff: noqa: F811 - the fixtures imported from the tests beside this one
"""An automation's "Create alert" raises an alert like any other (E126, E127).

It stored a new alert at every run, however many were open; nothing announced one, so no
webhook, automation or live page heard of it; and it named no device, although the event
that ran the rule did. The system rule these alerts hang off was looked up and made with
nothing in between: an organization's first two alerts at once made two, and every "Create
alert" after that failed on finding both.

Real PostgreSQL, each action in sessions of its own; the bus is a recorder.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import delete, select, update

from app.db.session import CelerySessionLocal
from app.models.alert_rules import Alert, AlertRule
from app.models.core import Organization, Site
from app.models.devices import Device, DeviceStatus
from app.services import automation
from app.services.automation import Action, ActionType, AutomationEngine
from tests.services.test_alert_fired_announcement import events  # noqa: F401
from tests.services.test_threshold_rules_read_metrics import fleet  # noqa: F401


@pytest.fixture(autouse=True)
def sessions(monkeypatch):
    # Sessions without a pool: the API's engine would outlive this test's event loop.
    monkeypatch.setattr("app.db.async_session_factory", CelerySessionLocal)


@pytest_asyncio.fixture
async def foreign_device():
    """A device of another organization."""
    org, site, device = uuid4(), uuid4(), uuid4()
    async with CelerySessionLocal() as db:
        db.add(Organization(id=org, name="Other", slug="oth-" + org.hex))
        await db.flush()
        db.add(Site(id=site, name="Other site", slug="oth-" + site.hex, organization_id=org))
        await db.flush()
        db.add(
            Device(
                id=device,
                site_id=site,
                name="theirs",
                device_type="switch",
                status=DeviceStatus.ONLINE,
            )
        )
        await db.commit()
    yield device, site
    async with CelerySessionLocal() as db:
        await db.execute(delete(Device).where(Device.id == device))
        await db.execute(delete(Site).where(Site.id == site))
        await db.execute(delete(Organization).where(Organization.id == org))
        await db.commit()


async def _create(
    fleet: Any,
    trigger: dict[str, Any] | None = None,
    *,
    rule_id: str = "rule-1",
    **params: Any,
) -> str:
    result = await AutomationEngine()._execute_action(
        Action(action_type=ActionType.ALERT_CREATE, params={"title": "Link down", **params}),
        {
            "organization_id": str(fleet["org"]),
            "rule_id": rule_id,
            "trigger_data": trigger or {},
        },
    )
    assert result.success, result.error
    await asyncio.gather(*automation._ANNOUNCEMENTS)
    await asyncio.gather(*automation._CLOSING)
    return result.output["alert_id"]


async def _alerts(fleet: Any) -> list[Alert]:
    async with CelerySessionLocal() as db:
        return list(await db.scalars(select(Alert).where(Alert.organization_id == fleet["org"])))


async def test_the_same_alert_again_is_counted_on_the_open_one(fleet, events):
    """E126."""
    trigger = {"device_id": str(fleet["hot"])}
    first = await _create(fleet, trigger)
    second = await _create(fleet, trigger)

    assert first == second
    (alert,) = await _alerts(fleet)
    assert alert.occurrence_count == 2
    assert [e.event_type for e in events] == ["alert.fired"]


async def test_a_resolved_alert_is_not_counted_on(fleet, events):
    first = await _create(fleet)
    async with CelerySessionLocal() as db:
        await db.execute(update(Alert).where(Alert.id == first).values(status="resolved"))
        await db.commit()

    assert await _create(fleet) != first
    assert len(await _alerts(fleet)) == 2


async def test_the_alert_names_the_events_device_and_is_announced(fleet, events):
    """E126."""
    alert_id = await _create(fleet, {"device_id": str(fleet["hot"])}, severity="critical")

    (alert,) = await _alerts(fleet)
    assert (alert.device_id, alert.site_id) == (fleet["hot"], fleet["site"])
    (event,) = events
    assert event.event_type == "alert.fired"
    assert event.organization_id == str(fleet["org"])
    assert event.payload["alert_id"] == alert_id


async def test_each_device_and_each_automation_has_its_own_alert(fleet, events):
    hot = await _create(fleet, {"device_id": str(fleet["hot"])})
    cool = await _create(fleet, {"device_id": str(fleet["cool"])})
    other_rule = await _create(fleet, {"device_id": str(fleet["hot"])}, rule_id="rule-2")

    assert len({hot, cool, other_rule}) == 3


_ONE, _TWO = str(uuid4()), str(uuid4())


@pytest.mark.parametrize(
    ("about_one", "again", "about_another"),
    [
        (  # camera.status.offline
            {"camera_id": _ONE, "new_status": "offline"},
            {"camera_id": _ONE, "new_status": "unreachable"},
            {"camera_id": _TWO, "new_status": "offline"},
        ),
        (  # camera.alert.*
            {"camera_id": _ONE, "event_type": "motion", "timestamp": "10:00"},
            {"camera_id": _ONE, "event_type": "motion", "timestamp": "10:05"},
            {"camera_id": _ONE, "event_type": "line_crossing", "timestamp": "10:05"},
        ),
        (  # vpn.connection.*
            {"connection_id": _ONE, "name": "branch"},
            {"connection_id": _ONE, "name": "branch", "error": "timeout"},
            {"connection_id": _TWO, "name": "home"},
        ),
        (  # sla.breach.created
            {"policy_id": _ONE, "violated_metric": "uptime", "actual_value": 98.0},
            {"policy_id": _ONE, "violated_metric": "uptime", "actual_value": 97.0},
            {"policy_id": _ONE, "violated_metric": "latency", "actual_value": 98.0},
        ),
        (  # firewall.event.gateway_down: two WANs of one firewall
            {"gateway_id": _ONE, "gateway": "WAN1", "status": "down"},
            {"gateway_id": _ONE, "gateway": "WAN1", "status": "loss"},
            {"gateway_id": _ONE, "gateway": "WAN2", "status": "down"},
        ),
        (  # omada.event.*: alert_id is one line of the controller's log
            {"controller_id": _ONE, "alert_id": "1", "device_mac": "AA-00"},
            {"controller_id": _ONE, "alert_id": "2", "device_mac": "AA-00"},
            {"controller_id": _ONE, "alert_id": "3", "device_mac": "AA-01"},
        ),
        (  # a payload that names nothing known (ingest.external, a plugin's event)
            {"name": "zabbix", "data": {"host": "db-1"}},
            {"name": "zabbix", "data": {"host": "db-1"}},
            {"name": "zabbix", "data": {"host": "db-2"}},
        ),
    ],
    ids=["camera", "camera-alert", "vpn", "sla", "gateway", "omada", "unknown"],
)
async def test_each_subject_an_event_names_has_its_own_alert(
    fleet, events, about_one, again, about_another
):
    """E126: only the device or the site told two alerts apart, and these events carry no
    device: the second camera of a site to go offline within the hour was counted on the
    first one's alert, and nobody was told."""
    site = {"site_id": str(fleet["site"])}
    first = await _create(fleet, {**about_one, **site})

    assert await _create(fleet, {**again, **site}) == first
    assert await _create(fleet, {**about_another, **site}) != first

    assert sorted(a.occurrence_count for a in await _alerts(fleet)) == [1, 2]
    assert [e.event_type for e in events] == ["alert.fired", "alert.fired"]


async def test_an_automation_does_not_raise_an_alert_about_its_own(fleet, events):
    """One that raises an alert when an alert fires hears of the alert it raised too."""
    of_a_rule = {"rule_id": str(uuid4()), "title": "[CRITICAL] CPU", "device_id": None}
    first = await _create(fleet, {"alert_id": str(uuid4()), **of_a_rule}, title="Escalated")
    (fired,) = events

    assert await _create(fleet, fired.payload, title="Escalated") == first

    (alert,) = await _alerts(fleet)
    assert alert.occurrence_count == 1
    assert len(events) == 1


async def test_a_new_alert_takes_over_the_suppression_of_the_last_one(fleet, events):
    """E128: the alert an operator had suppressed was resolved by an automation, and the
    next one was announced inside the time they had asked for."""
    trigger = {"device_id": str(fleet["hot"])}
    first = await _create(fleet, trigger)
    until = datetime.now(UTC) + timedelta(hours=1)
    async with CelerySessionLocal() as db:
        await db.execute(
            update(Alert)
            .where(Alert.id == first)
            .values(status="resolved", suppressed=True, suppressed_until=until)
        )
        await db.commit()

    second = await _create(fleet, trigger)

    assert second != first
    (new,) = [a for a in await _alerts(fleet) if str(a.id) == second]
    assert new.suppressed is True and new.suppressed_until == until
    assert len(events) == 1  # the first one's


async def test_a_device_of_another_organization_is_not_named(fleet, foreign_device, events):
    """An event's payload is no proof of whose device it is."""
    device, site = foreign_device
    await _create(fleet, {"device_id": str(device), "site_id": str(site)})

    (alert,) = await _alerts(fleet)
    assert alert.device_id is None and alert.site_id is None


async def test_a_payload_with_no_usable_device_still_raises_the_alert(fleet, events):
    await _create(fleet, {"device_id": "core-switch", "site_id": str(fleet["site"])})

    (alert,) = await _alerts(fleet)
    assert (alert.device_id, alert.site_id) == (None, fleet["site"])


async def test_the_first_alerts_at_once_share_one_system_rule(fleet, events):
    """E127."""
    raised = await asyncio.gather(*(_create(fleet, title=f"Finding {n}") for n in range(6)))

    assert len(set(raised)) == 6
    async with CelerySessionLocal() as db:
        of_org = AlertRule.organization_id == fleet["org"]
        assert len(list(await db.scalars(select(AlertRule.id).where(of_org)))) == 1


async def test_an_organization_that_has_two_system_rules_can_still_raise_alerts(fleet, events):
    """E127: the state the race left behind."""
    async with CelerySessionLocal() as db:
        for _ in range(2):
            db.add(
                AlertRule(
                    organization_id=fleet["org"],
                    name="__automation_alerts",
                    is_system=True,
                    rule_type="custom",
                    conditions={},
                )
            )
        await db.commit()

    assert await _create(fleet) == await _create(fleet)
