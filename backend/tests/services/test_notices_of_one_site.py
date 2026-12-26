# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The bell of a notice about one site reaches only who may see that site.

A channel that names nobody tells the whole organization, and only alert rules and
cameras said which site they were about: the scans of a site, a plugin's alert for it, its
SLA breaches and the notices of Fabric reached users limited to another one, with the
site's names and numbers in the text. So did a channel that names people, and one of a
notice whose site nobody had said.

Real PostgreSQL and the real dispatch.
"""

from __future__ import annotations

import contextlib
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import select

from app.core.fabric.builtin_ops import _notify_handler
from app.core.fabric.execution import OperationContext
from app.models.alert_rules import FIRED_ANNOUNCE_KEY, AlertRule
from app.models.core import Organization, Site, User, UserSiteAccess
from app.models.correlation import Incident
from app.models.devices import Device, DeviceStatus
from app.models.notification import InAppNotification
from app.models.sla import BREACH_UNTOLD_KEY, SLABreach, SLAPolicy
from app.modules.cameras.models import NVR
from app.plugins.sdk import AlertSDK
from app.schemas.sla import SLABreachResponse
from app.services import notification_helpers
from app.services.alert_rules import AlertRuleService
from app.services.remote_agent import _maybe_notify_schedule_run
from app.services.sla import SLAMonitoringService

BELL = {"in_app": {"enabled": True}}


@pytest_asyncio.fixture
async def lab(db_session, monkeypatch):
    """An organization with two sites: an administrator, and a user limited to each.
    ``bus``: what the SLA evaluation publishes to."""
    bus = SimpleNamespace(publish=AsyncMock())
    monkeypatch.setattr("app.services.sla.get_event_bus", lambda: bus)
    org = Organization(name="Bells", slug="bells-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    sites = [
        Site(name=name, slug=f"{name}-{uuid4().hex}", organization_id=org.id)
        for name in ("here", "there")
    ]
    db_session.add_all(sites)
    await db_session.flush()
    people = {
        name: User(
            username=uuid4().hex,
            email=f"{uuid4().hex}@example.com",
            hashed_password="x",
            role="org_admin" if name == "admin" else "operator",
            organization_id=org.id,
            is_active=True,
        )
        for name in ("admin", "here", "there")
    }
    db_session.add_all(people.values())
    await db_session.flush()
    for site in sites:
        db_session.add(
            UserSiteAccess(user_id=people[site.name].id, site_id=site.id, access_level="read")
        )
    await db_session.flush()
    return SimpleNamespace(
        db=db_session,
        org=org.id,
        bus=bus,
        here=sites[0].id,
        there=sites[1].id,
        names={user.id: name for name, user in people.items()},
    )


async def _rang(lab: SimpleNamespace) -> set[str]:
    rows = await lab.db.scalars(
        select(InAppNotification.user_id).where(InAppNotification.organization_id == lab.org)
    )
    return {lab.names[user_id] for user_id in rows}


def _naming(lab: SimpleNamespace, *names: str) -> dict[str, Any]:
    """A bell channel that names these people."""
    return {"in_app": {"user_ids": [str(i) for i, name in lab.names.items() if name in names]}}


@pytest.mark.parametrize("named", [False, True], ids=["everybody", "people-named"])
async def test_a_scan_of_a_site(lab, named) -> None:
    schedule = SimpleNamespace(
        id=uuid4(),
        name="Nightly scan",
        cron="0 2 * * *",
        site_id=lab.here,
        organization_id=lab.org,
        notification_channels=_naming(lab, *lab.names.values()) if named else BELL,
        notify_on_failure=True,
        notify_on_new_devices=None,
    )

    await _maybe_notify_schedule_run(
        db=lab.db,
        schedule=schedule,
        run_status="failed",
        new_host_count=0,
        total_device_count=0,
        duration_seconds=1.0,
        error_message="timeout",
    )

    assert await _rang(lab) == {"admin", "here"}


@pytest.mark.parametrize(
    ("named", "rings"),
    [((), {"admin", "here"}), (("admin", "here", "there"), {"admin", "here"}), (("there",), set())],
    ids=["everybody", "people-named", "only-of-another-site"],
)
async def test_an_alert_of_a_rule(lab, monkeypatch, named, rings) -> None:
    """The people a rule names were told whatever site its alert was of. With none left to
    tell, the alert is announced, and not owed to anybody for a day."""
    monkeypatch.setattr(
        "app.services.alert_rules.get_event_bus", lambda: SimpleNamespace(publish=AsyncMock())
    )
    rule = AlertRule(
        organization_id=lab.org,
        name="disk full",
        cooldown_seconds=300,
        notification_channels=_naming(lab, *named) if named else BELL,
    )
    lab.db.add(rule)
    await lab.db.flush()
    service = AlertRuleService(lab.db)
    alert = await service._fire_alert(rule, {"metric": "disk", "site_id": lab.here})
    assert alert is not None
    alert_id = alert.id

    await service.deliver_fired()

    assert await _rang(lab) == rings
    stored = await service.get_alert(alert_id, fresh=True)
    assert FIRED_ANNOUNCE_KEY not in (stored.extra_metadata or {})


@pytest.mark.parametrize("named", [False, True], ids=["everybody", "people-named"])
async def test_an_alert_of_a_rule_about_no_site(lab, monkeypatch, named) -> None:
    """It rang for the whole organization, when it fired and when it was resolved, though
    the Alerts page shows it only to who sees every site."""
    monkeypatch.setattr(
        "app.services.alert_rules.get_event_bus", lambda: SimpleNamespace(publish=AsyncMock())
    )
    rule = AlertRule(
        organization_id=lab.org,
        name="disk full",
        cooldown_seconds=300,
        notify_on_resolve=True,
        notification_channels=_naming(lab, *lab.names.values()) if named else BELL,
    )
    lab.db.add(rule)
    await lab.db.flush()
    service = AlertRuleService(lab.db)
    alert = await service._fire_alert(rule, {"metric": "disk"})
    assert alert is not None and alert.site_id is None
    title = alert.title

    await service.deliver_fired()
    assert await service.resolve_alert(alert.id, None) is not None
    await service.deliver_resolutions()

    told = await lab.db.execute(
        select(InAppNotification.user_id, InAppNotification.title).where(
            InAppNotification.organization_id == lab.org
        )
    )
    assert sorted((lab.names[user_id], said) for user_id, said in told) == sorted(
        [("admin", title), ("admin", f"[RESOLVED] {title}")]
    )


@pytest.mark.parametrize("named", [False, True], ids=["everybody", "people-named"])
@pytest.mark.parametrize("sited", [True, False], ids=["site", "organization"])
async def test_an_alert_of_a_plugin(lab, sited, named) -> None:
    """One of no site is on the Alerts page of who sees every site, and of nobody else."""
    sdk = AlertSDK("lab-plugin", [], lab.org, lab.db)
    alert = SimpleNamespace(
        title="Tunnel down", message="b", severity="high", site_id=lab.here if sited else None
    )
    channels = _naming(lab, *lab.names.values()) if named else BELL

    await sdk._notify(alert, SimpleNamespace(notification_channels=channels))

    assert await _rang(lab) == ({"admin", "here"} if sited else {"admin"})


async def _notified(lab: SimpleNamespace, trigger: dict[str, Any]) -> bool:
    """Fabric tells the bell of an event with this payload."""
    params = {"channels": BELL, "title": "t", "body": "b"}
    done = await _notify_handler(OperationContext(lab.org, params, trigger=trigger, db=lab.db))
    return done.success


@pytest.mark.parametrize("sited", [True, False], ids=["site", "no-site"])
async def test_a_notice_of_fabric_about_an_event(lab, sited) -> None:
    assert await _notified(lab, {"site_id": str(lab.here) if sited else None})

    assert await _rang(lab) == ({"admin", "here"} if sited else {"admin"})


@pytest.mark.parametrize("whose", ["ours", "another-organization"])
async def test_a_notice_of_fabric_about_a_device(lab, whose) -> None:
    """``device.adopted`` names the device with its address, and no site."""
    site_id = lab.here
    if whose == "another-organization":
        other = Organization(name="Other", slug="oth-" + uuid4().hex)
        lab.db.add(other)
        await lab.db.flush()
        site = Site(name="far", slug=uuid4().hex, organization_id=other.id)
        lab.db.add(site)
        await lab.db.flush()
        site_id = site.id
    device = Device(site_id=site_id, name="core", device_type="switch", status=DeviceStatus.ONLINE)
    lab.db.add(device)
    await lab.db.flush()
    payload = {"device_id": str(device.id), "name": "core", "ip_address": "192.0.2.7"}

    assert await _notified(lab, payload)

    assert await _rang(lab) == ({"admin", "here"} if whose == "ours" else {"admin"})


async def _incident(lab: SimpleNamespace, site_id: Any, **sites: int) -> dict[str, Any]:
    """The payload of an incident's event, of one with so many events at each site."""
    ids = {"here": str(lab.here), "there": str(lab.there)}
    count = sum(sites.values())
    incident = Incident(
        organization_id=lab.org,
        site_id=site_id,
        title=f"[burst] {count} offline events",
        description="Correlation rule 'burst' fired.",
        severity="high",
        event_count=count,
        context={
            "rule_name": "burst",
            "scope_key": "x",
            "sites": {ids[name]: n for name, n in sites.items()},
        },
    )
    lab.db.add(incident)
    await lab.db.flush()
    return {
        "incident_id": str(incident.id),
        "title": incident.title,
        "site_id": str(site_id) if site_id else None,
    }


@pytest.mark.parametrize("opened_here", [False, True], ids=["organization", "spread"])
async def test_a_notice_of_fabric_about_an_incident_of_two_sites(lab, opened_here) -> None:
    """``incident.created`` names no site when it has several, and only the first when it
    spread. Who sees a part of it is told what the page shows them."""
    payload = await _incident(lab, lab.here if opened_here else None, here=2, there=3)

    assert await _notified(lab, payload)

    rows = await lab.db.scalars(
        select(InAppNotification).where(InAppNotification.organization_id == lab.org)
    )
    part = ("[burst] correlated events",) * 2
    assert {lab.names[row.user_id]: (row.title, row.body) for row in rows} == {
        "admin": ("t", "b"),
        "here": part,
        "there": part,
    }


async def test_a_notice_of_fabric_about_an_incident_of_one_site(lab) -> None:
    assert await _notified(lab, await _incident(lab, None, there=2))

    assert await _rang(lab) == {"admin", "there"}


@pytest.mark.parametrize(
    ("scope", "rings"), [("site", {"admin", "here"}), ("organization", {"admin"})]
)
async def test_a_notice_of_fabric_about_a_breach(lab, monkeypatch, scope, rings) -> None:
    """``sla.breach.created`` names the policy, and no site."""
    lab.db.add(
        SLAPolicy(
            organization_id=lab.org,
            name="Target",
            scope=scope,
            scope_id=lab.here if scope == "site" else None,
            thresholds={"health_score_min": 90},
            breach_after_consecutive=1,
        )
    )
    await lab.db.flush()
    monkeypatch.setattr(
        SLAMonitoringService,
        "_gather_health_data",
        AsyncMock(return_value={"avg_health_score": 10.0, "uptime_percent": 10.0}),
    )
    await SLAMonitoringService(lab.db).evaluate_all_policies(lab.org)
    (breach,) = [
        call.args[0]
        for call in lab.bus.publish.await_args_list
        if call.args[0].event_type == "sla.breach.created"
    ]

    assert await _notified(lab, breach.payload)

    assert await _rang(lab) == rings


@pytest.mark.parametrize(
    ("scope", "rings"),
    [
        ("organization", {"admin", "here", "there"}),
        ("site", {"admin", "here"}),
        ("nvr", {"admin", "here"}),
        ("site_group", {"admin"}),
    ],
)
async def test_a_breach_reaches_who_may_see_its_policy(lab, monkeypatch, scope, rings) -> None:
    """The policies page shows a site-limited user the same ones."""
    recorder = NVR(name="nvr-1", site_id=lab.here, organization_id=lab.org, ip_address="192.0.2.9")
    lab.db.add(recorder)
    await lab.db.flush()
    scope_id = {"site": lab.here, "nvr": recorder.id, "site_group": uuid4()}.get(scope)
    metric = "uptime_percent_min" if scope == "nvr" else "health_score_min"
    lab.db.add(
        SLAPolicy(
            organization_id=lab.org,
            name="Target",
            scope=scope,
            scope_id=scope_id,
            thresholds={metric: 90},
            breach_after_consecutive=1,
            notification_channels=BELL,
        )
    )
    await lab.db.flush()
    monkeypatch.setattr(
        SLAMonitoringService,
        "_gather_health_data",
        AsyncMock(return_value={"avg_health_score": 10.0, "uptime_percent": 10.0}),
    )

    done = await SLAMonitoringService(lab.db).evaluate_all_policies(lab.org)

    assert done["breaches_created"] == 1
    assert await _rang(lab) == rings


async def _a_breach_is_due(lab: SimpleNamespace, monkeypatch: Any) -> None:
    lab.db.add(
        SLAPolicy(
            organization_id=lab.org,
            name="Target",
            scope="organization",
            thresholds={"health_score_min": 90},
            breach_after_consecutive=1,
            notification_channels=BELL,
        )
    )
    await lab.db.commit()
    monkeypatch.setattr(
        SLAMonitoringService, "_gather_health_data", AsyncMock(return_value={"avg_health_score": 1})
    )


async def _told(lab: SimpleNamespace) -> tuple[int, int]:
    """How many events and how many notices in the administrator's bell."""
    rows = await lab.db.scalars(
        select(InAppNotification.user_id).where(InAppNotification.organization_id == lab.org)
    )
    return lab.bus.publish.await_count, [lab.names[user] for user in rows].count("admin")


async def test_a_breach_is_told_only_once_its_pass_is_saved(lab, monkeypatch) -> None:
    """The mail and the event went out during the pass: one that failed afterwards kept no
    breach, and the next pass told everybody again."""
    await _a_breach_is_due(lab, monkeypatch)
    evaluate = SLAMonitoringService._evaluate_policy

    async def _fails_after(self: Any, *args: Any) -> Any:
        await evaluate(self, *args)
        raise RuntimeError("the next policy cannot be read")

    with monkeypatch.context() as broken:
        broken.setattr(SLAMonitoringService, "_evaluate_policy", _fails_after)
        with pytest.raises(RuntimeError):
            await SLAMonitoringService(lab.db).evaluate_all_policies(lab.org)
    await lab.db.rollback()
    assert await _told(lab) == (0, 0)

    for _ in range(2):
        await SLAMonitoringService(lab.db).evaluate_all_policies(lab.org)
        assert await _told(lab) == (1, 1)


async def _later(lab: SimpleNamespace) -> None:
    """A quarter of an hour has gone by for every breach still to be told of."""
    lab.db.expire_all()
    for breach in await lab.db.scalars(select(SLABreach)):
        if (mark := breach.context.get(BREACH_UNTOLD_KEY)) is not None:
            breach.context = {
                **breach.context,
                BREACH_UNTOLD_KEY: {**mark, "since": mark["since"] - 1000},
            }
    await lab.db.commit()


async def test_a_breach_nobody_was_told_of_is_told_later(lab, monkeypatch) -> None:
    """The worker ended between saving a breach and telling of it."""
    await _a_breach_is_due(lab, monkeypatch)
    with monkeypatch.context() as ended:
        ended.setattr(SLAMonitoringService, "_tell", AsyncMock())
        await SLAMonitoringService(lab.db).evaluate_all_policies(lab.org)
    breach = (await lab.db.scalars(select(SLABreach))).one()
    assert BREACH_UNTOLD_KEY in breach.context
    assert set(SLABreachResponse.model_validate(breach).context) == {
        "scope",
        "scope_id",
        "all_metrics",
    }

    await SLAMonitoringService(lab.db).evaluate_all_policies(lab.org)
    assert await _told(lab) == (0, 0)  # the pass that found it may still be at it
    await _later(lab)
    for _ in range(2):
        await SLAMonitoringService(lab.db).evaluate_all_policies(lab.org)
        assert await _told(lab) == (1, 1)
    await lab.db.refresh(breach)
    assert BREACH_UNTOLD_KEY not in breach.context


async def test_a_message_that_uses_up_the_time_holds_up_no_other(lab, monkeypatch) -> None:
    """A mail server that does not answer cut the pass off at the same breach each time:
    whoever had been reached was told again, and the breaches after it never came."""
    for _ in range(2):
        await _a_breach_is_due(lab, monkeypatch)
    policies = list(await lab.db.scalars(select(SLAPolicy)))
    for number, policy in enumerate(policies):
        policy.name = f"Target {number}"
        policy.notification_channels = {**BELL, "email": {"to": ["ops@example.com"]}}
    await lab.db.commit()
    dispatch = notification_helpers.dispatch_notifications
    begun: list[str] = []

    async def _the_first_takes_too_long(**message: Any) -> Any:
        if "email" not in message["channels_config"]:
            return await dispatch(**message)
        begun.append(message["title"])
        if message["title"] == begun[0]:
            raise SoftTimeLimitExceeded
        return []

    monkeypatch.setattr(notification_helpers, "dispatch_notifications", _the_first_takes_too_long)
    for _ in range(5):
        with contextlib.suppress(SoftTimeLimitExceeded):
            await SLAMonitoringService(lab.db).evaluate_all_policies(lab.org)
        await lab.db.rollback()
        await _later(lab)

    slow, other = begun[0], begun[1]
    assert begun == [slow, other, slow, slow] and slow != other
    assert await _told(lab) == (2, 2)
    breaches = await lab.db.scalars(select(SLABreach))
    assert not any(BREACH_UNTOLD_KEY in breach.context for breach in breaches)
