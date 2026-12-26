# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""One outage, one alert, and an end to it.

An alert of a device that was deleted or moved never ended (E1432); an outage somebody had
acknowledged raised a new alert each hour, and as many messages when it was over (E1433);
an alert resolved by hand came back from the reading it was about (E1434); an anomaly
waited for what another device does every night (E1435); a group's devices at another site
were never read, and a rule about what is deleted looked active (E1436); a rule checked in
the minute of every resolver pass was never looked at (E1445).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import delete, select, update

import app.tasks.alert_rules as alert_tasks
from app.db.session import CelerySessionLocal, get_logdb_celery_factory
from app.models.alert_rules import CLEAR_SEEN_KEY, Alert, AlertStatus
from app.models.analytics import MetricDataPoint
from app.models.core import Site
from app.models.devices import Device
from app.models.enterprise import DeviceGroup, DeviceGroupMembership
from app.services.alert_rules import AlertRuleService
from tests.services import test_alert_auto_resolve as resolver
from tests.services.test_alert_auto_resolve import announced, org
from tests.services.test_alert_rule_author_paused import _paused
from tests.services.test_alert_rules_cadence_and_duration import (
    _alerts,
    _evaluate,
    _meta,
    _open_alert,
    _own_hash,
    _rule,
    _series,
    _set_alert,
)
from tests.services.test_anomaly_every_series import (
    _NIGHT,
    _after_a_flat_night,
    _anomaly,
    second_site,
)
from tests.services.test_threshold_rules_read_metrics import _points, fleet

__all__ = ["announced", "fleet", "org", "second_site"]


@pytest.fixture(autouse=True)
def _workers_sessions(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(alert_tasks, "AsyncSessionLocal", CelerySessionLocal)


async def _change(row: Any, row_id: Any, **values: Any) -> None:
    async with CelerySessionLocal() as db:
        await db.execute(update(row).where(row.id == row_id).values(**values))
        await db.commit()


# --- E1432: what is gone ---


@pytest.mark.parametrize("gone", ["device", "site", "moved"])
async def test_an_alert_ends_with_its_device(
    fleet: Any,  # noqa: F811
    second_site: Any,  # noqa: F811
    announced: Any,  # noqa: F811
    gone: str,
) -> None:
    await _points(fleet, ("hot", 97.0, 30), ("cool", 97.0, 30))
    await _rule(fleet, auto_resolve=False, cooldown_seconds=0, dedupe_window_seconds=60)
    assert (await _evaluate(fleet))["alerts_fired"] == 2
    announced.events.clear()

    now = datetime.now(UTC)
    if gone == "device":
        await _change(Device, fleet["hot"], deleted_at=now)
    elif gone == "site":
        await _change(Site, fleet["site"], deleted_at=now)
    else:
        await _change(Device, fleet["hot"], site_id=second_site)
    await alert_tasks._auto_resolve_for_org(str(fleet["org"]))

    ended = {a.device_id: a for a in await _alerts(fleet) if a.status == AlertStatus.RESOLVED}
    assert set(ended) == ({fleet["hot"], fleet["cool"]} if gone == "site" else {fleet["hot"]})
    note = (await _meta(ended[fleet["hot"]]))["resolution_note"]
    assert note == {
        "device": "The device was deleted",
        "site": "The site was deleted",
        "moved": "The device was moved to another site",
    }[gone]
    assert announced.events == []


async def test_what_an_event_told_of_a_device_that_moved_stays(
    fleet: Any,  # noqa: F811
    second_site: Any,  # noqa: F811
) -> None:
    rule = await _rule(fleet, auto_resolve=False)
    await _open_alert(
        fleet, rule, {"site_id": fleet["site"], "device_id": fleet["hot"]}, born="event"
    )
    await _change(Device, fleet["hot"], site_id=second_site)
    await alert_tasks._auto_resolve_for_org(str(fleet["org"]))
    assert [a.status for a in await _alerts(fleet)] == [AlertStatus.FIRING]


@pytest.mark.parametrize("gone", ["device", "moved"])
async def test_the_last_reading_of_a_device_that_is_gone_raises_nothing(
    fleet: Any,  # noqa: F811
    second_site: Any,  # noqa: F811
    gone: str,
) -> None:
    await _points(fleet, ("hot", 97.0, 30), ("cool", 97.0, 30))
    await _rule(fleet)
    if gone == "device":
        await _change(Device, fleet["hot"], deleted_at=datetime.now(UTC))
    else:
        await _change(Device, fleet["hot"], site_id=second_site)

    assert (await _evaluate(fleet))["alerts_fired"] == 1
    assert [a.device_id for a in await _alerts(fleet)] == [fleet["cool"]]


async def test_a_camera_or_anything_else_that_is_no_inventory_device_keeps_its_alert(
    fleet: Any,  # noqa: F811
) -> None:
    rule = await _rule(fleet, auto_resolve=False)
    alert = await _open_alert(fleet, rule, {"site_id": fleet["site"], "metric": "x"}, born="event")
    await _set_alert(alert.id, device_id=None, details={"camera_id": str(uuid4())})
    await alert_tasks._auto_resolve_for_org(str(fleet["org"]))
    assert [a.status for a in await _alerts(fleet)] == [AlertStatus.FIRING]


# --- E1433: a long outage ---


@pytest.mark.parametrize(
    ("status", "seen_ago", "alerts"),
    [
        (AlertStatus.ACKNOWLEDGED, 300, 1),
        # It ended, and the alert was left open (Auto-resolve is off): the next is news.
        (AlertStatus.ACKNOWLEDGED, 7200, 2),
        # Nobody has looked at it: it is told again each dedupe window, as before.
        (AlertStatus.FIRING, 300, 2),
    ],
    ids=["acknowledged", "acknowledged, a new outage", "nobody looked"],
)
async def test_an_outage_somebody_works_on_raises_no_new_alert(
    fleet: Any,  # noqa: F811
    status: str,
    seen_ago: int,
    alerts: int,
) -> None:
    await _points(fleet, ("hot", 97.0, 30))
    await _rule(fleet, cooldown_seconds=0, dedupe_window_seconds=3600, auto_resolve=False)
    assert (await _evaluate(fleet))["alerts_fired"] == 1
    (first,) = await _alerts(fleet)
    now = datetime.now(UTC)
    await _set_alert(
        first.id,
        status=status,
        fired_at=now - timedelta(hours=5),
        last_occurrence_at=now - timedelta(seconds=seen_ago),
    )
    await _points(fleet, ("hot", 98.0, 5))
    await _evaluate(fleet)

    rows = await _alerts(fleet)
    assert len(rows) == alerts
    (still,) = [row for row in rows if row.id == first.id]
    assert still.status == status
    assert still.occurrence_count == (2 if alerts == 1 else 1)


async def test_the_end_of_a_long_outage_is_told_once(
    org: Any,  # noqa: F811
    announced: Any,  # noqa: F811
) -> None:
    """Each alert's event goes out (a ticket for each is closed), one message is sent."""
    rule = await resolver._rule(org)
    old = await resolver._alert(org, rule, quiet_for=960, fired_ago=9000)
    middle = await resolver._alert(org, rule, quiet_for=960, fired_ago=5400)
    newest = await resolver._alert(org, rule, quiet_for=960, fired_ago=1800)
    await _set_alert(newest.id, title="[WARNING] the newest")

    assert await alert_tasks._auto_resolve_for_org(str(org)) == {"resolved": 3}
    assert {e["alert_id"] for e in announced.events} == {str(a.id) for a in (old, middle, newest)}
    assert announced.notified == ["[RESOLVED] [WARNING] the newest"]
    # Nothing is left for the sweep to send later.
    async with CelerySessionLocal() as db:
        await AlertRuleService(db).deliver_pending_announcements()
    assert len(announced.notified) == 1


async def test_a_suppressed_alert_does_not_keep_the_message_to_itself(
    org: Any,  # noqa: F811
    announced: Any,  # noqa: F811
) -> None:
    rule = await resolver._rule(org)
    heard = await resolver._alert(org, rule, quiet_for=960, fired_ago=9000)
    silent = await resolver._alert(org, rule, quiet_for=960, fired_ago=1800)
    later = datetime.now(UTC) + timedelta(hours=1)
    await _set_alert(silent.id, suppressed=True, suppressed_until=later, title="silent")
    await _set_alert(heard.id, title="heard")

    await alert_tasks._auto_resolve_for_org(str(org))
    assert announced.notified == ["[RESOLVED] heard"]


async def test_two_subjects_are_told_apart(org: Any, announced: Any) -> None:  # noqa: F811
    rule = await resolver._rule(org)
    first = await resolver._alert(org, rule, quiet_for=960)
    second = await resolver._alert(org, rule, quiet_for=960)
    await _set_alert(second.id, fingerprint="another-device")

    assert await alert_tasks._auto_resolve_for_org(str(org)) == {"resolved": 2}
    assert len(announced.notified) == 2
    assert first.id != second.id


# --- E1434: one reading ---


async def test_an_alert_resolved_by_hand_needs_a_new_reading(fleet: Any) -> None:  # noqa: F811
    await _points(fleet, ("hot", 97.0, 120))
    await _rule(fleet, cooldown_seconds=0, dedupe_window_seconds=60)
    assert (await _evaluate(fleet))["alerts_fired"] == 1
    (alert,) = await _alerts(fleet)
    resolved_at = datetime.now(UTC) - timedelta(seconds=60)
    await _set_alert(alert.id, status=AlertStatus.RESOLVED, resolved_at=resolved_at)

    assert (await _evaluate(fleet))["alerts_fired"] == 0
    assert len(await _alerts(fleet)) == 1

    await _points(fleet, ("hot", 98.0, 5))
    assert (await _evaluate(fleet))["alerts_fired"] == 1
    assert len(await _alerts(fleet)) == 2


# --- E1435: another device's usual load ---


@pytest.mark.parametrize("usual", [True, False])
async def test_an_anomaly_does_not_wait_for_what_another_device_does_every_night(
    fleet: Any,  # noqa: F811
    usual: bool,
) -> None:
    await _after_a_flat_night(fleet, (1, 2, 3) if usual else ())
    await _points(fleet, *[("cool", 0.0, 10 + i * 600) for i in range(48)])
    rule = await _anomaly(fleet, conditions=_NIGHT)
    cool = _series(fleet, "cool", _own_hash(fleet, "cool"))
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        born="anomaly",
        series=[cool],
    )
    await _evaluate(fleet)
    assert (CLEAR_SEEN_KEY in await _meta(alert)) is usual


# --- E1436: what a rule names ---


async def _group(fleet: Any, *devices: Any) -> Any:  # noqa: F811
    group = uuid4()
    async with CelerySessionLocal() as db:
        db.add(
            DeviceGroup(
                id=group, organization_id=fleet["org"], site_id=fleet["site"], name=group.hex
            )
        )
        await db.flush()
        db.add_all(DeviceGroupMembership(device_id=d, group_id=group) for d in devices)
        await db.commit()
    return group


async def test_a_groups_device_at_another_site_is_read(
    fleet: Any,  # noqa: F811
    second_site: Any,  # noqa: F811
) -> None:
    await _change(Device, fleet["hot"], site_id=second_site)
    await _points(fleet, ("hot", 97.0, 30), ("cool", 97.0, 30))
    async with get_logdb_celery_factory()() as logdb:
        await logdb.execute(
            update(MetricDataPoint)
            .where(MetricDataPoint.device_id == fleet["hot"])
            .values(site_id=second_site)
        )
        await logdb.commit()
    group = await _group(fleet, fleet["hot"])
    await _rule(fleet, scope="device_group", scope_ids=[str(group)])

    assert (await _evaluate(fleet))["alerts_fired"] == 1
    assert [a.device_id for a in await _alerts(fleet)] == [fleet["hot"]]
    await _change(Device, fleet["hot"], site_id=fleet["site"])


@pytest.mark.parametrize("scope", ["device", "site", "device_group"])
async def test_a_rule_about_what_is_deleted_says_so(fleet: Any, scope: str) -> None:  # noqa: F811
    group = await _group(fleet, fleet["hot"])
    named = {"device": fleet["hot"], "site": fleet["site"], "device_group": group}[scope]
    rule = await _rule(fleet, scope=scope, scope_ids=[str(named)])

    assert await _paused(rule) == (None, None, None)
    if scope == "device_group":
        async with CelerySessionLocal() as db:
            await db.execute(delete(DeviceGroup).where(DeviceGroup.id == group))
            await db.commit()
    else:
        await _change(Device if scope == "device" else Site, named, deleted_at=datetime.now(UTC))
    code, site, text = await _paused(rule)
    assert (code, site) == ("targets_gone", None)  # E1531
    assert "it names is deleted, so it raises no alert" in text


async def test_one_live_target_keeps_a_rule_going(fleet: Any) -> None:  # noqa: F811
    await _change(Device, fleet["hot"], deleted_at=datetime.now(UTC))
    await _points(fleet, ("cool", 97.0, 30))
    await _rule(fleet, scope="device", scope_ids=[str(fleet["hot"]), str(fleet["cool"])])
    assert (await _evaluate(fleet))["alerts_fired"] == 1


# --- E1445: a rule its check held ---


@pytest.mark.parametrize(("again", "held", "sent"), [(False, 1, 1), (True, 1, 0), (False, 0, 0)])
def test_a_rule_that_was_held_is_looked_at_again_once(
    monkeypatch: pytest.MonkeyPatch, again: bool, held: int, sent: int
) -> None:
    queued: list[dict[str, Any]] = []

    async def one_pass(_organization_id: str) -> dict[str, Any]:
        return {"resolved": 0, **({"passed_over": held} if held else {})}

    monkeypatch.setattr(alert_tasks, "_auto_resolve_for_org", one_pass)
    monkeypatch.setattr(
        alert_tasks.auto_resolve_alerts, "apply_async", lambda **kw: queued.append(kw)
    )
    alert_tasks.auto_resolve_alerts.run("an-organization", again)
    assert len(queued) == sent
    if sent:
        assert queued[0]["args"] == ["an-organization", True]
        assert queued[0]["queue"] == "default" and 5 <= queued[0]["countdown"] <= 120


async def test_a_pass_says_which_rules_it_left(org: Any, announced: Any) -> None:  # noqa: F811
    rule = await resolver._rule(org)
    await resolver._alert(org, rule, quiet_for=960)
    async with CelerySessionLocal() as check:
        assert await AlertRuleService(check)._try_rule_locks(rule.id)
        answer = await alert_tasks._auto_resolve_for_org(str(org))
    assert answer == {"resolved": 0, "passed_over": 1}
    assert await alert_tasks._auto_resolve_for_org(str(org)) == {"resolved": 1}
    async with CelerySessionLocal() as db:
        rows = (await db.scalars(select(Alert).where(Alert.rule_id == rule.id))).all()
    assert [row.status for row in rows] == [AlertStatus.RESOLVED]
