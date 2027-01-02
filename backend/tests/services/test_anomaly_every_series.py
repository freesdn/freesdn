# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An anomaly rule judges every device on its own newest reading (E963), and a threshold
rule finds the breaching device among more than a thousand (E978).

The check took the newest sample of all as its only candidate. A collection writes one
sample of each device, so whichever device came last was judged and a spike on any other
raised nothing. Real PostgreSQL, main and LogDB.
"""

from __future__ import annotations

import inspect
import math
import random
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from celery.schedules import crontab
from sqlalchemy import delete, insert, update

from app.core.celery_app import celery_app
from app.core.config import settings
from app.db.session import CelerySessionLocal, get_logdb_celery_factory
from app.models.alert_rules import (
    BREACH_AT_KEY,
    BREACH_SERIES_KEY,
    CLEAR_SEEN_KEY,
    JUDGED_AT_KEY,
    Alert,
    AlertRule,
    AlertStatus,
)
from app.models.analytics import MetricDataPoint
from app.models.core import Controller, Site
from app.models.devices import Device
from app.services.alert_rules import AlertRuleService
from tests.services.test_alert_rules_cadence_and_duration import (
    _alerts,
    _evaluate,
    _meta,
    _open_alert,
    _own_hash,
    _rule,
    _series,
    _set_alert,
    _went_off,
)
from tests.services.test_threshold_rules_read_metrics import _points, fleet

__all__ = ["fleet"]

ANOMALY = {"metric": "device.cpu_usage", "std_dev_threshold": 3}


async def _anomaly(fleet: Any, **fields: Any) -> Any:  # noqa: F811
    return await _rule(
        fleet, rule_type="anomaly", conditions=fields.pop("conditions", ANOMALY), **fields
    )


async def _quiet(fleet: Any, key: str = "cool") -> None:  # noqa: F811
    """Thirty-two ordinary readings of ``key``, the newest 5 seconds old: the newest
    sample of all, and a baseline of its own."""
    await _points(fleet, *[(key, 12.0 + (i % 3), 5 + i * 20) for i in range(32)])


async def test_a_spike_raises_an_alert_whichever_device_was_written_last(fleet):  # noqa: F811
    """E963: the spike was one reading older than another device's, and never judged."""
    await _quiet(fleet)
    await _went_off(fleet, 500.0, 10)
    await _anomaly(fleet)

    assert (await _evaluate(fleet))["alerts_fired"] == 1
    (alert,) = await _alerts(fleet)
    assert (alert.site_id, alert.details["value"]) == (fleet["site"], 500.0)
    assert (await _meta(alert))[BREACH_SERIES_KEY] == [
        _series(fleet, "hot", _own_hash(fleet, "hot"))
    ]


async def test_a_sites_alert_is_about_its_most_deviating_series(fleet):  # noqa: F811
    """E963: one alert for the site, about the series furthest from its baseline, with
    every anomalous series of the site in what has to recover."""
    other = "b" * 16
    await _points(fleet, *[("cool", 12.0 + (i % 3), 900 - i * 10) for i in range(64)])
    await _went_off(fleet, 600.0, 90, other)
    await _went_off(fleet, 500.0, 60)  # the newest of all
    await _anomaly(fleet)

    assert (await _evaluate(fleet))["alerts_fired"] == 1
    (alert,) = await _alerts(fleet)
    assert alert.details["value"] == 600.0
    assert (await _meta(alert))[BREACH_SERIES_KEY] == sorted(
        [_series(fleet, "hot", _own_hash(fleet, "hot")), _series(fleet, "hot", other)]
    )


@pytest_asyncio.fixture
async def second_site(fleet):  # noqa: F811
    site = uuid4()
    async with CelerySessionLocal() as db:
        db.add(
            Site(
                id=site,
                name="Second site",
                slug="thr-" + site.hex,
                organization_id=fleet["org"],
            )
        )
        await db.commit()
    try:
        yield site
    finally:
        async with CelerySessionLocal() as db:
            await db.execute(delete(Alert).where(Alert.organization_id == fleet["org"]))
            await db.execute(delete(Site).where(Site.id == site))
            await db.commit()


async def test_each_site_with_an_anomaly_gets_an_alert(fleet, second_site):  # noqa: F811
    """E963: a spike at one site hid the one another site had at the same time."""
    await _quiet(fleet)
    await _went_off(fleet, 500.0, 10)
    another = uuid4()
    async with get_logdb_celery_factory()() as logdb:
        logdb.add_all(
            MetricDataPoint(
                time=datetime.now(UTC) - timedelta(seconds=ago),
                metric_name="device.cpu_usage",
                labels_hash="c" * 16,
                value=value,
                labels={},
                organization_id=fleet["org"],
                site_id=second_site,
                device_id=another,
            )
            for value, ago in ((12.0, 60), (510.0, 4), (510.0, 2))
        )
        await logdb.commit()
    await _anomaly(fleet)

    assert (await _evaluate(fleet))["alerts_fired"] == 2
    alerts = {alert.site_id: alert for alert in await _alerts(fleet)}
    assert {site: alert.details["value"] for site, alert in alerts.items()} == {
        fleet["site"]: 500.0,
        second_site: 510.0,
    }
    # Each holds what the check read of its own site only.
    assert len((await _meta(alerts[second_site]))[JUDGED_AT_KEY]) == 1
    assert len((await _meta(alerts[fleet["site"]]))[JUDGED_AT_KEY]) == 2


async def test_a_flat_series_does_not_hide_anothers_spike(fleet):  # noqa: F811
    """E963: a device that read the same value for thirty samples has no variance to
    judge by, and the check ended there for every other device too."""
    await _points(fleet, *[("cool", 12.0, 5 + i * 20) for i in range(1, 32)], ("cool", 13.0, 5))
    await _points(fleet, *[("hot", 40.0 + (i % 3), 10 + i * 20) for i in range(2, 33)])
    await _points(fleet, ("hot", 95.0, 30), ("hot", 95.0, 10))
    await _anomaly(fleet)

    assert (await _evaluate(fleet))["alerts_fired"] == 1
    (alert,) = await _alerts(fleet)
    assert alert.details["value"] == 95.0


async def test_one_reading_raises_one_alert(fleet):  # noqa: F811
    """E963: a device that sent nothing since its spike is judged again at every check.
    Resolved by hand, its alert came back from the same reading; a new one is news."""
    await _quiet(fleet)
    await _went_off(fleet, 500.0, 3)
    await _anomaly(fleet, cooldown_seconds=0, dedupe_window_seconds=60)
    assert (await _evaluate(fleet))["alerts_fired"] == 1
    (alert,) = await _alerts(fleet)
    await _set_alert(alert.id, status=AlertStatus.RESOLVED, resolved_at=datetime.now(UTC))

    assert (await _evaluate(fleet))["alerts_fired"] == 0
    assert len(await _alerts(fleet)) == 1

    await _points(fleet, ("hot", 505.0, 0))
    assert (await _evaluate(fleet))["alerts_fired"] == 1
    assert len(await _alerts(fleet)) == 2


async def test_an_alert_fired_before_its_readings_were_recorded_took_them_all(fleet):  # noqa: F811
    """E963: an upgrade raises nothing again for an alert an operator resolved before it
    and that does not say which readings it judged."""
    await _quiet(fleet)
    await _went_off(fleet, 500.0, 3)
    await _anomaly(fleet, cooldown_seconds=0, dedupe_window_seconds=60)
    assert (await _evaluate(fleet))["alerts_fired"] == 1
    (alert,) = await _alerts(fleet)
    kept = {k: v for k, v in (await _meta(alert)).items() if k != JUDGED_AT_KEY}
    await _set_alert(
        alert.id,
        status=AlertStatus.RESOLVED,
        resolved_at=datetime.now(UTC),
        extra_metadata=kept,
    )

    assert (await _evaluate(fleet))["alerts_fired"] == 0
    assert len(await _alerts(fleet)) == 1


async def test_a_suppressed_alert_takes_the_next_reading(fleet):  # noqa: F811
    """E963: the operator turned this alert off; another device's spike at the site, or
    its own next one, is counted on it and raises no other."""
    await _quiet(fleet)
    await _went_off(fleet, 500.0, 10)
    await _anomaly(fleet, cooldown_seconds=0, dedupe_window_seconds=60)
    assert (await _evaluate(fleet))["alerts_fired"] == 1
    (alert,) = await _alerts(fleet)
    await _set_alert(
        alert.id,
        suppressed=True,
        suppressed_until=datetime.now(UTC) + timedelta(hours=1),
        fired_at=datetime.now(UTC) - timedelta(hours=2),
    )

    await _points(fleet, ("hot", 505.0, 1))
    await _evaluate(fleet)

    (same,) = await _alerts(fleet)
    assert (same.id, same.occurrence_count) == (alert.id, alert.occurrence_count + 1)


async def test_a_device_that_stopped_reporting_raises_nothing(fleet):  # noqa: F811
    """E963: its last reading, hours old and still in a wide baseline window, is no news:
    judged on it, every rule would raise an old anomaly once after the upgrade."""
    await _quiet(fleet)
    await _went_off(fleet, 500.0, 1300)
    await _anomaly(fleet, conditions={**ANOMALY, "baseline_window_seconds": 86400})

    assert (await _evaluate(fleet))["alerts_fired"] == 0

    # Inside the check interval and the time a reading may take to be recorded: judged.
    await _points(fleet, ("hot", 505.0, 1100))
    assert (await _evaluate(fleet))["alerts_fired"] == 1


# ── the window of a rule that names none (E963) ─────────────────────────────

#: Seconds between two readings of a device's processor: the sync's floor, and a look of
#: the scheduler more when the sync takes over half a minute.
PACES = [
    settings.CONTROLLER_SYNC_MIN_INTERVAL_SECONDS,
    settings.CONTROLLER_SYNC_MIN_INTERVAL_SECONDS + 300,
]


async def _a_day_of_readings(
    fleet: Any,  # noqa: F811
    devices: int,
    every: int,
    last: dict[int, float] | None = None,
) -> None:
    """A day of processor readings, one each ``every`` seconds: device 0 steadily about
    80 %, the others about 10 %. ``last``: the two newest readings of the devices it names.
    Device 0 is written last of each round, so its newest is the newest of all."""
    now = datetime.now(UTC)
    async with get_logdb_celery_factory()() as logdb:
        await logdb.execute(
            insert(MetricDataPoint),
            [
                {
                    "time": now - timedelta(seconds=every * i + 10 + n / 100),
                    "metric_name": "device.cpu_usage",
                    "labels_hash": f"{n:016x}",
                    "value": (last or {}).get(n, 0.0)
                    if i < 2 and n in (last or {})
                    else (80.0 if n == 0 else 10.0) + (n * 7 + i * 5) % 3,
                    "labels": {},
                    "organization_id": fleet["org"],
                    "site_id": fleet["site"],
                    "device_id": UUID(int=n + 1),
                }
                for n in range(devices)
                for i in range(86_400 // every)
            ],
        )
        await logdb.commit()


@pytest.mark.parametrize("every", PACES)
@pytest.mark.parametrize("devices", [11, 50])
async def test_a_healthy_device_at_a_level_of_its_own_raises_nothing(
    fleet,  # noqa: F811
    devices,
    every,
):
    """E963: a rule as the page makes it names no window, and the one it got held too few
    readings for a baseline of the device's own (B13): one device steadily at 80 % among
    others at 10 % alerted for as long as it ran."""
    await _a_day_of_readings(fleet, devices, every)
    await _anomaly(fleet)

    assert (await _evaluate(fleet))["alerts_fired"] == 0


@pytest.mark.parametrize("every", PACES)
async def test_a_jump_of_one_device_among_fifty_alerts(fleet, every):  # noqa: F811
    """E963: over the same readings, a device that goes from 10 % to 35 %: less than the
    steady one reads all day, and far from its own."""
    await _a_day_of_readings(fleet, 50, every, last={7: 35.0})
    await _anomaly(fleet)

    assert (await _evaluate(fleet))["alerts_fired"] == 1
    (alert,) = await _alerts(fleet)
    assert alert.details["value"] == 35.0
    assert "device baseline" in alert.message
    assert (await _meta(alert))[BREACH_SERIES_KEY] == [f"{UUID(int=8)}|{fleet['site']}|{7:016x}"]


@pytest_asyncio.fixture
async def controller(fleet):  # noqa: F811
    """The controller of the fleet's first device; the test sets its sync interval."""
    controller_id = uuid4()
    async with CelerySessionLocal() as db:
        db.add(
            Controller(
                id=controller_id,
                name="slow",
                controller_type="omada",
                host="192.0.2.30",
                port=8043,
                site_id=fleet["site"],
                is_active=True,
                config={},
            )
        )
        await db.flush()
        device = await db.get(Device, fleet["hot"])
        device.controller_id = controller_id
        device.cpu_usage_percent = 12.0  # a sync measured it
        await db.commit()

    async def synced_every(seconds: int, **values: Any) -> None:
        async with CelerySessionLocal() as db:
            row = await db.get(Controller, controller_id)
            for key, value in {"sync_interval_seconds": seconds, **values}.items():
                setattr(row, key, value)
            await db.commit()

    try:
        yield synced_every
    finally:
        async with CelerySessionLocal() as db:
            await db.execute(delete(Controller).where(Controller.id == controller_id))
            await db.commit()


async def test_a_controller_synced_every_half_hour_has_a_window_to_match(
    fleet,  # noqa: F811
    controller,
):
    """E963: the window counted on the shortest interval there is. Of a controller synced
    every 1,800 seconds it held eighteen readings a device, no baseline of its own, and
    the healthy device at 80 % alerted again."""
    await controller(1800)
    await _a_day_of_readings(fleet, 50, 1800)
    await _anomaly(fleet)

    assert (await _evaluate(fleet))["alerts_fired"] == 0


@pytest.mark.parametrize(
    ("synced", "window"),
    [
        pytest.param({"seconds": 1800}, 75_600, id="its own interval"),
        pytest.param({"seconds": 86_400}, 604_800, id="no wider than readings are kept"),
        pytest.param({"seconds": 1800, "sync_enabled": False}, 32_400, id="by hand only"),
    ],
)
async def test_the_window_follows_the_slowest_controller(
    fleet,  # noqa: F811
    controller,
    synced,
    window,
):
    """E963: thirty-six readings of the slowest controller, up to the week a reading is
    kept. A device read less often than that allows is judged against all of them."""
    await controller(**synced)
    await _a_day_of_readings(fleet, 50, 600, last={7: 60.0})
    await _anomaly(fleet)

    assert (await _evaluate(fleet))["alerts_fired"] == 1
    (alert,) = await _alerts(fleet)
    assert alert.details["baseline_window_seconds"] == window


async def test_a_controller_without_the_metric_sets_no_pace(fleet, controller):  # noqa: F811
    """E963: a phone system or a recorder synced once a day has no processor reading. It
    was counted among the rule's controllers, and the switches got a window of a week."""
    await controller(86_400)
    async with CelerySessionLocal() as db:
        await db.execute(
            update(Device)
            .where(Device.id == fleet["hot"])
            .values(cpu_usage_percent=None, cpu_measured_at=None)
        )
        await db.commit()
    await _a_day_of_readings(fleet, 50, 600, last={7: 60.0})
    await _anomaly(fleet)

    assert (await _evaluate(fleet))["alerts_fired"] == 1
    (alert,) = await _alerts(fleet)
    assert alert.details["baseline_window_seconds"] == 32_400


def test_the_widest_window_is_the_time_readings_are_kept():
    """E963: a wider one would read what the nightly purge deleted."""
    from app.services.alert_rules import ANOMALY_DEFAULT_WINDOW_MAX_SECONDS
    from app.services.analytics import PersistentAnalyticsService

    purge = inspect.signature(PersistentAnalyticsService.purge_old_metrics)
    kept = purge.parameters["retention_hours"].default
    assert kept * 3600 == ANOMALY_DEFAULT_WINDOW_MAX_SECONDS


# ── healthy devices are no anomaly (E963) ───────────────────────────────────


async def test_a_reading_one_unit_up_after_flat_hours_raises_nothing(fleet):  # noqa: F811
    """E963: a memory reading in whole numbers, 40 for nine hours and then 41, was seven
    standard deviations off at the second 41, and an alert."""
    flat = [("hot", 40.0, 1200 + i * 600) for i in range(50)]
    await _points(fleet, *flat, ("hot", 41.0, 610), ("hot", 41.0, 10))
    await _anomaly(fleet)

    assert (await _evaluate(fleet))["alerts_fired"] == 0


async def test_a_clear_jump_after_flat_hours_alerts(fleet):  # noqa: F811
    """E963: the smallest spread hides one unit, not a device that went from 40 to 60."""
    flat = [("hot", 40.0, 1200 + i * 600) for i in range(50)]
    await _points(fleet, *flat, ("hot", 60.0, 610), ("hot", 60.0, 10))
    await _anomaly(fleet)

    assert (await _evaluate(fleet))["alerts_fired"] == 1


async def _jumped(fleet: Any, before: int, after: int, pace: int = 600) -> None:  # noqa: F811
    """``before`` readings of one device about 40, then ``after`` of 90."""
    readings = [90.0] * after + [40.0 + (i % 3) for i in range(before)]
    await _points(fleet, *[("hot", v, 10 + i * pace) for i, v in enumerate(readings)])


@pytest.mark.parametrize("after", [2, 3, 8])
async def test_a_lasting_jump_is_reported_whatever_the_threshold(fleet, after):  # noqa: F811
    """E963: each of the two newest readings had the other in its baseline, so over 36
    readings no jump, however far, was more than 5.75 deviations off. A rule set to 6
    never fired. Seen first at its third reading (a check was missed) or its eighth (an
    alert was resolved by hand, or held back), a jump that lasts still is one."""
    await _jumped(fleet, 36 - after, after)
    await _anomaly(fleet, conditions={**ANOMALY, "std_dev_threshold": 6})

    assert (await _evaluate(fleet))["alerts_fired"] == 1
    (alert,) = await _alerts(fleet)
    assert alert.details["baseline_samples"] == 36 - after
    assert 40 <= alert.details["baseline_mean"] <= 42


async def test_a_jump_over_few_readings_is_reported(fleet):  # noqa: F811
    """E963: with eight readings in the window (one the rule names, or its first hours)
    no jump was more than 2.3 deviations off, and the usual 3 never fired."""
    await _jumped(fleet, 6, 2, pace=900)
    await _anomaly(fleet, conditions={**ANOMALY, "baseline_window_seconds": 7200})

    assert (await _evaluate(fleet))["alerts_fired"] == 1


@pytest.mark.parametrize("readings", [3, 4, 5])
async def test_the_first_ordinary_readings_raise_nothing(fleet, readings):  # noqa: F811
    """Two readings taken out of three leave no baseline: that is no anomaly."""
    await _points(fleet, *[("hot", 40.0 + i % 2, 10 + i * 600) for i in range(readings)])
    rule = await _anomaly(fleet, conditions={**ANOMALY, "baseline_window_seconds": 7200})
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        born="anomaly",
        series=[_series(fleet, "hot", _own_hash(fleet, "hot"))],
    )

    assert (await _evaluate(fleet))["alerts_fired"] == 0
    assert CLEAR_SEEN_KEY in await _meta(alert)


@pytest.mark.parametrize(("after", "fired"), [(1, 0), (2, 1)])
async def test_a_constant_metric_that_changed_for_two_readings_alerts(
    fleet,  # noqa: F811
    after,
    fired,
):
    """E963: a baseline without the changed readings has no spread at all, and nothing to
    count deviations in. The alert says what the metric was."""
    await _points(fleet, *[("hot", 1.0, 10 + (after + i) * 600) for i in range(36)])
    await _points(fleet, *[("hot", 0.0, 10 + i * 600) for i in range(after)])
    async with get_logdb_celery_factory()() as logdb:
        await logdb.execute(
            update(MetricDataPoint)
            .where(MetricDataPoint.organization_id == fleet["org"])
            .values(metric_name="device.status")
        )
        await logdb.commit()
    await _anomaly(fleet, conditions={"metric": "device.status", "std_dev_threshold": 6})

    assert (await _evaluate(fleet))["alerts_fired"] == fired
    if fired:
        (alert,) = await _alerts(fleet)
        assert alert.message == (
            "hot: The device is offline, which is unusual (constant at 1 before, device baseline)"
        )
        assert "z_score" not in alert.details


ROUNDS = 72
JUMP_AT = ROUNDS - 6


async def _alerts_of_a_noisy_day(
    fleet: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    jump: float = 0.0,
    follows: float = 0.0,
) -> list[int]:
    """A hundred devices at levels of their own with ordinary noise, read every 600
    seconds and checked after each of twelve hours of readings (a baseline of nine hours
    before them). Device 0 reads ``jump`` more from round ``JUMP_AT`` on. The noise of a
    reading is by ``follows`` like that of the one before. The rounds in which an alert was
    raised."""
    rng = random.Random(963)
    start = datetime.now(UTC) - timedelta(seconds=600 * ROUNDS)
    rows = []
    for n in range(100):
        level, noise, off = rng.uniform(20, 60), rng.uniform(1, 6), 0.0
        for i in range(-54, ROUNDS):
            off = follows * off + math.sqrt(1 - follows**2) * rng.gauss(0, noise)
            more = jump if n == 0 and i >= JUMP_AT else 0.0
            rows.append(
                {
                    "time": start + timedelta(seconds=600 * i + n / 100),
                    "metric_name": "device.cpu_usage",
                    "labels_hash": f"{n:016x}",
                    "value": level + off + more,
                    "labels": {},
                    "organization_id": fleet["org"],
                    "site_id": fleet["site"],
                    "device_id": UUID(int=n + 1),
                }
            )
    async with get_logdb_celery_factory()() as logdb:
        await logdb.execute(insert(MetricDataPoint), rows)
        await logdb.commit()
    return await _raised(fleet, monkeypatch, await _anomaly(fleet), start, ROUNDS)


async def _raised(
    fleet: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    rule: Any,
    start: datetime,
    rounds: int,
) -> list[int]:
    """``rule`` checked just after each of ``rounds`` rounds of readings, 600 seconds
    apart from ``start`` on: the rounds in which an alert was raised."""
    import app.services.alert_rules as evaluator

    raised: list[int] = []
    for i in range(rounds):

        class _Clock(datetime):
            at = start + timedelta(seconds=600 * i + 5)

            @classmethod
            def now(cls, tz=None):
                return cls.at

        monkeypatch.setattr(evaluator, "datetime", _Clock)
        before = len(await _alerts(fleet))
        async with CelerySessionLocal() as db:
            await AlertRuleService(db).evaluate_anomaly_rule(await db.get(AlertRule, rule.id))
            await db.commit()
        raised += [i] * (len(await _alerts(fleet)) - before)
    return raised


async def test_a_hundred_healthy_devices_raise_no_alert_in_twelve_hours(
    fleet,  # noqa: F811
    monkeypatch,
):
    """E963: one of a hundred devices is three standard deviations off in every third
    round by chance alone, and the site had an alert nearly every hour."""
    assert await _alerts_of_a_noisy_day(fleet, monkeypatch) == []


async def test_healthy_devices_whose_readings_follow_each_other_raise_few_alerts(
    fleet,  # noqa: F811
    monkeypatch,
):
    """E1039: half of each reading is like the one before, as on a real server, so two in a
    row are often just past three deviations: an alert every other hour."""
    assert len(await _alerts_of_a_noisy_day(fleet, monkeypatch, follows=0.5)) <= 1


@pytest.mark.parametrize(
    ("newest", "fired"),
    [
        pytest.param((62, 62), 0, id="two-just-past-it"),
        pytest.param((62, 68), 0, id="one-of-two-just-past-it"),
        pytest.param((62, 62, 62), 1, id="three-just-past-it"),
        pytest.param((68, 68), 1, id="two-far-off"),
        pytest.param((26, 26), 1, id="two-far-below"),
    ],
)
async def test_two_readings_just_past_the_deviation_wait_for_a_third(
    fleet,  # noqa: F811
    newest,
    fired,
):
    """E1039: 40 readings of 40 and 50 deviate by 5 from 45, so 62 is 3.4 deviations off and
    68 is 4.5. A real change is an alert one reading later at most."""
    values = (*newest, *[40, 50] * 20)
    await _points(fleet, *[("hot", value, 10 + i * 600) for i, value in enumerate(values)])
    await _anomaly(fleet, conditions=_NIGHT)

    assert (await _evaluate(fleet))["alerts_fired"] == fired


async def test_a_jump_among_noisy_devices_alerts_at_its_second_reading(
    fleet,  # noqa: F811
    monkeypatch,
):
    """E963: two readings in a row, so ten minutes later than on one, and no later."""
    raised = await _alerts_of_a_noisy_day(fleet, monkeypatch, jump=40.0)

    assert raised == [JUMP_AT + 1]


# ── the first hours, on the baseline of all (E963) ──────────────────────────

FIRST_ROUNDS = 34  # past the thirtieth, each device has a baseline of its own


async def _alerts_of_the_first_hours(
    fleet: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    devices: int,
    metric: str,
    odd: Any,
) -> list[int]:
    """A site from its first reading on, checked after each round: device 0 reads
    ``odd(round, noise)``, the others about 12, 15 and 18 % or are online."""
    rng = random.Random(963)
    start = datetime.now(UTC) - timedelta(seconds=600 * FIRST_ROUNDS)
    online = metric == "device.status"
    rows = [
        {
            "time": start + timedelta(seconds=600 * i + n / 100),
            "metric_name": metric,
            "labels_hash": f"{n:016x}",
            "value": odd(i, rng.gauss(0, 2))
            if n == 0
            else (1.0 if online else (12, 15, 18)[n % 3] + rng.gauss(0, 2)),
            "labels": {},
            "organization_id": fleet["org"],
            "site_id": fleet["site"],
            "device_id": UUID(int=n + 1),
        }
        for i in range(FIRST_ROUNDS)
        for n in range(devices)
    ]
    async with get_logdb_celery_factory()() as logdb:
        await logdb.execute(insert(MetricDataPoint), rows)
        await logdb.commit()
    rule = await _anomaly(fleet, conditions={"metric": metric, "std_dev_threshold": 3})
    return await _raised(fleet, monkeypatch, rule, start, FIRST_ROUNDS)


@pytest.mark.parametrize("devices", [2, 4, 6, 8, 11, 20])
@pytest.mark.parametrize("level", ["steady", "noisy", "offline"])
async def test_a_level_of_its_own_raises_nothing_in_a_sites_first_hours(
    fleet,  # noqa: F811
    monkeypatch,
    devices,
    level,
):
    """E963: a device that has read 55 % since it was added, or was never online, alerted
    until it had a baseline of its own: its readings were taken out of the baseline of
    all, and nothing there said that they are ordinary."""

    metric = "device.status" if level == "offline" else "device.cpu_usage"

    def _always(_round: int, noise: float) -> float:
        return {"steady": 55.0 + noise, "noisy": 55.0 + 3 * noise, "offline": 0.0}[level]

    assert await _alerts_of_the_first_hours(fleet, monkeypatch, devices, metric, _always) == []


@pytest.mark.parametrize("devices", [2, 4, 8, 11])
async def test_a_jump_in_a_sites_first_hours_alerts_at_its_second_reading(
    fleet,  # noqa: F811
    monkeypatch,
    devices,
):
    """E963: a device that changed is told from one with a level of its own, and what the
    alert says it was measured by is what it was measured by."""

    def _jump(i: int, noise: float) -> float:
        return (55.0 if i >= 12 else 15.0) + noise

    raised = await _alerts_of_the_first_hours(
        fleet, monkeypatch, devices, "device.cpu_usage", _jump
    )

    assert raised == [13]
    (alert,) = await _alerts(fleet)
    assert "shared baseline" in alert.message
    assert alert.details["z_score"] > 3
    assert alert.details["baseline_samples"] >= 14 * devices - 1


@pytest.mark.parametrize(("others", "fired"), [(2, 0), (4, 0), (5, 1)])
async def test_an_anomaly_needs_five_other_readings(fleet, others, fired):  # noqa: F811
    """E963: two or three readings are close to each other by chance, and ordinary noise
    was an anomaly in up to one of ten checks. It is no recovery either: nothing is known
    of the device yet."""
    readings = [48.0, 48.0] + [40.0 + (i % 2) for i in range(others)]
    await _points(fleet, *[("hot", v, 10 + i * 600) for i, v in enumerate(readings)])
    rule = await _anomaly(fleet, conditions={**ANOMALY, "baseline_window_seconds": 7200})
    if not fired:
        alert = await _open_alert(
            fleet,
            rule,
            {"site_id": fleet["site"], "metric": "device.cpu_usage"},
            born="anomaly",
            series=[_series(fleet, "hot", _own_hash(fleet, "hot"))],
        )

    assert (await _evaluate(fleet))["alerts_fired"] == fired
    if not fired:
        assert CLEAR_SEEN_KEY not in await _meta(alert)


async def test_recovery_asks_what_firing_asks(fleet):  # noqa: F811
    """E963: one reading off by chance raises no alert, and holds none open either."""
    await _quiet(fleet, "hot")
    await _points(fleet, ("hot", 90.0, 1))
    rule = await _anomaly(fleet)
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        born="anomaly",
        series=[_series(fleet, "hot", _own_hash(fleet, "hot"))],
    )
    await _evaluate(fleet)

    assert CLEAR_SEEN_KEY in await _meta(alert)


@pytest.mark.parametrize(("hours", "clear"), [(20, False), (25, True)])
async def test_a_device_that_stopped_while_off_holds_its_alert_for_a_day(
    fleet,  # noqa: F811
    hours,
    clear,
):
    """E963: its last readings were off, and it held its alert open until they left the
    window: a week, for a wide one. After a day another device that reads normal counts."""
    gone = hours * 3600
    await _points(fleet, *[("hot", 12.0 + (i % 3), gone + 1200 + i * 600) for i in range(40)])
    await _points(fleet, ("hot", 90.0, gone + 600), ("hot", 90.0, gone))
    await _quiet(fleet)
    rule = await _anomaly(fleet, conditions={**ANOMALY, "baseline_window_seconds": 604_800})
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        quiet_for=gone,
        born="anomaly",
        series=[_series(fleet, "hot", _own_hash(fleet, "hot"))],
    )
    await _evaluate(fleet)

    assert (CLEAR_SEEN_KEY in await _meta(alert)) is clear


async def test_a_device_read_once_a_day_holds_its_alert_to_its_next_reading(
    fleet,  # noqa: F811
    controller,
):
    """E963: a day after its reading, minutes before the next, another device that read
    normal cleared its alert, and the next reading raised it again."""
    await controller(86_400)
    last = 86_400 + 200
    await _points(fleet, *[("hot", 12.0 + i % 3, last + (i + 2) * 86_400) for i in range(34)])
    await _points(fleet, ("hot", 90.0, last + 86_400), ("hot", 90.0, last))
    await _quiet(fleet)
    rule = await _anomaly(fleet, conditions={**ANOMALY, "baseline_window_seconds": 3_456_000})
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        quiet_for=last,
        born="anomaly",
        series=[_series(fleet, "hot", _own_hash(fleet, "hot"))],
    )
    await _evaluate(fleet)

    assert CLEAR_SEEN_KEY not in await _meta(alert)


@pytest.mark.parametrize(("newest", "clear"), [(3600, False), (49 * 3600, True)])
async def test_a_device_off_for_days_holds_its_alert_from_its_newest_reading(
    fleet,  # noqa: F811
    controller,
    newest,
    clear,
):
    """E1076: synced once a day and off for five, a device has too few ordinary readings
    left in the window to be judged. Counted from the last breach a check saw, two days
    later its alert was gone, an hour after it had read off once more. One that stopped
    holds it for a day and a sync, as before."""
    await controller(86_400)
    await _points(fleet, *[("cool", 12.0 + i % 3, 5 + i * 20) for i in range(96)])
    values = [90.0] * 5 + [12.0] * 2
    await _points(fleet, *[("hot", v, newest + i * 86_400) for i, v in enumerate(values)])
    rule = await _anomaly(fleet, conditions={**ANOMALY, "baseline_window_seconds": 864_000})
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        quiet_for=newest + 3 * 86_400,
        born="anomaly",
        series=[_series(fleet, "hot", _own_hash(fleet, "hot"))],
    )
    await _evaluate(fleet)

    assert (CLEAR_SEEN_KEY in await _meta(alert)) is clear


@pytest.mark.parametrize(
    ("off", "before", "newest", "breached", "clear"),
    [
        # Neither an anomaly nor normal, with a reading of the old level: it is off still.
        (6, 1, 3600, 3, False),
        # Without one it has a new level: a day and a sync after the last breach.
        (7, 0, 3600, 3, True),
        (7, 0, 60, 3, True),
        (7, 0, 3600, 1, False),
        # A wider window: its newest eight say it.
        (9, 3, 3600, 5, True),
    ],
)
async def test_a_device_with_a_lasting_new_level_closes_its_alert(
    fleet,  # noqa: F811
    controller,
    off,
    before,
    newest,
    breached,
    clear,
):
    """E1076: memory at 85 % instead of 40 since an update. Each day's reading held the
    alert for another two, and it never closed."""
    await controller(86_400)
    await _points(fleet, *[("cool", 38.0 + i % 3, 5 + i * 20) for i in range(96)])
    values = [85.0] * off + [40.0] * before
    await _points(fleet, *[("hot", v, newest + i * 86_400) for i, v in enumerate(values)])
    rule = await _anomaly(fleet, conditions={**ANOMALY, "baseline_window_seconds": 1_209_600})
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        quiet_for=newest + breached * 86_400,
        born="anomaly",
        series=[_series(fleet, "hot", _own_hash(fleet, "hot"))],
    )
    await _evaluate(fleet)

    assert (CLEAR_SEEN_KEY in await _meta(alert)) is clear


async def _an_ordinary_site(fleet: Any, site: UUID, devices: int = 20) -> None:  # noqa: F811
    """``devices`` at ``site`` near 40, read once a day for seven days."""
    async with get_logdb_celery_factory()() as logdb:
        logdb.add_all(
            MetricDataPoint(
                time=datetime.now(UTC) - timedelta(seconds=600 + day * 86_400),
                metric_name="device.cpu_usage",
                labels_hash="c" * 16,
                value=38.0 + (number + day) % 5,
                labels={},
                organization_id=fleet["org"],
                site_id=site,
                device_id=device,
            )
            for number, device in enumerate(uuid4() for _ in range(devices))
            for day in range(7)
        )
        await logdb.commit()


@pytest.mark.parametrize(
    ("off", "before", "newest", "quiet_for", "clear"),
    [
        (7, 0, 3600, 3 * 86_400, True),
        # A reading of its old level among them: it is off still.
        (6, 1, 3600, 3 * 86_400, False),
        # Its day and a sync are not over.
        (7, 0, 3600, 86_400, False),
        # It sent nothing since the breach: no evidence.
        (5, 0, 2 * 86_400 + 7200, 2 * 86_400 + 3600, False),
        # Two readings show no level.
        (2, 0, 3600, 3 * 86_400, False),
    ],
)
async def test_a_device_alone_at_its_site_closes_its_alert_at_its_new_level(
    fleet,  # noqa: F811
    second_site,
    controller,
    off,
    before,
    newest,
    quiet_for,
    clear,
):
    """E1076: a switch at each site, read once a day, so none has a baseline of its own in
    seven days. No other device of the site could read normal, and the alert of the one
    with a new level stayed open for good."""
    await controller(86_400)
    await _an_ordinary_site(fleet, second_site)
    values = [85.0] * off + [40.0] * before
    await _points(fleet, *[("hot", v, newest + i * 86_400) for i, v in enumerate(values)])
    rule = await _anomaly(fleet, conditions={**ANOMALY, "baseline_window_seconds": 604_800})
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        quiet_for=quiet_for,
        born="anomaly",
        series=[_series(fleet, "hot", _own_hash(fleet, "hot"))],
    )
    await _evaluate(fleet)

    assert (CLEAR_SEEN_KEY in await _meta(alert)) is clear


@pytest.mark.parametrize(
    ("silent", "days", "clear"),
    [
        # Off at its last reading, and its day and a sync are not over: it holds the alert.
        ([90.0, 90.0, 40.0, 40.0], 1, False),
        ([90.0, 90.0, 40.0, 40.0], 3, True),
        # At a new level of its own when it stopped.
        ([85.0] * 4, 3, True),
        # Removed: no reading of it is left in the window.
        ([], 1, False),
        ([], 3, True),
    ],
)
async def test_a_silent_device_holds_an_alert_it_shares_for_its_day_only(
    fleet,  # noqa: F811
    second_site,
    controller,
    silent,
    days,
    clear,
):
    """E1076: an alert of two devices of a site. One goes on at a new level, the other sent
    nothing since its breach ``days`` ago. The first one's readings close the alert once
    the silent one's day is over, not before, as they do when the first reads normal."""
    await controller(86_400)
    await _an_ordinary_site(fleet, second_site)
    ago = days * 86_400
    await _points(fleet, *[("hot", 85.0, 3600 + i * 86_400) for i in range(7)])
    await _points(fleet, *[("cool", v, ago + i * 86_400) for i, v in enumerate(silent)])
    rule = await _anomaly(fleet, conditions={**ANOMALY, "baseline_window_seconds": 604_800})
    hot, cool = (_series(fleet, key, _own_hash(fleet, key)) for key in ("hot", "cool"))
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        quiet_for=ago,
        born="anomaly",
        series=[hot, cool],
    )
    breached = {hot: 4 * 86_400, cool: ago}
    now = datetime.now(UTC).timestamp()
    await _set_alert(
        alert.id,
        extra_metadata={
            BREACH_SERIES_KEY: sorted(breached),
            BREACH_AT_KEY: {series: now - seconds for series, seconds in breached.items()},
        },
    )
    await _evaluate(fleet)

    assert (CLEAR_SEEN_KEY in await _meta(alert)) is clear


async def test_a_slow_device_holds_its_own_alert_and_no_other_devices(
    fleet,  # noqa: F811
    controller,
):
    """E1076: two alerts of one site and metric are open, one of a device synced once a day.
    The other's breach wrote the slow device to its own alert too, which stayed open after
    its device had recovered."""
    await controller(86_400)
    last = 86_400 + 200
    await _points(fleet, *[("hot", 12.0 + i % 3, last + (i + 2) * 86_400) for i in range(34)])
    await _points(fleet, ("hot", 90.0, last + 86_400), ("hot", 90.0, last))
    await _quiet(fleet)
    await _points(fleet, ("cool", 400.0, 3), ("cool", 400.0, 2))
    rule = await _anomaly(fleet, conditions={**ANOMALY, "baseline_window_seconds": 3_456_000})
    hot, cool = (_series(fleet, key, _own_hash(fleet, key)) for key in ("hot", "cool"))
    context = {"site_id": fleet["site"], "metric": "device.cpu_usage"}
    of_hot, of_cool = [
        await _open_alert(fleet, rule, context, quiet_for=ago, born="anomaly", series=[series])
        for series, ago in ((hot, last), (cool, 600))
    ]
    await _evaluate(fleet)
    assert (await _meta(of_hot))[BREACH_SERIES_KEY] == sorted([hot, cool])
    assert (await _meta(of_cool))[BREACH_SERIES_KEY] == [cool]

    await _points(fleet, ("cool", 13.0, 0.2), ("cool", 12.0, 0.1))
    await _evaluate(fleet)
    assert CLEAR_SEEN_KEY in await _meta(of_cool)
    assert CLEAR_SEEN_KEY not in await _meta(of_hot)


async def test_another_devices_breach_drops_no_device_read_once_a_day(
    fleet,  # noqa: F811
    controller,
):
    """E1076: minutes before its next reading the device left what the alert records, and
    the alert resolved once the other one read normal."""
    await controller(86_400)
    last = 86_400 + 200
    await _points(fleet, *[("hot", 12.0 + i % 3, last + (i + 2) * 86_400) for i in range(34)])
    await _points(fleet, ("hot", 90.0, last + 86_400), ("hot", 90.0, last))
    await _quiet(fleet)
    await _points(fleet, ("cool", 400.0, 3), ("cool", 400.0, 2))
    rule = await _anomaly(fleet, conditions={**ANOMALY, "baseline_window_seconds": 3_456_000})
    hot, cool = (_series(fleet, key, _own_hash(fleet, key)) for key in ("hot", "cool"))
    alert = await _open_alert(
        fleet,
        rule,
        {"site_id": fleet["site"], "metric": "device.cpu_usage"},
        quiet_for=last,
        born="anomaly",
        series=[hot],
    )
    at = {hot: (datetime.now(UTC) - timedelta(seconds=last)).timestamp()}
    recorded = {BREACH_SERIES_KEY: [hot], BREACH_AT_KEY: at, JUDGED_AT_KEY: at}
    await _set_alert(alert.id, extra_metadata=recorded)
    await _evaluate(fleet)

    assert (await _meta(alert))[BREACH_SERIES_KEY] == sorted([hot, cool])


# ── which device it is (E963) ───────────────────────────────────────────────


async def test_an_alert_names_its_devices(fleet):  # noqa: F811
    """E963: the alert of a site named no device, and one that went off after the first
    only raised its count."""
    await _quiet(fleet)
    await _went_off(fleet, 500.0, 10)
    await _anomaly(fleet)
    assert (await _evaluate(fleet))["alerts_fired"] == 1
    (alert,) = await _alerts(fleet)
    assert alert.message.startswith("hot: CPU usage is 500%, which is unusual")
    assert (alert.details["device"], alert.details["devices"]) == ("hot", ["hot"])

    await _points(fleet, ("cool", 400.0, 2), ("cool", 400.0, 1))
    await _evaluate(fleet)

    (same,) = await _alerts(fleet)
    assert same.occurrence_count == 2
    assert (same.details["device"], same.details["devices"]) == ("hot", ["hot", "cool"])


async def test_a_device_that_joins_an_open_alert_is_told_once(fleet, monkeypatch):  # noqa: F811
    """E1028: only the count and the names of the open alert changed, so nobody heard of the
    second device (project decision 2026-12-25: notify, bundled)."""
    told: list[str] = []

    async def _dispatch(*, body: str, **_kw: Any) -> list[Any]:
        told.append(body)
        return []

    monkeypatch.setattr("app.services.notification_helpers.dispatch_notifications", _dispatch)
    await _quiet(fleet)
    await _went_off(fleet, 500.0, 10)
    await _anomaly(fleet, notification_channels={"webhook": {"enabled": True}})
    await _evaluate(fleet)
    assert len(told) == 1 and told[0].startswith("hot: CPU usage is 500%, which is unusual")

    await _points(fleet, ("cool", 400.0, 2), ("cool", 400.0, 1))
    await _evaluate(fleet)
    assert len(told) == 2, told
    assert told[1].startswith("Now also: cool. The alert was: hot: CPU usage is 500%")

    await _evaluate(fleet)
    assert len(told) == 2, "seen again, and told already"
    (alert,) = await _alerts(fleet)
    assert not [key for key in alert.extra_metadata or {} if key.startswith("_joined")]


async def test_a_deleted_device_is_not_named(fleet):  # noqa: F811
    """Its readings outlive it; its name is no longer the operator's to see."""
    await _quiet(fleet)
    await _went_off(fleet, 500.0, 10)
    async with CelerySessionLocal() as db:
        (await db.get(Device, fleet["hot"])).deleted_at = datetime.now(UTC)
        await db.commit()
    await _anomaly(fleet)
    await _evaluate(fleet)

    (alert,) = await _alerts(fleet)
    assert alert.message.startswith("CPU usage is 500%, which is unusual")
    assert alert.details["devices"] == []


async def test_a_device_that_stopped_holds_no_other_devices_alert(fleet):  # noqa: F811
    """E963: a device switched off while its readings were off was added to every alert
    of its site, and none of them could resolve until its readings left the window."""
    window = {**ANOMALY, "baseline_window_seconds": 86_400}
    await _quiet(fleet)
    await _went_off(fleet, 500.0, 40_000)  # stopped reporting eleven hours ago
    await _points(fleet, ("cool", 400.0, 3), ("cool", 400.0, 2))
    await _anomaly(fleet, conditions=window)
    assert (await _evaluate(fleet))["alerts_fired"] == 1

    (alert,) = await _alerts(fleet)
    assert (await _meta(alert))[BREACH_SERIES_KEY] == [
        _series(fleet, "cool", _own_hash(fleet, "cool"))
    ]


async def test_a_window_the_rule_names_is_kept(fleet):  # noqa: F811
    """E963: only a rule without a window of its own gets the wide one. A device that
    changed is judged against all of them under a rule that asks for 6,000 seconds."""
    await _a_day_of_readings(fleet, 50, PACES[0], last={1: 60.0})
    await _anomaly(fleet, conditions={**ANOMALY, "baseline_window_seconds": 6000})

    assert (await _evaluate(fleet))["alerts_fired"] == 1
    (alert,) = await _alerts(fleet)
    assert alert.details["baseline_window_seconds"] == 6000
    assert "shared baseline" in alert.message


@pytest.mark.parametrize("entry", ["discover-all-devices", "analytics-collect-device-metrics"])
def test_the_window_counts_on_the_schedule_there_is(entry):
    """E963: the default window is derived from how often the scheduler looks for a due
    sync and records the readings; a slower schedule has to widen it."""
    from app.services.alert_rules import SYNC_LOOK_SECONDS

    schedule = celery_app.conf.beat_schedule[entry]["schedule"]
    assert schedule == crontab(minute=f"*/{SYNC_LOOK_SECONDS // 60}")


# ── threshold (E978) ────────────────────────────────────────────────────────


DAY = 86_400


async def _after_a_flat_night(
    fleet: Any,  # noqa: F811
    days: tuple[int, ...],
    *,
    was: float = 6.0,
    beside: int = 0,
    key: str = "hot",
    now: tuple[float, float] = (6.0, 4.0),
) -> None:
    """``hot`` read 0 for eight hours and ``now`` in its newest two readings, and ``key``
    read ``was`` on each of the ``days`` before, ``beside`` seconds from this time of day."""
    await _points(
        fleet,
        *[("hot", value, 10 + i * 600) for i, value in enumerate((*now, *[0.0] * 46))],
        *[(key, was, day * DAY + beside) for day in days],
    )


_NIGHT = {**ANOMALY, "baseline_window_seconds": 8 * 3600}


@pytest.mark.parametrize("beside", [-3000, 0, 3000])
@pytest.mark.parametrize("days", [(1, 2, 3), (3, 4, 7)])
async def test_what_a_device_does_every_morning_is_no_anomaly(fleet, days, beside):  # noqa: F811
    """E1027: after a flat night an access point's first clients of the morning were more
    than three deviations off, so it raised an alert every day."""
    await _after_a_flat_night(fleet, days, beside=beside)
    await _anomaly(fleet, conditions=_NIGHT)

    assert (await _evaluate(fleet))["alerts_fired"] == 0
    assert await _alerts(fleet) == []


@pytest.mark.parametrize(
    "other",
    [
        pytest.param({"days": ()}, id="never-before"),
        pytest.param({"days": (1, 2)}, id="on-two-days-only"),
        pytest.param({"days": (2, 8, 9)}, id="longer-ago"),
        pytest.param({"days": (1, 2, 3, 4), "beside": 10_000}, id="at-another-time-of-day"),
        pytest.param({"days": (1, 2, 3, 4), "was": 5.0}, id="not-as-far"),
        pytest.param({"days": (1, 2, 3, 4), "was": -9.0}, id="the-other-way"),
        pytest.param({"days": (1, 2, 3, 4), "key": "cool"}, id="another-device"),
    ],
)
async def test_what_is_not_usual_at_this_time_is_one(fleet, other):  # noqa: F811
    await _after_a_flat_night(fleet, **other)
    await _anomaly(fleet, conditions=_NIGHT)

    assert (await _evaluate(fleet))["alerts_fired"] == 1
    (alert,) = await _alerts(fleet)
    assert alert.details["value"] == 6.0 and alert.details["devices"] == ["hot"]


@pytest.mark.parametrize("metric", ["device.status", "device.uptime"])
async def test_an_outage_every_night_still_is_one(fleet, metric):  # noqa: F811
    await _after_a_flat_night(fleet, (1, 2, 3))
    async with get_logdb_celery_factory()() as logdb:
        await logdb.execute(
            update(MetricDataPoint)
            .where(MetricDataPoint.organization_id == fleet["org"])
            .values(metric_name=metric)
        )
        await logdb.commit()
    await _anomaly(fleet, conditions={**_NIGHT, "metric": metric})

    assert (await _evaluate(fleet))["alerts_fired"] == 1


async def test_a_usual_fall_is_no_anomaly_either(fleet):  # noqa: F811
    await _after_a_flat_night(fleet, (1, 2, 5), was=-7.0, now=(-6.0, -5.0))
    await _anomaly(fleet, conditions=_NIGHT)

    assert (await _evaluate(fleet))["alerts_fired"] == 0


async def test_a_usual_device_is_not_named_with_another_that_is_off(fleet):  # noqa: F811
    """One alert a site names the devices that are off, and ends with the last of them."""
    await _after_a_flat_night(fleet, (1, 2, 3))
    jumped = [90.0] * 2 + [0.0] * 46
    await _points(fleet, *[("cool", value, 10 + i * 600) for i, value in enumerate(jumped)])
    await _anomaly(fleet, conditions=_NIGHT)

    assert (await _evaluate(fleet))["alerts_fired"] == 1
    (alert,) = await _alerts(fleet)
    assert alert.details["devices"] == ["cool"]
    assert (await _meta(alert))[BREACH_SERIES_KEY] == [
        _series(fleet, "cool", _own_hash(fleet, "cool"))
    ]


async def test_a_breach_past_the_first_thousand_series_fires(fleet):  # noqa: F811
    """E978: a rule without a duration read the first 1,000 series in key order, and a
    device after them never raised an alert."""
    now = datetime.now(UTC)

    def point(labels_hash: str, value: float, ago: float) -> MetricDataPoint:
        return MetricDataPoint(
            time=now - timedelta(seconds=ago),
            metric_name="device.cpu_usage",
            labels_hash=labels_hash,
            value=value,
            labels={},
            organization_id=fleet["org"],
            site_id=fleet["site"],
            device_id=fleet["hot"],
        )

    async with get_logdb_celery_factory()() as logdb:
        logdb.add_all([point(f"{n:016x}", 20.0, 30) for n in range(1000)])
        # Breached before, fine now: not its latest value.
        logdb.add_all([point("e" * 16, 99.0, 200), point("e" * 16, 20.0, 30)])
        logdb.add(point("f" * 16, 97.0, 30))
        await logdb.commit()
    await _rule(fleet)

    assert (await _evaluate(fleet))["alerts_fired"] == 1
    (alert,) = await _alerts(fleet)
    assert alert.details["value"] == 97.0
    assert (await _meta(alert))[BREACH_SERIES_KEY] == [_series(fleet, "hot", "f" * 16)]


async def test_an_open_alert_forgets_the_series_no_check_reads_any_more(fleet):  # noqa: F811
    """E1414: every series that ever reported stayed in the alert, one more with each new
    label, for as long as it was open."""
    await _quiet(fleet)
    await _went_off(fleet, 500.0, 3)
    await _anomaly(fleet, cooldown_seconds=0)
    assert (await _evaluate(fleet))["alerts_fired"] == 1
    (alert,) = await _alerts(fleet)
    kept = await _meta(alert)
    old = {"left-long-ago": (datetime.now(UTC) - timedelta(days=60)).timestamp()}
    judged = kept[JUDGED_AT_KEY]
    await _set_alert(alert.id, extra_metadata=kept | {JUDGED_AT_KEY: judged | old})

    await _points(fleet, ("hot", 505.0, 0))
    await _evaluate(fleet)

    now_judged = (await _meta(alert))[JUDGED_AT_KEY]
    assert set(now_judged) == set(judged)
    assert max(now_judged.values()) > max(judged.values())
