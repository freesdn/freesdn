# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1385: a threshold rule on what the sync of a controller measures.

Processor, memory and temperature come once per sync, with the time they were measured, and
are stored up to five minutes after it. The rules read ten minutes back: with a controller
synced every ten minutes the reading was gone for a part of each interval, and a breach held
over several syncs never lasted its duration, because the gap between two of them counted as
its end.

Real PostgreSQL and LogDB, with the fixtures of the other alert tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from app.db.session import get_logdb_celery_factory
from app.models.alert_rules import CLEAR_SEEN_KEY
from app.models.analytics import MetricDataPoint
from tests.services.test_alert_rules_cadence_and_duration import (
    _cpu,
    _evaluate,
    _meta,
    _open_alert,
    _rule,
)
from tests.services.test_anomaly_every_series import controller  # noqa: F401
from tests.services.test_threshold_rules_read_metrics import _points, fleet  # noqa: F401


@pytest.mark.parametrize(("synced", "ago"), [(600, 850), (1800, 2300), (86_400, 7000)])
async def test_the_latest_reading_counts_until_the_next_can_be_there(
    fleet,  # noqa: F811
    controller,  # noqa: F811
    synced: int,
    ago: int,
):
    await controller(synced)
    await _points(fleet, ("hot", 97.0, ago))
    await _rule(fleet)

    assert (await _evaluate(fleet))["alerts_fired"] == 1


async def test_an_old_reading_no_longer_counts(fleet, controller):  # noqa: F811
    """The control: the device stopped reporting, and two syncs were due since."""
    await controller(600)
    await _points(fleet, ("hot", 97.0, 1500))
    await _rule(fleet)

    assert (await _evaluate(fleet))["alerts_fired"] == 0


async def test_a_metric_no_sync_measures_is_read_as_before(fleet, controller):  # noqa: F811
    await controller(1800)
    async with get_logdb_celery_factory()() as logdb:
        logdb.add(
            MetricDataPoint(
                time=datetime.now(UTC) - timedelta(seconds=850),
                metric_name="device.clients",
                labels_hash="clients",
                value=97.0,
                labels={"device_id": str(fleet["hot"])},
                organization_id=fleet["org"],
                site_id=fleet["site"],
                device_id=fleet["hot"],
            )
        )
        await logdb.commit()
    await _rule(fleet, conditions={"metric": "device.clients", "operator": ">", "value": 90})

    assert (await _evaluate(fleet))["alerts_fired"] == 0


@pytest.mark.parametrize(
    ("synced", "readings", "fires"),
    [
        # A look later than the interval, as the scheduler does after a slow sync.
        (600, [2500, 1600, 700], 1),
        (1800, [5000, 2900, 800], 1),
        # A lost sync or two in between: nobody knows what was in that time.
        (600, [3600, 700], 0),
        # Held, and clear in the middle.
        (600, [2500, -1600, 700], 0),
    ],
)
async def test_a_breach_over_several_syncs_lasts(
    fleet,  # noqa: F811
    controller,  # noqa: F811
    synced: int,
    readings: list[int],
    fires: int,
):
    await controller(synced)
    await _points(fleet, *[("hot", 97.0 if ago > 0 else 20.0, abs(ago)) for ago in readings])
    await _rule(fleet, for_duration_seconds=1800)

    assert (await _evaluate(fleet))["alerts_fired"] == fires


async def test_an_alert_ends_between_two_syncs(fleet, controller):  # noqa: F811
    """The clear reading was out of sight when the resolver looked, so no check since had
    seen the device clear."""
    await controller(600)
    rule = await _rule(fleet, check_interval_seconds=60, auto_resolve=True)
    alert = await _open_alert(fleet, rule, _cpu(fleet, "hot"), quiet_for=4000)
    await _points(fleet, ("hot", 20.0, 850))

    await _evaluate(fleet)

    assert CLEAR_SEEN_KEY in await _meta(alert)
