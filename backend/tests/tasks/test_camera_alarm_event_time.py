# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A camera alarm's event carries the time the device stamped it.

the event published (and recorded, which pattern rules count)
was stamped when the poll ingested it, so a poll's worth of alarms spread over minutes
read as one burst, and a pattern of "3 in 60 s" fired on alarms minutes apart.
"""

from __future__ import annotations

import unittest.mock as m
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

import app.tasks.cameras as camtasks


async def _published(*stamps: Any) -> list[Any]:
    nvr = SimpleNamespace(id=uuid4(), organization_id=uuid4(), site_id=uuid4(), name="nvr1")
    alerts = [
        {"camera_id": uuid4(), "camera_name": "cam", "event_type": "line_cross", "timestamp": s}
        for s in stamps
    ]
    bus = SimpleNamespace(publish=AsyncMock())
    session = MagicMock()
    session.execute = AsyncMock(return_value=MagicMock(all=MagicMock(return_value=[])))
    with (
        m.patch.object(camtasks, "_maybe_push_alerts", new=AsyncMock(return_value=None)),
        m.patch("app.services.notification_helpers.dispatch_notifications", new=AsyncMock()),
        m.patch("app.core.events.get_event_bus", return_value=bus),
        m.patch("app.db.session.get_logdb_celery_factory", side_effect=RuntimeError("no logdb")),
    ):
        await camtasks._dispatch_alerts(session, nvr, alerts)
    return [call.args[0] for call in bus.publish.await_args_list]


async def test_an_alarm_event_carries_the_time_the_device_stamped() -> None:
    then = datetime.now(UTC) - timedelta(minutes=4)
    later = then + timedelta(seconds=90)

    events = await _published(then.isoformat(), later.replace(tzinfo=None).isoformat())

    assert [e.timestamp for e in events] == [then, later]
    assert events[0].payload["timestamp"] == then.isoformat()


@pytest.mark.parametrize(
    "stamp",
    [
        pytest.param(None, id="no time"),
        pytest.param("yesterday", id="a time it cannot read"),
        pytest.param((datetime.now(UTC) + timedelta(hours=2)).isoformat(), id="a clock ahead"),
    ],
)
async def test_an_alarm_without_a_time_it_can_use_is_stamped_now(stamp: Any) -> None:
    before = datetime.now(UTC)

    (event,) = await _published(stamp)

    assert before <= event.timestamp <= datetime.now(UTC)
