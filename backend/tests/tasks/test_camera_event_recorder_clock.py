# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""An alert is stored with the real time, not with the time of its recorder's clock (E1465).

A recorder stamps its alerts with its own clock. The office NVR ran 809 s slow: every
event it sent was stored 13 minutes early, sat in the wrong place on the timeline, and
its clip was looked for 13 minutes earlier still, because a recorded window is already
moved by the same error. Real PostgreSQL and Valkey; the recorder is a double.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import delete, select

from app.adapters.recorder_clock import RecorderClock
from app.db.session import CelerySessionLocal
from tests.tasks.test_camera_health_status import _fleet, site  # noqa: F401 (fixture)

SLOW = -800.0


def _recorder(reads: list[tuple[list[dict[str, Any]], float | None]]) -> type:
    """A recorder that sends, read by read, these posts and has this clock error."""
    queue = iter(reads)

    class Recorder:
        error: float | None = None

        def __init__(self, **_kw: Any) -> None:
            pass

        async def connect(self) -> bool:
            return True

        async def disconnect(self) -> None:
            return None

        async def get_event_state(self) -> dict[str, Any]:
            events, self.error = next(queue)
            return {"events": events}

        async def recorder_clock(self) -> RecorderClock:
            measured = None if self.error is None else datetime.now(UTC)
            return RecorderClock(error_s=self.error, measured_at=measured)

    return Recorder


def _post(kind: str, at: datetime) -> dict[str, Any]:
    return {
        "channel_id": 1,
        "event_type": kind,
        "event_state": "active",
        "date_time": at.isoformat(),
    }


async def _ingest(monkeypatch: Any, fleet: Any, reads: int) -> list[int]:
    from app.tasks import cameras

    async def no_dispatch(_session: Any, _source: Any, alerts: list[Any], **_kw: Any) -> None:
        fleet.alerts.extend(alerts)

    fleet.alerts = []
    monkeypatch.setattr(cameras, "_dispatch_alerts", no_dispatch)
    return [(await cameras._ingest_nvr_alerts(fleet.nvr))["ingested"] for _ in range(reads)]


async def _events(fleet: Any) -> list[Any]:
    from app.modules.cameras.models import CameraEvent

    async with CelerySessionLocal() as db:
        rows = await db.execute(
            select(CameraEvent)
            .where(CameraEvent.camera_id == fleet.camera)
            .order_by(CameraEvent.timestamp)
        )
        return list(rows.scalars().all())


@pytest.fixture
async def clean_events(site: Any):  # noqa: F811
    from app.modules.cameras.models import CameraEvent

    yield site
    async with CelerySessionLocal() as db:
        await db.execute(delete(CameraEvent).where(CameraEvent.organization_id == site.org))
        await db.commit()


async def test_an_alert_gets_the_real_time_and_keeps_the_recorders(clean_events, monkeypatch):
    """Also: the same post read again is one event, although the clock then measures a
    second more, and a clock that cannot be read leaves the time as the recorder gave it."""
    now = datetime.now(UTC).replace(microsecond=0)
    crossed = now - timedelta(minutes=5)
    stamped = crossed + timedelta(seconds=SLOW)
    unread = now - timedelta(minutes=2)
    post = _post("linedetection", stamped)
    recorder = _recorder(
        [([post], SLOW), ([post], SLOW - 1), ([_post("linedetection", unread)], None)]
    )
    fleet = await _fleet(clean_events, monkeypatch, camera_status="online", recorder=recorder)

    assert await _ingest(monkeypatch, fleet, 3) == [1, 0, 1]

    first, second = await _events(fleet)
    assert first.timestamp == crossed
    assert first.metadata_json["device_time"] == stamped.isoformat()
    assert second.timestamp == unread and "device_time" not in second.metadata_json
    assert [a["timestamp"] for a in fleet.alerts] == [crossed.isoformat(), unread.isoformat()]


async def test_motion_goes_on_in_real_time_after_events_stored_ahead(clean_events, monkeypatch):
    """A motion event stored before the fix, by a clock an hour ahead, lies in the future.
    It must not hide the motion that is still going, which would store a row a read."""
    from app.modules.cameras.models import CameraEvent

    ahead = 3600.0
    now = datetime.now(UTC).replace(microsecond=0)
    posts = [now - timedelta(seconds=s) for s in (60, 30)]
    recorder = _recorder(
        [([_post("VMD", at + timedelta(seconds=ahead))], ahead) for at in posts]
    )
    fleet = await _fleet(clean_events, monkeypatch, camera_status="online", recorder=recorder)
    old = now + timedelta(minutes=55)
    async with CelerySessionLocal() as db:
        db.add(
            CameraEvent(
                organization_id=clean_events.org,
                camera_id=fleet.camera,
                event_type="motion",
                timestamp=old,
                metadata_json={"raw_event_type": "VMD"},
            )
        )
        await db.commit()

    assert await _ingest(monkeypatch, fleet, 2) == [1, 0]

    motion, stored_before = await _events(fleet)
    assert motion.timestamp == posts[0]
    assert motion.metadata_json["last_seen"] == posts[1].isoformat()
    assert stored_before.timestamp == old  # what is stored stays as it is
