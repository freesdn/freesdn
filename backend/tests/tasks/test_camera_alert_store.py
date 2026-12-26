# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What the alert ingest keeps from one alert-stream read (device-free).

Shapes from the two lab Hikvision cameras (2026-12-09): the stream sends a
``videoloss`` alert in state ``inactive`` every 10 seconds as a heartbeat, and a
camera that sees motion repeats its ``VMD`` alert about once a second for as long
as it lasts, ``activePostCount`` counting up. Until get_event_state kept what the
stream sent, no read returned anything, so none of this had ever run on a device.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.tasks import cameras

T0 = datetime(2026, 12, 9, 17, 0, 0, tzinfo=UTC)
CAM = uuid4()
SOURCE = SimpleNamespace(id=uuid4(), organization_id=uuid4(), site_id=uuid4(), name="lab")


class _Session:
    """Stored rows to answer the dedup read with, the open motion occurrences to answer
    the motion read with; what the ingest adds."""

    def __init__(self, stored: list[tuple] | None = None, motion: list | None = None) -> None:
        self.stored = list(stored or [])
        self.motion = list(motion or [])
        self.added: list = []
        self.queries = 0
        self.commit = AsyncMock()
        self.rollback = AsyncMock()

    async def execute(self, stmt):
        self.queries += 1
        if len(stmt.column_descriptions) == 1:  # select(CameraEvent): open occurrences
            occurrences = list(self.motion)
            return SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: occurrences))
        rows = list(self.stored)
        return SimpleNamespace(all=lambda: rows)

    def add(self, row) -> None:
        self.added.append(row)


def _post(kind: str, state: str = "active", at: datetime = T0, count: int = 1) -> dict:
    return {
        "event_type": kind,
        "event_state": state,
        "channel_id": 1,
        "date_time": at.isoformat(),
        "active_post_count": count,
    }


def _occurrence(start: datetime = T0, last_seen: datetime | None = None, camera=CAM):
    meta = {"raw_event_type": "VMD"}
    if last_seen is not None:
        meta["last_seen"] = last_seen.isoformat()
    return SimpleNamespace(camera_id=camera, timestamp=start, metadata_json=meta)


def _heartbeat(at: datetime = T0) -> dict:
    return _post("videoloss", "inactive", at, 0)


@pytest.fixture
def dispatched(monkeypatch):
    calls: list = []

    async def fake(_session, source, alerts, *, recorder=True):
        calls.append((source, alerts, recorder))

    monkeypatch.setattr(cameras, "_dispatch_alerts", fake)
    return calls


async def _store(session: _Session, raw: list[dict]) -> int:
    return await cameras._store_alerts(
        session, SOURCE, raw, lambda _ch: CAM, {CAM: "lab camera"}, recorder=False
    )


async def test_the_heartbeat_is_no_alert(dispatched) -> None:
    session = _Session()
    assert await _store(session, [_heartbeat(), _heartbeat(T0 + timedelta(seconds=10))]) == 0
    assert session.added == [] and session.queries == 0 and dispatched == []
    session.commit.assert_not_awaited()


async def test_one_motion_is_one_event_however_often_the_camera_repeats_it(dispatched) -> None:
    session = _Session()
    posts = [_post("VMD", at=T0 + timedelta(seconds=i), count=i + 1) for i in range(5)]
    assert await _store(session, [_heartbeat(), *reversed(posts)]) == 1
    [row] = session.added
    assert (row.camera_id, row.event_type, row.timestamp) == (CAM, "motion", T0)
    assert row.metadata_json["active_post_count"] == 1
    assert row.metadata_json["last_seen"] == (T0 + timedelta(seconds=4)).isoformat()
    assert row.metadata_json["raw_event_type"] == "VMD"
    assert row.organization_id == SOURCE.organization_id
    session.commit.assert_awaited()
    # Motion is not a push type: stored for the review feed, nothing dispatched.
    assert dispatched == [(SOURCE, [], False)]


@pytest.mark.parametrize(
    ("seconds_later", "stored"), [(30, 0), (61, 0), (90, 0), (91, 1), (300, 1)]
)
async def test_motion_continues_its_occurrence_across_a_missed_read(
    seconds_later: int, stored: int, dispatched
) -> None:
    occurrence = _occurrence()
    session = _Session(motion=[occurrence])
    later = T0 + timedelta(seconds=seconds_later)
    assert await _store(session, [_post("VMD", at=later)]) == stored
    if stored:
        assert occurrence.metadata_json == {"raw_event_type": "VMD"}  # left as it was
    else:
        assert occurrence.metadata_json["last_seen"] == later.isoformat()
        session.commit.assert_awaited_once()  # the extension is saved


async def test_steady_motion_stays_one_occurrence_for_as_long_as_it_lasts(dispatched) -> None:
    """Lab camera .21 saw motion for minutes on end; merging on the first post alone made
    a row a minute (seven in eight minutes). Its last sighting carries it on."""
    start, seen = T0, T0 + timedelta(minutes=50)
    occurrence = _occurrence(start, seen)
    session = _Session(motion=[occurrence])
    later = seen + timedelta(seconds=40)
    assert await _store(session, [_post("VMD", at=later)]) == 0
    assert occurrence.metadata_json["last_seen"] == later.isoformat()


async def test_an_older_post_does_not_move_last_seen_back(dispatched) -> None:
    occurrence = _occurrence(T0, T0 + timedelta(seconds=40))
    session = _Session(motion=[occurrence])
    assert await _store(session, [_post("VMD", at=T0 + timedelta(seconds=20))]) == 0
    assert occurrence.metadata_json["last_seen"] == (T0 + timedelta(seconds=40)).isoformat()
    session.commit.assert_not_awaited()


async def test_another_cameras_motion_does_not_swallow_this_one(dispatched) -> None:
    session = _Session(motion=[_occurrence(camera=uuid4())])
    assert await _store(session, [_post("VMD", at=T0 + timedelta(seconds=5))]) == 1


async def test_line_crossings_are_not_merged_and_are_dispatched(dispatched) -> None:
    session = _Session()
    posts = [_post("linedetection", at=T0 + timedelta(seconds=s)) for s in (0, 20)]
    assert await _store(session, posts) == 2
    [(source, alerts, recorder)] = dispatched
    assert source is SOURCE and recorder is False
    assert [(a["event_type"], a["camera_name"]) for a in alerts] == [
        ("line_cross", "lab camera"),
        ("line_cross", "lab camera"),
    ]


async def test_a_repeat_of_a_stored_post_is_not_stored_again(dispatched) -> None:
    session = _Session(stored=[(CAM, "line_cross", T0, None)])
    assert await _store(session, [_post("linedetection", at=T0)]) == 0
    assert session.added == []


async def test_an_alert_of_a_camera_with_no_nvr_names_no_nvr(monkeypatch) -> None:
    """The bus payload of a standalone camera's alert: its camera, its site, no NVR."""
    from app.core import events
    from app.db import session as db_session

    published: list = []
    bus = SimpleNamespace(publish=AsyncMock(side_effect=published.append))
    monkeypatch.setattr(events, "get_event_bus", lambda: bus)

    def no_logdb():
        raise RuntimeError("no LogDB in this test")

    monkeypatch.setattr(db_session, "get_logdb_celery_factory", no_logdb)
    alert = {
        "event_type": "line_cross",
        "camera_id": CAM,
        "camera_name": "lab camera",
        "timestamp": T0.isoformat(),
    }
    await cameras._dispatch_alerts(_Session(), SOURCE, [alert], recorder=False)
    [event] = published
    assert event.event_type == "camera.alert.line_cross"
    assert event.payload == {
        "camera_id": str(CAM),
        "camera_name": "lab camera",
        "nvr_id": "",
        "nvr_name": "",
        "site_id": str(SOURCE.site_id),
        "event_type": "line_cross",
        "timestamp": T0.isoformat(),
    }
