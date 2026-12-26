# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A recorder that stopped answering goes offline, with its cameras (E1467).

A failed health poll left every status as it was, for ever: a recorder without power kept
its green dot and so did its cameras, and no alert rule fired. One failed poll still says
nothing. After 30 minutes of silence, the time the device list waits as well, the recorder
and the cameras it reported go offline, their events go out once, and the first read that
answers brings them back. Real PostgreSQL and Valkey; the recorder is a double.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy import update

from app.adapters.exceptions import AdapterAuthenticationError, AdapterConnectionError
from app.core import device_poll
from app.db.session import CelerySessionLocal
from app.modules.cameras.models import NVR, Camera
from tests.tasks.test_camera_health_status import (  # noqa: F401 (site is a fixture)
    DETAILS,
    _fleet,
    _recorder,
    site,
)

PAUSED = device_poll.PollTurn(skipped=True, skip_kind="breaker_open", reason="paused")


def _turn(monkeypatch: pytest.MonkeyPatch, turn: device_poll.PollTurn) -> None:
    """Every poll gets this turn at its device."""

    @asynccontextmanager
    async def poll(**_kw: Any) -> Any:
        yield turn

    monkeypatch.setattr(device_poll, "device_poll", poll)


async def _set(model: Any, row_id: UUID, **values: Any) -> None:
    async with CelerySessionLocal() as db:
        await db.execute(update(model).where(model.id == row_id).values(**values))
        await db.commit()


async def _status(model: Any, row_id: UUID) -> str:
    async with CelerySessionLocal() as db:
        return (await db.get(model, row_id)).status


async def _another(site: Any, fleet: Any, channel: int, **values: Any) -> UUID:  # noqa: F811
    camera_id = uuid4()
    async with CelerySessionLocal() as db:
        db.add(
            Camera(
                id=camera_id,
                organization_id=site.org,
                site_id=site.site,
                nvr_id=fleet.nvr,
                name=f"channel {channel}",
                ip_address="10.99.0.5",
                channel_id=channel,
                **values,
            )
        )
        await db.commit()
    return camera_id


def _events(fleet: Any) -> list[tuple[str, str]]:
    found = sorted((e.event_type.rsplit(".")[-1], e.payload["camera_id"]) for e in fleet.published)
    fleet.published.clear()
    return found


async def test_a_silent_recorder_goes_offline_once_and_comes_back(site, monkeypatch):  # noqa: F811
    """Three cameras: one the recorder reports, one it never reports (it would stay
    offline for good if only the recorder's word brought it back) and one whose status
    is not known, which is left alone throughout."""
    from app.tasks import cameras

    fleet = await _fleet(
        site,
        monkeypatch,
        camera_status="online",
        nvr_status="online",
        recorder=_recorder(online=True, track=DETAILS),
    )
    never_reported = await _another(site, fleet, 2, status="recording")
    unknown = await _another(site, fleet, 3, status="unknown")

    async def heard(minutes_ago: float) -> None:
        at = datetime.now(UTC) - timedelta(minutes=minutes_ago)
        await _set(NVR, fleet.nvr, last_seen=at)
        await _set(Camera, fleet.camera, last_seen=at)

    real_poll = device_poll.device_poll
    _turn(monkeypatch, PAUSED)
    await heard(28)
    await cameras._poll_single_nvr_health(fleet.nvr)
    assert await _status(NVR, fleet.nvr) == "online" and _events(fleet) == []

    await heard(31)
    await cameras._poll_single_nvr_health(fleet.nvr)
    assert await _status(NVR, fleet.nvr) == "offline"
    both = sorted([str(fleet.camera), str(never_reported)])
    assert _events(fleet) == [("offline", camera) for camera in both]
    await cameras._poll_single_nvr_health(fleet.nvr)
    assert _events(fleet) == []
    three = (fleet.camera, never_reported, unknown)
    assert [await _status(Camera, c) for c in three] == ["offline", "offline", "unknown"]

    monkeypatch.setattr(device_poll, "device_poll", real_poll)
    await cameras._poll_single_nvr_health(fleet.nvr)
    assert await _status(NVR, fleet.nvr) == "online"
    assert _events(fleet) == [("online", camera) for camera in both]
    assert [await _status(Camera, c) for c in three] == ["online", "recording", "unknown"]
    # Not said again: the operator may set that camera offline from here on.
    await _set(Camera, never_reported, status="offline")
    await cameras._poll_single_nvr_health(fleet.nvr)
    assert await _status(Camera, never_reported) == "offline"


async def test_a_failed_probe_counts_and_a_refused_login_does_not(site, monkeypatch):  # noqa: F811
    """The breaker's probe is the next try after three without an answer. A recorder that
    refuses the login did answer."""
    from app.tasks import cameras

    fleet = await _fleet(
        site,
        monkeypatch,
        camera_status="maintenance",
        nvr_status="unknown",
        recorder=_recorder(
            online=True,
            track=DETAILS,
            connect_error=AdapterAuthenticationError("refused", adapter_id="hikvision"),
        ),
    )
    await _set(NVR, fleet.nvr, created_at=datetime.now(UTC) - timedelta(hours=1))
    _turn(monkeypatch, device_poll.PollTurn(probe=True))
    await cameras._poll_single_nvr_health(fleet.nvr)
    assert await _status(NVR, fleet.nvr) == "unknown"

    monkeypatch.setattr(
        "app.adapters.hikvision.adapter.HikvisionAdapter",
        _recorder(
            online=True,
            track=DETAILS,
            connect_error=AdapterConnectionError("no route", adapter_id="hikvision"),
        ),
    )
    await cameras._poll_single_nvr_health(fleet.nvr)
    assert await _status(NVR, fleet.nvr) == "offline"
    assert await _status(Camera, fleet.camera) == "maintenance" and _events(fleet) == []


async def test_a_silent_camera_without_a_recorder_goes_offline_too(site, monkeypatch):  # noqa: F811
    """The alert ingest pauses the polls of a dead camera within two minutes, so its next
    health poll never asked it and left it online."""
    from app.core.crypto import encrypt_credential
    from app.tasks import cameras

    fleet = await _fleet(
        site,
        monkeypatch,
        camera_status="online",
        recorder=_recorder(online=True, track=DETAILS),
    )
    await _set(
        Camera,
        fleet.camera,
        nvr_id=None,
        username="admin",
        password_encrypted=encrypt_credential("synthetic"),
        last_seen=datetime.now(UTC) - timedelta(minutes=1),
    )
    _turn(monkeypatch, PAUSED)
    await cameras._poll_standalone_camera_health(fleet.camera)
    assert await _status(Camera, fleet.camera) == "online"

    await _set(Camera, fleet.camera, last_seen=datetime.now(UTC) - timedelta(hours=2))
    await cameras._poll_standalone_camera_health(fleet.camera)
    await cameras._poll_standalone_camera_health(fleet.camera)
    assert await _status(Camera, fleet.camera) == "offline"
    assert _events(fleet) == [("offline", str(fleet.camera))]
