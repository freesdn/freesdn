# SPDX-License-Identifier: AGPL-3.0-only
"""The NVR health poll keeps camera and recorder status current.

Found on the live fleet (four Hikvision NVRs, 64 cameras): every recorder
answered its channel status list, but refused the per-camera stream details
(``/ISAPI/Streaming/channels/{ch}01/trackinfo``) with HTTP 403. The poll then
dropped the camera, online/offline reading included, never updated a camera's
status or last seen nor the recorder's, and logged nothing. No health snapshot
was ever stored, and every camera kept the status it had at onboarding, so a
camera going dark went unnoticed. Real PostgreSQL and Valkey; the recorder is a
double.
"""

from __future__ import annotations

import logging
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import delete, select

from app.core.crypto import encrypt_credential
from app.db.session import CelerySessionLocal
from app.models.core import Organization, Site


@pytest_asyncio.fixture
async def site():
    org_id, site_id = uuid4(), uuid4()
    async with CelerySessionLocal() as db:
        db.add(Organization(id=org_id, name="camera health", slug=f"chs-{org_id.hex}"))
        await db.flush()
        db.add(Site(id=site_id, organization_id=org_id, name="s", slug=f"chs-{site_id.hex}"))
        await db.commit()
    try:
        yield SimpleNamespace(org=org_id, site=site_id)
    finally:
        from app.modules.cameras.models import NVR, Camera, CameraHealthSnapshot

        async with CelerySessionLocal() as db:
            cams = select(Camera.id).where(Camera.organization_id == org_id)
            await db.execute(
                delete(CameraHealthSnapshot).where(CameraHealthSnapshot.camera_id.in_(cams))
            )
            await db.execute(delete(Camera).where(Camera.organization_id == org_id))
            await db.execute(delete(NVR).where(NVR.organization_id == org_id))
            await db.execute(delete(Site).where(Site.id == site_id))
            await db.execute(delete(Organization).where(Organization.id == org_id))
            await db.commit()


async def _fleet(
    site: Any,
    monkeypatch: Any,
    *,
    camera_status: str,
    recorder: type,
    nvr_status: str = "unknown",
) -> Any:
    from app.modules.cameras import service
    from app.modules.cameras.models import NVR, Camera

    nvr_id, cam_id = uuid4(), uuid4()
    async with CelerySessionLocal() as db:
        db.add(
            NVR(
                id=nvr_id,
                organization_id=site.org,
                site_id=site.site,
                name="nvr",
                ip_address="10.99.0.5",
                port=80,
                vendor="hikvision",
                username="admin",
                password_encrypted=encrypt_credential("synthetic"),
                status=nvr_status,
            )
        )
        await db.flush()
        db.add(
            Camera(
                id=cam_id,
                organization_id=site.org,
                site_id=site.site,
                nvr_id=nvr_id,
                name="lobby",
                ip_address="10.99.0.5",
                channel_id=1,
                status=camera_status,
            )
        )
        await db.commit()

    published: list[Any] = []

    class Bus:
        async def publish(self, event: Any) -> None:
            published.append(event)

    monkeypatch.setattr("app.adapters.hikvision.adapter.HikvisionAdapter", recorder)
    monkeypatch.setattr(service, "get_event_bus", lambda: Bus())
    return SimpleNamespace(nvr=nvr_id, camera=cam_id, published=published)


def _recorder(
    *,
    online: bool,
    track: dict[str, Any],
    connect_error: Exception | None = None,
    status_list_available: bool = True,
    reported: bool = True,
):
    class Recorder:
        def __init__(self, **_kw: Any) -> None:
            pass

        async def connect(self) -> bool:
            if connect_error is not None:
                raise connect_error
            return True

        async def disconnect(self) -> None:
            return None

        async def get_channel_status_list(self) -> list[dict[str, Any]]:
            # The real adapter answers [] when the list is refused or fails.
            if not status_list_available:
                return []
            if not reported:  # the entry carries no <online>
                return [{"id": 1, "online": False, "online_reported": False}]
            return [{"id": 1, "online": online}]

        async def get_channel_track_info(self, channel: int) -> dict[str, Any]:
            return track

    return Recorder


REFUSED = {"error": "HTTP 403"}
DETAILS = {"tracks": [{"bitrate_kbps": 2048, "codec": "H.265"}]}


async def _rows(fleet: Any) -> tuple[Any, Any, list[Any]]:
    from app.modules.cameras.models import NVR, Camera, CameraHealthSnapshot

    async with CelerySessionLocal() as db:
        camera = await db.get(Camera, fleet.camera)
        nvr = await db.get(NVR, fleet.nvr)
        snaps = (
            (
                await db.execute(
                    select(CameraHealthSnapshot).where(
                        CameraHealthSnapshot.camera_id == fleet.camera
                    )
                )
            )
            .scalars()
            .all()
        )
    return camera, nvr, list(snaps)


async def test_refused_stream_details_still_record_online_and_last_seen(site, monkeypatch):
    """Fails on the old poll: nothing was saved and nothing was updated."""
    from app.tasks import cameras

    fleet = await _fleet(
        site, monkeypatch, camera_status="unknown", recorder=_recorder(online=True, track=REFUSED)
    )
    out = await cameras._poll_single_nvr_health(fleet.nvr)
    assert out["saved"] == 1 and out["online"] == 1 and out["offline"] == 0
    camera, nvr, snaps = await _rows(fleet)
    assert camera.status == "online" and camera.last_seen is not None
    assert nvr.status == "online" and nvr.last_seen is not None
    (snap,) = snaps
    assert snap.is_online is True and snap.bitrate_kbps is None


async def test_a_channel_reported_offline_marks_the_camera_offline_and_publishes(site, monkeypatch):
    """Fails on the old poll: the camera stayed "online" with no event."""
    from app.tasks import cameras

    fleet = await _fleet(
        site, monkeypatch, camera_status="online", recorder=_recorder(online=False, track=DETAILS)
    )
    out = await cameras._poll_single_nvr_health(fleet.nvr)
    assert out["offline"] == 1 and out["status_changes"] == 1
    camera, _nvr, _snaps = await _rows(fleet)
    assert camera.status == "offline"
    (event,) = fleet.published
    assert event.event_type == "camera.status.offline"
    assert event.payload["camera_id"] == str(fleet.camera)


async def test_a_camera_coming_back_publishes_online(site, monkeypatch):
    from app.tasks import cameras

    fleet = await _fleet(
        site, monkeypatch, camera_status="offline", recorder=_recorder(online=True, track=DETAILS)
    )
    await cameras._poll_single_nvr_health(fleet.nvr)
    camera, _nvr, (snap,) = await _rows(fleet)
    assert camera.status == "online" and snap.bitrate_kbps == 2048
    (event,) = fleet.published
    assert event.event_type == "camera.status.online"


async def test_maintenance_is_left_to_the_operator(site, monkeypatch):
    from app.tasks import cameras

    fleet = await _fleet(
        site,
        monkeypatch,
        camera_status="maintenance",
        recorder=_recorder(online=False, track=DETAILS),
    )
    await cameras._poll_single_nvr_health(fleet.nvr)
    camera, _nvr, _snaps = await _rows(fleet)
    assert camera.status == "maintenance" and fleet.published == []


async def test_a_failed_poll_leaves_the_recorder_status_as_it_was(site, monkeypatch):
    """A refused login or a wrong port does not show that the recorder is down."""
    from app.tasks import cameras

    fleet = await _fleet(
        site,
        monkeypatch,
        camera_status="online",
        nvr_status="online",
        recorder=_recorder(online=True, track=DETAILS, connect_error=OSError("no route")),
    )
    out = await cameras._poll_single_nvr_health(fleet.nvr)
    assert out["error"] == "Health poll failed"
    camera, nvr, _snaps = await _rows(fleet)
    assert nvr.status == "online" and camera.status == "online"


async def test_an_unavailable_status_list_keeps_stream_details_and_status(site, monkeypatch):
    """The inverse of the 403 case: details answer, the channel list does not.

    Fails on candidate 1 of 26.11.2, which dropped the reading; 26.11.1 kept it.
    """
    from app.tasks import cameras

    fleet = await _fleet(
        site,
        monkeypatch,
        camera_status="offline",
        recorder=_recorder(online=True, track=DETAILS, status_list_available=False),
    )
    out = await cameras._poll_single_nvr_health(fleet.nvr)
    assert out["saved"] == 1 and out["online"] == 0 and out["offline"] == 0
    camera, _nvr, (snap,) = await _rows(fleet)
    assert snap.bitrate_kbps == 2048
    # Gate 08: the snapshot says nothing of the status; it was stored as online.
    assert snap.is_online is None
    assert camera.status == "offline" and fleet.published == []


async def _sla(fleet: Any, site: Any) -> dict[str, dict[str, Any]]:
    from app.services.sla import SLAMonitoringService

    async with CelerySessionLocal() as db:
        service = SLAMonitoringService(db)
        return {
            scope: await service._gather_health_data(
                SimpleNamespace(
                    scope=scope,
                    scope_id=scope_id,
                    organization_id=site.org,
                    evaluation_window_minutes=60,
                )
            )
            for scope, scope_id in (("camera", fleet.camera), ("nvr", fleet.nvr))
        }


async def test_an_unreported_channel_is_no_uptime_in_either_sla(site, monkeypatch):
    """Gate 08: a recorder whose status list was unavailable stored the channel as
    online, and the camera and recorder SLAs counted 100% uptime nobody saw."""
    from app.tasks import cameras

    fleet = await _fleet(
        site,
        monkeypatch,
        camera_status="offline",
        recorder=_recorder(online=True, track=DETAILS, status_list_available=False),
    )
    await cameras._poll_single_nvr_health(fleet.nvr)

    for scope, data in (await _sla(fleet, site)).items():
        assert "uptime_percent" not in data, scope
        assert (data["total_snapshots"], data["online_snapshots"]) == (1, 0), scope
        assert data["observed_snapshots"] == 0, scope

    # The next poll sees the channel offline: one of two snapshots observed, the
    # least that measures, and the uptime is over that one.
    monkeypatch.setattr(
        "app.adapters.hikvision.adapter.HikvisionAdapter",
        _recorder(online=False, track=DETAILS),
    )
    await cameras._poll_single_nvr_health(fleet.nvr)

    for scope, data in (await _sla(fleet, site)).items():
        assert data["uptime_percent"] == 0.0, scope
        assert (data["total_snapshots"], data["observed_snapshots"]) == (2, 1), scope


async def test_a_recorder_in_maintenance_stays_in_maintenance(site, monkeypatch):
    from app.tasks import cameras

    fleet = await _fleet(
        site,
        monkeypatch,
        camera_status="online",
        nvr_status="maintenance",
        recorder=_recorder(online=True, track=DETAILS),
    )
    await cameras._poll_single_nvr_health(fleet.nvr)
    _camera, nvr, _snaps = await _rows(fleet)
    assert nvr.status == "maintenance" and nvr.last_seen is not None


async def test_refused_details_are_logged_once_per_recorder(site, monkeypatch, caplog):
    """Fails on the old poll: the refusal was counted and never logged."""
    from app.tasks import cameras

    fleet = await _fleet(
        site, monkeypatch, camera_status="online", recorder=_recorder(online=True, track=REFUSED)
    )
    with caplog.at_level(logging.DEBUG, logger="app.tasks.cameras"):
        await cameras._poll_single_nvr_health(fleet.nvr)
        await cameras._poll_single_nvr_health(fleet.nvr)
    refused = [r for r in caplog.records if "refused stream details" in r.getMessage()]
    assert [r.levelno for r in refused] == [logging.WARNING, logging.DEBUG]


@pytest.fixture(autouse=True)
def _fresh_refusal_log(monkeypatch):
    from app.tasks import cameras

    monkeypatch.setattr(cameras, "_REFUSED_LOGGED", set())


@pytest.mark.parametrize(
    ("total", "online", "observed", "uptime"),
    [(4, 2, 2, 100.0), (3, 1, 1, None), (3, 1, 2, 50.0), (5, 0, 0, None), (1, 1, 1, 100.0)],
)
def test_uptime_is_measured_over_observed_snapshots_once_enough_are(
    total, online, observed, uptime
):
    from app.services.sla import _uptime

    data = _uptime(total, online, observed, devices=1)
    assert data.get("uptime_percent") == uptime
    assert (data["total_snapshots"], data["online_snapshots"]) == (total, online)
    assert data["observed_snapshots"] == observed


async def _org_admin(org_id: Any) -> Any:
    from app.core.dependencies import CurrentUser, _load_user_permissions
    from app.models.core import User

    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        organization_id=org_id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(
        user=user,
        permissions=await _load_user_permissions(user),
        accessible_site_ids=set(),
        scoped=False,
    )


async def test_the_history_reply_says_an_unreported_status_is_unknown(site, monkeypatch):
    """Gate 08: the history reply gave every snapshot as online or offline. One taken
    while the recorder did not report the channel is null (the UI's timeline shows it
    as "No data"); the next, reported online, is true."""
    from unittest.mock import AsyncMock, MagicMock

    from app.modules.cameras import api as cameras_api
    from app.modules.cameras.models import Camera
    from app.modules.cameras.schemas import CameraHealthHistoryResponse
    from app.tasks import cameras

    fleet = await _fleet(
        site,
        monkeypatch,
        camera_status="offline",
        recorder=_recorder(online=True, track=DETAILS, status_list_available=False),
    )
    await cameras._poll_single_nvr_health(fleet.nvr)
    monkeypatch.setattr(
        "app.adapters.hikvision.adapter.HikvisionAdapter", _recorder(online=True, track=DETAILS)
    )
    await cameras._poll_single_nvr_health(fleet.nvr)

    admin = await _org_admin(site.org)
    async with CelerySessionLocal() as db:
        camera = await db.get(Camera, fleet.camera)
        service = MagicMock(get_camera=AsyncMock(return_value=camera))
        reply = await cameras_api.get_camera_health_history(
            fleet.camera, admin, service, db, hours=24
        )

    body = CameraHealthHistoryResponse.model_validate(reply).model_dump(mode="json")
    assert [each["is_online"] for each in body["snapshots"]] == [None, True]
    assert all(each["bitrate_kbps"] == 2048 for each in body["snapshots"])


@pytest.mark.parametrize("stamped_later", [False, True], ids=["in the period", "one later"])
async def test_the_daily_report_counts_uptime_over_observed_snapshots(
    site, monkeypatch, stamped_later
):
    """Gate 08: the daily report divided the online snapshots by all of them, so the
    snapshots stored as online while the recorder did not report the channel counted
    as uptime. Two observed (one online, one offline) and two unknown: 50%, and the
    totals keep their meaning. A snapshot stamped after the report's time is no part of
    its period (the counts read apart could disagree)."""
    from app.modules.cameras.models import CameraReport
    from app.tasks import cameras

    fleet = await _fleet(
        site,
        monkeypatch,
        camera_status="unknown",
        recorder=_recorder(online=True, track=DETAILS, status_list_available=False),
    )
    for recorder in (
        _recorder(online=True, track=DETAILS, status_list_available=False),
        _recorder(online=True, track=DETAILS, status_list_available=False),
        _recorder(online=True, track=DETAILS),
        _recorder(online=False, track=DETAILS),
    ):
        monkeypatch.setattr("app.adapters.hikvision.adapter.HikvisionAdapter", recorder)
        await cameras._poll_single_nvr_health(fleet.nvr)
    if stamped_later:
        from datetime import UTC, datetime, timedelta

        from sqlalchemy import update

        from app.modules.cameras.models import CameraHealthSnapshot

        async with CelerySessionLocal() as db:
            online = (
                await db.execute(
                    select(CameraHealthSnapshot.id)
                    .where(CameraHealthSnapshot.organization_id == site.org)
                    .where(CameraHealthSnapshot.is_online.is_(True))
                )
            ).scalar_one()
            await db.execute(
                update(CameraHealthSnapshot)
                .where(CameraHealthSnapshot.id == online)
                .values(captured_at=datetime.now(UTC) + timedelta(hours=1))
            )
            await db.commit()
    try:
        await cameras._generate_daily_report()
        async with CelerySessionLocal() as db:
            (report,) = (
                (
                    await db.execute(
                        select(CameraReport).where(CameraReport.organization_id == site.org)
                    )
                )
                .scalars()
                .all()
            )
            data = dict(report.data)
    finally:
        async with CelerySessionLocal() as db:
            await db.execute(delete(CameraReport).where(CameraReport.organization_id == site.org))
            await db.commit()

    if stamped_later:
        # One of three observed, under the share that measures (G08-1: it read 0.0).
        assert data["uptime_pct"] is None
        assert (data["total_snapshots"], data["online_snapshots"]) == (3, 0)
        assert data["observed_snapshots"] == 1
    else:
        assert data["uptime_pct"] == 50.0
        assert (data["total_snapshots"], data["online_snapshots"]) == (4, 1)
        assert data["observed_snapshots"] == 2


async def test_a_channel_entry_without_its_online_state_is_unknown_not_offline(site, monkeypatch):
    """Gate 08 follow-up: a status entry with no ``<online>`` read as offline, so the
    camera was marked offline, an event went out and the snapshot counted as downtime.
    It is unknown now, as a channel the list leaves out is."""
    from app.tasks import cameras

    fleet = await _fleet(
        site,
        monkeypatch,
        camera_status="online",
        recorder=_recorder(online=False, track=DETAILS, reported=False),
    )
    out = await cameras._poll_single_nvr_health(fleet.nvr)
    assert out["saved"] == 1 and out["online"] == 0 and out["offline"] == 0
    camera, _nvr, (snap,) = await _rows(fleet)
    assert snap.is_online is None and snap.bitrate_kbps == 2048
    assert camera.status == "online" and fleet.published == []


# Gate 08 follow-up: the polls an outage cost left nothing, so coverage and uptime were
# measured over the snapshots taken before it.


async def test_a_failed_poll_leaves_a_snapshot_without_a_reading(site, monkeypatch):
    from app.tasks import cameras

    fleet = await _fleet(
        site,
        monkeypatch,
        camera_status="online",
        nvr_status="online",
        recorder=_recorder(online=True, track=DETAILS, connect_error=OSError("no route")),
    )
    out = await cameras._poll_single_nvr_health(fleet.nvr)
    assert out["error"] == "Health poll failed" and out["unread"] == 1
    camera, nvr, (snap,) = await _rows(fleet)
    assert snap.is_online is None and snap.bitrate_kbps is None
    assert camera.status == "online" and nvr.status == "online"
    assert fleet.published == []


async def test_polls_lost_to_an_outage_count_against_coverage(site, monkeypatch):
    """One poll saw the camera online, the next two could not reach the recorder: one
    of three snapshots observed, under the share that measures. The old poll stored
    only the first, and both SLAs claimed 100% uptime."""
    from app.tasks import cameras

    fleet = await _fleet(
        site, monkeypatch, camera_status="online", recorder=_recorder(online=True, track=DETAILS)
    )
    await cameras._poll_single_nvr_health(fleet.nvr)
    monkeypatch.setattr(
        "app.adapters.hikvision.adapter.HikvisionAdapter",
        _recorder(online=True, track=DETAILS, connect_error=OSError("no route")),
    )
    await cameras._poll_single_nvr_health(fleet.nvr)
    await cameras._poll_single_nvr_health(fleet.nvr)

    for scope, data in (await _sla(fleet, site)).items():
        assert "uptime_percent" not in data, scope
        assert (data["total_snapshots"], data["observed_snapshots"]) == (3, 1), scope


@pytest.mark.parametrize(("kind", "stored"), [("breaker_open", 1), ("busy", 0)])
async def test_a_skipped_turn_is_recorded_only_when_the_breaker_is_open(
    site, monkeypatch, kind, stored
):
    from contextlib import asynccontextmanager

    from app.core import device_poll
    from app.tasks import cameras

    fleet = await _fleet(
        site, monkeypatch, camera_status="online", recorder=_recorder(online=True, track=DETAILS)
    )

    @asynccontextmanager
    async def skipped_turn(**_kw: Any):
        yield device_poll.PollTurn(skipped=True, skip_kind=kind, reason="skipped")

    monkeypatch.setattr(device_poll, "device_poll", skipped_turn)
    out = await cameras._poll_single_nvr_health(fleet.nvr)
    assert out["skipped"] is True and out.get("unread", 0) == stored
    camera, _nvr, snaps = await _rows(fleet)
    assert [s.is_online for s in snaps] == [None] * stored
    assert camera.status == "online" and fleet.published == []


async def test_a_day_nothing_observed_has_no_uptime_in_the_daily_report(site, monkeypatch):
    """G08-1: a day whose snapshots all said nothing of the status (the recorder's list
    unavailable, or its polls failed) read 0.0% uptime; it is null now, shown "-"."""
    from app.modules.cameras.models import CameraReport
    from app.tasks import cameras

    fleet = await _fleet(
        site,
        monkeypatch,
        camera_status="unknown",
        recorder=_recorder(online=True, track=DETAILS, status_list_available=False),
    )
    await cameras._poll_single_nvr_health(fleet.nvr)
    monkeypatch.setattr(
        "app.adapters.hikvision.adapter.HikvisionAdapter",
        _recorder(online=True, track=DETAILS, connect_error=OSError("no route")),
    )
    await cameras._poll_single_nvr_health(fleet.nvr)
    try:
        await cameras._generate_daily_report()
        async with CelerySessionLocal() as db:
            (report,) = (
                (
                    await db.execute(
                        select(CameraReport).where(CameraReport.organization_id == site.org)
                    )
                )
                .scalars()
                .all()
            )
            data = dict(report.data)
    finally:
        async with CelerySessionLocal() as db:
            await db.execute(delete(CameraReport).where(CameraReport.organization_id == site.org))
            await db.commit()

    assert data["uptime_pct"] is None
    assert (data["total_snapshots"], data["observed_snapshots"]) == (2, 0)
