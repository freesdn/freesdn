# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Camera Health Polling Tasks
==========================================

Periodic Celery tasks for:
  - Polling camera channel health (bitrate, codec, resolution, FPS)
  - Storing CameraHealthSnapshot records for sparklines & alerting
  - Polling NVR alert streams and ingesting CameraEvent records
"""

import asyncio
import contextlib
import fcntl
import logging
import os
import tempfile
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import UUID

from celery.signals import celeryd_after_setup
from sqlalchemy import and_, delete, func, or_, select

from app.adapters.recorder_clock import RecorderClock, read_recorder_clock
from app.core.celery_app import celery_app
from app.core.url_secrets import reply_text
from app.db.session import CelerySessionLocal as AsyncSessionLocal
from app.modules.cameras.event_types import MOTION, PUSH_ALERT_TYPES, normalize_event_type
from app.tasks.base import async_task


async def _polled_nvr_ids(session: Any, nvr_model: Any) -> list[Any]:
    """The ISAPI NVRs the periodic tasks poll, minus deleted sites and organizations
    that switched the Cameras module off (disabling a module stops its polling).

    The health poll (every minute) and the alert ingest (every 30 s) build a
    HikvisionAdapter for whatever NVR they are handed, but onboarding records ONVIF and
    other vendors' recorders too. Every such NVR was sent ISAPI requests with its stored
    login twice a minute, failing each time (``polled_over_isapi``).
    """
    from app.modules.cameras.service import polled_over_isapi
    from app.modules.poll_gate import orgs_with_module_disabled, site_not_deleted

    rows = await session.execute(
        select(
            nvr_model.id, nvr_model.organization_id, nvr_model.device_type, nvr_model.vendor
        ).where(nvr_model.deleted_at.is_(None), site_not_deleted(nvr_model.site_id))
    )
    polled = [row for row in rows.all() if polled_over_isapi(row)]
    orgs = {row.organization_id for row in polled}
    disabled = await orgs_with_module_disabled(session, "cameras", orgs)
    return [row.id for row in polled if row.organization_id not in disabled]


def _isapi_standalone_cameras(camera_model: Any) -> Any:
    """The cameras with no NVR that speak Hikvision ISAPI, with a saved login: the type
    says so, or a row without one names Hikvision as its vendor (as the camera API's
    ``_is_hikvision_camera`` reads it)."""
    hikvision = or_(
        func.lower(camera_model.device_type) == "hikvision",
        and_(
            camera_model.device_type.is_(None),
            func.lower(camera_model.vendor).contains("hikvision"),
        ),
    )
    return and_(
        camera_model.nvr_id.is_(None),
        camera_model.deleted_at.is_(None),
        camera_model.username.isnot(None),
        camera_model.password_encrypted.isnot(None),
        hikvision,
    )


async def _polled_standalone_camera_ids(session: Any, camera_model: Any) -> list[Any]:
    """The standalone ISAPI cameras the health poll reads, minus deleted sites and
    organizations that switched the Cameras module off."""
    from app.modules.poll_gate import orgs_with_module_disabled, site_not_deleted

    rows = (
        await session.execute(
            select(camera_model.id, camera_model.organization_id).where(
                _isapi_standalone_cameras(camera_model), site_not_deleted(camera_model.site_id)
            )
        )
    ).all()
    disabled = await orgs_with_module_disabled(session, "cameras", {org for _, org in rows})
    return [camera_id for camera_id, org in rows if org not in disabled]


logger = logging.getLogger(__name__)


# =========================================================================
# Stored-host guard
# =========================================================================


async def _pinned_nvr_host(nvr: Any) -> tuple[str | None, str | None]:
    """``(address, None)`` when the stored NVR login may be sent, else ``(None, reason)``.

    ``address`` is the IP the check accepted; connect to it, not to
    ``nvr.ip_address``, which the transport would resolve again (DNS
    rebinding). The reason is already logged. Every task below pastes the stored
    host into an ISAPI or RTSP URL with the stored login, and the endpoint-side
    host check covers only what those endpoints write: a row stored before that
    check was tightened, or written by another path, would be used unchecked.
    Runs the shared point-of-use check (app/modules/cameras/host_guard.py) in a
    thread because it resolves DNS.
    """
    from app.modules.cameras.host_guard import CameraHostRefused, check_stored_camera_host

    try:
        address = await asyncio.to_thread(check_stored_camera_host, nvr.ip_address)
    except CameraHostRefused as exc:
        logger.warning("Device %s not contacted, its stored host is refused: %s", nvr.id, exc)
        return None, str(exc)
    return address, None


# =========================================================================
# Camera Health Polling
# =========================================================================


async def _poll_single_nvr_health(nvr_id: UUID) -> dict[str, Any]:
    """
    Poll the cameras behind one NVR: health snapshots, and current status.

    1) ``get_channel_status_list()``: the recorder's online/offline answer for
       every channel. This is the health signal.
    2) ``get_channel_track_info(channel)`` per camera: bitrate, frame rate and
       codec when the recorder allows it (some answer HTTP 403; the camera's
       online/offline reading is kept, and the refusal is logged once).
    3) One write: a ``CameraHealthSnapshot`` per camera the recorder reported,
       each camera's status and last seen, and the recorder's; status events
       (``camera.status.offline`` / ``online``) after the commit.

    The database is read first and written afterwards in a short transaction;
    no transaction is open while the recorder answers.
    """
    from app.adapters.hikvision.adapter import HikvisionAdapter
    from app.core.crypto import decrypt_credential
    from app.core.device_breaker import nvr_breaker, nvr_key
    from app.core.device_poll import BREAKER_OPEN, device_poll
    from app.core.device_slot import nvr_slot_key
    from app.modules.cameras.models import NVR as NVRModel
    from app.modules.cameras.models import Camera

    saved = 0
    errors = 0

    # 1) Read the NVR; leaving the block ends the transaction.
    async with AsyncSessionLocal() as session:
        nvr = await session.get(NVRModel, nvr_id)
    if not nvr:
        return {"nvr_id": str(nvr_id), "error": "NVR not found"}
    if not nvr.username or not nvr.password_encrypted:
        return {"nvr_id": str(nvr_id), "error": "NVR has no credentials"}
    address, refused = await _pinned_nvr_host(nvr)
    if address is None:
        return {
            "nvr_id": str(nvr_id),
            "error": "NVR host refused",
            "saved": 0,
            "errors": 1,
            "unread": await _record_unread_recorder(nvr_id, nvr.organization_id),
        }

    password = decrypt_credential(nvr.password_encrypted)
    adapter = HikvisionAdapter(
        host=address,
        username=nvr.username,
        password=password,
        port=nvr.port,
    )

    # 2) Talk to the recorder. The NVR's shared breaker and its device slot
    # (cameras are polled through it): a recorder that stopped answering is
    # probed by one poller, and one the alert ingest or a UI read is talking
    # to is waited for briefly (_HEALTH_TURN_WAIT_S: the ingest's listen lines up
    # with this poll on every cycle), then left for the next cycle.
    readings: list[dict[str, Any]] = []
    async with device_poll(
        slot_key=nvr_slot_key(nvr),
        breaker=nvr_breaker,
        breaker_key=nvr_key(nvr.id),
        holder="camera health poll",
        wait=_HEALTH_TURN_WAIT_S,
    ) as turn:
        if turn.skipped:
            skipped: dict[str, Any] = {
                "nvr_id": str(nvr_id),
                "skipped": True,
                "reason": turn.reason,
            }
            # An open breaker is a recorder that kept failing: its lost polls are
            # recorded. A turn left because another reader held the recorder is not
            # tied to an outage, and adds nothing.
            if turn.skip_kind == BREAKER_OPEN:
                skipped["unread"] = await _record_unread_recorder(
                    nvr_id, nvr.organization_id, unreachable=True
                )
            return skipped
        # Which cameras to read, in a transaction that ends before the first
        # request to the recorder.
        async with AsyncSessionLocal() as session:
            cameras = [
                (cam_id, channel_id or 1)
                for cam_id, channel_id in (
                    await session.execute(
                        select(Camera.id, Camera.channel_id).where(
                            Camera.nvr_id == nvr_id,
                            Camera.deleted_at.is_(None),
                        )
                    )
                ).all()
            ]
        details_refused: list[str] = []
        status_by_camera: dict[Any, bool] = {}
        try:
            await adapter.connect()

            # The recorder's own online/offline answer for every channel. This
            # is the health signal; the stream details below are extra.
            channel_status_list = await adapter.get_channel_status_list()
            online_map: dict[int, bool] = {}
            for ch in channel_status_list:
                ch_id = ch.get("id")
                # An entry that says neither online nor offline (no ``<online>``) is
                # left out, as an unreported channel is: read as offline, it marked the
                # camera offline and counted as downtime nobody saw (gate 08 follow-up).
                reported = ch.get("online_reported", isinstance(ch.get("online"), bool))
                if ch_id is not None and reported:
                    online_map[ch_id] = bool(ch.get("online", False))

            for cam_id, channel in cameras:
                main_track: dict[str, Any] = {}
                got_details = False
                try:
                    track_info = await adapter.get_channel_track_info(channel=channel)
                    if "error" in track_info:
                        # A recorder can refuse stream details (HTTP 403 when
                        # its account lacks the right) while still reporting the
                        # channel online: keep the online/offline reading.
                        details_refused.append(str(track_info["error"]))
                        errors += 1
                    else:
                        tracks = track_info.get("tracks", [])
                        main_track = tracks[0] if tracks else {}
                        got_details = True
                except Exception as exc:
                    logger.warning(
                        "Health poll failed for camera %s (ch %s): %s",
                        cam_id,
                        channel,
                        exc,
                    )
                    errors += 1
                reported = channel in online_map
                if reported:
                    status_by_camera[cam_id] = online_map[channel]
                elif not got_details:
                    continue
                # A channel the status list did not report (the list was refused,
                # timed out or omitted it) keeps its stream details, its status is
                # left unchanged, and its snapshot says nothing of it (null): recorded
                # as online, it counted as uptime that nobody saw (gate 08).
                readings.append(
                    {
                        "camera_id": cam_id,
                        "captured_at": datetime.now(UTC),
                        "bitrate_kbps": main_track.get("bitrate_kbps"),
                        "frame_rate": main_track.get("frame_rate"),
                        "codec": main_track.get("codec"),
                        "resolution_width": main_track.get("resolution_width"),
                        "resolution_height": main_track.get("resolution_height"),
                        "is_online": online_map[channel] if reported else None,
                    }
                )

        except Exception as exc:
            turn.failed(exc)
            # One failed poll leaves the recorder's status as it was, and so does a
            # refused login: neither shows that the recorder is down. The breaker's
            # probe does, it is the next try after three without an answer.
            logger.error("Failed to poll NVR %s: %s", nvr_id, exc)
            return {
                "nvr_id": str(nvr_id),
                "error": "Health poll failed",
                "saved": 0,
                "errors": 1,
                "unread": await _record_unread_recorder(
                    nvr_id,
                    nvr.organization_id,
                    unreachable=turn.probe and turn.failure is not None,
                ),
            }
        finally:
            await adapter.disconnect()

    if details_refused:
        _log_refused_details_once(nvr_id, details_refused, len(cameras))

    # 3) Write: one short transaction for the snapshots, the cameras' status and
    # last seen, and the recorder's own; status events after it commits.
    changed = await _record_camera_health(nvr_id, nvr.organization_id, readings, status_by_camera)
    saved = len(readings)
    online = sum(1 for value in status_by_camera.values() if value)
    return {
        "nvr_id": str(nvr_id),
        "saved": saved,
        "errors": errors,
        "online": online,
        "offline": len(status_by_camera) - online,
        "status_changes": changed,
    }


#: (NVR, error) pairs already logged by this process: a recorder that refuses
#: stream details does so on every poll, so it is logged once, not every cycle.
_REFUSED_LOGGED: set[tuple[str, str]] = set()


def _log_refused_details_once(nvr_id: UUID, refused: list[str], total: int) -> None:
    first = refused[0]
    key = (str(nvr_id), first)
    level = logging.DEBUG if key in _REFUSED_LOGGED else logging.WARNING
    _REFUSED_LOGGED.add(key)
    logger.log(
        level,
        "NVR %s refused stream details for %d of %d cameras (%s); their online and "
        "offline state is still recorded. Give the NVR account the right to read "
        "stream parameters to get bitrate, frame rate and codec too.",
        nvr_id,
        len(refused),
        total,
        first,
    )


async def _record_camera_health(
    nvr_id: UUID,
    organization_id: Any,
    readings: list[dict[str, Any]],
    online_by_camera: dict[Any, bool],
) -> int:
    """Store the snapshots and bring each camera's status and last seen, and the
    recorder's, in line with this poll. Returns the number of status changes.

    A camera the recorder reports online gets ``last_seen`` now, and goes back
    to "online" from offline, error or unknown; one it reports offline goes
    "offline". "maintenance" is the operator's and is never changed here, and
    "recording" stays while the camera is online. A camera that went offline with its
    recorder, and that the recorder never reports, comes back with it. Status events are
    published after the commit, through the same helper the status endpoint uses.
    """
    from app.modules.cameras.models import NVR as NVRModel
    from app.modules.cameras.models import Camera, CameraHealthSnapshot
    from app.modules.cameras.service import publish_camera_status_change

    now = datetime.now(UTC)
    transitions: list[tuple[Any, str | None]] = []
    async with AsyncSessionLocal() as session:
        for reading in readings:
            session.add(CameraHealthSnapshot(organization_id=organization_id, **reading))
        # The recorder first, then its cameras: the NVR sync locks them in that
        # order, and the other order deadlocked the two (12-19 review).
        nvr = await session.get(NVRModel, nvr_id, with_for_update=True)
        kept = dict(nvr.settings or {}) if nvr is not None else {}
        taken_down: dict[str, str] = kept.pop(_WENT_WITH_RECORDER, None) or {}
        if online_by_camera or taken_down:
            cameras = (
                (
                    await session.execute(
                        # Locked for this short write, so an operator's change made
                        # meanwhile (maintenance, for one) is read, not overwritten.
                        select(Camera)
                        .where(
                            Camera.id.in_({*online_by_camera, *map(UUID, taken_down)}),
                            Camera.deleted_at.is_(None),
                        )
                        .with_for_update()
                    )
                )
                .scalars()
                .all()
            )
            for camera in cameras:
                previous = camera.status
                if camera.id not in online_by_camera:
                    if previous == "offline" and camera.nvr_id == nvr_id:
                        camera.status = taken_down[str(camera.id)]
                        transitions.append((camera, previous))
                    continue
                if previous == "maintenance":
                    if online_by_camera[camera.id]:
                        camera.last_seen = now
                    continue
                if online_by_camera[camera.id]:
                    camera.last_seen = now
                    if previous in (None, "offline", "error", "unknown"):
                        camera.status = "online"
                elif previous != "offline":
                    camera.status = "offline"
                if camera.status != previous:
                    transitions.append((camera, previous))
        if nvr is not None:
            nvr.last_seen = now
            if taken_down:
                nvr.settings = kept
            if nvr.status != "maintenance":
                nvr.status = "online"
        await session.commit()
    for changed_camera, status_before in transitions:
        await publish_camera_status_change(changed_camera, status_before)
    return len(transitions)


#: In a recorder's settings while it is offline: the cameras that went offline with it
#: although it never says how they are, with the status each had (camera id: status).
_WENT_WITH_RECORDER = "cameras_offline_with_recorder"


def _recorder_gone(nvr: Any, now: datetime) -> bool:
    """Whether a recorder that does not answer has been silent for long enough to say it
    is offline: as long as the device list's stale sweep waits, and past one missed poll.
    One already offline, or in maintenance, is not said again."""
    from app.services.device_sync import DEVICE_STALE_AFTER

    if nvr.deleted_at is not None or nvr.status in ("offline", "maintenance"):
        return False
    heard: datetime = nvr.last_seen or nvr.created_at
    return now - heard > max(DEVICE_STALE_AFTER, _standalone_offline_grace())


def _take_down(nvr: Any, cameras: list[Any]) -> list[tuple[Any, str]]:
    """Set a silent recorder and the cameras behind it offline (E1467). Returns each
    camera that changed, with the status it had. One whose status was not known, or
    that is in error or maintenance, is left alone."""
    from app.services.device_sync import DEVICE_STALE_AFTER

    nvr.status = "offline"
    changed: list[tuple[Any, str]] = []
    unreported: dict[str, str] = {}
    for camera in cameras:
        if camera.status not in ("online", "recording"):
            continue
        # The recorder's own word brings a camera back. One it never reported (a refused
        # channel list, an analog recorder) would stay offline for good: it is remembered.
        if (
            nvr.last_seen is None
            or camera.last_seen is None
            or camera.last_seen < nvr.last_seen - DEVICE_STALE_AFTER
        ):
            unreported[str(camera.id)] = camera.status
        changed.append((camera, camera.status))
        camera.status = "offline"
    if unreported:
        kept = dict(nvr.settings or {})
        nvr.settings = {
            **kept,
            _WENT_WITH_RECORDER: {**(kept.get(_WENT_WITH_RECORDER) or {}), **unreported},
        }
    return changed


async def _record_unread_recorder(
    nvr_id: UUID, organization_id: Any, *, unreachable: bool = False
) -> int:
    """A snapshot with no reading (``is_online`` null) for each camera behind a recorder
    this poll could not read: a refused host, a failed login or connection, an open
    breaker. Returns how many were stored.

    The polls an outage cost used to leave nothing, so the SLA and the daily report
    measured uptime over the snapshots taken before it, and a recorder down for most of a
    window still showed its full uptime (gate 08 follow-up). As unknown snapshots they
    count against coverage, and the history shows no data for them. The cameras' and the
    recorder's status are left as they were, unless the recorder is ``unreachable`` (it
    did not answer several polls in a row) and has been silent for 30 minutes: it then
    goes offline with its cameras, once. A dead recorder used to stay online for good
    (E1467). Best effort: a database that does not take them is logged, and the poll's
    own result stands."""
    from app.modules.cameras.models import NVR as NVRModel
    from app.modules.cameras.models import Camera, CameraHealthSnapshot
    from app.modules.cameras.service import publish_camera_status_change

    changed: list[tuple[Any, str]] = []
    try:
        async with AsyncSessionLocal() as session:
            now = datetime.now(UTC)
            nvr = None
            if unreachable:
                # The recorder first, then its cameras: see _record_camera_health.
                nvr = await session.get(NVRModel, nvr_id, with_for_update=True)
            gone = nvr is not None and _recorder_gone(nvr, now)
            behind_it = select(Camera).where(
                Camera.nvr_id == nvr_id,
                Camera.deleted_at.is_(None),
            )
            if gone:
                behind_it = behind_it.with_for_update()
            cameras = list((await session.execute(behind_it)).scalars().all())
            for camera in cameras:
                session.add(
                    CameraHealthSnapshot(
                        organization_id=organization_id,
                        camera_id=camera.id,
                        captured_at=now,
                        is_online=None,
                    )
                )
            if gone:
                changed = _take_down(nvr, cameras)
            await session.commit()
    except Exception as exc:  # noqa: BLE001 (best effort, see above)
        logger.warning("NVR %s: the polls it missed were not recorded: %s", nvr_id, exc)
        return 0
    if gone:
        logger.warning(
            "NVR %s has not answered for a while: it is offline, with %d of its cameras",
            nvr_id,
            len(changed),
        )
    for changed_camera, status_before in changed:
        await publish_camera_status_change(changed_camera, status_before)
    return len(cameras)


#: A standalone camera that does not answer goes offline at the second poll in a row
#: that cannot reach it (its last answer is then over one and a half intervals old), so
#: one lost poll does not flap it.
def _standalone_offline_grace() -> timedelta:
    from app.core.config import settings

    return timedelta(seconds=1.5 * settings.CAMERA_HEALTH_INTERVAL_SECONDS)


#: The device facts a standalone camera's deviceInfo answers, with each column's size.
_CAMERA_FACTS = (
    ("model", "model", 100),
    ("firmware_version", "firmware", 50),
    ("serial_number", "serial", 100),
    ("mac_address", "macAddress", 17),
)


def _camera_unreachable(exc: BaseException) -> bool:
    """Whether a failed ISAPI connect means the camera did not answer at all. A refused
    login or an HTTP error is the camera answering: its status is left alone."""
    import httpx

    from app.adapters.exceptions import AdapterAuthenticationError

    if isinstance(exc, AdapterAuthenticationError):
        return False
    cause = exc.__cause__ or exc.__context__
    return isinstance(exc, httpx.TransportError | OSError | TimeoutError) or isinstance(
        cause, httpx.TransportError | OSError | TimeoutError
    )


#: How long a camera health poll waits for its camera's (or recorder's) turn before it
#: skips. The alert ingest holds that turn for one alert-stream listen (about 5 s, see
#: ``HikvisionAdapter.EVENT_STATE_WINDOW_S``) every CAMERA_ALERT_POLL_INTERVAL_SECONDS,
#: and both are interval schedules the same beat starts: with the defaults (300 s and
#: 30 s) every health poll fires at the same tick as an ingest. A poll that skipped a
#: busy turn lost to the ingest every time, so the lab cameras' status, last seen,
#: firmware and PTZ controls were never refreshed by the schedule (2026-12-09).
_HEALTH_TURN_WAIT_S = 15.0


async def _poll_standalone_camera_health(camera_id: UUID) -> dict[str, Any]:
    """Read one camera that has no NVR: its ISAPI deviceInfo, and its status from it.

    Only cameras behind an NVR were ever polled (the recorder's channel list), so a
    camera added on its own stayed "unknown" with no last seen, model or firmware, and
    its live view never started, because the page opens the stream only for an online
    camera (both lab cameras, 2026-12-08 and 09). It answers: online, last seen now, and
    the model, firmware, serial and MAC it reports. It does not answer: offline once past
    the grace. It refuses the login or answers an error: the status is left alone.

    Every poll leaves a health snapshot, the series the camera's SLA and the daily report
    measure uptime over (only the recorder path wrote them, so a standalone camera's SLA
    never measured anything, baseline review B15): online when it answered, offline when
    it did not, and unknown (null) when it could not be read (a refused login, an error
    answer, a refused host, an open breaker), as for a recorder this poll could not read.
    """
    from app.adapters.hikvision.adapter import HikvisionAdapter
    from app.core.crypto import decrypt_credential
    from app.core.device_breaker import camera_key, nvr_breaker
    from app.core.device_poll import BREAKER_OPEN, device_poll
    from app.core.device_slot import host_slot_key
    from app.modules.cameras.models import Camera
    from app.modules.cameras.service import camera_web_port

    async with AsyncSessionLocal() as session:
        camera = await session.get(Camera, camera_id)
    if camera is None or camera.deleted_at is not None:
        return {"camera_id": str(camera_id), "error": "Camera not found"}
    if not camera.username or not camera.password_encrypted:
        return {"camera_id": str(camera_id), "error": "Camera has no credentials"}
    address, _refused = await _pinned_nvr_host(camera)
    if address is None:
        await _record_standalone_camera(camera_id, None, {})
        return {"camera_id": str(camera_id), "error": "Camera host refused", "errors": 1}

    port = camera_web_port(camera, None, "hikvision")
    adapter = HikvisionAdapter(
        host=address,
        username=camera.username,
        password=decrypt_credential(camera.password_encrypted),
        port=port,
    )
    reachable: bool | None = None
    info: dict[str, str] = {}
    ptz: dict[str, bool] | None = None
    # The camera's turn, the same key a page's live read of it takes.
    async with device_poll(
        slot_key=host_slot_key(camera.ip_address, fallback=f"camera:{camera.id}"),
        breaker=nvr_breaker,
        breaker_key=camera_key(camera.id),
        holder="camera health poll",
        wait=_HEALTH_TURN_WAIT_S,
    ) as turn:
        if turn.skipped:
            # An open breaker is a camera that kept failing: its lost polls are recorded.
            # A turn left because another reader held the camera adds nothing.
            if turn.skip_kind == BREAKER_OPEN:
                await _record_standalone_camera(camera_id, None, {}, unreachable=True)
            return {"camera_id": str(camera_id), "skipped": True, "reason": turn.reason}
        try:
            await adapter.connect()
            info = dict(adapter.device_info or {})
            reachable = True
            if _ptz_controls_due(camera, info):
                try:
                    ptz = await adapter.get_ptz_controls(info.get("model") or camera.model)
                except Exception as exc:  # the camera answered; its PTZ read is extra
                    logger.warning(
                        "PTZ read of camera %s failed: %s", camera_id, type(exc).__name__
                    )
        except Exception as exc:
            turn.failed(exc)
            if _camera_unreachable(exc):
                reachable = False
            logger.warning("Health poll of camera %s failed: %s", camera_id, type(exc).__name__)
        finally:
            await adapter.disconnect()

    changed = await _record_standalone_camera(camera_id, reachable, info, ptz)
    return {
        "camera_id": str(camera_id),
        "online": reachable is True,
        "errors": 0 if reachable else 1,
        "status_changes": int(changed),
    }


def _ptz_controls_due(camera: Any, info: dict[str, str]) -> bool:
    """Whether a standalone camera's PTZ controls are read on this poll: once, and again
    after its firmware changes (two requests; the answer does not change in between)."""
    settings = camera.settings if isinstance(camera.settings, dict) else {}
    firmware = (info.get("firmware") or camera.firmware_version or "").strip()
    return "ptz_controls" not in settings or settings.get("ptz_controls_firmware") != firmware


async def _record_standalone_camera(
    camera_id: UUID,
    reachable: bool | None,
    info: dict[str, str],
    ptz: dict[str, bool] | None = None,
    *,
    unreachable: bool = False,
) -> bool:
    """Write one standalone camera's poll in a short transaction; True when its status
    changed (the status event is published after the commit). "maintenance" is the
    operator's and is never changed, and "recording" stays while the camera answers.
    ``reachable`` None (the camera could not be read) leaves the status as it was and
    records an unknown snapshot. With ``unreachable`` (polls are paused because it did
    not answer several in a row) it still goes offline once past the grace: the alert
    ingest opens that pause within two minutes, and the camera stayed online (E1467)."""
    from app.modules.cameras.models import Camera, CameraHealthSnapshot
    from app.modules.cameras.service import publish_camera_status_change

    now = datetime.now(UTC)
    async with AsyncSessionLocal() as session:
        camera = (
            await session.execute(
                select(Camera)
                .where(Camera.id == camera_id, Camera.deleted_at.is_(None))
                .with_for_update()
            )
        ).scalar_one_or_none()
        if camera is None:
            return False
        # What this poll measured, for the SLA and the daily report (baseline review B15).
        session.add(
            CameraHealthSnapshot(
                organization_id=camera.organization_id,
                camera_id=camera.id,
                captured_at=now,
                is_online=reachable,
            )
        )
        if reachable is None and not unreachable:
            await session.commit()
            return False
        previous = camera.status
        if reachable:
            camera.last_seen = now
            for column, key, size in _CAMERA_FACTS:
                value = (info.get(key) or "").strip()
                if value:
                    setattr(camera, column, value[:size])
            if not camera.device_type:
                # It answered ISAPI with its login: the camera page's Hikvision tabs
                # key on this column (rows made through the API carried none).
                camera.device_type = "hikvision"
            if ptz is not None:
                # The reply's ptz_controls (CameraResponse). has_ptz is left as it is:
                # the UI keys its PTZ controls on ptz_controls first.
                firmware = (info.get("firmware") or camera.firmware_version or "").strip()
                camera.settings = {
                    **(camera.settings if isinstance(camera.settings, dict) else {}),
                    "ptz_controls": dict(ptz),
                    "ptz_controls_firmware": firmware,
                }
            if previous in (None, "offline", "error", "unknown"):
                camera.status = "online"
        elif previous not in ("maintenance", "offline"):
            seen = camera.last_seen
            if seen is None or now - seen > _standalone_offline_grace():
                camera.status = "offline"
        changed = camera.status != previous
        await session.commit()
    if changed:
        await publish_camera_status_change(camera, previous)
    return changed


async def _poll_all_camera_health() -> dict[str, Any]:
    """
    Iterate every NVR and poll health for all attached cameras, then every camera
    that has no NVR.
    """
    from app.modules.cameras.models import NVR as NVRModel
    from app.modules.cameras.models import Camera

    async with AsyncSessionLocal() as session:
        nvr_ids = await _polled_nvr_ids(session, NVRModel)
        standalone_ids = await _polled_standalone_camera_ids(session, Camera)

    # Poll NVRs concurrently (bounded to avoid overload)
    sem = asyncio.Semaphore(4)

    async def _bounded_poll(nid: UUID) -> dict[str, Any]:
        async with sem:
            try:
                return await _poll_single_nvr_health(nid)
            except Exception as exc:
                logger.error("Health poll error for NVR %s: %s", nid, exc)
                return {"nvr_id": str(nid), "error": "Health poll failed", "saved": 0, "errors": 1}

    results = await asyncio.gather(
        *[_bounded_poll(nid) for nid in nvr_ids],
        return_exceptions=True,
    )

    # Log any unexpected exceptions from gather
    for i, r in enumerate(results):
        if isinstance(r, Exception):
            logger.error("Unexpected error polling NVR %s: %s", nvr_ids[i], r)
            results[i] = {
                "nvr_id": str(nvr_ids[i]),
                "error": "Unexpected poll failure",
                "saved": 0,
                "errors": 1,
            }

    async def _bounded_camera_poll(cid: UUID) -> dict[str, Any]:
        async with sem:
            try:
                return await _poll_standalone_camera_health(cid)
            except Exception as exc:
                logger.error("Health poll error for camera %s: %s", cid, exc)
                return {"camera_id": str(cid), "error": "Health poll failed", "errors": 1}

    camera_results = await asyncio.gather(*[_bounded_camera_poll(cid) for cid in standalone_ids])

    total_saved = sum(r.get("saved", 0) for r in results if isinstance(r, dict))
    total_errors = sum(r.get("errors", 0) for r in results if isinstance(r, dict))
    total_errors += sum(r.get("errors", 0) for r in camera_results)
    logger.info(
        "Camera health poll complete: %d NVRs, %d standalone cameras, %d snapshots saved, "
        "%d errors",
        len(nvr_ids),
        len(standalone_ids),
        total_saved,
        total_errors,
    )
    return {
        "nvrs_polled": len(nvr_ids),
        "cameras_polled": len(standalone_ids),
        "snapshots_saved": total_saved,
        "errors": total_errors,
        "details": results,
        "camera_details": camera_results,
    }


@celery_app.task(  # type: ignore[untyped-decorator]
    name="cameras.poll_camera_health",
    bind=True,
    max_retries=1,
    soft_time_limit=120,
    time_limit=180,
)
@async_task
async def poll_camera_health(self: Any) -> dict[str, Any]:
    """
    Periodic task: poll health metrics for all NVR-attached cameras.
    Runs every 60 seconds via beat_schedule.
    """
    return await _poll_all_camera_health()


# =========================================================================
# Health Snapshot Cleanup
# =========================================================================


async def _cleanup_old_health_snapshots(max_age_hours: int = 72) -> int:
    """Delete health snapshots older than ``max_age_hours``."""
    from datetime import timedelta

    from sqlalchemy import delete

    from app.modules.cameras.models import CameraHealthSnapshot

    cutoff = datetime.now(UTC) - timedelta(hours=max_age_hours)

    async with AsyncSessionLocal() as session:
        result = await session.execute(
            delete(CameraHealthSnapshot).where(
                CameraHealthSnapshot.captured_at < cutoff,
            )
        )
        await session.commit()
        deleted: int = result.rowcount  # type: ignore[attr-defined]
        logger.info("Cleaned up %d old health snapshots (older than %dh)", deleted, max_age_hours)
        return deleted


@celery_app.task(  # type: ignore[untyped-decorator]
    name="cameras.cleanup_health_snapshots",
    bind=True,
    max_retries=1,
    soft_time_limit=60,
    time_limit=120,
)
@async_task
async def cleanup_health_snapshots(self: Any) -> dict[str, Any]:
    """Remove health snapshots older than 72 hours (daily)."""
    deleted = await _cleanup_old_health_snapshots(max_age_hours=72)
    return {"deleted": deleted}


async def _cleanup_old_camera_events(max_age_days: int = 90) -> int:
    """Delete camera events older than ``max_age_days``.

    The cameras.camera_events table grows unbounded as NVRs stream alerts; the
    platform-level cleanup_old_events task only prunes the analytics EventRecord
    table, not this one. Bound it here (default 90d retention) to avoid Postgres
    bloat and to satisfy data-minimisation requirements.
    """
    from datetime import timedelta

    from sqlalchemy import delete

    from app.modules.cameras.models import CameraEvent

    cutoff = datetime.now(UTC) - timedelta(days=max_age_days)

    async with AsyncSessionLocal() as session:
        result = await session.execute(delete(CameraEvent).where(CameraEvent.timestamp < cutoff))
        await session.commit()
        deleted: int = result.rowcount  # type: ignore[attr-defined]
        logger.info("Cleaned up %d camera events older than %dd", deleted, max_age_days)
        return deleted


@celery_app.task(  # type: ignore[untyped-decorator]
    name="cameras.cleanup_camera_events",
    bind=True,
    max_retries=1,
    soft_time_limit=120,
    time_limit=180,
)
@async_task
async def cleanup_camera_events(self: Any) -> dict[str, Any]:
    """Remove camera events older than the retention window (daily)."""
    from app.core.config import settings

    days = int(getattr(settings, "CAMERA_EVENT_RETENTION_DAYS", 90) or 90)
    deleted = await _cleanup_old_camera_events(max_age_days=days)
    return {"deleted": deleted}


# =========================================================================
# Evidence Archive (legal hold) — copy a clip off the NVR to durable storage
# =========================================================================

# A clip may start at the recorder's keyframe after the window opens and lose a
# frame or two at the end, so it may fall short of the window by a little: 10%
# of the window, at least 2 s (a keyframe interval) and at most 10 s. The
# larger of 10 s and 5% (the first 26.11.3 candidate) let a 15 s hold seal 6 s.
_COVERAGE_SHORTFALL_MIN_SECONDS = 2.0
_COVERAGE_SHORTFALL_MAX_SECONDS = 10.0
_COVERAGE_SHORTFALL_FRACTION = 0.10
# Consecutive frames further apart than this are a gap in the recording, not
# video: even a 1 fps stream has a frame every second.
_COVERAGE_MAX_FRAME_GAP_SECONDS = 3.0


async def _clip_frame_times(path: str) -> list[float] | None:
    """The timestamp of every video packet in a clip, in order.

    None when the clip could not be measured: ffprobe failed, timed out, or
    found fewer than two video packets. An original MPEG-PS export, which this
    FFmpeg does not read, is measured by :func:`_mpeg_ps_covered_seconds`.
    """
    try:
        proc = await asyncio.create_subprocess_exec(
            "ffprobe",
            "-v",
            "error",
            "-select_streams",
            "v:0",
            "-show_entries",
            "packet=pts_time",
            "-of",
            "csv=p=0",
            path,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=300)
    except (OSError, TimeoutError):
        return None
    times = []
    for line in out.decode("ascii", "replace").splitlines():
        with contextlib.suppress(ValueError):
            times.append(float(line.strip().rstrip(",")))
    if proc.returncode != 0 or len(times) < 2:
        return None
    return sorted(times)


def _scr_seconds(header: bytes) -> float | None:
    """The system clock reference of an MPEG-2 pack header (the 10 bytes after
    its start code), in seconds; None when the bytes are not one."""
    if len(header) < 6:
        return None
    b0, b1, b2, b3, b4, b5 = header[:6]
    if b0 & 0xC0 != 0x40 or not (b0 & 0x04 and b2 & 0x04 and b4 & 0x04 and b5 & 0x01):
        return None
    base = (
        ((b0 >> 3) & 0x07) << 30
        | (b0 & 0x03) << 28
        | b1 << 20
        | ((b2 >> 3) & 0x1F) << 15
        | (b2 & 0x03) << 13
        | b3 << 5
        | (b4 >> 3) & 0x1F
    )
    return base / 90000.0


def _mpeg_ps_covered_seconds(path: str) -> float | None:
    """Seconds of video in an MPEG-2 program stream (older Hikvision exports).

    This FFmpeg does not read the format, so the clip is measured here. Every
    pack header carries the recorder's clock. A pack counts as video when a
    valid video packet (a well-formed MPEG-2 PES header, its timestamp checked
    when it has one) starts inside it; seconds between consecutive video packs
    count when they are no further apart than a frame gap, so interleaved
    audio packs neither add nor break coverage. None when the file holds no
    timestamped video, so a truncated, zero-filled or corrupt export fails the
    hold like any other (found in review of 26.11.3).
    """
    covered = 0.0
    previous_video: float | None = None
    current: float | None = None  # clock of the pack being read
    current_has_video = False
    timestamped_video = False

    def close_pack() -> None:
        nonlocal covered, previous_video
        if current is None or not current_has_video:
            return
        if (
            previous_video is not None
            and 0 <= current - previous_video <= _COVERAGE_MAX_FRAME_GAP_SECONDS
        ):
            covered += current - previous_video
        previous_video = current

    # Bytes needed after a start code to read a pack header (14) or a PES
    # header with its timestamp (14).
    needed = 14
    tail = b""
    try:
        with open(path, "rb") as clip:
            while True:
                chunk = clip.read(1 << 20)
                data = tail + chunk
                last = not chunk
                limit = len(data) if last else max(0, len(data) - needed)
                position = 0
                while position < limit:
                    found = data.find(b"\x00\x00\x01", position, limit + 3)
                    if found == -1 or found >= limit:
                        break
                    kind = data[found + 3] if found + 3 < len(data) else -1
                    if kind == 0xBA:
                        clock = _scr_seconds(data[found + 4 : found + 14])
                        if clock is not None:
                            close_pack()
                            current, current_has_video = clock, False
                    elif 0xE0 <= kind <= 0xEF and current is not None:
                        pes = _video_pes_header(data[found : found + 14])
                        if pes is not None:
                            current_has_video = True
                            timestamped_video = timestamped_video or pes
                    position = found + 3
                if last:
                    break
                tail = data[max(position, limit) :]
    except OSError:
        return None
    close_pack()
    if not timestamped_video or previous_video is None:
        return None
    return covered


def _video_pes_header(header: bytes) -> bool | None:
    """Check the MPEG-2 PES header at the start of ``header`` (from its start
    code): None when it is not one, else whether it carries a valid PTS."""
    if len(header) < 9 or header[6] & 0xC0 != 0x80:
        return None
    flags, header_length = header[7], header[8]
    if not flags & 0x80:
        return False
    if header_length < 5 or len(header) < 14:
        return None
    pts = header[9:14]
    if pts[0] & 0xE1 not in (0x21, 0x31) or not (pts[2] & 0x01 and pts[4] & 0x01):
        return None
    return True


def _covered_seconds(times: list[float]) -> float:
    """Seconds of video, not counting gaps between frames longer than a gap."""
    return sum(
        later - earlier
        for earlier, later in zip(times, times[1:], strict=False)
        if later - earlier <= _COVERAGE_MAX_FRAME_GAP_SECONDS
    )


def _allowed_shortfall(requested: float) -> float:
    # Never more than half the window: at 2 s minimum a 2 s hold would
    # otherwise have needed no video at all.
    return min(
        _COVERAGE_SHORTFALL_MAX_SECONDS,
        max(_COVERAGE_SHORTFALL_MIN_SECONDS, requested * _COVERAGE_SHORTFALL_FRACTION),
        requested / 2,
    )


async def _require_window_coverage(
    path: str, start: datetime, end: datetime, *, readable_required: bool = True
) -> bool:
    """Refuse to seal a watermarked clip that does not cover the requested window.

    FFmpeg ends a watermarked export with status 0 when the recorder simply
    stops sending, for example on a dropped connection, so the size of the file
    proves nothing: measure the video it holds. This checks how much video the
    clip holds, not the wall-clock times it shows: those come from the recorder.
    """
    requested = (end - start).total_seconds()
    times = await _clip_frame_times(path)
    covered = None if times is None else _covered_seconds(times)
    if covered is None and not readable_required:
        # An original export in MPEG-PS (older recorders), which this FFmpeg
        # does not read: measured from its pack clocks instead.
        covered = await asyncio.to_thread(_mpeg_ps_covered_seconds, path)
    if covered is None or covered < requested - _allowed_shortfall(requested):
        got = "an unreadable clip" if covered is None else f"{covered:.0f} s of video"
        raise RuntimeError(
            f"the export holds {got} for the requested {requested:.0f} s window "
            "(the recorder ended the stream early, or the window has gaps in its "
            "recording); nothing was sealed"
        )
    return True


#: The states a hold's export may start from. "ready" and "failed" are final: a message
#: delivered again for one of them must not touch its file.
_EVIDENCE_UNFINISHED = ("pending", "archiving")
#: How often the sweep looks for exports whose worker died (its beat entry), and so how
#: long the message it queues is worth starting.
_EVIDENCE_SWEEP_SECONDS = 600
#: An export that was tried again this long after it first started, and that no worker ever
#: finished, is given up: its worker dies each time, and a hold must not stay "archiving"
#: for good (the operator can neither download nor delete it).
_EVIDENCE_GIVE_UP_AFTER = timedelta(days=2)


#: How long the other jobs of a worker with one process may keep an export waiting.
_EVIDENCE_OTHERS_FIRST_SECONDS = 3600

#: The lock files of this worker's export slots. Empty: exports are not limited.
_export_slots: list[str] = []
#: A worker with one process: the queues whose waiting jobs go before its next export.
_queues_between: list[str] = []


@celeryd_after_setup.connect  # type: ignore[untyped-decorator]
def _leave_one_process_to_other_jobs(instance: Any, **_: Any) -> None:
    """Give the exports all of this worker's processes but one (E1205).

    An export takes up to four hours. On lite one worker runs everything, so two holds
    stopped the alerts, the notifications and the backups for as long. Celery sends this
    signal in the worker's main process, when it knows how many processes it starts and
    before it starts them, so each has the answer, also one that replaces another later.
    The names are this worker's own: another one on the same machine has its own slots.
    """
    from celery.concurrency.prefork import TaskPool

    processes = instance.min_concurrency if issubclass(instance.pool_cls, TaskPool) else 0
    name = os.path.join(tempfile.gettempdir(), f"freesdn-evidence-export-{os.getpid()}")
    # One process has to export too: its other jobs go in between.
    slots = max(processes - 1, 1) if processes else 0
    _export_slots[:] = [f"{name}-{number + 1}" for number in range(slots)]
    _queues_between[:] = sorted(instance.app.amqp.queues.consume_from) if processes == 1 else []


@contextlib.contextmanager
def _export_slot() -> Iterator[bool]:
    """Take an export slot of this worker for one run; False while all are taken.

    A lock like the claim below: the kernel drops it when its process ends, however it ends.
    """
    free = not _export_slots
    for path in _export_slots:
        try:
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        except OSError as exc:
            # The other jobs may have to wait, the footage may be overwritten meanwhile.
            logger.warning("Evidence exports are not limited: %s", exc.strerror)
            free = True
            break
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            continue
        try:
            yield True
        finally:
            os.close(fd)
        return
    yield free


def _last_export_ended() -> int:
    """When a worker with one process ended an export that the next one still has to let the
    other jobs go after; 0 when it has not. Not for longer than an hour: footage is
    overwritten, also while a worker cannot keep up with its other jobs."""
    if _queues_between:
        with contextlib.suppress(OSError):
            ended = os.stat(f"{_export_slots[0]}-ended").st_mtime_ns
            if time.time_ns() - ended < _EVIDENCE_OTHERS_FIRST_SECONDS * 10**9:
                return ended
    return 0


def _let_others_first(archive_id: UUID, ended: int, queues: list[str]) -> dict[str, Any]:
    """Send a hold to the end of each queue, one after the other: when it comes back, what
    waited there as the last export ``ended`` has had its turn."""
    lock = _evidence_path(archive_id, ".lock")
    with contextlib.suppress(OSError):
        # As for a hold without a slot; not again when its own runs are all there were.
        if os.stat(lock).st_mtime_ns < ended:
            os.utime(lock, ns=(ended, ended))
    archive_evidence.apply_async(
        args=[str(archive_id), ended, queues[1:]],
        queue=queues[0],
        expires=_EVIDENCE_SWEEP_SECONDS,
    )
    return {"archive_id": str(archive_id), "status": "waiting"}


class _EvidenceFolderError(Exception):
    """The evidence folder cannot be written, so no export can run."""


@dataclass
class _EvidenceClaim:
    """The right to export one hold. ``started_at`` is when the first run that has not
    finished took it, ``tried_at`` when the last one did; ``finished`` says that the hold
    reached a final state."""

    started_at: datetime
    tried_at: datetime
    finished: bool = False


def _evidence_path(archive_id: UUID, suffix: str) -> str:
    from app.core.config import settings

    return os.path.join(settings.EVIDENCE_DIR, f"{archive_id}{suffix}")


@contextlib.contextmanager
def _evidence_claim(archive_id: UUID) -> Iterator[_EvidenceClaim | None]:
    """Claim a hold for one run; None while another run has it.

    The claim is a lock on a file in the evidence folder, which every worker mounts. The
    kernel drops it when its process ends, however it ends, so a crashed worker leaves
    no claim behind, and nothing has to renew it for the four hours an export may take.
    (A PostgreSQL lock would not last that long: PgBouncer ends the idle transaction.)
    The file itself stays when its worker dies, and its age says when the export began;
    its access time says when a run last took it (``_note_the_try``).
    """
    path = _evidence_path(archive_id, ".lock")
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    except OSError as exc:
        raise _EvidenceFolderError(
            f"the evidence folder cannot be written ({exc.strerror})"
        ) from exc
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            held = os.fstat(fd)
            # A run that finished since the open removed the file: this lock guards
            # nothing the next run would see.
            mine = os.path.samestat(held, os.stat(path))
        except (BlockingIOError, FileNotFoundError):
            mine = False
        if not mine:
            yield None
            return
        claim = _EvidenceClaim(
            started_at=datetime.fromtimestamp(held.st_mtime, UTC),
            tried_at=datetime.fromtimestamp(held.st_atime, UTC),
        )
        try:
            yield claim
        finally:
            if claim.finished:
                with contextlib.suppress(OSError):
                    os.remove(path)
    finally:
        os.close(fd)


def _note_the_try(archive_id: UUID) -> None:
    """Say on the claim's file that a run begins now; its age stays that of the first run.

    With the age alone, a hold was given up for the days on which no worker ran, without
    another try (E1290)."""
    path = _evidence_path(archive_id, ".lock")
    with contextlib.suppress(OSError):
        os.utime(path, ns=(time.time_ns(), os.stat(path).st_mtime_ns))


async def _archive_evidence(archive_id: UUID, turn: int = 0) -> dict[str, Any]:
    """Export one legal hold when this worker has an export slot free (E1205).

    The slot comes before the claim, whose file says when the export began: a hold that
    only waits has none, and is not given up for its age. The sweep sends it again, and so
    does the export that ends, once its slot is free. On a worker with one process it lets
    the other jobs go first; ``turn`` is the end of the export after which it has done so.
    """
    try:
        with _export_slot() as free:
            if not free:
                # One that was cut off has the file. The time it may take to finish
                # (_EVIDENCE_GIVE_UP_AFTER) starts again: it could not be tried.
                with contextlib.suppress(OSError):
                    os.utime(_evidence_path(archive_id, ".lock"))
                logger.info("Evidence archive %s waits for another export to end", archive_id)
                return {"archive_id": str(archive_id), "status": "waiting"}
            ended = _last_export_ended()
            if ended and ended != turn:
                return _let_others_first(archive_id, ended, _queues_between)
            result = await _export_once(archive_id)
    except asyncio.CancelledError:  # its time limit; the hold says so
        await _start_waiting_evidence()
        raise
    await _start_waiting_evidence()
    return result


async def _start_waiting_evidence() -> None:
    """After an export: send the hold that has waited longest, one message for the one slot.

    Not after an export that raised, whose hold is still unfinished: two of those would
    send each other without end. The sweep sends them.
    """
    from app.modules.cameras.models import EvidenceArchive

    if not _export_slots:
        return  # not limited, so none was turned away
    try:
        if _queues_between:
            Path(f"{_export_slots[0]}-ended").touch()
        async with AsyncSessionLocal() as session:
            rows = await session.execute(
                select(EvidenceArchive.id)
                .where(EvidenceArchive.status.in_(_EVIDENCE_UNFINISHED))
                .order_by(EvidenceArchive.created_at)
            )
            waiting = rows.scalars().all()
        for archive_id in waiting:
            if os.path.exists(_evidence_path(archive_id, ".lock")):
                with _evidence_claim(archive_id) as claim:
                    if claim is None:
                        continue  # being exported now
            archive_evidence.apply_async(args=[str(archive_id)], expires=_EVIDENCE_SWEEP_SECONDS)
            return
    except Exception:
        # This export is done, whatever happens here; the sweep sends the next one.
        logger.warning("The next evidence export was not started", exc_info=True)


async def _export_once(archive_id: UUID) -> dict[str, Any]:
    """Export one legal hold, once (E159).

    The broker hands a task out again when its worker is lost or its visibility timeout
    passes. A second run used to write over the file of the first, and to delete the
    sealed file of a finished hold when its own export failed, with the recorder's copy
    overwritten long since. So a run needs the hold's claim, and a hold in a final state
    is left alone.
    """
    from sqlalchemy import update

    from app.modules.cameras.models import EvidenceArchive

    try:
        with _evidence_claim(archive_id) as claim:
            if claim is None:
                logger.info("Evidence archive %s is already being exported", archive_id)
                return {"archive_id": str(archive_id), "status": "already running"}
            _note_the_try(archive_id)
            return await _export_evidence(archive_id, claim)
    except _EvidenceFolderError as exc:
        logger.error("Evidence archive %s failed: %s", archive_id, exc)
        async with AsyncSessionLocal() as session:
            await session.execute(
                update(EvidenceArchive)
                .where(
                    EvidenceArchive.id == archive_id,
                    EvidenceArchive.status.in_(_EVIDENCE_UNFINISHED),
                )
                .values(status="failed", error=reply_text(exc))
            )
            await session.commit()
        return {"archive_id": str(archive_id), "status": "failed"}


async def _export_evidence(archive_id: UUID, claim: _EvidenceClaim) -> dict[str, Any]:
    """Export the held time-window off the NVR to EVIDENCE_DIR, hashing as we go,
    and stamp the EvidenceArchive row ready/failed. Runs in a Celery worker, under the
    hold's claim.

    The clip is written under a temporary name and gets the hold's own name only when it
    is complete, so nothing here ever opens or deletes a sealed file."""
    import hashlib

    from sqlalchemy.orm.exc import StaleDataError

    from app.adapters.hikvision.adapter import HikvisionAdapter
    from app.core.crypto import decrypt_credential
    from app.modules.cameras.models import NVR as NVRModel
    from app.modules.cameras.models import Camera, EvidenceArchive
    from app.modules.cameras.service import known_rtsp_port, may_export_footage

    async with AsyncSessionLocal() as session:
        path = _evidence_path(archive_id, ".mp4")
        part = _evidence_path(archive_id, ".mp4.part")

        def drop_partial() -> None:
            """Remove the unfinished clip, this run's or one a lost worker left."""
            with contextlib.suppress(OSError):
                os.remove(part)

        arch = await session.get(EvidenceArchive, archive_id)
        if arch is None:
            drop_partial()
            claim.finished = True
            return {"archive_id": str(archive_id), "error": "not found"}
        if arch.status not in _EVIDENCE_UNFINISHED:
            claim.finished = True
            return {"archive_id": str(archive_id), "status": arch.status, "skipped": True}
        cam = await session.get(Camera, arch.camera_id)
        nvr = await session.get(NVRModel, cam.nvr_id) if cam and cam.nvr_id else None
        if cam is None or nvr is None or not nvr.password_encrypted:
            drop_partial()
            arch.status = "failed"
            arch.error = "camera/NVR not found or missing credentials"
            await session.commit()
            claim.finished = True
            return {"archive_id": str(archive_id), "status": "failed"}
        address, refused = await _pinned_nvr_host(nvr)
        if address is None:
            drop_partial()
            arch.status = "failed"
            arch.error = f"NVR host refused: {refused}"[:500]
            await session.commit()
            claim.finished = True
            return {"archive_id": str(archive_id), "status": "failed"}
        if not may_export_footage(nvr):
            drop_partial()
            arch.status = "failed"
            arch.error = "This recorder does not offer footage exports"
            await session.commit()
            claim.finished = True
            return {"archive_id": str(archive_id), "status": "failed"}

        arch.status = "archiving"
        await session.commit()

        sha = hashlib.sha256()
        size = 0
        adapter = HikvisionAdapter(
            host=address,
            username=nvr.username,
            password=decrypt_credential(nvr.password_encrypted),
            port=nvr.port,
        )
        adapter.rtsp_port = known_rtsp_port(cam, nvr.ip_address)
        ch = cam.channel_id or 1
        start_iso = arch.start_time.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        end_iso = arch.end_time.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        cancelled = False
        try:
            await adapter.connect()
            # The window moves by the recorder clock's measured error; the hold keeps
            # how (owner decision 2026-12-07: never silently). A window the recorder
            # has no footage for yet fails here, saying what its clock reads.
            clock = await adapter.ensure_recorded(start_iso, end_iso)
            arch.recorder_clock = clock
            with open(part, "wb") as f:
                if arch.watermarked:
                    overlay = (
                        f"{arch.camera_name or cam.name}  EVIDENCE "
                        f"{datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}  id {str(archive_id)[:8]}"
                    )
                    if clock["recorder_clock_shift_s"]:
                        overlay += f"  recorder clock {clock['recorder_clock_shift_s']:+d} s"
                    gen = adapter.stream_clip_watermarked(
                        channel=ch, start_iso=start_iso, end_iso=end_iso, overlay_text=overlay
                    )
                else:
                    gen = adapter.stream_video_clip(
                        playback_uri=f"rtsp://0.0.0.0/Streaming/tracks/{ch}01",
                        start_time=start_iso,
                        end_time=end_iso,
                    )
                async for chunk in gen:
                    f.write(chunk)
                    sha.update(chunk)
                    size += len(chunk)
            if size < 1024:
                raise RuntimeError("export produced no decodable footage for this window")
            # Every hold is measured, an original MPEG-PS export from its pack
            # clocks (found in review of 26.11.3: original holds were never
            # checked, then sealed unchecked on four header bytes).
            await _require_window_coverage(
                part, arch.start_time, arch.end_time, readable_required=arch.watermarked
            )
            os.replace(part, path)
            arch.status = "ready"
            arch.file_path = path
            arch.file_size = size
            arch.sha256 = sha.hexdigest()
            arch.completed_at = datetime.now(UTC)
        except Exception as exc:
            logger.warning("Evidence archive %s failed: %s", archive_id, exc)
            arch.status = "failed"
            arch.error = reply_text(exc)[:500]
            drop_partial()
        except asyncio.CancelledError:
            # The task's time limit ends the event loop, which cancels this run; the task
            # is not sent again, so the hold stayed "archiving" for good.
            arch.status = "failed"
            arch.error = "the export was stopped before it finished (it ran past its time limit)"
            drop_partial()
            raise
        finally:
            with contextlib.suppress(Exception):
                await adapter.disconnect()
            # The row may have been deleted concurrently (e.g. an operator DELETEd
            # it while it was still 'pending', before the status guard could see
            # 'archiving'). Committing a dirty-but-deleted row raises StaleDataError
            # (UPDATE matched 0 rows). Tolerate it: roll back and clean the partial
            # file so neither the task crashes nor the file leaks.
            try:
                await session.commit()
                claim.finished = True
            except StaleDataError:
                await session.rollback()
                claim.finished = True
                # Under its own name too: no row names this file, so it is not sealed.
                drop_partial()
                with contextlib.suppress(OSError):
                    os.remove(path)
                logger.info(
                    "Evidence archive %s row vanished during export — cleaned partial file",
                    archive_id,
                )
                cancelled = True
        # Return AFTER the finally (PEP 765): a `return` inside a `finally` would
        # swallow a propagating exception (e.g. task CancelledError) if commit()
        # also raised, so we hoist it out and branch on the flag instead.
        if cancelled:
            return {"archive_id": str(archive_id), "status": "cancelled", "bytes": 0}
        return {"archive_id": str(archive_id), "status": arch.status, "bytes": size}


@celery_app.task(  # type: ignore[untyped-decorator]
    name="cameras.archive_evidence",
    bind=True,
    max_retries=0,
    soft_time_limit=4 * 3600 + 120,
    time_limit=4 * 3600 + 300,
)
@async_task
async def archive_evidence(
    self: Any, archive_id: str, turn: int = 0, queues: list[str] | None = None
) -> dict[str, Any]:
    """Export + persist + hash a legal-hold clip (dispatched on demand).

    ``turn`` and ``queues`` are for a hold that lets other jobs go first, see there."""
    if queues:
        return _let_others_first(UUID(archive_id), turn, queues)
    return await _archive_evidence(UUID(archive_id), turn)


async def _sweep_interrupted_evidence() -> dict[str, Any]:
    """Start again every export that has no run left; give up one that never finishes.

    A hold is set to "archiving" only under its claim, so one without a claim has no run
    left. Its message may be gone too, or not be handed out again for hours
    (``BROKER_VISIBILITY_TIMEOUT_SECONDS``) while the recorder overwrites the footage.
    A hold still "pending" is sent again as well: when its first message was lost, or
    never sent because the broker did not answer, nothing else would ever start it
    (E1206). A message too many does nothing: a run needs the claim, and an unfinished
    hold. One that was never started is not given up, however long it waits: exports
    are slow, and a batch of them queues for days.
    A hold is work the operator asked for, not polling, so it is finished also when the
    Cameras module was switched off meanwhile.
    """
    from sqlalchemy import update

    from app.modules.cameras.models import EvidenceArchive

    restarted = given_up = 0
    async with AsyncSessionLocal() as session:
        rows = await session.execute(
            select(EvidenceArchive.id, EvidenceArchive.status)
            .where(EvidenceArchive.status.in_(_EVIDENCE_UNFINISHED))
            .order_by(EvidenceArchive.created_at)
        )
        for archive_id, status in rows.all():
            if status == "pending" and not os.path.exists(_evidence_path(archive_id, ".lock")):
                archive_evidence.apply_async(
                    args=[str(archive_id)], expires=_EVIDENCE_SWEEP_SECONDS
                )
                restarted += 1
                logger.info("Evidence archive %s had not started: sent again", archive_id)
                continue
            try:
                with _evidence_claim(archive_id) as claim:
                    if claim is None:
                        continue  # being exported now
                    if claim.tried_at - claim.started_at > _EVIDENCE_GIVE_UP_AFTER:
                        await session.execute(
                            update(EvidenceArchive)
                            .where(
                                EvidenceArchive.id == archive_id,
                                EvidenceArchive.status.in_(_EVIDENCE_UNFINISHED),
                            )
                            .values(
                                status="failed",
                                error="the export was interrupted each time it was started; "
                                "place the hold again if the recorder still has the footage",
                            )
                        )
                        await session.commit()
                        with contextlib.suppress(OSError):
                            os.remove(_evidence_path(archive_id, ".mp4.part"))
                        claim.finished = True
                        given_up += 1
                        logger.warning("Evidence archive %s given up: never finished", archive_id)
                        continue
            except _EvidenceFolderError as exc:
                # One hold must not keep the others waiting; its run says so on the hold.
                logger.error("Evidence archive %s: %s", archive_id, exc)
            # Sent after the claim is let go, or the run would find it taken. A message
            # still waiting at the next sweep expires, so they do not pile up.
            archive_evidence.apply_async(args=[str(archive_id)], expires=_EVIDENCE_SWEEP_SECONDS)
            restarted += 1
            logger.warning("Evidence archive %s was interrupted: started again", archive_id)
    return {"restarted": restarted, "given_up": given_up}


@celery_app.task(  # type: ignore[untyped-decorator]
    name="cameras.sweep_interrupted_evidence",
    soft_time_limit=60,
    time_limit=120,
)
@async_task
async def sweep_interrupted_evidence() -> dict[str, Any]:
    """Every 10 minutes: legal holds whose export never started, or was cut off with
    its worker."""
    return await _sweep_interrupted_evidence()


# =========================================================================
# NVR Alert Stream Ingestion
# =========================================================================

# Smart-detection alert types that warrant a push/dispatch live the canonical
# taxonomy in event_types.py (motion/video-loss are too chatty to push — they
# stay queryable in the Review feed). Raw vendor strings are normalized into the
# canonical set at ingest, so the dispatch gate, the Fabric event catalog, and
# the frontend all agree (and Hikvision's ``linedetection`` is finally
# recognized as line crossing instead of being silently dropped).
_PUSH_ALERT_TYPES = PUSH_ALERT_TYPES


def _alert_dedup_key(camera_id: Any, event_type: str, ts: datetime) -> tuple[Any, str, datetime]:
    """Stable identity for one physical alert, used to suppress the duplicates the
    NVR's alertStream re-returns on every poll. The timestamp is normalized to
    naive-UTC truncated to whole seconds so a tz-aware re-read and the original
    (Hikvision dateTime is second-precision) collapse to the same key.
    """
    t = ts.astimezone(UTC).replace(tzinfo=None) if ts.tzinfo is not None else ts
    return (camera_id, event_type, t.replace(microsecond=0))


async def _maybe_push_alerts(session: Any, nvr: Any, alert_count: int, sample: str | None) -> None:
    """Fan a single summary push out to the NVR's org when smart-detection
    alerts were just ingested. Never raises into the ingestion path; a no-op
    when push is unconfigured."""
    if alert_count <= 0:
        return
    try:
        from app.modules.cameras.push_service import PushService, push_enabled

        if not push_enabled():
            return
        nvr_name = getattr(nvr, "name", None) or "an NVR"
        plural = "s" if alert_count != 1 else ""
        # Scope the fan-out to users who may access the NVR's site: a
        # site-limited operator without a grant for this site must NOT receive a
        # push referencing a sibling-site camera. ``site_id=None`` (NVR with no
        # site) preserves the legacy org-wide fan.
        await PushService(session).send_to_org(
            nvr.organization_id,
            {
                "title": f"FreeSDN — {alert_count} camera alert{plural}",
                "body": f"{(sample or 'Alert').replace('_', ' ').title()} on {nvr_name}",
                "url": "/cameras/events",
                "tag": "freesdn-camera-alerts",
            },
            site_id=getattr(nvr, "site_id", None),
        )
    except Exception as exc:  # pragma: no cover - dispatch must never break ingest
        logger.warning("Alert push dispatch failed for NVR %s: %s", getattr(nvr, "id", "?"), exc)


async def _dispatch_alerts(
    session: Any, nvr: Any, alerts: list[dict[str, Any]], *, recorder: bool = True
) -> None:
    """Route freshly-ingested smart-detection alerts through the platform's
    notification fabric (the camera_events row is already persisted):

      1. Publish each as a first-class SECURITY event on the event bus. This is
         the integration point that feeds the AUTOMATION ENGINE (operators route
         to email / webhook / Slack / Teams / SIEM via automation rules), the
         WebSocket live feed, and plugins — i.e. alerts reach people through the
         same fabric the rest of the platform uses, not just browser push.
      2. Create an in-app notification (one summary) for the org's active users
         so there's a zero-config bell even without an automation rule.
      3. Browser WebPush (existing) for subscribed devices.

    Best-effort throughout — a dispatch failure must never break ingestion.

    ``nvr`` is the source the alerts came from: the NVR, or with ``recorder=False``
    a camera that has no NVR (its organization, site, name and id); the payload's
    ``nvr_id`` and ``nvr_name`` are empty then.
    """
    if not alerts:
        return
    org_id = nvr.organization_id
    nvr_name = getattr(nvr, "name", None) or "an NVR"

    # 1) Event bus → automation rules (email/webhook/Slack/SIEM), live WS, plugins.
    #    AND persist each to the platform EventRecord store (LogDB) so camera
    #    alerts show up in the org-wide Events analytics + Log Explorer the same
    #    way every other subsystem's events do — not just on the live bus.
    nvr_site_id = getattr(nvr, "site_id", None)
    try:
        from app.core.events import Event, EventCategory, EventPriority, get_event_bus

        bus = get_event_bus()

        # Try to open a LogDB session for durable persistence. If LogDB isn't
        # configured we still publish to the bus (degrade gracefully).
        logdb_ctx = None
        try:
            from app.db.session import get_logdb_celery_factory

            logdb_ctx = get_logdb_celery_factory()()
        except Exception:
            logdb_ctx = None

        event_service = None
        if logdb_ctx is not None:
            from app.services.event_service import EventService

            log_session = await logdb_ctx.__aenter__()
            event_service = EventService(log_session)

        try:
            events = []
            for a in alerts:
                event = Event(
                    event_type=f"camera.alert.{str(a['event_type']).lower()}",
                    category=EventCategory.SECURITY,
                    priority=EventPriority.HIGH,
                    source="cameras",
                    organization_id=str(org_id) if org_id else None,
                    timestamp=_alarm_time(a.get("timestamp")),
                    payload={
                        "camera_id": str(a["camera_id"]),
                        "camera_name": a["camera_name"],
                        "nvr_id": str(getattr(nvr, "id", "")) if recorder else "",
                        "nvr_name": nvr_name if recorder else "",
                        # site_id lets the WS per-connection site filter match
                        # camera alerts the same way camera.status.* events do.
                        "site_id": str(nvr_site_id) if nvr_site_id else None,
                        "event_type": a["event_type"],
                        "timestamp": a["timestamp"],
                    },
                )
                events.append(event)
                # Persist (flush) the EventRecord first; do NOT publish yet.
                if event_service is not None:
                    await event_service.persist_event(
                        event, organization_id=org_id, site_id=nvr_site_id
                    )
            # Commit the durable records BEFORE any bus fan-out, so a persistence
            # failure can never leave already-dispatched events unrecorded (the
            # safe direction for a best-effort mirror).
            if event_service is not None:
                await log_session.commit()
            for event in events:
                await bus.publish(event)
        finally:
            if logdb_ctx is not None:
                await logdb_ctx.__aexit__(None, None, None)
    except Exception as exc:  # pragma: no cover - never break ingest
        logger.warning(
            "Camera alert event publish failed for NVR %s: %s", getattr(nvr, "id", "?"), exc
        )

    # 2) In-app notification (one summary) to the org's active users → the bell.
    try:
        from app.models.core import User
        from app.services.notification_helpers import dispatch_notifications, who_may_see_site

        if org_id is not None:
            base_q = select(User.id).where(
                User.organization_id == org_id,
                User.is_active.is_(True),
                User.deleted_at.is_(None),
            )
            # Scope recipients to users who may access the NVR's site, mirroring
            # CurrentUser.can_access_site: admins, grant-less users, or users
            # granted this site. A site-limited operator without a grant for the
            # camera's site must NOT get the in-app bell for a sibling-site alert.
            # site_id=None (NVR has no site) preserves the legacy org-wide fan.
            sees = who_may_see_site(nvr_site_id)
            if sees is not None:
                base_q = base_q.where(sees)
            rows = await session.execute(base_q.limit(200))
            user_ids = [str(r[0]) for r in rows.all()]
            if user_ids:
                n = len(alerts)
                sample = alerts[0]
                pretty = str(sample["event_type"]).replace("_", " ").title()
                plural = "s" if n != 1 else ""
                body = f"{pretty} on {sample['camera_name']}" + (
                    f" (+{n - 1} more)" if n > 1 else ""
                )
                await dispatch_notifications(
                    session,
                    {"in_app": {"user_ids": user_ids}},
                    f"{n} camera alert{plural}",
                    body,
                    organization_id=org_id,
                )
    except Exception as exc:  # pragma: no cover - never break ingest
        logger.warning(
            "Camera alert in-app notify failed for NVR %s: %s", getattr(nvr, "id", "?"), exc
        )

    # 3) Browser WebPush (existing).
    await _maybe_push_alerts(session, nvr, len(alerts), alerts[0]["event_type"])


async def _ingest_nvr_alerts(nvr_id: UUID) -> dict[str, Any]:
    """
    Poll a single NVR's alert stream and store new CameraEvent records.
    Uses short-timeout ``get_event_state()`` to fetch any buffered events.
    """
    from app.adapters.hikvision.adapter import HikvisionAdapter
    from app.core.crypto import decrypt_credential
    from app.core.device_breaker import nvr_breaker, nvr_key
    from app.core.device_poll import device_poll
    from app.core.device_slot import nvr_slot_key
    from app.modules.cameras.models import NVR as NVRModel
    from app.modules.cameras.models import Camera

    # 1) Read the NVR; leaving the block ends the transaction before the
    # recorder is asked anything.
    async with AsyncSessionLocal() as session:
        nvr = await session.get(NVRModel, nvr_id)
    if not nvr or not nvr.username or not nvr.password_encrypted:
        return {"nvr_id": str(nvr_id), "ingested": 0, "error": "NVR not found or no creds"}
    address, refused = await _pinned_nvr_host(nvr)
    if address is None:
        return {"nvr_id": str(nvr_id), "ingested": 0, "error": "NVR host refused"}

    password = decrypt_credential(nvr.password_encrypted)
    adapter = HikvisionAdapter(
        host=address,
        username=nvr.username,
        password=password,
        port=nvr.port,
    )

    # 2) The one device read. Same breaker and slot as the health poll: the two
    # never talk to one recorder at once, and an unresponsive one is not asked
    # every 30 s. No database transaction is open while it answers.
    async with device_poll(
        slot_key=nvr_slot_key(nvr),
        breaker=nvr_breaker,
        breaker_key=nvr_key(nvr.id),
        holder="NVR alert ingest",
    ) as turn:
        if turn.skipped:
            return {
                "nvr_id": str(nvr_id),
                "ingested": 0,
                "skipped": True,
                "reason": turn.reason,
            }
        try:
            await adapter.connect()
            event_state = await adapter.get_event_state()
            clock = await _alert_clock(adapter, event_state)
        except Exception as exc:
            turn.failed(exc)
            logger.error("Alert ingestion failed for NVR %s: %s", nvr_id, exc)
            return {"nvr_id": str(nvr_id), "ingested": 0, "error": "Alert ingestion failed"}
        finally:
            await adapter.disconnect()

    if "error" in event_state:
        return {"nvr_id": str(nvr_id), "ingested": 0, "error": event_state["error"]}

    raw_events = event_state.get("events", [])
    if not raw_events:
        return {"nvr_id": str(nvr_id), "ingested": 0}

    # 3) Store what it returned, in a transaction of its own.
    async with AsyncSessionLocal() as session:
        try:
            # Build channel → camera mapping (id + name for alert payloads)
            result = await session.execute(
                select(Camera.id, Camera.channel_id, Camera.name).where(
                    Camera.nvr_id == nvr_id,
                    Camera.deleted_at.is_(None),
                )
            )
            ch_to_camera: dict[int, UUID] = {}
            camera_names: dict[UUID, str] = {}
            for cam_id, ch_id, cam_name in result.all():
                if ch_id:
                    ch_to_camera[ch_id] = cam_id
                camera_names[cam_id] = cam_name or "Camera"

            ingested = await _store_alerts(
                session,
                nvr,
                raw_events,
                lambda ch: ch_to_camera.get(ch) if ch else None,
                camera_names,
                recorder=True,
                clock=clock,
            )
        except Exception as exc:
            logger.error("Alert ingestion failed for NVR %s: %s", nvr_id, exc)
            return {"nvr_id": str(nvr_id), "ingested": 0, "error": "Alert ingestion failed"}

    return {"nvr_id": str(nvr_id), "ingested": ingested}


#: Motion is a state, not a moment: a Hikvision camera repeats its VMD alert about once
#: a second for as long as something moves, ``activePostCount`` counting up (lab camera
#: .21, 2026-12-09: five posts in a five second read). Motion alerts of one camera no
#: further apart than this are one occurrence: its first post stores it, later posts move
#: its ``last_seen`` (in the row's metadata) forward. Merging on the first post alone
#: stored a row a minute for .21's motion (seven in its first eight minutes on the lab).
#: A read listens five seconds of every 30, so sightings either side of one missed read
#: are 55 to 65 s apart: at 60 s, .21's motion split at a 61 s gap; 90 s spans it.
_MOTION_MERGE_GAP = timedelta(seconds=90)
#: How far back a camera's open motion occurrence is looked for.
_MOTION_LOOKBACK = timedelta(days=1)


def _utc(ts: datetime) -> datetime:
    return ts.astimezone(UTC) if ts.tzinfo is not None else ts.replace(tzinfo=UTC)


def _alarm_time(raw: Any) -> datetime:
    """When an alarm happened, as its device stamped it (ISO text), for the event it
    becomes: a pattern rule counts events by their time, and alarms stamped when they
    were ingested (a poll's worth at a time) read as one burst at the poll. Never later
    than now (a camera clock ahead would keep its events out of every window); now
    when the device gave no time it can read."""
    now = datetime.now(UTC)
    with contextlib.suppress(TypeError, ValueError):
        return min(_utc(datetime.fromisoformat(str(raw))), now)
    return now


def _is_occurrence(raw: dict[str, Any]) -> bool:
    """Whether a post on the alert stream is an alert. "inactive" is none: the stream's
    heartbeat is a videoloss alert in state inactive every 10 seconds (both lab cameras),
    and an alarm that ended says inactive too."""
    return str(raw.get("event_state") or "").strip().lower() != "inactive"


#: The longest an ingest waits for the device's clock: the listen itself takes 5 s, and
#: a sweep has a budget (ALERT_SWEEP_BUDGET_MAX_SECONDS).
_ALERT_CLOCK_SECONDS = 5.0


async def _alert_clock(adapter: Any, event_state: dict[str, Any]) -> RecorderClock | None:
    """The clock of the device that stamped these alerts, read when it sent one (E1465).
    None when it cannot be read: that costs the alerts nothing, they keep its time."""
    if not any(_is_occurrence(raw) for raw in event_state.get("events") or []):
        return None
    with contextlib.suppress(Exception):
        async with asyncio.timeout(_ALERT_CLOCK_SECONDS):
            return await read_recorder_clock(adapter)
    return None


def _alert_times(raw: Any, clock: RecorderClock | None) -> tuple[datetime, datetime]:
    """When an alert happened, and the time its device gave it. The two differ by the
    error of the device's clock: an NVR 13 minutes slow stored every alert 13 minutes
    early, and its clip was then looked for 13 minutes earlier still (E1465)."""
    try:
        given = datetime.fromisoformat(raw) if raw else datetime.now(UTC)
    except (ValueError, TypeError):
        raw, given = None, datetime.now(UTC)
    if given.tzinfo is None:
        given = given.replace(tzinfo=UTC)
    if raw and clock is not None:
        with contextlib.suppress(OverflowError):
            return clock.real_of_stamp(given), given
    return given, given


#: How far two measurements of one clock may lie apart (whole seconds, a round trip).
_CLOCK_READ_MARGIN = timedelta(seconds=10)


def _last_seen(row: Any) -> datetime:
    """When a stored motion occurrence was last seen: its ``last_seen``, else its start."""
    raw = (row.metadata_json or {}).get("last_seen")
    if raw:
        with contextlib.suppress(TypeError, ValueError):
            return _utc(datetime.fromisoformat(raw))
    return _utc(row.timestamp)


async def _store_alerts(
    session: Any,
    source: Any,
    raw_events: list[dict[str, Any]],
    camera_for: Callable[[Any], UUID | None],
    camera_names: dict[UUID, str],
    *,
    recorder: bool,
    clock: RecorderClock | None = None,
) -> int:
    """Store the alerts one alert-stream read returned and hand the new ones to the
    alert fabric; returns how many were stored. ``source`` is the NVR, or the camera
    itself when it has none; ``camera_for`` maps an alert's channel to its camera.
    ``clock`` is the device's, as this read measured it: an alert is stored with the
    real time, and the device's own is kept as ``device_time`` in its metadata.
    """
    from app.modules.cameras.models import CameraEvent

    ingested = 0
    # ── parse raw events into candidates ────────────────────────────
    # A read is a short listening window on the stream (get_event_state), so
    # consecutive reads see different posts; a stream may also repeat a post.
    # We dedup on (camera_id, canonical event_type, second-truncated device ts)
    # against already-stored rows so one real event is stored — and
    # dispatched to the automation Fabric — exactly ONCE (otherwise a
    # single line-crossing would re-fire every connection every poll).
    candidates: list[dict[str, Any]] = []
    for raw in raw_events:
        if not _is_occurrence(raw):
            continue
        ch = raw.get("channel_id")
        camera_id = camera_for(ch)
        if not camera_id:
            continue  # Unknown channel — skip

        # Normalize the raw vendor eventType into the canonical taxonomy
        # so storage, the dispatch gate, the Fabric catalog and the UI all
        # agree (e.g. Hikvision's ``linedetection`` -> ``line_cross``). The
        # original device string is preserved in metadata for fidelity.
        raw_event_type = raw.get("event_type", "unknown")
        event_type = normalize_event_type(raw_event_type)
        ts, device_ts = _alert_times(raw.get("date_time"), clock)
        candidates.append(
            {
                "ch": ch,
                "camera_id": camera_id,
                "event_type": event_type,
                "raw_event_type": raw_event_type,
                "ts": ts,
                "device_ts": device_ts,
                "raw": raw,
            }
        )
    if not candidates:
        return 0
    candidates.sort(key=lambda c: _utc(c["ts"]))

    # ── dedup against already-stored rows (bounded time-window query) ──
    seen: set[tuple[UUID, str, datetime]] = set()
    cam_ids = {c["camera_id"] for c in candidates}
    tss = [c["ts"] for c in candidates]
    device_tss = [c["device_ts"] for c in candidates]
    existing = await session.execute(
        select(
            CameraEvent.camera_id,
            CameraEvent.event_type,
            CameraEvent.timestamp,
            CameraEvent.metadata_json["device_time"].astext,
        ).where(
            CameraEvent.camera_id.in_(cam_ids),
            # Two windows, not one from the first to the last: a clock may be years off.
            or_(
                CameraEvent.timestamp.between(
                    min(tss) - _CLOCK_READ_MARGIN, max(tss) + _CLOCK_READ_MARGIN
                ),
                CameraEvent.timestamp.between(
                    min(device_tss) - timedelta(seconds=1), max(device_tss) + timedelta(seconds=1)
                ),
            ),
        )
    )
    # A repeat is known by the time its device gave it: the real time of one post moves
    # by a second when the clock is measured again.
    for cam_e, et_e, ts_e, device_time in existing.all():
        stamped = datetime.fromisoformat(device_time) if device_time else ts_e
        seen.add(_alert_dedup_key(cam_e, et_e, stamped))

    # ── each camera's latest motion occurrence, which a motion post may continue ──
    open_motion: dict[Any, Any] = {}
    motion_cams = {c["camera_id"] for c in candidates if c["event_type"] == MOTION}
    if motion_cams:
        latest = await session.execute(
            select(CameraEvent)
            .where(
                CameraEvent.camera_id.in_(motion_cams),
                CameraEvent.event_type == MOTION,
                CameraEvent.timestamp >= min(tss) - _MOTION_LOOKBACK,
                # Not one that starts after these posts: stored before E1465 with the
                # time of a clock that runs ahead, it hid the one still going.
                CameraEvent.timestamp <= max(tss) + _MOTION_MERGE_GAP,
            )
            .order_by(CameraEvent.camera_id, CameraEvent.timestamp.desc())
            .distinct(CameraEvent.camera_id)
        )
        open_motion = {row.camera_id: row for row in latest.scalars().all()}

    alert_details: list[dict[str, Any]] = []
    skipped_dup = 0
    extended = 0
    for c in candidates:
        key = _alert_dedup_key(c["camera_id"], c["event_type"], c["device_ts"])
        if key in seen:
            skipped_dup += 1
            continue  # already stored (re-returned by a prior poll)
        at = _utc(c["ts"])
        occurrence = open_motion.get(c["camera_id"]) if c["event_type"] == MOTION else None
        if (
            occurrence is not None
            and _utc(occurrence.timestamp) - _MOTION_MERGE_GAP
            <= at
            <= _last_seen(occurrence) + _MOTION_MERGE_GAP
        ):
            # The same motion, still going: it was last seen now.
            if at > _last_seen(occurrence):
                occurrence.metadata_json = {
                    **(occurrence.metadata_json or {}),
                    "last_seen": at.isoformat(),
                }
                extended += 1
            skipped_dup += 1
            continue
        seen.add(key)  # also dedups repeats WITHIN this poll batch

        if c["event_type"] in _PUSH_ALERT_TYPES:
            alert_details.append(
                {
                    "event_type": c["event_type"],
                    "camera_id": c["camera_id"],
                    "camera_name": camera_names.get(c["camera_id"], "Camera"),
                    "timestamp": c["ts"].isoformat(),
                }
            )

        metadata = {
            "event_state": c["raw"].get("event_state", ""),
            "channel_id": c["ch"],
            "active_post_count": c["raw"].get("active_post_count"),
            "source": "alertStream",
            # Preserve the device-native eventType so we never lose
            # vendor fidelity after canonical normalization.
            "raw_event_type": c["raw_event_type"],
            # Object class when the NVR classifies it (AcuSense); "" otherwise.
            "target_type": c["raw"].get("target_type", ""),
        }
        if c["device_ts"] != c["ts"]:
            metadata["device_time"] = c["device_ts"].isoformat()
        if c["event_type"] == MOTION:
            metadata["last_seen"] = at.isoformat()
        event = CameraEvent(
            organization_id=source.organization_id,
            camera_id=c["camera_id"],
            event_type=c["event_type"],
            timestamp=c["ts"],
            description=c["raw"].get("event_description", ""),
            metadata_json=metadata,
        )
        session.add(event)
        if c["event_type"] == MOTION:
            open_motion[c["camera_id"]] = event
        ingested += 1

    if skipped_dup:
        logger.debug(
            "%s %s alert ingest: %d new, %d duplicate(s) skipped",
            "NVR" if recorder else "Camera",
            getattr(source, "id", "?"),
            ingested,
            skipped_dup,
        )
    if extended and not ingested:
        await session.commit()  # an occurrence still going: its new last_seen
    if ingested:
        await session.commit()
        try:
            await _dispatch_alerts(session, source, alert_details, recorder=recorder)
            await session.commit()
        except Exception:
            # Camera events already committed above. A notification
            # transaction failure must not report their ingestion lost.
            with contextlib.suppress(Exception):
                await session.rollback()
            logger.warning("Camera alert notification persistence failed")
    return ingested


async def _ingest_standalone_camera_alerts(camera_id: UUID) -> dict[str, Any]:
    """Read the alert stream of one camera that has no NVR and store its new alerts.

    Only NVRs were ever read, so a camera added on its own never had an alert in
    FreeSDN (both lab cameras). Same shape as the NVR ingest: the camera is read
    with no transaction open, in the camera's own turn (the key the health poll and
    a page's live read take), and every alert it sends belongs to it.
    """
    from app.adapters.hikvision.adapter import HikvisionAdapter
    from app.core.crypto import decrypt_credential
    from app.core.device_breaker import camera_key, nvr_breaker
    from app.core.device_poll import device_poll
    from app.core.device_slot import host_slot_key
    from app.modules.cameras.models import Camera
    from app.modules.cameras.service import camera_web_port

    async with AsyncSessionLocal() as session:
        camera = await session.get(Camera, camera_id)
    if camera is None or camera.deleted_at is not None:
        return {"camera_id": str(camera_id), "ingested": 0, "error": "Camera not found"}
    if not camera.username or not camera.password_encrypted:
        return {"camera_id": str(camera_id), "ingested": 0, "error": "Camera has no credentials"}
    address, _refused = await _pinned_nvr_host(camera)
    if address is None:
        return {"camera_id": str(camera_id), "ingested": 0, "error": "Camera host refused"}

    port = camera_web_port(camera, None, "hikvision")
    adapter = HikvisionAdapter(
        host=address,
        username=camera.username,
        password=decrypt_credential(camera.password_encrypted),
        port=port,
    )
    async with device_poll(
        slot_key=host_slot_key(camera.ip_address, fallback=f"camera:{camera.id}"),
        breaker=nvr_breaker,
        breaker_key=camera_key(camera.id),
        holder="camera alert ingest",
    ) as turn:
        if turn.skipped:
            return {
                "camera_id": str(camera_id),
                "ingested": 0,
                "skipped": True,
                "reason": turn.reason,
            }
        try:
            await adapter.connect()
            event_state = await adapter.get_event_state()
            clock = await _alert_clock(adapter, event_state)
        except Exception as exc:
            turn.failed(exc)
            logger.error("Alert ingestion failed for camera %s: %s", camera_id, type(exc).__name__)
            return {"camera_id": str(camera_id), "ingested": 0, "error": "Alert ingestion failed"}
        finally:
            await adapter.disconnect()

    if "error" in event_state:
        return {"camera_id": str(camera_id), "ingested": 0, "error": event_state["error"]}
    raw_events = event_state.get("events", [])
    if not raw_events:
        return {"camera_id": str(camera_id), "ingested": 0}

    async with AsyncSessionLocal() as session:
        try:
            ingested = await _store_alerts(
                session,
                camera,
                raw_events,
                lambda _ch: camera.id,
                {camera.id: camera.name or "Camera"},
                recorder=False,
                clock=clock,
            )
        except Exception as exc:
            logger.error("Alert ingestion failed for camera %s: %s", camera_id, exc)
            return {"camera_id": str(camera_id), "ingested": 0, "error": "Alert ingestion failed"}
    return {"camera_id": str(camera_id), "ingested": ingested}


#: Alert sources listened to at once, recorders and cameras without one alike.
ALERT_SWEEP_CONCURRENCY = 4
#: No new listen starts once this much of a sweep is spent: the listens under way
#: (about 5 s each) end well inside the 60 s soft limit and before the next sweep is
#: due, and the sources left are listened to first in the next sweep. At most the
#: interval less 10 s (at least 10 s), never more than the cap. Listening to every
#: recorder and then every camera took 100 quiet cameras about 125 s (baseline B36).
ALERT_SWEEP_BUDGET_MAX_SECONDS = 40.0


def _alert_sweep_budget() -> float:
    from app.core.config import settings

    return max(
        10.0,
        min(ALERT_SWEEP_BUDGET_MAX_SECONDS, settings.CAMERA_ALERT_POLL_INTERVAL_SECONDS - 10.0),
    )


def _alert_rotation() -> Any:
    from app.core.poll_rotation import PollRotation

    return PollRotation("camera-alert-sweep")


async def _ingest_alert_source(kind: str, source_id: UUID) -> dict[str, Any]:
    """One listen to a recorder's or a camera's alert stream; an error is a result."""
    try:
        if kind == "nvr":
            return await _ingest_nvr_alerts(source_id)
        return await _ingest_standalone_camera_alerts(source_id)
    except Exception as exc:
        logger.error("Alert ingestion error for %s %s: %s", kind, source_id, type(exc).__name__)
        id_key = "nvr_id" if kind == "nvr" else "camera_id"
        return {id_key: str(source_id), "error": "Alert ingestion failed", "ingested": 0}


async def _ingest_all_nvr_alerts() -> dict[str, Any]:
    """Listen to the alert streams of the NVRs and of every camera that has no NVR.

    One queue, least recently listened to first, :data:`ALERT_SWEEP_CONCURRENCY` at
    once, no new listen once :func:`_alert_sweep_budget` is spent. When the sources do
    not all fit in one sweep, the ones left come first in the next and the gap is
    logged: a source is then listened to every few sweeps, not every sweep."""
    import time

    from app.modules.cameras.models import NVR as NVRModel
    from app.modules.cameras.models import Camera

    async with AsyncSessionLocal() as session:
        nvr_ids = await _polled_nvr_ids(session, NVRModel)
        standalone_ids = await _polled_standalone_camera_ids(session, Camera)

    rotation = _alert_rotation()
    sources: list[tuple[str, UUID]] = [("nvr", n) for n in nvr_ids]
    sources += [("camera", c) for c in standalone_ids]
    sources = await rotation.order(sources, key=lambda s: f"{s[0]}:{s[1]}")

    budget = _alert_sweep_budget()
    deadline = time.monotonic() + budget
    queue = iter(enumerate(sources))
    answers: dict[int, dict[str, Any]] = {}

    async def _worker() -> None:
        while time.monotonic() < deadline:
            try:
                index, (kind, source_id) = next(queue)
            except StopIteration:
                return
            answers[index] = await _ingest_alert_source(kind, source_id)

    await asyncio.gather(*(_worker() for _ in range(min(ALERT_SWEEP_CONCURRENCY, len(sources)))))

    # A source whose turn or breaker turned the listen away was not listened to: it
    # stays first for the next sweep.
    await rotation.visited(
        (sources[i] for i, a in answers.items() if not a.get("skipped")),
        key=lambda s: f"{s[0]}:{s[1]}",
    )
    results = [answers[i] for i in sorted(answers) if sources[i][0] == "nvr"]
    camera_results = [answers[i] for i in sorted(answers) if sources[i][0] == "camera"]
    left = len(sources) - len(answers)
    total_ingested = sum(r.get("ingested", 0) for r in answers.values())

    if left:
        logger.warning(
            "Alert ingestion: %d of %d alert sources left for the next sweep (no new "
            "listen after %.0f s); each is listened to every few sweeps, not every sweep",
            left,
            len(sources),
            budget,
        )
    logger.info(
        "Alert ingestion complete: %d NVRs, %d standalone cameras, %d events ingested",
        len(results),
        len(camera_results),
        total_ingested,
    )
    return {
        "nvrs_polled": len(results),
        "cameras_polled": len(camera_results),
        "events_ingested": total_ingested,
        "left": left,
        "details": results,
        "camera_details": camera_results,
    }


@celery_app.task(  # type: ignore[untyped-decorator]
    name="cameras.ingest_nvr_alerts",
    bind=True,
    max_retries=1,
    soft_time_limit=60,
    time_limit=120,
)
@async_task
async def ingest_nvr_alerts(self: Any) -> dict[str, Any]:
    """
    Periodic task: poll alert streams from all NVRs and cameras without one, and
    store CameraEvent records.
    Runs every 30 seconds via beat_schedule.
    """
    return await _ingest_all_nvr_alerts()


# =========================================================================
# HLS Session Cleanup
# =========================================================================


@celery_app.task(  # type: ignore[untyped-decorator]
    name="cameras.cleanup_hls_sessions",
    bind=True,
    max_retries=1,
    soft_time_limit=30,
    time_limit=60,
)
@async_task
async def cleanup_hls_sessions(self: Any) -> dict[str, Any]:
    """No-op: HLS sessions live in HLSStreamService._sessions, a per-process
    in-memory ClassVar in the API (uvicorn) process. This task runs in the
    Celery WORKER process, where that dict is always empty — so it could never
    reap a real session. The real reaper now runs in-process in the
    API lifespan (app/main.py). Kept as a harmless no-op so the existing beat
    schedule entry doesn't error; remove both once HLS state moves to a shared
    store (e.g. Redis) that both processes can see."""
    return {"cleaned": 0, "note": "no-op: HLS reaping moved in-process to the API"}


# =========================================================================
# Daily Camera Report
# =========================================================================


async def _generate_daily_report() -> dict[str, Any]:
    """
    Generate a daily summary report for each organisation that has cameras.

    For every org the report contains:
      - total cameras
      - online cameras (seen at the last poll or the one before)
      - total events in the last 24 h
      - uptime % derived from health snapshots in the period
    """
    from app.modules.cameras.models import (
        Camera,
        CameraEvent,
        CameraHealthSnapshot,
        CameraReport,
    )

    now = datetime.now(UTC)
    period_start = now - timedelta(hours=24)
    # Seen at the last poll or the one before, whatever the poll interval: a fixed five
    # minutes missed most cameras polled every 15 minutes (E178).
    online_cutoff = now - max(timedelta(minutes=5), _standalone_offline_grace())

    reports_created = 0
    errors = 0

    async with AsyncSessionLocal() as session:
        # Find all organisations that own at least one camera
        org_q = (
            select(Camera.organization_id)
            .where(Camera.deleted_at.is_(None))
            .group_by(Camera.organization_id)
        )
        org_result = await session.execute(org_q)
        org_ids = [row[0] for row in org_result.all()]

        for org_id in org_ids:
            try:
                # Check if a report already exists for this org and period
                existing = await session.execute(
                    select(func.count())
                    .select_from(CameraReport)
                    .where(
                        CameraReport.organization_id == org_id,
                        CameraReport.report_type == "daily_summary",
                        CameraReport.period_start >= period_start,
                    )
                )
                if (existing.scalar() or 0) > 0:
                    continue

                # Total cameras
                total_q = (
                    select(func.count())
                    .select_from(Camera)
                    .where(
                        Camera.organization_id == org_id,
                        Camera.deleted_at.is_(None),
                    )
                )
                total_cameras: int = (await session.execute(total_q)).scalar_one()

                # Online cameras (seen since the cutoff)
                online_q = (
                    select(func.count())
                    .select_from(Camera)
                    .where(
                        Camera.organization_id == org_id,
                        Camera.deleted_at.is_(None),
                        Camera.last_seen >= online_cutoff,
                    )
                )
                online_cameras: int = (await session.execute(online_q)).scalar_one()

                # Events in last 24 h
                events_q = (
                    select(func.count())
                    .select_from(CameraEvent)
                    .where(
                        CameraEvent.organization_id == org_id,
                        CameraEvent.timestamp >= period_start,
                    )
                )
                total_events: int = (await session.execute(events_q)).scalar_one()

                # Uptime % from health snapshots in period. Over the snapshots that saw
                # a status (``count(is_online)`` skips nulls): one whose recorder did not
                # report the channel (null) is neither up nor down (gate 08). The three
                # counts are one statement over the report's period: read one after
                # another, polls landing between the reads counted as online and not as
                # observed, and the uptime could pass 100%.
                snapshot_counts_q = (
                    select(
                        func.count(),
                        func.count(CameraHealthSnapshot.is_online),
                        func.count().filter(CameraHealthSnapshot.is_online.is_(True)),
                    )
                    .select_from(CameraHealthSnapshot)
                    .where(
                        CameraHealthSnapshot.organization_id == org_id,
                        CameraHealthSnapshot.captured_at >= period_start,
                        CameraHealthSnapshot.captured_at <= now,
                    )
                )
                total_snapshots, observed_snapshots, online_snapshots = (
                    await session.execute(snapshot_counts_q)
                ).one()

                # Measured as the SLA measures it: over the snapshots that saw a status,
                # once they are its share of the day's (CAMERA_UPTIME_MIN_OBSERVED_SHARE).
                # Otherwise null, shown "-": a day nothing observed read 0.0% (G08-1).
                from app.services.sla import CAMERA_UPTIME_MIN_OBSERVED_SHARE

                measured = observed_snapshots and (
                    observed_snapshots >= total_snapshots * CAMERA_UPTIME_MIN_OBSERVED_SHARE
                )
                uptime_pct = (
                    round(online_snapshots / observed_snapshots * 100, 2) if measured else None
                )

                report = CameraReport(
                    organization_id=org_id,
                    report_type="daily_summary",
                    period_start=period_start,
                    period_end=now,
                    data={
                        "total_cameras": total_cameras,
                        "online_cameras": online_cameras,
                        "total_events": total_events,
                        "uptime_pct": uptime_pct,
                        "total_snapshots": total_snapshots,
                        "online_snapshots": online_snapshots,
                        # Snapshots that saw a status: the uptime's denominator (gate 08).
                        "observed_snapshots": observed_snapshots,
                    },
                )
                session.add(report)
                await session.commit()
                reports_created += 1
            except Exception as exc:
                await session.rollback()
                logger.warning("Daily report failed for org %s: %s", org_id, type(exc).__name__)
                errors += 1

    logger.info(
        "Daily camera reports generated for %d organisations (%d errors)", reports_created, errors
    )
    return {"reports_created": reports_created, "errors": errors}


@celery_app.task(  # type: ignore[untyped-decorator]
    name="cameras.generate_daily_report",
    bind=True,
    max_retries=1,
    soft_time_limit=120,
    time_limit=180,
)
@async_task
async def generate_daily_report(self: Any) -> dict[str, Any]:
    """Generate daily camera summary reports for all organisations."""
    return await _generate_daily_report()


# =========================================================================
# AI Scene Labeling
# =========================================================================


#: Cameras labeled per daily run: each is a snapshot and a call to the AI service.
SCENE_LABELS_PER_RUN = 200


def _told_key(organization_id: UUID) -> str:
    return f"scene_labels_stopped:{organization_id}"


async def _say_scene_labels_stopped(session: Any, organization_id: UUID, reason: str) -> None:
    """Tell an organization's administrators, once, that its scene labels stopped and what
    turns them on again. Until 27.01 they were made whatever the AI switch and policy said,
    so with the upgrade they end without anybody having changed a setting.

    Remembered in ``core.platform_settings``, not by the notice itself, which its reader may
    delete, until labels are made again. The caller commits."""
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    from app.models.core import User, UserRole
    from app.models.platform_settings import PlatformSetting
    from app.services.notification import NotificationService, NotificationSeverity
    from app.services.notification_helpers import _EVERY_SITE_ROLES, _org_user_ids

    first = await session.scalar(
        pg_insert(PlatformSetting)
        .values(key=_told_key(organization_id), value={"told": True})
        .on_conflict_do_nothing()
        .returning(PlatformSetting.key)
    )
    if first is None:
        return
    members = await _org_user_ids(session, organization_id)
    platform_admin = and_(User.organization_id.is_(None), User.role == UserRole.SUPER_ADMIN.value)
    admins = await session.scalars(
        select(User.id).where(
            User.is_active.is_(True),
            User.deleted_at.is_(None),
            or_(and_(User.id.in_(members), User.role.in_(_EVERY_SITE_ROLES)), platform_admin),
        )
    )
    service = NotificationService(session)
    for user_id in admins.all():
        await service.create_in_app(
            user_id=user_id,
            title="AI scene labels of cameras have stopped",
            body=(
                "Camera pictures now go to an AI model only when the AI features allow it. "
                f"No picture is sent: {reason}"
            ),
            severity=NotificationSeverity.WARNING,
            action_url="/settings/ai",
            data={"kind": "scene_labels_stopped"},
            commit=False,
        )


async def _label_camera_scenes() -> dict[str, Any]:
    """
    Run AI scene analysis on cameras that haven't been labeled in the
    last 7 days (or have never been labeled). Not those of an organization that turned
    Cameras off, nor any without an AI address to send the picture to (E177).

    At most ``SCENE_LABELS_PER_RUN`` a run, those never tried first, then the ones whose
    label or failed try is the longest ago. The run took 200 cameras in no order and only
    then left out those that needed nothing, so with more some were never labeled (E535);
    and 200 that fail every time must not come first every time.
    """
    from app.models.platform_settings import PlatformSetting
    from app.modules.ai.governance import LLM_REFUSALS, LLMBudgetExceededError
    from app.modules.cameras.models import Camera
    from app.modules.cameras.service import SceneLabelingService
    from app.modules.poll_gate import module_not_disabled, site_not_deleted

    cutoff = datetime.now(UTC) - timedelta(days=7)
    labeled = 0
    errors = 0
    worked: set[UUID] = set()
    refused: dict[UUID, list[str]] = {}
    stopped: dict[UUID, str] = {}

    async with AsyncSessionLocal() as session:
        # Of every active camera only what decides whether it is due, not the whole row.
        result = await session.execute(
            select(
                Camera.id,
                Camera.organization_id,
                Camera.settings["ai_vision_url"].as_string(),
                Camera.settings[("scene_labels", "analyzed_at")].as_string(),
                Camera.settings[("scene_labels", "failed_at")].as_string(),
            )
            .where(
                Camera.deleted_at.is_(None),
                site_not_deleted(Camera.site_id),
                module_not_disabled(Camera.organization_id, "cameras"),
            )
            .order_by(func.random())  # among cameras equally due
        )

        svc = SceneLabelingService(session)
        never = datetime.min.replace(tzinfo=UTC)

        def when(stored: str | None) -> datetime:
            """A stored time; never for none, and for one that cannot be read."""
            try:
                at = datetime.fromisoformat(stored or "")
            except ValueError:
                return never
            return at if at.tzinfo is not None else at.replace(tzinfo=UTC)

        due: list[tuple[datetime, UUID, UUID]] = []
        for camera_id, organization_id, own_url, analyzed_at, failed_at in result.all():
            if not svc.vision_url(SimpleNamespace(settings={"ai_vision_url": own_url})):
                continue
            if when(analyzed_at) < cutoff:
                last_try = max(when(analyzed_at), when(failed_at))
                due.append((last_try, camera_id, organization_id))
        due.sort(key=lambda each: each[0])

        asked = 0
        for _last_try, camera_id, organization_id in due:
            if asked >= SCENE_LABELS_PER_RUN:
                break
            asked += 1
            try:
                await svc.analyze_scene(camera_id=camera_id, organization_id=organization_id)
                labeled += 1
                worked.add(organization_id)
            except LLM_REFUSALS as exc:
                # Not this camera's fault: said once for its organization, below (E517).
                # No picture was taken, so it takes no other camera's turn.
                asked -= 1
                refused.setdefault(organization_id, []).append(str(exc))
                # A spent budget has a notice of its own.
                if not isinstance(exc, LLMBudgetExceededError):
                    stopped.setdefault(organization_id, str(exc))
            except Exception as exc:
                logger.warning(
                    "Scene labeling failed for camera %s: %s", camera_id, type(exc).__name__
                )
                errors += 1
                await session.rollback()
                camera = await session.get(
                    Camera, camera_id, populate_existing=True, with_for_update=True
                )
                if camera is not None:
                    labels = (camera.settings or {}).get("scene_labels") or {}
                    camera.settings = {
                        **(camera.settings or {}),
                        "scene_labels": {**labels, "failed_at": datetime.now(UTC).isoformat()},
                    }
                await session.commit()

        for organization_id, reason in stopped.items():
            try:
                await _say_scene_labels_stopped(session, organization_id, reason)
                await session.commit()
            except Exception:
                await session.rollback()
                logger.exception("Could not tell organization %s about it", organization_id)
        # They are made again, so when they stop once more, that is news.
        again = [_told_key(org) for org in worked if org not in stopped]
        if again:
            await session.rollback()  # a camera's failed statement may have ended it
            await session.execute(delete(PlatformSetting).where(PlatformSetting.key.in_(again)))
            await session.commit()

    for organization_id, reasons in refused.items():
        logger.warning(
            "Scene labeling skipped %d camera(s) of organization %s, no picture was taken: %s",
            len(reasons),
            organization_id,
            reasons[0],
        )
    logger.info("Scene labeling complete: %d labeled, %d errors", labeled, errors)
    return {"labeled": labeled, "errors": errors}


@celery_app.task(  # type: ignore[untyped-decorator]
    name="cameras.label_camera_scenes",
    bind=True,
    max_retries=1,
    soft_time_limit=300,
    time_limit=600,
)
@async_task
async def label_camera_scenes(self: Any) -> dict[str, Any]:
    """Label camera scenes using AI vision for cameras not labeled in 7 days."""
    return await _label_camera_scenes()
