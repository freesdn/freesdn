# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Cameras Module API Endpoints
==========================================

REST API endpoints for camera management and streaming.
"""

import asyncio
import contextlib
import hashlib
import json
import logging
import secrets
import string
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import IO, TYPE_CHECKING, Annotated, Any, Literal, cast
from urllib.parse import quote
from uuid import UUID, uuid4

import anyio
from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, WebSocket, status
from fastapi.responses import FileResponse, Response, StreamingResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import and_, false, func, or_, select
from sqlalchemy import event as sa_event
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.types import Receive, Scope, Send

from app.adapters.exceptions import (
    AdapterError,
    AdapterPartlyDoneError,
    AdapterReadOnlyError,
    CapabilityNotSupportedError,
    FootageNotYetRecordedError,
)
from app.adapters.recorder_clock import RecorderClock, clock_headers, read_recorder_clock
from app.core.access_changes import note_access_change
from app.core.asked_state import LockedBody, asked_state
from app.core.crypto import decrypt_credential, encrypt_credential
from app.core.dependencies import (
    CurrentUser,
    changes_nothing,
    is_unscoped_org_admin,
    is_unscoped_superuser,
    org_scope_or_platform,
    removes_a_record,
    require_any_permission,
    require_permissions,
    require_unsaved_probe,
)
from app.core.device_slot import host_slot_key, normalize_host, nvr_slot_key
from app.core.file_names import utc_stamp
from app.core.http_client import build_async_client
from app.core.query import MAX_PAGE
from app.core.required_fields import refuse_null
from app.core.site_access import (
    assert_can_access_site,
    assert_can_probe_unsaved,
    can_reach_site,
    reachable_site_ids,
    resolve_actor_site_grants,
    site_ids_for_request,
    site_scope_filter,
)
from app.core.url_host import url_host
from app.core.url_secrets import exception_text, reply_text
from app.db import get_session
from app.modules.cameras import restream
from app.modules.cameras.config_write import staged_camera_write
from app.modules.cameras.host_guard import CameraHostRefused, refuse_a_public_camera_host
from app.modules.cameras.models import NVR as NVRModel
from app.modules.cameras.models import Camera, CameraAccessGrant
from app.modules.cameras.ptz_limit import after_ptz_command, before_ptz_command
from app.modules.cameras.schemas import (
    # Two-way Audio
    AudioSessionResponse,
    AudioSessionStopResponse,
    BulkAcknowledgeRequest,
    BulkAcknowledgeResponse,
    CameraAccessCheckResponse,
    # Camera RBAC schemas
    CameraAccessGrantCreate,
    CameraAccessGrantListResponse,
    CameraAccessGrantResponse,
    CameraAccessGrantUpdate,
    CameraAccessPerson,
    CameraCreateRequest,
    CameraEventListResponse,
    CameraEventResponse,
    CameraHealthHistoryResponse,
    CameraHealthResponse,
    CameraHealthSnapshotResponse,
    CameraListResponse,
    CameraNtpRequest,
    CameraNtpResponse,
    CameraReportListResponse,
    # Scheduled Reports
    CameraReportResponse,
    CameraResponse,
    # Response model schemas (enterprise completeness)
    CameraStatsResponse,
    CameraTimelineResponse,
    CameraUpdateRequest,
    # Codec Detection
    CodecDetectionResponse,
    CrossSiteRecordingResult,
    CrossSiteRecordingSearchRequest,
    CrossSiteRecordingSearchResponse,
    DeletedResponse,
    # P1 feature schemas
    FaceDetectionResponse,
    FaceDetectionUpdateRequest,
    FleetHealthSummary,
    GroupCreateRequest,
    GroupCreateResponse,
    GroupDetailResponse,
    GroupListResponse,
    GroupUpdateRequest,
    HLSHeartbeatResponse,
    # HLS Streaming
    HLSSessionStartRequest,
    HLSSessionStartResponse,
    HolidayListResponse,
    HolidayScheduleResponse,
    HolidayScheduleUpdateRequest,
    HolidayUpdateRequest,
    ImageSettingsResponse,
    IntrusionDetectionResponse,
    IntrusionDetectionUpdateRequest,
    LineCrossingResponse,
    LineCrossingUpdateRequest,
    LockRecordingResponse,
    # LPR
    LPRConfigRequest,
    LPRConfigResponse,
    LPRReadResult,
    LPRSearchResponse,
    # P0 feature schemas
    MotionDetectionResponse,
    MotionDetectionUpdateRequest,
    NVRChannelsListResponse,
    NVRChannelStatusResponse,
    NVRConnectionTestRequest,
    NVRConnectionTestResponse,
    NVRCreateRequest,
    NVRDiscoveryResponse,
    NVRImportRequest,
    NVRImportResponse,
    NVRListResponse,
    NVRNetworkResponse,
    NVRPlaybackResponse,
    NVRRebootResponse,
    NVRRecordingSearchResponse,
    NVRRef,
    NVRResponse,
    NVRStatsResponse,
    NVRStorageSummary,
    NVRSyncResponse,
    NVRSystemInfoResponse,
    NVRUpdateRequest,
    PlaybackHLSStartRequest,
    PlaybackUrlResponse,
    PrivacyMaskResponse,
    PrivacyMaskUpdateRequest,
    PTZActionResponse,
    PTZAutoTrackingRequest,
    # PTZ Auto-tracking
    PTZAutoTrackingResponse,
    PTZPatrolCreateRequest,
    PTZPatrolResponse,
    PTZPatrolStartStop,
    PTZPresetsListResponse,
    RecorderClockDetails,
    RecorderClockInfo,
    RecordingScheduleResponse,
    RecordingScheduleTemplateCreateRequest,
    RecordingScheduleTemplateResponse,
    RecordingScheduleUpdateRequest,
    RecordingSearchResponse,
    # AI Scene Labeling
    SceneLabelResponse,
    SmartCapabilitiesResponse,
    StandaloneCameraImportRequest,
    StandaloneCameraImportResponse,
    StatusIdResponse,
    StatusResponse,
    StreamStatsResponse,
    StreamTokenResponse,
    StreamUrlResponse,
    # Thermal Camera
    ThermalCapabilitiesResponse,
    ThermalThresholdRequest,
    ThermalThresholdResponse,
    # Time Drift
    TimeDriftEntry,
    TimeDriftSummaryResponse,
    TimelineSegment,
    UnacknowledgedCountResponse,
    VideoExportRequest,
    ViewCreateRequest,
    ViewCreateResponse,
    ViewListResponse,
    ViewUpdateRequest,
)
from app.modules.cameras.schemas import (
    NVRRecordingStatusResponse as NVRRecStatusResponse,
)
from app.modules.cameras.service import (
    CameraAlreadyImported,
    CameraError,
    CameraEventService,
    CameraLoginWouldMove,
    CameraNotFoundError,
    CameraService,
    NVRDiscoveryService,
    NVRLoginWouldMove,
    NVRNotFoundError,
    NVRService,
    PTZService,
    RecordingError,
    RecordingNotFoundError,
    RecordingService,
    StreamError,
    StreamService,
    camera_web_port,
    footage_adapter_vendor,
    group_cameras,
    group_members,
    known_rtsp_port,
    polled_over_isapi,
    recorder_adapter_vendor,
    recorder_cameras,
)
from app.schemas.core import PaginatedResponse
from app.services.adapter_preflight_common import confirmation_required
from app.services.audit import (
    AuditAction,
    AuditService,
    ResourceType,
    record_before_handing_out,
)
from app.services.device_live_read import take_device_turn
from app.services.device_writes import (
    adapter_has,
    audited_device_action,
    ledger_session,
    write_through_staging,
)
from app.services.public_host import refuse_a_blocked_name

if TYPE_CHECKING:
    from app.modules.cameras.service import CameraAccessService

logger = logging.getLogger(__name__)


async def _close_quietly(adapter: Any) -> None:
    """Close a camera adapter's connection without letting a failed close replace the
    route's own answer: raised from a ``finally``, it took the place of a refusal, a 404
    or the result. The failure is logged by its type only."""
    try:
        await adapter.disconnect()
    except Exception as exc:
        logger.warning("Closing the camera connection failed (%s)", type(exc).__name__)


async def _authenticate_media_request(
    request: Request,
    session: AsyncSession,
    query_token: str | None,
    *,
    camera_id: UUID | None = None,
) -> Any:
    """Authenticate snapshot/MJPEG requests and enforce session revocation.

    For stream-scoped tokens (short-lived, issued via /stream-token), validates
    that the token was issued for the requested camera_id.
    """
    from app.core.dependencies import _get_user_by_id, _load_user_permissions
    from app.core.security import verify_token as _verify_token

    # Track the credential SOURCE. Precedence Bearer > query > cookie (unchanged),
    # but a token taken from the URL QUERY must be a short-lived stream-scoped
    # token — a full access JWT in a URL leaks via browser history,
    # proxy/access logs, and Referer headers. Full JWTs are accepted only via the
    # Authorization header or the httpOnly cookie.
    auth_header = request.headers.get("authorization", "")
    jwt_token: str | None = None
    token_source = None
    if auth_header.lower().startswith("bearer "):
        jwt_token, token_source = auth_header[7:], "bearer"
    elif query_token:
        jwt_token, token_source = query_token, "query"
    else:
        cookie_token = request.cookies.get("freesdn_access")
        if cookie_token:
            jwt_token, token_source = cookie_token, "cookie"

    if not jwt_token:
        raise HTTPException(status_code=401, detail="Authentication required")

    payload = await _verify_token(jwt_token, token_type="access")
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid token")

    # a query-string credential MUST be a stream-scoped token.
    if token_source == "query" and payload.get("scope") != "stream":
        raise HTTPException(
            status_code=401,
            detail="A query-string media token must be a stream-scoped token (use ?token from /stream-token)",
        )

    # Enforce stream-scoped token: must match the requested camera.
    # Reject stream tokens missing the camera_id claim (defense-in-depth:
    # prevents a compromised token without camera_id from accessing any camera).
    if payload.get("scope") == "stream" and camera_id is not None:
        token_camera = payload.get("camera_id")
        if not token_camera or str(camera_id) != str(token_camera):
            raise HTTPException(status_code=403, detail="Token not valid for this camera")

    user_id = payload.get("sub")
    user = await _get_user_by_id(session, user_id) if user_id else None
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="User not found or inactive")

    # Verify org_id claim on stream tokens (defense-in-depth: prevents cross-org access)
    if payload.get("scope") == "stream":
        token_org = payload.get("org_id")
        if token_org and str(user.organization_id) != str(token_org):
            raise HTTPException(status_code=403, detail="Token organization mismatch")

    current_tv = getattr(user, "token_version", 0) or 0
    if payload.get("tv", 0) != current_tv:
        raise HTTPException(status_code=401, detail="Session has been revoked")
    # Signing out one device (DELETE /auth/sessions/{id}) leaves token_version as it
    # was, so ask for the session itself, as the REST chokepoint does; a stream token
    # answers for the session that minted it (security review 2026-12-12).
    from app.core.session_revocation import is_session_revoked_for_access_jti, session_jti_of

    signed_in_as = session_jti_of(payload)
    if signed_in_as and await is_session_revoked_for_access_jti(session, signed_in_as):
        raise HTTPException(status_code=401, detail="Session has been revoked")

    # Wrap the ORM User in a CurrentUser so the media path carries the SAME
    # principal interface as every dependency-authenticated endpoint — in
    # particular .can_access_site(), which _enforce_camera_access ->
    # assert_can_access_site calls. Returning the raw ORM
    # User here raised "'User' object has no attribute 'can_access_site'" and
    # 500'd every snapshot/MJPEG request. Mirrors get_current_user_optional:
    # _get_user_by_id already selectinload's site_access, so no lazy load.
    site_accesses = user.site_access if getattr(user, "site_access", None) else []
    return CurrentUser(
        user=user,
        permissions=await _load_user_permissions(user),
        token_claims=payload,
        accessible_site_ids={sa.site_id for sa in site_accesses},
        site_access_levels={sa.site_id: sa.access_level for sa in site_accesses},
    )


async def _may_still_watch(user_id: str, camera_id: UUID) -> bool:
    """Whether the viewer's sites and camera grants, read now, still allow the live picture:
    they were asked only when it opened, so a right taken back left it running until the
    tab was closed (E1126). Closed as well when they cannot be read."""
    from app.core.dependencies import _get_user_by_id
    from app.db import async_session_factory

    try:
        async with async_session_factory() as session:
            user = await _get_user_by_id(session, user_id)
            if user is None:
                return False
            viewer = CurrentUser(
                user=user,
                permissions=[],
                accessible_site_ids={at.site_id for at in user.site_access},
                site_access_levels={at.site_id: at.access_level for at in user.site_access},
            )
            await _enforce_camera_access(session, viewer, camera_id, "live")
        return True
    except HTTPException:
        return False
    except Exception:
        logger.warning("Could not check the access to camera %s", camera_id, exc_info=True)
        return False


@sa_event.listens_for(CameraAccessGrant, "after_insert")
@sa_event.listens_for(CameraAccessGrant, "after_update")
@sa_event.listens_for(CameraAccessGrant, "after_delete")
def _camera_grant_changed(_mapper: Any, _connection: Any, grant: CameraAccessGrant) -> None:
    """The open live pictures of its holder ask again, as after a change of their sites."""
    note_access_change(grant, grant.user_id)


def _session_recheck(user: Any, camera_id: UUID, feed: str) -> Callable[[], Awaitable[bool]]:
    """A check a long-running feed calls between chunks: False once the viewer's
    session is no longer live (account disabled or deleted, signed out everywhere or
    on this device, organization retired) or may no longer watch this camera.

    A feed is authenticated when it opens and then runs for as long as the browser
    keeps it, so it asks the database again on the realtime socket's interval, as the
    live MSE relay does, and at once when the viewer's account, sign-in, sites or camera
    grants changed; it answers True in between. The first call always asks: that is when
    the sign-in behind the token is noted, which a later token refresh hides.
    """
    from app.api.v1.endpoints import websocket as realtime
    from app.core.session_revocation import session_jti_of

    claims = getattr(user, "token_claims", None) or {}
    viewer = realtime.ConnectionInfo(
        websocket=None,
        user_id=str(user.id),
        organization_id=str(user.organization_id) if user.organization_id else None,
        token_version=claims.get("tv", 0) or 0,
        access_jti=session_jti_of(claims),
    )
    checked_at = recheck_at = time.monotonic()

    async def still_signed_in() -> bool:
        nonlocal checked_at, recheck_at
        if time.monotonic() < recheck_at and not realtime.access_changed_since(
            viewer.user_id, checked_at
        ):
            return True
        checked_at = time.monotonic()
        recheck_at = checked_at + realtime._WS_REVALIDATION_INTERVAL_SECONDS
        if not await realtime._revalidate_ws_session(viewer):
            logger.info("%s stream closed for camera %s: session revoked", feed, camera_id)
            return False
        if not await _may_still_watch(viewer.user_id, camera_id):
            logger.info("%s stream closed for camera %s: access taken back", feed, camera_id)
            return False
        return True

    return still_signed_in


# =============================================================================
# MJPEG Stream Pool — shared resources for scalable multi-channel streaming
# =============================================================================


class _StreamPool:
    """
    Manages a global pool of active MJPEG streams to support up to 64+
    concurrent channels without exhausting resources.

    Key features:
      - Tracks active stream count for adaptive frame-rate
      - Per-NVR httpx client reuse (connection pooling)
      - Configurable FPS tiers based on load
    """

    FPS_TIERS = [
        (8, 10.0),  # ≤8 streams  → 10 fps (~100ms)
        (16, 5.0),  # ≤16 streams → 5 fps  (~200ms)
        (32, 3.0),  # ≤32 streams → 3 fps  (~333ms)
        (64, 2.0),  # ≤64 streams → 2 fps  (~500ms)
    ]
    FALLBACK_FPS = 1.0  # >64 streams

    def __init__(self) -> None:
        self._active: int = 0
        self._lock = asyncio.Lock()

    @property
    def active_streams(self) -> int:
        return self._active

    @property
    def target_fps(self) -> float:
        for threshold, fps in self.FPS_TIERS:
            if self._active <= threshold:
                return fps
        return self.FALLBACK_FPS

    @property
    def frame_interval(self) -> float:
        return 1.0 / self.target_fps

    async def acquire(self) -> int:
        async with self._lock:
            self._active += 1
            count = self._active
            logger.debug("Stream acquired — active=%d  target_fps=%.1f", count, self.target_fps)
            return count

    async def release(self) -> int:
        async with self._lock:
            self._active = max(0, self._active - 1)
            count = self._active
            logger.debug("Stream released — active=%d", count)
            return count


_stream_pool = _StreamPool()


# =============================================================================
# Per-NVR Connection Limiter — prevents overwhelming individual NVRs
# =============================================================================


class _NvrConnectionLimiter:
    """
    Enforces a per-NVR concurrent connection cap.

    Hikvision NVRs typically support 4-6 simultaneous MJPEG/ISAPI streaming
    sessions before degrading (dropped frames, 503 errors).  This limiter
    tracks connections per unique ``host:port`` and rejects new ones once
    the cap is reached -- allowing the frontend to degrade gracefully to
    snapshot mode instead of overloading the hardware.

    The snapshot cache counts as 1 connection per unique channel (not per
    viewer), since it deduplicates fetches.
    """

    MAX_PER_NVR = 6  # Hikvision safe limit for concurrent streams

    def __init__(self) -> None:
        self._counts: dict[str, int] = {}
        self._lock = asyncio.Lock()

    def _key(self, host: str, port: int) -> str:
        return f"{host}:{port}"

    async def acquire(self, host: str, port: int) -> bool:
        """Try to acquire a connection slot.  Returns False if NVR is at capacity."""
        key = self._key(host, port)
        async with self._lock:
            if key not in self._counts:
                self._counts[key] = 0

            # Non-blocking check using our own count (avoids private Semaphore._value)
            if self._counts[key] >= self.MAX_PER_NVR:
                logger.debug(
                    "NVR limiter: at capacity for %s (%d/%d)",
                    key,
                    self._counts[key],
                    self.MAX_PER_NVR,
                )
                return False

            self._counts[key] += 1
            logger.debug(
                "NVR limiter: acquired %s (%d/%d)", key, self._counts[key], self.MAX_PER_NVR
            )
        return True

    async def release(self, host: str, port: int) -> None:
        """Release a connection slot."""
        key = self._key(host, port)
        async with self._lock:
            self._counts[key] = max(0, self._counts.get(key, 1) - 1)
            logger.debug(
                "NVR limiter: released %s (%d/%d)", key, self._counts[key], self.MAX_PER_NVR
            )

    def get_stats(self) -> dict[str, dict[str, int]]:
        """Per-NVR connection stats for the /streams/stats endpoint."""
        return {
            key: {
                "active": count,
                "max": self.MAX_PER_NVR,
                "available": self.MAX_PER_NVR - count,
            }
            for key, count in self._counts.items()
            if count > 0  # only return NVRs with active connections
        }


_nvr_limiter = _NvrConnectionLimiter()


# =============================================================================
# SSRF pin — resolve+validate+pin a camera URL host (DNS-rebinding defense)
# =============================================================================


def _pin_url_to_resolved_ip(url: str) -> tuple[str, dict[str, str]]:
    """Resolve ``url``'s host ONCE, validate every resolved IP against the camera
    SSRF guard, and return ``(pinned_url, headers)`` with the host replaced by the
    validated IP literal and the original ``Host`` preserved in ``headers``.

    Pinning to the resolved IP stops httpx re-resolving the hostname on later
    requests from the same client — defeating a DNS-rebinding (TOCTOU) attack
    that would otherwise redirect a camera fetch to a cloud-metadata/internal
    endpoint after the camera passed creation-time validation. No-op for an
    IP-literal host (resolves to itself). Raises ValueError when the host is
    unresolvable or any resolved IP is blocked — callers MUST refuse the fetch.
    """
    import ipaddress
    import socket
    from urllib.parse import urlsplit, urlunsplit

    from app.modules.cameras.schemas import _is_address_allowed

    parts = urlsplit(url)
    hostname = parts.hostname
    if not hostname:
        raise ValueError("URL has no host")
    try:
        infos = socket.getaddrinfo(hostname, parts.port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"host {hostname!r} unresolvable") from exc
    ips = {ai[4][0] for ai in infos}
    if not ips or not all(_is_address_allowed(ipaddress.ip_address(ip)) for ip in ips):
        raise ValueError(f"host {hostname!r} resolves to a blocked IP")
    pinned = sorted(ips)[0]
    netloc = f"[{pinned}]" if ":" in pinned else pinned
    if parts.port:
        netloc = f"{netloc}:{parts.port}"
    pinned_url = urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    return pinned_url, {"Host": parts.netloc}


# =============================================================================
# Snapshot Cache — one fetch per camera channel shared across all viewers
# =============================================================================


class _SnapshotCache:
    """
    Caches the latest JPEG snapshot per (host:port, isapi_channel) key.

    When the first viewer subscribes, a background fetch task is started.
    Subsequent viewers for the same channel read from the shared cache,
    eliminating duplicate ISAPI /picture requests (e.g., 4 viewers = 1 fetch
    instead of 4 per interval).

    The fetch task stops automatically when the last viewer unsubscribes.
    """

    def __init__(self) -> None:
        self._frames: dict[str, bytes] = {}  # key -> latest JPEG
        self._viewers: dict[str, int] = {}  # key -> viewer count
        self._tasks: dict[str, asyncio.Task[None]] = {}  # key -> fetch task
        self._events: dict[str, asyncio.Event] = {}  # key -> new-frame signal
        self._nvr_held: set[str] = set()  # keys with active NVR slot
        self._lock = asyncio.Lock()

    @staticmethod
    def _key(host: str, port: int, isapi_ch: int) -> str:
        return f"{host}:{port}/{isapi_ch}"

    async def subscribe(
        self,
        host: str,
        port: int,
        isapi_ch: int,
        auth: Any,
        snapshot_url: str,
    ) -> str:
        """Register a viewer. Starts the fetch task if first subscriber."""
        key = self._key(host, port, isapi_ch)
        async with self._lock:
            self._viewers[key] = self._viewers.get(key, 0) + 1
            if key not in self._tasks or self._tasks[key].done():
                # Acquire NVR connection slot (1 per channel, not per viewer)
                if not await _nvr_limiter.acquire(host, port):
                    # NVR at capacity — don't start task, let caller degrade
                    self._viewers[key] = max(0, self._viewers[key] - 1)
                    if self._viewers[key] == 0:
                        self._viewers.pop(key, None)
                    logger.warning(
                        "Snapshot cache: NVR at capacity for %s, skipping",
                        key,
                    )
                    return key

                self._events[key] = asyncio.Event()
                self._nvr_held.add(key)
                self._tasks[key] = asyncio.create_task(
                    self._fetch_loop(key, host, port, auth, snapshot_url)
                )
                logger.info(
                    "Snapshot cache: started fetch for %s (viewers=%d)",
                    key,
                    self._viewers[key],
                )
            else:
                logger.debug(
                    "Snapshot cache: +1 viewer for %s (viewers=%d)",
                    key,
                    self._viewers[key],
                )
        return key

    async def unsubscribe(self, key: str) -> None:
        """Remove a viewer. Stops the fetch task when count hits zero."""
        async with self._lock:
            self._viewers[key] = max(0, self._viewers.get(key, 1) - 1)
            if self._viewers[key] == 0:
                task = self._tasks.pop(key, None)
                if task and not task.done():
                    task.cancel()
                self._frames.pop(key, None)
                self._events.pop(key, None)
                self._viewers.pop(key, None)
                # Release NVR slot only if still held (may have been released
                # by a crashed _fetch_loop already — prevents double-release)
                if key in self._nvr_held:
                    self._nvr_held.discard(key)
                    nvr_part = key.rsplit("/", 1)[0]  # "host:port"
                    if ":" in nvr_part:
                        h, p = nvr_part.rsplit(":", 1)
                        with contextlib.suppress(ValueError, TypeError):
                            await _nvr_limiter.release(h, int(p))
                logger.info("Snapshot cache: stopped fetch for %s", key)

    async def wait_frame(self, key: str) -> bytes | None:
        """Wait for the next frame, returns JPEG bytes or None if stopped."""
        evt = self._events.get(key)
        if not evt:
            return None
        # Wait for next set() — do NOT clear before wait (race condition).
        # Instead, clear AFTER wait returns so we don't miss a frame that
        # arrives between clear and wait.
        try:
            await asyncio.wait_for(evt.wait(), timeout=10.0)
        except TimeoutError:
            return None
        evt.clear()
        return self._frames.get(key)

    def get_frame(self, key: str) -> bytes | None:
        """Get the latest cached frame without waiting."""
        return self._frames.get(key)

    # the
    # caller previously did ``len(_snapshot_cache._viewers)`` which
    # is a private name and races against the snapshot fetch loop's
    # writes. Expose a tiny purpose-built accessor instead.
    def public_stats(self) -> dict[str, int]:
        """Return aggregate (non-identifying) snapshot-cache stats.

        Does NOT leak the per-channel viewer map — only the cardinality
        of active channels and total viewer count. Both are safe to
        surface in a /streams/stats endpoint.
        """
        return {
            "channels": len(self._viewers),
            "viewers": sum(self._viewers.values()) if self._viewers else 0,
        }

    async def _fetch_loop(
        self,
        key: str,
        host: str,
        port: int,
        auth: Any,
        snapshot_url: str,
    ) -> None:
        """Background task: fetch snapshots at pool-managed intervals."""
        import httpx

        # SSRF / DNS-rebinding hardening: pin the reused (Digest-authed) client to
        # the validated IP so httpx can't re-resolve the hostname mid-loop and be
        # rebound to a metadata/internal endpoint (TOCTOU). See _pin_url_to_resolved_ip.
        try:
            snapshot_url, _pin_headers = await asyncio.to_thread(
                _pin_url_to_resolved_ip, snapshot_url
            )
        except ValueError as exc:
            logger.warning("snapshot fetch refused (SSRF) key=%s: %s", key, exc)
            return

        consecutive_errors = 0
        try:
            async with build_async_client(
                auth=auth,
                timeout=httpx.Timeout(10.0, connect=5.0),
                limits=httpx.Limits(max_connections=2, max_keepalive_connections=1),
                headers=_pin_headers,
            ) as client:
                while self._viewers.get(key, 0) > 0:
                    interval = _stream_pool.frame_interval
                    try:
                        resp = await client.get(snapshot_url)
                        if resp.status_code == 200 and resp.content:
                            # Update frame and signal under lock to avoid
                            # race with unsubscribe() removing the event
                            async with self._lock:
                                if key in self._events:
                                    self._frames[key] = resp.content
                                    self._events[key].set()
                            consecutive_errors = 0
                        else:
                            consecutive_errors += 1
                    except (httpx.RemoteProtocolError, httpx.ReadError):
                        break
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        consecutive_errors += 1

                    if consecutive_errors >= 10:
                        logger.warning("Snapshot cache: 10 errors on %s, stopping", key)
                        break
                    elif consecutive_errors > 0:
                        await asyncio.sleep(min(interval * (1 + consecutive_errors), 5.0))
                    else:
                        await asyncio.sleep(interval)
        except asyncio.CancelledError:
            pass
        except Exception:
            logger.exception("Snapshot cache: fetch loop crashed for %s", key)
        finally:
            # Release NVR slot when task exits (crash, errors, cancellation)
            # to prevent phantom slot leaks. Uses _nvr_held set to coordinate
            # with unsubscribe() and prevent double-release.
            async with self._lock:
                if key in self._nvr_held:
                    self._nvr_held.discard(key)
                    with contextlib.suppress(Exception):
                        await _nvr_limiter.release(host, port)


_snapshot_cache = _SnapshotCache()


# =============================================================================
# Adapter Connection Cache — reuses authenticated HikvisionAdapter instances
# =============================================================================
#
# the legacy NVR endpoints
# (system-info, network, recording-status, storage, etc.) each created
# a fresh ``HikvisionAdapter`` per request, paying the full TCP +
# Digest auth handshake (~200ms) on every dashboard tab. The dashboard
# hits 6+ endpoints concurrently per NVR. Replace with a small
# process-local LRU keyed by ``(host, port, username)`` with a 30-second
# TTL (mirrors the Proxmox ``_ConnectionCache`` pattern).
#
# Adapters cached here are reused — callers must NOT call
# ``adapter.disconnect()`` on a cached instance; use the
# ``get_or_create_hikvision_adapter`` context-manager wrapper which
# handles ref-counting + lifecycle.


class _HikvisionAdapterCache:
    """LRU cache of authenticated HikvisionAdapter instances.

    Keyed by the address and the whole login: without the password in it, a record with a
    wrong one, or with none, was given the connection another record had signed in with.
    Only a keyed digest of the password is held. Entries expire after
    :attr:`_TTL_SECONDS`.
    """

    _TTL_SECONDS = 30
    _MAX_ENTRIES = 32

    def __init__(self) -> None:
        # value = (cached_at_monotonic, adapter)
        self._cache: dict[tuple[str, int, str, bytes], tuple[float, Any]] = {}
        self._lock = asyncio.Lock()
        self._digest_key = secrets.token_bytes(32)

    def _make_key(
        self, host: str, port: int, username: str, password: str | None
    ) -> tuple[str, int, str, bytes]:
        digest = hashlib.blake2b((password or "").encode(), key=self._digest_key).digest()
        return (host, int(port), username, digest)

    async def get(self, host: str, port: int, username: str, password: str | None) -> Any | None:
        import time

        key = self._make_key(host, port, username, password)
        async with self._lock:
            entry = self._cache.get(key)
            if not entry:
                return None
            cached_at, adapter = entry
            if time.monotonic() - cached_at >= self._TTL_SECONDS:
                # Expired — drop the entry and the caller will create
                # a fresh adapter. We do NOT close the expired adapter
                # here because another request may still be using it.
                self._cache.pop(key, None)
                return None
            # Mark it freshly-used (simple LRU).
            self._cache[key] = (
                time.monotonic(),
                adapter,
            )
            return adapter

    async def put(
        self,
        host: str,
        port: int,
        username: str,
        password: str | None,
        adapter: Any,
    ) -> None:
        import time

        async with self._lock:
            self._cache[self._make_key(host, port, username, password)] = (
                time.monotonic(),
                adapter,
            )
            # Best-effort cap — drop the oldest entry over the limit.
            # Closing the evicted adapter is fire-and-forget so we
            # don't block the lock on a network round-trip.
            if len(self._cache) > self._MAX_ENTRIES:
                oldest_key = min(
                    self._cache.items(),
                    key=lambda kv: kv[1][0],
                )[0]
                _, evicted = self._cache.pop(oldest_key)
                with contextlib.suppress(Exception):
                    # Attach a done-callback so a failed disconnect()
                    # surfaces in logs instead of being a silent
                    # orphan task. Eviction is best-effort; the task
                    # is short-lived (httpx.aclose) and its result is
                    # only useful as a diagnostic.
                    _t = asyncio.create_task(evicted.disconnect())
                    # Retain a STRONG ref: the event loop only weakly references
                    # tasks, so a bare create_task held in a local can be
                    # GC-killed before disconnect() runs, leaking the adapter's
                    # httpx client on every eviction.
                    _HIKVISION_EVICT_TASKS.add(_t)

                    def _on_disconnect_done(t: "asyncio.Task[Any]") -> None:
                        _HIKVISION_EVICT_TASKS.discard(t)
                        if t.cancelled():
                            return
                        e = t.exception()
                        if e is not None:
                            import logging as _lg

                            _lg.getLogger(__name__).debug(
                                "Hikvision adapter evicted disconnect failed: %s",
                                e,
                            )

                    _t.add_done_callback(_on_disconnect_done)


# Strong refs for fire-and-forget eviction disconnect() tasks so they aren't
# GC-killed before completing.
_HIKVISION_EVICT_TASKS: set["asyncio.Task[Any]"] = set()

_hikvision_adapter_cache = _HikvisionAdapterCache()


@contextlib.asynccontextmanager
async def get_or_create_hikvision_adapter(
    host: str,
    port: int,
    username: str,
    password: str,
):
    """Yield a connected ``HikvisionAdapter``, reusing from the LRU.

    Callers should use this in a ``with`` block instead of manually
    constructing + ``disconnect()``-ing — the cache owns the
    lifecycle. Cache misses transparently create a fresh adapter and
    put it into the cache so the next request gets a warm connection.
    """
    from app.adapters.hikvision.adapter import HikvisionAdapter

    cached = await _hikvision_adapter_cache.get(host, port, username, password)
    if cached is not None:
        # Hot path — adapter is already connected.
        yield cached
        return

    adapter = HikvisionAdapter(
        host=host,
        username=username,
        password=password,
        port=port,
    )
    await adapter.connect()
    await _hikvision_adapter_cache.put(host, port, username, password, adapter)
    yield adapter


router = APIRouter(tags=["Cameras"])


def get_camera_service(
    session: Annotated[AsyncSession, Depends(get_session)],
) -> CameraService:
    return CameraService(db=session)


def get_stream_service(
    session: Annotated[AsyncSession, Depends(get_session)],
) -> StreamService:
    return StreamService(db=session)


def get_recording_service(
    session: Annotated[AsyncSession, Depends(get_session)],
) -> RecordingService:
    return RecordingService(db=session)


def get_nvr_service(
    session: Annotated[AsyncSession, Depends(get_session)],
) -> NVRService:
    return NVRService(db=session)


def get_ptz_service(
    session: Annotated[AsyncSession, Depends(get_session)],
) -> PTZService:
    return PTZService(db=session)


def get_event_service(
    session: Annotated[AsyncSession, Depends(get_session)],
) -> CameraEventService:
    return CameraEventService(db=session)


def get_discovery_service(
    session: Annotated[AsyncSession, Depends(get_session)],
) -> NVRDiscoveryService:
    return NVRDiscoveryService(db=session)


# =============================================================================
# Helpers
# =============================================================================


async def _camera_nvr(camera: Any, session: AsyncSession) -> Any:
    """The NVR a camera is reached through, or None (also for a soft-deleted one)."""
    if not getattr(camera, "nvr_id", None):
        return None
    # SECURITY: filter by camera's org to prevent cross-tenant NVR credential access.
    # A soft-deleted NVR is no longer managed: its stored credentials are
    # not used, as in the service-side lookups (CameraService, StreamService).
    result = await session.execute(
        select(NVRModel).where(
            NVRModel.id == camera.nvr_id,
            NVRModel.organization_id == camera.organization_id,
            NVRModel.deleted_at.is_(None),
        )
    )
    return result.scalar_one_or_none()


async def _camera_device_host(camera: Any, session: AsyncSession) -> str | None:
    """The host the device a camera is reached at is STORED under: its NVR's
    when it is reached through one, else its own. Unlike the checked address
    :func:`_resolve_credentials` returns, this is the device's stable name, the
    one the pollers key its slot on (``nvr_slot_key``), and the only host a
    stored stream URL may carry the stored login to."""
    nvr = await _camera_nvr(camera, session)
    return nvr.ip_address if nvr else getattr(camera, "ip_address", None)


async def _camera_rtsp_port(camera: Any, session: AsyncSession) -> int:
    """:func:`known_rtsp_port`, with the device's host read only for a stored stream
    address to be compared with."""
    stored = getattr(camera, "rtsp_main_stream", None) or getattr(camera, "rtsp_sub_stream", None)
    host = await _camera_device_host(camera, session) if stored else None
    return known_rtsp_port(camera, host)


def _rtsp_with_login(url: str, username: str, password: str) -> str:
    """``url`` with the login in its authority (unchanged if it carries one)."""
    from urllib.parse import urlsplit, urlunsplit

    parts = urlsplit(url)
    if "@" in parts.netloc or not username:
        return url
    creds = f"{quote(username, safe='')}:{quote(password or '', safe='')}"
    return urlunsplit(
        (parts.scheme, f"{creds}@{parts.netloc}", parts.path, parts.query, parts.fragment)
    )


_STORED_STREAM_REFUSED = (
    "This camera's stored stream address is not one FreeSDN opens (an address stored "
    "without the usual check, for example by a restore). Edit the camera's stream address."
)


def _checked_and_pinned(stored: str) -> str:
    """``stored`` after the request check, with its host replaced by the address the
    check accepted (its own login, if it carries one, kept). Raises ValueError.

    The name is resolved once, by the pin, which checks every address it gets: the
    request check resolved it too, and a rotating record could answer the two lookups
    differently (12-18 review, Medium)."""
    from urllib.parse import urlsplit, urlunsplit

    from app.modules.cameras.schemas import _validate_url_not_ssrf

    checked = str(_validate_url_not_ssrf(stored, resolve=False))
    pinned, _ = _pin_url_to_resolved_ip(checked)
    netloc = urlsplit(checked).netloc
    if "@" not in netloc:
        return pinned
    moved = urlsplit(pinned)
    login = netloc.rsplit("@", 1)[0]
    return urlunsplit(
        (moved.scheme, f"{login}@{moved.netloc}", moved.path, moved.query, moved.fragment)
    )


async def _stored_stream_as_stored(stored: str) -> str:
    """A stored stream address opened as it is, after the check a request that sets it
    gets (``_validate_url_not_ssrf``: rtsp/rtsps/http/https and no blocked host).

    A restore writes camera rows without the request check (security review
    2026-12-12, N1), so the address is checked where it is used. A host name in it is
    resolved once, here, and go2rtc is given the address that was checked: given the
    name, go2rtc resolved it again after the check, to an address the check never saw
    (DNS rebinding; 12-17 evening security review, Medium). 422 when refused.
    """
    try:
        return await asyncio.to_thread(_checked_and_pinned, str(stored))
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=_STORED_STREAM_REFUSED
        ) from None


async def _main_stream_with_login(
    camera: Any, session: AsyncSession, address: str, username: str, password: str
) -> str:
    """The main RTSP stream to open with the stored login, for HLS and ffprobe."""
    return await _stream_with_login(
        camera.rtsp_main_stream, camera, session, address, username, password
    )


async def _live_stream_with_login(
    camera: Any, session: AsyncSession, address: str, username: str, password: str, quality: str
) -> str:
    """The RTSP stream the low-latency live view (MSE, fragmented MP4) opens.

    It was always the Hikvision path on port 554: another vendor's camera, or one with
    another RTSP port, failed on both before the page fell back to MJPEG (E180). A
    Hikvision device is still asked for its own channel when the stored address names
    another host: cameras of an NVR moved before 27.01 keep the old one.
    """
    main = getattr(camera, "rtsp_main_stream", None)
    stored = main if quality == "main" else getattr(camera, "rtsp_sub_stream", None)
    if not _is_hikvision_camera(camera):
        stored = stored or main
    elif stored:
        try:
            named = normalize_host(stored)
        except ValueError:
            named = None
        if named is None or named != normalize_host(await _camera_device_host(camera, session)):
            stored = None
    return await _stream_with_login(
        stored, camera, session, address, username, password, sub=quality != "main"
    )


_NO_STREAM_ADDRESS = (
    "No stream address is stored for this camera, and FreeSDN knows the usual one of "
    "Hikvision cameras only. Enter the main stream address in the camera's settings."
)


async def _stream_with_login(
    stored: str | None,
    camera: Any,
    session: AsyncSession,
    address: str,
    username: str,
    password: str,
    *,
    sub: bool = False,
) -> str:
    """A camera's ``stored`` RTSP stream address, to open with the stored login.

    The stored address carries the right NVR host and channel but
    no login, so it gets the stored one, but only when its host is the stored
    host of the device that login belongs to (the camera's, or its NVR's when
    it is reached through one). It is then sent to ``address``, the checked
    address :func:`_resolve_credentials` returned, so the name is not resolved
    again after the check. A stored URL naming any other host is a different
    source: it is opened as stored, without the login, so a camera record
    cannot send a recorder's password to a host of its choosing. With no
    stored URL the channel formula is built on the checked address, for a recorder's
    camera and a Hikvision one; 409 for another brand's.
    """
    from urllib.parse import urlsplit, urlunsplit

    if not stored:
        # The recorder's own path, whatever is connected to it; alone, a camera of another
        # brand has no such path, and failed as if it were offline (E1231).
        brand = getattr(camera, "vendor", None) or getattr(camera, "device_type", None)
        if brand and not getattr(camera, "nvr_id", None) and not _is_hikvision_camera(camera):
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=_NO_STREAM_ADDRESS)
        channel = (camera.channel_id or 1) * 100 + (2 if sub else 1)
        known = await _camera_rtsp_port(camera, session)
        return _rtsp_with_login(
            f"rtsp://{url_host(address)}:{known}/Streaming/Channels/{channel}", username, password
        )
    # The masked login a camera imported before 27.01 was stored with: none at all (E161).
    stored = stored.replace("://***:***@", "://", 1)
    try:
        parts = urlsplit(stored)
        port = parts.port
    except ValueError:
        return await _stored_stream_as_stored(stored)
    if "@" in parts.netloc:
        return await _stored_stream_as_stored(stored)
    stored_name = normalize_host(parts.hostname)
    if stored_name is None or stored_name != normalize_host(
        await _camera_device_host(camera, session)
    ):
        return await _stored_stream_as_stored(stored)
    host = url_host(address)
    netloc = f"{host}:{port}" if port else host
    pinned = urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    return _rtsp_with_login(pinned, username, password)


async def _resolve_credentials(
    camera: Any,
    session: AsyncSession,
    *,
    vendor: str | None = None,
) -> tuple[str, int, str, str]:
    """
    Resolve host / port / username / password for a camera.
    Uses the parent NVR's credentials when the camera is NVR-attached.
    Returns (host, port, username, password) or raises HTTPException.
    ``port`` is the web port of the adapter the caller builds (``vendor``; see
    ``camera_web_port``), never a standalone camera's RTSP port for ISAPI.
    """
    nvr = await _camera_nvr(camera, session)
    stored_host = nvr.ip_address if nvr else camera.ip_address
    port = camera_web_port(camera, nvr, vendor)
    username = nvr.username if nvr else camera.username
    password_enc = nvr.password_encrypted if nvr else camera.password_encrypted

    if not username or not password_enc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No credentials available for this camera",
        )

    host = await _pinned_camera_address(stored_host)
    password = decrypt_credential(password_enc)
    return host, port, username, password


async def _pinned_camera_address(stored_host: Any) -> str:
    """The checked address to send a stored camera or NVR login to.

    Every caller pastes the result into an ISAPI, ONVIF or RTSP URL with the
    stored login. Handing the transport the stored name would let it resolve
    the name again, after the check, to an address the check never saw (DNS
    rebinding), as cameras/service.py and the camera tasks already avoid. The
    check resolves DNS, so it runs in a thread. Raises HTTP 400 when the stored
    host is refused.
    """
    from app.modules.cameras.host_guard import check_stored_camera_host

    try:
        return await asyncio.to_thread(check_stored_camera_host, stored_host)
    except CameraHostRefused as exc:
        raise _host_refused(exc) from exc


def _host_refused(exc: CameraHostRefused) -> HTTPException:
    return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=reply_text(exc))


async def _refuse_blocked_names(data: dict[str, Any]) -> None:
    """422, as from the request's own check, for a name that resolves to a blocked address.
    That check looks no name up: it runs in the event loop, where a slow name server held
    every other request up (E830)."""
    from app.modules.cameras.schemas import _validate_host_not_ssrf, _validate_url_not_ssrf

    for field, check in (
        ("host", _validate_host_not_ssrf),
        ("ip_address", _validate_host_not_ssrf),
        ("rtsp_main_stream", _validate_url_not_ssrf),
        ("rtsp_sub_stream", _validate_url_not_ssrf),
        ("api_url", _validate_url_not_ssrf),
    ):
        if data.get(field):
            await refuse_a_blocked_name(field, check, data[field])


async def _refuse_public_addresses(data: dict[str, Any], stored: Any = None) -> None:
    """400 for a camera or recorder saved with a public host: it was refused later, at its
    first read (E791). A stream address with a login of its own is judged as well: it is
    opened as it is, so that login went to a public address without the guard.

    Only what this request changes: one that was ``stored`` with a public address before
    can still be renamed, moved to another site or switched off.
    """
    from urllib.parse import urlsplit

    def stream_host(address: str) -> str | None:
        try:
            return normalize_host(urlsplit(address).hostname)
        except ValueError:  # no address at all
            return None

    await _refuse_blocked_names(data)
    hosts: list[str | None] = []
    host = data.get("ip_address")
    if host and normalize_host(host) != normalize_host(getattr(stored, "ip_address", None)):
        hosts.append(host)
    for field in ("rtsp_main_stream", "rtsp_sub_stream"):
        address = data.get(field) or ""
        before = getattr(stored, field, None) or ""
        # Another path or port on the host it is stored with is no move (E831).
        if "@" in urlsplit(address).netloc and stream_host(address) != stream_host(before):
            hosts.append(urlsplit(address).hostname)
    try:
        for each in hosts:
            await asyncio.to_thread(refuse_a_public_camera_host, each)
    except CameraHostRefused as exc:
        raise _host_refused(exc) from None


def _camera_slot_key(camera: Any, stored_host: Any) -> str:
    """The device a camera is reached at: its NVR when it is reached through one
    (``stored_host`` is then the NVR's), else the camera itself. A camera write
    has no controller row, so it names this key to take the device's turn.

    ``stored_host`` is the host as stored, never the checked address a
    connection is pinned to: a poller keys an NVR stored as ``nvr.example`` on
    that name, so a key on the address it resolved to would be a second lock
    on the same recorder."""
    return host_slot_key(stored_host, fallback=f"camera:{camera.id}")


async def _camera_device_slot(camera: Any, session: AsyncSession) -> str:
    """:func:`_camera_slot_key` for the device's stored host."""
    return _camera_slot_key(camera, await _camera_device_host(camera, session))


async def _camera_turn(camera: Any, session: AsyncSession) -> None:
    """A page's live read of a camera waits briefly for its device's turn (the
    NVR's when the camera is reached through one), or is answered with its last
    response (app/services/device_live_read.py). Live video and snapshots do not
    take a turn: they have their own per-recorder limiter and must not wait on a
    poll.
    """
    await take_device_turn(await _camera_device_slot(camera, session))


# =============================================================================
# Camera CRUD Endpoints
# =============================================================================


@router.get("/", response_model=CameraListResponse)
async def list_cameras(
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    site_id: UUID | None = None,
    nvr_id: UUID | None = None,
    status: str | None = None,
    search: str | None = Query(None, max_length=255),
    vendor: str | None = Query(None, max_length=100),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
) -> Any:
    """List all cameras with optional filters (server-side search + pagination)."""
    _sites = reachable_site_ids(current_user)
    cameras = await service.list_cameras(
        site_id=site_id,
        nvr_id=nvr_id,
        status=status,
        search=search,
        vendor=vendor,
        limit=limit,
        offset=offset,
        organization_id=org_scope_or_platform(current_user),
        accessible_site_ids=_sites,
    )
    # Batched parent-NVR resolution (id+name) so the UI can filter/group by NVR
    # without dereferencing the lazy="raise" Camera.nvr relationship (no N+1).
    await service.attach_nvr_refs(cameras)
    total = await service.count_cameras(
        site_id=site_id,
        nvr_id=nvr_id,
        status=status,
        search=search,
        vendor=vendor,
        organization_id=org_scope_or_platform(current_user),
        accessible_site_ids=_sites,
    )
    return {"items": cameras, "total": total, "limit": limit, "offset": offset}


@router.get("/stats", response_model=CameraStatsResponse)
async def get_camera_stats(
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    site_id: UUID | None = None,
) -> Any:
    """Get camera statistics."""
    # R5 site-grant: a site-limited caller's aggregate must not span sibling
    # sites. Fold the per-user grant (no-op for super/org-admin).
    _sites = reachable_site_ids(current_user)
    return await service.get_camera_stats(
        site_id=site_id,
        organization_id=org_scope_or_platform(current_user),
        accessible_site_ids=_sites,
    )


@router.get("/{camera_id}", response_model=CameraResponse)
async def get_camera(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
) -> Any:
    """Get a camera by ID."""
    try:
        cam = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
        assert_can_access_site(current_user, cam.site_id, detail="Camera not found")
        await service.attach_nvr_refs([cam])
        return cam
    except CameraNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Camera not found",
        )


def _owning_org(current_user: Any) -> UUID:
    """The organization a new camera or NVR belongs to: the caller's own, the one its
    site is checked against. Not ``org_scope_or_platform``, a READ filter whose None
    means "every organization" for an unscoped super_admin: that None reached the
    INSERT of a NOT NULL column, so the lab admin's first camera was a 500 (2026-12-09).
    """
    org = getattr(current_user, "organization_id", None)
    if org is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Organization context required"
        )
    return cast(UUID, org)


def _record_org(current_user: Any, about: Any = None) -> UUID | None:
    """Whose an audit entry or an event is: the organization of the camera, the recorder or
    whatever it is about, else the caller's own.

    ``org_scope_or_platform`` is a filter for reading. For the first administrator of an
    installation it says None, "every organization": what they did with a camera was
    recorded under no organization, which its administrators do not see, and no rule or
    webhook of the organization ever saw the event (E1759).
    """
    return (
        getattr(about, "organization_id", None)
        or org_scope_or_platform(current_user)
        or current_user.organization_id
    )


@router.post("/", status_code=status.HTTP_201_CREATED, response_model=CameraResponse)
async def create_camera(
    body: CameraCreateRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
) -> Any:
    """Create a new camera."""
    data = body.model_dump(exclude_unset=True)
    # a site-limited user may only create cameras in granted sites.
    assert_can_access_site(current_user, data.get("site_id"), detail="Site not found")
    await _refuse_public_addresses(data)
    # Encrypt password if provided
    if "password" in data:
        data["password_encrypted"] = encrypt_credential(data.pop("password"))
    # the owning org is the caller's own (_owning_org): a scoped super_admin key
    # or any caller without an org fails closed (403) BEFORE the row is created —
    # never an org=None orphan.
    data["organization_id"] = _owning_org(current_user)
    # TI-04: the per-user grant check above is a NO-OP for org_admin / grant-less
    # users, and the camera.site_id DB FK targets the GLOBAL core.sites table with
    # no org constraint — so without this an org-A admin could attach an org-B
    # site_id (cross-org dangling FK / integrity break). Verify membership
    # explicitly (mirrors voip's _assert_site_in_org).
    if data.get("site_id") is not None:
        from sqlalchemy import select as _select

        from app.models.core import Site as _Site

        site_ok = await service.db.scalar(
            _select(_Site.id).where(
                _Site.id == data["site_id"],
                _Site.organization_id == current_user.organization_id,
                _Site.deleted_at.is_(None),
            )
        )
        if not site_ok:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Site not found")
    camera = await service.create_camera(data)
    # Audit log
    audit = AuditService(db=service.db)
    await audit.log(
        action=AuditAction.CREATE,
        resource_type=ResourceType.CAMERA,
        resource_id=camera.id,
        resource_name=getattr(camera, "name", None),
        organization_id=_record_org(current_user, camera),
        actor_id=current_user.id,
        changes={"name": {"old": None, "new": data.get("name")}},
    )
    return camera


@router.patch("/{camera_id}", response_model=CameraResponse)
async def update_camera(
    camera_id: UUID,
    body: CameraUpdateRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
) -> Any:
    """Update a camera."""
    try:
        # Verify camera belongs to user's org before updating
        cam = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
        assert_can_access_site(current_user, cam.site_id, detail="Camera not found")
        await _enforce_camera_access(service.db, current_user, camera_id, "configure")
        data = body.model_dump(exclude_unset=True)
        refuse_null(data, Camera)
        await _refuse_public_addresses(data, cam)
        await _enforce_stream_address(service.db, current_user, cam, data)

        # The refusal of a move without the password asked for a field this request did
        # not have: a camera with a login of its own could not move at all (E1444).
        if password := data.pop("password", None):
            data["password_encrypted"] = encrypt_credential(password)

        # Persist stream_encryption_key into the settings JSONB
        enc_key = data.pop("stream_encryption_key", None)
        if enc_key is not None:
            # As they are stored now: they are written back whole (E396, E1825).
            await service.db.refresh(cam, ["settings"], with_for_update={"key_share": True})
            settings = dict(getattr(cam, "settings", None) or {})
            if enc_key == "":
                settings.pop("stream_encryption_key", None)
            else:
                settings["stream_encryption_key"] = enc_key
            data["settings"] = settings

        updated = await service.update_camera(
            camera_id, data, organization_id=org_scope_or_platform(current_user)
        )
        # Audit log
        audit = AuditService(db=service.db)
        await audit.log(
            action=AuditAction.UPDATE,
            resource_type=ResourceType.CAMERA,
            resource_id=camera_id,
            resource_name=getattr(updated, "name", None),
            organization_id=_record_org(current_user, cam),
            actor_id=current_user.id,
            # CONV2-005: rtsp_*_stream URLs embed credentials (rtsp://user:pass@host).
            # The audit sanitizer is key-name based and would store these verbatim in
            # /security/audit-logs — mask the credential-bearing URL fields here.
            changes={
                k: {"new": ("[redacted]" if k in ("rtsp_main_stream", "rtsp_sub_stream") else v)}
                for k, v in data.items()
                if k not in ("password_encrypted", "settings")
            },
        )
        return updated
    except CameraNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Camera not found",
        )
    except CameraLoginWouldMove as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=reply_text(exc)) from exc


@router.delete(
    "/{camera_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(removes_a_record)],
)
async def delete_camera(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
) -> None:
    """Delete a camera."""
    try:
        # Verify camera belongs to user's org before deleting
        cam = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
        assert_can_access_site(current_user, cam.site_id, detail="Camera not found")
        await _enforce_camera_access(service.db, current_user, camera_id, "configure")
        await service.delete_camera(camera_id, organization_id=org_scope_or_platform(current_user))
        # Audit log
        audit = AuditService(db=service.db)
        await audit.log(
            action=AuditAction.DELETE,
            resource_type=ResourceType.CAMERA,
            resource_id=camera_id,
            resource_name=getattr(cam, "name", None),
            organization_id=_record_org(current_user, cam),
            actor_id=current_user.id,
        )
    except CameraNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Camera not found",
        )


# =============================================================================
# Streaming Endpoints
# =============================================================================


@router.get("/{camera_id}/stream", response_model=StreamUrlResponse)
async def get_stream_url(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[StreamService, Depends(get_stream_service)],
    stream_type: str = Query("main", pattern="^(main|sub)$"),
    protocol: str = Query("hls", pattern="^(rtsp|hls|webrtc)$"),
) -> Any:
    """Get streaming URL for a camera."""
    # the rtsp protocol returns a URL with the camera's OWN decrypted
    # credentials injected — that is a direct-device-access action, not a plain
    # view. Require the stronger ``cameras.access`` permission so a
    # ``cameras.view``-only viewer (who still gets the proxied HLS/WebRTC stream,
    # no creds) cannot extract the device credentials. has_permission is
    # scope-aware, so a narrowed API key needs cameras.access in its scopes too.
    if protocol == "rtsp" and not current_user.has_permission("cameras.access"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="cameras.access permission is required for credential-bearing RTSP stream URLs",
        )
    # The per-camera live grant, as for the proxied stream (found in review
    # of 26.11.3: this route checked only the module permission).
    await _enforce_camera_access(service.db, current_user, camera_id, "live")
    try:
        url = await service.get_stream_url(
            camera_id,
            stream_type,
            protocol,
            organization_id=org_scope_or_platform(current_user),
            accessible_site_ids=reachable_site_ids(current_user),
        )
        if protocol == "rtsp":
            # Handing out the camera's own login is recorded: who, which camera,
            # which stream. Never the URL or the password. Committed before the
            # URL leaves, so an issuance cannot outrun its record: without a
            # committed record the URL is not returned at all.
            try:
                await AuditService(db=service.db).log(
                    action=AuditAction.READ,
                    resource_type=ResourceType.CAMERA,
                    resource_id=camera_id,
                    organization_id=_record_org(current_user),
                    actor_id=current_user.id,
                    extra_metadata={
                        "action": "rtsp_stream_url_issued",
                        "stream_type": stream_type,
                    },
                    strict=True,
                )
                await service.db.commit()
            except Exception:
                logger.error("RTSP URL for camera %s withheld: audit write failed", camera_id)
                with contextlib.suppress(Exception):
                    await service.db.rollback()
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="The stream URL could not be recorded in the audit log; try again.",
                ) from None
        return {"url": url, "protocol": protocol}
    except CameraNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Camera not found",
        )
    except CameraError as exc:
        # The camera's stored host was refused: its login is not handed out.
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=reply_text(exc)
        ) from exc


@router.get("/{camera_id}/snapshot")
async def get_snapshot(
    camera_id: UUID,
    request: Request,
    service: Annotated[StreamService, Depends(get_stream_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
    token: str | None = Query(None),
) -> Any:
    """Get a snapshot from a camera.

    Accepts auth via standard Bearer header or ``?token=`` query param
    (needed for ``<img src>`` tags which cannot send headers).
    """
    user = await _authenticate_media_request(request, session, token, camera_id=camera_id)
    await _enforce_camera_access(session, user, camera_id, "live")

    try:
        image_data = await service.get_snapshot(
            camera_id, organization_id=user.organization_id, free_connection=True
        )
        if image_data:
            return Response(
                content=image_data,
                media_type="image/jpeg",
                headers={
                    "Cache-Control": "no-store",
                    "Referrer-Policy": "no-referrer",
                    "X-Content-Type-Options": "nosniff",
                },
            )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Snapshot not available",
        )
    except CameraNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Camera not found",
        )
    except StreamError as e:
        # The camera/NVR interaction failed (unreachable, timeout, auth, or no
        # usable frame) — that's an upstream gateway failure, not an internal
        # server error. 502 matches how the NVR discovery/import/storage
        # endpoints in this file already surface device-communication failures.
        logger.warning("Snapshot upstream error for %s: %s", camera_id, e)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Upstream camera/NVR did not return a snapshot",
        )


@router.get("/{camera_id}/playback-frame")
async def get_playback_frame(
    camera_id: UUID,
    request: Request,
    service: Annotated[RecordingService, Depends(get_recording_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
    time: datetime = Query(..., description="ISO 8601 instant to seek the recording to"),
    token: str | None = Query(None),
) -> Any:
    """Return a single recorded JPEG frame at an absolute playback time.

    This is the *recording* equivalent of ``/snapshot``: it seeks the NVR's
    stored recording to ``time`` and extracts one frame (via the adapter's
    ffmpeg-backed grab), rather than returning the live image. Used by the
    multi-camera playback wall so each tile shows the recording at the
    shared playhead position.

    Auth mirrors ``/snapshot``: a stream-scoped ``?token=`` (for ``<img src>``)
    or the standard cookie/Bearer session. Org-scoping is enforced in the
    service when resolving the camera + NVR credentials.
    """
    user = await _authenticate_media_request(request, session, token, camera_id=camera_id)
    await _enforce_camera_access(session, user, camera_id, "playback")

    try:
        frame, clock = await service.get_playback_frame(
            camera_id,
            time,
            organization_id=user.organization_id,
            free_connection=True,
        )
        headers = {
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
        }
        if clock is not None:
            # how the frame's time allowed for the recorder's clock (never silently)
            info = clock.info()
            headers |= clock_headers(
                "X-Recorder-Clock", info["offset_s"], info["shift_s"], info["measured_at"]
            )
        return Response(content=frame, media_type="image/jpeg", headers=headers)
    except CameraNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Camera not found",
        )
    except FootageNotYetRecordedError as e:
        # the recorder's own clock has not reached this time (its message says
        # what the clock reads; no login in it)
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=reply_text(e)) from None
    except RecordingError as e:
        # No recorded frame at this time, missing creds, or an adapter
        # without playback support — surface honestly so the UI can fall
        # back instead of mislabeling a live snapshot as a recording.
        logger.info("Playback frame unavailable for %s: %s", camera_id, e)
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No recorded frame available at the requested time",
        )


@router.get("/{camera_id}/stream/mjpeg")
async def stream_mjpeg(
    camera_id: UUID,
    request: Request,
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
    quality: str = Query("sub", pattern="^(main|sub)$"),
    max_fps: float = Query(0, ge=0, le=30, description="Max FPS cap (0 = auto)"),
    token: str | None = Query(None),
) -> Any:
    """
    Proxy an MJPEG stream from a Hikvision camera/NVR channel.

    Scales to 64+ concurrent channels via adaptive frame-rate:
      - ≤8 streams  → 10 fps
      - ≤16 streams → 5 fps
      - ≤32 streams → 3 fps
      - ≤64 streams → 2 fps
      - >64 streams → 1 fps

    Pass ``max_fps`` to override the auto-scaling cap.

    the previous version
    accepted long-lived access tokens via ``?token=`` which then
    leaked into nginx access logs, browser history, and Referer
    headers. The fix:
      * If cookie auth is present (browser session), it is the
        PRIMARY credential — prefer it and ignore any redundant
        ``?token=``. A same-origin ``<img src>`` always attaches the
        cookie, and the FE also appends a short-lived stream token
        (the legacy auth path for tags that can't set headers), so
        cookie+token arriving together is the *normal* browser case,
        not an attack. The cookie still outranks the token, so a
        leaked URL can't bypass or downgrade cookie auth.
      * Otherwise accept ``?token=`` ONLY when it's a stream-scoped
        token (60s TTL) issued via ``/stream-token``. Bearer header
        remains a first-class auth path for clients that can set it.
    """
    import httpx

    from app.adapters.hikvision.adapter import DigestAuthHandler

    # If the browser sent a cookie session, prefer it and drop the
    # redundant ?token=. A same-origin <img>/<video> request ALWAYS
    # attaches the cookie (path=/api/v1/), and the FE also appends a
    # short-lived stream token — so cookie+token together is the normal
    # browser case, NOT an attack. Rejecting it (the old behavior) broke
    # live view: every same-origin <img> got 400 → "Stream unavailable".
    # Authenticating via the cookie keeps it the stronger credential, so a
    # leaked URL still can't bypass or downgrade cookie auth.
    if token is not None and request.cookies.get("freesdn_access"):
        token = None

    user = await _authenticate_media_request(request, session, token, camera_id=camera_id)
    await _enforce_camera_access(session, user, camera_id, "live")

    # ── Load camera + credentials ──────────────────────────────
    try:
        camera = await service.get_camera(camera_id, organization_id=user.organization_id)
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")

    if camera.deleted_at is not None:
        raise HTTPException(status_code=404, detail="Camera not found")

    # The viewer is checked at connect only, and an MJPEG feed runs for as long
    # as the browser keeps it: a disabled account, a signed-out session or a
    # retired organization kept watching. Recheck on the realtime socket's
    # interval while the feed runs, as the live MSE relay does, and end it once
    # the session is no longer live.
    _viewer_still_signed_in = _session_recheck(user, camera_id, "MJPEG")

    host, port, username, password = await _resolve_credentials(camera, session, vendor="hikvision")

    channel = camera.channel_id or 1
    stream_idx = 1 if quality == "main" else 2
    isapi_ch = channel * 100 + stream_idx

    base_url = f"http://{url_host(host)}:{port}"
    mjpeg_url = f"{base_url}/ISAPI/Streaming/channels/{isapi_ch}/httpPreview"
    snapshot_url = f"{base_url}/ISAPI/Streaming/channels/{isapi_ch}/picture"

    # Nothing below reads this session, and the recheck opens its own for a moment. It
    # kept its pool connection for as long as the picture was open (E1203).
    await session.close()

    auth = DigestAuthHandler(username, password)

    BOUNDARY = "freesdn-mjpeg-boundary"

    # ── Per-NVR connection limit (checked before generator to return proper 429) ──
    if not await _nvr_limiter.acquire(host, port):
        raise HTTPException(
            status_code=429,
            detail="NVR connection limit reached — degrade to snapshot mode",
            headers={"X-Degrade-To": "snapshot", "Retry-After": "5"},
        )

    async def _managed_mjpeg_generator() -> Any:
        """
        MJPEG generator with pool-managed lifecycle.
        Automatically adjusts frame interval when many streams are active.

        Uses a shared snapshot cache so multiple viewers of the same channel
        share a single ISAPI fetch loop instead of each fetching independently.
        """
        cache_key: str | None = None
        nvr_slot_held = True  # Acquired before generator; tracks ownership

        await _stream_pool.acquire()
        try:
            # SSRF / DNS-rebinding pin for the native-MJPEG host (same TOCTOU as
            # the snapshot cache). On a blocked/unresolvable host, skip native
            # MJPEG — the snapshot fallback below re-validates and refuses too.
            _mjpeg_target: str | None = None
            _mjpeg_pin: dict[str, str] = {}
            try:
                _mjpeg_target, _mjpeg_pin = await asyncio.to_thread(
                    _pin_url_to_resolved_ip, mjpeg_url
                )
            except ValueError as exc:
                logger.warning("native MJPEG skipped (SSRF) ch=%s: %s", isapi_ch, exc)
            async with build_async_client(
                auth=auth,
                timeout=httpx.Timeout(10.0, connect=5.0),
                limits=httpx.Limits(
                    max_connections=4,
                    max_keepalive_connections=2,
                ),
                headers=_mjpeg_pin,
            ) as client:
                # ── Try native MJPEG first ──
                try:
                    if _mjpeg_target is None:
                        raise httpx.ConnectError("native MJPEG disabled (SSRF block)")
                    async with client.stream("GET", _mjpeg_target) as resp:
                        if resp.status_code == 200:
                            logger.info(
                                "Native MJPEG ch=%s  active_streams=%d",
                                isapi_ch,
                                _stream_pool.active_streams,
                            )
                            async for chunk in resp.aiter_bytes(chunk_size=65_536):
                                if await request.is_disconnected():
                                    return
                                if not await _viewer_still_signed_in():
                                    return
                                yield chunk
                            return
                        # Non-200: response is closed by async-with context
                        logger.debug(
                            "httpPreview returned %d, using snapshot polling",
                            resp.status_code,
                        )
                except (httpx.RemoteProtocolError, httpx.ReadError, httpx.ConnectError) as e:
                    logger.debug("httpPreview error: %s, using snapshot polling", e)
                except Exception as e:
                    logger.debug("httpPreview unexpected error: %s, using snapshot polling", e)

            # ── Snapshot-based MJPEG via shared cache ──
            # Release the NVR slot we acquired pre-generator — the snapshot cache
            # manages its own slot (1 per unique channel, not per viewer).
            # This prevents double-slot consumption that would halve effective limits.
            await _nvr_limiter.release(host, port)
            nvr_slot_held = False

            cache_key = await _snapshot_cache.subscribe(
                host,
                port,
                isapi_ch,
                auth,
                snapshot_url,
            )
            logger.info(
                "Cached MJPEG ch=%s  active_streams=%d  target_fps=%.1f",
                isapi_ch,
                _stream_pool.active_streams,
                _stream_pool.target_fps,
            )

            # Yield the first cached frame immediately if available
            first = _snapshot_cache.get_frame(cache_key)
            if first:
                yield (
                    f"--{BOUNDARY}\r\n"
                    f"Content-Type: image/jpeg\r\n"
                    f"Content-Length: {len(first)}\r\n"
                    f"\r\n"
                ).encode()
                yield first
                yield b"\r\n"

            empty_count = 0
            while True:
                if await request.is_disconnected():
                    return
                if not await _viewer_still_signed_in():
                    return

                frame = await _snapshot_cache.wait_frame(cache_key)
                if frame is None:
                    empty_count += 1
                    if empty_count >= 10:
                        return
                    continue

                empty_count = 0
                yield (
                    f"--{BOUNDARY}\r\n"
                    f"Content-Type: image/jpeg\r\n"
                    f"Content-Length: {len(frame)}\r\n"
                    f"\r\n"
                ).encode()
                yield frame
                yield b"\r\n"

                # Respect max_fps cap by sleeping if needed
                if max_fps > 0:
                    min_interval = 1.0 / max_fps
                    pool_interval = _stream_pool.frame_interval
                    if min_interval > pool_interval:
                        await asyncio.sleep(min_interval - pool_interval)
        finally:
            if cache_key:
                await _snapshot_cache.unsubscribe(cache_key)
            await _stream_pool.release()
            # Release NVR slot only if still held (snapshot path releases early)
            if nvr_slot_held:
                await _nvr_limiter.release(host, port)

    return StreamingResponse(
        _managed_mjpeg_generator(),
        media_type=f"multipart/x-mixed-replace; boundary={BOUNDARY}",
        headers={
            "Cache-Control": "no-cache, no-store, must-revalidate",
            "Pragma": "no-cache",
            "Connection": "keep-alive",
            "X-Stream-Pool-Active": str(_stream_pool.active_streams),
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
        },
    )


# =============================================================================
# Live video via the go2rtc restreamer (connect-once → fan-out fMP4)
# =============================================================================


def _go2rtc_stream_name(camera_id: UUID) -> str:
    """Stable per-camera go2rtc stream name (so N viewers share one NVR pull)."""
    return f"freesdn_cam_{str(camera_id).replace('-', '')}"


async def _ensure_go2rtc_stream(name: str, rtsp_url: str) -> None:
    """Idempotently register/update a camera's RTSP source in go2rtc
    (``restream.register``)."""
    await restream.register(name, rtsp_url)


def _hls_stream_name(camera_id: UUID) -> str:
    """go2rtc stream name for a camera's main stream as FFmpeg and ffprobe read it
    (its own name: the live MP4 view registers the main or sub stream under its)."""
    return f"freesdn_hls_{camera_id.hex}"


_RESTREAM_UNAVAILABLE = restream.UNAVAILABLE


async def _restream(name: str, rtsp_url: str) -> str:
    """Give go2rtc the camera's RTSP URL with its login and return go2rtc's own address
    for it, which carries no login (see ``app/modules/cameras/restream.py``).
    503 when go2rtc does not answer (the ``cameras`` profile is off).
    """
    try:
        await _ensure_go2rtc_stream(name, rtsp_url)
    except Exception as exc:
        # the exception type only: an HTTP error can carry the URL with the login
        logger.warning("go2rtc restream unavailable for %s: %s", name, type(exc).__name__)
        raise HTTPException(status_code=503, detail=_RESTREAM_UNAVAILABLE) from None
    return restream.address(name)


@router.get("/{camera_id}/live/stream.mp4")
async def live_stream_mp4(
    camera_id: UUID,
    request: Request,
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
    quality: str = Query("main", pattern="^(main|sub)$"),
    token: str | None = Query(None),
) -> Any:
    """Live video as a fragmented-MP4 stream via the go2rtc restreamer.

    go2rtc connects to the NVR's RTSP ONCE and fans the stream out to every
    viewer (no per-viewer NVR load), and its native RTSP client handles the HEVC
    these NVRs emit that ffmpeg's demuxer cannot. The fMP4 plays in a <video>
    element on HEVC-capable browsers (Safari / modern Chrome/Edge); the UI falls
    back to the snapshot/MJPEG path when the browser can't decode it.
    """
    # Same cookie-vs-token rule as the MJPEG/snapshot endpoints: a same-origin
    # <video> attaches the cookie, so prefer it and drop the redundant token.
    if token is not None and request.cookies.get("freesdn_access"):
        token = None
    user = await _authenticate_media_request(request, session, token, camera_id=camera_id)
    await _enforce_camera_access(session, user, camera_id, "live")
    try:
        camera = await service.get_camera(camera_id, organization_id=user.organization_id)
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    if camera.deleted_at is not None:
        raise HTTPException(status_code=404, detail="Camera not found")

    import httpx

    from app.core.config import settings

    host, _port, username, password = await _resolve_credentials(camera, session)
    rtsp_url = await _live_stream_with_login(camera, session, host, username, password, quality)
    name = _go2rtc_stream_name(camera_id)
    base = settings.GO2RTC_URL.rstrip("/")
    await session.close()  # as in ``stream_mjpeg``: not for as long as the picture is open

    try:
        await _ensure_go2rtc_stream(name, rtsp_url)
    except Exception as exc:
        logger.warning("go2rtc stream register failed for camera %s: %s", camera_id, exc)
        raise HTTPException(status_code=502, detail="Live restream unavailable")

    # The fMP4 feed runs for as long as the <video> element keeps it; end it once the
    # viewer's session is no longer live, as the MJPEG feed does (security review
    # 2026-12-12: it was never rechecked).
    still_signed_in = _session_recheck(user, camera_id, "fMP4")

    async def _proxy() -> Any:
        # read=30.0 bounds a MID-STREAM stall: if the NVR's RTSP feed freezes
        # while go2rtc keeps the HTTP/TCP connection open (no further fMP4
        # chunks), aiter_bytes would otherwise block forever holding one
        # upstream pull + the client socket. A read timeout surfaces the stall
        # as httpx.ReadTimeout, which we catch below for clean teardown so the
        # browser sees EOF and the UI falls back to MJPEG/snapshot.
        async with httpx.AsyncClient(timeout=httpx.Timeout(15.0, read=30.0)) as client:
            try:
                async with client.stream(
                    "GET", f"{base}/api/stream.mp4", params={"src": name}
                ) as resp:
                    if resp.status_code != 200:
                        return
                    async for chunk in resp.aiter_bytes(65536):
                        if await request.is_disconnected():
                            return
                        if not await still_signed_in():
                            return
                        yield chunk
            except (
                httpx.StreamClosed,
                httpx.ReadError,
                httpx.ReadTimeout,
                httpx.RemoteProtocolError,
            ):
                return
            except Exception:  # pragma: no cover - defensive
                logger.debug("go2rtc proxy ended for camera %s", camera_id)

    return StreamingResponse(
        _proxy(),
        media_type="video/mp4",
        headers={
            "Cache-Control": "no-cache, no-store, must-revalidate",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/{camera_id}/timeline", response_model=CameraTimelineResponse)
async def get_camera_timeline(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
    start: datetime = Query(..., description="Window start (ISO 8601, UTC)"),
    end: datetime = Query(..., description="Window end (ISO 8601, UTC)"),
) -> Any:
    """Recorded-footage availability for the scrubber — segments (+ implied gaps)
    over [start, end], queried live from the NVR. Times are REAL UTC. Devices
    without a recording search (non-Hikvision) return supported=false + no
    segments so the UI can show an honest "no timeline" state.
    """
    await _enforce_camera_access(session, current_user, camera_id, "playback")
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")

    from app.modules.cameras.service import StreamService

    s_iso, e_iso = start.isoformat(), end.isoformat()
    # Of the recorder the camera is reached through, if that names one (E1198).
    vendor = footage_adapter_vendor(await _camera_nvr(camera, session))
    vendor = (vendor or getattr(camera, "vendor", "") or "").lower() or "hikvision"
    host, port, username, password = await _resolve_credentials(camera, session, vendor=vendor)
    await _camera_turn(camera, session)
    adapter = StreamService._create_camera_adapter(
        host=host, port=port, username=username, password=password, vendor=vendor
    )
    search = getattr(adapter, "search_recordings", None)
    if not callable(search) or not getattr(adapter, "searches_recordings_by_time", True):
        # An ONVIF search that ignores the window read as "no footage" (E455).
        return CameraTimelineResponse(segments=[], start=s_iso, end=e_iso, supported=False)

    try:
        await adapter.connect()
        recs = await adapter.search_recordings(
            channel=camera.channel_id or 1, start_time=s_iso, end_time=e_iso, max_results=500
        )
        clock = await read_recorder_clock(adapter)
    except CapabilityNotSupportedError:
        # A camera without storage of its own: no timeline, not a failed read.
        return CameraTimelineResponse(segments=[], start=s_iso, end=e_iso, supported=False)
    except Exception as exc:
        logger.warning("Timeline search failed for camera %s: %s", camera_id, exc)
        raise HTTPException(status_code=502, detail="Failed to load recording timeline")
    finally:
        with contextlib.suppress(Exception):
            await adapter.disconnect()

    def _seg_type(rec: dict[str, Any]) -> str:
        d = f"{rec.get('recording_type', '')} {rec.get('content_type', '')}".lower()
        if "vmd" in d or "motion" in d:
            return "motion"
        if "alarm" in d:
            return "alarm"
        return "continuous"

    segments = [
        TimelineSegment(start=r["start_time"], end=r["end_time"], type=_seg_type(r))
        for r in recs
        if r.get("start_time") and r.get("end_time")
    ]
    return CameraTimelineResponse(
        segments=segments,
        start=s_iso,
        end=e_iso,
        supported=True,
        recorder_clock=RecorderClockInfo(**clock.info()) if clock is not None else None,
    )


def _picture_request(text: Any) -> str | None:
    """What of a browser's message goes on to go2rtc: its request for the picture, written
    anew. The same socket of go2rtc also takes a WebRTC offer, which can send sound to the
    camera and names servers of its own to connect to: talking has its own permission and
    is refused in read-only mode, and whoever may only watch is no way around that."""
    if not isinstance(text, str) or len(text) > 4096:
        return None
    try:
        message = json.loads(text)
    except ValueError:
        return None
    if not isinstance(message, dict) or message.get("type") != "mse":
        return None
    value = message.get("value", "")
    return json.dumps({"type": "mse", "value": value}) if isinstance(value, str) else None


@router.websocket("/{camera_id}/live/mse")
async def live_mse_ws(
    websocket: WebSocket,
    camera_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    token: str | None = Query(None),
    quality: str = Query("main"),
) -> None:
    """Sub-second live video: proxy the go2rtc MSE WebSocket to the browser.

    The browser speaks go2rtc's MSE protocol (sends an ``mse`` request, receives
    the mime + binary fMP4 segments); FreeSDN authenticates the connection
    (httpOnly cookie or ``?token=``), org-scopes the camera, ensures the go2rtc
    stream, and relays that request and the picture. go2rtc stays internal; viewers share one
    NVR pull. Lower latency than the progressive-fMP4 <video> path.
    """
    import websockets

    from app.api.v1.endpoints import websocket as realtime
    from app.api.v1.endpoints.websocket import (
        _load_ws_site_scope,
        _validate_ws_origin,
        authenticate_websocket,
    )
    from app.core.config import settings
    from app.core.cookies import ACCESS_COOKIE
    from app.core.known_caller import signed_in
    from app.modules.cameras.models import Camera

    # ── CSWSH (AUTH-WS-MSE-CSWSH): validate Origin BEFORE reading the cookie /
    # accepting. A cookie-authenticated browser WS is hijackable from a hostile
    # page without this — the main /ws endpoint already does the same check. ──
    if not await _validate_ws_origin(websocket):
        return

    # ── Auth: cookie (browser WS handshake sends it) or ?token= ──
    auth = None
    from_query = False
    cookie_token = websocket.cookies.get(ACCESS_COOKIE)
    if cookie_token:
        auth = await authenticate_websocket(cookie_token)
    if not auth and token:
        auth = await authenticate_websocket(token)
        from_query = True
    if not auth:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return
    # a token taken from the URL query MUST be a short-lived
    # stream-scoped token (a full access JWT in a URL leaks via history / proxy
    # logs / Referer). Cookie auth (the browser handshake) may carry a full
    # session. Mirrors _authenticate_media_request for the HTTP media paths.
    if from_query and auth.get("scope") != "stream":
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return
    org_id = auth.get("organization_id")

    # ``authenticate_websocket`` checks only the token's signature and claims.
    # The realtime socket then asks the database whether the account is still
    # live (disabled, deleted, signed out, organization retired); this relay did
    # not, so a disabled user's or a signed-out session's token opened a live
    # camera feed for as long as the token had left, and the feed then ran for
    # as long as the browser kept it. Check at connect, and again on the
    # realtime socket's interval while the relay runs.
    viewer = realtime.ConnectionInfo(
        websocket=None,
        user_id=str(auth.get("user_id")),
        organization_id=org_id,
        token_version=auth.get("token_version", 0) or 0,
        access_jti=auth.get("access_jti"),
    )
    checked_at = time.monotonic()
    if not await realtime._revalidate_ws_session(viewer):
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    # This and the check above ask the database on a connection of their own, so they come
    # before this request takes one: many pictures opened at the same moment took every
    # connection, and each waited for one more (E1219).
    _ws_limited, _ws_sites = await _load_ws_site_scope(str(auth.get("user_id")), auth.get("role"))

    # ── Resolve + org-scope the camera ──
    q = select(Camera).where(Camera.id == camera_id, Camera.deleted_at.is_(None))
    if org_id:
        q = q.where(Camera.organization_id == org_id)
    camera = (await session.execute(q)).scalar_one_or_none()
    if not camera:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    # R5 site-grant: a site-limited operator must not open a live subscription
    # for a sibling-site camera. The JWT carries no site grants, so the
    # per-user scope came from UserSiteAccess (same helper the main WS uses; fails
    # CLOSED). Mirrors the HTTP path's _enforce_camera_access, which runs
    # assert_can_access_site BEFORE the role-fallback grant. No-op for
    # super_admin / org_admin (never site-limited).
    if _ws_limited and camera.site_id is not None and str(camera.site_id) not in set(_ws_sites):
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    # Per-camera live-access grant (org_admin+ bypass; restricted users held to
    # their grant). The WS auth dict carries the user_id/role claims.
    try:
        if org_id and auth.get("user_id"):
            from app.modules.cameras.service import CameraAccessService

            _acc = await CameraAccessService(db=session).check_access(
                user_id=UUID(str(auth["user_id"])),
                camera_id=camera_id,
                organization_id=UUID(str(org_id)),
                user_role=auth.get("role"),
            )
            if not _acc.get("has_access") or not _acc.get("can_live"):
                await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
                return
    except HTTPException:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return
    except Exception as exc:  # pragma: no cover - never stream when authz is indeterminate
        # Fail CLOSED: if the access decision couldn't be computed (DB blip,
        # unexpected role), do not serve the stream — matches the HTTP path's
        # _enforce_camera_access which propagates rather than swallowing.
        logger.warning("MSE access check failed for camera %s: %s", camera_id, exc)
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    # vendor: the same limiter key as the MJPEG path (both are Hikvision streams).
    host, port, username, password = await _resolve_credentials(camera, session, vendor="hikvision")
    name = _go2rtc_stream_name(camera_id)
    try:
        rtsp_url = await _live_stream_with_login(camera, session, host, username, password, quality)
        await session.close()  # as in ``stream_mjpeg``: not for as long as the picture is open
        await _ensure_go2rtc_stream(name, rtsp_url)
    except Exception as exc:
        logger.warning("go2rtc register failed (MSE) for camera %s: %s", camera_id, exc)
        await websocket.close(code=status.WS_1011_INTERNAL_ERROR)
        return

    # Per-NVR connection backstop (mirrors the MJPEG path). go2rtc fans one pull
    # out to many viewers, but each relay still holds a browser WS + an upstream
    # go2rtc WS; cap them per NVR so a multi-camera wall on a struggling NVR
    # cannot pile up unbounded relays. Reject BEFORE accept so the browser can
    # degrade to the snapshot/MJPEG path.
    if not await _nvr_limiter.acquire(host, port):
        await websocket.close(code=status.WS_1013_TRY_AGAIN_LATER)
        return

    signed_in(websocket)
    await websocket.accept()
    ws_base = (
        settings.GO2RTC_URL.replace("https://", "wss://").replace("http://", "ws://").rstrip("/")
    )
    upstream_url = f"{ws_base}/api/ws?src={name}"

    try:
        async with websockets.connect(upstream_url, max_size=None, open_timeout=10) as upstream:

            async def client_to_go2rtc() -> None:
                # Browser → go2rtc: the request for the picture, nothing else.
                while True:
                    msg = await websocket.receive()
                    if msg.get("type") == "websocket.disconnect":
                        return
                    if (request := _picture_request(msg.get("text"))) is not None:
                        await upstream.send(request)

            async def go2rtc_to_client() -> None:
                # go2rtc → browser (json mime msg + binary fMP4 segments).
                # A bare `async for frame in upstream` has no idle timeout: if the
                # NVR's RTSP source stalls MID-STREAM while go2rtc stays alive
                # (answers WS pings but forwards no frames), this would block
                # forever, pinning the relay + go2rtc pull until the browser tab
                # closes. wait_for bounds the frame gap so a stall tears the relay
                # down cleanly and the client falls back to MJPEG/snapshot.
                while True:
                    try:
                        frame = await asyncio.wait_for(upstream.recv(), timeout=20.0)
                    except TimeoutError:
                        logger.debug("MSE frame-idle timeout for camera %s", camera_id)
                        return
                    if isinstance(frame, (bytes, bytearray)):
                        await websocket.send_bytes(bytes(frame))
                    else:
                        await websocket.send_text(frame)

            async def viewer_still_signed_in() -> None:
                # Ends the relay once the viewer's session is no longer live or may no longer
                # watch this camera: checked on the interval, and within a second of a change
                # to the viewer's account, sign-in, sites or camera grants.
                last_check = checked_at
                while True:
                    due = last_check + realtime._WS_REVALIDATION_INTERVAL_SECONDS
                    while (left := due - time.monotonic()) > 0:
                        if realtime.access_changed_since(viewer.user_id, last_check):
                            break
                        await asyncio.sleep(min(left, 1.0))
                    last_check = time.monotonic()
                    if not await realtime._revalidate_ws_session(viewer):
                        logger.info("MSE relay closed for camera %s: session revoked", camera_id)
                        return
                    if not await _may_still_watch(viewer.user_id, camera_id):
                        logger.info("MSE relay closed for camera %s: access taken back", camera_id)
                        return

            tasks = [
                asyncio.create_task(client_to_go2rtc()),
                asyncio.create_task(go2rtc_to_client()),
                asyncio.create_task(viewer_still_signed_in()),
            ]
            _done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for t in pending:
                t.cancel()
            # The one that ended too: a picture sent to a page that was just closed fails,
            # and an error nobody read went to the log with its traceback (E1762).
            await asyncio.gather(*tasks, return_exceptions=True)
    except Exception as exc:  # pragma: no cover - network/relay teardown
        logger.debug("MSE proxy ended for camera %s: %s", camera_id, exc)
    finally:
        await _nvr_limiter.release(host, port)
        with contextlib.suppress(Exception):
            await websocket.close()


@router.get("/streams/stats", response_model=StreamStatsResponse)
async def get_stream_stats(
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
) -> Any:
    """
    Return current MJPEG stream pool statistics.

    Useful for dashboards monitoring streaming load.
    Per-NVR breakdown is only returned for super_admins to prevent
    cross-tenant information disclosure (NVR counts/load are global).
    Regular users see aggregate totals only.
    """
    raw_stats = _nvr_limiter.get_stats()

    # Per-NVR breakdown is global (shared process) — only expose to super_admin
    # to prevent cross-tenant metadata leakage (NVR count, load patterns).
    is_super = is_unscoped_superuser(current_user)  # scope-aware
    nvr_stats = {}
    overloaded = []
    if is_super:
        for i, (_key, s) in enumerate(sorted(raw_stats.items())):
            label = f"NVR-{i + 1}"
            nvr_stats[label] = s
            if s["available"] <= 0:
                overloaded.append(label)
    else:
        total_active = sum(s["active"] for s in raw_stats.values())
        total_max = sum(s["max"] for s in raw_stats.values())
        if raw_stats:
            nvr_stats["aggregate"] = {
                "active": total_active,
                "max": total_max,
                "available": total_max - total_active,
            }
        overloaded_count = sum(1 for s in raw_stats.values() if s["available"] <= 0)
        if overloaded_count > 0:
            overloaded.append(f"{overloaded_count} NVR(s) at capacity")
    return {
        "active_streams": _stream_pool.active_streams,
        "target_fps": _stream_pool.target_fps,
        "frame_interval_ms": round(_stream_pool.frame_interval * 1000),
        "per_nvr": nvr_stats,
        "overloaded_nvrs": overloaded,
        # use the new public accessor instead of
        # touching the private ``_viewers`` map.
        "snapshot_cache_channels": _snapshot_cache.public_stats()["channels"],
    }


# =============================================================================
# Stream Token Endpoint (C5 security fix)
# =============================================================================


@router.post(
    "/{camera_id}/stream-token",
    response_model=StreamTokenResponse,
    dependencies=[Depends(changes_nothing)],
)
async def create_stream_token(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """
    Issue a short-lived JWT for streaming/snapshot ``<img src>`` URLs.

    Returns a token valid for 60 seconds. Clients should use this instead of
    embedding the long-lived access token in query parameters, mitigating
    **C5 (JWT tokens exposed in URL query parameters)**.

    This is the chokepoint for all token-authenticated media (snapshot, MJPEG,
    fMP4, HLS, playback-frame): enforcing the per-camera ``live`` grant here
    means a user without access to this camera can never mint a media token
    for it, so the downstream media endpoints inherit the restriction.
    """
    await _enforce_camera_access(session, current_user, camera_id, "live")

    from app.core.security import create_access_token as _create_access_token
    from app.core.session_revocation import session_jti_of

    current_tv = getattr(current_user.user, "token_version", 0) or 0
    stream_jwt = _create_access_token(
        subject=str(current_user.id),
        expires_delta=timedelta(seconds=60),
        token_version=current_tv,
        extra_claims={
            "org_id": str(current_user.organization_id) if current_user.organization_id else None,
            "scope": "stream",
            "camera_id": str(camera_id),
            # The sign-in this token speaks for, so signing it out ends the media too.
            "sjti": session_jti_of(getattr(current_user, "token_claims", None)),
        },
    )
    return {"token": stream_jwt, "expires_in": 60}


# =============================================================================
# PTZ Endpoints
# =============================================================================


async def _record_ptz(
    db: AsyncSession, current_user: CurrentUser, camera_id: UUID, **move: Any
) -> None:
    """The audit record of a PTZ move, saved at once: the reply to a move the camera did
    not make is an error, and the record went with that request's transaction (E1208).
    Best-effort: the camera has answered by now."""
    try:
        async with ledger_session(db) as records:
            await AuditService(db=records).log(
                action=AuditAction.UPDATE,
                resource_type=ResourceType.CAMERA,
                resource_id=camera_id,
                organization_id=_record_org(current_user),
                actor_id=current_user.id,
                extra_metadata=move,
                tags=["ptz"],
            )
            await records.commit()
    except Exception:
        logger.exception("PTZ of camera %s: audit log failed", camera_id)


@router.post("/{camera_id}/ptz", response_model=PTZActionResponse)
async def control_ptz(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.ptz"))],
    ptz_service: Annotated[PTZService, Depends(get_ptz_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
    action: str = Query(..., pattern="^(up|down|left|right|zoom_in|zoom_out|stop|preset)$"),
    speed: int = Query(50, ge=1, le=100),
    preset: int | None = None,
) -> Any:
    """Control PTZ camera."""
    await _enforce_camera_access(session, current_user, camera_id, "ptz")
    outcome = "failed"
    adapter_id = "unknown"
    try:
        result = await ptz_service.control_ptz(
            camera_id=camera_id,
            action=action,
            speed=speed,
            preset=preset,
            organization_id=org_scope_or_platform(current_user),
        )
        adapter_id = (result.get("adapter") or result.get("vendor") or "").lower() or "onvif"

        # The adapters DO report refusal faithfully -- Hikvision maps a non-1
        # ISAPI <statusCode> to AdapterResult.fail, ONVIF maps a SOAP fault the
        # same way -- and PTZService.control_ptz passes that through as
        # ``success``. This endpoint used to discard it: it hardcoded
        # ``outcome = "ok"`` and returned {"status": "ok", **result}, and
        # PTZActionResponse declares only ``status``, so pydantic stripped
        # ``success`` before the client ever saw it.
        #
        # The result was that a camera which refused to move -- a non-PTZ
        # channel, an ISAPI account without PTZ rights, an ONVIF device with no
        # PTZ service -- returned HTTP 200 {"status": "ok"}. The React mutation
        # resolved, so its onError toast never fired and the operator got no
        # feedback at all, while the audit row recorded an UPDATE and the event
        # bus published ptz_<action> with outcome=ok at HIGH priority. Any
        # Fabric automation watching for camera movement fired on movement that
        # never happened.
        #
        # Default to True: adapters that do not report the flag are unchanged.
        succeeded = result.get("success", True) is not False
        outcome = "ok" if succeeded else "failed"

        # Audit log — PTZ control. Recorded either way, because an attempted
        # move is what an investigator needs to see, but tagged honestly.
        await _record_ptz(
            ptz_service.db,
            current_user,
            camera_id,
            ptz_action=action,
            speed=speed,
            preset=preset,
            succeeded=succeeded,
        )

        if not succeeded:
            # 502, matching how the rest of the product reports an upstream
            # device refusing a write (see the client block/unblock path).
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=(
                    # Not "it did not move": it may be moving now (E457).
                    "The camera did not confirm the stop; it may still be moving."
                    if action == "stop"
                    else "The camera refused the PTZ command; it did not move. "
                    "Check that this channel supports PTZ and that the "
                    "credentials have PTZ permission."
                ),
            )

        return {"status": "ok", **result}

    except CameraNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Camera not found",
        )
    except CameraError as e:
        logger.error("PTZ control error for %s: %s", camera_id, e)
        # Also when its answer was lost: the camera may have moved.
        await _record_ptz(
            ptz_service.db,
            current_user,
            camera_id,
            ptz_action=action,
            speed=speed,
            preset=preset,
            succeeded=False,
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="PTZ command failed",
        )
    finally:
        # Platform-citizen event — PTZ writes were the most-requested
        # camera trigger surface in the audit (security
        # operators want a Slack ping when anyone moves a camera off
        # its default position). HIGH priority so automation rules
        # match the catastrophic-action tier; payload includes
        # action+preset for "if action=goto_preset and preset=99"
        # condition matching.
        from app.core.events import EventPriority
        from app.modules.cameras.events import record_camera_action

        await record_camera_action(
            f"ptz_{action}",
            camera_id=camera_id,
            adapter_id=adapter_id,
            organization_id=_record_org(current_user),
            outcome=outcome,
            priority=EventPriority.HIGH,
            ptz_action=action,
            speed=speed,
            preset=preset,
        )


# =============================================================================
# Recording Endpoints
# =============================================================================


@router.get("/recordings/search", response_model=RecordingSearchResponse)
async def search_recordings(
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.playback"))],
    service: Annotated[RecordingService, Depends(get_recording_service)],
    camera_id: UUID | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    recording_type: str | None = None,
    limit: int = Query(100, ge=1, le=1000),
    site_id: UUID | None = Query(None),
) -> Any:
    """Search the list of recordings FreeSDN holds itself. Nothing fills it yet, so it is
    empty: ``/cameras/{camera_id}/timeline`` asks the recorder."""
    # R5 site-grant: restrict a site-limited caller to recordings whose parent
    # camera lives in a granted site (covers both the explicit camera_id param
    # and the org-wide search). No-op for super/org-admin.
    _sites = reachable_site_ids(current_user)
    recordings, total = await service.search_recordings(
        camera_id=camera_id,
        start_time=start_time,
        end_time=end_time,
        recording_type=recording_type,
        limit=limit,
        organization_id=org_scope_or_platform(current_user),
        accessible_site_ids=_sites,
        site_id=site_id,
        without_camera_ids=await _cameras_without(service.db, current_user, "playback"),
    )
    return {"items": recordings, "total": total}


@router.get("/recordings/{recording_id}/playback", response_model=PlaybackUrlResponse)
async def get_playback_url(
    recording_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.playback"))],
    service: Annotated[RecordingService, Depends(get_recording_service)],
    protocol: str = Query("hls", pattern="^(hls|mp4)$"),
) -> Any:
    """Get playback URL for a recording."""
    # R5 site-grant: a site-limited caller may only resolve a recording whose
    # parent camera lives in a granted site. No-op for super/org-admin.
    _sites = reachable_site_ids(current_user)
    # Only a grant limits: a viewer holds this permission, and their role's defaults say no.
    await _enforce_recording_access(
        service.db, current_user, recording_id, "playback", only_a_grant=True
    )
    try:
        url = await service.get_playback_url(
            recording_id,
            protocol,
            organization_id=org_scope_or_platform(current_user),
            accessible_site_ids=_sites,
        )
    except RecordingNotFoundError:
        # Was an unmapped RecordingError, so a recording id that does not
        # exist crashed the request instead of answering 404.
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Recording not found"
        ) from None
    return {"url": url, "protocol": protocol}


@router.post("/recordings/{recording_id}/lock", response_model=LockRecordingResponse)
async def lock_recording(
    recording_id: UUID,
    # Not cameras.playback: a lock keeps footage from being deleted, and whoever may only
    # watch it could take that away.
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[RecordingService, Depends(get_recording_service)],
    locked: bool | None = None,
    body: LockedBody | None = None,
) -> Any:
    """Lock a recording, or with ``locked`` false (in the address or in the body) unlock it."""
    locked = asked_state("locked", locked, body.locked if body else None) is not False
    # R5 site-grant: a site-limited caller may only (un)lock a recording whose
    # parent camera lives in a granted site. No-op for super/org-admin.
    _sites = reachable_site_ids(current_user)
    # Asked as for the other hold on footage, an evidence archive: "export", and not on a
    # read-only site.
    await _enforce_recording_access(
        service.db, current_user, recording_id, "export", site_write=True
    )
    await service.lock_recording(
        recording_id,
        locked,
        organization_id=org_scope_or_platform(current_user),
        accessible_site_ids=_sites,
    )
    # Audit log
    audit = AuditService(db=service.db)
    await audit.log(
        action=AuditAction.UPDATE,
        resource_type=ResourceType.RECORDING,
        resource_id=recording_id,
        organization_id=_record_org(current_user),
        actor_id=current_user.id,
        changes={"locked": {"new": locked}},
    )
    return {"status": "ok", "locked": locked}


# =============================================================================
# PTZ Preset Endpoints
# =============================================================================


@router.get("/{camera_id}/ptz/presets", response_model=PTZPresetsListResponse)
async def get_ptz_presets(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.ptz"))],
    ptz_service: Annotated[PTZService, Depends(get_ptz_service)],
) -> Any:
    """Get PTZ presets for a camera."""
    # R5 site-grant: a site-limited caller may only read presets for a camera in
    # a granted site (the service fail-closes to 404). No-op for super/org-admin.
    _sites = reachable_site_ids(current_user)
    try:
        presets = await ptz_service.get_presets(
            camera_id,
            organization_id=org_scope_or_platform(current_user),
            accessible_site_ids=_sites,
        )
        return {"items": presets}
    except CameraNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Camera not found",
        )


@router.post("/{camera_id}/ptz/presets", response_model=PTZActionResponse)
async def set_ptz_preset(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage_ptz"))],
    ptz_service: Annotated[PTZService, Depends(get_ptz_service)],
    preset: int = Query(..., ge=1, le=255),
    name: str = Query(..., min_length=1, max_length=50),
) -> Any:
    """Set a PTZ preset."""
    # R5 site-grant: a site-limited caller may only set a preset on a camera in a
    # granted site (the service fail-closes to 404). No-op for super/org-admin.
    _sites = reachable_site_ids(current_user)
    await _enforce_camera_access(ptz_service.db, current_user, camera_id, "configure")
    try:
        result = await ptz_service.set_preset(
            camera_id,
            preset,
            name,
            organization_id=org_scope_or_platform(current_user),
            accessible_site_ids=_sites,
        )
        audit = AuditService(db=ptz_service.db)
        await audit.log(
            action=AuditAction.UPDATE,
            resource_type=ResourceType.CAMERA,
            resource_id=camera_id,
            organization_id=_record_org(current_user),
            actor_id=current_user.id,
            extra_metadata={"action": "ptz_preset_set", "preset": preset, "name": name},
        )
        return {"status": "ok", **result}
    except CameraNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Camera not found",
        )
    except CameraError as e:
        logger.error("PTZ preset error for %s: %s", camera_id, e)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="PTZ preset operation failed",
        )


# =============================================================================
# PTZ Tours / Patrols
# =============================================================================


@router.get("/{camera_id}/ptz/tours", response_model=list[PTZPatrolResponse])
async def get_ptz_tours(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.ptz"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """List PTZ tours / patrols for a PTZ camera."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    adapter, channel = await _get_adapter_for_camera(camera, session)
    try:
        patrols = await adapter.get_patrols(channel=channel)
        return [PTZPatrolResponse(**p) for p in patrols]
    except Exception:
        logger.exception("Failed to get PTZ tours for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to retrieve PTZ tours")
    finally:
        await _close_quietly(adapter)


@router.get("/{camera_id}/ptz/tours/{tour_id}", response_model=PTZPatrolResponse)
async def get_ptz_tour(
    camera_id: UUID,
    tour_id: Annotated[int, Path(ge=1, le=255)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.ptz"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get a single PTZ tour detail."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    adapter, channel = await _get_adapter_for_camera(camera, session)
    try:
        data = await adapter.get_patrol(tour_id, channel=channel)
        if "error" in data:
            raise HTTPException(status_code=404, detail="Tour not found")
        return PTZPatrolResponse(**data)
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to get PTZ tour %d for camera %s", tour_id, camera_id)
        raise HTTPException(status_code=502, detail="Failed to retrieve PTZ tour")
    finally:
        await _close_quietly(adapter)


def _tour_refused(result: Any, what: str) -> HTTPException:
    """A camera's refusal of a tour write: 502 with the camera's own reason (ISAPI's
    statusString, or the HTTP status it answered), as the other camera writes report
    a refusal. A refused start or stop used to answer 200 with ``success: false`` and
    no reason; a refused save or delete a bare 500."""
    error = result.get("error") if isinstance(result, dict) else getattr(result, "error", None)
    reason = reply_text(str(error).strip())[:200] if error else ""
    return HTTPException(
        status_code=status.HTTP_502_BAD_GATEWAY,
        detail=f"The camera did not {what}: {reason}" if reason else f"The camera did not {what}.",
    )


@router.put("/{camera_id}/ptz/tours/{tour_id}", response_model=PTZPatrolStartStop)
async def set_ptz_tour(
    camera_id: UUID,
    tour_id: Annotated[int, Path(ge=1, le=255)],
    body: PTZPatrolCreateRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage_ptz"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Create or update a PTZ tour."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    await _enforce_camera_access(session, current_user, camera_id, "configure")
    adapter, channel = await _get_adapter_for_camera(camera, session)
    try:
        result = await write_through_staging(
            session,
            organization_id=camera.organization_id,
            controller_id=None,
            site_id=camera.site_id,
            feature="camera.ptz_tour",
            slot_key=await _camera_device_slot(camera, session),
            operation="update",
            target_id=str(camera.id),
            payload={"tour_id": tour_id, "tour": body.model_dump()},
            perform=lambda: adapter.set_patrol(
                tour_id, body.model_dump(), channel=channel, force=_API_WRITE_FORCE
            ),
            force=_API_WRITE_FORCE,
            actor_id=current_user.id,
            return_failed_result=True,
        )
        if not result.get("success"):
            raise _tour_refused(result, "save the tour")
        audit = AuditService(db=session)
        await audit.log(
            action=AuditAction.UPDATE,
            resource_type=ResourceType.CAMERA,
            resource_id=camera_id,
            organization_id=_record_org(current_user, camera),
            actor_id=current_user.id,
            extra_metadata={"config": "ptz_tour", "tour_id": tour_id},
        )
        return PTZPatrolStartStop(**result)
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to set PTZ tour %d for camera %s", tour_id, camera_id)
        raise HTTPException(status_code=502, detail="Failed to update PTZ tour")
    finally:
        await _close_quietly(adapter)


@router.delete("/{camera_id}/ptz/tours/{tour_id}", response_model=DeletedResponse)
async def delete_ptz_tour(
    camera_id: UUID,
    tour_id: Annotated[int, Path(ge=1, le=255)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage_ptz"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Delete a PTZ tour."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    await _enforce_camera_access(session, current_user, camera_id, "configure")
    adapter, channel = await _get_adapter_for_camera(camera, session)
    try:
        result = await write_through_staging(
            session,
            organization_id=camera.organization_id,
            controller_id=None,
            site_id=camera.site_id,
            feature="camera.ptz_tour",
            slot_key=await _camera_device_slot(camera, session),
            operation="delete",
            target_id=str(camera.id),
            payload={"tour_id": tour_id},
            perform=lambda: adapter.delete_patrol(tour_id, channel=channel, force=_API_WRITE_FORCE),
            force=_API_WRITE_FORCE,
            actor_id=current_user.id,
            return_failed_result=True,
        )
        if not result.get("success"):
            raise _tour_refused(result, "delete the tour")
        audit = AuditService(db=session)
        await audit.log(
            action=AuditAction.DELETE,
            resource_type=ResourceType.CAMERA,
            resource_id=camera_id,
            organization_id=_record_org(current_user, camera),
            actor_id=current_user.id,
            extra_metadata={"config": "ptz_tour", "tour_id": tour_id},
        )
        return {"status": "ok", "deleted": tour_id}
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to delete PTZ tour %d for camera %s", tour_id, camera_id)
        raise HTTPException(status_code=502, detail="Failed to delete PTZ tour")
    finally:
        await _close_quietly(adapter)


@router.post("/{camera_id}/ptz/tours/{tour_id}/start", response_model=PTZPatrolStartStop)
async def start_ptz_tour(
    camera_id: UUID,
    tour_id: Annotated[int, Path(ge=1, le=255)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.ptz"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Start a PTZ tour."""
    from app.adapters.apply_context import refuse_live_action_now

    await refuse_live_action_now("PTZ patrol")
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    # A patrol moves the camera, so it takes what the PTZ pad takes: the camera grant's
    # "ptz" and a write grant on the site (E452).
    await _enforce_camera_access(session, current_user, camera_id, "ptz")
    adapter, channel = await _get_adapter_for_camera(camera, session)
    try:
        mark = await before_ptz_command(adapter, camera_id, "patrol")
        result = await audited_device_action(
            session,
            action="start_patrol",
            slot_key=await _camera_device_slot(camera, session),
            target_type=ResourceType.CAMERA,
            target_id=camera_id,
            target_name=getattr(camera, "name", None),
            organization_id=camera.organization_id,
            site_id=camera.site_id,
            actor_id=current_user.id,
            parameters={"tour_id": tour_id, "channel": channel},
            perform=lambda: adapter.start_patrol(tour_id, channel=channel, force=_API_WRITE_FORCE),
        )
        if not result.get("success"):
            raise _tour_refused(result, "start the tour")
        # The limit of a move before it must not end the patrol (E1860).
        await after_ptz_command(camera_id, "patrol", mark)
        return PTZPatrolStartStop(**result)
    except HTTPException:
        raise
    except AdapterReadOnlyError:
        raise  # read-only mode switched on meanwhile: a refusal (403), not a 502
    except Exception:
        logger.exception("Failed to start PTZ tour %d for camera %s", tour_id, camera_id)
        raise HTTPException(status_code=502, detail="Failed to start PTZ tour")
    finally:
        await _close_quietly(adapter)


@router.post("/{camera_id}/ptz/tours/{tour_id}/stop", response_model=PTZPatrolStartStop)
async def stop_ptz_tour(
    camera_id: UUID,
    tour_id: Annotated[int, Path(ge=1, le=255)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.ptz"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Stop a PTZ tour. Read-only mode lets it through: it ends a patrol started before
    the switch was turned on, and changes nothing lasting."""
    # Decided 2026-12-18 (SORT row 74): a patrol stop works in read-only mode, as a PTZ
    # stop does; starting a patrol stays refused.
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    # A patrol moves the camera, so it takes what the PTZ pad takes: the camera grant's
    # "ptz" and a write grant on the site (E452).
    await _enforce_camera_access(session, current_user, camera_id, "ptz")
    adapter, channel = await _get_adapter_for_camera(camera, session)
    try:
        result = await audited_device_action(
            session,
            action="stop_patrol",
            slot_key=await _camera_device_slot(camera, session),
            target_type=ResourceType.CAMERA,
            target_id=camera_id,
            target_name=getattr(camera, "name", None),
            organization_id=camera.organization_id,
            site_id=camera.site_id,
            actor_id=current_user.id,
            parameters={"tour_id": tour_id, "channel": channel},
            perform=lambda: adapter.stop_patrol(tour_id, channel=channel, force=_API_WRITE_FORCE),
        )
        if not result.get("success"):
            raise _tour_refused(result, "stop the tour")
        return PTZPatrolStartStop(**result)
    except HTTPException:
        raise
    except AdapterReadOnlyError:
        raise  # read-only mode switched on meanwhile: a refusal (403), not a 502
    except Exception:
        logger.exception("Failed to stop PTZ tour %d for camera %s", tour_id, camera_id)
        raise HTTPException(status_code=502, detail="Failed to stop PTZ tour")
    finally:
        await _close_quietly(adapter)


# =============================================================================
# Image Settings Endpoints
# =============================================================================


@router.get("/{camera_id}/image", response_model=ImageSettingsResponse)
async def get_image_settings(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get image settings (brightness, contrast, saturation, etc.) from camera."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")

    if not _is_hikvision_camera(camera):  # the type or the vendor, as every ISAPI route
        raise HTTPException(
            status_code=400, detail="Image settings only supported for Hikvision devices"
        )

    from app.adapters.hikvision.adapter import HikvisionAdapter

    host, port, username, password = await _resolve_credentials(camera, session, vendor="hikvision")
    await _camera_turn(camera, session)

    adapter = HikvisionAdapter(host=host, username=username, password=password, port=port)
    try:
        await adapter.connect()
        channel = camera.channel_id or 1
        settings = await adapter.get_image_settings(channel=channel)
        if "error" in settings:
            # The response model has no error field: an unreadable camera answered
            # 200 with every setting empty. 501 when the camera does not offer it.
            raise _camera_read_failed(settings, "image settings")
        return settings
    finally:
        await _close_quietly(adapter)


class ImageSettingsRequest(BaseModel):
    """Validated image settings — only known keys allowed."""

    brightness: int | None = Field(None, ge=0, le=100)
    contrast: int | None = Field(None, ge=0, le=100)
    saturation: int | None = Field(None, ge=0, le=100)
    sharpness: int | None = Field(None, ge=0, le=100)
    hue: int | None = Field(None, ge=0, le=100)
    # ISAPI's WDR mode; the read reports it as wdr_mode beside wdr_enabled
    wdr_mode: Literal["open", "close", "auto"] | None = None


@router.put("/{camera_id}/image", response_model=StatusResponse)
async def set_image_settings(
    camera_id: UUID,
    settings: ImageSettingsRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Update image settings (brightness, contrast, saturation, etc.)."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    await _enforce_camera_access(session, current_user, camera_id, "configure")

    if not _is_hikvision_camera(camera):  # the type or the vendor, as every ISAPI route
        raise HTTPException(
            status_code=400, detail="Image settings only supported for Hikvision devices"
        )

    from app.adapters.hikvision.adapter import HikvisionAdapter

    host, port, username, password = await _resolve_credentials(camera, session, vendor="hikvision")

    adapter = HikvisionAdapter(host=host, username=username, password=password, port=port)
    try:
        await adapter.connect()
        channel = camera.channel_id or 1

        async def _apply() -> dict[str, Any]:
            r = await adapter.set_image_settings(
                settings.model_dump(exclude_none=True), channel=channel, force=_API_WRITE_FORCE
            )
            if not r.get("success"):
                raise CameraError(f"device rejected image-settings update: {r.get('error')}")
            return r

        await staged_camera_write(
            db=session,
            actor_id=current_user.id,
            organization_id=org_scope_or_platform(current_user),
            camera=camera,
            slot_key=await _camera_device_slot(camera, session),
            feature="image_settings",
            capture=lambda: adapter.get_image_settings(channel=channel),
            apply=_apply,
            rollback=lambda old: adapter.set_image_settings(
                old, channel=channel, force=_API_WRITE_FORCE
            ),
        )
        return {"status": "ok"}
    except HTTPException:
        raise
    except CameraError:
        raise HTTPException(status_code=500, detail="Failed to update image settings")
    finally:
        await _close_quietly(adapter)


async def _hikvision_clock_adapter(
    camera_id: UUID, current_user: CurrentUser, service: CameraService, session: AsyncSession
) -> tuple[Any, Any]:
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    _require_hikvision_camera(camera)

    from app.adapters.hikvision.adapter import HikvisionAdapter

    host, port, username, password = await _resolve_credentials(camera, session, vendor="hikvision")
    return camera, HikvisionAdapter(host=host, username=username, password=password, port=port)


@router.get("/{camera_id}/time/ntp", response_model=CameraNtpResponse)
async def get_camera_ntp(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """The camera's clock mode, time zone, clock and NTP server (Hikvision)."""
    _, adapter = await _hikvision_clock_adapter(camera_id, current_user, service, session)
    try:
        await adapter.connect()
        return await adapter.get_ntp_settings()
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("Camera NTP read failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=502, detail="The camera's clock settings are unavailable")
    finally:
        await _close_quietly(adapter)


@router.put("/{camera_id}/time/ntp", response_model=CameraNtpResponse)
async def set_camera_ntp(
    camera_id: UUID,
    body: CameraNtpRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Point the camera's clock at an NTP server and switch it to NTP (Hikvision).

    A staged camera write: the camera's clock settings are captured first and put back
    if the camera refuses a part; the answer is the camera's own read-back.
    """
    from app.modules.cameras.models import Camera

    await _enforce_camera_access(session, current_user, camera_id, "configure")
    nvr_id = await session.scalar(
        select(Camera.nvr_id).where(Camera.id == camera_id, Camera.deleted_at.is_(None))
    )
    if nvr_id is not None:
        # Behind a recorder it is the recorder's clock, for all its cameras (E453).
        await _enforce_nvr_configure(session, current_user, nvr_id)
    camera, adapter = await _hikvision_clock_adapter(camera_id, current_user, service, session)
    wanted = {**body.model_dump(), "time_mode": "NTP"}
    try:
        await adapter.connect()

        async def _apply() -> dict[str, Any]:
            r: dict[str, Any] = await adapter.set_ntp_settings(wanted, force=_API_WRITE_FORCE)
            if not r.get("success"):
                raise CameraError("device rejected the NTP settings")
            return r

        async def _undo(old: dict[str, Any]) -> dict[str, Any]:
            r: dict[str, Any] = await adapter.set_ntp_settings(old, force=_API_WRITE_FORCE)
            # No empty server is sent: a camera that had none keeps the new one, and the
            # record said that all was put back (E1096).
            if r.get("success") and not old.get("server"):
                now = await adapter.get_ntp_settings()
                if now.get("server"):
                    raise AdapterPartlyDoneError(
                        "The clock mode is as it was. The new NTP server stays on the camera, "
                        "which had none before."
                    )
            return r

        await staged_camera_write(
            db=session,
            actor_id=current_user.id,
            organization_id=org_scope_or_platform(current_user),
            camera=camera,
            slot_key=await _camera_device_slot(camera, session),
            feature="ntp",
            capture=adapter.get_ntp_settings,
            apply=_apply,
            rollback=_undo,
        )
        after = await adapter.get_ntp_settings()
        if after.get("time_mode") != "NTP" or after.get("server") != body.server:
            raise HTTPException(status_code=502, detail="The camera did not keep the NTP settings")
        return after
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("Camera NTP write failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=502, detail="Failed to update the camera's NTP settings")
    finally:
        await _close_quietly(adapter)


# =============================================================================
# Smart Detection & Analytics Endpoints (P0 Features)
# =============================================================================


# the previous implementation
# unconditionally returned ``HikvisionAdapter`` even when the camera
# row was a Dahua / Axis / Reolink ONVIF device. Reads against ISAPI
# endpoints would fail in confusing ways. Restrict the Hikvision-only
# adapter to genuinely Hikvision rows; everything else gets a clean
# 400 indicating these endpoints are Hikvision-specific.
def _camera_read_failed(data: dict[str, Any], what: str) -> HTTPException:
    """The error for a camera read the adapter could not complete. 501 when the camera
    itself says it does not offer the feature, with its own reason (notSupport,
    invalidOperation, RequestUrlNotFound) in the detail; 502 for every other failure, so
    a 502 means the camera failed, not that it lacks the feature (agreed with the UI,
    2026-12-09: the UI shows "this camera does not offer it" on a 501 and never retries).
    """
    reason = data.get("unsupported")
    if reason:
        return HTTPException(
            status_code=501, detail=f"This camera does not offer {what} ({reason})"
        )
    return HTTPException(
        status_code=502,
        detail=reply_text(f"Failed to retrieve {what}: {data.get('error', 'no answer')}"),
    )


def _named_fields(body: BaseModel) -> dict[str, Any]:
    """The fields the request names; null is not a value, as if it was left out. With the
    models' defaults filled in, a save that named only a rule's id set its sensitivity to
    50 and its direction to both on the camera (E1073)."""
    return body.model_dump(exclude_unset=True, exclude_none=True)


def _refuse_unknown_ids(result: dict[str, Any]) -> None:
    """Answer 400, naming them, for masks, rules or days the camera does not have (E166),
    for a mask, line or area with too few points (E1073, E1087) and for a line's direction
    that would not be sent (E1095). As an HTTPException, so that ``staged_camera_write``
    restores nothing on the camera: the adapter refused before it sent anything."""
    refusals = ("unknown_ids", "too_few_points", "unknown_direction")
    if any(result.get(refusal) is not None for refusal in refusals):
        raise HTTPException(status_code=400, detail=result["error"])


def _is_hikvision_camera(camera: Any) -> bool:
    """Return True if the camera row is a real Hikvision device."""
    dt = (getattr(camera, "device_type", None) or "").lower()
    if dt == "hikvision":
        return True
    vendor = (getattr(camera, "vendor", None) or "").lower()
    return "hikvision" in vendor


def _require_hikvision_camera(camera: Any) -> None:
    """Raise 400 if the camera is not a Hikvision device.

    Use this at the top of every Hikvision-specific endpoint so we
    fail fast with a clear error message instead of silently calling
    ISAPI URLs against an ONVIF-only device.
    """
    if not _is_hikvision_camera(camera):
        raise HTTPException(
            status_code=400,
            detail=(
                "this endpoint is Hikvision-specific; the camera "
                f"vendor is {getattr(camera, 'vendor', 'unknown')!r}"
            ),
        )


async def _get_adapter_for_camera(camera: Any, session: AsyncSession) -> tuple[Any, int]:
    """Shared helper: resolve credentials -> create & connect adapter -> return (adapter, channel).

    Raises HTTPException(400) when the camera is not Hikvision (the
    config endpoints downstream all hit ISAPI URLs that only exist on
    Hikvision firmware) and HTTPException(502) if the device is
    unreachable.
    """
    _require_hikvision_camera(camera)

    from app.adapters.hikvision.adapter import HikvisionAdapter

    host, port, username, password = await _resolve_credentials(camera, session, vendor="hikvision")
    await _camera_turn(camera, session)
    adapter = HikvisionAdapter(host=host, username=username, password=password, port=port)
    adapter.rtsp_port = await _camera_rtsp_port(camera, session)
    try:
        await adapter.connect()
    except Exception as e:
        logger.error("Failed to connect to camera %s at %s: %s", camera.id, host, e)
        with contextlib.suppress(Exception):
            await adapter.disconnect()
        raise HTTPException(status_code=502, detail="Camera device unreachable")
    return adapter, camera.channel_id or 1


async def _enforce_camera_access(
    session: AsyncSession,
    current_user: Any,
    camera_id: UUID,
    action: str,
    *,
    site_write: bool = False,
    only_a_grant: bool = False,
) -> None:
    """Enforce per-camera CameraAccessGrant on top of the module-level
    ``cameras.*`` permission already checked by the endpoint dependency.

    ``action`` is one of: live / playback / ptz / export / configure.

    Semantics (see CameraAccessService.check_access): org_admin+ bypass with
    full access; a user with an explicit camera/group grant is held to that
    grant's flags; everyone else falls back to their org role's defaults — so
    this NEVER locks out a user who has access today, it only honours
    narrower per-camera grants. Raises 403 when the specific action flag is
    not allowed for this camera. ``only_a_grant`` leaves the role's defaults out:
    for a route its permission alone opened, to roles whose defaults say no.

    before the role/grant check, assert that a site-limited
    caller's site grant covers the camera's own site_id.  Uses 404 (not 403)
    to avoid an existence oracle — consistent with the rest of the module.
    """
    from app.modules.cameras.models import Camera as _Camera

    org_id = org_scope_or_platform(current_user)
    # A nullable site is not proof that a camera exists. Resolve identity and
    # site together so deleted/missing/foreign cameras cannot use role fallback.
    camera_result = await session.execute(
        select(_Camera.id, _Camera.site_id).where(
            _Camera.id == camera_id,
            _Camera.deleted_at.is_(None),
            *([_Camera.organization_id == org_id] if org_id is not None else []),
        )
    )
    camera_row = camera_result.one_or_none()
    if camera_row is None:
        raise HTTPException(status_code=404, detail="Camera not found")
    _, cam_site_id = camera_row
    assert_can_access_site(current_user, cam_site_id, detail="Camera not found")
    if (site_write or action in ("ptz", "configure")) and not current_user.site_level_allows(
        "device:write", cam_site_id
    ):
        # A read-only site grant may watch and play back, not move a camera or
        # put footage on hold: the role's defaults used to decide alone
        # (found in review of 26.11.3).
        raise HTTPException(
            status_code=403,
            detail="Your access to this site is read-only.",
        )
    if org_id is None:
        # Preserve the explicitly privileged platform scope only after the
        # resource existence and site checks; module permissions still apply.
        return

    from app.modules.cameras.service import CameraAccessService

    role = current_user.role
    role_str = role.value if hasattr(role, "value") else str(role)
    access = await CameraAccessService(db=session).check_access(
        user_id=current_user.id,
        camera_id=camera_id,
        organization_id=org_id,
        user_role=role_str,
    )
    if only_a_grant and access["grant_source"] not in ("camera_grant", "group_grant"):
        return
    flag = {
        "live": "can_live",
        "playback": "can_playback",
        "ptz": "can_ptz",
        "export": "can_export",
        "configure": "can_configure",
    }.get(action, "can_live")
    if not access.get("has_access") or not access.get(flag):
        raise HTTPException(
            status_code=403,
            detail=f"You do not have '{action}' access to this camera",
        )


async def _enforce_recording_access(
    session: AsyncSession, current_user: CurrentUser, recording_id: UUID, action: str, **how: bool
) -> None:
    """``_enforce_camera_access`` for the camera of a recording (E593)."""
    from app.modules.cameras.models import Recording

    not_found = HTTPException(status_code=404, detail="Recording not found")
    camera_id = await session.scalar(
        select(Recording.camera_id).where(Recording.id == recording_id)
    )
    if camera_id is None:
        raise not_found
    if org_scope_or_platform(current_user) is None:
        # Nothing limits a platform administrator, and what follows does not find a deleted
        # camera, whose recordings they still reach.
        return
    try:
        await _enforce_camera_access(session, current_user, camera_id, action, **how)
    except HTTPException as refused:
        # One answer, whether the recording or only its camera is out of reach.
        raise (not_found if refused.status_code == 404 else refused) from None


async def _cameras_without(
    session: AsyncSession, current_user: CurrentUser, action: str
) -> set[UUID]:
    """The cameras a list leaves out: the caller's own grant does not allow ``action``
    there, "playback" for recordings (E593). A camera without a grant stays in it."""
    from app.modules.cameras.service import CameraAccessService

    if current_user.is_org_admin:
        return set()
    return await CameraAccessService(db=session).cameras_refused(current_user.id, f"can_{action}")


async def _enforce_stream_address(
    session: AsyncSession, current_user: CurrentUser, camera: Any, data: dict[str, Any]
) -> None:
    """Refuse a new stream address on the camera's recorder to a user whose grant keeps one
    of the recorder's cameras from them: the recorder's login is added when it is opened,
    so it showed any other channel. Nobody can tell from an address which one it names."""
    from app.modules.cameras.service import _without_url_login

    nvr = await _camera_nvr(camera, session)
    if nvr is None:
        return
    fields = ("rtsp_main_stream", "rtsp_sub_stream")
    stored = {_without_url_login(getattr(camera, field) or "") for field in fields}
    host = normalize_host(nvr.ip_address)
    for field in fields:
        address = data.get(field)
        if not address or _without_url_login(address) in stored or normalize_host(address) != host:
            continue
        cameras: set[UUID] = set().union(*(await recorder_cameras(session, nvr.id)).values())
        for action in ("live", "playback"):  # an address may name a recording too
            if cameras & await _cameras_without(session, current_user, action):
                raise HTTPException(
                    status_code=403,
                    detail=f"You do not have '{action}' access to every camera of this recorder",
                )


async def _enforce_nvr_configure(
    session: AsyncSession, current_user: CurrentUser, nvr_id: UUID
) -> None:
    """Refuse a change of a recorder to a user whose grant on one of its cameras leaves
    out "configure" (E453): it reaches that camera too, and deleting the recorder
    deletes it. Only a grant limits here; anyone without one keeps what the role and
    the recorder's site allow."""
    from app.modules.cameras.models import Camera as _Camera
    from app.modules.cameras.models import CameraAccessGrant
    from app.modules.cameras.service import CameraAccessService

    org_id = org_scope_or_platform(current_user)
    if org_id is None or current_user.is_org_admin:
        return
    granted = await session.scalar(
        select(CameraAccessGrant.id).where(CameraAccessGrant.user_id == current_user.id).limit(1)
    )
    if granted is None:
        return
    cameras = await session.scalars(
        select(_Camera.id).where(_Camera.nvr_id == nvr_id, _Camera.deleted_at.is_(None))
    )
    service = CameraAccessService(db=session)
    for camera_id in cameras.all():
        access = await service.check_access(
            user_id=current_user.id,
            camera_id=camera_id,
            organization_id=org_id,
            user_role=str(current_user.role),
        )
        if (
            access["grant_source"] in ("camera_grant", "group_grant")
            and not access["can_configure"]
        ):
            raise HTTPException(
                status_code=403,
                detail="You do not have 'configure' access to every camera of this recorder",
            )


# every ``set_*`` / mutation
# call on the adapter is gated by ``force=False`` by default. The API
# endpoints in this module are reached only after ``cameras.manage``
# permission has already been checked, so passing ``force=True`` here
# is the contractually correct way to opt in to the write. Centralise
# the flag in one constant so it is easy to grep for.
_API_WRITE_FORCE = True


# ── Motion Detection ─────────────────────────────────────────────────────────


@router.get("/{camera_id}/motion-detection", response_model=MotionDetectionResponse)
async def get_motion_detection(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get motion detection configuration for a camera channel."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")

    adapter, channel = await _get_adapter_for_camera(camera, session)
    try:
        data = await adapter.get_motion_detection(channel=channel)
        if "error" in data:
            # 501 when the camera says it does not offer it, 502 when it failed
            raise _camera_read_failed(data, "motion detection config")
        return MotionDetectionResponse(**data)
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to get motion detection for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to retrieve motion detection config")
    finally:
        await _close_quietly(adapter)


@router.put("/{camera_id}/motion-detection", response_model=MotionDetectionResponse)
async def set_motion_detection(
    camera_id: UUID,
    body: MotionDetectionUpdateRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Update motion detection configuration."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    await _enforce_camera_access(session, current_user, camera_id, "configure")

    adapter, channel = await _get_adapter_for_camera(camera, session)
    outcome = "failed"

    async def _apply() -> dict[str, Any]:
        r = await adapter.set_motion_detection(
            body.model_dump(), channel=channel, force=_API_WRITE_FORCE
        )
        if not r.get("success"):
            raise CameraError("device rejected motion-detection update")
        return r

    try:
        # Audit + best-effort rollback envelope (camera-native staged write).
        await staged_camera_write(
            db=session,
            actor_id=current_user.id,
            organization_id=org_scope_or_platform(current_user),
            camera=camera,
            slot_key=await _camera_device_slot(camera, session),
            feature="motion_detection",
            capture=lambda: adapter.get_motion_detection(channel=channel),
            apply=_apply,
            rollback=lambda old: adapter.set_motion_detection(
                old, channel=channel, force=_API_WRITE_FORCE
            ),
        )
        data = await adapter.get_motion_detection(channel=channel)
        outcome = "ok"
        return MotionDetectionResponse(**data)
    except HTTPException:
        raise
    except CameraError:
        raise HTTPException(status_code=500, detail="Failed to update motion detection")
    except Exception:
        logger.exception("Failed to set motion detection for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to update motion detection config")
    finally:
        await _close_quietly(adapter)
        # Platform-citizen event — automation rules can match
        # ``camera.set_motion_detection.ok`` to fire vendor-specific
        # workflows (e.g. log every change to a SIEM, alert on guest-
        # zone toggles, etc.).
        from app.modules.cameras.events import record_camera_action

        await record_camera_action(
            "set_motion_detection",
            camera_id=camera_id,
            adapter_id=(getattr(camera, "vendor", None) or "onvif").lower(),
            organization_id=_record_org(current_user, camera),
            outcome=outcome,
            channel=channel,
        )


# ── Privacy Masks ─────────────────────────────────────────────────────────────


@router.get("/{camera_id}/privacy-masks", response_model=PrivacyMaskResponse)
async def get_privacy_masks(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get privacy mask regions for a camera channel."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")

    adapter, channel = await _get_adapter_for_camera(camera, session)
    try:
        data = await adapter.get_privacy_masks(channel=channel)
        if "error" in data:
            # 501 when the camera says it does not offer it, 502 when it failed
            raise _camera_read_failed(data, "privacy mask config")
        return PrivacyMaskResponse(**data)
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to get privacy masks for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to retrieve privacy mask config")
    finally:
        await _close_quietly(adapter)


@router.put("/{camera_id}/privacy-masks", response_model=PrivacyMaskResponse)
async def set_privacy_masks(
    camera_id: UUID,
    body: PrivacyMaskUpdateRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Update privacy mask regions."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    await _enforce_camera_access(session, current_user, camera_id, "configure")

    adapter, channel = await _get_adapter_for_camera(camera, session)

    async def _apply() -> dict[str, Any]:
        r = await adapter.set_privacy_masks(
            _named_fields(body), channel=channel, force=_API_WRITE_FORCE
        )
        if not r.get("success"):
            _refuse_unknown_ids(r)
            raise CameraError("device rejected privacy-mask update")
        return r

    try:
        await staged_camera_write(
            db=session,
            actor_id=current_user.id,
            organization_id=org_scope_or_platform(current_user),
            camera=camera,
            slot_key=await _camera_device_slot(camera, session),
            feature="privacy_masks",
            capture=lambda: adapter.get_privacy_masks(channel=channel),
            apply=_apply,
            rollback=lambda old: adapter.set_privacy_masks(
                old, channel=channel, force=_API_WRITE_FORCE, undo=True
            ),
        )
        data = await adapter.get_privacy_masks(channel=channel)
        return PrivacyMaskResponse(**data)
    except HTTPException:
        raise
    except CameraError:
        raise HTTPException(status_code=500, detail="Failed to update privacy masks")
    except Exception:
        logger.exception("Failed to set privacy masks for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to update privacy mask config")
    finally:
        await _close_quietly(adapter)


# ── Line Crossing Detection ──────────────────────────────────────────────────


@router.get("/{camera_id}/line-crossing", response_model=LineCrossingResponse)
async def get_line_crossing(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get line crossing detection configuration."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")

    adapter, channel = await _get_adapter_for_camera(camera, session)
    try:
        data = await adapter.get_line_crossing(channel=channel)
        if "error" in data:
            # 501 when the camera says it does not offer it, 502 when it failed
            raise _camera_read_failed(data, "line crossing config")
        return LineCrossingResponse(**data)
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to get line crossing for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to retrieve line crossing config")
    finally:
        await _close_quietly(adapter)


@router.put("/{camera_id}/line-crossing", response_model=LineCrossingResponse)
async def set_line_crossing(
    camera_id: UUID,
    body: LineCrossingUpdateRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Update line crossing detection rules."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    await _enforce_camera_access(session, current_user, camera_id, "configure")

    adapter, channel = await _get_adapter_for_camera(camera, session)

    async def _apply() -> dict[str, Any]:
        r = await adapter.set_line_crossing(
            _named_fields(body), channel=channel, force=_API_WRITE_FORCE
        )
        if not r.get("success"):
            _refuse_unknown_ids(r)
            raise CameraError("device rejected line-crossing update")
        return r

    try:
        await staged_camera_write(
            db=session,
            actor_id=current_user.id,
            organization_id=org_scope_or_platform(current_user),
            camera=camera,
            slot_key=await _camera_device_slot(camera, session),
            feature="line_crossing",
            capture=lambda: adapter.get_line_crossing(channel=channel),
            apply=_apply,
            rollback=lambda old: adapter.set_line_crossing(
                old, channel=channel, force=_API_WRITE_FORCE, undo=True
            ),
        )
        data = await adapter.get_line_crossing(channel=channel)
        return LineCrossingResponse(**data)
    except HTTPException:
        raise
    except CameraError:
        raise HTTPException(status_code=500, detail="Failed to update line crossing")
    except Exception:
        logger.exception("Failed to set line crossing for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to update line crossing config")
    finally:
        await _close_quietly(adapter)


# ── Intrusion Detection (Field Detection) ────────────────────────────────────


@router.get("/{camera_id}/intrusion-detection", response_model=IntrusionDetectionResponse)
async def get_intrusion_detection(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get intrusion (field) detection configuration."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")

    adapter, channel = await _get_adapter_for_camera(camera, session)
    try:
        data = await adapter.get_intrusion_detection(channel=channel)
        if "error" in data:
            # 501 when the camera says it does not offer it, 502 when it failed
            raise _camera_read_failed(data, "intrusion detection config")
        return IntrusionDetectionResponse(**data)
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to get intrusion detection for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to retrieve intrusion detection config")
    finally:
        await _close_quietly(adapter)


@router.put("/{camera_id}/intrusion-detection", response_model=IntrusionDetectionResponse)
async def set_intrusion_detection(
    camera_id: UUID,
    body: IntrusionDetectionUpdateRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Update intrusion detection rules."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    await _enforce_camera_access(session, current_user, camera_id, "configure")

    adapter, channel = await _get_adapter_for_camera(camera, session)

    async def _apply() -> dict[str, Any]:
        r = await adapter.set_intrusion_detection(
            _named_fields(body), channel=channel, force=_API_WRITE_FORCE
        )
        if not r.get("success"):
            _refuse_unknown_ids(r)
            raise CameraError("device rejected intrusion-detection update")
        return r

    try:
        await staged_camera_write(
            db=session,
            actor_id=current_user.id,
            organization_id=org_scope_or_platform(current_user),
            camera=camera,
            slot_key=await _camera_device_slot(camera, session),
            feature="intrusion_detection",
            capture=lambda: adapter.get_intrusion_detection(channel=channel),
            apply=_apply,
            rollback=lambda old: adapter.set_intrusion_detection(
                old, channel=channel, force=_API_WRITE_FORCE, undo=True
            ),
        )
        data = await adapter.get_intrusion_detection(channel=channel)
        return IntrusionDetectionResponse(**data)
    except HTTPException:
        raise
    except CameraError:
        raise HTTPException(status_code=500, detail="Failed to update intrusion detection")
    except Exception:
        logger.exception("Failed to set intrusion detection for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to update intrusion detection config")
    finally:
        await _close_quietly(adapter)


# ── Smart Capabilities ───────────────────────────────────────────────────────


@router.get("/{camera_id}/smart-capabilities", response_model=SmartCapabilitiesResponse)
async def get_smart_capabilities(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Probe which smart features the camera channel supports."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")

    adapter, channel = await _get_adapter_for_camera(camera, session)
    try:
        data = await adapter.get_smart_capabilities(channel=channel)
        return SmartCapabilitiesResponse(**data)
    except Exception:
        logger.exception("Failed to get smart capabilities for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to probe smart capabilities")
    finally:
        await _close_quietly(adapter)


# ── Face Detection ───────────────────────────────────────────────────────────


@router.get("/{camera_id}/face-detection", response_model=FaceDetectionResponse)
async def get_face_detection(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get face detection configuration."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")

    adapter, channel = await _get_adapter_for_camera(camera, session)
    try:
        data = await adapter.get_face_detection(channel=channel)
        if "error" in data:
            # 501 when the camera says it does not offer it, 502 when it failed
            raise _camera_read_failed(data, "face detection config")
        return FaceDetectionResponse(**data)
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to get face detection for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to retrieve face detection config")
    finally:
        await _close_quietly(adapter)


@router.put("/{camera_id}/face-detection", response_model=FaceDetectionResponse)
async def set_face_detection(
    camera_id: UUID,
    body: FaceDetectionUpdateRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Update face detection configuration."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    await _enforce_camera_access(session, current_user, camera_id, "configure")

    adapter, channel = await _get_adapter_for_camera(camera, session)

    async def _apply() -> dict[str, Any]:
        r = await adapter.set_face_detection(
            _named_fields(body), channel=channel, force=_API_WRITE_FORCE
        )
        if not r.get("success"):
            raise CameraError("device rejected face-detection update")
        return r

    try:
        await staged_camera_write(
            db=session,
            actor_id=current_user.id,
            organization_id=org_scope_or_platform(current_user),
            camera=camera,
            slot_key=await _camera_device_slot(camera, session),
            feature="face_detection",
            capture=lambda: adapter.get_face_detection(channel=channel),
            apply=_apply,
            rollback=lambda old: adapter.set_face_detection(
                old, channel=channel, force=_API_WRITE_FORCE
            ),
        )
        data = await adapter.get_face_detection(channel=channel)
        return FaceDetectionResponse(**data)
    except HTTPException:
        raise
    except CameraError:
        raise HTTPException(status_code=500, detail="Failed to update face detection")
    except Exception:
        logger.exception("Failed to set face detection for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to update face detection config")
    finally:
        await _close_quietly(adapter)


# ── Recording Schedule ───────────────────────────────────────────────────────


@router.get("/{camera_id}/recording-schedule", response_model=RecordingScheduleResponse)
async def get_recording_schedule(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get current recording schedule for a camera channel."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")

    adapter, channel = await _get_adapter_for_camera(camera, session)
    try:
        data = await adapter.get_recording_schedule(channel=channel)
        if "error" in data:
            err = str(data.get("error", ""))
            # 401/403/404 → this NVR model doesn't expose a per-channel recording
            # schedule over ISAPI (recording is managed at the NVR). Report it as
            # "not offered" so the UI shows an honest message instead of a red 502
            # banner on every camera: a 501 since 2026-12-09, like every camera read
            # the camera does not offer (it was a 200 with supported=False).
            if data.get("unsupported") or any(code in err for code in ("401", "403", "404")):
                reason = data.get("unsupported") or err
                raise HTTPException(
                    status_code=501,
                    detail=f"This camera does not offer a recording schedule ({reason})",
                )
            raise HTTPException(status_code=502, detail="Failed to retrieve recording schedule")
        return RecordingScheduleResponse(supported=True, **data)
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to get recording schedule for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to retrieve recording schedule")
    finally:
        await _close_quietly(adapter)


@router.put("/{camera_id}/recording-schedule", response_model=RecordingScheduleResponse)
async def set_recording_schedule(
    camera_id: UUID,
    body: RecordingScheduleUpdateRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Update recording schedule for a camera channel."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    await _enforce_camera_access(session, current_user, camera_id, "configure")

    adapter, channel = await _get_adapter_for_camera(camera, session)
    outcome = "failed"

    async def _apply() -> dict[str, Any]:
        r = await adapter.set_recording_schedule(
            _named_fields(body), channel=channel, force=_API_WRITE_FORCE
        )
        if not r.get("success"):
            _refuse_unknown_ids(r)
            raise CameraError("device rejected recording-schedule update")
        return r

    try:
        await staged_camera_write(
            db=session,
            actor_id=current_user.id,
            organization_id=org_scope_or_platform(current_user),
            camera=camera,
            slot_key=await _camera_device_slot(camera, session),
            feature="recording_schedule",
            capture=lambda: adapter.get_recording_schedule(channel=channel),
            apply=_apply,
            rollback=lambda old: adapter.set_recording_schedule(
                old, channel=channel, force=_API_WRITE_FORCE
            ),
        )
        data = await adapter.get_recording_schedule(channel=channel)
        outcome = "ok"
        return RecordingScheduleResponse(**data)
    except HTTPException:
        raise
    except CameraError:
        raise HTTPException(status_code=500, detail="Failed to update recording schedule")
    except Exception:
        logger.exception("Failed to set recording schedule for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to update recording schedule")
    finally:
        await _close_quietly(adapter)
        from app.modules.cameras.events import record_camera_action

        await record_camera_action(
            "set_recording_schedule",
            camera_id=camera_id,
            adapter_id=(getattr(camera, "vendor", None) or "onvif").lower(),
            organization_id=_record_org(current_user, camera),
            outcome=outcome,
            channel=channel,
        )


# ── Holiday Schedule (per-channel) ───────────────────────────────────────────


@router.get("/{camera_id}/holiday-schedule", response_model=HolidayScheduleResponse)
async def get_holiday_schedule(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get holiday recording schedule for a camera channel."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    adapter, channel = await _get_adapter_for_camera(camera, session)
    try:
        data = await adapter.get_holiday_schedule(channel=channel)
        if "error" in data:
            # 501 when the camera says it does not offer it, 502 when it failed
            raise _camera_read_failed(data, "holiday schedule")
        return HolidayScheduleResponse(**data)
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to get holiday schedule for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to retrieve holiday schedule")
    finally:
        await _close_quietly(adapter)


@router.put("/{camera_id}/holiday-schedule", response_model=HolidayScheduleResponse)
async def set_holiday_schedule(
    camera_id: UUID,
    body: HolidayScheduleUpdateRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Update holiday recording schedule for a camera channel."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    await _enforce_camera_access(session, current_user, camera_id, "configure")
    adapter, channel = await _get_adapter_for_camera(camera, session)

    async def _apply() -> dict[str, Any]:
        r = await adapter.set_holiday_schedule(
            _named_fields(body), channel=channel, force=_API_WRITE_FORCE
        )
        if not r.get("success"):
            _refuse_unknown_ids(r)
            raise CameraError("device rejected holiday-schedule update")
        return r

    try:
        await staged_camera_write(
            db=session,
            actor_id=current_user.id,
            organization_id=org_scope_or_platform(current_user),
            camera=camera,
            slot_key=await _camera_device_slot(camera, session),
            feature="holiday_schedule",
            capture=lambda: adapter.get_holiday_schedule(channel=channel),
            apply=_apply,
            rollback=lambda old: adapter.set_holiday_schedule(
                old, channel=channel, force=_API_WRITE_FORCE
            ),
        )
        data = await adapter.get_holiday_schedule(channel=channel)
        return HolidayScheduleResponse(**data)
    except HTTPException:
        raise
    except CameraError:
        raise HTTPException(status_code=500, detail="Failed to update holiday schedule")
    except Exception:
        logger.exception("Failed to set holiday schedule for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to update holiday schedule")
    finally:
        await _close_quietly(adapter)


# ── Video Clip Export ─────────────────────────────────────────────────────────


class _ClipResponse(StreamingResponse):
    """An exported clip, of which the ``first`` bytes were read already. The recorder's
    connection is closed when the response ends, not by the stream: a client that left
    before the first byte never started the stream, and a ``finally`` inside it did not
    run (E717)."""

    def __init__(self, first: bytes, clip: Any, adapter: Any, **kwargs: Any) -> None:
        async def whole() -> AsyncIterator[bytes]:
            yield first
            async for chunk in clip:
                yield chunk

        super().__init__(whole(), **kwargs)
        self._clip = clip
        self._adapter = adapter

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            # A client that leaves stops the request, which would stop the close too.
            with anyio.CancelScope(shield=True):
                with contextlib.suppress(Exception):
                    await self._clip.aclose()  # its FFmpeg, or its own connection
                await _close_quietly(self._adapter)


@router.post("/{camera_id}/recordings/export", dependencies=[Depends(changes_nothing)])
async def export_video_clip(
    camera_id: UUID,
    body: VideoExportRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """
    Download a video clip from the NVR for a time range.
    Streams the MP4 data directly to the client.

    This data-exfil destructive op needs site_admin:
    bulk video export is the data exfiltration vector for cameras
    (the recordings are the high-value asset). Require ``site_admin``
    minimum role on top of ``cameras.manage``.
    """
    if not current_user.has_min_role("site_admin"):
        raise HTTPException(
            status_code=403,
            detail="Exporting video clips requires the site_admin role",
        )
    await _enforce_camera_access(session, current_user, camera_id, "export")
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")

    # Validate time range
    if body.end_time <= body.start_time:
        raise HTTPException(status_code=400, detail="end_time must be after start_time")
    max_export_hours = 4
    if (body.end_time - body.start_time).total_seconds() > max_export_hours * 3600:
        raise HTTPException(
            status_code=400, detail=f"Export range cannot exceed {max_export_hours} hours"
        )

    adapter, channel = await _get_adapter_for_camera(camera, session)

    # Resolve playback URI — only allow safe NVR-local patterns (prevent SSRF)
    playback_uri = body.playback_uri
    if playback_uri:
        import re

        # Only allow rtsp://0.0.0.0/Streaming/tracks/{digits} pattern, and only
        # THIS camera's own tracks (its channel's main or sub stream): another
        # track on the same recorder is another camera, which the caller's
        # per-camera export grant does not cover (found in review of 26.11.3).
        track = re.match(r"^rtsp://0\.0\.0\.0/Streaming/tracks/(\d+)$", playback_uri)
        if not track or track.group(1) not in {f"{channel}01", f"{channel}02"}:
            await _close_quietly(adapter)
            raise HTTPException(
                status_code=400,
                detail="Invalid playback URI format. Must be rtsp://0.0.0.0/Streaming/tracks/{channel}",
            )
    else:
        playback_uri = f"rtsp://0.0.0.0/Streaming/tracks/{channel}01"

    # In UTC: the times may carry any offset, and a "Z" written after another zone's
    # clock time names the wrong instant (a naive time is taken as UTC).
    start_utc, end_utc = (
        t.replace(tzinfo=UTC) if t.tzinfo is None else t.astimezone(UTC)
        for t in (body.start_time, body.end_time)
    )
    start_iso = start_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    end_iso = end_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    # A window the recorder has no footage for yet is refused now: an error inside the
    # stream would come after the 200. The same call reads the recorder's clock, which
    # the window is moved by; the export records how (project decision 2026-12-07).
    clock_details: dict[str, Any] = RecorderClock().details(start_utc, end_utc)
    ensure_recorded = getattr(adapter, "ensure_recorded", None)
    if callable(ensure_recorded):
        try:
            checked = await ensure_recorded(start_iso, end_iso)
        except FootageNotYetRecordedError as e:
            await _close_quietly(adapter)
            raise HTTPException(status_code=409, detail=reply_text(e)) from None
        except BaseException:
            # The response below closes the connection, and there is none yet (E717).
            await _close_quietly(adapter)
            raise
        if isinstance(checked, dict):
            clock_details = checked
    suffix = "_wm" if body.watermark else ""
    filename = f"clip_{camera_id}_{utc_stamp(start_utc)}{suffix}.mp4"

    # Chain-of-custody: who exported, when, what range — burned into the clip
    # (operator + export time) AND recorded in the audit log + response headers.
    export_id = uuid4().hex[:12]
    operator = (
        getattr(current_user, "email", None)
        or getattr(current_user, "username", None)
        or str(current_user.id)
    )
    export_ts = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")

    # Audit: video export is a data-exfiltration-sensitive operation. Saved before the
    # first byte: a record that waited for the last one kept every other audited action
    # waiting, and was lost with a long clip (E1201).
    try:
        await record_before_handing_out(
            session,
            refusal="audit log unavailable; refusing video export",
            action=AuditAction.READ,
            resource_type=ResourceType.CAMERA,
            resource_id=camera_id,
            organization_id=_record_org(current_user, camera),
            actor_id=current_user.id,
            extra_metadata={
                "action": "video_export",
                "start": start_iso,
                "end": end_iso,
                "export_id": export_id,
                "watermarked": body.watermark,
                "recorder_clock": clock_details,
            },
        )
    except BaseException:
        # An export that is not recorded is not sent: nothing else closes this (E717).
        await _close_quietly(adapter)
        raise

    cam_name = getattr(camera, "name", None) or str(camera_id)
    custody_headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "X-Export-Id": export_id,
        "X-Export-Operator": _header_text(operator),
        "X-Export-Camera": _header_text(cam_name),
        "X-Export-Range": f"{start_iso}/{end_iso}",
        "X-Export-Recorder-Range": clock_details["recorder_clock_window"],
        **clock_headers(
            "X-Export-Recorder-Clock",
            clock_details["recorder_clock_offset_s"],
            clock_details["recorder_clock_shift_s"],
            clock_details["recorder_clock_measured_at"],
        ),
        # Which offset its clock had then, and what may make the hour doubtful (E1747).
        "X-Export-Recorder-Clock-Note": _header_text(clock_details["recorder_clock_note"]),
        "X-Export-Watermarked": "true" if body.watermark else "false",
    }

    try:
        if body.watermark:
            overlay = f"{cam_name}  EXPORTED {export_ts}  by {operator}  id {export_id}"
            if clock_details["recorder_clock_shift_s"]:
                overlay += f"  recorder clock {clock_details['recorder_clock_shift_s']:+d} s"

            clip = adapter.stream_clip_watermarked(
                channel=channel, start_iso=start_iso, end_iso=end_iso, overlay_text=overlay
            )
        else:
            clip = adapter.stream_video_clip(
                playback_uri=playback_uri, start_time=start_iso, end_time=end_iso
            )
        # The recorder's answer is waited for here: told after the 200, a refusal was a
        # clip that had arrived, and was empty (E1209).
        first = await anext(clip, None)
        if first is None:
            raise AdapterError("the recorder sent no footage for this time range")
    except AdapterError as e:
        logger.warning("Video export of camera %s failed: %s", camera_id, e)
        await _close_quietly(adapter)
        raise HTTPException(status_code=502, detail=reply_text(e)) from None
    except BaseException as e:
        await _close_quietly(adapter)
        if not isinstance(e, Exception):
            raise  # the request was stopped
        logger.exception("Failed to export video clip for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to export video clip") from None
    return _ClipResponse(first, clip, adapter, media_type="video/mp4", headers=custody_headers)


# ── Camera Health ─────────────────────────────────────────────────────────────


def _header_text(value: str) -> str:
    """``value`` as an HTTP header can carry it: printable ASCII as it is, anything else
    (and ``%``) percent-encoded as UTF-8. A camera name outside Latin-1 made every clip
    export of it fail once the clip was ready (E165)."""
    return quote(value, safe=string.punctuation.replace("%", "") + " ")


async def _live_online(adapter: Any, camera: Any, channel: int) -> bool:
    """Whether a camera is online, read now. A camera of its own just answered the
    connection. A recorder's channel is online only when the recorder's status list says
    so: the recorder answering stream details says nothing of the camera behind it, and
    the reply claimed online for a channel the recorder reported offline (gate 08
    follow-up). A channel the list does not report keeps the last polled status."""
    if camera.nvr_id is None:
        return True
    for entry in await adapter.get_channel_status_list():
        if entry.get("id") == channel and entry.get("online_reported", True):
            return bool(entry.get("online"))
    return camera.status in ("online", "recording")


@router.get("/{camera_id}/health", response_model=CameraHealthResponse)
async def get_camera_health(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get live health / bandwidth metrics for a camera."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")

    adapter, channel = await _get_adapter_for_camera(camera, session)
    try:
        track_info = await adapter.get_channel_track_info(channel=channel)
        tracks = track_info.get("tracks", [])
        main = tracks[0] if tracks else {}
        return CameraHealthResponse(
            camera_id=camera_id,
            is_online=await _live_online(adapter, camera, channel),
            bitrate_kbps=main.get("bitrate_kbps"),
            frame_rate=main.get("frame_rate"),
            codec=main.get("codec"),
            resolution_width=main.get("resolution_width"),
            resolution_height=main.get("resolution_height"),
            captured_at=datetime.now(UTC),
        )
    except Exception:
        logger.exception("Failed to get health for camera %s", camera_id)
        return CameraHealthResponse(
            camera_id=camera_id,
            is_online=False,
            captured_at=datetime.now(UTC),
        )
    finally:
        await _close_quietly(adapter)


@router.get("/{camera_id}/health/history", response_model=CameraHealthHistoryResponse)
async def get_camera_health_history(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
    hours: int = Query(24, ge=1, le=168),
) -> Any:
    """Get historical health snapshots for a camera (last N hours)."""
    # Verify camera belongs to user's organization (prevents IDOR)
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")

    from app.modules.cameras.models import CameraHealthSnapshot

    since = datetime.now(UTC) - timedelta(hours=hours)

    result = await session.execute(
        select(CameraHealthSnapshot)
        .where(
            CameraHealthSnapshot.camera_id == camera_id,
            CameraHealthSnapshot.organization_id == current_user.organization_id,
            CameraHealthSnapshot.captured_at >= since,
        )
        # The newest 500, shown oldest first: the oldest 500 left out the last days of a
        # week (E176).
        .order_by(CameraHealthSnapshot.captured_at.desc())
        .limit(500)
    )
    snapshots = list(reversed(result.scalars().all()))
    return CameraHealthHistoryResponse(
        camera_id=camera_id,
        snapshots=[
            CameraHealthSnapshotResponse(
                camera_id=s.camera_id,
                is_online=s.is_online,
                bitrate_kbps=s.bitrate_kbps,
                frame_rate=s.frame_rate,
                codec=s.codec,
                resolution_width=s.resolution_width,
                resolution_height=s.resolution_height,
                captured_at=s.captured_at,
            )
            for s in snapshots
        ],
    )


@router.get("/health/fleet-summary", response_model=FleetHealthSummary)
async def get_fleet_health_summary(
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
) -> Any:
    """Fleet-wide camera health summary."""
    # R5 site-grant: a site-limited caller's fleet summary must only span granted
    # sites (count + bandwidth aggregates). No-op for super/org-admin.
    _sites = reachable_site_ids(current_user)
    total = await service.count_cameras(
        organization_id=org_scope_or_platform(current_user), accessible_site_ids=_sites
    )
    online = await service.count_cameras(
        status="online",
        organization_id=org_scope_or_platform(current_user),
        accessible_site_ids=_sites,
    )
    offline = total - online
    # Aggregate the latest health snapshot per ONLINE camera so the
    # "Avg Bitrate" / "Total Bandwidth" tiles are populated.
    # Cameras without a snapshot are excluded; an empty fleet returns 0.0.
    avg_bitrate_kbps, total_bandwidth_kbps = await service.get_fleet_bandwidth(
        organization_id=org_scope_or_platform(current_user), accessible_site_ids=_sites
    )
    return FleetHealthSummary(
        total_cameras=total,
        online_cameras=online,
        offline_cameras=offline,
        avg_bitrate_kbps=avg_bitrate_kbps,
        # FE tile renders this field as Mbps — convert the summed kbps.
        total_bandwidth_mbps=total_bandwidth_kbps / 1000.0,
    )


# =============================================================================
# NVR Endpoints
# =============================================================================

nvr_router = APIRouter(prefix="/nvrs", tags=["NVRs"])


@nvr_router.get("", response_model=NVRListResponse)
@nvr_router.get("/", response_model=NVRListResponse)
async def list_nvrs(
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.nvr"))],
    service: Annotated[NVRService, Depends(get_nvr_service)],
    site_id: UUID | None = None,
    status: str | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> Any:
    """List all NVRs with pagination."""
    # restrict site-limited callers to their granted sites.
    _sites = reachable_site_ids(current_user)
    nvrs = await service.list_nvrs(
        site_id=site_id,
        status=status,
        limit=limit,
        offset=offset,
        organization_id=org_scope_or_platform(current_user),
        accessible_site_ids=_sites,
    )
    total = await service.count_nvrs(
        site_id=site_id,
        status=status,
        organization_id=org_scope_or_platform(current_user),
        accessible_site_ids=_sites,
    )
    return {"items": nvrs, "total": total, "limit": limit, "offset": offset}


@nvr_router.get("/stats", response_model=NVRStatsResponse)
async def get_nvr_stats(
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.nvr"))],
    service: Annotated[NVRService, Depends(get_nvr_service)],
    site_id: UUID | None = None,
) -> Any:
    """Get NVR statistics."""
    # R5 site-grant: a site-limited caller's NVR aggregate must not span sibling
    # sites. No-op for super/org-admin.
    _sites = reachable_site_ids(current_user)
    stats = await service.get_nvr_stats(
        site_id=site_id,
        organization_id=org_scope_or_platform(current_user),
        accessible_site_ids=_sites,
    )
    return stats


@nvr_router.get("/{nvr_id}", response_model=NVRResponse)
async def get_nvr(
    nvr_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.nvr"))],
    service: Annotated[NVRService, Depends(get_nvr_service)],
) -> Any:
    """Get an NVR by ID."""
    try:
        nvr = await service.get_nvr(nvr_id, organization_id=org_scope_or_platform(current_user))
        # enforce site-grant for site-limited callers.
        assert_can_access_site(current_user, nvr.site_id, detail="NVR not found")
        return nvr
    except NVRNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="NVR not found",
        )


@nvr_router.post("/", response_model=NVRResponse, status_code=status.HTTP_201_CREATED)
async def create_nvr(
    body: NVRCreateRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.nvr"))],
    service: Annotated[NVRService, Depends(get_nvr_service)],
) -> Any:
    """Create a new NVR."""
    data = body.model_dump(exclude_unset=True)
    # a site-limited user may only create NVRs in granted sites (no-op for
    # org_admin / grant-less users).
    assert_can_access_site(current_user, data.get("site_id"), detail="Site not found")
    await _refuse_public_addresses(data)
    # Encrypt password before storing
    if "password" in data:
        raw_pw = data.pop("password")
        if raw_pw:
            data["password_encrypted"] = encrypt_credential(raw_pw)
    # fail closed (403) for a caller without an org BEFORE the NVR row is
    # created — never an org=None orphan (mirrors create_camera).
    data["organization_id"] = _owning_org(current_user)
    # NVR.site_id is a FK to the GLOBAL core.sites table with no org
    # constraint, so without this an org-A user could attach an org-B site_id
    # (cross-object FK injection / tenant-graph corruption). Verify the submitted
    # site belongs to the caller's org explicitly — mirrors create_camera above.
    if data.get("site_id") is not None:
        from sqlalchemy import select as _select

        from app.models.core import Site as _Site

        site_ok = await service.db.scalar(
            _select(_Site.id).where(
                _Site.id == data["site_id"],
                _Site.organization_id == current_user.organization_id,
                _Site.deleted_at.is_(None),
            )
        )
        if not site_ok:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Site not found")
    nvr = await service.create_nvr(data)
    # Audit log
    audit = AuditService(db=service.db)
    await audit.log(
        action=AuditAction.CREATE,
        resource_type=ResourceType.NVR,
        resource_id=nvr.id,
        resource_name=getattr(nvr, "name", None),
        organization_id=_record_org(current_user, nvr),
        actor_id=current_user.id,
    )
    # Sync to device registry
    from app.services.device_sync import trigger_device_registry_sync

    trigger_device_registry_sync("cameras")
    return nvr


@nvr_router.patch("/{nvr_id}", response_model=NVRResponse)
async def update_nvr(
    nvr_id: UUID,
    body: NVRUpdateRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.nvr"))],
    service: Annotated[NVRService, Depends(get_nvr_service)],
) -> Any:
    """Update an NVR."""
    try:
        # fetch NVR upfront so we can enforce the site grant
        # before any mutation regardless of which fields are in the request body.
        nvr_existing = await service.get_nvr(
            nvr_id, organization_id=org_scope_or_platform(current_user)
        )
        assert_can_access_site(current_user, nvr_existing.site_id, detail="NVR not found")
        await _enforce_nvr_configure(service.db, current_user, nvr_id)

        data = body.model_dump(exclude_unset=True)
        refuse_null(data, NVRModel)
        await _refuse_public_addresses(data, nvr_existing)
        # Encrypt password before storing
        if "password" in data:
            raw_pw = data.pop("password")
            if raw_pw:
                data["password_encrypted"] = encrypt_credential(raw_pw)
        if "description" in data:
            data["description"] = data["description"] or None
        # Handle stream_encryption_key → settings JSONB merge
        if "stream_encryption_key" in data:
            enc_key = data.pop("stream_encryption_key")
            await service.db.refresh(
                nvr_existing, ["settings"], with_for_update={"key_share": True}
            )  # as for a camera (E1825)
            current_settings = dict(nvr_existing.settings or {})
            if enc_key:
                current_settings["stream_encryption_key"] = enc_key
            else:
                current_settings.pop("stream_encryption_key", None)
            data["settings"] = current_settings
        nvr = await service.update_nvr(
            nvr_id, data, organization_id=org_scope_or_platform(current_user)
        )
        # Audit log
        audit = AuditService(db=service.db)
        await audit.log(
            action=AuditAction.UPDATE,
            resource_type=ResourceType.NVR,
            resource_id=nvr_id,
            resource_name=getattr(nvr, "name", None),
            organization_id=_record_org(current_user, nvr),
            actor_id=current_user.id,
            changes={
                k: {"new": v}
                for k, v in data.items()
                if k not in ("password_encrypted", "settings")
            },
        )
        # Sync to device registry
        from app.services.device_sync import trigger_device_registry_sync

        trigger_device_registry_sync("cameras")
        return nvr
    except NVRNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="NVR not found",
        )
    except NVRLoginWouldMove as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=reply_text(exc)) from exc


@nvr_router.delete(
    "/{nvr_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(removes_a_record)],
)
async def delete_nvr(
    nvr_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.nvr"))],
    service: Annotated[NVRService, Depends(get_nvr_service)],
) -> None:
    """Delete an NVR."""
    try:
        nvr_obj = await service.get_nvr(nvr_id, organization_id=org_scope_or_platform(current_user))
        # enforce site-grant for site-limited callers.
        assert_can_access_site(current_user, nvr_obj.site_id, detail="NVR not found")
        await _enforce_nvr_configure(service.db, current_user, nvr_id)
        await service.delete_nvr(nvr_id, organization_id=org_scope_or_platform(current_user))
        # Remove shadow device from registry
        from app.services.device_sync import DeviceSyncService

        await DeviceSyncService.remove_device(
            service.db,
            external_id_prefix="nvr",
            source_id=nvr_id,
        )
        # Audit log
        audit = AuditService(db=service.db)
        await audit.log(
            action=AuditAction.DELETE,
            resource_type=ResourceType.NVR,
            resource_id=nvr_id,
            resource_name=getattr(nvr_obj, "name", None),
            organization_id=_record_org(current_user),
            actor_id=current_user.id,
        )
    except NVRNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="NVR not found",
        )


@nvr_router.get("/{nvr_id}/channels", response_model=NVRChannelsListResponse)
async def get_nvr_channels(
    nvr_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.nvr"))],
    service: Annotated[NVRService, Depends(get_nvr_service)],
) -> Any:
    """Get cameras/channels for an NVR."""
    try:
        # verify site-grant before listing channels.
        nvr_for_grant = await service.get_nvr(
            nvr_id, organization_id=org_scope_or_platform(current_user)
        )
        assert_can_access_site(current_user, nvr_for_grant.site_id, detail="NVR not found")
        channels = await service.get_nvr_channels(
            nvr_id, organization_id=org_scope_or_platform(current_user)
        )
        items = [
            {
                "id": str(c.id),
                "name": c.name,
                "channel_id": c.channel_id,
                "status": c.status,
                "ip_address": c.ip_address,
                "camera_type": c.camera_type,
                "has_ptz": bool(c.has_ptz),
                "has_audio": bool(c.has_audio),
                "is_recording": bool(c.is_recording),
                "model": c.model,
                "vendor": c.vendor,
            }
            for c in channels
        ]
        return {"items": items, "total": len(items)}
    except NVRNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="NVR not found",
        )


# =============================================================================
# NVR Discovery / Import Endpoints
# =============================================================================


@nvr_router.post("/test-connection", response_model=NVRConnectionTestResponse)
async def test_nvr_connection(
    body: NVRConnectionTestRequest,
    current_user: Annotated[CurrentUser, Depends(require_unsaved_probe("cameras.nvr"))],
    service: Annotated[NVRDiscoveryService, Depends(get_discovery_service)],
) -> Any:
    """Test connectivity to a Hikvision NVR/camera and return device info."""
    assert_can_probe_unsaved(current_user)
    await _refuse_blocked_names({"host": body.host})
    try:
        result = await service.test_connection(
            host=body.host,
            port=body.port,
            username=body.username,
            password=body.password,
            vendor=body.vendor,
        )
    except CameraHostRefused as exc:
        raise _host_refused(exc) from None
    return result


@nvr_router.post("/discover", response_model=NVRDiscoveryResponse)
async def discover_nvr_channels(
    body: NVRConnectionTestRequest,
    current_user: Annotated[CurrentUser, Depends(require_unsaved_probe("cameras.nvr"))],
    service: Annotated[NVRDiscoveryService, Depends(get_discovery_service)],
) -> Any:
    """Discover all camera channels on an NVR/camera and return their details."""
    assert_can_probe_unsaved(current_user)
    await _refuse_blocked_names({"host": body.host})
    try:
        result = await service.discover_channels(
            host=body.host,
            port=body.port,
            username=body.username,
            password=body.password,
            vendor=body.vendor,
        )
    except CameraHostRefused as exc:
        raise _host_refused(exc) from None
    except CameraError as exc:
        logger.warning("NVR discovery failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Discovery failed — check device connectivity and credentials",
        )
    except Exception:
        logger.exception("Unexpected error during NVR discovery for %s:%d", body.host, body.port)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Could not communicate with device — check IP address and port",
        )
    if not result["channels"] and not result.get("channels_read", True):
        # Not a recorder without cameras (E1470).
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="The recorder did not give its channel list. Try again.",
        )
    return result


@nvr_router.post("/import", response_model=NVRImportResponse, status_code=status.HTTP_201_CREATED)
async def import_nvr(
    body: NVRImportRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.nvr"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    service: Annotated[NVRDiscoveryService, Depends(get_discovery_service)],
) -> Any:
    """Import an NVR and selected camera channels into the database."""
    if not current_user.organization_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User must belong to an organization to import NVRs",
        )
    # Verify site belongs to user's organization
    from app.models.core import Site

    site = await session.get(Site, body.site_id)
    if not site or site.organization_id != current_user.organization_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Site does not belong to your organization",
        )
    # a site-limited user may only import NVRs into granted sites
    # (no-op for org_admin / grant-less users). Mirrors create_nvr — the org-FK
    # check above does NOT cover a site-scoped caller writing into a sibling site
    # of their own org.
    assert_can_access_site(current_user, body.site_id, detail="Site not found")
    await _refuse_blocked_names({"host": body.host})
    from app.adapters.exceptions import (
        AdapterAuthenticationError,
        AdapterConnectionError,
    )

    # The NVR is a tenant-owned resource, so it MUST carry a concrete owning
    # org — the user's own org (already verified non-None above, and the site
    # was just checked to belong to it). org_scope_or_platform() is a READ
    # filter that returns None for an unscoped super_admin, which would
    # null-violate nvrs.organization_id on insert (the import was failing here).
    owner_org_id = current_user.organization_id

    async def may_sync(nvr: Any) -> None:
        """A recorder that is here already is synced instead: the same rights as there."""
        if not can_reach_site(current_user, nvr.site_id):
            # Not its name or cameras: they are of a site this user has no right to (E620).
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="This recorder is already added at another site.",
            )
        await _enforce_nvr_configure(session, current_user, nvr.id)

    try:
        result = await service.import_nvr(
            organization_id=owner_org_id,
            site_id=body.site_id,
            host=body.host,
            port=body.port,
            username=body.username,
            password=body.password,
            nvr_name=body.name,
            selected_channels=body.selected_channels,
            before_sync=may_sync,
        )
        # Audit log
        audit = AuditService(db=service.db)
        await audit.log(
            action=AuditAction.IMPORT,
            resource_type=ResourceType.NVR,
            resource_id=result.get("nvr_id"),
            resource_name=body.name or body.host,
            organization_id=owner_org_id,
            actor_id=current_user.id,
            extra_metadata={
                "host": body.host,
                "channels": len(body.selected_channels or []),
                **_taken_over(result),
            },
        )
        result["warnings"] = [
            f'The recorder "{name}" is already here at this address, on port {port or 80}, with '
            "the same MAC address. If both are one recorder on a new port, delete one of them."
            if can_reach_site(current_user, nvr_site)
            # Not its name: it is of a site this user has no right to (E620).
            else "A recorder at another site has the same address and MAC address, on another port."
            for name, port, nvr_site in result.get("same_device", ())
        ]
        return result
    except CameraHostRefused as exc:
        raise _host_refused(exc) from None
    except AdapterAuthenticationError as exc:
        # Wrong NVR username/password — actionable, distinct from a conflict.
        logger.warning("NVR import auth failed for %s: %s", body.host, exc)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Authentication failed — check the NVR username and password.",
        )
    except AdapterConnectionError as exc:
        # Can't reach the device (wrong host/port, or not routable from the
        # FreeSDN server — firewall / VLAN / different subnet). This was
        # previously mislabeled as "may already be registered".
        logger.warning("NVR import unreachable %s:%s: %s", body.host, body.port, exc)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=(
                f"Cannot reach the NVR at {body.host}:{body.port}. Verify the IP/port and that "
                "the NVR is reachable from the FreeSDN server (a Dockerized server may not route "
                "to a device on your LAN/VLAN)."
            ),
        )
    except CameraError as exc:
        # CameraError covers a genuine conflict, validation, AND the
        # "Cannot connect to device" fallback from _connect_autodetect — so
        # surface the real message instead of always blaming a duplicate.
        logger.warning("NVR import failed for %s: %s", body.host, exc)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=reply_text(f"NVR import failed: {exception_text(exc)}"),
        )


@nvr_router.post(
    "/import-camera",
    response_model=StandaloneCameraImportResponse,
    status_code=status.HTTP_201_CREATED,
)
async def import_standalone_camera(
    body: StandaloneCameraImportRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.nvr"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    service: Annotated[NVRDiscoveryService, Depends(get_discovery_service)],
) -> Any:
    """Import a standalone IP camera (not an NVR) directly into the database."""
    if not current_user.organization_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User must belong to an organization to import cameras",
        )
    # Verify site belongs to user's organization
    from app.models.core import Site

    site = await session.get(Site, body.site_id)
    if not site or site.organization_id != current_user.organization_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Site does not belong to your organization",
        )
    # a site-limited user may only import cameras into granted sites
    # (no-op for org_admin / grant-less users). Mirrors create_camera — the org-FK
    # check above does NOT cover a site-scoped caller writing into a sibling site
    # of their own org.
    assert_can_access_site(current_user, body.site_id, detail="Site not found")
    await _refuse_blocked_names({"host": body.host})
    try:
        result = await service.import_standalone_camera(
            organization_id=_owning_org(current_user),
            site_id=body.site_id,
            host=body.host,
            port=body.port,
            username=body.username,
            password=body.password,
            camera_name=body.name,
        )
        audit = AuditService(db=service.db)
        await audit.log(
            action=AuditAction.IMPORT,
            resource_type=ResourceType.CAMERA,
            resource_id=result.get("camera_id"),
            resource_name=body.name or body.host,
            organization_id=_record_org(current_user),
            actor_id=current_user.id,
            extra_metadata={"host": body.host, "type": "standalone"},
        )
        return result
    except CameraHostRefused as exc:
        raise _host_refused(exc) from None
    except CameraError as exc:
        # A camera that did not answer was said to be registered already (E1773).
        logger.warning("Standalone camera import failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT
            if isinstance(exc, CameraAlreadyImported)
            else status.HTTP_400_BAD_REQUEST,
            detail=reply_text(f"Camera import failed: {exception_text(exc)}"),
        ) from exc


def _taken_over(result: dict[str, Any]) -> dict[str, int]:
    """For the audit entry of a sync: the grants and groups its new cameras took over from
    the ones deleted on their channels (E594)."""
    return {
        name: result[name] for name in ("grants_taken_over", "groups_taken_over") if name in result
    }


@nvr_router.post("/{nvr_id}/sync", response_model=NVRSyncResponse)
async def sync_nvr(
    nvr_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.nvr"))],
    service: Annotated[NVRDiscoveryService, Depends(get_discovery_service)],
    nvr_service: Annotated[NVRService, Depends(get_nvr_service)],
) -> Any:
    """Re-scan an NVR and sync its channels with the database."""
    try:
        # Verify NVR belongs to user's org before syncing.
        # also assert site-grant for site-limited callers.
        _nvr_sync = await nvr_service.get_nvr(
            nvr_id, organization_id=org_scope_or_platform(current_user)
        )
        assert_can_access_site(current_user, _nvr_sync.site_id, detail="NVR not found")
        # It writes the cameras' names, addresses and status.
        await _enforce_nvr_configure(service.db, current_user, nvr_id)
        result = await service.sync_nvr(
            nvr_id=nvr_id, organization_id=org_scope_or_platform(current_user)
        )
        # Audit log
        audit = AuditService(db=service.db)
        await audit.log(
            action=AuditAction.SYNC,
            resource_type=ResourceType.NVR,
            resource_id=nvr_id,
            organization_id=_record_org(current_user),
            actor_id=current_user.id,
            extra_metadata=_taken_over(result),
        )
        return result
    except NVRNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="NVR not found",
        )
    except CameraError as exc:
        logger.error("NVR discovery failed: %s", exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="NVR discovery operation failed",
        )


@nvr_router.get("/{nvr_id}/storage", response_model=NVRStorageSummary)
async def get_nvr_storage(
    nvr_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.nvr"))],
    service: Annotated[NVRDiscoveryService, Depends(get_discovery_service)],
    nvr_service: Annotated[NVRService, Depends(get_nvr_service)],
) -> Any:
    """Get real-time storage info from an NVR."""
    try:
        nvr = await nvr_service.get_nvr(nvr_id, organization_id=org_scope_or_platform(current_user))
    except NVRNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="NVR not found",
        )
    # enforce site-grant for site-limited callers.
    assert_can_access_site(current_user, nvr.site_id, detail="NVR not found")

    if not nvr.username or not nvr.password_encrypted:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="NVR has no stored credentials",
        )

    await take_device_turn(nvr_slot_key(nvr))
    adapter = service._create_adapter(
        host=await _pinned_camera_address(nvr.ip_address),
        port=nvr.port or 80,
        username=nvr.username,
        password=decrypt_credential(nvr.password_encrypted),
        # Forward the NVR's saved vendor so _create_adapter selects the
        # Hikvision ISAPI adapter instead of defaulting to ONVIF (which
        # fails on every Hikvision-specific call → 502/500). This was the
        # root cause of storage/system-info/network/recording-status/
        # holidays/reboot/playback all returning 502 on Hikvision NVRs.
        vendor=recorder_adapter_vendor(nvr),
    )
    try:
        await adapter.connect()
        storage = await adapter.get_storage_info()
        if getattr(storage, "error_code", None) == "NOT_SUPPORTED" or (
            isinstance(storage, dict) and storage.get("unsupported")
        ):
            # ONVIF has no storage read, and a Hikvision device says when it has none
            # (E1089): not a recorder that failed.
            raise HTTPException(
                status_code=501, detail="This recorder does not offer storage information"
            )
        if not isinstance(storage, dict) or "error" in storage:
            # Passed on, it read as an NVR with no disks and 0 GB (E170).
            raise CameraError("the NVR's storage could not be read")
        # storage HDD info may include vendor-specific
        # serial / firmware fields — pass through redact_secrets which
        # is a no-op for non-sensitive keys.
        from app.core.redaction import redact_secrets

        return redact_secrets(storage)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Failed to retrieve storage info from NVR",
        )
    finally:
        await _close_quietly(adapter)


# =============================================================================
# Deep NVR System Endpoints
# =============================================================================


@nvr_router.get("/{nvr_id}/system-info", response_model=NVRSystemInfoResponse)
async def get_nvr_system_info(
    nvr_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.nvr"))],
    service: Annotated[NVRDiscoveryService, Depends(get_discovery_service)],
    nvr_service: Annotated[NVRService, Depends(get_nvr_service)],
) -> Any:
    """
    Get comprehensive NVR system information — device details, CPU/memory,
    time/NTP, network interfaces, storage, and recording tracks in one call.
    """
    try:
        nvr = await nvr_service.get_nvr(nvr_id, organization_id=org_scope_or_platform(current_user))
    except NVRNotFoundError:
        raise HTTPException(status_code=404, detail="NVR not found")
    # enforce site-grant for site-limited callers.
    assert_can_access_site(current_user, nvr.site_id, detail="NVR not found")

    if not nvr.username or not nvr.password_encrypted:
        raise HTTPException(status_code=400, detail="NVR has no stored credentials")

    await take_device_turn(nvr_slot_key(nvr))
    adapter = service._create_adapter(
        host=await _pinned_camera_address(nvr.ip_address),
        port=nvr.port or 80,
        username=nvr.username,
        password=decrypt_credential(nvr.password_encrypted),
        # Forward the NVR's saved vendor so _create_adapter selects the
        # Hikvision ISAPI adapter instead of defaulting to ONVIF (which
        # fails on every Hikvision-specific call → 502/500). This was the
        # root cause of storage/system-info/network/recording-status/
        # holidays/reboot/playback all returning 502 on Hikvision NVRs.
        vendor=recorder_adapter_vendor(nvr),
    )
    try:
        await adapter.connect()
        info = await adapter.get_full_system_info()
        # mask any sensitive field the NVR surfaced
        # (community strings, tokens, etc.) before the response leaves
        # the process.
        from app.core.redaction import redact_secrets

        return {"data": redact_secrets(info)}
    except Exception as exc:
        logger.warning("system-info failed for NVR %s: %s", nvr_id, exc)
        raise HTTPException(status_code=502, detail="Failed to query NVR system info")
    finally:
        await _close_quietly(adapter)


@nvr_router.get("/{nvr_id}/network", response_model=NVRNetworkResponse)
async def get_nvr_network(
    nvr_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.nvr"))],
    service: Annotated[NVRDiscoveryService, Depends(get_discovery_service)],
    nvr_service: Annotated[NVRService, Depends(get_nvr_service)],
) -> Any:
    """Get NVR network interface configuration."""
    try:
        nvr = await nvr_service.get_nvr(nvr_id, organization_id=org_scope_or_platform(current_user))
    except NVRNotFoundError:
        raise HTTPException(status_code=404, detail="NVR not found")
    # enforce site-grant for site-limited callers.
    assert_can_access_site(current_user, nvr.site_id, detail="NVR not found")

    if not nvr.username or not nvr.password_encrypted:
        raise HTTPException(status_code=400, detail="NVR has no stored credentials")

    await take_device_turn(nvr_slot_key(nvr))
    adapter = service._create_adapter(
        host=await _pinned_camera_address(nvr.ip_address),
        port=nvr.port or 80,
        username=nvr.username,
        password=decrypt_credential(nvr.password_encrypted),
        # Forward the NVR's saved vendor so _create_adapter selects the
        # Hikvision ISAPI adapter instead of defaulting to ONVIF (which
        # fails on every Hikvision-specific call → 502/500). This was the
        # root cause of storage/system-info/network/recording-status/
        # holidays/reboot/playback all returning 502 on Hikvision NVRs.
        vendor=recorder_adapter_vendor(nvr),
    )
    try:
        await adapter.connect()
        interfaces = await adapter.get_network_interfaces()
        time_info = await adapter.get_time_info()
        # redact NTP/SNMP secret fields if present.
        from app.core.redaction import redact_secrets

        return {
            "data": redact_secrets(
                {
                    "interfaces": interfaces,
                    "time": time_info,
                }
            )
        }
    except Exception:
        raise HTTPException(status_code=502, detail="Failed to query NVR network info")
    finally:
        await _close_quietly(adapter)


@nvr_router.get("/{nvr_id}/recording-status", response_model=NVRRecStatusResponse)
async def get_nvr_recording_status(
    nvr_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.nvr"))],
    service: Annotated[NVRDiscoveryService, Depends(get_discovery_service)],
    nvr_service: Annotated[NVRService, Depends(get_nvr_service)],
) -> Any:
    """Get per-channel recording track status from the NVR."""
    try:
        nvr = await nvr_service.get_nvr(nvr_id, organization_id=org_scope_or_platform(current_user))
    except NVRNotFoundError:
        raise HTTPException(status_code=404, detail="NVR not found")
    # enforce site-grant for site-limited callers.
    assert_can_access_site(current_user, nvr.site_id, detail="NVR not found")

    if not nvr.username or not nvr.password_encrypted:
        raise HTTPException(status_code=400, detail="NVR has no stored credentials")

    await take_device_turn(nvr_slot_key(nvr))
    adapter = service._create_adapter(
        host=await _pinned_camera_address(nvr.ip_address),
        port=nvr.port or 80,
        username=nvr.username,
        password=decrypt_credential(nvr.password_encrypted),
        # Forward the NVR's saved vendor so _create_adapter selects the
        # Hikvision ISAPI adapter instead of defaulting to ONVIF (which
        # fails on every Hikvision-specific call → 502/500). This was the
        # root cause of storage/system-info/network/recording-status/
        # holidays/reboot/playback all returning 502 on Hikvision NVRs.
        vendor=recorder_adapter_vendor(nvr),
    )
    try:
        await adapter.connect()
        tracks = await adapter.get_recording_tracks()
        # track XML may surface upstream credentials
        # in ``src_url`` — mask before returning.
        from app.core.redaction import redact_secrets

        return {"data": redact_secrets(tracks)}
    except Exception:
        raise HTTPException(status_code=502, detail="Failed to query recording status")
    finally:
        await _close_quietly(adapter)


@nvr_router.post(
    "/{nvr_id}/recordings/search",
    response_model=NVRRecordingSearchResponse,
    dependencies=[Depends(changes_nothing)],
)
async def search_nvr_recordings(
    nvr_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.nvr"))],
    service: Annotated[NVRDiscoveryService, Depends(get_discovery_service)],
    nvr_service: Annotated[NVRService, Depends(get_nvr_service)],
    channel: int = Query(1, ge=1, le=256),
    start_time: str = Query(..., description="ISO 8601 start time"),
    end_time: str = Query(..., description="ISO 8601 end time"),
    max_results: int = Query(100, ge=1, le=500),
) -> Any:
    """
    Search NVR recordings for a specific channel and time range.
    Returns recording segments with playback URIs.
    """
    try:
        nvr = await nvr_service.get_nvr(nvr_id, organization_id=org_scope_or_platform(current_user))
    except NVRNotFoundError:
        raise HTTPException(status_code=404, detail="NVR not found")
    # enforce site-grant for site-limited callers.
    assert_can_access_site(current_user, nvr.site_id, detail="NVR not found")
    # The camera on that channel, if there is or was one (E593).
    on_channel = (await recorder_cameras(nvr_service.db, nvr_id)).get(channel, set())
    if on_channel and on_channel & await _cameras_without(nvr_service.db, current_user, "playback"):
        raise HTTPException(
            status_code=403, detail="You do not have 'playback' access to this camera"
        )

    if not nvr.username or not nvr.password_encrypted:
        raise HTTPException(status_code=400, detail="NVR has no stored credentials")

    adapter = service._create_adapter(
        host=await _pinned_camera_address(nvr.ip_address),
        port=nvr.port or 80,
        username=nvr.username,
        password=decrypt_credential(nvr.password_encrypted),
        # Forward the NVR's saved vendor so _create_adapter selects the
        # Hikvision ISAPI adapter instead of defaulting to ONVIF (which
        # fails on every Hikvision-specific call → 502/500). This was the
        # root cause of storage/system-info/network/recording-status/
        # holidays/reboot/playback all returning 502 on Hikvision NVRs.
        vendor=recorder_adapter_vendor(nvr),
    )
    if not getattr(adapter, "searches_recordings_by_time", True):
        # An ONVIF search knows neither the channel nor the window (E455, E533).
        raise HTTPException(
            status_code=501,
            detail="This recorder does not offer a recording search by channel and time",
        )
    try:
        await adapter.connect()
        recordings = await adapter.search_recordings(
            channel=channel,
            start_time=start_time,
            end_time=end_time,
            max_results=max_results,
        )
        clock = await read_recorder_clock(adapter)
        # Also build playback URL for convenience
        playback_url = await adapter.get_recorded_address(channel, start_time, end_time)
        # recordings list may include vendor metadata
        # — mask sensitive fields before returning.
        from app.core.redaction import redact_secrets

        return {
            "data": redact_secrets(
                {
                    "recordings": recordings,
                    "total": len(recordings),
                    "playback_url": playback_url,
                    "channel": channel,
                    "start_time": start_time,
                    "end_time": end_time,
                    # the recordings' times allow for the recorder's clock
                    "recorder_clock": clock.info() if clock is not None else None,
                }
            )
        }
    except Exception as exc:
        logger.warning("Recording search failed for NVR %s: %s", nvr_id, exc)
        raise HTTPException(status_code=502, detail="Failed to search NVR recordings")
    finally:
        await _close_quietly(adapter)


@nvr_router.post("/{nvr_id}/reboot", response_model=NVRRebootResponse)
async def reboot_nvr(
    nvr_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[NVRDiscoveryService, Depends(get_discovery_service)],
    nvr_service: Annotated[NVRService, Depends(get_nvr_service)],
    confirmed: bool = Query(
        False,
        description="Must be true to reboot the NVR (catastrophic — drops every "
        "stream + recording session for ~1-2 min). The UI's type-to-confirm dialog "
        "sets this; without it the API returns 409.",
    ),
) -> Any:
    """Reboot the NVR device.

    rebooting an
    NVR drops every active stream + recording session for ~2 minutes.
    Aligning with the hypervisor pattern, require ``site_admin``
    minimum role in addition to the ``cameras.manage`` permission.
    """
    if not current_user.has_min_role("site_admin"):
        raise HTTPException(
            status_code=403,
            detail="Rebooting an NVR requires the site_admin role",
        )
    # Second factor: a catastrophic op (drops all streams/recordings) must not be
    # a single un-confirmed POST. The UI's type-to-confirm dialog supplies it.
    if not confirmed:
        raise confirmation_required(
            "Rebooting an NVR is catastrophic (drops all streams + recordings "
            "for ~1-2 min): resubmit with confirmed=true to proceed.",
            confirm_with="confirmed",
        )
    try:
        nvr = await nvr_service.get_nvr(nvr_id, organization_id=org_scope_or_platform(current_user))
    except NVRNotFoundError:
        raise HTTPException(status_code=404, detail="NVR not found")
    # enforce site-grant for site-limited callers.
    assert_can_access_site(current_user, nvr.site_id, detail="NVR not found")
    await _enforce_nvr_configure(nvr_service.db, current_user, nvr_id)

    if not nvr.username or not nvr.password_encrypted:
        raise HTTPException(status_code=400, detail="NVR has no stored credentials")

    adapter = service._create_adapter(
        host=await _pinned_camera_address(nvr.ip_address),
        port=nvr.port or 80,
        username=nvr.username,
        password=decrypt_credential(nvr.password_encrypted),
        # Forward the NVR's saved vendor so _create_adapter selects the
        # Hikvision ISAPI adapter instead of defaulting to ONVIF (which
        # fails on every Hikvision-specific call → 502/500). This was the
        # root cause of storage/system-info/network/recording-status/
        # holidays/reboot/playback all returning 502 on Hikvision NVRs.
        vendor=recorder_adapter_vendor(nvr),
    )
    outcome = "failed"
    try:
        await adapter.connect()
        # Reboot is a critical operation: audited once the NVR accepts it.
        result = await audited_device_action(
            nvr_service.db,
            action="reboot_device",
            slot_key=nvr_slot_key(nvr),
            target_type=ResourceType.NVR,
            target_id=nvr_id,
            target_name=getattr(nvr, "name", None),
            organization_id=getattr(nvr, "organization_id", None)
            or org_scope_or_platform(current_user),
            site_id=getattr(nvr, "site_id", None),
            actor_id=current_user.id,
            parameters={},
            perform=lambda: adapter.reboot_device(device_id="", force=_API_WRITE_FORCE),
        )
        if result.success:
            # No state is stored: the table knows none for it, and that refusal answered
            # "failed" for a reboot the recorder had accepted (E1448). The polls say when
            # it is back.
            outcome = "ok"
            return {
                "status": "ok",
                "message": "NVR is rebooting — it may take 1-2 minutes to come back online.",
            }
        raise HTTPException(status_code=502, detail="Reboot command failed")
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=502, detail="Failed to reboot NVR")
    finally:
        await _close_quietly(adapter)
        # Platform-citizen CRITICAL event — NVR reboot drops every
        # camera stream + active recording for 1-2 min. Automation
        # rules typically want to page oncall on this; the event
        # priority is CRITICAL so noisy rules can filter on it.
        from app.core.events import EventPriority
        from app.modules.cameras.events import record_nvr_action

        await record_nvr_action(
            "reboot",
            nvr_id=nvr_id,
            adapter_id=(getattr(nvr, "vendor", None) or "hikvision").lower(),
            organization_id=_record_org(current_user, nvr),
            outcome=outcome,
            priority=EventPriority.CRITICAL,
        )


@nvr_router.get("/{nvr_id}/playback/{camera_id}", response_model=NVRPlaybackResponse)
async def get_playback_stream(
    nvr_id: UUID,
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.nvr"))],
    service: Annotated[NVRDiscoveryService, Depends(get_discovery_service)],
    nvr_service: Annotated[NVRService, Depends(get_nvr_service)],
    start_time: str = Query(..., description="ISO 8601 start time"),
    end_time: str = Query(..., description="ISO 8601 end time"),
) -> Any:
    """
    Proxy a playback MJPEG stream from the NVR for a specific recording segment.
    Uses snapshot-based reconstruction from the NVR's playback API.
    Returns the RTSP playback URL and stream metadata.
    """
    from app.modules.cameras.models import Camera

    try:
        nvr = await nvr_service.get_nvr(nvr_id, organization_id=org_scope_or_platform(current_user))
    except NVRNotFoundError:
        raise HTTPException(status_code=404, detail="NVR not found")
    # enforce site-grant for site-limited callers.
    assert_can_access_site(current_user, nvr.site_id, detail="NVR not found")
    await _enforce_camera_access(
        nvr_service.db, current_user, camera_id, "playback", only_a_grant=True
    )

    if not nvr.username or not nvr.password_encrypted:
        raise HTTPException(status_code=400, detail="NVR has no stored credentials")

    # Find the camera to get its channel_id (org-scoped to prevent IDOR)
    db = nvr_service.db
    result = await db.execute(
        select(Camera).where(
            Camera.id == camera_id,
            Camera.nvr_id == nvr_id,
            Camera.organization_id == current_user.organization_id,
            Camera.deleted_at.is_(None),
        )
    )
    camera = result.scalar_one_or_none()
    if not camera:
        raise HTTPException(status_code=404, detail="Camera not found on this NVR")

    channel = camera.channel_id or 1

    adapter = service._create_adapter(
        host=await _pinned_camera_address(nvr.ip_address),
        port=nvr.port or 80,
        username=nvr.username,
        password=decrypt_credential(nvr.password_encrypted),
        # Forward the NVR's saved vendor so _create_adapter selects the
        # Hikvision ISAPI adapter instead of defaulting to ONVIF (which
        # fails on every Hikvision-specific call → 502/500). This was the
        # root cause of storage/system-info/network/recording-status/
        # holidays/reboot/playback all returning 502 on Hikvision NVRs.
        vendor=recorder_adapter_vendor(nvr),
    )

    # Build the playback URL — the frontend can use this with an RTSP player
    # or we can proxy frames (for now return the URL + metadata)
    if adapter_has(adapter, "get_recorded_address"):
        # Its times are the recorder's own, so its clock is read for it (E1740).
        try:
            await adapter.connect()
            playback_url = await adapter.get_recorded_address(channel, start_time, end_time)
        except Exception as exc:
            logger.warning("Playback address on NVR %s failed: %s", nvr_id, exc)
            raise HTTPException(status_code=502, detail="The recorder did not answer") from None
        finally:
            await _close_quietly(adapter)
    else:
        playback_url = adapter.get_playback_url(
            channel=channel,
            start_time=start_time.replace("-", "").replace(":", "").replace("Z", ""),
            end_time=end_time.replace("-", "").replace(":", "").replace("Z", ""),
        )

    return {
        "data": {
            "playback_url": playback_url,
            "channel": channel,
            "camera_id": str(camera_id),
            "camera_name": camera.name,
            "start_time": start_time,
            "end_time": end_time,
        }
    }


# ── NVR Channel Status ──────────────────────────────────────────────────────


@nvr_router.get("/{nvr_id}/channel-status", response_model=NVRChannelStatusResponse)
async def get_nvr_channel_status(
    nvr_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.nvr"))],
    service: Annotated[NVRDiscoveryService, Depends(get_discovery_service)],
    nvr_service: Annotated[NVRService, Depends(get_nvr_service)],
) -> Any:
    """Get online/offline status of all channels on an NVR."""
    try:
        nvr = await nvr_service.get_nvr(nvr_id, organization_id=org_scope_or_platform(current_user))
    except NVRNotFoundError:
        raise HTTPException(status_code=404, detail="NVR not found")
    # enforce site-grant for site-limited callers.
    assert_can_access_site(current_user, nvr.site_id, detail="NVR not found")

    if not nvr.username or not nvr.password_encrypted:
        raise HTTPException(status_code=400, detail="NVR has no stored credentials")

    address = await _pinned_camera_address(nvr.ip_address)
    await take_device_turn(nvr_slot_key(nvr))
    # The recorder's own kind: an ONVIF one was sent Hikvision requests and answered 502
    # every time the page asked (E1099). One the polls read over Hikvision's API is asked
    # that way here too, also under another name (E1198).
    isapi = getattr(nvr, "device_type", None) and polled_over_isapi(nvr)
    adapter = service._create_adapter(
        host=address,
        port=nvr.port or 80,
        username=nvr.username,
        password=decrypt_credential(nvr.password_encrypted),
        vendor="hikvision" if isapi else recorder_adapter_vendor(nvr),
    )
    try:
        await adapter.connect()
        channels = await adapter.get_channel_status_list()
        if getattr(channels, "error_code", None) == "NOT_SUPPORTED":
            raise HTTPException(
                status_code=501, detail="This recorder does not offer channel status"
            )
        return NVRChannelStatusResponse(nvr_id=nvr_id, channels=channels)
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to get channel status for NVR %s", nvr_id)
        raise HTTPException(status_code=502, detail="Failed to get channel status")
    finally:
        await _close_quietly(adapter)


# ── NVR Holidays (NVR-level, not per-camera) ─────────────────────────────────


@nvr_router.get("/{nvr_id}/holidays", response_model=HolidayListResponse)
async def get_nvr_holidays(
    nvr_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[NVRDiscoveryService, Depends(get_discovery_service)],
    nvr_service: Annotated[NVRService, Depends(get_nvr_service)],
) -> Any:
    """Get NVR-level holiday definitions."""
    try:
        nvr = await nvr_service.get_nvr(nvr_id, organization_id=org_scope_or_platform(current_user))
    except NVRNotFoundError:
        raise HTTPException(status_code=404, detail="NVR not found")
    # enforce site-grant for site-limited callers.
    assert_can_access_site(current_user, nvr.site_id, detail="NVR not found")

    if not nvr.username or not nvr.password_encrypted:
        raise HTTPException(status_code=400, detail="NVR has no stored credentials")

    await take_device_turn(nvr_slot_key(nvr))
    adapter = service._create_adapter(
        host=await _pinned_camera_address(nvr.ip_address),
        port=nvr.port or 80,
        username=nvr.username,
        password=decrypt_credential(nvr.password_encrypted),
        # Forward the NVR's saved vendor so _create_adapter selects the
        # Hikvision ISAPI adapter instead of defaulting to ONVIF (which
        # fails on every Hikvision-specific call → 502/500). This was the
        # root cause of storage/system-info/network/recording-status/
        # holidays/reboot/playback all returning 502 on Hikvision NVRs.
        vendor=recorder_adapter_vendor(nvr),
    )
    try:
        await adapter.connect()
        data = await adapter.get_holidays()
        if getattr(data, "error_code", None) == "NOT_SUPPORTED":
            # ONVIF has no holidays (E1100): not a recorder that failed.
            raise HTTPException(status_code=501, detail="This recorder does not offer holidays")
        if "error" in data:
            # 501 when the camera says it does not offer it, 502 when it failed
            raise _camera_read_failed(data, "holidays")
        return HolidayListResponse(**data)
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to get holidays for NVR %s", nvr_id)
        raise HTTPException(status_code=502, detail="Failed to retrieve holidays")
    finally:
        await _close_quietly(adapter)


@nvr_router.put("/{nvr_id}/holidays", response_model=HolidayListResponse)
async def set_nvr_holidays(
    nvr_id: UUID,
    body: HolidayUpdateRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[NVRDiscoveryService, Depends(get_discovery_service)],
    nvr_service: Annotated[NVRService, Depends(get_nvr_service)],
) -> Any:
    """Update NVR-level holiday definitions."""
    try:
        nvr = await nvr_service.get_nvr(nvr_id, organization_id=org_scope_or_platform(current_user))
    except NVRNotFoundError:
        raise HTTPException(status_code=404, detail="NVR not found")
    # enforce site-grant for site-limited callers.
    assert_can_access_site(current_user, nvr.site_id, detail="NVR not found")
    await _enforce_nvr_configure(nvr_service.db, current_user, nvr_id)

    if not nvr.username or not nvr.password_encrypted:
        raise HTTPException(status_code=400, detail="NVR has no stored credentials")

    adapter = service._create_adapter(
        host=await _pinned_camera_address(nvr.ip_address),
        port=nvr.port or 80,
        username=nvr.username,
        password=decrypt_credential(nvr.password_encrypted),
        # Forward the NVR's saved vendor so _create_adapter selects the
        # Hikvision ISAPI adapter instead of defaulting to ONVIF (which
        # fails on every Hikvision-specific call → 502/500). This was the
        # root cause of storage/system-info/network/recording-status/
        # holidays/reboot/playback all returning 502 on Hikvision NVRs.
        vendor=recorder_adapter_vendor(nvr),
    )
    if not hasattr(adapter, "set_holidays"):
        # Before the change is staged: it was recorded as a failed write (E1100).
        raise HTTPException(status_code=501, detail="This recorder does not offer holidays")
    try:
        await adapter.connect()
        # Only what the request names: a default would be written as if it were asked.
        holidays = [h.model_dump(exclude_unset=True) for h in body.holidays]
        res = await write_through_staging(
            nvr_service.db,
            organization_id=nvr.organization_id,
            controller_id=None,
            site_id=getattr(nvr, "site_id", None),
            feature="nvr.holidays",
            slot_key=nvr_slot_key(nvr),
            operation="update",
            target_id=str(nvr_id),
            payload={"holidays": holidays},
            perform=lambda: adapter.set_holidays(holidays, force=_API_WRITE_FORCE),
            force=_API_WRITE_FORCE,
            actor_id=current_user.id,
            return_failed_result=True,
        )
        if res.get("refused"):
            # Refused before anything was sent, with the holiday's name (E454).
            raise HTTPException(status_code=400, detail=res["error"])
        if not res.get("success"):
            raise HTTPException(status_code=500, detail="Failed to update holidays")
        data = await adapter.get_holidays()

        audit = AuditService(db=nvr_service.db)
        await audit.log(
            action=AuditAction.UPDATE,
            resource_type=ResourceType.CAMERA,
            resource_id=nvr_id,
            organization_id=_record_org(current_user, nvr),
            site_id=getattr(nvr, "site_id", None),
            actor_id=current_user.id,
            extra_metadata={"config": "nvr_holidays"},
        )

        return HolidayListResponse(**data)
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to set holidays for NVR %s", nvr_id)
        raise HTTPException(status_code=502, detail="Failed to update holidays")
    finally:
        await _close_quietly(adapter)


# =============================================================================
# Camera Event Endpoints
# =============================================================================

event_router = APIRouter(prefix="/events", tags=["Camera Events"])


@event_router.get("/", response_model=CameraEventListResponse)
async def list_camera_events(
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraEventService, Depends(get_event_service)],
    camera_id: UUID | None = None,
    event_type: str | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    acknowledged: bool | None = None,
    # ``le`` matches CameraEventService._MAX_LIST_LIMIT (500): the service hard-
    # clamps the list to 500 rows, so advertising 1000 here let the "Load More"
    # UI keep growing ``limit`` past 500 and silently load nothing. Keep the
    # endpoint bound and the service clamp in lockstep.
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> Any:
    """List camera events."""
    # R5 site-grant: restrict a site-limited caller to events whose parent camera
    # lives in a granted site (also covers the explicit camera_id param). No-op
    # for super/org-admin.
    _sites = reachable_site_ids(current_user)
    unseen = await _cameras_without(service.db, current_user, "live")
    events = await service.list_events(
        camera_id=camera_id,
        event_type=event_type,
        start_time=start_time,
        end_time=end_time,
        acknowledged=acknowledged,
        limit=limit,
        offset=offset,
        organization_id=org_scope_or_platform(current_user),
        accessible_site_ids=_sites,
        without_camera_ids=unseen,
    )
    total = await service.count_events(
        camera_id=camera_id,
        event_type=event_type,
        start_time=start_time,
        end_time=end_time,
        acknowledged=acknowledged,
        organization_id=org_scope_or_platform(current_user),
        accessible_site_ids=_sites,
        without_camera_ids=unseen,
    )
    return {"items": events, "total": total, "limit": limit, "offset": offset}


@event_router.get("/unacknowledged/count", response_model=UnacknowledgedCountResponse)
async def unacknowledged_event_count(
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraEventService, Depends(get_event_service)],
) -> Any:
    """Get count of unacknowledged camera events."""
    # R5 site-grant: a site-limited caller's unack count must not span sibling
    # sites. No-op for super/org-admin.
    _sites = reachable_site_ids(current_user)
    count = await service.count_events(
        acknowledged=False,
        organization_id=org_scope_or_platform(current_user),
        accessible_site_ids=_sites,
        without_camera_ids=await _cameras_without(service.db, current_user, "live"),
    )
    return {"count": count}


@event_router.get("/{event_id}", response_model=CameraEventResponse)
async def get_camera_event(
    event_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraEventService, Depends(get_event_service)],
) -> Any:
    """Get a camera event by ID."""
    # R5 site-grant: a site-limited caller may only read an event whose parent
    # camera lives in a granted site (service fail-closes to not-found). No-op
    # for super/org-admin.
    _sites = reachable_site_ids(current_user)
    try:
        event = await service.get_event(
            event_id,
            organization_id=org_scope_or_platform(current_user),
            accessible_site_ids=_sites,
            without_camera_ids=await _cameras_without(service.db, current_user, "live"),
        )
        return event
    except CameraError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Event not found",
        )


@event_router.post("/{event_id}/acknowledge", response_model=CameraEventResponse)
async def acknowledge_event(
    event_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[CameraEventService, Depends(get_event_service)],
) -> Any:
    """Acknowledge a camera event."""
    # R5 site-grant: a site-limited caller may only acknowledge an event whose
    # parent camera lives in a granted site. No-op for super/org-admin.
    _sites = reachable_site_ids(current_user)
    try:
        event = await service.acknowledge_event(
            event_id,
            current_user.id,
            organization_id=org_scope_or_platform(current_user),
            accessible_site_ids=_sites,
            without_camera_ids=await _cameras_without(service.db, current_user, "live"),
        )
        # Audit log
        audit = AuditService(db=service.db)
        await audit.log(
            action=AuditAction.UPDATE,
            resource_type=ResourceType.CAMERA_EVENT,
            resource_id=event_id,
            organization_id=_record_org(current_user),
            actor_id=current_user.id,
            changes={"acknowledged": {"old": False, "new": True}},
        )
        return event
    except CameraError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Event not found",
        )


@event_router.post("/acknowledge/bulk", response_model=BulkAcknowledgeResponse)
async def bulk_acknowledge_events(
    body: BulkAcknowledgeRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[CameraEventService, Depends(get_event_service)],
) -> Any:
    """Bulk acknowledge camera events."""
    # R5 site-grant: a site-limited caller may only acknowledge events whose
    # parent camera lives in a granted site (the others are counted as left out).
    # No-op for super/org-admin.
    _sites = reachable_site_ids(current_user)
    count, left_out = await service.bulk_acknowledge(
        body.event_ids,
        current_user.id,
        organization_id=org_scope_or_platform(current_user),
        accessible_site_ids=_sites,
        without_camera_ids=await _cameras_without(service.db, current_user, "live"),
    )
    # Audit log
    audit = AuditService(db=service.db)
    await audit.log(
        action=AuditAction.UPDATE,
        resource_type=ResourceType.CAMERA_EVENT,
        organization_id=_record_org(current_user),
        actor_id=current_user.id,
        extra_metadata={"bulk_count": count, "event_ids": [str(e) for e in body.event_ids[:20]]},
        changes={"acknowledged": {"old": False, "new": True}},
    )
    return {"status": "ok", "acknowledged_count": count, "left_out": left_out}


# =============================================================================
# WebPush — browser push notifications for camera alerts
# =============================================================================

push_router = APIRouter(prefix="/push", tags=["Camera Push"])


class _PushKeys(BaseModel):
    p256dh: str
    auth: str


class PushSubscribeRequest(BaseModel):
    """The PushSubscription.toJSON() shape the browser produces."""

    endpoint: str = Field(..., max_length=2048)
    keys: _PushKeys

    @field_validator("endpoint")
    @classmethod
    def _public_https_endpoint(cls, value: str) -> str:
        from app.modules.cameras.push_service import valid_push_endpoint

        return valid_push_endpoint(value)


class PushUnsubscribeRequest(BaseModel):
    endpoint: str = Field(..., max_length=2048)


class VapidKeyResponse(BaseModel):
    enabled: bool
    public_key: str


class PushActionResponse(BaseModel):
    success: bool
    removed: int | None = None


@push_router.get("/vapid-key", response_model=VapidKeyResponse)
async def get_vapid_key(
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
) -> Any:
    """Public VAPID key the browser needs to subscribe, plus whether push is
    configured at all (so the UI can hide the toggle when it isn't)."""
    from app.modules.cameras.push_service import push_enabled, vapid_public_key

    return VapidKeyResponse(enabled=push_enabled(), public_key=vapid_public_key())


@push_router.post("/subscribe", response_model=PushActionResponse)
async def push_subscribe(
    payload: PushSubscribeRequest,
    request: Request,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Register this browser to receive camera-alert push notifications."""
    from app.modules.cameras.push_service import PushService, push_enabled

    if not push_enabled():
        raise HTTPException(status_code=503, detail="Push notifications are not configured")
    svc = PushService(session)
    await svc.subscribe(
        user_id=current_user.id,
        organization_id=_owning_org(current_user),
        endpoint=payload.endpoint,
        p256dh=payload.keys.p256dh,
        auth=payload.keys.auth,
        user_agent=request.headers.get("user-agent"),
    )
    return PushActionResponse(success=True)


@push_router.post("/unsubscribe", response_model=PushActionResponse)
async def push_unsubscribe(
    payload: PushUnsubscribeRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Stop sending push to this browser (org-scoped delete by endpoint)."""
    from app.modules.cameras.push_service import PushService

    svc = PushService(session)
    removed = await svc.unsubscribe(
        endpoint=payload.endpoint, organization_id=_owning_org(current_user)
    )
    return PushActionResponse(success=True, removed=removed)


# =============================================================================
# Network discovery (ONVIF WS-Discovery)
# =============================================================================

discovery_router = APIRouter(prefix="/discovery", tags=["Camera Discovery"])


class DiscoveredDevice(BaseModel):
    ip: str
    vendor: str | None = None
    model: str | None = None
    hardware: str | None = None
    xaddrs: list[str] = Field(default_factory=list)


class DiscoverScanResponse(BaseModel):
    devices: list[DiscoveredDevice]
    count: int


@discovery_router.post("/scan", response_model=DiscoverScanResponse)
async def scan_for_cameras(
    current_user: Annotated[CurrentUser, Depends(require_unsaved_probe("cameras.nvr"))],
    timeout: float = Query(4.0, ge=0.5, le=15.0, description="Seconds to listen for responses"),
) -> Any:
    """Probe the server's local network (ONVIF WS-Discovery multicast) and return
    the cameras/NVRs that answer — IP + best-effort vendor/model.

    Read-only: nothing is imported. The operator picks a result to pre-fill the
    Add-device form. Requires cameras.nvr (it scans the local network).
    """
    from app.adapters.onvif.discovery import discover_onvif_devices

    assert_can_probe_unsaved(current_user)
    try:
        found = await discover_onvif_devices(timeout=timeout, retries=2)
    except Exception as exc:
        logger.warning("ONVIF discovery scan failed: %s", exc)
        raise HTTPException(status_code=502, detail="Network discovery failed")

    devices = [
        DiscoveredDevice(
            ip=d.get("ip") or "",
            vendor=d.get("vendor"),
            model=d.get("model"),
            hardware=d.get("hardware"),
            xaddrs=d.get("xaddrs") or [],
        )
        for d in found
        if d.get("ip")
    ]
    return DiscoverScanResponse(devices=devices, count=len(devices))


# =============================================================================
# Evidence archive (legal hold)
# =============================================================================

evidence_router = APIRouter(prefix="/evidence", tags=["Camera Evidence"])


class EvidenceCreateRequest(BaseModel):
    camera_id: UUID
    start_time: datetime
    end_time: datetime
    watermark: bool = True
    note: str | None = Field(None, max_length=500)


class EvidenceArchiveItem(BaseModel):
    id: UUID
    camera_id: UUID
    camera_name: str | None
    start_time: datetime
    end_time: datetime
    watermarked: bool
    status: str
    file_size: int | None
    sha256: str | None
    note: str | None
    error: str | None
    created_at: datetime
    completed_at: datetime | None
    # how the held window allowed for the recorder's clock (set when it was archived)
    recorder_clock: RecorderClockDetails | None = None


class EvidenceListResponse(BaseModel):
    items: list[EvidenceArchiveItem]


def _evidence_item(a: Any) -> EvidenceArchiveItem:
    return EvidenceArchiveItem(
        id=a.id,
        camera_id=a.camera_id,
        camera_name=a.camera_name,
        start_time=a.start_time,
        end_time=a.end_time,
        watermarked=a.watermarked,
        status=a.status,
        file_size=a.file_size,
        sha256=a.sha256,
        note=a.note,
        error=reply_text(a.error),
        created_at=a.created_at,
        completed_at=a.completed_at,
        recorder_clock=getattr(a, "recorder_clock", None),
    )


@evidence_router.post("", response_model=EvidenceArchiveItem, status_code=status.HTTP_201_CREATED)
async def create_evidence_hold(
    body: EvidenceCreateRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Place a time window on LEGAL HOLD: copy it off the NVR to durable storage
    with a SHA-256 integrity hash. Runs async (export is ~real-time); poll the
    archive's status. Requires site_admin (it exfiltrates + retains footage)."""
    if not current_user.has_min_role("site_admin"):
        raise HTTPException(status_code=403, detail="Evidence hold requires the site_admin role")
    if body.end_time <= body.start_time:
        raise HTTPException(status_code=400, detail="end_time must be after start_time")
    if (body.end_time - body.start_time).total_seconds() > 4 * 3600:
        raise HTTPException(status_code=400, detail="Evidence hold range cannot exceed 4 hours")
    await _enforce_camera_access(session, current_user, body.camera_id, "export", site_write=True)
    try:
        camera = await service.get_camera(
            body.camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")

    from app.modules.cameras.models import EvidenceArchive

    arch = EvidenceArchive(
        organization_id=camera.organization_id,
        camera_id=body.camera_id,
        camera_name=getattr(camera, "name", None),
        start_time=body.start_time,
        end_time=body.end_time,
        watermarked=body.watermark,
        status="pending",
        note=body.note,
        created_by=current_user.id,
    )
    session.add(arch)
    await session.commit()
    await session.refresh(arch)

    await AuditService(db=session).log(
        action=AuditAction.CREATE,
        resource_type=ResourceType.CAMERA,
        resource_id=body.camera_id,
        organization_id=_record_org(current_user, arch),
        actor_id=current_user.id,
        extra_metadata={"action": "evidence_hold", "archive_id": str(arch.id)},
    )

    # Dispatch the export → durable file → hash task.
    try:
        from app.tasks.cameras import archive_evidence

        archive_evidence.delay(str(arch.id))
    except Exception as exc:  # pragma: no cover - dispatch failure shouldn't 500
        logger.warning("Failed to dispatch evidence archive %s: %s", arch.id, exc)

    return _evidence_item(arch)


class EvidenceBatchCreateRequest(BaseModel):
    camera_ids: list[UUID]
    start_time: datetime
    end_time: datetime
    watermark: bool = True
    note: str | None = None


@evidence_router.post(
    "/batch", response_model=EvidenceListResponse, status_code=status.HTTP_201_CREATED
)
async def create_evidence_batch(
    body: EvidenceBatchCreateRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.export"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Place the SAME recorded window on hold for many cameras at once — one sealed,
    hash-verified archive per camera. Bulk export is the data-exfiltration vector for
    cameras, so this requires site_admin (same gate as the single hold + the
    synchronous export endpoint)."""
    if not current_user.has_min_role("site_admin"):
        raise HTTPException(status_code=403, detail="Evidence hold requires the site_admin role")
    if not body.camera_ids:
        raise HTTPException(status_code=400, detail="No cameras selected")
    if len(body.camera_ids) > 32:
        raise HTTPException(status_code=400, detail="Cannot batch more than 32 cameras at once")
    if body.end_time <= body.start_time:
        raise HTTPException(status_code=400, detail="end_time must be after start_time")
    if (body.end_time - body.start_time).total_seconds() > 4 * 3600:
        raise HTTPException(status_code=400, detail="Evidence hold range cannot exceed 4 hours")

    from app.modules.cameras.models import Camera, EvidenceArchive

    # Dedupe while preserving the caller's order, then org-scope every camera.
    seen: set[UUID] = set()
    ids = [c for c in body.camera_ids if not (c in seen or seen.add(c))]
    cams = (
        (
            await session.execute(
                select(Camera).where(
                    Camera.id.in_(ids),
                    Camera.organization_id == current_user.organization_id,
                    Camera.deleted_at.is_(None),
                )
            )
        )
        .scalars()
        .all()
    )
    found = {c.id: c for c in cams}
    missing = [str(c) for c in ids if c not in found]
    if missing:
        raise HTTPException(status_code=404, detail=f"Cameras not found: {', '.join(missing)}")

    # Enforce the per-camera export grant on EVERY camera in the batch (an
    # org-admin bypasses; a restricted user can only batch cameras they may
    # export). Fail the whole batch on the first denial — partial exfiltration
    # of an un-granted camera would defeat the point.
    for cid in ids:
        await _enforce_camera_access(session, current_user, cid, "export", site_write=True)

    archives = []
    for cid in ids:
        cam = found[cid]
        arch = EvidenceArchive(
            organization_id=cam.organization_id,
            camera_id=cam.id,
            camera_name=cam.name,
            start_time=body.start_time,
            end_time=body.end_time,
            watermarked=body.watermark,
            status="pending",
            note=body.note,
            created_by=current_user.id,
        )
        session.add(arch)
        archives.append(arch)
    await session.commit()
    for arch in archives:
        await session.refresh(arch)

    # One record for each site, as a record names one (E1210).
    audit = AuditService(db=session)
    for site_id in dict.fromkeys(cam.site_id for cam in found.values()):
        at_site = [str(a.id) for a in archives if found[a.camera_id].site_id == site_id]
        await audit.log(
            action=AuditAction.CREATE,
            resource_type=ResourceType.CAMERA,
            organization_id=_record_org(current_user),
            site_id=site_id,
            actor_id=current_user.id,
            extra_metadata={
                "action": "evidence_batch",
                "count": len(at_site),
                "archive_ids": at_site,
            },
        )

    for arch in archives:
        try:
            from app.tasks.cameras import archive_evidence

            archive_evidence.delay(str(arch.id))
        except Exception as exc:
            logger.warning("Failed to dispatch evidence archive %s: %s", arch.id, exc)

    return EvidenceListResponse(items=[_evidence_item(a) for a in archives])


@evidence_router.get("/bundle")
async def download_evidence_bundle(
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.export"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    ids: str = Query(..., description="Comma-separated evidence archive IDs"),
) -> Any:
    """Stream a ZIP of several sealed clips + a SHA-256 MANIFEST for chain-of-custody
    of the whole set (site_admin). Only ``ready`` archives in the caller's org are
    included; the ZIP is assembled on disk (not buffered in RAM) and cleaned up after
    the response is sent."""
    if not current_user.has_min_role("site_admin"):
        raise HTTPException(
            status_code=403, detail="Downloading evidence requires the site_admin role"
        )
    try:
        id_list = [UUID(x.strip()) for x in ids.split(",") if x.strip()]
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid id list")
    if not id_list:
        raise HTTPException(status_code=400, detail="No ids provided")
    if len(id_list) > 64:
        raise HTTPException(status_code=400, detail="Too many ids (max 64)")

    from app.modules.cameras.models import EvidenceArchive

    rows = (
        (
            await session.execute(
                select(EvidenceArchive).where(
                    EvidenceArchive.id.in_(id_list),
                    EvidenceArchive.organization_id == current_user.organization_id,
                    EvidenceArchive.status == "ready",
                )
            )
        )
        .scalars()
        .all()
    )
    # Each file is its camera's footage: the caller's site grant and per-camera
    # export grant apply to every one, as for a single download (26.11.3).
    for r in rows:
        await _get_evidence_or_404(r.id, current_user, session)
        await _enforce_evidence_export(session, current_user, r.camera_id)
    import os

    ready = [r for r in rows if r.file_path and os.path.exists(r.file_path)]
    if not ready:
        raise HTTPException(status_code=409, detail="No ready evidence files to bundle")

    await record_before_handing_out(
        session,
        refusal="audit log unavailable; refusing evidence download",
        action=AuditAction.READ,
        resource_type=ResourceType.CAMERA,
        organization_id=_record_org(current_user),
        actor_id=current_user.id,
        extra_metadata={"action": "evidence_bundle", "archive_ids": [str(r.id) for r in ready]},
    )

    import re
    import tempfile
    import zipfile

    from app.core.config import settings

    clips: list[tuple[str, str]] = []
    manifest = ["FreeSDN evidence bundle", f"archives: {len(ready)}", ""]
    for r in ready:
        raw = (
            f"evidence_{str(r.id)[:8]}_{r.camera_name or r.camera_id}_{utc_stamp(r.start_time)}.mp4"
        )
        arcname = re.sub(r"[^A-Za-z0-9._-]", "_", raw)
        clips.append((str(r.file_path), arcname))
        manifest.append(
            f"{arcname}\n"
            f"  camera : {r.camera_name}\n"
            f"  window : {r.start_time.isoformat()} -> {r.end_time.isoformat()}\n"
            f"  clock  : {(r.recorder_clock or {}).get('recorder_clock_note') or 'not recorded'}\n"
            f"  sha256 : {r.sha256}\n"
            f"  bytes  : {r.file_size}\n"
            f"  sealed : {r.completed_at.isoformat() if r.completed_at else ''}\n"
        )

    def build() -> tuple[IO[bytes], int]:
        # On the disk of the clips, but without a name: a worker killed on the way left
        # the archive, often gigabytes, in their folder for good (E1204).
        bundle = tempfile.TemporaryFile(dir=settings.EVIDENCE_DIR)
        try:
            # ZIP_STORED: the MP4s are already compressed, so a plain copy (no CPU).
            with zipfile.ZipFile(bundle, "w", zipfile.ZIP_STORED) as zf:
                for path, name in clips:
                    zf.write(path, arcname=name)
                zf.writestr("MANIFEST.txt", "\n".join(manifest))
            size = bundle.tell()
            bundle.seek(0)
        except BaseException:
            bundle.close()
            raise
        return bundle, size

    # In a thread: this process answered nobody else while it copied the clips.
    bundle, size = await asyncio.to_thread(build)

    def chunks() -> Iterator[bytes]:
        with bundle:
            while chunk := bundle.read(1024 * 1024):
                yield chunk

    return StreamingResponse(
        chunks(),
        media_type="application/zip",
        headers={
            "Content-Disposition": 'attachment; filename="evidence_bundle.zip"',
            "Content-Length": str(size),
        },
    )


@evidence_router.get("", response_model=EvidenceListResponse)
async def list_evidence(
    # Not for whoever may only look at a camera live, as a guest: a hold names what was
    # recorded, when, and why it was kept.
    current_user: Annotated[
        CurrentUser, Depends(require_any_permission("cameras.playback", "cameras.export"))
    ],
    session: Annotated[AsyncSession, Depends(get_session)],
    camera_id: UUID | None = Query(None),
    limit: int = Query(100, ge=1, le=500),
) -> Any:
    from app.modules.cameras.models import Camera, EvidenceArchive

    q = select(EvidenceArchive).where(
        EvidenceArchive.organization_id == current_user.organization_id
    )
    # Site-grant: EvidenceArchive has no site_id of its own — it is scoped via its
    # parent camera. A site-limited caller may only list evidence whose camera is in
    # a granted site. No-op for super/org-admin (who also keep evidence whose camera
    # was since deleted; the subquery would otherwise hide those).
    if current_user.is_site_limited:
        # Evidence outlives its camera (freesdn:include-deleted).
        q = q.where(
            EvidenceArchive.camera_id.in_(
                select(Camera.id).where(site_scope_filter(current_user, Camera.site_id))
            )
        )
    if unseen := await _cameras_without_footage(session, current_user):
        q = q.where(EvidenceArchive.camera_id.notin_(unseen))
    if camera_id:
        q = q.where(EvidenceArchive.camera_id == camera_id)
    q = q.order_by(EvidenceArchive.created_at.desc()).limit(limit)
    rows = (await session.execute(q)).scalars().all()
    return EvidenceListResponse(items=[_evidence_item(a) for a in rows])


async def _cameras_without_footage(session: AsyncSession, current_user: CurrentUser) -> set[UUID]:
    """The cameras whose evidence is not shown: the caller's own grant allows neither their
    playback nor their export, which is what a hold is made and downloaded with."""
    without = await _cameras_without(session, current_user, "playback")
    return without and without & await _cameras_without(session, current_user, "export")


async def _enforce_evidence_export(
    session: AsyncSession, current_user: Any, camera_id: UUID
) -> None:
    """The per-camera export grant for held evidence.

    Evidence outlives its camera: once the camera is deleted, its archives
    stay downloadable by an organization administrator (who holds every grant)
    and by no one else.
    """
    from app.modules.cameras.models import Camera

    camera = await session.get(Camera, camera_id)
    if camera is None or camera.deleted_at is not None:
        if not current_user.has_min_role("org_admin"):
            raise HTTPException(status_code=404, detail="Evidence archive not found")
        return
    await _enforce_camera_access(session, current_user, camera_id, "export")


async def _get_evidence_or_404(
    archive_id: UUID, current_user: CurrentUser, session: AsyncSession
) -> Any:
    from app.modules.cameras.models import Camera, EvidenceArchive

    arch = await session.get(EvidenceArchive, archive_id)
    if arch is None or arch.organization_id != current_user.organization_id:
        raise HTTPException(status_code=404, detail="Evidence archive not found")
    # Site-grant: a site-limited caller may only reach evidence whose parent camera
    # lives in a granted site (no-op for super/org-admin).
    if current_user.is_site_limited:
        cam = await session.get(Camera, arch.camera_id)
        if cam is None or not current_user.can_access_site(cam.site_id):
            raise HTTPException(status_code=404, detail="Evidence archive not found")
    return arch


@evidence_router.get("/{archive_id}", response_model=EvidenceArchiveItem)
async def get_evidence(
    archive_id: UUID,
    current_user: Annotated[
        CurrentUser, Depends(require_any_permission("cameras.playback", "cameras.export"))
    ],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    arch = await _get_evidence_or_404(archive_id, current_user, session)
    if arch.camera_id in await _cameras_without_footage(session, current_user):
        raise HTTPException(status_code=404, detail="Evidence archive not found")
    return _evidence_item(arch)


@evidence_router.get("/{archive_id}/download")
async def download_evidence(
    archive_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    if not current_user.has_min_role("site_admin"):
        raise HTTPException(
            status_code=403, detail="Downloading evidence requires the site_admin role"
        )
    arch = await _get_evidence_or_404(archive_id, current_user, session)
    # The clip is the camera's footage: the same per-camera export grant as a
    # live export (found in review of 26.11.3).
    await _enforce_evidence_export(session, current_user, arch.camera_id)
    import os

    if arch.status != "ready" or not arch.file_path or not os.path.isfile(arch.file_path):
        raise HTTPException(status_code=409, detail="Evidence is not ready for download")
    await record_before_handing_out(
        session,
        refusal="audit log unavailable; refusing evidence download",
        action=AuditAction.READ,
        resource_type=ResourceType.CAMERA,
        resource_id=arch.camera_id,
        organization_id=_record_org(current_user, arch),
        actor_id=current_user.id,
        extra_metadata={"action": "evidence_download", "archive_id": str(arch.id)},
    )
    fname = f"evidence_{str(arch.id)[:8]}_{utc_stamp(arch.start_time)}.mp4"
    return FileResponse(
        arch.file_path,
        media_type="video/mp4",
        filename=fname,
        headers={"X-Evidence-Sha256": arch.sha256 or "", "X-Evidence-Id": str(arch.id)},
    )


@evidence_router.delete("/{archive_id}")
async def delete_evidence(
    archive_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    if not current_user.has_min_role("site_admin"):
        raise HTTPException(
            status_code=403, detail="Deleting evidence requires the site_admin role"
        )
    arch = await _get_evidence_or_404(archive_id, current_user, session)
    # Deleting held evidence needs the camera's export grant (an explicit
    # grant that denies export used to be ignored here) and delete-level
    # access to its site (found in review of 26.11.3).
    await _enforce_evidence_export(session, current_user, arch.camera_id)
    from app.modules.cameras.models import Camera as _Camera

    camera = await session.get(_Camera, arch.camera_id)
    if (
        camera is not None
        and camera.deleted_at is None
        and not current_user.site_level_allows("device:delete", camera.site_id)
    ):
        raise HTTPException(
            status_code=403, detail="Your access to this site does not include deleting."
        )
    import os

    # Don't delete a row the archive worker is actively writing — deleting it
    # mid-export orphans the partial file (file_path is still NULL) and makes the
    # worker's finally-commit raise StaleDataError (UPDATE matched 0 rows). The
    # caller can delete once it reaches ready/failed.
    if arch.status == "archiving":
        raise HTTPException(
            status_code=409,
            detail="Evidence is still archiving; cannot delete until it completes or fails",
        )

    # A removed file does not come back, so its record is saved first (E1202).
    entry: dict[str, Any] = {
        "action": AuditAction.DELETE,
        "resource_type": ResourceType.CAMERA,
        "resource_id": arch.camera_id,
        "organization_id": _record_org(current_user, arch),
        "actor_id": current_user.id,
        "extra_metadata": {"action": "evidence_delete", "archive_id": str(arch.id)},
    }
    await record_before_handing_out(
        session, refusal="audit log unavailable; refusing evidence delete", **entry
    )
    if arch.file_path:
        try:
            os.remove(arch.file_path)
        except FileNotFoundError:
            pass  # gone already
        except OSError as exc:
            # The hold stays: without it nothing says that the footage is still stored, and
            # nobody can delete it (E1216).
            logger.error("Evidence file of hold %s could not be removed: %s", arch.id, exc)
            reason = reply_text(exc.strerror)
            why = f"The evidence file could not be removed ({reason}); the hold was kept"
            await AuditService(session).log(**entry, status="failure", error_message=why)
            await session.commit()
            raise HTTPException(status_code=503, detail=why) from exc
    await session.delete(arch)
    await session.commit()
    return {"status": "ok", "deleted": str(archive_id)}


# =============================================================================
# Camera Groups
# =============================================================================

group_router = APIRouter(prefix="/groups", tags=["Camera Groups"])


@group_router.get("/", response_model=GroupListResponse)
async def list_groups(
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """List all camera groups with member counts."""
    from app.modules.cameras.models import Camera, CameraGroup, CameraGroupMember

    result = await session.execute(
        select(CameraGroup, func.count(Camera.id).label("camera_count"))
        .outerjoin(CameraGroupMember, CameraGroup.id == CameraGroupMember.group_id)
        # A deleted camera keeps its groups for the next one on its channel (E594).
        .outerjoin(
            Camera, and_(Camera.id == CameraGroupMember.camera_id, _cameras_shown(current_user))
        )
        .where(
            CameraGroup.deleted_at.is_(None),
            CameraGroup.organization_id == current_user.organization_id,
        )
        .group_by(CameraGroup.id)
        .order_by(CameraGroup.sort_order, CameraGroup.name)
    )
    rows = result.all()
    items = []
    for group, count in rows:
        items.append(
            {
                "id": str(group.id),
                "name": group.name,
                "description": group.description,
                "color": group.color,
                "icon": group.icon,
                "sort_order": group.sort_order,
                "is_default": group.is_default,
                "camera_count": count,
                "created_at": group.created_at.isoformat() if group.created_at else None,
            }
        )
    return {"items": items, "total": len(items)}


@group_router.post("/", status_code=201, response_model=GroupCreateResponse)
async def create_group(
    body: GroupCreateRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Create a camera group, optionally with initial member cameras."""
    from app.modules.cameras.models import Camera, CameraGroup, CameraGroupMember

    group = CameraGroup(
        name=body.name,
        description=body.description,
        color=body.color,
        icon=body.icon,
        organization_id=_owning_org(current_user),
        created_by=current_user.id,
    )
    session.add(group)
    await session.flush()

    # The same camera twice was an error of the database (E836).
    if camera_ids := list(dict.fromkeys(body.camera_ids or ())):
        # Validate all camera_ids belong to the user's organization AND a granted
        # site — a site-limited caller must not be able to seed a group with a
        # camera from a sibling site (site_scope_filter is a no-op for super/org).
        cam_result = await session.execute(
            select(Camera.id, Camera.site_id).where(
                Camera.id.in_(camera_ids),
                Camera.organization_id == current_user.organization_id,
                Camera.deleted_at.is_(None),
                site_scope_filter(current_user, Camera.site_id),
            )
        )
        sites = {row.id: row.site_id for row in cam_result.all()}
        invalid = [str(c) for c in camera_ids if c not in sites]
        if invalid:
            raise HTTPException(status_code=400, detail=f"Cameras not found: {', '.join(invalid)}")
        for site_id in set(sites.values()):
            assert_can_access_site(current_user, site_id)  # not with a read-only grant (E836)
        for i, cam_id in enumerate(camera_ids):
            session.add(
                CameraGroupMember(
                    group_id=group.id,
                    camera_id=cam_id,
                    sort_order=i,
                )
            )

    await session.commit()
    # Audit log
    audit = AuditService(db=session)
    await audit.log(
        action=AuditAction.CREATE,
        resource_type=ResourceType.CAMERA_GROUP,
        resource_id=group.id,
        resource_name=group.name,
        organization_id=_record_org(current_user, group),
        actor_id=current_user.id,
    )
    return {
        "id": str(group.id),
        "name": group.name,
        "color": group.color,
        "icon": group.icon,
    }


#: How many of its cameras a group's page shows.
_GROUP_CAMERAS_SHOWN = 500


def _cameras_shown(current_user: CurrentUser) -> Any:
    """The cameras a group shows to this caller. A site-limited one sees those of the
    granted sites alone, and the group may span others."""
    from app.modules.cameras.models import Camera

    return and_(
        Camera.organization_id == current_user.organization_id,
        Camera.deleted_at.is_(None),
        site_scope_filter(current_user, Camera.site_id),
    )


@group_router.get("/{group_id}", response_model=GroupDetailResponse)
async def get_group(
    group_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get a camera group with its member cameras."""
    from app.modules.cameras.models import Camera, CameraGroup, CameraGroupMember

    result = await session.execute(
        select(CameraGroup).where(
            CameraGroup.id == group_id,
            CameraGroup.deleted_at.is_(None),
            CameraGroup.organization_id == current_user.organization_id,
        )
    )
    group = result.scalar_one_or_none()
    if not group:
        raise HTTPException(status_code=404, detail="Group not found")

    members_result = await session.execute(
        select(CameraGroupMember.camera_id, Camera.name, Camera.status)
        .join(Camera, CameraGroupMember.camera_id == Camera.id)
        .where(CameraGroupMember.group_id == group_id, _cameras_shown(current_user))
        .order_by(CameraGroupMember.sort_order)
        .limit(_GROUP_CAMERAS_SHOWN)
    )
    members = [
        {
            "camera_id": str(r.camera_id),
            # Its place among those shown: a gap told of the others (E837).
            "sort_order": place,
            "name": r.name,
            "status": r.status,
        }
        for place, r in enumerate(members_result.all())
    ]

    return {
        "id": str(group.id),
        "name": group.name,
        "description": group.description,
        "color": group.color,
        "icon": group.icon,
        "sort_order": group.sort_order,
        "is_default": group.is_default,
        "camera_count": len(members),
        "cameras": members,
        "created_at": group.created_at.isoformat() if group.created_at else None,
    }


async def _refuse_group_beyond_own_sites(
    session: AsyncSession, current_user: CurrentUser, group_id: UUID, what: str
) -> None:
    """Refuse ``what`` ("delete it") to an account limited to sites while the group holds a
    camera that it cannot see, or that it only reads. An empty group is anybody's."""
    sites = set((await group_members(session, group_id)).values())
    granted = reachable_site_ids(current_user, need="read")
    if granted is not None and not sites <= granted:
        raise HTTPException(
            status_code=403,
            detail="This group also holds cameras that you have no access to, so you cannot "
            f"{what}. An organization administrator can.",
        )
    for site_id in sites:
        assert_can_access_site(current_user, site_id)


async def _refuse_own_group(
    session: AsyncSession,
    current_user: CurrentUser,
    group_id: UUID,
    cameras: set[UUID] | None = None,
) -> None:
    """Ask what a change of the group's grants asks: which cameras are in it decides what
    they cover. ``cameras`` are all that are in it afterwards, those the caller does not see
    too: they stay, so nothing is asked about them. None to delete the group."""
    from app.models.core import User
    from app.modules.cameras.models import Camera, CameraAccessGrant, CameraGroupMember

    rows = await session.execute(
        select(CameraAccessGrant, User.role)
        .join(User, User.id == CameraAccessGrant.user_id)
        .where(
            CameraAccessGrant.group_id == group_id,
            or_(
                CameraAccessGrant.expires_at.is_(None),
                CameraAccessGrant.expires_at > datetime.now(UTC),
            ),
        )
    )
    grants = rows.tuples().all()
    if not grants:
        return
    if cameras is None:
        members = set(await group_members(session, group_id))
    else:
        # A deleted camera is on no list the caller could send.
        live = await session.scalars(
            select(CameraGroupMember.camera_id)
            .join(Camera)
            .where(CameraGroupMember.group_id == group_id, Camera.deleted_at.is_(None))
        )
        members = set(live.all())
    new = cameras or set()
    if cameras is not None and members == new:
        return  # saved with the cameras it has: a new name or color
    if any(grant.user_id == current_user.id for grant, _role in grants):
        _refuse_own_grant(current_user, current_user.id)
    held = {right for grant, _role in grants for right in _rights_held(grant)}
    by_role = {right for _grant, role in grants for right in _rights_of_role(role)}
    await _refuse_rights_beyond_own(session, current_user, new - members, held)
    await _refuse_rights_beyond_own(session, current_user, members - new, held | by_role)


async def _change_group_cameras(
    session: AsyncSession, current_user: CurrentUser, group_id: UUID, body: GroupUpdateRequest
) -> None:
    """Replace the cameras of a group the caller sees, or add and remove some (E816).

    An account limited to one site sends back the list it was shown with one camera more,
    and every camera of the other sites left the group. Those stay now, in their order. The
    caller holds the group's row, so two changes at once do not lose one.
    """
    from sqlalchemy import delete as sa_delete

    from app.modules.cameras.models import Camera, CameraGroupMember

    shown = _cameras_shown(current_user)
    replace = body.camera_ids is not None
    sent = list(dict.fromkeys((body.camera_ids if replace else body.add_camera_ids) or ()))
    sites: dict[UUID, UUID] = {}
    if sent:
        found = await session.execute(
            select(Camera.id, Camera.site_id).where(Camera.id.in_(sent), shown)
        )
        sites = {row.id: row.site_id for row in found.all()}
        invalid = [str(c) for c in sent if c not in sites]
        if invalid:
            raise HTTPException(status_code=400, detail=f"Cameras not found: {', '.join(invalid)}")

    rows = await session.execute(
        select(CameraGroupMember, Camera.deleted_at, Camera.site_id, shown)
        .join(Camera)
        .where(CameraGroupMember.group_id == group_id)
        .order_by(CameraGroupMember.sort_order, CameraGroupMember.created_at)
    )
    members = rows.tuples().all()
    seen = [member.camera_id for member, *_, is_shown in members if is_shown]
    if replace and len(seen) > _GROUP_CAMERAS_SHOWN:
        raise HTTPException(
            status_code=409,
            detail=f"This group has more than {_GROUP_CAMERAS_SHOWN} cameras and shows the first "
            f"{_GROUP_CAMERAS_SHOWN}: a new list would drop the others. Nothing was changed. Use "
            "add_camera_ids and remove_camera_ids instead of camera_ids.",
        )
    gone = set(seen) - set(sent) if replace else set(seen) & set(body.remove_camera_ids or ())
    wanted = sent if replace else [c for c in dict.fromkeys([*seen, *sent]) if c not in gone]
    # Who only reads a site puts none of its cameras in and takes none out (E836).
    sites |= {member.camera_id: site_id for member, _, site_id, _ in members}
    for site_id in {sites[camera_id] for camera_id in gone | (set(sent) - set(seen))}:
        assert_can_access_site(current_user, site_id)
    live = {member.camera_id for member, deleted_at, *_ in members if deleted_at is None}
    await _refuse_own_group(session, current_user, group_id, (live - gone) | set(wanted))

    # A deleted camera stays in: the next one on its channel takes its groups over (E594),
    # and the group's grants go on deciding who sees what it recorded (E837).
    kept = {member.camera_id: member for member, *_ in members if member.camera_id not in gone}
    # The places of the cameras the caller sees go to theirs in the new order, and what is
    # left of those comes last; every other camera keeps its place among the rest.
    mine, left = set(seen), iter(wanted)
    order = [next(left) if camera_id in mine else camera_id for camera_id in kept]
    for place, camera_id in enumerate([*order, *left]):
        if camera_id in kept:
            kept[camera_id].sort_order = place
        else:
            session.add(CameraGroupMember(group_id=group_id, camera_id=camera_id, sort_order=place))
    if gone:
        await session.execute(
            sa_delete(CameraGroupMember).where(
                CameraGroupMember.group_id == group_id, CameraGroupMember.camera_id.in_(gone)
            )
        )


@group_router.patch("/{group_id}", response_model=StatusIdResponse)
async def update_group(
    group_id: UUID,
    body: GroupUpdateRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Update a camera group. ``add_camera_ids`` and ``remove_camera_ids`` change some of its
    cameras; ``camera_ids`` replaces those of them that you can see. An account limited to
    sites changes the name, description, color and icon only when every camera of the group is
    at one of them."""
    from app.modules.cameras.models import CameraGroup

    result = await session.execute(
        select(CameraGroup)
        .where(
            CameraGroup.id == group_id,
            CameraGroup.deleted_at.is_(None),
            CameraGroup.organization_id == current_user.organization_id,
        )
        .with_for_update(key_share=True)
    )
    group = result.scalar_one_or_none()
    if not group:
        raise HTTPException(status_code=404, detail="Group not found")

    # What everybody who has the group sees of it. The page sends these with every change of
    # the cameras, so only one that is really another asks for more (E852, project decision
    # 2026-12-29).
    changed = {
        field: value
        for field in ("name", "description", "color", "icon")
        # No description is null here and an empty text on the page, which also sends a text
        # that was stored with spaces around it without them.
        if (value := getattr(body, field)) is not None
        and value.strip() != (getattr(group, field) or "").strip()
    }
    if changed:
        await _refuse_group_beyond_own_sites(
            session,
            current_user,
            group_id,
            "rename it" if "name" in changed else f"change its {' and '.join(changed)}",
        )
    for field, value in changed.items():
        setattr(group, field, value)
    group.updated_by = current_user.id

    if any(
        cameras is not None
        for cameras in (body.camera_ids, body.add_camera_ids, body.remove_camera_ids)
    ):
        await _change_group_cameras(session, current_user, group_id, body)

    await session.commit()

    audit = AuditService(db=session)
    await audit.log(
        action=AuditAction.UPDATE,
        resource_type=ResourceType.CAMERA,
        resource_id=group_id,
        organization_id=_record_org(current_user, group),
        actor_id=current_user.id,
        extra_metadata={"resource": "camera_group", "name": group.name},
    )

    return {"status": "ok", "id": str(group.id)}


@group_router.delete("/{group_id}", status_code=204)
async def delete_group(
    group_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> None:
    """Soft-delete a camera group. Refused while it holds a camera you cannot see."""
    from app.modules.cameras.models import CameraGroup

    result = await session.execute(
        select(CameraGroup)
        .where(
            CameraGroup.id == group_id,
            CameraGroup.deleted_at.is_(None),
            CameraGroup.organization_id == current_user.organization_id,
        )
        .with_for_update(key_share=True)
    )
    group = result.scalar_one_or_none()
    if not group:
        raise HTTPException(status_code=404, detail="Group not found")
    # It took the group from the cameras of the other sites too (E835).
    await _refuse_group_beyond_own_sites(session, current_user, group_id, "delete it")
    await _refuse_own_group(session, current_user, group_id)

    group.deleted_at = datetime.now(UTC)
    await session.commit()
    # Audit log
    audit = AuditService(db=session)
    await audit.log(
        action=AuditAction.DELETE,
        resource_type=ResourceType.CAMERA_GROUP,
        resource_id=group_id,
        resource_name=group.name,
        organization_id=_record_org(current_user, group),
        actor_id=current_user.id,
    )


# =============================================================================
# Camera Views (Custom Layouts)
# =============================================================================

view_router = APIRouter(prefix="/views", tags=["Camera Views"])


@view_router.get("/", response_model=ViewListResponse)
async def list_views(
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """List camera views accessible to the current user (owned + shared)."""
    from app.modules.cameras.models import CameraView

    result = await session.execute(
        select(CameraView)
        .where(
            CameraView.deleted_at.is_(None),
            CameraView.organization_id == current_user.organization_id,
            or_(
                CameraView.user_id == current_user.id,
                CameraView.is_shared.is_(True),
            ),
        )
        .order_by(CameraView.sort_order, CameraView.name)
        .limit(200)
    )
    views = result.scalars().all()
    return {
        "items": [
            {
                "id": str(v.id),
                "name": v.name,
                "description": v.description,
                "layout": v.layout,
                "camera_ids": [str(c) for c in (v.camera_ids or [])],
                "filters": v.filters or {},
                "is_default": v.is_default,
                "is_shared": v.is_shared,
                "is_owner": v.user_id == current_user.id,
                "sort_order": v.sort_order,
                "created_at": v.created_at.isoformat() if v.created_at else None,
            }
            for v in views
        ],
        "total": len(views),
    }


@view_router.post("/", status_code=201, response_model=ViewCreateResponse)
async def create_view(
    body: ViewCreateRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Create a custom camera view/layout."""
    from app.modules.cameras.models import Camera, CameraView

    # Validate all camera_ids belong to the user's organization AND a granted site
    # (a site-limited caller must not pin a sibling-site camera into a view).
    validated_camera_ids = body.camera_ids
    if validated_camera_ids:
        cam_result = await session.execute(
            select(Camera.id).where(
                Camera.id.in_(validated_camera_ids),
                Camera.organization_id == current_user.organization_id,
                Camera.deleted_at.is_(None),
                site_scope_filter(current_user, Camera.site_id),
            )
        )
        valid_ids = {row[0] for row in cam_result.all()}
        invalid = [str(c) for c in validated_camera_ids if c not in valid_ids]
        if invalid:
            raise HTTPException(status_code=400, detail=f"Cameras not found: {', '.join(invalid)}")

    view = CameraView(
        name=body.name,
        description=body.description,
        layout=body.layout,
        camera_ids=validated_camera_ids,
        is_shared=body.is_shared,
        user_id=current_user.id,
        organization_id=_owning_org(current_user),
        created_by=current_user.id,
    )
    session.add(view)
    await session.commit()
    # Audit log
    audit = AuditService(db=session)
    await audit.log(
        action=AuditAction.CREATE,
        resource_type=ResourceType.CAMERA_VIEW,
        resource_id=view.id,
        resource_name=view.name,
        organization_id=_record_org(current_user, view),
        actor_id=current_user.id,
    )
    return {
        "id": str(view.id),
        "name": view.name,
        "layout": view.layout,
        "camera_ids": [str(c) for c in (view.camera_ids or [])],
    }


@view_router.patch("/{view_id}", response_model=StatusIdResponse)
async def update_view(
    view_id: UUID,
    body: ViewUpdateRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Update a camera view."""
    from app.modules.cameras.models import Camera, CameraView

    result = await session.execute(
        select(CameraView).where(
            CameraView.id == view_id,
            CameraView.deleted_at.is_(None),
            CameraView.organization_id == current_user.organization_id,
        )
    )
    view = result.scalar_one_or_none()
    if not view:
        raise HTTPException(status_code=404, detail="View not found")
    # Only the view owner can edit (shared views are read-only to non-owners)
    if view.user_id != current_user.id:
        raise HTTPException(status_code=403, detail="Only the view owner can edit")

    if body.name is not None:
        view.name = body.name
    if body.layout is not None:
        view.layout = body.layout
    if body.camera_ids is not None:
        # Validate all camera_ids belong to the user's organization AND a granted
        # site (a site-limited caller must not pin a sibling-site camera into a view).
        if body.camera_ids:
            cam_result = await session.execute(
                select(Camera.id).where(
                    Camera.id.in_(body.camera_ids),
                    Camera.organization_id == current_user.organization_id,
                    Camera.deleted_at.is_(None),
                    site_scope_filter(current_user, Camera.site_id),
                )
            )
            valid_ids = {row[0] for row in cam_result.all()}
            invalid = [str(c) for c in body.camera_ids if c not in valid_ids]
            if invalid:
                raise HTTPException(
                    status_code=400, detail=f"Cameras not found: {', '.join(invalid)}"
                )
        view.camera_ids = body.camera_ids
    if body.description is not None:
        view.description = body.description
    if body.is_shared is not None:
        view.is_shared = body.is_shared
    if body.is_default is not None:
        view.is_default = body.is_default
    view.updated_by = current_user.id

    await session.commit()

    audit = AuditService(db=session)
    await audit.log(
        action=AuditAction.UPDATE,
        resource_type=ResourceType.CAMERA,
        resource_id=view_id,
        organization_id=_record_org(current_user, view),
        actor_id=current_user.id,
        extra_metadata={"resource": "camera_view", "name": view.name},
    )

    return {"status": "ok", "id": str(view.id)}


@view_router.delete("/{view_id}", status_code=204)
async def delete_view(
    view_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> None:
    """Delete a camera view."""
    from app.modules.cameras.models import CameraView

    result = await session.execute(
        select(CameraView).where(
            CameraView.id == view_id,
            CameraView.deleted_at.is_(None),
            CameraView.organization_id == current_user.organization_id,
        )
    )
    view = result.scalar_one_or_none()
    if not view:
        raise HTTPException(status_code=404, detail="View not found")
    if view.user_id != current_user.id:
        raise HTTPException(status_code=403, detail="Not authorized")

    view.deleted_at = datetime.now(UTC)
    await session.commit()
    # Audit log
    audit = AuditService(db=session)
    await audit.log(
        action=AuditAction.DELETE,
        resource_type=ResourceType.CAMERA_VIEW,
        resource_id=view_id,
        resource_name=view.name,
        organization_id=_record_org(current_user, view),
        actor_id=current_user.id,
    )


# =============================================================================
# Recording Schedule Template CRUD
# =============================================================================

template_router = APIRouter(prefix="/recording-templates", tags=["Recording Templates"])


@template_router.get("", response_model=list[RecordingScheduleTemplateResponse])
@template_router.get("/", response_model=list[RecordingScheduleTemplateResponse])
async def list_templates(
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """List recording schedule templates for the current org."""
    from app.modules.cameras.models import RecordingScheduleTemplate

    result = await session.execute(
        select(RecordingScheduleTemplate)
        .where(
            RecordingScheduleTemplate.deleted_at.is_(None),
            (
                (RecordingScheduleTemplate.organization_id == current_user.organization_id)
                | (RecordingScheduleTemplate.is_builtin.is_(True))
            ),
        )
        .order_by(RecordingScheduleTemplate.name)
        .limit(200)
    )
    return list(result.scalars().all())


@template_router.post(
    "/", status_code=status.HTTP_201_CREATED, response_model=RecordingScheduleTemplateResponse
)
async def create_template(
    body: RecordingScheduleTemplateCreateRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Create a new recording schedule template."""
    from app.modules.cameras.models import RecordingScheduleTemplate

    tmpl = RecordingScheduleTemplate(
        organization_id=_owning_org(current_user),
        name=body.name,
        description=body.description,
        schedule=body.schedule,
        is_builtin=False,
        created_by=current_user.id,
    )
    session.add(tmpl)
    await session.commit()
    await session.refresh(tmpl)
    audit = AuditService(db=session)
    await audit.log(
        action=AuditAction.CREATE,
        resource_type=ResourceType.CAMERA,
        resource_id=tmpl.id,
        organization_id=_record_org(current_user, tmpl),
        actor_id=current_user.id,
        extra_metadata={"config": "recording_template", "name": body.name},
    )
    return tmpl


@template_router.patch("/{template_id}", response_model=RecordingScheduleTemplateResponse)
async def update_template(
    template_id: UUID,
    body: RecordingScheduleTemplateCreateRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Update a recording schedule template."""
    from app.modules.cameras.models import RecordingScheduleTemplate

    result = await session.execute(
        select(RecordingScheduleTemplate).where(
            RecordingScheduleTemplate.id == template_id,
            RecordingScheduleTemplate.deleted_at.is_(None),
            RecordingScheduleTemplate.organization_id == current_user.organization_id,
            RecordingScheduleTemplate.is_builtin.is_(False),
        )
    )
    tmpl = result.scalar_one_or_none()
    if not tmpl:
        raise HTTPException(status_code=404, detail="Template not found")

    tmpl.name = body.name
    tmpl.description = body.description
    tmpl.schedule = body.schedule
    tmpl.updated_by = current_user.id
    await session.commit()
    await session.refresh(tmpl)
    audit = AuditService(db=session)
    await audit.log(
        action=AuditAction.UPDATE,
        resource_type=ResourceType.CAMERA,
        resource_id=template_id,
        organization_id=_record_org(current_user, tmpl),
        actor_id=current_user.id,
        extra_metadata={"config": "recording_template", "name": body.name},
    )
    return tmpl


@template_router.delete("/{template_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_template(
    template_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> None:
    """Delete a recording schedule template."""
    from app.modules.cameras.models import RecordingScheduleTemplate

    result = await session.execute(
        select(RecordingScheduleTemplate).where(
            RecordingScheduleTemplate.id == template_id,
            RecordingScheduleTemplate.deleted_at.is_(None),
            RecordingScheduleTemplate.organization_id == current_user.organization_id,
            RecordingScheduleTemplate.is_builtin.is_(False),
        )
    )
    tmpl = result.scalar_one_or_none()
    if not tmpl:
        raise HTTPException(status_code=404, detail="Template not found")

    tmpl.deleted_at = datetime.now(UTC)
    await session.commit()
    audit = AuditService(db=session)
    await audit.log(
        action=AuditAction.DELETE,
        resource_type=ResourceType.CAMERA,
        resource_id=template_id,
        organization_id=_record_org(current_user, tmpl),
        actor_id=current_user.id,
        extra_metadata={"config": "recording_template"},
    )


# =============================================================================
# Camera Access Control (Per-Camera RBAC)
# =============================================================================

access_router = APIRouter(prefix="/access", tags=["Camera Access Control"])


def get_access_service(
    session: Annotated[AsyncSession, Depends(get_session)],
) -> "CameraAccessService":
    from app.modules.cameras.service import CameraAccessService

    return CameraAccessService(db=session)


def _grants_organization(current_user: CurrentUser) -> UUID | None:
    """Whose grants the caller handles: their own organization's, a super administrator's
    too. With the platform's scope, which is no organization, they saw no grant and could
    take none away, and a new one failed as if there were one already."""
    return org_scope_or_platform(current_user) or current_user.organization_id


def _refuse_own_grant(current_user: CurrentUser, user_id: UUID | None) -> None:
    """Whoever a grant limits must not lift it themselves: a site admin holds
    cameras.access and could widen or delete their own (E594)."""
    if user_id == current_user.id and not current_user.is_org_admin:
        raise HTTPException(
            status_code=403,
            detail="You cannot change your own camera access; an organization administrator can",
        )


_RIGHTS = ("can_live", "can_playback", "can_ptz", "can_export", "can_configure")


def _rights_held(grant: Any) -> set[str]:
    """What a grant, or the body that asks for one, allows."""
    return {right for right in _RIGHTS if getattr(grant, right)}


def _rights_of_role(role: Any) -> set[str]:
    """What the holder of a grant gets back when it is taken away."""
    from app.modules.cameras.service import CameraAccessService

    access = CameraAccessService.role_access(str(getattr(role, "value", role)))
    return {right for right in _RIGHTS if access[right]}


def _people_for_grants(current_user: CurrentUser, *columns: Any, need: str = "write") -> Any:
    """The query of whom the caller can give a camera grant (``columns`` of User): the list
    offers them, and adding a grant takes nobody else. Active accounts of the caller's own
    organization, a super administrator's too; for a caller limited to sites, those who
    reach one they may change (``need``): with a site grant there, or without any, which is
    every site."""
    from app.core.tenancy import tenant_filter
    from app.models.core import User, UserSiteAccess

    people = select(*columns).where(
        tenant_filter(User, current_user),
        User.organization_id == current_user.organization_id,
        User.deleted_at.is_(None),
        User.is_active.is_(True),
    )
    sites = reachable_site_ids(current_user, need=need)
    if sites is None:
        return people
    granted = select(UserSiteAccess.id).where(UserSiteAccess.user_id == User.id)
    here = granted.where(UserSiteAccess.site_id.in_(sites))
    return people.where(or_(here.exists(), ~granted.exists()) if sites else false())


async def _refuse_rights_beyond_own(
    session: AsyncSession, current_user: CurrentUser, cameras: set[UUID], rights: set[str]
) -> None:
    """Whoever a grant limits on a camera gives nobody a right on it that they lack, and
    leaves a grant that holds one alone: a second account lifted the limit (E594)."""
    if not cameras:
        return
    for action in sorted(right.removeprefix("can_") for right in rights):
        if cameras & await _cameras_without(session, current_user, action):
            raise HTTPException(
                status_code=403,
                detail=f"You do not have '{action}' access to this camera yourself, so you "
                "cannot change who has it",
            )


async def _refuse_grant_change(
    session: AsyncSession, current_user: CurrentUser, grant_id: UUID, new: dict[str, Any] | None
) -> None:
    """``_refuse_own_grant`` and ``_refuse_rights_beyond_own`` for a stored grant. ``new``
    holds the fields to change, None to delete it."""
    from app.models.core import User
    from app.modules.cameras.models import CameraAccessGrant, CameraGroup

    # The cameras of its group are not changed until this is done, and the grant is read
    # when nobody changes them (E837). A deleted group's grants are taken away as well:
    # freesdn:include-deleted
    of_grant = select(CameraAccessGrant.group_id).where(CameraAccessGrant.id == grant_id)
    await session.execute(
        select(CameraGroup.id)
        .where(CameraGroup.id == of_grant.scalar_subquery())
        .with_for_update(key_share=True)
    )
    row = await session.execute(
        select(CameraAccessGrant, User.role)
        .join(User, User.id == CameraAccessGrant.user_id)
        .where(CameraAccessGrant.id == grant_id)
    )
    found = row.tuples().one_or_none()
    if found is None:
        return  # answered as not found
    grant, role = found
    _refuse_own_grant(current_user, grant.user_id)
    rights = _rights_held(grant) | {right for right in _RIGHTS if new and new.get(right)}
    if new is None or new.get("expires_at") is not None:
        rights |= _rights_of_role(role)
    await _refuse_rights_beyond_own(
        session, current_user, await _grant_cameras(session, grant), rights
    )


async def _grant_cameras(session: AsyncSession, grant: Any) -> set[UUID]:
    """The cameras a grant, or the body that asks for one, covers."""
    if grant.camera_id is not None:
        return {grant.camera_id}
    return set(await group_cameras(session, grant.group_id))


@access_router.get("/grants", response_model=CameraAccessGrantListResponse)
async def list_access_grants(
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.access"))],
    service: Annotated["CameraAccessService", Depends(get_access_service)],
    camera_id: UUID | None = None,
    user_id: UUID | None = None,
) -> Any:
    """List camera access grants, optionally filtered by camera or user: for a
    site-limited caller, those that cover a camera of their sites (E1125)."""
    grants = await service.list_grants(
        organization_id=_grants_organization(current_user),  # type: ignore[arg-type]
        camera_id=camera_id,
        user_id=user_id,
        accessible_site_ids=site_ids_for_request(current_user),
    )
    if not is_unscoped_org_admin(current_user):
        # Only who may read the list of users gets another person's address.
        for grant in grants:
            if grant["user_id"] != str(current_user.id):
                grant["user_email"] = None
    return {"items": grants, "total": len(grants)}


@access_router.get("/people", response_model=PaginatedResponse[CameraAccessPerson])
async def list_access_people(
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.access"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    page: Annotated[int, Query(ge=1, le=MAX_PAGE)] = 1,
    per_page: Annotated[int, Query(ge=1, le=200)] = 200,
) -> Any:
    """List whom the caller can give a camera grant: id, name and role.

    The form took them from ``GET /users/``, which is for organization administrators, and a
    site administrator holds cameras.access too (E1054). A caller limited to sites finds who
    reaches one of those they may change: with a site grant there, or without any, which is
    every site. Organization administrators are left out, whom no camera grant limits
    (``check_access``), and so is the caller (``_refuse_own_grant``).
    """
    from app.models.core import User

    people = _people_for_grants(current_user, User.id, User.full_name.label("name"), User.role)
    query = people.where(
        User.id != current_user.id,
        User.role.not_in(("super_admin", "admin", "org_admin")),
    )
    total = await session.scalar(select(func.count()).select_from(query.subquery()))
    rows = await session.execute(
        query.order_by(func.lower(User.full_name).nulls_last(), User.id)
        .offset((page - 1) * per_page)
        .limit(per_page)
    )
    return PaginatedResponse[CameraAccessPerson].create(
        items=[CameraAccessPerson.model_validate(row) for row in rows],
        total=total or 0,
        page=page,
        per_page=per_page,
    )


@access_router.post(
    "/grants", status_code=status.HTTP_201_CREATED, response_model=CameraAccessGrantResponse
)
async def create_access_grant(
    body: CameraAccessGrantCreate,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.access"))],
    service: Annotated["CameraAccessService", Depends(get_access_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Grant a user per-camera or per-group access."""
    _refuse_own_grant(current_user, body.user_id)
    # Validate camera/group belongs to the org AND a site the grantor may access —
    # a site-limited caller must not grant another user access to a sibling-site
    # camera they themselves cannot reach (site_scope_filter no-ops for super/org).
    if body.camera_id:
        from app.modules.cameras.models import Camera

        result = await session.execute(
            select(Camera).where(
                Camera.id == body.camera_id,
                Camera.organization_id == current_user.organization_id,
                Camera.deleted_at.is_(None),
                site_scope_filter(current_user, Camera.site_id),
            )
        )
        camera = result.scalar_one_or_none()
        if not camera:
            raise HTTPException(status_code=404, detail="Camera not found")
        # Not with a read-only grant at its site, which cannot change or take the new one
        # away either (E851).
        assert_can_access_site(current_user, camera.site_id, need="write")

    if body.group_id:
        from app.modules.cameras.models import CameraGroup

        # Its cameras decide what the grant covers: whoever changes them meanwhile waits,
        # and then finds the grant (E837).
        result = await session.execute(
            select(CameraGroup)
            .where(
                CameraGroup.id == body.group_id,
                CameraGroup.organization_id == current_user.organization_id,
                CameraGroup.deleted_at.is_(None),
            )
            .with_for_update(key_share=True)
        )
        if not result.scalar_one_or_none():
            raise HTTPException(status_code=404, detail="Group not found")
        if not await service.group_within_sites(body.group_id, site_ids_for_request(current_user)):
            raise HTTPException(status_code=404, detail="Group not found")

    await _refuse_rights_beyond_own(
        session, current_user, await _grant_cameras(session, body), _rights_held(body)
    )
    # Nobody the list of people leaves out for the caller: a stranger, a closed account,
    # somebody of other sites only.
    from app.models.core import User

    result = await session.execute(
        _people_for_grants(current_user, User.id).where(User.id == body.user_id)
    )
    if not result.scalar_one_or_none():
        raise HTTPException(
            status_code=404,
            detail="User not found in your organization, or the account is disabled, or it "
            "has no access to a site you can change",
        )

    from sqlalchemy.exc import IntegrityError

    try:
        grant = await service.create_grant(
            organization_id=_grants_organization(current_user),  # type: ignore[arg-type]
            user_id=body.user_id,
            camera_id=body.camera_id,
            group_id=body.group_id,
            access_level=body.access_level,
            can_live=body.can_live,
            can_playback=body.can_playback,
            can_ptz=body.can_ptz,
            can_export=body.can_export,
            can_configure=body.can_configure,
            expires_at=body.expires_at,
            created_by=current_user.id,
        )
    except IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Access grant already exists for this user and camera/group",
        )

    # Audit log
    audit = AuditService(db=session)
    await audit.log(
        action=AuditAction.CREATE,
        resource_type=ResourceType.CAMERA,
        resource_id=body.camera_id or body.group_id,
        organization_id=_grants_organization(current_user),
        actor_id=current_user.id,
        extra_metadata={
            "grant_type": "camera_access",
            "target_user": str(body.user_id),
            "access_level": body.access_level,
        },
    )

    return {
        "id": grant.id,
        "user_id": grant.user_id,
        "camera_id": grant.camera_id,
        "group_id": grant.group_id,
        "access_level": grant.access_level,
        "can_live": grant.can_live,
        "can_playback": grant.can_playback,
        "can_ptz": grant.can_ptz,
        "can_export": grant.can_export,
        "can_configure": grant.can_configure,
        "expires_at": grant.expires_at.isoformat() if grant.expires_at else None,
        "created_at": grant.created_at.isoformat() if grant.created_at else None,
    }


@access_router.patch("/grants/{grant_id}", response_model=CameraAccessGrantResponse)
async def update_access_grant(
    grant_id: UUID,
    body: CameraAccessGrantUpdate,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.access"))],
    service: Annotated["CameraAccessService", Depends(get_access_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Update an existing camera access grant."""
    updates = body.model_dump(exclude_unset=True)
    if not updates:
        raise HTTPException(status_code=400, detail="No fields to update")
    refuse_null(updates, CameraAccessGrant)
    await _refuse_grant_change(session, current_user, grant_id, updates)

    grant = await service.update_grant(
        grant_id=grant_id,
        organization_id=_grants_organization(current_user),  # type: ignore[arg-type]
        # A site-limited caller edits only grants on cameras in their sites;
        # without this the service treated the caller as unrestricted (found
        # in review of 26.11.3).
        accessible_site_ids=site_ids_for_request(current_user),
        **updates,
    )
    if not grant:
        raise HTTPException(status_code=404, detail="Grant not found")

    # Audit log
    audit = AuditService(db=session)
    await audit.log(
        action=AuditAction.UPDATE,
        resource_type=ResourceType.CAMERA,
        resource_id=grant_id,
        organization_id=_grants_organization(current_user),
        actor_id=current_user.id,
        extra_metadata={"grant_type": "camera_access", "updated_fields": list(updates.keys())},
    )

    return {
        "id": grant.id,
        "user_id": grant.user_id,
        "camera_id": grant.camera_id,
        "group_id": grant.group_id,
        "access_level": grant.access_level,
        "can_live": grant.can_live,
        "can_playback": grant.can_playback,
        "can_ptz": grant.can_ptz,
        "can_export": grant.can_export,
        "can_configure": grant.can_configure,
        "expires_at": grant.expires_at.isoformat() if grant.expires_at else None,
        "created_at": grant.created_at.isoformat() if grant.created_at else None,
    }


@access_router.delete("/grants/{grant_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_access_grant(
    grant_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.access"))],
    service: Annotated["CameraAccessService", Depends(get_access_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> None:
    """Revoke a camera access grant."""
    await _refuse_grant_change(session, current_user, grant_id, None)
    deleted = await service.delete_grant(
        grant_id=grant_id,
        organization_id=_grants_organization(current_user),  # type: ignore[arg-type]
        accessible_site_ids=site_ids_for_request(current_user),
    )
    if not deleted:
        raise HTTPException(status_code=404, detail="Grant not found")

    # Audit log
    audit = AuditService(db=session)
    await audit.log(
        action=AuditAction.DELETE,
        resource_type=ResourceType.CAMERA,
        resource_id=grant_id,
        organization_id=_grants_organization(current_user),
        actor_id=current_user.id,
        extra_metadata={"grant_type": "camera_access"},
    )


async def _held_to_sites(
    service: "CameraAccessService",
    camera_id: UUID,
    access: dict[str, Any],
    sees: set[UUID] | None,
    changes: set[UUID] | None,
) -> dict[str, Any]:
    """What an access check answers, held to the person's site grants as their requests are
    by ``_enforce_camera_access`` (E1278). ``sees`` and ``changes`` are the sites where the
    grants let them read and change something, None for every site."""
    from app.modules.cameras.models import Camera

    site_id = await service.db.scalar(
        select(Camera.site_id).where(Camera.id == camera_id, Camera.deleted_at.is_(None))
    )
    if site_id is not None and sees is not None and site_id not in sees:
        return service.role_access(None)
    if site_id is not None and changes is not None and site_id not in changes:
        return access | {"can_ptz": False, "can_configure": False}
    return access


@access_router.get("/check/{camera_id}", response_model=CameraAccessCheckResponse)
async def check_camera_access(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated["CameraAccessService", Depends(get_access_service)],
) -> Any:
    """Check the current user's effective permissions on a specific camera."""
    result = await service.check_access(
        user_id=current_user.id,
        camera_id=camera_id,
        organization_id=_grants_organization(current_user),  # type: ignore[arg-type]
        user_role=current_user.role.value
        if hasattr(current_user.role, "value")
        else str(current_user.role),
    )
    return await _held_to_sites(
        service,
        camera_id,
        result,
        reachable_site_ids(current_user, need="read"),
        reachable_site_ids(current_user, need="write"),
    )


@access_router.get("/check/{camera_id}/user/{user_id}", response_model=CameraAccessCheckResponse)
async def check_user_camera_access(
    camera_id: UUID,
    user_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.access"))],
    service: Annotated["CameraAccessService", Depends(get_access_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Check another user's effective permissions on a specific camera (admin only)."""
    from app.models.core import User

    result = await session.execute(
        select(User).where(
            User.id == user_id,
            User.organization_id == current_user.organization_id,
        )
    )
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if current_user.is_site_limited:
        # Neither about a camera of another site nor about somebody of other sites only.
        from app.modules.cameras.models import Camera

        here = _people_for_grants(current_user, User.id, need="read").where(User.id == user_id)
        if await session.scalar(here) is None:
            raise HTTPException(status_code=404, detail="User not found")
        shown = select(Camera.id).where(
            Camera.id == camera_id,
            Camera.deleted_at.is_(None),
            site_scope_filter(current_user, Camera.site_id),
        )
        if await session.scalar(shown) is None:
            raise HTTPException(status_code=404, detail="Camera not found")
    if not user.is_active or user.deleted_at is not None:
        return service.role_access(None)  # a closed account reaches nothing

    access = await service.check_access(
        user_id=user_id,
        camera_id=camera_id,
        organization_id=_grants_organization(current_user),  # type: ignore[arg-type]
        user_role=user.role.value if hasattr(user.role, "value") else str(user.role),
    )
    return await _held_to_sites(
        service,
        camera_id,
        access,
        await resolve_actor_site_grants(session, user_id),
        await resolve_actor_site_grants(session, user_id, need="write"),
    )


# =============================================================================
# HLS Streaming Endpoints
# =============================================================================

hls_router = APIRouter(prefix="/streams/hls", tags=["HLS Streaming"])


async def _shared_hls_request(operation: str, **params: Any) -> Any:
    """Use the shared owner, with fixed errors safe for the HTTP boundary."""
    from app.modules.cameras.coordinator import HLSCoordinatorError, request

    try:
        return await request(operation, **params)
    except HLSCoordinatorError:
        raise HTTPException(status_code=503, detail="HLS service temporarily unavailable") from None


@router.post(
    "/{camera_id}/stream/hls/start",
    response_model=HLSSessionStartResponse,
    dependencies=[Depends(changes_nothing)],
)
async def start_hls_stream(
    camera_id: UUID,
    body: HLSSessionStartRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Start an HLS streaming session (FFmpeg RTSP->HLS transcoding)."""
    await _enforce_camera_access(session, current_user, camera_id, "live")
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")

    # The camera's URL with its login goes to go2rtc (without it the camera answers
    # "401 Unauthorized"; see _main_stream_with_login); FFmpeg reads go2rtc's copy,
    # so the login is not on its command line. The session key keeps a changed
    # login starting a new session, as the URL itself did.
    from app.modules.cameras.service import camera_media_identity

    host, _port, username, password = await _resolve_credentials(camera, session)
    rtsp_url = await _main_stream_with_login(camera, session, host, username, password)
    # Nothing below reads this session, and the camera may take its time: its database
    # connection goes back to the pool (E1218).
    await session.commit()
    source = await _restream(_hls_stream_name(camera_id), rtsp_url)
    session_key = camera_media_identity("live", rtsp_url)
    codec = await _live_source_codec(session_key, source)

    result = await _shared_hls_request(
        "start",
        camera_id=camera_id,
        quality=body.quality,
        rtsp_url=source,
        source_codec=codec,
        organization_id=org_scope_or_platform(current_user),
        session_key=session_key,
    )
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    session_id = result["session_id"]
    return HLSSessionStartResponse(
        session_id=session_id,
        playlist_url=result["playlist_url"],
        heartbeat_url=f"/api/v1/cameras/streams/hls/{session_id}/heartbeat",
        codec=result.get("codec", codec),
        quality=result.get("quality", "medium"),
    )


# The live source codec per media identity (a changed login or stream probes again), so
# a viewer joining a running session does not wait for another probe.
_LIVE_CODEC_CACHE: dict[str, tuple[str, float]] = {}
_LIVE_CODEC_TTL = 600.0  # seconds
_LIVE_CODEC_MAX_ENTRIES = 256


async def _live_source_codec(key: str, source: str) -> str:
    """The live stream's video codec (``h264``, ``h265``, another ffprobe name, or
    ``unknown``), probed on go2rtc's copy as codec detection does; recorded playback
    reports its source codec the same way. Without it every live session said h264, and
    the default "source" quality copied an HEVC camera's H.265 into the segments
    unannounced (lab .21, 2026-12-09), which most browsers cannot play."""
    from app.modules.cameras.service import TranscodeService

    now = time.monotonic()
    cached = _LIVE_CODEC_CACHE.get(key)
    if cached is not None and now - cached[1] < _LIVE_CODEC_TTL:
        return cached[0]
    try:
        info = await TranscodeService().detect_codec(source)
    except Exception as exc:
        logger.warning("Live codec probe failed: %s", type(exc).__name__)
        return "unknown"
    codec = _normalize_codec(info.get("codec")) or "unknown"
    if codec != "unknown":
        _LIVE_CODEC_CACHE.pop(key, None)
        while len(_LIVE_CODEC_CACHE) >= _LIVE_CODEC_MAX_ENTRIES:
            _LIVE_CODEC_CACHE.pop(next(iter(_LIVE_CODEC_CACHE)))
        _LIVE_CODEC_CACHE[key] = (codec, now)
    return codec


# Cache only an exact source and playback window, within a bounded local map.
# A definitive failure for one recording must not block an unrelated window.
_RECORDED_PROBE_CACHE: dict[str, tuple[dict[str, Any], float]] = {}
_RECORDED_PROBE_TTL = 1800.0  # seconds
_RECORDED_PROBE_MAX_ENTRIES = 256


def _normalize_codec(raw: str | None) -> str | None:
    """Map an ffprobe codec_name to our canonical {h264, h265} (or pass through)."""
    c = (raw or "").lower()
    if c in ("h264", "avc", "avc1"):
        return "h264"
    if c in ("hevc", "h265"):
        return "h265"
    return c or None


async def _probe_recorded_stream(rtsp_url: str) -> dict[str, Any] | None:
    """Quick bounded ffprobe of a recorded RTSP track.

    Returns ``{"playable", "codec", "width", "height"}`` — codec auto-detected so
    the caller can choose copy-vs-transcode per stream regardless of vendor/NVR —
    or ``None`` when inconclusive (ffprobe timed out / errored), in which case the
    caller should NOT cache and should let the normal path proceed.
    ``playable`` is False when there's no decodable video (no stream, or 0×0).
    """
    from app.modules.cameras.service import TranscodeService

    result = await TranscodeService().probe_recorded_stream(rtsp_url)
    if result is not None:
        result["codec"] = _normalize_codec(result["codec"])
    return result


@router.post(
    "/{camera_id}/playback/hls/start",
    response_model=HLSSessionStartResponse,
    dependencies=[Depends(changes_nothing)],
)
async def start_playback_hls_stream(
    camera_id: UUID,
    body: PlaybackHLSStartRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Start an HLS session that plays RECORDED footage forward from an instant.

    Unlike the live HLS path (which can't decode HEVC on these NVRs), recorded
    Hikvision tracks carry in-band parameter sets and DO decode. Default
    ``quality=low`` transcodes to H.264 ~360p (sustains real-time on a 4K-HEVC
    source AND plays in every browser); ``quality=source`` copies the original
    HEVC (real-time, HEVC-capable clients only). Devices without a recorded-track
    builder (non-Hikvision, or the classic NVR whose recorded HEVC is undecodable)
    fall back to the per-frame snapshot playback path.
    """
    await _enforce_camera_access(session, current_user, camera_id, "playback")
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")

    # Of the recorder the camera is reached through, if that names one (E1198).
    vendor = footage_adapter_vendor(await _camera_nvr(camera, session))
    vendor = (vendor or getattr(camera, "vendor", "") or "").lower() or "hikvision"
    host, port, username, password = await _resolve_credentials(camera, session, vendor=vendor)

    from app.modules.cameras.service import StreamService, camera_media_identity

    adapter = StreamService._create_camera_adapter(
        host=host, port=port, username=username, password=password, vendor=vendor
    )
    if not adapter_has(adapter, "get_playback_rtsp_url"):
        raise HTTPException(
            status_code=501,
            detail="Recorded HLS playback is not supported for this device",
        )
    adapter.rtsp_port = await _camera_rtsp_port(camera, session)
    try:
        await adapter.connect()
        rtsp_url = await adapter.get_playback_rtsp_url(
            channel=camera.channel_id or 1,
            start_time=body.start_time.isoformat(),
            duration_s=body.duration_s,
        )
        clock = await read_recorder_clock(adapter)
    except FootageNotYetRecordedError as e:
        raise HTTPException(status_code=409, detail=reply_text(e)) from None
    except Exception:
        logger.warning("Playback HLS URL build failed for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to open recorded stream")
    finally:
        with contextlib.suppress(Exception):
            await adapter.disconnect()

    # Source credentials/configuration and the exact requested window participate
    # in the opaque identity. Inconclusive discovery never becomes a cached verdict.
    playback_key = f"rec:{body.start_time.isoformat()}:{body.duration_s}"
    probe_key = camera_media_identity(
        camera_id, org_scope_or_platform(current_user), rtsp_url, playback_key
    )
    now = time.monotonic()
    for key, (_, stored_at) in list(_RECORDED_PROBE_CACHE.items()):
        if now - stored_at >= _RECORDED_PROBE_TTL:
            _RECORDED_PROBE_CACHE.pop(key, None)
    cached = _RECORDED_PROBE_CACHE.get(probe_key)
    probe: dict[str, Any] | None
    if cached is not None:
        probe = cached[0]
    else:
        # ffprobe reads a throwaway go2rtc stream, not the NVR URL with its login
        # (see _restream); 503 naming the `cameras` profile without go2rtc.
        probe_name = f"freesdn_probe_{uuid4().hex}"
        source = await _restream(probe_name, rtsp_url)
        try:
            probe = await _probe_recorded_stream(source)
        finally:
            await restream.remove(probe_name)
        if probe is not None:
            # Evict oldest inserted results; this cache never grows with every
            # seek window over the process lifetime. No awaits inside mutation.
            while len(_RECORDED_PROBE_CACHE) >= _RECORDED_PROBE_MAX_ENTRIES:
                _RECORDED_PROBE_CACHE.pop(next(iter(_RECORDED_PROBE_CACHE)))
            _RECORDED_PROBE_CACHE[probe_key] = (probe, time.monotonic())
    if probe is not None and probe.get("playable") is False:
        raise HTTPException(
            status_code=422,
            detail=(
                "This NVR can't serve back a playable recording for this camera — "
                "its recorded video stream isn't decodable (often a camera recording "
                "in a codec the NVR can't re-stream). Live view is unaffected."
            ),
        )

    # Detected source codec drives copy-vs-transcode in _build_ffmpeg_args. Fall
    # back to h265 (transcode) when the probe was inconclusive — the safe default
    # for browser compatibility.
    detected_codec = (probe or {}).get("codec") or "h265"

    # The HLS owner registers the window with go2rtc under the session's own name and
    # removes it when the session ends; FFmpeg reads go2rtc's copy (``restream``).
    result = await _shared_hls_request(
        "start",
        camera_id=camera_id,
        quality=body.quality,
        rtsp_url=rtsp_url,
        source_codec=detected_codec,
        organization_id=org_scope_or_platform(current_user),
        session_key=playback_key,
        is_recorded=True,
        restream=True,
        duration_s=body.duration_s,
    )
    if "error" in result:
        unavailable = result["error"] == restream.UNAVAILABLE
        raise HTTPException(status_code=503 if unavailable else 400, detail=result["error"])
    session_id = result["session_id"]
    return HLSSessionStartResponse(
        session_id=session_id,
        playlist_url=result["playlist_url"],
        heartbeat_url=f"/api/v1/cameras/streams/hls/{session_id}/heartbeat",
        codec=result.get("codec", "h265"),
        quality=result.get("quality", body.quality),
        # the player shows how the window allowed for the recorder's clock
        recorder_clock=RecorderClockInfo(**clock.info()) if clock is not None else None,
    )


async def _authorized_hls_session(
    session: AsyncSession, current_user: CurrentUser, session_id: str
) -> dict[str, Any]:
    """Resolve complete metadata and current camera authority before activity."""
    organization_id = org_scope_or_platform(current_user)
    info = await _shared_hls_request("info", session_id=session_id)
    if (
        not isinstance(info, dict)
        or "organization_id" not in info
        or str(info["organization_id"]) != str(organization_id)
        or not isinstance(info.get("is_recorded"), bool)
    ):
        raise HTTPException(status_code=404, detail="Session not found")
    try:
        camera_id = UUID(str(info.get("camera_id")))
    except (TypeError, ValueError):
        raise HTTPException(status_code=404, detail="Session not found") from None
    await _enforce_camera_access(
        session, current_user, camera_id, "playback" if info["is_recorded"] else "live"
    )
    return info


@hls_router.post(
    "/{session_id}/heartbeat",
    response_model=HLSHeartbeatResponse,
    dependencies=[Depends(changes_nothing)],
)
async def hls_heartbeat(
    session_id: Annotated[str, Path(pattern=r"^[0-9a-f]{32}$")],
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Keep HLS session alive. Call every 15s."""
    info = await _authorized_hls_session(session, current_user, session_id)
    alive = await _shared_hls_request("heartbeat", session_id=session_id)
    if not alive:
        raise HTTPException(status_code=404, detail="Session not found")
    return HLSHeartbeatResponse(alive=True, viewers=info.get("viewers", 1))


@hls_router.get("/{session_id}/stream.m3u8")
async def get_hls_playlist(
    session_id: Annotated[str, Path(pattern=r"^[0-9a-f]{32}$")],
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Serve HLS playlist (.m3u8)."""
    await _authorized_hls_session(session, current_user, session_id)
    path = await _shared_hls_request("playlist", session_id=session_id)
    if not path:
        # get_playlist_path already returns None unless the .m3u8 exists on disk;
        # ffmpeg may not have written the first segment yet, or the session ended.
        raise HTTPException(status_code=404, detail="Playlist not ready")
    # Serve via FileResponse (no aiofiles dependency — it isn't installed, which
    # previously made this endpoint 500 on every HLS playlist fetch). The .m3u8
    # is tiny and ffmpeg rewrites it in place; no-cache so the player re-reads it.
    from fastapi.responses import FileResponse

    return FileResponse(
        path,
        media_type="application/vnd.apple.mpegurl",
        headers={"Cache-Control": "private, no-cache, no-store, must-revalidate"},
    )


@hls_router.get("/{session_id}/{segment}")
async def get_hls_segment(
    session_id: Annotated[str, Path(pattern=r"^[0-9a-f]{32}$")],
    segment: str,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Serve HLS segment (.ts)."""
    import re as _re

    if not _re.fullmatch(r"\d{5}\.ts", segment):
        raise HTTPException(status_code=400, detail="Invalid segment name")
    await _authorized_hls_session(session, current_user, session_id)
    path = await _shared_hls_request("segment", session_id=session_id, segment=segment)
    if not path:
        raise HTTPException(status_code=404, detail="Segment not found")
    from fastapi.responses import FileResponse

    return FileResponse(
        path,
        media_type="video/mp2t",
        headers={"Cache-Control": "private, no-store"},
    )


@hls_router.delete("/{session_id}", dependencies=[Depends(changes_nothing)])
async def stop_hls_stream(
    session_id: Annotated[str, Path(pattern=r"^[0-9a-f]{32}$")],
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Stop an HLS streaming session."""
    await _authorized_hls_session(session, current_user, session_id)
    await _shared_hls_request("stop", session_id=session_id)
    return {"status": "stopped"}


# =============================================================================
# Codec Detection
# =============================================================================


@router.get("/{camera_id}/codec-info", response_model=CodecDetectionResponse)
async def get_codec_info(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Detect the video codec of a camera's RTSP stream."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")

    from app.modules.cameras.service import TranscodeService

    ts = TranscodeService()
    # With the login, through go2rtc: ffprobe against a credential-less stream gets
    # 401 and reports codec "unknown" (see _main_stream_with_login), and ffprobe's
    # own command line must not carry the login (see _restream).
    host, _port, username, password = await _resolve_credentials(camera, session)
    rtsp_url = await _main_stream_with_login(camera, session, host, username, password)
    device = await _camera_device_slot(camera, session)
    await session.commit()  # as in ``start_hls_stream``: not while the camera answers
    await take_device_turn(device)
    try:
        source = await _restream(_hls_stream_name(camera_id), rtsp_url)
    except HTTPException:
        return CodecDetectionResponse(codec="unknown", needs_transcode=False)
    try:
        info = await ts.detect_codec(source)
        return CodecDetectionResponse(**info)
    except Exception:
        logger.exception("Codec detection failed for camera %s", camera_id)
        return CodecDetectionResponse(codec="unknown", needs_transcode=False)


# =============================================================================
# Cross-site Recording Search
# =============================================================================


@router.post(
    "/recordings/search-cross-site",
    response_model=CrossSiteRecordingSearchResponse,
    dependencies=[Depends(changes_nothing)],
)
async def search_recordings_cross_site(
    body: CrossSiteRecordingSearchRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.playback"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=200),
) -> Any:
    """Search the list of recordings FreeSDN holds itself, across all sites of the
    organization. Nothing fills it yet, so it is empty."""
    from app.modules.cameras.models import Camera, Recording

    q = (
        select(Recording)
        .join(Camera, Recording.camera_id == Camera.id)
        .where(
            Camera.organization_id == current_user.organization_id,
            Recording.organization_id == current_user.organization_id,
            Camera.deleted_at.is_(None),
            # R5 site-grant: "across all sites" must still respect the caller's
            # per-user grant. Fail-closed empty IN for a site-limited user with
            # zero grants; no-op (true()) for super/org-admin.
            site_scope_filter(current_user, Camera.site_id),
            Camera.id.notin_(await _cameras_without(session, current_user, "playback")),
        )
    )
    if body.site_ids:
        q = q.where(Camera.site_id.in_(body.site_ids))
    if body.camera_ids:
        q = q.where(Recording.camera_id.in_(body.camera_ids))
    if body.start_time:
        q = q.where(Recording.end_time >= body.start_time)
    if body.end_time:
        q = q.where(Recording.start_time <= body.end_time)
    if body.recording_type:
        q = q.where(Recording.recording_type == body.recording_type)

    # Count total
    count_q = select(func.count()).select_from(q.subquery())
    total = (await session.execute(count_q)).scalar() or 0

    # Paginate
    q = q.order_by(Recording.start_time.desc()).offset((page - 1) * per_page).limit(per_page)
    result = await session.execute(q)
    recordings = result.scalars().all()

    # Build response with camera info
    camera_ids_found = {r.camera_id for r in recordings}
    cam_q = select(Camera).where(
        Camera.id.in_(camera_ids_found),
        Camera.organization_id == current_user.organization_id,
        Camera.deleted_at.is_(None),
    )
    cam_result = await session.execute(cam_q)
    cam_map = {c.id: c for c in cam_result.scalars().all()}

    items = []
    for r in recordings:
        cam = cam_map.get(r.camera_id)
        duration = None
        if r.start_time and r.end_time:
            duration = int((r.end_time - r.start_time).total_seconds())
        items.append(
            CrossSiteRecordingResult(
                camera_id=r.camera_id,
                camera_name=cam.name if cam else "Unknown",
                site_id=cam.site_id if cam else None,
                site_name=None,  # Could join Site table if needed
                nvr_id=cam.nvr_id if cam else None,
                start_time=r.start_time,
                end_time=r.end_time,
                duration_seconds=duration,
                recording_type=r.recording_type,
                file_size_bytes=r.file_size_bytes,
                source="db",
            )
        )
    return CrossSiteRecordingSearchResponse(
        results=items, total=total, page=page, per_page=per_page
    )


# =============================================================================
# Scheduled Reports
# =============================================================================

report_router = APIRouter(prefix="/reports", tags=["Camera Reports"])


@report_router.get("/", response_model=CameraReportListResponse)
async def list_reports(
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    report_type: Literal["daily_summary"] | None = Query(None),
    limit: int = Query(20, ge=1, le=100),
) -> Any:
    """List generated camera reports for the organization.

    Only ``daily_summary`` is produced today (by the cameras.generate_daily_report
    beat task); its ``data`` payload already carries camera counts, 24h event
    totals and uptime %, so separate uptime/event report types would be
    redundant. The filter Literal is kept narrow to match what actually exists.
    """
    from app.modules.cameras.models import CameraReport

    # CameraReport has no site_id and its ``data`` aggregates ALL org cameras /
    # events / health across every site (tasks/cameras.py:_generate_daily_report).
    # A site-limited operator would therefore see org-wide figures spanning
    # sibling sites they cannot otherwise reach, so org-wide reports are
    # admin-only. Site-limited users get an empty list (not a 403/404 oracle —
    # the endpoint exists, there are simply no reports scoped to them).
    if current_user.is_site_limited:
        return CameraReportListResponse(items=[], total=0)

    q = select(CameraReport).where(
        CameraReport.organization_id == current_user.organization_id,
    )
    if report_type:
        q = q.where(CameraReport.report_type == report_type)
    q = q.order_by(CameraReport.generated_at.desc()).limit(limit)
    result = await session.execute(q)
    reports = result.scalars().all()
    return CameraReportListResponse(items=reports, total=len(reports))  # type: ignore[arg-type]


@report_router.get("/{report_id}", response_model=CameraReportResponse)
async def get_report(
    report_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get a specific camera report."""
    from app.modules.cameras.models import CameraReport

    # See list_reports: org-wide aggregate reports (no site_id, span all sites)
    # are admin-only. 404 for site-limited users — same shape as a missing row,
    # so there is no existence oracle.
    if current_user.is_site_limited:
        raise HTTPException(status_code=404, detail="Report not found")

    result = await session.execute(
        select(CameraReport).where(
            CameraReport.id == report_id,
            CameraReport.organization_id == current_user.organization_id,
        )
    )
    report = result.scalar_one_or_none()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    return report


# =============================================================================
# Two-way Audio (Intercom)
# =============================================================================


@router.post("/{camera_id}/audio/start", response_model=AudioSessionResponse)
async def start_audio_session(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage_ptz"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Start a two-way audio session with a camera."""
    from app.adapters.apply_context import refuse_live_action_now

    # Read-only mode stops live device actions too (decided 2026-12-12): before the
    # camera is reached, and as a refusal (403), never the 502 below.
    await refuse_live_action_now("two-way audio")
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    await _enforce_camera_access(session, current_user, camera_id, "ptz")
    if not camera.has_two_way_audio:
        raise HTTPException(status_code=400, detail="Camera does not support two-way audio")

    adapter, channel = await _get_adapter_for_camera(camera, session)
    try:
        result = await adapter.open_two_way_audio(channel=channel, force=_API_WRITE_FORCE)
        if not result.get("success"):
            raise HTTPException(status_code=502, detail="Failed to start audio session")
        audit = AuditService(db=session)
        await audit.log(
            action=AuditAction.UPDATE,
            resource_type=ResourceType.CAMERA,
            resource_id=camera_id,
            organization_id=_record_org(current_user, camera),
            actor_id=current_user.id,
            extra_metadata={"action": "audio_start"},
        )
        return AudioSessionResponse(status="started", camera_id=camera_id)
    except HTTPException:
        raise
    except AdapterReadOnlyError:
        raise  # read-only mode switched on meanwhile: a refusal (403), not a 502
    except Exception:
        logger.exception("Failed to start audio for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to start audio session")
    finally:
        await _close_quietly(adapter)


@router.post("/{camera_id}/audio/stop", response_model=AudioSessionStopResponse)
async def stop_audio_session(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage_ptz"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Stop a two-way audio session."""
    from app.adapters.apply_context import refuse_live_action_now

    # Read-only mode stops live device actions too (decided 2026-12-12): before the
    # camera is reached, and as a refusal (403), never the 502 below.
    await refuse_live_action_now("two-way audio")
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    await _enforce_camera_access(session, current_user, camera_id, "ptz")
    adapter, channel = await _get_adapter_for_camera(camera, session)
    try:
        result = await adapter.close_two_way_audio(channel=channel, force=_API_WRITE_FORCE)
        if not result.get("success"):
            raise HTTPException(status_code=502, detail="Failed to stop audio session")
        audit = AuditService(db=session)
        await audit.log(
            action=AuditAction.UPDATE,
            resource_type=ResourceType.CAMERA,
            resource_id=camera_id,
            organization_id=_record_org(current_user, camera),
            actor_id=current_user.id,
            extra_metadata={"action": "audio_stop"},
        )
        return AudioSessionStopResponse(status="stopped")
    except HTTPException:
        raise
    except AdapterReadOnlyError:
        raise  # read-only mode switched on meanwhile: a refusal (403), not a 502
    except Exception:
        logger.exception("Failed to stop audio for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to stop audio session")
    finally:
        await _close_quietly(adapter)


# =============================================================================
# Thermal Camera
# =============================================================================


@router.get("/{camera_id}/thermal", response_model=ThermalCapabilitiesResponse)
async def get_thermal_data(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get thermal camera data and capabilities."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    adapter, channel = await _get_adapter_for_camera(camera, session)
    try:
        data = await adapter.get_thermal_capabilities(channel=channel)
        if not data.get("is_thermal"):
            # 501 when the camera says it is not thermal, 502 when the read failed
            # (both were a 200 with supported=False, a dead camera included)
            raise _camera_read_failed(data, "thermal readings")
        return ThermalCapabilitiesResponse(**data)
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to get thermal data for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to retrieve thermal readings")
    finally:
        await _close_quietly(adapter)


@router.put("/{camera_id}/thermal/threshold", response_model=ThermalThresholdResponse)
async def set_thermal_threshold(
    camera_id: UUID,
    body: ThermalThresholdRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Set temperature threshold alerts for a thermal camera."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    await _enforce_camera_access(session, current_user, camera_id, "configure")

    # PUSH IT TO THE CAMERA FIRST.
    #
    # This endpoint used to store the values in ``camera.settings``, write an
    # audit row, and hand the operator's own numbers straight back as if they
    # had been applied. Nothing reached the device. So an operator setting a
    # 60°C fire-detection threshold got a green save, a matching audit entry
    # and a UI that read back exactly what they typed -- while the camera kept
    # whatever thresholds it shipped with and no alarm would ever fire.
    #
    # ``HikvisionAdapter.set_thermal_threshold`` has always existed and writes
    # the ISAPI thermometry rule. The GET beside this one already talks to the
    # camera (``adapter.get_thermal_capabilities``); only the write did not.
    adapter, channel = await _get_adapter_for_camera(camera, session)
    try:
        import inspect as _inspect

        kwargs: dict[str, Any] = {
            "channel": channel,
            "min_temp": body.min_temp,
            "max_temp": body.max_temp,
            "alert_enabled": body.alert_enabled,
        }
        # Thermal threshold is a config write, so Hikvision gates it behind
        # ADAPTER_READ_ONLY. This endpoint is already behind cameras.manage and
        # an explicit operator action, which is the same standing the other
        # direct camera writes in this module have.
        try:
            if "force" in _inspect.signature(adapter.set_thermal_threshold).parameters:
                kwargs["force"] = True
        except (TypeError, ValueError):
            pass
        result = await write_through_staging(
            session,
            organization_id=camera.organization_id,
            controller_id=None,
            site_id=camera.site_id,
            feature="camera.thermal_threshold",
            slot_key=await _camera_device_slot(camera, session),
            operation="update",
            target_id=str(camera.id),
            payload={
                "min_temp": body.min_temp,
                "max_temp": body.max_temp,
                "alert_enabled": body.alert_enabled,
            },
            perform=lambda: adapter.set_thermal_threshold(**kwargs),
            force=_API_WRITE_FORCE,
            actor_id=current_user.id,
            return_failed_result=True,
        )
    except HTTPException:
        raise
    except AttributeError:
        raise HTTPException(
            status_code=501,
            detail="This camera's adapter does not support thermal thresholds",
        )
    except Exception:
        logger.exception("Failed to set thermal threshold for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Camera did not accept the threshold")
    finally:
        await _close_quietly(adapter)

    # A refused write comes back as AdapterResult(success=False) rather than
    # raising, so it has to be checked explicitly or it reads as success.
    if getattr(result, "success", True) is False:
        raise HTTPException(
            status_code=502,
            detail=reply_text(getattr(result, "error", None)) or "Camera refused the threshold",
        )

    # Store config in camera settings only after the camera accepted it, so the
    # UI cannot show a threshold the device is not enforcing. As they are stored now:
    # this copy was read before the camera was contacted (E396).
    await session.refresh(camera, ["settings"], with_for_update={"key_share": True})
    if not camera.settings:
        camera.settings = {}
    camera.settings["thermal_threshold"] = {
        "min_temp": body.min_temp,
        "max_temp": body.max_temp,
        "alert_enabled": body.alert_enabled,
    }
    from sqlalchemy.orm.attributes import flag_modified

    flag_modified(camera, "settings")
    await session.commit()

    audit = AuditService(db=session)
    await audit.log(
        action=AuditAction.UPDATE,
        resource_type=ResourceType.CAMERA,
        resource_id=camera_id,
        organization_id=_record_org(current_user, camera),
        actor_id=current_user.id,
        extra_metadata={"action": "thermal_threshold", "min": body.min_temp, "max": body.max_temp},
    )
    return ThermalThresholdResponse(
        min_temp=body.min_temp, max_temp=body.max_temp, alert_enabled=body.alert_enabled
    )


# =============================================================================
# LPR (License Plate Recognition)
# =============================================================================

lpr_router = APIRouter(prefix="/lpr", tags=["License Plate Recognition"])


@router.get("/{camera_id}/lpr/config", response_model=LPRConfigResponse)
async def get_lpr_config(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
) -> Any:
    """Get LPR configuration for a camera."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    # enforce site-grant for site-limited callers.
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    config = (camera.settings or {}).get("lpr_config", {})
    return LPRConfigResponse(
        enabled=config.get("enabled", False),
        provider=config.get("provider", ""),
        api_url=config.get("api_url", ""),
        has_api_key=bool(config.get("api_key_encrypted")),
        regions=config.get("regions", []),
        confidence_threshold=config.get("confidence_threshold", 0.7),
    )


_API_PORTS = {"http": 80, "https": 443}


def _same_api_address(old: str | None, new: str | None) -> bool:
    """Whether two API URLs reach the same server: scheme, host and port (another path
    there is the same service)."""
    from urllib.parse import urlsplit

    def address(url: str | None) -> tuple[str, str | None, int | None]:
        parts = urlsplit((url or "").strip())
        scheme = parts.scheme.lower()
        return scheme, normalize_host(parts.hostname), parts.port or _API_PORTS.get(scheme)

    try:
        return address(old) == address(new)
    except ValueError:
        return False


@router.put("/{camera_id}/lpr/config", response_model=LPRConfigResponse)
async def set_lpr_config(
    camera_id: UUID,
    body: LPRConfigRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Configure LPR for a camera."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    # enforce site-grant for site-limited callers.
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    await _enforce_camera_access(session, current_user, camera_id, "configure")
    await _refuse_blocked_names({"api_url": body.api_url})

    await session.refresh(camera, ["settings"], with_for_update={"key_share": True})  # E1825
    if not camera.settings:
        camera.settings = {}
    stored = camera.settings.get("lpr_config", {})
    # A stored key goes only to the address it was given for: with another address and no
    # key in the request it is dropped (``has_api_key`` false), not sent there (E168).
    kept_key = (
        stored.get("api_key_encrypted")
        if _same_api_address(stored.get("api_url"), body.api_url)
        else None
    )
    camera.settings["lpr_config"] = {
        "enabled": body.enabled,
        "provider": body.provider,
        "api_url": body.api_url,
        "api_key_encrypted": encrypt_credential(body.api_key) if body.api_key else kept_key,
        "regions": body.regions,
        "confidence_threshold": body.confidence_threshold,
    }
    from sqlalchemy.orm.attributes import flag_modified

    flag_modified(camera, "settings")
    await session.commit()

    audit = AuditService(db=session)
    await audit.log(
        action=AuditAction.UPDATE,
        resource_type=ResourceType.CAMERA,
        resource_id=camera_id,
        organization_id=_record_org(current_user, camera),
        actor_id=current_user.id,
        extra_metadata={"action": "lpr_config_update"},
    )
    return LPRConfigResponse(
        enabled=body.enabled,
        provider=body.provider,
        api_url=body.api_url,
        has_api_key=bool(body.api_key or kept_key),
        regions=body.regions,
        confidence_threshold=body.confidence_threshold,
    )


@router.post("/{camera_id}/lpr/recognize", response_model=LPRReadResult)
async def recognize_plate(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Run a one-shot license plate recognition on a camera snapshot."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    await _enforce_camera_access(session, current_user, camera_id, "live")

    from app.modules.cameras.service import LPRService

    lpr_svc = LPRService(session)
    try:
        result = await lpr_svc.recognize_plate(camera_id, current_user.organization_id)  # type: ignore[arg-type]
        audit = AuditService(db=session)
        await audit.log(
            action=AuditAction.UPDATE,
            resource_type=ResourceType.CAMERA,
            resource_id=camera_id,
            organization_id=_record_org(current_user, camera),
            actor_id=current_user.id,
            extra_metadata={"action": "lpr_recognize"},
        )
        from datetime import datetime as dt

        return LPRReadResult(
            plate_text=result.get("plate", ""),
            confidence=result.get("confidence", 0.0),
            vehicle_type=result.get("vehicle_type"),
            camera_id=camera_id,
            camera_name=camera.name,
            timestamp=dt.now(UTC),
        )
    except CameraError as e:
        raise HTTPException(status_code=400, detail=reply_text(e))
    except Exception:
        logger.exception("LPR recognition failed for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="License plate recognition failed")


@lpr_router.get("/reads", response_model=LPRSearchResponse)
async def search_plate_reads(
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    plate: str | None = Query(None, min_length=1, max_length=20),
    camera_id: UUID | None = Query(None),
    start_time: datetime | None = Query(None),
    end_time: datetime | None = Query(None),
    limit: int = Query(50, ge=1, le=200),
) -> Any:
    """Search license plate reads across all cameras."""
    from app.modules.cameras.models import Camera, CameraEvent

    q = (
        select(CameraEvent, Camera.name.label("camera_name"))
        .join(Camera, CameraEvent.camera_id == Camera.id)
        .where(
            Camera.organization_id == current_user.organization_id,
            Camera.deleted_at.is_(None),
            CameraEvent.event_type == "license_plate",
            # R5 site-grant: a site-limited caller may only see plate reads from
            # cameras in granted sites. Fail-closed empty IN for zero grants;
            # no-op for super/org-admin.
            site_scope_filter(current_user, Camera.site_id),
            Camera.id.notin_(await _cameras_without(session, current_user, "live")),
        )
    )
    if plate:
        escaped_plate = plate.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        q = q.where(
            CameraEvent.metadata_json["plate"].astext.ilike(f"%{escaped_plate}%", escape="\\")
        )
    if camera_id:
        q = q.where(CameraEvent.camera_id == camera_id)
    if start_time:
        q = q.where(CameraEvent.timestamp >= start_time)
    if end_time:
        q = q.where(CameraEvent.timestamp <= end_time)
    q = q.order_by(CameraEvent.timestamp.desc()).limit(limit)
    result = await session.execute(q)
    rows = result.all()
    items = []
    for event, cam_name in rows:
        meta = event.metadata_json or {}
        items.append(
            LPRReadResult(
                plate_text=meta.get("plate", ""),
                confidence=meta.get("confidence", 0.0),
                vehicle_type=meta.get("vehicle_type"),
                region=meta.get("region"),
                camera_id=event.camera_id,
                camera_name=cam_name,
                timestamp=event.timestamp,
            )
        )
    return LPRSearchResponse(results=items, total=len(items))


# =============================================================================
# AI Scene Labeling
# =============================================================================


@router.post("/{camera_id}/scene/analyze", response_model=SceneLabelResponse)
async def analyze_scene(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Run AI scene analysis on a camera snapshot to generate labels."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    await _enforce_camera_access(session, current_user, camera_id, "configure")

    from app.modules.ai.governance import (
        LLM_REFUSALS,
        LLMBudgetExceededError,
        LLMGloballyDisabledError,
    )
    from app.modules.cameras.service import SceneLabelingService

    svc = SceneLabelingService(session)
    try:
        result = await svc.analyze_scene(camera_id, current_user.organization_id)  # type: ignore[arg-type]
        audit = AuditService(db=session)
        await audit.log(
            action=AuditAction.UPDATE,
            resource_type=ResourceType.CAMERA,
            resource_id=camera_id,
            organization_id=_record_org(current_user, camera),
            actor_id=current_user.id,
            extra_metadata={"action": "scene_analyze"},
        )
        return SceneLabelResponse(
            camera_id=camera_id,
            labels=result.get("labels", []),
            analyzed_at=result.get("analyzed_at"),
        )
    except LLM_REFUSALS as exc:
        # Refused by the AI switch, policy or budget, and no picture was taken (E517).
        # The chat answers with the same codes.
        codes = {LLMGloballyDisabledError: 503, LLMBudgetExceededError: 429}
        raise HTTPException(status_code=codes.get(type(exc), 403), detail=reply_text(exc)) from exc
    except Exception:
        logger.exception("Scene analysis failed for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Scene analysis failed")


@router.get("/{camera_id}/scene/labels", response_model=SceneLabelResponse)
async def get_scene_labels(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
) -> Any:
    """Get stored scene labels for a camera."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    scene_data = (camera.settings or {}).get("scene_labels", {})
    labels = scene_data.get("labels", [])
    analyzed_at = scene_data.get("analyzed_at")
    return SceneLabelResponse(
        camera_id=camera_id,
        labels=labels,
        analyzed_at=datetime.fromisoformat(analyzed_at) if analyzed_at else None,
    )


# =============================================================================
# PTZ Auto-tracking
# =============================================================================


@router.get("/{camera_id}/ptz/auto-tracking", response_model=PTZAutoTrackingResponse)
async def get_auto_tracking(
    camera_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.ptz"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get PTZ auto-tracking configuration."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    if not camera.has_ptz:
        raise HTTPException(
            status_code=501, detail="This camera does not offer PTZ auto-tracking (no PTZ)"
        )
    adapter, channel = await _get_adapter_for_camera(camera, session)
    try:
        data = await adapter.get_auto_tracking(channel=channel)
        if not data.get("supported"):
            # 501 when the camera says it has no auto-tracking, 502 when the read
            # failed (both were a 200 with supported=False)
            raise _camera_read_failed(data, "PTZ auto-tracking")
        return PTZAutoTrackingResponse(**data)
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to get auto-tracking for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to retrieve PTZ auto-tracking")
    finally:
        await _close_quietly(adapter)


@router.put("/{camera_id}/ptz/auto-tracking", response_model=PTZAutoTrackingResponse)
async def set_auto_tracking(
    camera_id: UUID,
    body: PTZAutoTrackingRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.manage_ptz"))],
    service: Annotated[CameraService, Depends(get_camera_service)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Configure PTZ auto-tracking."""
    try:
        camera = await service.get_camera(
            camera_id, organization_id=org_scope_or_platform(current_user)
        )
    except CameraNotFoundError:
        raise HTTPException(status_code=404, detail="Camera not found")
    assert_can_access_site(current_user, camera.site_id, detail="Camera not found")
    await _enforce_camera_access(session, current_user, camera_id, "configure")
    await _enforce_camera_access(session, current_user, camera_id, "ptz")
    if not camera.has_ptz:
        raise HTTPException(status_code=400, detail="Camera does not support PTZ")
    adapter, channel = await _get_adapter_for_camera(camera, session)

    async def _apply() -> dict[str, Any]:
        return await adapter.set_auto_tracking(
            channel=channel,
            enabled=body.enabled,
            duration=body.track_duration_sec,
            sensitivity=body.sensitivity,
            force=_API_WRITE_FORCE,
        )

    try:
        # Audit-only envelope (the setter takes kwargs, not a config dict, so a
        # shape-faithful rollback isn't available — before/after is still logged).
        result = await staged_camera_write(
            db=session,
            actor_id=current_user.id,
            organization_id=org_scope_or_platform(current_user),
            camera=camera,
            slot_key=await _camera_device_slot(camera, session),
            feature="auto_tracking",
            capture=lambda: adapter.get_auto_tracking(channel=channel),
            apply=_apply,
        )
        return PTZAutoTrackingResponse(**result)
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to set auto-tracking for camera %s", camera_id)
        raise HTTPException(status_code=502, detail="Failed to update auto-tracking")
    finally:
        await _close_quietly(adapter)


# =============================================================================
# Time Sync Drift Detection
# =============================================================================


@nvr_router.get("/health/time-drift", response_model=TimeDriftSummaryResponse)
async def get_time_drift_summary(
    current_user: Annotated[CurrentUser, Depends(require_permissions("cameras.view"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    threshold: int = Query(30, ge=1, le=3600),
) -> Any:
    """Check NVR time synchronization drift across all NVRs. ``unread`` names those whose
    clock is not known: they did not answer, or it is not read from their kind."""
    from dateutil.parser import parse as parse_dt  # type: ignore[import-untyped]

    from app.adapters.hikvision.adapter import HikvisionAdapter

    result = await session.execute(
        select(NVRModel)
        .where(
            NVRModel.organization_id == current_user.organization_id,
            NVRModel.deleted_at.is_(None),
            NVRModel.status == "online",
            # R5 site-grant: a site-limited caller must only probe NVRs in granted
            # sites (this endpoint actively connects to each NVR). Fail-closed
            # empty IN for zero grants; no-op for super/org-admin.
            site_scope_filter(current_user, NVRModel.site_id),
        )
        .limit(50)
    )
    nvrs = result.scalars().all()

    async def _check_nvr_drift(nvr: Any, threshold_seconds: int) -> TimeDriftEntry | None:
        """The clock of one NVR, with a timeout; None when it was not read."""
        # Skip NVRs that aren't Hikvision (only adapter that supports get_time_info), and
        # one that was added over ONVIF: its ISAPI did not answer then. One the polls read
        # over ISAPI is asked under any name (E1198): skipped, its clock would look right.
        kind = (nvr.device_type or "").strip().lower()
        named = recorder_adapter_vendor(nvr) == "hikvision" and kind != "onvif"
        if not (named or (kind and polled_over_isapi(nvr))):
            return None
        if not nvr.username or not nvr.password_encrypted:
            return None
        try:
            address = await _pinned_camera_address(nvr.ip_address)
        except HTTPException:
            logger.debug("Time drift check skipped for NVR %s: its host is refused", nvr.id)
            return None
        password = decrypt_credential(nvr.password_encrypted)
        adapter = HikvisionAdapter(
            host=address,
            username=nvr.username,
            password=password,
            port=nvr.port,
        )
        try:
            await asyncio.wait_for(adapter.connect(), timeout=10.0)
            time_info = await asyncio.wait_for(adapter.get_time_info(), timeout=10.0)
            # At its own answer: taken once before all of them, the time a recorder waited
            # for its turn read as drift (E1477).
            server_now = datetime.now(UTC)
            device_time_str = time_info.get("device_time", "")
            if not device_time_str:
                return None
            device_time = parse_dt(device_time_str)
            if device_time.tzinfo is None:
                device_time = device_time.replace(tzinfo=UTC)
            drift = abs((device_time - server_now).total_seconds())
            severity: Literal["normal", "warning", "critical"] = "normal"
            if drift > threshold_seconds * 3:
                severity = "critical"
            elif drift > threshold_seconds:
                severity = "warning"
            return TimeDriftEntry(
                nvr_id=nvr.id,
                nvr_name=nvr.name,
                drift_seconds=round(drift, 1),
                device_time=device_time_str,
                server_time=server_now.isoformat(),
                severity=severity,
            )
        except Exception:
            logger.debug("Time drift check failed for NVR %s", nvr.id)
        finally:
            with contextlib.suppress(Exception):
                await adapter.disconnect()
        return None

    sem = asyncio.Semaphore(10)

    async def bounded_check(nvr: Any) -> Any:
        async with sem:
            return await _check_nvr_drift(nvr, threshold)

    results = await asyncio.gather(
        *[bounded_check(n) for n in nvrs],
        return_exceptions=True,
    )
    read = [r for r in results if isinstance(r, TimeDriftEntry)]
    drifted = [entry for entry in read if entry.severity != "normal"]
    known = {entry.nvr_id for entry in read}

    return TimeDriftSummaryResponse(
        threshold_seconds=threshold,
        total_nvrs=len(nvrs),
        drifted_count=len(drifted),
        drifted=drifted,
        unread=[NVRRef(id=nvr.id, name=nvr.name) for nvr in nvrs if nvr.id not in known],
    )
