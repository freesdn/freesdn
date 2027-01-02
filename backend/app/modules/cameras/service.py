# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Cameras Module Service
====================================

Business logic for camera management and streaming.
"""

import asyncio
import base64
import contextlib
import hashlib
import hmac
import inspect
import json
import logging
import os
import random
import re
import shutil
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, ClassVar
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from uuid import UUID, uuid4

from fastapi import HTTPException
from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.apply_context import (
    is_ptz_stop,
    refuse_live_action_in_read_only,
    refuse_live_action_now,
)
from app.adapters.exceptions import (
    AdapterAuthenticationError,
    AdapterConnectionError,
    AdapterReadOnlyError,
    FootageNotYetRecordedError,
)
from app.adapters.recorder_clock import RecorderClock, read_recorder_clock
from app.core.crypto import decrypt_credential
from app.core.device_slot import host_slot_key, normalize_host
from app.core.events import Event, EventCategory, EventPriority, get_event_bus
from app.core.owned_child import owned_child_command
from app.core.url_host import url_host
from app.modules.cameras.host_guard import CameraHostRefused, refuse_a_public_camera_host
from app.modules.cameras.ptz import (
    PTZ_TYPE,
    keep_ptz_controls,
    set_by_hand,
    use_ptz_controls,
)
from app.modules.cameras.ptz_limit import after_ptz_command, before_ptz_command
from app.services.site_contents import hold_live_site

logger = logging.getLogger(__name__)

#: The RTSP default, what a camera's ``port`` holds when none was entered.
_RTSP_PORT = 554

#: The length of the columns a camera's stream and snapshot addresses are stored in.
_ADDRESS_LENGTH = 500

#: What a camera is stored with of the addresses its device reports.
_ADDRESS_FIELDS = ("rtsp_main_stream", "rtsp_sub_stream", "snapshot_url")
#: How long a recorder is asked for those of its cameras, and until when after the request
#: began: the web server in front waits 60 s for the whole answer.
_ADDRESSES_SECONDS = 30.0
_ASKED_UNTIL_SECONDS = 45.0

#: Serial numbers a maker left as they were, beside those of one character ("0000").
_FILLER_SERIALS = frozenset(
    {
        "none",
        "null",
        "n/a",
        "unknown",
        "not specified",
        "default string",
        "serial number",
        "serialnumber",
        "123456",
        "12345678",
        "123456789",
        "1234567890",
        "0123456789",
    }
)


# =============================================================================
# Status transitions
# =============================================================================


def camera_status_event(camera: Any, previous_status: str | None) -> Event | None:
    """The event a change from ``previous_status`` to ``camera.status`` publishes.

    Going offline (or to error) publishes ``camera.status.offline``; coming back
    from offline or error to online or recording publishes
    ``camera.status.online``. Other changes (unknown to online, for one) publish
    nothing. Shared by the status endpoint and the NVR health poll so webhooks
    and alert rules see one event shape.
    """
    status = camera.status
    if previous_status == status:
        return None
    org = str(camera.organization_id) if camera.organization_id else None
    payload = {
        "camera_id": str(camera.id),
        "camera_name": camera.name,
        "site_id": str(camera.site_id) if camera.site_id else None,
        "organization_id": org,
        "previous_status": previous_status,
        "new_status": status,
        "location": getattr(camera, "location", None),
    }
    if status in ("offline", "error"):
        return Event(
            event_type="camera.status.offline",
            category=EventCategory.DEVICE,
            priority=EventPriority.HIGH,
            payload=payload,
            organization_id=org,
        )
    if previous_status in ("offline", "error") and status in ("online", "recording"):
        return Event(
            event_type="camera.status.online",
            category=EventCategory.DEVICE,
            priority=EventPriority.NORMAL,
            payload=payload,
            organization_id=org,
        )
    return None


async def publish_camera_status_change(camera: Any, previous_status: str | None) -> None:
    """Publish the event for a committed camera status change, if it has one."""
    event = camera_status_event(camera, previous_status)
    if event is None:
        return
    try:
        await get_event_bus().publish(event)
        logger.info(
            "Camera %s (%s) went from %s to %s",
            camera.name,
            camera.id,
            previous_status,
            camera.status,
        )
    except Exception:
        logger.exception("Failed to publish camera status event for %s", camera.id)


# =============================================================================
# Exceptions
# =============================================================================


class CameraError(Exception):
    """Base camera error."""

    pass


class CameraAlreadyImported(CameraError):
    """A camera that FreeSDN already has."""


class CameraLoginWouldMove(CameraError):
    """A camera's address changed without its password: the stored one is not sent there."""


class NVRLoginWouldMove(CameraError):
    """An NVR's address changed without its password: the stored one is not sent there."""


class StreamError(CameraError):
    """Streaming error."""

    pass


class RecordingError(CameraError):
    """Recording error."""

    pass


class RecordingNotFoundError(RecordingError):
    """A recording does not exist, or is not visible to this caller.

    Distinct from the generic RecordingError, which also covers real
    failures: mapping that whole class to 404 would hide them. Mirrors
    CameraNotFoundError, which exists for the same reason.
    """

    pass


class CameraNotFoundError(CameraError):
    """Camera not found."""

    def __init__(self, camera_id: UUID):
        super().__init__(f"Camera not found: {camera_id}")


def _sanitize_url(url: str) -> str:
    """Strip credentials from URLs for safe logging."""
    return re.sub(r"://[^@]+@", "://***:***@", url)


def _validate_url_not_internal(url: str, label: str = "URL") -> None:
    """Block requests to private/internal networks (SSRF prevention)."""
    import ipaddress
    from urllib.parse import urlparse

    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    if hostname.lower() in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
        raise CameraError(f"{label} must not target localhost")
    try:
        ip = ipaddress.ip_address(hostname)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            raise CameraError(f"{label} must not target private networks")
    except ValueError:
        pass  # Domain name — allow


# =============================================================================
# Camera Service
# =============================================================================


class CameraService:
    """Service for camera management."""

    def __init__(self, db: AsyncSession):
        self.db = db

    def _base_camera_filter(
        self,
        site_id: UUID | None = None,
        nvr_id: UUID | None = None,
        status: str | None = None,
        organization_id: UUID | None = None,
        accessible_site_ids: set[UUID] | None = None,
        search: str | None = None,
        vendor: str | None = None,
    ) -> Any:
        """Build reusable WHERE clause for camera listing."""
        from sqlalchemy import or_

        from app.modules.cameras.models import Camera

        query = select(Camera).where(Camera.deleted_at.is_(None))
        if organization_id:
            query = query.where(Camera.organization_id == organization_id)
        if site_id:
            query = query.where(Camera.site_id == site_id)
        if nvr_id:
            query = query.where(Camera.nvr_id == nvr_id)
        if status:
            query = query.where(Camera.status == status)
        if vendor:
            query = query.where(Camera.vendor == vendor)
        if search:
            # Case-insensitive substring match across the user-facing identity
            # fields. INJ-02: escape LIKE metacharacters (%/_/\) in the
            # user-supplied term so a caller can't inject a wildcard that scans
            # the whole table (DoS) or alters the match.
            from app.core.security_utils import escape_like

            term = f"%{escape_like(search.strip())}%"
            query = query.where(
                or_(
                    Camera.name.ilike(term, escape="\\"),
                    Camera.ip_address.ilike(term, escape="\\"),
                    Camera.location.ilike(term, escape="\\"),
                    Camera.vendor.ilike(term, escape="\\"),
                    Camera.model.ilike(term, escape="\\"),
                )
            )
        # site-limited callers only list cameras in granted sites.
        if accessible_site_ids is not None:
            query = query.where(Camera.site_id.in_(accessible_site_ids))
        return query

    _MAX_LIST_LIMIT = 500

    async def list_cameras(
        self,
        site_id: UUID | None = None,
        nvr_id: UUID | None = None,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
        organization_id: UUID | None = None,
        accessible_site_ids: set[UUID] | None = None,
        search: str | None = None,
        vendor: str | None = None,
    ) -> list[Any]:
        """List cameras with optional filters."""
        limit = max(1, min(limit, self._MAX_LIST_LIMIT))
        offset = max(0, offset)
        query = self._base_camera_filter(
            site_id,
            nvr_id,
            status,
            organization_id,
            accessible_site_ids,
            search=search,
            vendor=vendor,
        )
        query = query.order_by("name").limit(limit).offset(offset)
        result = await self.db.execute(query)
        return list(result.scalars().all())

    async def attach_nvr_refs(self, cameras: list[Any]) -> list[Any]:
        """Resolve each camera's parent NVR in a single batched query (no N+1).

        ``Camera.nvr`` is ``lazy="raise"`` so it can't be dereferenced during
        serialization. This collects the distinct ``nvr_id`` values across the
        page, fetches the matching NVR rows in one query, and populates the
        ``nvr`` relationship via ``set_committed_value`` — which marks it as
        already-loaded WITHOUT issuing a lazy load or flagging the instance
        dirty — so ``CameraResponse.nvr`` (from_attributes) can read id+name.
        Cameras with no NVR (or whose NVR was soft-deleted) get ``nvr = None``.
        """
        from sqlalchemy.orm.attributes import set_committed_value

        from app.modules.cameras.models import NVR

        nvr_ids = {c.nvr_id for c in cameras if getattr(c, "nvr_id", None) is not None}
        nvr_by_id: dict[UUID, Any] = {}
        if nvr_ids:
            rows = await self.db.execute(
                select(NVR).where(NVR.id.in_(nvr_ids), NVR.deleted_at.is_(None))
            )
            nvr_by_id = {nvr.id: nvr for nvr in rows.scalars().all()}
        for c in cameras:
            nid = getattr(c, "nvr_id", None)
            set_committed_value(c, "nvr", nvr_by_id.get(nid) if nid is not None else None)
        return cameras

    async def count_cameras(
        self,
        site_id: UUID | None = None,
        nvr_id: UUID | None = None,
        status: str | None = None,
        organization_id: UUID | None = None,
        accessible_site_ids: set[UUID] | None = None,
        search: str | None = None,
        vendor: str | None = None,
    ) -> int:
        """Return total count for pagination (separate lightweight query).

        Reuses ``_base_camera_filter`` so the count always matches the list under
        the same filters (search/vendor/status/site/nvr).
        """
        base = self._base_camera_filter(
            site_id,
            nvr_id,
            status,
            organization_id,
            accessible_site_ids,
            search=search,
            vendor=vendor,
        )
        q = select(func.count()).select_from(base.subquery())
        result = await self.db.execute(q)
        return result.scalar() or 0

    async def get_fleet_bandwidth(
        self,
        organization_id: UUID | None = None,
        accessible_site_ids: set[UUID] | list[UUID] | None = None,
    ) -> tuple[float, float]:
        """Aggregate the latest health snapshot per ONLINE camera.

        Returns ``(avg_bitrate_kbps, total_bandwidth_kbps)`` over the most-recent
        ``CameraHealthSnapshot.bitrate_kbps`` per online camera. Cameras with no
        snapshot (or a NULL bitrate) are excluded from both the average and the
        sum — an empty fleet yields ``(0.0, 0.0)`` rather than dividing by zero.

        ``accessible_site_ids``: when non-None (site-limited caller), the
        aggregate only spans cameras in granted sites; an empty set is
        fail-closed (``(0.0, 0.0)``) so the fleet bandwidth never sums sibling
        sites (R5 cameras site-grant).
        """
        from app.modules.cameras.models import Camera, CameraHealthSnapshot

        # Latest captured_at per camera (subquery), then join back to pull that
        # row's bitrate. Scope to the org's ONLINE cameras only.
        latest = (
            select(
                CameraHealthSnapshot.camera_id.label("camera_id"),
                func.max(CameraHealthSnapshot.captured_at).label("max_ts"),
            )
            .join(Camera, Camera.id == CameraHealthSnapshot.camera_id)
            .where(
                Camera.deleted_at.is_(None),
                Camera.status == "online",
            )
        )
        if organization_id:
            latest = latest.where(CameraHealthSnapshot.organization_id == organization_id)
        if accessible_site_ids is not None:
            latest = latest.where(Camera.site_id.in_(list(accessible_site_ids)))
        latest_rows = latest.group_by(CameraHealthSnapshot.camera_id).subquery()

        q = (
            select(CameraHealthSnapshot.bitrate_kbps)
            .join(
                latest_rows,
                (CameraHealthSnapshot.camera_id == latest_rows.c.camera_id)
                & (CameraHealthSnapshot.captured_at == latest_rows.c.max_ts),
            )
            .where(CameraHealthSnapshot.bitrate_kbps.isnot(None))
        )
        result = await self.db.execute(q)
        bitrates = [int(b) for b in result.scalars().all() if b is not None]
        if not bitrates:
            return 0.0, 0.0
        total = float(sum(bitrates))
        return total / len(bitrates), total

    async def get_camera(
        self,
        camera_id: UUID,
        organization_id: UUID | None = None,
    ) -> Any:
        """Get a camera by ID, scoped to organization."""
        from app.modules.cameras.models import Camera

        q = select(Camera).where(
            Camera.id == camera_id,
            Camera.deleted_at.is_(None),
        )
        if organization_id:
            q = q.where(Camera.organization_id == organization_id)
        result = await self.db.execute(q)
        camera = result.scalar_one_or_none()

        if not camera:
            raise CameraNotFoundError(camera_id)

        return camera

    async def create_camera(self, data: dict[str, Any]) -> Any:
        """Create a new camera."""
        from app.modules.cameras.models import Camera

        await hold_live_site(self.db, data.get("site_id"))
        if data.get("has_ptz") is not None:
            data = {**data, "settings": set_by_hand(data.get("settings"))}
        elif data.get("camera_type") == PTZ_TYPE:
            # The add dialog's "PTZ camera" is all it says about it (E1811).
            data = {**data, "has_ptz": True}
        camera = Camera(**data)
        _default_device_type(camera)
        self.db.add(camera)
        await self.db.commit()
        await self.db.refresh(camera)

        return camera

    async def update_camera(
        self, camera_id: UUID, data: dict[str, Any], *, organization_id: UUID | None = None
    ) -> Any:
        """Update a camera."""
        camera = await self.get_camera(camera_id, organization_id=organization_id)

        # The stored login goes only to the address it was given for, as a recorder's does
        # (``update_nvr``, E168). ``web_port`` is another port of the same device.
        new_host = data.get("ip_address") or camera.ip_address
        old_port = int(camera.port or 0)
        moved = int(data.get("port") or old_port) != old_port or (
            normalize_host(new_host or "") != normalize_host(camera.ip_address or "")
        )
        if moved and camera.password_encrypted and not data.get("password_encrypted"):
            raise CameraLoginWouldMove(
                "Changing this camera's address or port needs its password again in the same "
                "request; a stored password is never sent to a new address."
            )
        old_host, old_web_port = camera.ip_address or "", camera_web_port(camera, None)
        if data.get("has_ptz") is not None:
            # As they are stored now: the settings are written back whole (E396), and a value
            # that is the one read before is not written at all.
            await self.db.refresh(
                camera, ["settings", "has_ptz"], with_for_update={"key_share": True}
            )
            data = {**data, "settings": set_by_hand(data.get("settings", camera.settings))}
        elif data.get("camera_type") == PTZ_TYPE != camera.camera_type:
            data = {**data, "has_ptz": True}

        # Allowlist of fields that may be updated
        _ALLOWED = {
            "name",
            "description",
            "ip_address",
            "port",
            "web_port",
            "camera_type",
            "rtsp_main_stream",
            "rtsp_sub_stream",
            "has_ptz",
            "has_audio",
            "location",
            "floor",
            "status",
            "password_encrypted",
            "username",
            "vendor",
            "model",
            "firmware_version",
            "device_type",
            "motion_detection_enabled",
            "settings",
            "snapshot_url",
        }
        for key, value in data.items():
            if key in _ALLOWED and hasattr(camera, key):
                if key in ("port", "web_port") and value is not None:
                    value = int(value)
                    if not (1 <= value <= 65535):
                        raise CameraError("Port must be between 1 and 65535")
                setattr(camera, key, value)
        _default_device_type(camera)
        web_ports = (old_web_port, camera_web_port(camera, None))
        if camera.nvr_id is None and (moved or web_ports[0] != web_ports[1]):
            # Its own addresses go with it, as those of a recorder's cameras do: left at
            # the old host, live view opened that without the login (E1475, E1510). One
            # given in this request is taken as it is. ``port`` is its RTSP port.
            rtsp_ports = (old_port, int(camera.port or 0))
            for field, ports in (
                ("rtsp_main_stream", rtsp_ports),
                ("rtsp_sub_stream", rtsp_ports),
                ("snapshot_url", web_ports),
            ):
                if not data.get(field):
                    url = _url_at_new_host(
                        getattr(camera, field), old_host, camera.ip_address, ports
                    )
                    setattr(camera, field, url)

        await self.db.commit()
        await self.db.refresh(camera)

        return camera

    async def delete_camera(self, camera_id: UUID, *, organization_id: UUID | None = None) -> bool:
        """Soft delete a camera."""
        camera = await self.get_camera(camera_id, organization_id=organization_id)
        camera.deleted_at = datetime.now(UTC)
        await self.db.commit()
        return True

    _VALID_STATUSES = frozenset(
        {"online", "offline", "recording", "error", "unknown", "maintenance"}
    )

    async def update_camera_status(
        self,
        camera_id: UUID,
        status: str,
        last_seen: datetime | None = None,
        organization_id: UUID | None = None,
    ) -> None:
        """Update camera status and publish events on status transitions."""
        if status not in self._VALID_STATUSES:
            raise CameraError(f"Invalid camera status: {status}")
        camera = await self.get_camera(camera_id, organization_id=organization_id)
        previous_status = camera.status
        camera.status = status
        camera.last_seen = last_seen or datetime.now(UTC)
        await self.db.commit()

        # Publish event on status transitions
        await publish_camera_status_change(camera, previous_status)

    async def get_camera_stats(
        self,
        site_id: UUID | None = None,
        organization_id: UUID | None = None,
        accessible_site_ids: set[UUID] | list[UUID] | None = None,
    ) -> dict[str, int | None]:
        """Get camera statistics scoped to organization.

        ``accessible_site_ids``: when non-None (site-limited caller), the
        aggregate counts only span cameras in granted sites; an empty set is
        fail-closed (zero counts) so a site-limited user never sees org-wide
        totals spanning sibling sites (R5 cameras site-grant).
        """
        from app.modules.cameras.models import Camera, CameraStatus

        query = select(Camera.status, func.count(Camera.id)).where(Camera.deleted_at.is_(None))
        if organization_id:
            query = query.where(Camera.organization_id == organization_id)

        if site_id:
            query = query.where(Camera.site_id == site_id)

        if accessible_site_ids is not None:
            query = query.where(Camera.site_id.in_(list(accessible_site_ids)))

        query = query.group_by(Camera.status)

        result = await self.db.execute(query)
        stats: dict[str, int] = dict(result.all())

        return {
            "total": sum(stats.values()),
            "online": stats.get(CameraStatus.ONLINE.value, 0),
            "offline": stats.get(CameraStatus.OFFLINE.value, 0),
            # No sync path reads recording state from a recorder (status is
            # online/offline, is_recording is never set): say so, not 0.
            "recording": None,
            "error": stats.get(CameraStatus.ERROR.value, 0),
        }


def _default_device_type(camera: Any) -> None:
    """A camera saved with a Hikvision vendor and no type gets the type "hikvision".

    The camera page's Hikvision tabs (image, clock and the other ISAPI settings) and the
    PTZ paths key on ``device_type``; the add dialog sets it from its probe, a camera made
    through the API carried none (both lab cameras, 2026-12-08), while the camera API
    already treats the vendor as Hikvision (``_is_hikvision_camera``).
    """
    vendor = (getattr(camera, "vendor", None) or "").lower()
    if not getattr(camera, "device_type", None) and "hikvision" in vendor:
        camera.device_type = "hikvision"


#: The port an address that names none is opened on.
_DEFAULT_PORTS = {"rtsp": 554, "rtsps": 322, "http": 80, "https": 443}


def _url_at_new_host(
    url: str | None, old_host: str, new_host: str, ports: tuple[int, int] | None = None
) -> str | None:
    """``url`` with ``new_host`` where it named ``old_host``; any other URL as it was.

    ``ports`` is the old and new port of what the URL is for: the device's web port, or the
    RTSP port of a camera without a recorder. A URL on another port keeps that one. A URL
    with a login typed into it stays: that login was given for the old address.
    """
    if not url:
        return url
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return url
    if "@" in parts.netloc or normalize_host(parts.hostname) != normalize_host(old_host):
        return url
    if ports is not None and ports[0] != ports[1]:
        if (port or _DEFAULT_PORTS.get(parts.scheme.lower())) == ports[0]:
            port = ports[1]
    host = url_host(new_host)
    return urlunsplit(parts._replace(netloc=f"{host}:{port}" if port else host))


def _without_url_login(url: str) -> str:
    """``url`` without a login in it: the stored login is added when it is opened."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    return urlunsplit(parts._replace(netloc=parts.netloc.rpartition("@")[2]))


def _hikvision_addresses(host: str, web_port: int, channel: int) -> dict[str, str | None]:
    """The fixed stream and snapshot addresses of a Hikvision channel. Without a login:
    the stored one is added when a stream is opened."""
    rtsp = f"rtsp://{url_host(host)}:554/Streaming/Channels"
    web = f"http://{url_host(host)}:{web_port}/ISAPI/Streaming/channels"
    return {
        "rtsp_main_stream": f"{rtsp}/{channel * 100 + 1}",
        "rtsp_sub_stream": f"{rtsp}/{channel * 100 + 2}",
        "snapshot_url": f"{web}/{channel * 100 + 1}/picture",
    }


def _own_serial(serial: str | None) -> str:
    """``serial`` where it tells one device from another, "" where the maker left a filler:
    the second camera reporting "0000" counted as imported already."""
    text = (serial or "").strip()
    characters = {c for c in text.lower() if c.isalnum()}
    return "" if len(characters) < 2 or text.lower() in _FILLER_SERIALS else text


def _own_mac(info: dict[str, Any]) -> str:
    """The device's MAC address, its 12 digits; "" for none, or 00:00:00:00:00:00."""
    mac = "".join(c for c in str(info.get("mac_address") or "").lower() if c in "0123456789abcdef")
    return mac if len(mac) == 12 and len(set(mac)) > 1 else ""


def _stored_mac(model: Any) -> Any:
    """The digits of a stored MAC address, however it was typed in."""
    return func.lower(
        func.regexp_replace(func.coalesce(model.mac_address, ""), "[^0-9A-Fa-f]", "", "g")
    )


def _stored_as(
    model: Any, site_id: UUID, info: dict[str, Any], host: str, port: int
) -> tuple[Any, tuple[Any, ...]]:
    """What tells the stored row of a device without a serial number of its own: its MAC
    address, or the address and port it is reached at, at this site (E621). And the order
    that puts the best one first: by the MAC address, then the same port (of several devices
    on a computer that moved, the one asked for), then the same address.

    One computer can be several devices, each on a port of its own (recorder software, an
    ONVIF bridge, an encoder): the same MAC address at the same host on another port is
    another one. And two MAC addresses are two devices, also at one address."""
    # A camera's own web port; from before 27.01 it is in ``port``.
    reached = (
        func.coalesce(model.web_port, model.port) if hasattr(model, "web_port") else model.port
    )
    here = and_(model.site_id == site_id, model.ip_address == host, reached == port)
    mac, stored = _own_mac(info), _stored_mac(model)
    if not mac:
        return here, (here.desc(),)
    # The RTSP port says nothing of the web port: a camera added by hand has only that one.
    elsewhere = or_(model.ip_address.is_distinct_from(host), reached == _RTSP_PORT)
    same = and_(stored == mac, or_(elsewhere, reached == port))
    unknown = or_(func.length(stored) != 12, stored.regexp_match(r"^(.)\1*$"))
    first = (same, reached == port, model.ip_address == host)
    # Unknown sorts before true.
    return or_(same, and_(here, unknown)), tuple(func.coalesce(b, False).desc() for b in first)


def _storable(url: str | None) -> str | None:
    """``url``, None for one longer than its column: storing that failed the whole import."""
    return url if url and len(url) <= _ADDRESS_LENGTH else None


async def _add_reported_addresses(
    adapter: Any, channels: list[dict[str, Any]], missing: Mapping[int, list[str]], began: float
) -> None:
    """Put into ``channels`` the addresses an ONVIF recorder reports for them, while there is
    time in a request that ``began`` then. ``missing`` names those a stored camera lacks: one
    that lacks none is not asked for, and one that is not in it is new and lacks all.

    One after another: the calls of one ONVIF client share the object that signs them, which
    keeps the time of the call it is signing. Two at once took each other's.
    """
    if not hasattr(adapter, "reported_addresses"):
        return
    clock = asyncio.get_running_loop().time
    end = min(clock() + _ADDRESSES_SECONDS, began + _ASKED_UNTIL_SECONDS)
    lacks = {n: missing.get(n, _ADDRESS_FIELDS) for n in (ch["channel_id"] for ch in channels)}
    # Those that lack the most first, and equals in another order each time: in the same one,
    # a channel that never answers took the time of those behind it at every sync.
    order = random.sample(list(lacks), len(lacks))
    order.sort(key=lambda channel: len(lacks[channel]), reverse=True)
    found: dict[int, dict[str, str | None]] = {}
    for channel in order:
        if not lacks[channel] or clock() >= end:
            break
        with contextlib.suppress(Exception):  # it costs only this camera its addresses
            found[channel] = await adapter.reported_addresses(channel, lacks[channel], until=end)
    for ch in channels:
        # Empty, never left out: without the key they would be Hikvision's.
        ch["addresses"] = found.get(ch["channel_id"], {})


def _missing_addresses(camera: Any, host: str, web_port: int) -> list[str]:
    """Which of the camera's addresses are missing, or Hikvision's from an import before
    E525: what a sync asks an ONVIF recorder for."""
    return [
        field
        for field, guess in _hikvision_addresses(host, web_port, camera.channel_id).items()
        if getattr(camera, field, None) in (None, "", guess)
    ]


def _channel_addresses(
    ch: dict[str, Any], host: str, web_port: int, reached_at: str | None = None
) -> dict[str, str | None]:
    """The addresses stored with a camera of a recorder.

    An ONVIF recorder's channel has the ones it reported, None for one it did not: it got
    Hikvision's, and its live video failed (E525). ``reached_at`` is the checked address
    the recorder was asked at; what is stored names its ``host``.
    """
    own = ch.get("addresses")
    if own is None:
        return _hikvision_addresses(host, web_port, ch["channel_id"])
    return {
        field: _storable(_url_at_new_host(url, reached_at or host, host))
        for field, url in own.items()
    }


def camera_web_port(camera: Any, nvr: Any | None, vendor: str | None = None) -> int:
    """The port of the web API FreeSDN calls for ``camera`` (Hikvision ISAPI, ONVIF).

    An NVR's ``port`` is its web port, and a camera behind an NVR is reached through it.
    A standalone camera's ``port`` is its RTSP port (default 554; its stream URL is built
    from it); its web port is ``web_port`` when that is set. Without it (cameras added
    before 27.01), a Hikvision camera's ISAPI is reached on 80 and other vendors keep the
    stored port, as before. ``vendor`` is the adapter the caller builds; left out, the
    camera's own vendor decides (matched the way ``_create_camera_adapter`` does).
    """
    if nvr is not None:
        return int(nvr.port or 80)
    web_port = getattr(camera, "web_port", None)
    if isinstance(web_port, int) and not isinstance(web_port, bool) and 1 <= web_port <= 65535:
        return web_port
    chosen = vendor if vendor is not None else getattr(camera, "vendor", None)
    if (chosen or "").lower().strip() == "hikvision":
        return 80
    return int(getattr(camera, "port", None) or 80)


#: Ports of a web interface, not of RTSP: a camera imported before 27.01 has the one it was
#: imported on in ``port``, and no ``web_port``.
_WEB_PORTS = frozenset({80, 443, 8000, 8080, 8443})


def known_rtsp_port(camera: Any, device_host: str | None) -> int:
    """The port to open an RTSP address on that FreeSDN makes up for ``camera``, live or
    recorded. ``device_host`` is the stored host of the device it is reached at (its
    recorder, or the camera).

    It was 554 also for a device that is known to have another one (E1528): the stream
    addresses the device gave name it, and a camera without a recorder has it in ``port``.
    """
    for name in ("rtsp_main_stream", "rtsp_sub_stream"):
        stored = getattr(camera, name, None)
        if not isinstance(stored, str):
            continue
        try:
            parts = urlsplit(stored)
            port = parts.port
        except ValueError:
            continue
        if (
            port
            and parts.scheme.lower() == "rtsp"
            and device_host
            and normalize_host(parts.hostname) == normalize_host(device_host)
        ):
            return port
    port = getattr(camera, "port", None)
    if (
        getattr(camera, "nvr_id", None) is None
        and isinstance(port, int)
        and 1 <= port <= 65535
        and (getattr(camera, "web_port", None) is not None or port not in _WEB_PORTS)
    ):
        return port
    return _RTSP_PORT


def recorder_adapter_vendor(nvr: Any | None) -> str | None:
    """The vendor whose adapter a recorder is asked with; None when its row names none.

    Any spelling with Hikvision's name in it is Hikvision's (E1198). The device type is not
    looked at: "hikvision" is also the type of every recorder saved without one, so a
    recorder without a vendor may well be an ONVIF one.
    """
    vendor = str(getattr(nvr, "vendor", None) or "").strip()
    return "hikvision" if "hikvision" in vendor.lower() else vendor or None


#: Makers under whose name Hikvision's recorders are sold as well.
_ALSO_HIKVISION = frozenset({"hikvision", "annke", "honeywell", "lorex"})


def polled_over_isapi(nvr: Any) -> bool:
    """Whether the periodic tasks read a recorder, which they do over Hikvision's API only.

    Its type says so, or says nothing. "hikvision" is also the type of a recorder saved
    without one, so one that names a maker FreeSDN knows for another API is left out. Any
    other name is read: many recorders under another name are Hikvision's (E1198).
    """
    from app.adapters.onvif.discovery import _KNOWN_VENDORS

    if str(getattr(nvr, "device_type", None) or "hikvision").strip().lower() != "hikvision":
        return False
    others = ({maker.lower() for maker in _KNOWN_VENDORS} - _ALSO_HIKVISION) | {"unifi"}
    # "Honeywell (Dahua)" is another maker's; one that names Hikvision too is Hikvision's, as
    # on the recorder's page (E1270).
    return recorder_adapter_vendor(nvr) == "hikvision" or not _names_one_of(nvr, others)


def footage_adapter_vendor(nvr: Any | None) -> str | None:
    """As ``recorder_adapter_vendor``, for what a recorder has recorded.

    Only Hikvision's API finds that by time. A recorder under another name that the polls
    read over it is asked there too: over ONVIF its cameras had no timeline (E1270).
    """
    vendor = recorder_adapter_vendor(nvr)
    return "hikvision" if vendor and polled_over_isapi(nvr) else vendor


def _names_one_of(nvr: Any, makers: Iterable[str]) -> bool:
    vendor = str(getattr(nvr, "vendor", None) or "").lower()
    return any(
        re.search(rf"(?<![a-z0-9]){re.escape(maker)}(?![a-z0-9])", vendor) for maker in makers
    )


def may_export_footage(nvr: Any) -> bool:
    """Whether a hold tries this recorder. Only Hikvision's adapter exports, and any other
    recorder got its requests and the login (E1198). One without a vendor, or whose vendor
    and type disagree, is still tried: a hold given up loses footage. "ONVIF" is no maker:
    the import stores it for any recorder it reached that way, also for a Hikvision that
    missed its own sign-in. The same goes for the names Hikvision's are sold under (E1270).
    """
    named = str(getattr(nvr, "vendor", None) or "").strip().lower()
    return (
        named in ("", "onvif")
        or "hikvision" in f"{named} {nvr.device_type}".lower()
        or _names_one_of(nvr, _ALSO_HIKVISION)
    )


# =============================================================================
# Stream Service
# =============================================================================


class StreamService:
    """Service for camera streaming."""

    def __init__(self, db: AsyncSession):
        self.db = db

    async def get_stream_url(
        self,
        camera_id: UUID,
        stream_type: str = "main",
        protocol: str = "rtsp",
        *,
        organization_id: UUID | None = None,
        accessible_site_ids: set[UUID] | None = None,
    ) -> str:
        """
        Get streaming URL for a camera.

        Args:
            camera_id: Camera ID
            stream_type: "main" or "sub" stream
            protocol: "rtsp", "hls", or "webrtc"
            organization_id: Scope to organization (tenant isolation)

        Returns:
            Stream URL
        """
        from app.modules.cameras.models import Camera

        q = select(Camera).where(
            Camera.id == camera_id,
            Camera.deleted_at.is_(None),
        )
        if organization_id:
            q = q.where(Camera.organization_id == organization_id)
        result = await self.db.execute(q)
        camera = result.scalar_one_or_none()

        if not camera:
            raise CameraNotFoundError(camera_id)

        # a site-limited user must not obtain a stream URL
        # (with decrypted RTSP credentials) for a camera in a non-granted site.
        if accessible_site_ids is not None and camera.site_id not in accessible_site_ids:
            raise CameraNotFoundError(camera_id)

        # Return direct RTSP URL with credentials injected at runtime
        if protocol == "rtsp":
            url = camera.rtsp_main_stream
            if stream_type == "sub" and camera.rtsp_sub_stream:
                url = camera.rtsp_sub_stream
            if not url:
                url = f"rtsp://{url_host(camera.ip_address)}:{camera.port}/stream"
            # Inject credentials into URL at runtime (never stored in DB), and
            # only into a URL on the camera's own stored host: a stored stream
            # URL naming any other host is returned without the login. A URL
            # that carries the login names the checked address, not the stored
            # name, so whoever opens it cannot be sent elsewhere by resolving
            # that name again after the check (DNS rebinding).
            from urllib.parse import urlsplit, urlunsplit

            from app.core.device_slot import normalize_host

            try:
                parts = urlsplit(url)
                stored_name = normalize_host(parts.hostname)
                url_port = parts.port
            except ValueError:
                stored_name = None
            own_host = stored_name is not None and stored_name == normalize_host(camera.ip_address)
            if getattr(camera, "nvr_id", None) is not None:
                # A channel imported from a recorder holds the login copied
                # from the recorder at import, whatever the recorder's account
                # is now, and that login opens every camera on the recorder:
                # it is never put in a link (found in review of 26.11.3;
                # comparing with the recorder's current login missed an
                # account change).
                own_host = False
            if stored_name is not None and "@" in parts.netloc:
                # A login stored inside the URL itself (an import, or one typed
                # in) is never handed out: for a recorder's channel it is the
                # recorder's login (found in review of 26.11.3). The only login
                # a returned URL carries is the camera's own, injected below.
                bare = url_host(stored_name)
                netloc = f"{bare}:{url_port}" if url_port else bare
                url = urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
                parts = urlsplit(url)
            if stored_name is not None and parts.query:
                # A credential in the query (?password=..., ?token=...) is
                # dropped the same way; other parameters stay (found in review
                # of 26.11.3).
                from urllib.parse import parse_qsl, urlencode

                from app.core.url_secrets import may_hold_credential
                from app.modules.cameras.schemas import stream_param_is_secret

                pairs = parse_qsl(parts.query, keep_blank_values=True)
                kept = [
                    (k, v)
                    for k, v in pairs
                    if not stream_param_is_secret(k)
                    and not may_hold_credential(f"{k}={v}", stream_param_is_secret)
                ]
                if len(kept) != len(pairs):
                    url = urlunsplit(
                        (parts.scheme, parts.netloc, parts.path, urlencode(kept), parts.fragment)
                    )
                    parts = urlsplit(url)
            if (
                own_host
                and camera.username
                and camera.password_encrypted
                and parts.scheme == "rtsp"
            ):
                from urllib.parse import quote

                address = await _checked_camera_address(camera.ip_address)
                netloc_host = url_host(address)
                pwd = decrypt_credential(camera.password_encrypted)
                creds = f"{quote(camera.username, safe='')}:{quote(pwd, safe='')}"
                netloc = (
                    f"{creds}@{netloc_host}:{url_port}" if url_port else f"{creds}@{netloc_host}"
                )
                url = urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
            return url

        # For HLS/WebRTC, return proxy URL
        # In production, this would point to a streaming server
        return f"/api/v1/cameras/{camera_id}/stream/{protocol}"

    async def get_snapshot(
        self,
        camera_id: UUID,
        organization_id: UUID | None = None,
        *,
        free_connection: bool = False,
    ) -> bytes | None:
        """
        Get a snapshot from a camera via the appropriate adapter.

        ``free_connection``: the session is the caller's own, with nothing of it waiting to
        be saved or undone. Its database connection goes back to the pool before the camera
        is asked: a wall of cameras that do not answer held every one (E1218).

        Selects adapter based on camera/NVR vendor:
        - Hikvision: uses ISAPI adapter directly
        - Other vendors (Dahua, Axis, Reolink, etc.): uses ONVIF adapter
        - Unknown vendor: tries ONVIF first, falls back to Hikvision ISAPI

        Returns:
            JPEG image bytes or None
        """
        from app.core.crypto import decrypt_credential
        from app.modules.cameras.models import Camera

        q = select(Camera).where(
            Camera.id == camera_id,
            Camera.deleted_at.is_(None),
        )
        if organization_id:
            q = q.where(Camera.organization_id == organization_id)
        result = await self.db.execute(q)
        camera = result.scalar_one_or_none()

        if not camera:
            raise CameraNotFoundError(camera_id)

        # Resolve connection params — use NVR if attached (org-scoped for defense-in-depth)
        nvr = await _camera_nvr_row(self.db, camera)

        host = nvr.ip_address if nvr else camera.ip_address
        port = camera_web_port(camera, nvr)
        username = nvr.username if nvr else camera.username
        password_enc = nvr.password_encrypted if nvr else camera.password_encrypted

        if not username or not password_enc:
            raise StreamError("Camera has no stored credentials for snapshot")

        password = decrypt_credential(password_enc)
        channel = camera.channel_id or 1

        vendor = recorder_adapter_vendor(nvr) or getattr(camera, "vendor", None) or "onvif"
        adapter = self._create_camera_adapter(
            host=host,
            port=port,
            username=username,
            password=password,
            vendor=vendor,
        )
        if free_connection:
            await self.db.commit()
        snapshot: bytes | None = None
        outcome = "failed"
        try:
            await adapter.connect()
            snapshot = await adapter.get_snapshot(channel=channel)
            outcome = "captured"
            return snapshot
        except Exception as e:
            logger.error("Failed to get snapshot for camera %s: %s", camera_id, e)
            raise StreamError("Failed to get snapshot from camera")
        finally:
            await adapter.disconnect()
            # Platform-citizen event: publish
            # ``camera.snapshot.captured`` (or .failed) on the event bus
            # so the automation engine, WebSocket forwarder, and plugins
            # see snapshot activity the same way they see staged
            # controller changes. Camera + voice adapters bypass
            # AdapterStagingService, so they don't inherit the
            # ``controller.change.*`` event stream — this helper closes
            # the gap.
            try:
                from app.core.events import (
                    EventCategory,
                    EventPriority,
                    publish_adapter_event,
                )

                await publish_adapter_event(
                    f"camera.snapshot.{outcome}",
                    adapter_id=str(vendor or "onvif").lower() or "onvif",
                    organization_id=(
                        str(camera.organization_id) if camera.organization_id else None
                    ),
                    category=EventCategory.DEVICE,
                    priority=EventPriority.NORMAL,
                    camera_id=str(camera_id),
                    channel=channel,
                    bytes_returned=len(snapshot) if snapshot else 0,
                )
            except Exception:
                logger.debug(
                    "snapshot event publish skipped for camera %s",
                    camera_id,
                    exc_info=True,
                )

    @staticmethod
    def _create_camera_adapter(
        host: str,
        port: int,
        username: str,
        password: str,
        vendor: str | None = None,
    ) -> Any:
        """
        Select and instantiate the right camera adapter based on vendor.

        - ``hikvision``: uses HikvisionAdapter (ISAPI protocol)
        - ``unifi`` / ``unifi_protect`` / ``ubiquiti``: uses
          UniFiProtectAdapter (UniFi Protect API on the same UOS host
          that hosts the UniFi Network controller — operator installs
          the Protect app separately).
        - ``onvif`` or any other vendor: uses ONVIFAdapter (ONVIF protocol)
        - ``None``: defaults to ONVIFAdapter (widest compatibility)

        SSRF defense-in-depth: re-validate ``host`` against the canonical
        SSRF block-list on this read path before instantiating any adapter.
        The create/update schemas validate ``ip_address`` on the write path,
        but ONVIFAdapter and UniFiProtectAdapter do not re-check ``host`` in
        their ``__init__`` (only HikvisionAdapter does). A pre-validation row,
        or any future bypass of the write-path validator, would otherwise turn
        the snapshot/playback proxy into an SSRF vector (e.g. reaching
        169.254.169.254). Re-running the same validator here closes that gap
        at a single chokepoint for every vendor. (Private RFC1918 subnets stay
        allowed — cameras/NVRs live on private networks.)
        """
        # Shared with the camera Celery tasks (app/modules/cameras/host_guard.py):
        # the SSRF validator above plus "the stored camera login only goes to a
        # private address". A cameras.manage holder (site_admin) who points
        # ip_address at a public address must not be able to exfiltrate the
        # stored camera secret, which the ONVIF Basic-auth 401 fallback would
        # send in clear (sibling of the firewall/credentials/controller
        # stored-secret-egress fix).
        from app.modules.cameras.host_guard import CameraHostRefused, check_stored_camera_host

        try:
            address = check_stored_camera_host(host)
        except CameraHostRefused as exc:
            raise CameraError(str(exc)) from exc

        vendor_lower = (vendor or "").lower().strip()

        # Hikvision (ISAPI over HTTP) and ONVIF (no certificate verification)
        # connect to the checked address, never the stored name, which the
        # transport would resolve again.
        if vendor_lower == "hikvision":
            from app.adapters.hikvision.adapter import HikvisionAdapter

            return HikvisionAdapter(
                host=address,
                username=username,
                password=password,
                port=port,
            )

        # UniFi Protect — runs alongside UniFi Network on the same UOS
        # host. The same credentials work for both apps. Accept any of
        # the common vendor strings. It connects to the checked address too, and
        # still verifies the TLS certificate against the stored name (sent as
        # the SNI name): a valid certificate for a name that re-resolves
        # elsewhere no longer takes the login there.
        if vendor_lower in ("unifi", "unifi_protect", "ubiquiti"):
            from app.adapters.unifi_protect.adapter import (
                UniFiProtectAdapter,
            )

            return UniFiProtectAdapter(
                host=str(host).strip(),
                connect_address=address,
                username=username,
                password=password,
                port=port if port not in (None, 0, 80) else 443,
                verify_ssl=True,
            )

        # For all other vendors (Dahua, Axis, Reolink, Amcrest, etc.)
        # and unknown vendors, use the multi-vendor ONVIF adapter.
        from app.adapters.onvif.adapter import ONVIFAdapter

        return ONVIFAdapter(
            host=address,
            username=username,
            password=password,
            port=port,
            host_pinned=True,
        )


# =============================================================================
# Recording Service
# =============================================================================


class RecordingService:
    """Service for managing recordings."""

    _MAX_LIST_LIMIT = 1000

    def __init__(self, db: AsyncSession):
        self.db = db

    async def search_recordings(
        self,
        camera_id: UUID | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        recording_type: str | None = None,
        limit: int = 100,
        offset: int = 0,
        organization_id: UUID | None = None,
        accessible_site_ids: set[UUID] | list[UUID] | None = None,
        site_id: UUID | None = None,
        without_camera_ids: set[UUID] | None = None,
    ) -> list[Any]:
        """Search for recordings scoped to organization.

        ``accessible_site_ids``: when non-None (site-limited caller), restrict
        results to recordings whose parent Camera's site_id is in the granted
        set.  An empty set is fail-closed — ``Camera.site_id IN ()`` matches no
        rows — so a site-limited user with zero grants never sees sibling-site
        recordings (R5 cameras site-grant).

        ``site_id``: the caller's explicit single-site narrowing (the global
        site selector). Distinct from ``accessible_site_ids``, which is a
        permission ceiling -- this one only narrows further, and is applied
        through the same parent-Camera join, so it can never widen what a
        site-limited caller may reach.

        ``without_camera_ids``: cameras whose playback the caller's own grant refuses
        (E593). Left out here, so that the total and the limit count what is shown.
        """
        from app.modules.cameras.models import Camera, Recording

        limit = max(1, min(limit, self._MAX_LIST_LIMIT))
        offset = max(0, offset)

        query = select(Recording)

        # A site-grant restriction is enforced through the parent Camera, so the
        # Camera join must be present even when no org filter is supplied.
        if organization_id or accessible_site_ids is not None or site_id is not None:
            query = query.join(Camera, Recording.camera_id == Camera.id).where(
                Camera.deleted_at.is_(None),
            )
            if organization_id:
                query = query.where(Camera.organization_id == organization_id)
            if accessible_site_ids is not None:
                query = query.where(Camera.site_id.in_(list(accessible_site_ids)))
            if site_id is not None:
                query = query.where(Camera.site_id == site_id)

        if without_camera_ids:
            query = query.where(Recording.camera_id.notin_(without_camera_ids))
        if camera_id:
            query = query.where(Recording.camera_id == camera_id)
        if start_time:
            query = query.where(Recording.start_time >= start_time)
        if end_time:
            query = query.where(Recording.end_time <= end_time)
        if recording_type:
            query = query.where(Recording.recording_type == recording_type)

        total = (
            await self.db.execute(select(func.count()).select_from(query.subquery()))
        ).scalar_one()
        query = query.order_by(Recording.start_time.desc()).limit(limit).offset(offset)

        result = await self.db.execute(query)
        return list(result.scalars().all()), total

    async def get_playback_url(
        self,
        recording_id: UUID,
        protocol: str = "hls",
        organization_id: UUID | None = None,
        accessible_site_ids: set[UUID] | list[UUID] | None = None,
    ) -> str:
        """Get playback URL for a recording scoped to organization.

        ``accessible_site_ids``: a site-limited caller may only resolve a
        recording whose parent Camera lives in a granted site; an empty set is
        fail-closed (404-equivalent ``RecordingError``) so a sibling-site
        recording is never reachable (R5 cameras site-grant).
        """
        from app.modules.cameras.models import Camera, Recording

        q = select(Recording).where(Recording.id == recording_id)
        if organization_id or accessible_site_ids is not None:
            q = q.join(Camera, Recording.camera_id == Camera.id).where(
                Camera.deleted_at.is_(None),
            )
            if organization_id:
                q = q.where(Camera.organization_id == organization_id)
            if accessible_site_ids is not None:
                q = q.where(Camera.site_id.in_(list(accessible_site_ids)))
        result = await self.db.execute(q)
        recording = result.scalar_one_or_none()

        if not recording:
            raise RecordingNotFoundError(f"Recording not found: {recording_id}")

        # Return proxy URL for playback
        return f"/api/v1/cameras/recordings/{recording_id}/play/{protocol}"

    async def lock_recording(
        self,
        recording_id: UUID,
        locked: bool = True,
        organization_id: UUID | None = None,
        accessible_site_ids: set[UUID] | list[UUID] | None = None,
    ) -> None:
        """Lock or unlock a recording to prevent deletion.

        ``accessible_site_ids``: a site-limited caller may only (un)lock a
        recording whose parent Camera lives in a granted site; an empty set is
        fail-closed so a sibling-site recording cannot be mutated (R5 cameras
        site-grant).
        """
        from app.modules.cameras.models import Camera, Recording

        q = select(Recording).where(Recording.id == recording_id)
        if organization_id or accessible_site_ids is not None:
            q = q.join(Camera, Recording.camera_id == Camera.id).where(
                Camera.deleted_at.is_(None),
            )
            if organization_id:
                q = q.where(Camera.organization_id == organization_id)
            if accessible_site_ids is not None:
                q = q.where(Camera.site_id.in_(list(accessible_site_ids)))
        result = await self.db.execute(q)
        recording = result.scalar_one_or_none()

        if not recording:
            raise RecordingNotFoundError(f"Recording not found: {recording_id}")

        recording.is_locked = locked
        await self.db.commit()

    async def get_playback_frame(
        self,
        camera_id: UUID,
        playback_time: datetime,
        organization_id: UUID | None = None,
        *,
        free_connection: bool = False,
    ) -> tuple[bytes, RecorderClock | None]:
        """Grab a single recorded JPEG frame at an absolute playback time.

        Returns the JPEG and the recorder clock reading its time was moved by (None
        when the adapter reads none), which the API puts in the response headers.

        Unlike the live snapshot path, this seeks the NVR's stored
        recording to ``playback_time`` and extracts one frame, so the
        multi-camera playback UI shows the *recording* rather than the
        live image.

        Resolves credentials from the parent NVR when attached (the same
        org-scoped resolution the snapshot path uses), then delegates to
        the adapter's ``get_playback_frame``. ``free_connection`` as for
        ``StreamService.get_snapshot``.

        Raises:
            CameraNotFoundError: camera missing or not in the caller's org.
            RecordingError: no credentials, no recorded frame, or the
                adapter has no playback-frame capability.
        """
        from app.modules.cameras.models import NVR, Camera

        q = select(Camera).where(
            Camera.id == camera_id,
            Camera.deleted_at.is_(None),
        )
        if organization_id:
            q = q.where(Camera.organization_id == organization_id)
        result = await self.db.execute(q)
        camera = result.scalar_one_or_none()
        if not camera:
            raise CameraNotFoundError(camera_id)

        nvr = None
        if camera.nvr_id:
            nvr_q = select(NVR).where(NVR.id == camera.nvr_id, NVR.deleted_at.is_(None))
            if camera.organization_id:
                nvr_q = nvr_q.where(NVR.organization_id == camera.organization_id)
            nvr_result = await self.db.execute(nvr_q)
            nvr = nvr_result.scalar_one_or_none()

        host = nvr.ip_address if nvr else camera.ip_address
        port = camera_web_port(camera, nvr)
        username = nvr.username if nvr else camera.username
        password_enc = nvr.password_encrypted if nvr else camera.password_encrypted

        if not username or not password_enc:
            raise RecordingError("Camera has no stored credentials for playback")

        password = decrypt_credential(password_enc)
        channel = camera.channel_id or 1
        vendor = footage_adapter_vendor(nvr) or getattr(camera, "vendor", None) or "onvif"

        adapter = StreamService._create_camera_adapter(
            host=host,
            port=port,
            username=username,
            password=password,
            vendor=vendor,
        )

        from app.services.device_writes import adapter_has

        if not adapter_has(adapter, "get_playback_frame"):
            # Honest signal: only the Hikvision adapter implements a
            # time-positioned recording-frame grab today. ONVIF / UniFi
            # Protect have no equivalent ISAPI playback track.
            raise RecordingError(f"Playback frame not supported by the {vendor} adapter")
        adapter.rtsp_port = known_rtsp_port(camera, host)

        # Normalise to UTC ISO so the adapter's parser is unambiguous.
        if playback_time.tzinfo is None:
            playback_time = playback_time.replace(tzinfo=UTC)
        iso = playback_time.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

        if free_connection:
            await self.db.commit()
        try:
            await adapter.connect()
            frame = await adapter.get_playback_frame(channel=channel, playback_time=iso)
            return frame, await read_recorder_clock(adapter)
        except (RecordingError, FootageNotYetRecordedError):
            raise
        except Exception as e:
            logger.warning(
                "Failed to get playback frame for camera %s at %s: %s",
                camera_id,
                iso,
                e,
            )
            raise RecordingError("No recorded frame at the requested time")
        finally:
            with contextlib.suppress(Exception):
                await adapter.disconnect()


# =============================================================================
# NVR Service
# =============================================================================


class NVRNotFoundError(CameraError):
    """NVR not found."""

    def __init__(self, nvr_id: UUID):
        super().__init__(f"NVR not found: {nvr_id}")


class NVRService:
    """Service for NVR management."""

    _MAX_LIST_LIMIT = 500

    def __init__(self, db: AsyncSession):
        self.db = db

    async def list_nvrs(
        self,
        site_id: UUID | None = None,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
        organization_id: UUID | None = None,
        accessible_site_ids: list[UUID] | None = None,
    ) -> list[Any]:
        """List NVRs with optional filters.

        ``accessible_site_ids``: when non-None (site-limited caller), restrict
        results to NVRs whose site_id is in the provided list.  An empty list
        is fail-closed — returns nothing — so a site-limited user with zero
        grants sees an empty response rather than all NVRs.
        """
        from app.modules.cameras.models import NVR

        limit = max(1, min(limit, self._MAX_LIST_LIMIT))
        offset = max(0, offset)
        query = select(NVR).where(NVR.deleted_at.is_(None))
        if organization_id:
            query = query.where(NVR.organization_id == organization_id)
        if site_id:
            query = query.where(NVR.site_id == site_id)
        if status:
            query = query.where(NVR.status == status)
        if accessible_site_ids is not None:
            # Fail-closed: empty list → NVR.site_id IN () → no rows.
            query = query.where(NVR.site_id.in_(list(accessible_site_ids)))

        query = query.order_by(NVR.name).limit(limit).offset(offset)

        result = await self.db.execute(query)
        return list(result.scalars().all())

    async def count_nvrs(
        self,
        site_id: UUID | None = None,
        status: str | None = None,
        organization_id: UUID | None = None,
        accessible_site_ids: list[UUID] | None = None,
    ) -> int:
        """Return total NVR count for pagination.

        ``accessible_site_ids``: same fail-closed site-limiting semantics as
        :meth:`list_nvrs`.
        """
        from app.modules.cameras.models import NVR

        q = select(func.count(NVR.id)).where(NVR.deleted_at.is_(None))
        if organization_id:
            q = q.where(NVR.organization_id == organization_id)
        if site_id:
            q = q.where(NVR.site_id == site_id)
        if status:
            q = q.where(NVR.status == status)
        if accessible_site_ids is not None:
            q = q.where(NVR.site_id.in_(list(accessible_site_ids)))
        result = await self.db.execute(q)
        return result.scalar_one()

    async def get_nvr(
        self,
        nvr_id: UUID,
        organization_id: UUID | None = None,
    ) -> Any:
        """Get an NVR by ID, scoped to organization."""
        from app.modules.cameras.models import NVR

        q = select(NVR).where(
            NVR.id == nvr_id,
            NVR.deleted_at.is_(None),
        )
        if organization_id:
            q = q.where(NVR.organization_id == organization_id)
        result = await self.db.execute(q)
        nvr = result.scalar_one_or_none()

        if not nvr:
            raise NVRNotFoundError(nvr_id)

        return nvr

    async def create_nvr(self, data: dict[str, Any]) -> Any:
        """Create a new NVR."""
        from app.modules.cameras.models import NVR

        await hold_live_site(self.db, data.get("site_id"))
        nvr = NVR(**data)
        self.db.add(nvr)
        await self.db.commit()
        await self.db.refresh(nvr)

        return nvr

    async def update_nvr(
        self, nvr_id: UUID, data: dict[str, Any], *, organization_id: UUID | None = None
    ) -> Any:
        """Update an NVR.

        the create path
        validates ``ip_address`` against the loopback/metadata
        block-list (via the Pydantic validator on
        ``NVRConnectionTestRequest``), but the update path was
        previously letting any value through with only a port-range
        check. A hostile (or compromised) caller could PATCH an NVR
        row to ``169.254.169.254`` and then trick the snapshot proxy
        into reaching cloud metadata. Re-run the same validator here.
        """
        nvr = await self.get_nvr(nvr_id, organization_id=organization_id)

        # The stored login goes only to the address it was given for, as a controller's
        # and a PBX's does: a site admin who cannot read it could point the NVR at a
        # host of their own, and the next live view or poll sent it there (E168).
        old_host, old_port = nvr.ip_address, int(nvr.port or 80)
        new_host = data.get("ip_address") or old_host
        new_port = int(data.get("port") or old_port)
        moved = new_port != old_port or normalize_host(new_host) != normalize_host(old_host)
        if moved and nvr.password_encrypted and not data.get("password_encrypted"):
            raise NVRLoginWouldMove(
                "Changing this NVR's address or port needs its password again in the same "
                "request; a stored password is never sent to a new address."
            )

        # Allowlist of fields that may be updated
        _ALLOWED = {
            "name",
            "description",
            "ip_address",
            "port",
            "status",
            "channel_count",
            "username",
            "password_encrypted",
            "vendor",
            "model",
            "firmware_version",
            "serial_number",
            "device_type",
            "mac_address",
            "storage_total_gb",
            "storage_used_gb",
            "last_seen",
            "last_synced_at",
            "settings",
        }
        for key, value in data.items():
            if key in _ALLOWED and hasattr(nvr, key):
                if key == "port" and value is not None:
                    value = int(value)
                    if not (1 <= value <= 65535):
                        raise CameraError("Port must be between 1 and 65535")
                if key == "ip_address" and value:
                    # Re-validate against the SSRF block-list before
                    # the change is persisted.
                    from app.modules.cameras.schemas import (
                        _validate_host_not_ssrf,
                    )

                    try:
                        await asyncio.to_thread(_validate_host_not_ssrf, str(value))
                    except ValueError as exc:
                        raise CameraError(str(exc)) from exc
                setattr(nvr, key, value)
        if moved:
            await self._move_camera_addresses(nvr, old_host, old_port)

        await self.db.commit()
        await self.db.refresh(nvr)

        return nvr

    async def _move_camera_addresses(self, nvr: Any, old_host: str, old_port: int) -> None:
        """Point the addresses stored on the NVR's cameras at its new address.

        A camera's stream address names the NVR. Left at the old host, it read as a
        source of its own, which is opened without the NVR's login, and a sync keeps it:
        live video failed until each camera was edited (E168). Only what named the old
        host changes; a camera's own source IP and a stream elsewhere stay.
        """
        from app.modules.cameras.models import Camera

        cameras = await self.db.execute(
            select(Camera).where(
                Camera.nvr_id == nvr.id,
                Camera.deleted_at.is_(None),
            )
        )
        new_host = nvr.ip_address
        web_ports = (old_port, int(nvr.port or 80))
        for camera in cameras.scalars().all():
            if normalize_host(camera.ip_address) == normalize_host(old_host):
                camera.ip_address = new_host
            camera.rtsp_main_stream = _url_at_new_host(camera.rtsp_main_stream, old_host, new_host)
            camera.rtsp_sub_stream = _url_at_new_host(camera.rtsp_sub_stream, old_host, new_host)
            camera.snapshot_url = _url_at_new_host(
                camera.snapshot_url, old_host, new_host, web_ports
            )

    async def delete_nvr(self, nvr_id: UUID, *, organization_id: UUID | None = None) -> bool:
        """Soft-delete an NVR **and** all cameras attached to it.

        Also clears ``external_device_id`` so the same physical NVR can be
        re-imported later without hitting the unique constraint.
        """
        from sqlalchemy import update

        from app.modules.cameras.models import Camera

        nvr = await self.get_nvr(nvr_id, organization_id=organization_id)
        now = datetime.now(UTC)

        # Cascade soft-delete every camera that still belongs to this NVR
        # Defense-in-depth: also scope by org to prevent cross-tenant cascade
        await self.db.execute(
            update(Camera)
            .where(
                Camera.nvr_id == nvr_id,
                Camera.organization_id == nvr.organization_id,
                Camera.deleted_at.is_(None),
            )
            .values(deleted_at=now)
        )

        # Soft-delete the NVR itself and clear external_device_id so
        # a future re-import of the same physical device is not blocked
        # by the uq_nvrs_external_device_id constraint.
        nvr.deleted_at = now
        nvr.external_device_id = None
        await self.db.commit()

        logger.info(
            "Deleted NVR %s (%s) and cascade-deleted its cameras",
            nvr.name,
            nvr_id,
        )
        return True

    async def get_nvr_channels(
        self, nvr_id: UUID, *, organization_id: UUID | None = None
    ) -> list[Any]:
        """Get cameras associated with an NVR."""
        from app.modules.cameras.models import Camera

        nvr = await self.get_nvr(nvr_id, organization_id=organization_id)  # Verify NVR exists

        q = (
            select(Camera)
            .where(
                Camera.nvr_id == nvr_id,
                Camera.deleted_at.is_(None),
                Camera.organization_id == nvr.organization_id,
            )
            .order_by(Camera.channel_id)
        )
        result = await self.db.execute(q)
        return list(result.scalars().all())

    async def get_nvr_stats(
        self,
        site_id: UUID | None = None,
        organization_id: UUID | None = None,
        accessible_site_ids: set[UUID] | list[UUID] | None = None,
    ) -> dict[str, int | None]:
        """Get NVR statistics scoped to organization.

        ``accessible_site_ids``: when non-None (site-limited caller), the
        aggregate counts only span NVRs in granted sites; an empty set is
        fail-closed (zero counts) so a site-limited user never sees org-wide NVR
        totals spanning sibling sites (R5 cameras site-grant).
        """
        from app.modules.cameras.models import NVR, CameraStatus

        query = select(NVR.status, func.count(NVR.id)).where(NVR.deleted_at.is_(None))
        if organization_id:
            query = query.where(NVR.organization_id == organization_id)

        if site_id:
            query = query.where(NVR.site_id == site_id)

        if accessible_site_ids is not None:
            query = query.where(NVR.site_id.in_(list(accessible_site_ids)))

        query = query.group_by(NVR.status)

        result = await self.db.execute(query)
        stats: dict[str, int] = dict(result.all())

        return {
            "total": sum(stats.values()),
            "online": stats.get(CameraStatus.ONLINE.value, 0),
            "offline": stats.get(CameraStatus.OFFLINE.value, 0),
            # No sync path reads recording state from a recorder (status is
            # online/offline, is_recording is never set): say so, not 0.
            "recording": None,
            "error": stats.get(CameraStatus.ERROR.value, 0),
        }


# =============================================================================
# PTZ Service
# =============================================================================


async def _camera_nvr_row(db: AsyncSession, camera: Any) -> Any:
    """The NVR a camera is reached through (its snapshot, its PTZ), or None: a camera
    without one, or one whose NVR is soft-deleted or another organization's."""
    if not getattr(camera, "nvr_id", None):
        return None
    from app.modules.cameras.models import NVR

    nvr_q = select(NVR).where(NVR.id == camera.nvr_id, NVR.deleted_at.is_(None))
    if camera.organization_id:
        nvr_q = nvr_q.where(NVR.organization_id == camera.organization_id)
    return (await db.execute(nvr_q)).scalar_one_or_none()


async def _checked_camera_address(stored_host: Any) -> str:
    """The address the stored camera login may be sent to (never the stored name).

    The transport would resolve a stored name again, after the check, to an
    address the check never saw (DNS rebinding). Raises :class:`CameraError`
    when the stored host is refused.
    """
    from app.modules.cameras.host_guard import CameraHostRefused, check_stored_camera_host

    try:
        return await asyncio.to_thread(check_stored_camera_host, stored_host)
    except CameraHostRefused as exc:
        raise CameraError(str(exc)) from exc


@dataclass(frozen=True)
class _PTZTarget:
    """A connected adapter and the channel on it that is this camera."""

    adapter: Any
    channel: int | None
    slot_key: str

    def arguments(self, method: Any, base: dict[str, Any]) -> dict[str, Any]:
        """``base`` with ``force`` and the camera's channel, where ``method`` takes them.

        ``force=True`` is the explicit intent the adapters' gates ask for in read-write
        mode (it never lifts read-only mode); the base adapter takes no such argument.
        """
        try:
            params = inspect.signature(method).parameters
        except (TypeError, ValueError):
            return base
        extra: dict[str, Any] = {}
        if "force" in params:
            extra["force"] = True
        if self.channel is not None and "channel" in params:
            extra["channel"] = self.channel
        return {**base, **extra}


async def _connect_ptz_target(db: AsyncSession, camera: Any) -> _PTZTarget:
    """Connect to the device that moves ``camera``: for a PTZ command and for saving a
    preset alike, so that a position is saved on the camera that is recalled (E162).

    An NVR channel's camera is reached through its NVR, on its channel, with the NVR's
    login, as its snapshot is. Reached at its stored address without the channel, the
    adapter took channel 1: a stop meant for channel 3 stopped another camera and
    answered done while channel 3 moved on (12-18 review), and a preset was saved on
    channel 1's camera.
    """
    nvr = await _camera_nvr_row(db, camera)
    adapter_type = camera.device_type or "onvif"
    channel: int | None = None
    # On the device's web port: an NVR on 8080 was called on 80 and never got the stop
    # (12-18 recheck), and so was a standalone camera (E163).
    port: int | None = camera_web_port(camera, nvr, adapter_type)
    if nvr is not None:
        # A camera attached to an NVR with no channel recorded is refused, not sent to
        # channel 1, another camera's.
        channel = camera.channel_id
        if not isinstance(channel, int) or isinstance(channel, bool) or channel < 1:
            raise CameraError(
                f"Camera {camera.id} is attached to an NVR without a recorded channel: "
                "PTZ cannot tell which camera to move"
            )
    elif port == _RTSP_PORT and getattr(camera, "web_port", None) is None:
        # No web port on record, only the RTSP default: the adapter's own default.
        port = None

    from app.adapters import get_adapter

    device = nvr if nvr is not None else camera
    adapter = await get_adapter(
        adapter_type=adapter_type,
        host=await _checked_camera_address(device.ip_address),
        username=device.username,
        password=decrypt_credential(device.password_encrypted) if device.password_encrypted else "",
        **({"port": port} if port is not None else {}),
    )
    return _PTZTarget(
        adapter=adapter,
        channel=channel,
        # The device's own turn: neither has a controller row.
        slot_key=host_slot_key(device.ip_address, fallback=f"camera:{camera.id}"),
    )


class PTZService:
    """Service for PTZ camera control."""

    def __init__(self, db: AsyncSession):
        self.db = db

    _VALID_PTZ_ACTIONS = frozenset(
        {
            "up",
            "down",
            "left",
            "right",
            "up_left",
            "up_right",
            "down_left",
            "down_right",
            "zoom_in",
            "zoom_out",
            "stop",
            "preset",
            "home",
        }
    )

    async def control_ptz(
        self,
        camera_id: UUID,
        action: str,
        speed: int = 50,
        preset: int | None = None,
        organization_id: UUID | None = None,
    ) -> dict[str, Any]:
        """
        Control PTZ camera.

        Args:
            camera_id: Camera ID
            action: PTZ action (up, down, left, right, zoom_in, zoom_out, stop, preset)
            speed: Movement speed (1-100)
            preset: Preset number (for preset action)
            organization_id: Scope to organization
        """
        if action not in self._VALID_PTZ_ACTIONS:
            raise CameraError(f"Invalid PTZ action: {action}")
        # Read-only mode stops live device actions too, before the camera is reached;
        # a stop alone goes through (decided 2026-12-17 night).
        if not is_ptz_stop(action):
            await refuse_live_action_now("PTZ goto preset" if action == "preset" else "PTZ move")
        speed = max(1, min(100, speed))
        if preset is not None and not (1 <= preset <= 255):
            raise CameraError("Preset must be between 1 and 255")
        from app.modules.cameras.models import Camera

        q = select(Camera).where(
            Camera.id == camera_id,
            Camera.deleted_at.is_(None),
        )
        if organization_id:
            q = q.where(Camera.organization_id == organization_id)
        result = await self.db.execute(q)
        camera = result.scalar_one_or_none()

        if not camera:
            raise CameraNotFoundError(camera_id)

        # A rule moves a camera that is not marked as movable too: its stop goes through
        # (E1863).
        if not camera.has_ptz and not is_ptz_stop(action):
            raise CameraError(f"Camera does not support PTZ: {camera_id}")

        target = await _connect_ptz_target(self.db, camera)
        adapter = target.adapter
        mark = await before_ptz_command(adapter, camera.id, action)

        # WP-18: PTZ move / preset-goto are OPERATIONAL direct-actions — they
        # intentionally do NOT ride the staging pipeline and are not config
        # writes. Read-only mode refused them above, and the adapters' gates refuse
        # them too (force never lifts it).
        try:
            if action == "preset" and preset is not None:
                ptz_result = await adapter.goto_preset(
                    **target.arguments(
                        adapter.goto_preset,
                        {"device_id": str(camera.id), "preset": preset},
                    )
                )
            else:
                ptz_result = await adapter.ptz_control(
                    **target.arguments(
                        adapter.ptz_control,
                        {"device_id": str(camera.id), "action": action, "speed": speed},
                    )
                )
        except AdapterReadOnlyError:
            raise  # read-only mode switched on meanwhile: a refusal, not a failure
        except Exception as e:
            logger.error("PTZ control failed for camera %s: %s", camera_id, e)
            raise CameraError("PTZ command failed")
        finally:
            if hasattr(adapter, "disconnect"):
                await adapter.disconnect()

        success = ptz_result.success if hasattr(ptz_result, "success") else True
        if success:
            await after_ptz_command(camera.id, action, mark)
        return {"action": action, "speed": speed, "preset": preset, "success": success}

    async def get_presets(
        self,
        camera_id: UUID,
        organization_id: UUID | None = None,
        accessible_site_ids: set[UUID] | list[UUID] | None = None,
    ) -> list[dict[str, Any]]:
        """Get PTZ presets for a camera.

        ``accessible_site_ids``: a site-limited caller may only read presets for
        a camera in a granted site; an empty set is fail-closed (camera resolves
        to nothing → 404) so a sibling-site camera is never reachable (R5 cameras
        site-grant).
        """
        from app.modules.cameras.models import Camera

        q = select(Camera).where(
            Camera.id == camera_id,
            Camera.deleted_at.is_(None),
        )
        if organization_id:
            q = q.where(Camera.organization_id == organization_id)
        if accessible_site_ids is not None:
            q = q.where(Camera.site_id.in_(list(accessible_site_ids)))
        result = await self.db.execute(q)
        camera = result.scalar_one_or_none()

        if not camera:
            raise CameraNotFoundError(camera_id)

        # Return presets from camera settings
        presets: list[dict[str, Any]] = camera.settings.get("ptz_presets", [])
        return presets

    async def set_preset(
        self,
        camera_id: UUID,
        preset: int,
        name: str,
        organization_id: UUID | None = None,
        accessible_site_ids: set[UUID] | list[UUID] | None = None,
    ) -> dict[str, Any]:
        """Set a PTZ preset.

        ``accessible_site_ids``: a site-limited caller may only set a preset on a
        camera in a granted site; an empty set is fail-closed (camera resolves to
        nothing → 404) so a sibling-site camera cannot be mutated (R5 cameras
        site-grant).
        """
        from app.modules.cameras.models import Camera

        q = select(Camera).where(
            Camera.id == camera_id,
            Camera.deleted_at.is_(None),
        )
        if organization_id:
            q = q.where(Camera.organization_id == organization_id)
        if accessible_site_ids is not None:
            q = q.where(Camera.site_id.in_(list(accessible_site_ids)))
        result = await self.db.execute(q)
        camera = result.scalar_one_or_none()

        if not camera:
            raise CameraNotFoundError(camera_id)

        if not camera.has_ptz:
            raise CameraError(f"Camera does not support PTZ: {camera_id}")

        # SAVE THE POSITION ON THE CAMERA FIRST.
        #
        # This method used to write ``camera.settings["ptz_presets"]`` and stop
        # there, so the Presets panel was a notepad: the operator aimed the
        # camera, saved "Front Gate" as preset 1, and the camera never recorded
        # the position.
        #
        # That would merely be inert if recall were local too -- but it is not.
        # ``control_ptz(action="preset")`` calls ``adapter.goto_preset`` on the
        # real camera. So clicking "Front Gate" moved the camera to whatever
        # ITS OWN preset 1 happened to be: uninitialised, or something set from
        # the camera's native web UI, or a position saved by a previous
        # installer. A preset panel that aims the camera somewhere other than
        # where you saved it is worse than one that does nothing.
        #
        # Both shipped camera adapters implement this properly --
        # HikvisionAdapter.set_preset PUTs the ISAPI preset, ONVIFAdapter
        # .set_preset issues SetPreset -- and each stores the CURRENT position
        # under that number, which is exactly the semantic the UI promises.
        # On the same device and channel control_ptz recalls it from (E162).
        target = await _connect_ptz_target(self.db, camera)
        adapter = target.adapter
        try:
            kwargs = target.arguments(
                adapter.set_preset,
                {"device_id": str(camera.id), "preset": preset, "name": name},
            )
            from app.services.device_writes import request_actor_id, write_through_staging

            ptz_result = await write_through_staging(
                self.db,
                organization_id=camera.organization_id,
                controller_id=None,
                site_id=camera.site_id,
                slot_key=target.slot_key,
                feature="camera.ptz_preset",
                operation="update",
                target_id=str(camera.id),
                payload={"preset": preset, "name": name},
                perform=lambda: adapter.set_preset(**kwargs),
                force=True,
                actor_id=request_actor_id(),
                return_failed_result=True,
            )
        except HTTPException:
            raise
        except Exception as exc:
            logger.error("Set preset failed for camera %s: %s", camera_id, exc)
            raise CameraError("Preset save failed on the camera") from exc
        finally:
            if hasattr(adapter, "disconnect"):
                await adapter.disconnect()

        # A refused save does not raise -- it comes back as
        # AdapterResult(success=False), the same shape every other camera write
        # in this module has to check.
        if getattr(ptz_result, "success", True) is False:
            raise CameraError(
                getattr(ptz_result, "error", None) or "Camera refused the preset save"
            )

        # Only now record the friendly name locally. The camera owns the
        # POSITION; FreeSDN owns the label the operator typed, because neither
        # ISAPI nor ONVIF guarantees the name survives a round trip.
        # The settings as they are stored now: this copy was read before the camera was
        # contacted, and they are written back whole (E396).
        await self.db.refresh(camera, ["settings"], with_for_update={"key_share": True})
        presets = camera.settings.get("ptz_presets", [])
        preset_data = {"id": preset, "name": name}

        # Update or add preset
        existing = next((p for p in presets if p["id"] == preset), None)
        if existing:
            existing["name"] = name
        else:
            presets.append(preset_data)

        camera.settings["ptz_presets"] = presets
        from sqlalchemy.orm.attributes import flag_modified

        flag_modified(camera, "settings")
        await self.db.commit()

        return preset_data


# =============================================================================
# Camera Event Service
# =============================================================================


class CameraEventService:
    """Service for camera events."""

    def __init__(self, db: AsyncSession):
        self.db = db

    _MAX_LIST_LIMIT = 500

    async def list_events(
        self,
        camera_id: UUID | None = None,
        event_type: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        acknowledged: bool | None = None,
        limit: int = 100,
        offset: int = 0,
        organization_id: UUID | None = None,
        accessible_site_ids: set[UUID] | list[UUID] | None = None,
        without_camera_ids: set[UUID] | None = None,
    ) -> list[Any]:
        """List camera events scoped to organization.

        ``accessible_site_ids``: when non-None (site-limited caller), restrict to
        events whose parent Camera's site_id is in the granted set; an empty set
        is fail-closed (no rows) so a site-limited user never sees sibling-site
        camera events (R5 cameras site-grant).

        ``without_camera_ids``: cameras the caller's own grant does not let them view.
        Their events are left out here and in the count, and are not found by the
        methods for one event.
        """
        from app.modules.cameras.models import Camera, CameraEvent

        limit = max(1, min(limit, self._MAX_LIST_LIMIT))
        offset = max(0, offset)
        query = select(CameraEvent)

        if organization_id or accessible_site_ids is not None:
            query = query.join(Camera, CameraEvent.camera_id == Camera.id).where(
                Camera.deleted_at.is_(None),
            )
            if organization_id:
                query = query.where(Camera.organization_id == organization_id)
            if accessible_site_ids is not None:
                query = query.where(Camera.site_id.in_(list(accessible_site_ids)))

        if without_camera_ids:
            query = query.where(CameraEvent.camera_id.notin_(without_camera_ids))
        if camera_id:
            query = query.where(CameraEvent.camera_id == camera_id)
        if event_type:
            query = query.where(CameraEvent.event_type == event_type)
        if start_time:
            query = query.where(CameraEvent.timestamp >= start_time)
        if end_time:
            query = query.where(CameraEvent.timestamp <= end_time)
        if acknowledged is not None:
            query = query.where(CameraEvent.is_acknowledged == acknowledged)

        query = query.order_by(CameraEvent.timestamp.desc()).limit(limit).offset(offset)

        result = await self.db.execute(query)
        return list(result.scalars().all())

    async def count_events(
        self,
        camera_id: UUID | None = None,
        event_type: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        acknowledged: bool | None = None,
        organization_id: UUID | None = None,
        accessible_site_ids: set[UUID] | list[UUID] | None = None,
        without_camera_ids: set[UUID] | None = None,
    ) -> int:
        """Return total event count for pagination, scoped to organization.

        ``accessible_site_ids``: same fail-closed site-grant semantics as
        :meth:`list_events` so the count stays in lockstep with the list (R5
        cameras site-grant).
        """
        from app.modules.cameras.models import Camera, CameraEvent

        q = select(func.count(CameraEvent.id))
        if organization_id or accessible_site_ids is not None:
            q = q.join(Camera, CameraEvent.camera_id == Camera.id).where(
                Camera.deleted_at.is_(None),
            )
            if organization_id:
                q = q.where(Camera.organization_id == organization_id)
            if accessible_site_ids is not None:
                q = q.where(Camera.site_id.in_(list(accessible_site_ids)))
        if without_camera_ids:
            q = q.where(CameraEvent.camera_id.notin_(without_camera_ids))
        if camera_id:
            q = q.where(CameraEvent.camera_id == camera_id)
        if event_type:
            q = q.where(CameraEvent.event_type == event_type)
        if start_time:
            q = q.where(CameraEvent.timestamp >= start_time)
        if end_time:
            q = q.where(CameraEvent.timestamp <= end_time)
        if acknowledged is not None:
            q = q.where(CameraEvent.is_acknowledged == acknowledged)
        result = await self.db.execute(q)
        return result.scalar() or 0

    async def get_event(
        self,
        event_id: UUID,
        organization_id: UUID | None = None,
        accessible_site_ids: set[UUID] | list[UUID] | None = None,
        without_camera_ids: set[UUID] | None = None,
    ) -> Any:
        """Get an event by ID, scoped to organization.

        ``accessible_site_ids``: a site-limited caller may only resolve an event
        whose parent Camera lives in a granted site; an empty set is fail-closed
        (event resolves to nothing → not found) so a sibling-site event is never
        reachable (R5 cameras site-grant).
        """
        from app.modules.cameras.models import Camera, CameraEvent

        q = select(CameraEvent).where(CameraEvent.id == event_id)
        if without_camera_ids:
            q = q.where(CameraEvent.camera_id.notin_(without_camera_ids))
        if organization_id or accessible_site_ids is not None:
            q = q.join(Camera, CameraEvent.camera_id == Camera.id).where(
                Camera.deleted_at.is_(None),
            )
            if organization_id:
                q = q.where(Camera.organization_id == organization_id)
            if accessible_site_ids is not None:
                q = q.where(Camera.site_id.in_(list(accessible_site_ids)))
        result = await self.db.execute(q)
        event = result.scalar_one_or_none()

        if not event:
            raise CameraError(f"Event not found: {event_id}")

        return event

    async def acknowledge_event(
        self,
        event_id: UUID,
        user_id: UUID,
        organization_id: UUID | None = None,
        accessible_site_ids: set[UUID] | list[UUID] | None = None,
        without_camera_ids: set[UUID] | None = None,
    ) -> Any:
        """Acknowledge an event, scoped to organization (and per-user site grant)."""
        event = await self.get_event(
            event_id,
            organization_id=organization_id,
            accessible_site_ids=accessible_site_ids,
            without_camera_ids=without_camera_ids,
        )

        event.is_acknowledged = True
        event.acknowledged_by = user_id
        event.acknowledged_at = datetime.now(UTC)

        await self.db.commit()
        await self.db.refresh(event)

        return event

    async def bulk_acknowledge(
        self,
        event_ids: list[UUID],
        user_id: UUID,
        organization_id: UUID | None = None,
        accessible_site_ids: set[UUID] | list[UUID] | None = None,
        without_camera_ids: set[UUID] | None = None,
    ) -> tuple[int, int]:
        """Bulk acknowledge events scoped to organization: how many it acknowledged, and how
        many it left out, as the caller may not change them or they are gone. One that was
        acknowledged already counts as neither.

        ``accessible_site_ids``: when non-None (site-limited caller), only events
        whose parent Camera lives in a granted site are acknowledged; an empty
        set is fail-closed (acknowledges nothing) so a site-limited user cannot
        bulk-ack sibling-site events (R5 cameras site-grant).
        """
        from sqlalchemy import select, update

        from app.modules.cameras.models import Camera, CameraEvent

        if not event_ids:
            return 0, 0
        asked = len(set(event_ids))

        # Narrow event_ids to the ones that exist and the caller may actually touch (own
        # org AND, for a site-limited caller, granted sites) before the bulk UPDATE. For
        # a platform administrator too, whose missing ones were not counted (E1591).
        valid_q = (
            select(CameraEvent.id)
            .join(Camera, CameraEvent.camera_id == Camera.id)
            .where(CameraEvent.id.in_(event_ids))
        )
        if organization_id:
            valid_q = valid_q.where(Camera.organization_id == organization_id)
        if accessible_site_ids is not None:
            valid_q = valid_q.where(Camera.site_id.in_(list(accessible_site_ids)))
        if without_camera_ids:
            valid_q = valid_q.where(CameraEvent.camera_id.notin_(without_camera_ids))
        valid_result = await self.db.execute(valid_q)
        event_ids = [row[0] for row in valid_result.all()]
        if not event_ids:
            return 0, asked

        now = datetime.now(UTC)
        stmt = (
            update(CameraEvent)
            .where(
                CameraEvent.id.in_(event_ids),
                CameraEvent.is_acknowledged.is_(False),
            )
            .values(
                is_acknowledged=True,
                acknowledged_by=user_id,
                acknowledged_at=now,
            )
        )
        update_result = await self.db.execute(stmt)
        await self.db.commit()
        count: int = update_result.rowcount  # type: ignore[attr-defined]
        return count, asked - len(set(event_ids))


# =============================================================================
# NVR Discovery & Import Service
# =============================================================================


def _synced_camera_status(previous: str | None, online: bool) -> str:
    """A camera's status once its recorder reported it, by the health poll's rules
    (``_record_camera_health`` in app/tasks/cameras.py): "maintenance" is the
    operator's and stays, and "recording" stays while the camera is online; an online
    camera otherwise goes "online" and an offline one "offline". A sync wrote online
    or offline over both (R12)."""
    if previous == "maintenance":
        return "maintenance"
    if not online:
        return "offline"
    if previous is None or previous in ("offline", "error", "unknown"):
        return "online"
    return previous


def _apply_recorder_name(camera: Any, name: str | None) -> None:
    """Give a synced camera the name its recorder has for the channel, unless the operator
    renamed it here (E175), by the rule ``apply_source_name`` (app/services/device_sync.py)
    has for devices.

    ``settings.source_name`` keeps the name the recorder last gave; a shown name that
    differs from it was set here and stays. A camera with none recorded yet (from before
    27.01) keeps a name that differs from the recorder's, and records the recorder's.
    """
    if not name:
        return
    settings = dict(getattr(camera, "settings", None) or {})
    recorded = settings.get("source_name")
    if recorded is not None and camera.name == recorded:
        camera.name = name
    if recorded != name:
        # A new dict: the JSONB column sees the change.
        camera.settings = {**settings, "source_name": name}


class NVRDiscoveryService:
    """
    Service for discovering and importing NVRs and their cameras.

    Supports Hikvision (ISAPI) and multi-vendor ONVIF devices.

    Workflow:
        1. ``test_connection()``    — validate credentials, return device info
        2. ``discover_channels()``  — enumerate all camera channels + storage
        3. ``import_nvr()``         — persist NVR + per-channel Camera records
        4. ``sync_nvr()``           — re-scan, add new / mark missing offline
    """

    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    # ── helpers ──────────────────────────────────────────────────────────

    @staticmethod
    def _create_adapter(
        host: str,
        port: int,
        username: str,
        password: str,
        vendor: str | None = None,
    ) -> Any:
        """
        Instantiate a camera adapter (without connecting).

        Selects HikvisionAdapter for Hikvision devices, ONVIFAdapter for
        all other vendors or when vendor is unknown.
        """
        vendor_lower = (vendor or "").lower().strip()

        if vendor_lower == "hikvision":
            from app.adapters.hikvision.adapter import HikvisionAdapter

            return HikvisionAdapter(
                host=host,
                username=username,
                password=password,
                port=port,
            )

        from app.adapters.onvif.adapter import ONVIFAdapter

        return ONVIFAdapter(
            host=host,
            username=username,
            password=password,
            port=port,
        )

    @staticmethod
    def _detect_vendor(adapter: Any, device_info: dict[str, Any] | None = None) -> tuple[str, str]:
        """Detect vendor name and device_type from adapter class and device info.

        Returns (vendor, device_type) — e.g. ("Hikvision", "hikvision") or ("ONVIF", "onvif").
        """
        from app.adapters.hikvision.adapter import HikvisionAdapter

        if isinstance(adapter, HikvisionAdapter):
            return "Hikvision", "hikvision"
        if device_info:
            vendor = device_info.get("vendor") or device_info.get("manufacturer") or ""
            if vendor:
                return vendor, "onvif"
        return "ONVIF", "onvif"

    async def _connect_autodetect(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        vendor: str | None = None,
        *,
        ask_addresses: bool = True,
    ) -> Any:
        """Return a CONNECTED NVR/camera adapter.

        Without ``ask_addresses`` an ONVIF device is not asked for channel 1's stream
        addresses as it connects: that is up to 5 s of a caller that does not use them.

        The pre-add discover/test flow has no saved vendor, and the old code
        hardcoded ONVIF — so a Hikvision NVR with ONVIF disabled or returning a
        SOAP fault (common on Hikvision) failed even though its ISAPI works. Now:
        if the vendor is known use it directly; otherwise try Hikvision ISAPI
        first (the primary NVR vendor), then fall back to ONVIF. Failed attempts
        are disconnected; the last connect error is raised if none succeed.

        SSRF guard: the pre-add discover/test/import flows take a
        caller-supplied host, so an authenticated operator could otherwise
        aim the server at loopback / cloud-metadata (169.254.169.254) /
        link-local. Validate the host through the same project SSRF policy the
        ``update_nvr`` PATCH path uses BEFORE any outbound connect. Private
        RFC1918 ranges stay allowed by design (cameras/NVRs live on the LAN);
        only loopback/metadata/link-local are blocked, so legitimate device
        connections are unaffected. A public address is refused too
        (CameraHostRefused): the login is sent to none, typed or stored (E791).
        """
        from app.modules.cameras.schemas import _validate_host_not_ssrf

        try:
            await asyncio.to_thread(_validate_host_not_ssrf, str(host))
        except ValueError as exc:
            raise CameraError(str(exc)) from exc
        await asyncio.to_thread(refuse_a_public_camera_host, host)

        v = (vendor or "").lower().strip()
        if v == "hikvision":
            order: list[str | None] = ["hikvision"]
        elif v:
            order = [None]  # any other explicit vendor → ONVIF
        else:
            order = ["hikvision", None]  # autodetect: ISAPI first, then ONVIF

        last_exc: Exception | None = None
        for vend in order:
            # In a thread: every adapter looks the name it is made for up (E830).
            adapter = await asyncio.to_thread(
                self._create_adapter, host, port, username, password, vendor=vend
            )
            if not ask_addresses:
                adapter.asks_addresses = False
            try:
                if await adapter.connect():
                    return adapter
                with contextlib.suppress(Exception):
                    await adapter.disconnect()
            except Exception as exc:  # noqa: BLE001 — fall through to the next adapter
                last_exc = exc
                with contextlib.suppress(Exception):
                    await adapter.disconnect()
        if last_exc is not None:
            raise last_exc
        raise CameraError("Cannot connect to device — check host, port, and credentials")

    # ── 1. Test Connection ───────────────────────────────────────────────

    async def test_connection(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        vendor: str | None = None,
    ) -> dict[str, Any]:
        """
        Test connection to an NVR and return device info.

        Returns::

            {
                "success": True,
                "device_id": "...",
                "device_name": "Office NVR",
                "device_type": "NVR",
                "model": "DS-7608NI-K2",
                "firmware_version": "V4.62.210",
                "serial_number": "...",
                "mac_address": "...",
            }
        """
        adapter: Any = None
        try:
            adapter = await self._connect_autodetect(
                host, port, username, password, vendor, ask_addresses=False
            )
            info = adapter.device_info
            # Who answered, for the import: a Hikvision camera was saved as an unknown
            # ONVIF one, which its health poll and its settings tabs skip (E161).
            vendor_name, adapter_type = self._detect_vendor(adapter, info)
            mac = info.get("macAddress", "")
            if not mac and hasattr(adapter, "mac_address"):
                # ONVIF: a question of its own, for a device without a serial number (E621).
                mac = await adapter.mac_address()
            return {
                "success": True,
                "vendor": vendor_name,
                "adapter_type": adapter_type,
                "device_id": info.get("deviceID", info.get("serial", "")),
                "device_name": info.get("deviceName", ""),
                "device_type": info.get("deviceType", ""),
                "model": info.get("model", ""),
                "firmware_version": info.get("firmware", ""),
                "serial_number": info.get("serial", ""),
                "mac_address": mac,
            }
        except AdapterAuthenticationError:
            return {"success": False, "error": "Authentication failed — check username/password"}
        except AdapterConnectionError:
            return {"success": False, "error": "Cannot reach device — check host and port"}
        except CameraHostRefused:
            raise
        except Exception as exc:
            logger.error("NVR test connection failed: %s", exc)
            return {"success": False, "error": "Connection failed"}
        finally:
            if adapter is not None:
                with contextlib.suppress(Exception):
                    await adapter.disconnect()

    # ── 2. Discover Channels ─────────────────────────────────────────────

    async def discover_channels(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        vendor: str | None = None,
        *,
        ask_addresses: bool = True,
        missing_addresses: Mapping[int, list[str]] | None = None,
        began: float | None = None,
    ) -> dict[str, Any]:
        """
        Discover all camera channels + storage on the NVR.

        With ``missing_addresses`` an ONVIF device is asked for the addresses that the
        stored cameras lack, by channel, and for all of a new one's
        (``_add_reported_addresses``), in a request that ``began`` then. Without
        ``ask_addresses`` it is asked for none: "rtsp_main" and "rtsp_sub" are guesses.

        Returns::

            {
                "nvr": { device info dict },
                "channels": [
                    {
                        "channel_id": 1,
                        "name": "Front Door",
                        "enabled": True,
                        "online": True,
                        "source_ip": "192.168.1.100",
                        "has_ptz": False,
                        "rtsp_main": "rtsp://...",
                        "rtsp_sub": "rtsp://...",
                    },
                    ...
                ],
                "storage": { total_gb, used_gb, free_gb, ... },
            }
        """
        adapter = await self._connect_autodetect(
            host, port, username, password, vendor, ask_addresses=ask_addresses
        )
        try:
            # Discover NVR + all camera channels (adapter already connected)
            devices = await adapter.discover_devices()
            nvr_dev = next((d for d in devices if d.device_type == "nvr"), None)
            cam_devs = [d for d in devices if d.device_type in ("camera", "camera_ptz")]

            # Build RTSP URLs for each channel
            channels: list[dict[str, Any]] = []
            for cam in cam_devs:
                ch_id = cam.raw_data.get("channel_id", 1)

                # Build RTSP URLs and strip credentials for the response
                rtsp_main = adapter.get_rtsp_url(
                    device_id="",
                    channel=ch_id,
                    stream="main",
                )
                rtsp_sub = adapter.get_rtsp_url(
                    device_id="",
                    channel=ch_id,
                    stream="sub",
                )
                # Sanitise: replace user:pass@ with placeholder
                import re as _re

                _cred_re = _re.compile(r"://[^@]+@")
                rtsp_main_safe = _cred_re.sub("://***:***@", rtsp_main)
                rtsp_sub_safe = _cred_re.sub("://***:***@", rtsp_sub)

                channels.append(
                    {
                        "channel_id": ch_id,
                        "name": cam.name,
                        "enabled": cam.raw_data.get("enabled", True),
                        "online": cam.raw_data.get("online", False),
                        # For the sync; not part of the Discover reply.
                        "online_reported": cam.raw_data.get(
                            "online_reported", "online" in cam.raw_data
                        ),
                        "source_ip": cam.raw_data.get("source_ip", ""),
                        "has_ptz": cam.device_type == "camera_ptz",
                        "has_audio": any(
                            c.value.startswith("camera.audio") for c in (cam.capabilities or [])
                        ),
                        "rtsp_main": rtsp_main_safe,
                        "rtsp_sub": rtsp_sub_safe,
                    }
                )
            if missing_addresses is not None:
                await _add_reported_addresses(
                    adapter,
                    channels,
                    missing_addresses,
                    asyncio.get_running_loop().time() if began is None else began,
                )

            # Storage info. An adapter without a storage read (ONVIF) answers with a
            # refusal object, not a dict: no storage, not a failed import (E160).
            storage = await adapter.get_storage_info()
            if not isinstance(storage, dict):
                storage = {}
            storage.pop("unsupported", None)  # for the storage read's own 501

            # Determine device type: if no NVR device found and we have
            # camera devices, the target is a standalone camera, not an NVR.
            if nvr_dev:
                detected_type = "nvr"
                device_info = {
                    "device_id": nvr_dev.serial_number or "",
                    "name": nvr_dev.name or "",
                    "model": nvr_dev.model or "",
                    "firmware": nvr_dev.firmware_version or "",
                    "serial_number": nvr_dev.serial_number or "",
                    "mac_address": nvr_dev.mac_address or "",
                }
            elif cam_devs:
                # Standalone camera — use the first (only) camera's info
                cam = cam_devs[0]
                detected_type = "camera"
                device_info = {
                    "device_id": cam.serial_number or "",
                    "name": cam.name or "",
                    "model": cam.model or "",
                    "firmware": cam.firmware_version or "",
                    "serial_number": cam.serial_number or "",
                    "mac_address": cam.mac_address or "",
                }
            else:
                detected_type = "unknown"
                device_info = {
                    "device_id": "",
                    "name": "",
                    "model": "",
                    "firmware": "",
                    "serial_number": "",
                    "mac_address": "",
                }

            # discovery
            # responses pass through ``redact_secrets`` so any vendor
            # field the device exposes (``snmp_community``, ``token``,
            # ``api_key`` …) gets masked before reaching the operator's
            # browser. Same contract as every other reference adapter.
            from app.core.redaction import redact_secrets

            maker, _type = self._detect_vendor(adapter, getattr(adapter, "device_info", None))
            return redact_secrets(
                {
                    # For the sync, as below: who made it, if it said so.
                    "vendor": None if maker.upper() == "ONVIF" else maker,
                    "device_type": detected_type,
                    "nvr": device_info,
                    "channels": channels,
                    # For the sync; not part of the Discover reply.
                    "channels_read": getattr(adapter, "channel_list_read", True) is not False,
                    "storage": storage,
                }
            )
        finally:
            await adapter.disconnect()

    # ── 3. Import NVR + Cameras ──────────────────────────────────────────

    async def import_nvr(
        self,
        organization_id: UUID,
        site_id: UUID,
        host: str,
        port: int,
        username: str,
        password: str,
        nvr_name: str | None = None,
        selected_channels: list[int] | None = None,
        *,
        before_sync: Callable[[Any], Awaitable[None]] | None = None,
    ) -> dict[str, Any]:
        """
        Import an NVR and its cameras into the database.

        Args:
            organization_id: Owning org.
            site_id: Site the NVR belongs to.
            host, port, username, password: Connection details.
            nvr_name: Override auto-detected name.
            selected_channels: Channel IDs to import (``None`` = all enabled).
            before_sync: Called with a recorder that was imported before, which is
                synced instead; it raises when the caller may not do that.

        Returns::

            {"nvr": <NVR>, "cameras": [<Camera>, ...], "skipped": int}
        """
        from app.core.crypto import encrypt_credential
        from app.modules.cameras.models import NVR, Camera

        # 1. Discover. Not the addresses: a recorder that is here already is synced
        # below, which asks for those it needs.
        began = asyncio.get_running_loop().time()
        discovery = await self.discover_channels(
            host, port, username, password, ask_addresses=False
        )
        nvr_info = discovery["nvr"]
        channels = discovery["channels"]
        storage = discovery.get("storage", {})

        # 2. Check for duplicate (scoped to org for tenant isolation)
        serial = _own_serial(nvr_info.get("serial_number"))
        ext_id = _own_serial(nvr_info.get("device_id")) or serial
        known, first = _stored_as(NVR, site_id, nvr_info, host, port)
        if ext_id:
            known = NVR.external_device_id == ext_id
        ours = (NVR.organization_id == organization_id, NVR.deleted_at.is_(None))
        existing = await self.db.execute(select(NVR).where(known, *ours).order_by(*first).limit(1))
        existing_nvr = existing.scalar_one_or_none()
        if existing_nvr is not None:
            # Idempotent re-import: the NVR already exists → re-sync its
            # channels instead of dead-ending the wizard with an error.
            # "Discover → Import" on a known NVR now smoothly refreshes it
            # (adds new channels, updates existing). sync_nvr commits.
            if before_sync is not None:
                await before_sync(existing_nvr)
            sync_counts = await self.sync_nvr(
                existing_nvr.id, organization_id=organization_id, automatic=True, began=began
            )
            cam_rows = await self.db.execute(
                select(Camera).where(
                    Camera.nvr_id == existing_nvr.id,
                    Camera.deleted_at.is_(None),
                )
            )
            cams = list(cam_rows.scalars().all())
            return {
                "nvr_id": existing_nvr.id,
                "nvr_name": existing_nvr.name,
                "cameras_imported": int(sync_counts.get("added", 0)),
                "cameras_skipped": 0,
                "cameras": [{"id": c.id, "name": c.name, "channel_id": c.channel_id} for c in cams],
                "synced": True,
                # For the audit entry; not part of the import's reply.
                "grants_taken_over": sync_counts.get("grants_taken_over", 0),
                "groups_taken_over": sync_counts.get("groups_taken_over", 0),
            }

        if not channels and not discovery.get("channels_read", True):
            # Its list was not read, it is not empty: the recorder was added without its
            # cameras, and that read as a success (E1470).
            raise CameraError(
                "the recorder did not give its channel list. Nothing was added; try again"
            )

        # One without a serial number, at the address of another that has its MAC address:
        # recorder software on another port of one computer, or the same on a new port. It
        # is added; the reply names the other one.
        same_device: list[Any] = []
        if not ext_id and (mac := _own_mac(nvr_info)):
            others = await self.db.execute(
                select(NVR.name, NVR.port, NVR.site_id)
                .where(_stored_mac(NVR) == mac, NVR.ip_address == host, *ours)
                .order_by(NVR.port)
            )
            same_device = [tuple(other) for other in others.all()]

        # Detect vendor/device_type from the adapter that actually connects
        # (autodetect: Hikvision ISAPI first, then ONVIF). A fresh
        # _create_adapter() defaults to ONVIF and would mis-tag a Hikvision NVR
        # as 'onvif', breaking streaming for the saved record.
        probe = await self._connect_autodetect(host, port, username, password, ask_addresses=False)
        try:
            detected_vendor, detected_device_type = self._detect_vendor(probe, nvr_info)
            await _add_reported_addresses(probe, channels, {}, began)
        finally:
            with contextlib.suppress(Exception):
                await probe.disconnect()

        if ext_id:
            # Defence-in-depth: clear external_device_id on any
            # soft-deleted NVR in this org so the unique constraint
            # doesn't block the new INSERT.
            from sqlalchemy import update as sa_update

            await self.db.execute(
                sa_update(NVR)
                .where(
                    NVR.external_device_id == ext_id,
                    NVR.organization_id == organization_id,
                    NVR.deleted_at.isnot(None),
                )
                .values(external_device_id=None)
            )

        # 3. Create NVR record
        await hold_live_site(self.db, site_id)
        nvr = NVR(
            organization_id=organization_id,
            site_id=site_id,
            name=nvr_name or nvr_info.get("name", host),
            ip_address=host,
            port=port,
            mac_address=nvr_info.get("mac_address"),
            username=username,
            password_encrypted=encrypt_credential(password),
            device_type=detected_device_type,
            external_device_id=ext_id or None,
            vendor=detected_vendor,
            model=nvr_info.get("model", ""),
            firmware_version=nvr_info.get("firmware", ""),
            serial_number=serial,
            channel_count=len(channels),
            storage_total_gb=storage.get("total_gb"),
            storage_used_gb=storage.get("used_gb"),
            status="online",
            last_synced_at=datetime.now(UTC),
        )
        self.db.add(nvr)
        await self.db.flush()  # get nvr.id

        # 4. Create Camera per selected channel
        imported: list[Any] = []
        skipped = 0

        for ch in channels:
            ch_id = ch["channel_id"]
            if selected_channels and ch_id not in selected_channels:
                skipped += 1
                continue
            if not ch.get("enabled", True):
                skipped += 1
                continue

            # If the NVR can enumerate this channel, it is reachable.
            # Hikvision <online> XML is unreliable for some firmware versions,
            # so we default to "online" for any enabled channel.
            camera = Camera(
                organization_id=organization_id,
                site_id=site_id,
                nvr_id=nvr.id,
                channel_id=ch_id,
                name=ch.get("name", f"Channel {ch_id}"),
                ip_address=ch.get("source_ip") or host,
                port=554,
                vendor=detected_vendor,
                model=nvr_info.get("model", ""),
                device_type=detected_device_type,
                username=username,
                password_encrypted=encrypt_credential(password),
                **_channel_addresses(ch, host, port),
                has_ptz=ch.get("has_ptz", False),
                has_audio=ch.get("has_audio", False),
                camera_type="ptz_camera" if ch.get("has_ptz") else "ip_camera",
                status="online",
                last_seen=datetime.now(UTC),
                # The recorder's name, so that a sync can tell a rename made here (E175).
                settings={"source_name": ch["name"]} if ch.get("name") else {},
            )
            self.db.add(camera)
            imported.append(camera)

        await self.db.commit()

        # Single refresh for the NVR (cameras are eagerly flushed above)
        await self.db.refresh(nvr)

        logger.info(
            "Imported NVR %s (%s) with %d cameras (%d skipped)",
            nvr.name,
            nvr.id,
            len(imported),
            skipped,
        )
        return {
            "nvr_id": nvr.id,
            "nvr_name": nvr.name,
            "cameras_imported": len(imported),
            "cameras_skipped": skipped,
            "cameras": [
                {
                    "id": cam.id,
                    "name": cam.name,
                    "channel_id": cam.channel_id,
                }
                for cam in imported
            ],
            # Name, port and site of each: the route says them to who may know them.
            "same_device": same_device,
        }

    # ── 3b. Import standalone camera ────────────────────────────────────

    async def import_standalone_camera(
        self,
        organization_id: UUID,
        site_id: UUID,
        host: str,
        port: int,
        username: str,
        password: str,
        camera_name: str | None = None,
    ) -> dict[str, Any]:
        """
        Import a standalone IP camera (not an NVR) into the database.

        Connects to the device, verifies it's a camera (not NVR), and
        creates a Camera record without an NVR parent.

        Returns::

            {"camera_id": <UUID>, "camera_name": str}
        """
        from app.core.crypto import encrypt_credential
        from app.modules.cameras.models import Camera
        from app.services.device_writes import adapter_has

        # 1. Test connection + get device info
        result = await self.test_connection(host, port, username, password)
        if not result.get("success"):
            raise CameraError(result.get("error", "Cannot connect to camera"))

        device_type_raw = (result.get("device_type") or "").lower()
        serial = _own_serial(result.get("serial_number"))

        # 2. Check for duplicate (scoped to org for tenant isolation). By the serial
        # number, which is what is stored: a Hikvision camera's device id is another
        # number, so it was never recognised (E534). There may be two of it by now.
        known, _first = _stored_as(Camera, site_id, result, host, port)
        if serial:
            known = Camera.serial_number == serial
        existing = await self.db.execute(
            select(Camera.id)
            .where(
                known,
                Camera.organization_id == organization_id,
                Camera.deleted_at.is_(None),
            )
            .limit(1)
        )
        if existing.scalar_one_or_none():
            raise CameraAlreadyImported(
                "This camera is already imported. Edit the existing camera to update its settings."
            )

        # 3. Determine camera type
        is_ptz = "ptz" in device_type_raw

        # 4. Build RTSP URLs (autodetect adapter: Hikvision ISAPI first, then ONVIF)
        adapter = None
        controls: dict[str, bool] | None = None
        # Only a Hikvision camera has Hikvision's addresses (E525).
        fixed: dict[str, Any] = (
            _hikvision_addresses(host, port, 1) if result.get("adapter_type") == "hikvision" else {}
        )
        snapshot_url = fixed.get("snapshot_url")
        rtsp_main: str | None
        rtsp_sub: str | None
        try:
            adapter = await self._connect_autodetect(host, port, username, password)
            # Without the adapter's masked login: "***:***" was stored, and live video
            # sent it as the login (E161).
            rtsp_main = _without_url_login(
                adapter.get_rtsp_url(device_id="", channel=1, stream="main")
            )
            rtsp_sub = _without_url_login(
                adapter.get_rtsp_url(device_id="", channel=1, stream="sub")
            )
            if hasattr(adapter, "reported_addresses"):
                # Without it the stream addresses above still stand.
                with contextlib.suppress(Exception):
                    snapshot_url = (await adapter.reported_addresses(1, ["snapshot_url"]))[
                        "snapshot_url"
                    ]
            # Its type says nothing of PTZ: the camera is asked, over ONVIF by its profiles
            # (E1811). A Hikvision camera that does not answer is asked again by the poll.
            is_ptz = is_ptz or getattr(adapter, "offers_ptz", False) is True
            if adapter_has(adapter, "get_ptz_controls"):
                with contextlib.suppress(Exception):
                    controls = await adapter.get_ptz_controls(result.get("model"))
        except Exception:
            rtsp_main = fixed.get("rtsp_main_stream")
            rtsp_sub = fixed.get("rtsp_sub_stream")
        finally:
            if adapter is not None:
                with contextlib.suppress(Exception):
                    await adapter.disconnect()

        # The port the import reached the camera on is its web port (ISAPI, ONVIF);
        # a standalone camera's ``port`` is its RTSP port, the one in the stream URL
        # (554 when the URL names none).
        try:
            rtsp_port = urlsplit(rtsp_main or "").port or 554
        except ValueError:
            rtsp_port = 554

        # 5. Create Camera record (no nvr_id)
        await hold_live_site(self.db, site_id)
        camera = Camera(
            organization_id=organization_id,
            site_id=site_id,
            nvr_id=None,
            channel_id=None,
            name=camera_name or result.get("device_name") or host,
            ip_address=host,
            port=rtsp_port,
            web_port=port,
            mac_address=result.get("mac_address"),
            # Both by the adapter that connected, never assumed: every unknown ONVIF
            # camera was once saved as Hikvision, and its reads hit ISAPI endpoints
            # the device does not have.
            vendor=result.get("vendor") or "unknown",
            model=result.get("model", ""),
            firmware_version=result.get("firmware_version", ""),
            serial_number=serial,
            device_type=result.get("adapter_type") or "onvif",
            username=username,
            password_encrypted=encrypt_credential(password),
            rtsp_main_stream=_storable(rtsp_main),
            rtsp_sub_stream=_storable(rtsp_sub),
            snapshot_url=_storable(snapshot_url),
            has_ptz=is_ptz,
            has_audio=False,
            camera_type=PTZ_TYPE if is_ptz else "ip_camera",
            status="online",
            last_seen=datetime.now(UTC),
        )
        if isinstance(controls, dict):
            keep_ptz_controls(camera, controls, (result.get("firmware_version") or "").strip())
            use_ptz_controls(camera)
            if controls.get("pan_tilt") is True:
                camera.camera_type = PTZ_TYPE
        self.db.add(camera)
        await self.db.commit()
        await self.db.refresh(camera)

        logger.info(
            "Imported standalone camera %s (%s) at %s:%d",
            camera.name,
            camera.id,
            host,
            port,
        )
        return {
            "camera_id": camera.id,
            "camera_name": camera.name,
        }

    # ── 4. Sync NVR ─────────────────────────────────────────────────────

    async def sync_nvr(
        self,
        nvr_id: UUID,
        *,
        organization_id: UUID | None = None,
        automatic: bool = False,
        began: float | None = None,
    ) -> dict[str, Any]:
        """
        Re-sync an imported NVR: discover current channels, add new ones,
        mark missing offline, update storage stats.

        ``automatic``: nobody asked for it by hand. An ONVIF recorder is then not asked
        again for a channel that has its main stream address: many have no sub stream or
        snapshot to report, and were asked every time. ``began``: when the request did, for
        the time it may take.

        Returns::

            {"added": [Camera, ...], "removed": [Camera, ...], "updated": [Camera, ...]}
        """
        from app.core.crypto import decrypt_credential
        from app.modules.cameras.models import NVR, Camera

        # 1. Load NVR (org-scoped for tenant isolation)
        q = select(NVR).where(NVR.id == nvr_id, NVR.deleted_at.is_(None))
        if organization_id:
            q = q.where(NVR.organization_id == organization_id)
        result = await self.db.execute(q)
        nvr = result.scalar_one_or_none()
        if not nvr:
            raise NVRNotFoundError(nvr_id)

        if not nvr.password_encrypted:
            raise CameraError("NVR has no stored credentials for sync")
        # The stored login is about to go to the stored host: same point-of-use
        # check as the snapshot path and the camera tasks.
        from app.modules.cameras.host_guard import CameraHostRefused, check_stored_camera_host

        try:
            address = await asyncio.to_thread(check_stored_camera_host, nvr.ip_address)
        except CameraHostRefused as exc:
            raise CameraError(str(exc)) from exc
        password = decrypt_credential(nvr.password_encrypted)

        # A recorder stored as Hikvision is read as one. The autodetection went on to
        # ONVIF when it missed one ISAPI sign-in, and what that reported replaced its
        # cameras' addresses (E525).
        hikvision = recorder_adapter_vendor(nvr) == "hikvision" and nvr.device_type != "onvif"
        stored = (
            []
            if hikvision
            else (
                await self.db.execute(
                    select(Camera).where(Camera.nvr_id == nvr_id, Camera.deleted_at.is_(None))
                )
            )
            .scalars()
            .all()
        )

        missing = {
            cam.channel_id: _missing_addresses(cam, nvr.ip_address, nvr.port or 80)
            for cam in stored
            if cam.channel_id
        }
        if automatic:
            missing = {
                n: lacks if "rtsp_main_stream" in lacks else [] for n, lacks in missing.items()
            }

        # 2. Discover current state, at the checked address (not the stored name)
        discovery = await self.discover_channels(
            address,
            nvr.port or 80,
            nvr.username or "",
            password,
            "hikvision" if hikvision else None,
            ask_addresses=False,
            missing_addresses=missing,
            began=began,
        )
        live_channels = {ch["channel_id"]: ch for ch in discovery["channels"]}
        # False with channels: a list that may leave some out (E1471).
        channels_read = discovery.get("channels_read", True)
        if not channels_read and not live_channels:
            # No list, not an empty one: every camera was marked offline and the NVR
            # stored with 0 channels (E164).
            raise CameraError(
                f"NVR {nvr.name} did not give its channel list; its cameras were not changed"
            )

        # Read again, locked, for the short write: the recorder answered over seconds,
        # and an operator's change made meanwhile (maintenance, for one) is read, not
        # overwritten. The health poll locks its write the same way (R12).
        locked = (
            await self.db.execute(
                select(NVR)
                .where(NVR.id == nvr.id, NVR.deleted_at.is_(None))
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if locked is None:
            raise NVRNotFoundError(nvr_id)
        nvr = locked

        # 3. Load DB cameras for this NVR (org-scoped for defense-in-depth)
        db_result = await self.db.execute(
            select(Camera)
            .where(
                Camera.nvr_id == nvr_id,
                Camera.deleted_at.is_(None),
                Camera.organization_id == nvr.organization_id,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        existing = {cam.channel_id: cam for cam in db_result.scalars().all() if cam.channel_id}

        added: list[Any] = []
        removed: list[Any] = []
        updated: list[Any] = []
        status_before = [(cam, cam.status) for cam in existing.values()]

        # 4. New channels → create cameras
        for ch_id, ch in live_channels.items():
            if ch_id not in existing:
                camera = Camera(
                    organization_id=nvr.organization_id,
                    site_id=nvr.site_id,
                    nvr_id=nvr.id,
                    channel_id=ch_id,
                    name=ch.get("name", f"Channel {ch_id}"),
                    ip_address=ch.get("source_ip") or nvr.ip_address,
                    port=554,
                    vendor=nvr.vendor or "Hikvision",
                    device_type=nvr.device_type or "hikvision",
                    username=nvr.username,
                    password_encrypted=nvr.password_encrypted,
                    **_channel_addresses(ch, nvr.ip_address, nvr.port or 80, reached_at=address),
                    has_ptz=ch.get("has_ptz", False),
                    has_audio=ch.get("has_audio", False),
                    camera_type="ptz_camera" if ch.get("has_ptz") else "ip_camera",
                    status=(
                        ("online" if ch.get("online") else "offline")
                        if ch.get("online_reported", True)
                        else "unknown"
                    ),
                    settings={"source_name": ch["name"]} if ch.get("name") else {},
                )
                self.db.add(camera)
                added.append(camera)
            else:
                # Update existing: keep RTSP URLs from DB (already have real creds). An
                # ONVIF recorder's own address goes where there is none, or Hikvision's
                # from an import before E525.
                cam = existing[ch_id]
                if ch.get("addresses"):
                    guessed = _hikvision_addresses(nvr.ip_address, nvr.port or 80, ch_id)
                    for field, url in _channel_addresses(
                        ch, nvr.ip_address, nvr.port or 80, reached_at=address
                    ).items():
                        if url and getattr(cam, field) in (None, "", guessed[field]):
                            setattr(cam, field, url)
                if channels_read:  # another list may know it as "Channel 1" only
                    _apply_recorder_name(cam, ch.get("name"))
                # The channel list carries no online state of its own. When the status
                # read failed or left this channel out, the camera keeps its status, as
                # in the health poll: one failed read marked every camera offline (E164).
                if ch.get("online_reported", True):
                    cam.status = _synced_camera_status(cam.status, bool(ch.get("online")))
                updated.append(cam)

        grants, groups = await self._take_over_access(nvr.id, added) if added else (0, 0)

        # 5. Missing channels → mark offline (one in maintenance keeps it, R12)
        for ch_id, cam in existing.items():
            if ch_id not in live_channels and channels_read:
                cam.status = _synced_camera_status(cam.status, False)
                removed.append(cam)

        # 6. Update NVR metadata
        storage = discovery.get("storage", {})
        if storage and "total_gb" in storage:
            nvr.storage_total_gb = storage["total_gb"]
            nvr.storage_used_gb = storage.get("used_gb")
        if channels_read:
            nvr.channel_count = len(live_channels)
        # Saved without a vendor, a recorder's own pages asked it over ONVIF, also a
        # Hikvision one, whose recordings and settings failed. What it says is kept (E1257).
        if not (nvr.vendor or "").strip() and discovery.get("vendor"):
            nvr.vendor = str(discovery["vendor"])[:100]
        # The recorder answered: it was seen now. Its device's status is dated by
        # last_seen (R3), so a sync that left it old was undone by the stale sweep.
        nvr.last_synced_at = nvr.last_seen = datetime.now(UTC)
        # Maintenance is the operator's: a sync leaves it, as the health poll does (R12).
        if nvr.status != "maintenance":
            nvr.status = "online"

        await self.db.commit()
        # As the health poll does: it finds nothing changed after this, so a camera that
        # a sync found offline never told anyone (E1472).
        for cam, previous in status_before:
            await publish_camera_status_change(cam, previous)

        logger.info(
            "NVR sync %s: +%d -%d ~%d",
            nvr.name,
            len(added),
            len(removed),
            len(updated),
        )
        return {
            "added": len(added),
            "removed": len(removed),
            "updated": len(updated),
            "grants_taken_over": grants,
            "groups_taken_over": groups,
        }

    async def _take_over_access(self, nvr_id: UUID, added: list[Any]) -> tuple[int, int]:
        """Give cameras new on their channel the grants and the groups of the last camera
        deleted there: whoever a grant limits could delete the camera, and the next sync
        made it again without the limit (E594). Copied, not moved: the recordings of the
        deleted camera still ask its own. How many of each, for whoever did not expect it."""
        from app.modules.cameras.models import Camera, CameraAccessGrant, CameraGroupMember

        await self.db.flush()  # the new cameras' ids
        deleted = await self.db.execute(
            select(Camera.channel_id, Camera.id)
            .where(
                Camera.nvr_id == nvr_id,
                Camera.channel_id.in_([camera.channel_id for camera in added]),
                Camera.deleted_at.is_not(None),
            )
            .order_by(Camera.deleted_at)
        )
        last: dict[int | None, UUID] = dict(deleted.tuples().all())  # the latest one stays
        if not last:
            return 0, 0
        now_on = {last[c.channel_id]: c.id for c in added if c.channel_id in last}

        async def copy(model: Any) -> int:
            rows = (await self.db.scalars(select(model).where(model.camera_id.in_(now_on)))).all()
            kept = [
                column.key
                for column in model.__table__.columns
                if column.key not in ("id", "camera_id", "created_at", "updated_at")
            ]
            for row in rows:
                copied = {name: getattr(row, name) for name in kept}
                self.db.add(model(camera_id=now_on[row.camera_id], **copied))
            return len(rows)

        return await copy(CameraAccessGrant), await copy(CameraGroupMember)


# ═══════════════════════════════════════════════════════════════════════════════
# Camera Access Control Service (Per-Camera RBAC)
# ═══════════════════════════════════════════════════════════════════════════════


async def recorder_cameras(session: AsyncSession, nvr_id: UUID) -> dict[int, set[UUID]]:
    """Whose grants decide what a caller sees of each channel of a recorder: its camera's,
    or those of the last one deleted while the channel has none (E594)."""
    from app.modules.cameras.models import Camera

    rows = await session.execute(
        select(func.coalesce(Camera.channel_id, 1), Camera.id, Camera.deleted_at)
        .where(Camera.nvr_id == nvr_id)
        .order_by(Camera.deleted_at.desc().nulls_first())
    )
    found: dict[int, set[UUID]] = {}
    for channel, camera_id, deleted_at in rows.tuples().all():
        if deleted_at is None or channel not in found:
            found.setdefault(channel, set()).add(camera_id)
    return found


async def group_cameras(session: AsyncSession, group_id: UUID) -> dict[UUID, UUID]:
    """The cameras a group's grants are about, and the site of each. A deleted camera stays a
    member and is none of them, unless it was the last on a channel that has no other: the
    next sync makes that one again in this group, at the recorder's site, and a grant given
    meanwhile would show it (E594)."""
    from app.modules.cameras.models import NVR, Camera, CameraGroupMember

    rows = await session.execute(
        select(Camera.id, Camera.site_id, Camera.deleted_at, NVR.id, NVR.site_id)
        .join(CameraGroupMember, CameraGroupMember.camera_id == Camera.id)
        .outerjoin(NVR, and_(NVR.id == Camera.nvr_id, NVR.deleted_at.is_(None)))
        .where(CameraGroupMember.group_id == group_id)
    )
    members = rows.tuples().all()
    covered = {camera_id: site for camera_id, site, deleted_at, *_ in members if not deleted_at}
    for camera_id, _, deleted_at, nvr_id, nvr_site in members:
        if deleted_at and nvr_id:
            on_channels = (await recorder_cameras(session, nvr_id)).values()
            if any(camera_id in cameras for cameras in on_channels):
                covered[camera_id] = nvr_site
    return covered


async def group_members(session: AsyncSession, group_id: UUID) -> dict[UUID, UUID]:
    """Every camera in a group and its site, the deleted ones too: the group's grants go on
    deciding who sees what those recorded, so who deletes the group answers for them as
    well (E852). One that was deleted on a recorder is at the recorder's site."""
    from app.modules.cameras.models import NVR, Camera, CameraGroupMember

    site = case(
        (Camera.deleted_at.is_(None), Camera.site_id),
        else_=func.coalesce(NVR.site_id, Camera.site_id),
    )
    rows = await session.execute(
        select(Camera.id, site)
        .join(CameraGroupMember, CameraGroupMember.camera_id == Camera.id)
        .outerjoin(NVR, and_(NVR.id == Camera.nvr_id, NVR.deleted_at.is_(None)))
        .where(CameraGroupMember.group_id == group_id)
    )
    return dict(rows.tuples().all())


async def group_sites(session: AsyncSession, group_id: UUID) -> set[UUID]:
    """The sites of the cameras in a group now, or of its last ones when all are deleted:
    who has them takes a grant on the group away. A camera that may come back at another
    site does not keep it."""
    from app.modules.cameras.models import Camera, CameraGroupMember

    rows = await session.execute(
        select(Camera.site_id, Camera.deleted_at)
        .join(CameraGroupMember, CameraGroupMember.camera_id == Camera.id)
        .where(CameraGroupMember.group_id == group_id)
    )
    members = rows.tuples().all()
    now = {site for site, deleted_at in members if deleted_at is None}
    return now or {site for site, _ in members}


class CameraAccessService:
    """
    Per-camera / per-group access grant management.

    Supplements the org-wide role system with fine-grained camera permissions:
      - Org admins+ bypass (implicit full access)
      - Explicit camera grants (viewer / operator / full)
      - Group grants (apply to all members)
      - Time-limited access (expires_at)
    """

    def __init__(self, db: AsyncSession):
        self.db = db

    async def list_grants(
        self,
        organization_id: UUID,
        *,
        camera_id: UUID | None = None,
        user_id: UUID | None = None,
        accessible_site_ids: set[UUID] | list[UUID] | None = None,
    ) -> list[Any]:
        """List access grants, optionally filtered by camera or user.

        ``accessible_site_ids``: when non-None (site-limited caller), only the grants on a
        camera in these sites, or on a group with one: they say who sees those cameras."""
        from app.models.core import User
        from app.modules.cameras.models import Camera, CameraAccessGrant, CameraGroupMember

        q = (
            select(CameraAccessGrant, User.email, User.full_name)
            .outerjoin(User, CameraAccessGrant.user_id == User.id)
            # A deleted account sees nothing any more, so its grants say nothing (E1757).
            .where(CameraAccessGrant.organization_id == organization_id, User.deleted_at.is_(None))
        )
        if camera_id:
            q = q.where(CameraAccessGrant.camera_id == camera_id)
        if user_id:
            q = q.where(CameraAccessGrant.user_id == user_id)
        if accessible_site_ids is not None:
            # A deleted camera counts for its own grants: they go on deciding who sees its
            # recordings. Not for a group's: the group shows this caller nothing of it.
            # freesdn:include-deleted
            reached = select(Camera.id).where(Camera.site_id.in_(list(accessible_site_ids)))
            q = q.where(
                or_(
                    CameraAccessGrant.camera_id.in_(reached),
                    CameraAccessGrant.group_id.in_(
                        select(CameraGroupMember.group_id).where(
                            CameraGroupMember.camera_id.in_(
                                reached.where(Camera.deleted_at.is_(None))
                            )
                        )
                    ),
                )
            )
        q = q.order_by(CameraAccessGrant.created_at.desc()).limit(500)

        result = await self.db.execute(q)
        rows = result.all()
        return [
            {
                "id": str(grant.id),
                "user_id": str(grant.user_id),
                "camera_id": str(grant.camera_id) if grant.camera_id else None,
                "group_id": str(grant.group_id) if grant.group_id else None,
                "access_level": grant.access_level,
                "can_live": grant.can_live,
                "can_playback": grant.can_playback,
                "can_ptz": grant.can_ptz,
                "can_export": grant.can_export,
                "can_configure": grant.can_configure,
                "expires_at": grant.expires_at.isoformat() if grant.expires_at else None,
                "created_at": grant.created_at.isoformat() if grant.created_at else None,
                "user_email": email,
                "user_name": name,
            }
            for grant, email, name in rows
        ]

    async def create_grant(
        self,
        organization_id: UUID,
        *,
        user_id: UUID,
        camera_id: UUID | None = None,
        group_id: UUID | None = None,
        access_level: str = "viewer",
        can_live: bool = True,
        can_playback: bool = False,
        can_ptz: bool = False,
        can_export: bool = False,
        can_configure: bool = False,
        expires_at: datetime | None = None,
        created_by: UUID | None = None,
    ) -> Any:
        """Create a new camera access grant."""
        from app.modules.cameras.models import CameraAccessGrant

        grant = CameraAccessGrant(
            user_id=user_id,
            camera_id=camera_id,
            group_id=group_id,
            access_level=access_level,
            can_live=can_live,
            can_playback=can_playback,
            can_ptz=can_ptz,
            can_export=can_export,
            can_configure=can_configure,
            organization_id=organization_id,
            expires_at=expires_at,
            created_by=created_by,
        )
        self.db.add(grant)
        await self.db.commit()
        await self.db.refresh(grant)
        return grant

    async def group_within_sites(
        self,
        group_id: UUID | None,
        accessible_site_ids: set[UUID] | list[UUID] | None,
        *,
        to_revoke: bool = False,
    ) -> bool:
        """Whether every camera in a group is in the caller's sites.

        A group grant reaches each camera in the group, so a site-limited
        caller may create or change one only when the group has cameras
        (``group_cameras``) and all of them are in their sites (found in
        review of 26.11.3: group grants were allowed outright). ``None``
        means a caller who is not site-limited.

        ``to_revoke``: a grant is taken away by who has its ``group_sites``.
        """
        if accessible_site_ids is None:
            return True
        if group_id is None:
            return False
        if to_revoke:
            sites = await group_sites(self.db, group_id)
        else:
            sites = set((await group_cameras(self.db, group_id)).values())
        return bool(sites) and sites <= set(accessible_site_ids)

    async def _grant_in_accessible_sites(
        self,
        grant: Any,
        accessible_site_ids: set[UUID] | list[UUID] | None,
        *,
        to_revoke: bool = False,
    ) -> bool:
        """Whether a site-limited caller may touch this grant.

        Mirrors ``create_access_grant``: the per-user site grant is enforced via
        the grant's *camera* (the only target with a site). Camera-targeted
        grants must live in a granted site; group-targeted grants have no site
        (a CameraGroup is org-scoped only), so they stay reachable exactly as
        the create path leaves them unfiltered. ``None`` means a non
        site-limited caller (super/org) — always allowed.
        """
        if accessible_site_ids is None:
            return True
        if grant.camera_id is None:
            return await self.group_within_sites(
                grant.group_id, accessible_site_ids, to_revoke=to_revoke
            )
        from app.modules.cameras.models import Camera

        result = await self.db.execute(
            select(Camera.id).where(
                Camera.id == grant.camera_id,
                Camera.site_id.in_(list(accessible_site_ids)),
            )
        )
        return result.scalar_one_or_none() is not None

    async def update_grant(
        self,
        grant_id: UUID,
        organization_id: UUID,
        *,
        accessible_site_ids: set[UUID] | list[UUID] | None = None,
        **kwargs: Any,
    ) -> Any:
        """Update an existing grant. Returns updated grant or None.

        ``accessible_site_ids``: when non-None (site-limited caller), the grant
        is only mutable if its target camera lives in a granted site — so a
        site-limited operator cannot edit a sibling-site grant (treated as
        not-found → None). An empty set is fail-closed.
        """
        from app.modules.cameras.models import CameraAccessGrant

        result = await self.db.execute(
            select(CameraAccessGrant).where(
                CameraAccessGrant.id == grant_id,
                CameraAccessGrant.organization_id == organization_id,
            )
        )
        grant = result.scalar_one_or_none()
        if not grant:
            return None

        if not await self._grant_in_accessible_sites(grant, accessible_site_ids):
            return None

        _ALLOWED_UPDATE_FIELDS = {
            "access_level",
            "can_live",
            "can_playback",
            "can_ptz",
            "can_export",
            "can_configure",
            "expires_at",
        }
        for key, value in kwargs.items():
            if key in _ALLOWED_UPDATE_FIELDS:
                setattr(grant, key, value)

        await self.db.commit()
        await self.db.refresh(grant)
        return grant

    async def delete_grant(
        self,
        grant_id: UUID,
        organization_id: UUID,
        *,
        accessible_site_ids: set[UUID] | list[UUID] | None = None,
    ) -> bool:
        """Delete an access grant. Returns True if deleted.

        ``accessible_site_ids``: when non-None (site-limited caller), the grant
        is only deletable if its target camera lives in a granted site — so a
        site-limited operator cannot revoke a sibling-site grant (treated as
        not-found → False). An empty set is fail-closed.
        """
        from app.modules.cameras.models import CameraAccessGrant

        result = await self.db.execute(
            select(CameraAccessGrant).where(
                CameraAccessGrant.id == grant_id,
                CameraAccessGrant.organization_id == organization_id,
            )
        )
        grant = result.scalar_one_or_none()
        if not grant:
            return False

        if not await self._grant_in_accessible_sites(grant, accessible_site_ids, to_revoke=True):
            return False

        await self.db.delete(grant)
        await self.db.commit()
        return True

    async def cameras_refused(self, user_id: UUID, flag: str) -> set[UUID]:
        """The cameras a grant of this user covers without ``flag`` ("can_playback"), for
        a list to leave out. ``check_access`` for many cameras at once, in its order: a
        running grant on the camera decides, else those on its groups together."""
        from sqlalchemy import or_

        from app.modules.cameras.models import (
            CameraAccessGrant,
            CameraGroup,
            CameraGroupMember,
        )

        allowed = getattr(CameraAccessGrant, flag)
        running = (
            CameraAccessGrant.user_id == user_id,
            or_(
                CameraAccessGrant.expires_at.is_(None),
                CameraAccessGrant.expires_at > datetime.now(UTC),
            ),
        )
        by_group = await self.db.execute(
            select(CameraGroupMember.camera_id, func.bool_or(allowed))
            .join(CameraGroup, CameraGroup.id == CameraGroupMember.group_id)
            .join(CameraAccessGrant, CameraAccessGrant.group_id == CameraGroup.id)
            .where(*running, CameraGroup.deleted_at.is_(None))
            .group_by(CameraGroupMember.camera_id)
        )
        direct = await self.db.execute(
            select(CameraAccessGrant.camera_id, allowed).where(
                *running, CameraAccessGrant.camera_id.is_not(None)
            )
        )
        decided: dict[UUID | None, bool] = dict(by_group.tuples().all())
        decided.update(direct.tuples().all())
        return {camera_id for camera_id, may in decided.items() if camera_id and not may}

    async def check_access(
        self,
        user_id: UUID,
        camera_id: UUID,
        organization_id: UUID,
        *,
        user_role: str | None = None,
    ) -> dict[str, Any]:
        """
        Check effective permissions for a user on a specific camera.

        Resolution order:
        1. Org admin+ → full access (role-based bypass)
        2. Direct camera grant → use it
        3. Group grants → merge (highest wins)
        4. No grant → deny
        """
        from app.modules.cameras.models import (
            Camera,
            CameraAccessGrant,
            CameraGroup,
            CameraGroupMember,
        )

        # 0. Verify camera belongs to the organization
        cam_result = await self.db.execute(
            select(Camera.id).where(
                Camera.id == camera_id,
                Camera.organization_id == organization_id,
                Camera.deleted_at.is_(None),
            )
        )
        if not cam_result.scalar_one_or_none():
            return {
                "has_access": False,
                "access_level": None,
                "can_live": False,
                "can_playback": False,
                "can_ptz": False,
                "can_export": False,
                "can_configure": False,
                "grant_source": None,
            }

        # 1. Org admins+ get implicit full access
        admin_roles = {"super_admin", "admin", "org_admin"}
        if user_role and user_role in admin_roles:
            return {
                "has_access": True,
                "access_level": "full",
                "can_live": True,
                "can_playback": True,
                "can_ptz": True,
                "can_export": True,
                "can_configure": True,
                "grant_source": "role",
            }

        now = datetime.now(UTC)

        # 2. Direct camera grant
        result = await self.db.execute(
            select(CameraAccessGrant).where(
                CameraAccessGrant.user_id == user_id,
                CameraAccessGrant.camera_id == camera_id,
                CameraAccessGrant.organization_id == organization_id,
            )
        )
        direct = result.scalar_one_or_none()
        if direct and (not direct.expires_at or direct.expires_at > now):
            return {
                "has_access": True,
                "access_level": direct.access_level,
                "can_live": direct.can_live,
                "can_playback": direct.can_playback,
                "can_ptz": direct.can_ptz,
                "can_export": direct.can_export,
                "can_configure": direct.can_configure,
                "grant_source": "camera_grant",
            }

        # 3. Group grants — find all groups the camera belongs to,
        #    then find user grants for those groups, merge (highest wins)
        group_ids_result = await self.db.execute(
            select(CameraGroupMember.group_id)
            .join(CameraGroup, CameraGroupMember.group_id == CameraGroup.id)
            .where(
                CameraGroupMember.camera_id == camera_id,
                CameraGroup.organization_id == organization_id,
                CameraGroup.deleted_at.is_(None),
            )
        )
        group_ids = [r[0] for r in group_ids_result.all()]

        if group_ids:
            grants_result = await self.db.execute(
                select(CameraAccessGrant).where(
                    CameraAccessGrant.user_id == user_id,
                    CameraAccessGrant.group_id.in_(group_ids),
                    CameraAccessGrant.organization_id == organization_id,
                )
            )
            group_grants = [
                g for g in grants_result.scalars().all() if not g.expires_at or g.expires_at > now
            ]

            if group_grants:
                # Merge: OR across all boolean flags, highest access_level wins
                level_order = {"viewer": 0, "operator": 1, "full": 2}
                best_level = max(group_grants, key=lambda g: level_order.get(g.access_level, 0))
                return {
                    "has_access": True,
                    "access_level": best_level.access_level,
                    "can_live": any(g.can_live for g in group_grants),
                    "can_playback": any(g.can_playback for g in group_grants),
                    "can_ptz": any(g.can_ptz for g in group_grants),
                    "can_export": any(g.can_export for g in group_grants),
                    "can_configure": any(g.can_configure for g in group_grants),
                    "grant_source": "group_grant",
                }

        # 4. No grant — fall back to org-wide role permissions
        return self.role_access(user_role)

    @staticmethod
    def role_access(user_role: str | None) -> dict[str, Any]:
        """What a user has on a camera that no grant of theirs covers."""
        # (site_admin/operator/viewer still have cameras.view via role)
        if user_role and user_role in {"site_admin", "operator", "viewer"}:
            return {
                "has_access": True,
                "access_level": "viewer" if user_role == "viewer" else "operator",
                "can_live": True,
                "can_playback": user_role != "viewer",
                "can_ptz": user_role in {"site_admin", "operator"},
                "can_export": user_role == "site_admin",
                "can_configure": user_role == "site_admin",
                "grant_source": "role",
            }

        return {
            "has_access": False,
            "access_level": None,
            "can_live": False,
            "can_playback": False,
            "can_ptz": False,
            "can_export": False,
            "can_configure": False,
            "grant_source": None,
        }


# =============================================================================
# HLS Stream Service
# =============================================================================


def camera_media_identity(*parts: Any) -> str:
    """Opaque source/request identity without retaining credentials in a cache key."""
    from app.core.config import settings

    payload = json.dumps(parts, ensure_ascii=True, separators=(",", ":"), default=str).encode()
    return hmac.new(
        settings.SECRET_KEY.encode(), b"freesdn-camera-media-v1\0" + payload, hashlib.sha256
    ).hexdigest()


# FFmpeg's socket timeout (us) on a recorded window's input: the window has ended when
# no media has come for this long (go2rtc reads it once and then sends nothing).
RECORDED_INPUT_TIMEOUT_US = 15_000_000


class HLSStreamService:
    """HLS streaming via FFmpeg RTSP-to-HLS transcoding."""

    _sessions: ClassVar[dict[str, dict[str, Any]]] = {}
    _lock: ClassVar[asyncio.Lock] = asyncio.Lock()
    HLS_DIR = "/tmp/freesdn-hls"
    STDERR_CAPTURE_LIMIT = 64 * 1024
    SESSION_TIMEOUT = 30  # seconds without a heartbeat, playlist or segment read
    MAX_SESSION_AGE = (
        6 * 3600
    )  # hard ceiling — reap regardless of viewers (crashed-client backstop)

    _QUALITY_PRESETS: ClassVar[dict[str, dict[str, str]]] = {
        "low": {"crf": "28", "maxrate": "500k", "bufsize": "1000k", "scale": "640:360"},
        "medium": {"crf": "23", "maxrate": "1500k", "bufsize": "3000k", "scale": "1280:720"},
        "high": {"crf": "20", "maxrate": "3000k", "bufsize": "6000k", "scale": ""},
        "source": {},  # preserve the input video codec and resolution
    }

    async def start_session(
        self,
        camera_id: UUID,
        quality: str,
        rtsp_url: str,
        source_codec: str = "h264",
        organization_id: UUID | None = None,
        session_key: str | None = None,
        is_recorded: bool = False,
        *,
        restream: bool = False,
        duration_s: int | None = None,
    ) -> dict[str, Any]:
        """Start or join an HLS transcoding session.

        ``restream``: ``rtsp_url`` carries the source's login; a new session registers
        it with go2rtc under the session's own stream name and FFmpeg reads go2rtc's
        login-free copy (``app/modules/cameras/restream.py``); the stream is removed
        when the session ends. Registering under the lock keeps a session that is
        ending from removing the stream of one that is starting.

        If a session already exists for this exact source and scope, the viewer count
        is incremented and the existing session info is returned.  Otherwise a
        new FFmpeg subprocess is spawned.

        Args:
            camera_id: Camera identifier.
            quality: One of ``low``, ``medium``, ``high``, ``source``.
            rtsp_url: Fully-qualified RTSP URL with credentials.
            source_codec: Source video codec (``h264`` / ``h265``).
            organization_id: Optional org scope, included in reuse identity and
                carried on the session metadata for access checks.
            duration_s: A recorded window's length. FFmpeg stops after it: go2rtc
                replays a finished recorded window from the start, so without the
                bound the window played again and again (office NVR, 27.01).

        Returns:
            Dict with ``session_id``, ``playlist_url``, ``codec``, ``quality``,
            ``viewers``.
        """
        if quality not in self._QUALITY_PRESETS:
            raise StreamError(f"Invalid quality preset: {quality}")

        if not re.match(r"^rtsps?://", rtsp_url):
            return {"error": "Invalid RTSP URL scheme"}

        # Explicit caller keys refine scope; they cannot bypass source, tenant,
        # mode or encoding identity. Never persist the authenticated URL as a key.
        session_key = camera_media_identity(
            camera_id, organization_id, quality, source_codec, is_recorded, rtsp_url, session_key
        )

        async with self._lock:
            # Join only a child that is running, or a completed recording with
            # retained media. Failed/dead live producers must be replaced.
            for sid, meta in list(self._sessions.items()):
                if meta["session_key"] == session_key:
                    if not self._reusable_session(meta):
                        await self._kill_session(sid, meta)
                        continue
                    meta["viewers"] += 1
                    meta["last_heartbeat"] = datetime.now(UTC)
                    return {
                        "session_id": sid,
                        "playlist_url": f"/api/v1/cameras/streams/hls/{sid}/stream.m3u8",
                        "codec": meta["source_codec"],
                        "quality": quality,
                        "viewers": meta["viewers"],
                    }

            # Create new session
            session_id = uuid4().hex
            output_dir = os.path.join(self.HLS_DIR, session_id)
            from pathlib import Path

            from app.core.private_files import create_private, private_directory
            from app.modules.cameras import restream as go2rtc

            relay: str | None = None
            source = rtsp_url
            if restream:
                relay = f"freesdn_rec_{session_id}"
                try:
                    await go2rtc.register(relay, rtsp_url, timeout=5.0)
                except Exception as exc:
                    # the exception type only: an HTTP error can carry the login URL
                    logger.warning("go2rtc restream unavailable: %s", type(exc).__name__)
                    await go2rtc.remove(relay)
                    return {"error": go2rtc.UNAVAILABLE}
                source = go2rtc.address(relay)

            with private_directory(Path(output_dir)):
                pass

            ffmpeg_args = self._build_ffmpeg_args(
                source, output_dir, source_codec, quality, is_recorded, duration_s=duration_s
            )

            # Native stderr can contain RTSP credentials. Store it privately for
            # local diagnosis while the session runs; never copy it into app logs.
            log_path = os.path.join(output_dir, "ffmpeg.log")
            log_file = create_private(Path(log_path))
            try:
                process = await asyncio.create_subprocess_exec(
                    *owned_child_command(ffmpeg_args),
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.PIPE,
                    # No umask= here: uvloop (the API's event loop) refuses it
                    # ("unexpected kwargs: umask"), which failed every live HLS start
                    # with a 503 (lab cameras, 2026-12-09). The owned child sets 077.
                )
            except BaseException:
                log_file.close()
                shutil.rmtree(output_dir, ignore_errors=True)
                if relay is not None:
                    await go2rtc.remove(relay)
                raise

            stderr_task = asyncio.create_task(self._capture_stderr(process, log_file))
            # A recorded window is read once: go2rtc would start it again when the
            # NVR ends it (restream.read_once); FFmpeg's input then stops and its
            # socket timeout ends the session's media (_build_ffmpeg_args).
            read_once = (
                asyncio.create_task(go2rtc.read_once(relay))
                if relay is not None and is_recorded
                else None
            )
            self._sessions[session_id] = {
                "restream": relay,
                "read_once": read_once,
                "session_key": session_key,
                "camera_id": str(camera_id),
                "organization_id": str(organization_id) if organization_id else None,
                "quality": quality,
                "source_codec": source_codec,
                "output_dir": output_dir,
                "process": process,
                "log_file": log_file,
                "stderr_task": stderr_task,
                "log_path": log_path,
                "is_recorded": is_recorded,
                "viewers": 1,
                "started_at": datetime.now(UTC),
                "last_heartbeat": datetime.now(UTC),
            }

            logger.info(
                "Started HLS session %s for camera %s (quality=%s, codec=%s, pid=%s)",
                session_id,
                camera_id,
                quality,
                source_codec,
                process.pid,
            )

            return {
                "session_id": session_id,
                "playlist_url": f"/api/v1/cameras/streams/hls/{session_id}/stream.m3u8",
                "codec": source_codec,
                "quality": quality,
                "viewers": 1,
            }

    async def stop_session(self, session_id: str) -> None:
        """Decrement viewer count; kill FFmpeg when no viewers remain."""
        async with self._lock:
            meta = self._sessions.get(session_id)
            if meta is None:
                return

            meta["viewers"] = max(0, meta["viewers"] - 1)

            if meta["viewers"] <= 0:
                await self._kill_session(session_id, meta)

    async def heartbeat(self, session_id: str) -> bool:
        """Update heartbeat timestamp. Returns False if session does not exist."""
        meta = self._sessions.get(session_id)
        if meta is None:
            return False
        meta["last_heartbeat"] = datetime.now(UTC)
        return True

    def get_playlist_path(self, session_id: str) -> str | None:
        """Return filesystem path to the ``.m3u8`` playlist, or ``None``."""
        meta = self._sessions.get(session_id)
        if meta is None:
            return None
        # Active polling keeps the session alive even if the dedicated heartbeat
        # POST is throttled (e.g. backgrounded tab) — hls.js fetches the playlist
        # continuously while playing.
        meta["last_heartbeat"] = datetime.now(UTC)
        playlist = os.path.join(meta["output_dir"], "stream.m3u8")
        if os.path.isfile(playlist):
            return playlist
        return None

    def get_segment_path(self, session_id: str, segment: str) -> str | None:
        """Return filesystem path to a ``.ts`` segment after validation.

        The segment name is validated against a strict pattern to prevent
        path traversal attacks.
        """
        if not re.fullmatch(r"\d{5}\.ts", segment):
            return None
        meta = self._sessions.get(session_id)
        if meta is None:
            return None
        meta["last_heartbeat"] = datetime.now(UTC)
        seg_path = os.path.join(meta["output_dir"], segment)
        if os.path.isfile(seg_path):
            return seg_path
        return None

    async def cleanup_stale_sessions(self) -> int:
        """Kill FFmpeg and remove directories for sessions without a recent heartbeat.

        Called by the API process's reaper, which owns the child processes.

        Returns:
            Number of sessions cleaned up.
        """
        now = datetime.now(UTC)
        stale_ids: list[str] = []

        async with self._lock:
            for sid, meta in self._sessions.items():
                elapsed = (now - meta["last_heartbeat"]).total_seconds()
                age = (now - meta.get("started_at", now)).total_seconds()
                # A crashed tab never decrements its viewer count. Treat recent
                # activity as the liveness signal: heartbeats and playlist or
                # segment reads all refresh it. Otherwise an abandoned viewer
                # retains its transcoder and private files until the hard ceiling.
                idle = elapsed > self.SESSION_TIMEOUT
                expired = age > self.MAX_SESSION_AGE
                if idle or expired:
                    stale_ids.append(sid)

            for sid in stale_ids:
                stale_meta = self._sessions.get(sid)
                if stale_meta is not None:
                    await self._kill_session(sid, stale_meta)

        if stale_ids:
            logger.info("Cleaned up %d stale HLS sessions", len(stale_ids))
        return len(stale_ids)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _reusable_session(meta: dict[str, Any]) -> bool:
        code = meta["process"].returncode
        if code is None:
            return True
        if code != 0 or not meta.get("is_recorded"):
            return False
        output = meta["output_dir"]
        try:
            return os.path.isfile(os.path.join(output, "stream.m3u8")) and any(
                re.fullmatch(r"\d{5}\.ts", name) for name in os.listdir(output)
            )
        except OSError:
            return False

    async def _capture_stderr(self, process: asyncio.subprocess.Process, handle: Any) -> None:
        """Drain native output continuously, retaining only a bounded private prefix."""
        stored = 0
        writable = True
        try:
            if process.stderr is None:
                return
            while chunk := await process.stderr.read(4096):
                if writable and stored < self.STDERR_CAPTURE_LIMIT:
                    prefix = chunk[: self.STDERR_CAPTURE_LIMIT - stored]
                    try:
                        handle.write(prefix)
                        handle.flush()
                        stored += len(prefix)
                    except OSError:
                        # A full/failed diagnostic disk must not block the media
                        # child on a full pipe. Never log native text or paths.
                        writable = False
        finally:
            with contextlib.suppress(OSError):
                handle.close()

    async def _kill_all(self) -> None:
        """End every session (the caller holds ``_lock``), all at the same time: each may take
        ten seconds, and one after the other they outlasted the stop (E1413)."""
        ended = await asyncio.gather(
            *(self._kill_session(sid, meta) for sid, meta in list(self._sessions.items())),
            return_exceptions=True,
        )
        for failure in ended:
            if isinstance(failure, BaseException):
                logger.warning("An HLS session did not end cleanly: %s", type(failure).__name__)

    async def _kill_session(self, session_id: str, meta: dict[str, Any]) -> None:
        """Terminate FFmpeg process and remove output directory."""
        process: asyncio.subprocess.Process = meta["process"]
        try:
            process.terminate()
            try:
                await asyncio.wait_for(process.wait(), timeout=5.0)
            except TimeoutError:
                process.kill()
                await asyncio.wait_for(process.wait(), timeout=5.0)
        except ProcessLookupError:
            pass  # already exited

        read_once = meta.get("read_once")
        if read_once is not None:
            read_once.cancel()
            # gather, not a suppressed await: a cancellation of this cleanup itself
            # still propagates.
            await asyncio.gather(read_once, return_exceptions=True)
        relay = meta.get("restream")
        if relay:
            from app.modules.cameras import restream as go2rtc

            await go2rtc.remove(relay)  # and with it the source's login

        stderr_task = meta.get("stderr_task")
        if stderr_task is not None:
            try:
                await asyncio.wait_for(stderr_task, timeout=2.0)
            except TimeoutError:
                logger.warning("HLS diagnostic drain exceeded its cleanup deadline")

        output_dir = meta["output_dir"]

        # Report empty sessions without copying secret-bearing native stderr.
        log_file = meta.get("log_file")
        if log_file is not None:
            with contextlib.suppress(Exception):
                log_file.close()
        try:
            produced = (
                [f for f in os.listdir(output_dir) if f.endswith(".ts")]
                if os.path.isdir(output_dir)
                else []
            )
            if not produced and meta.get("log_path") and os.path.isfile(meta["log_path"]):
                # Native stderr may contain RTSP userinfo and credentials.
                # Keep diagnostics private on disk; never forward raw stderr.
                logger.warning(
                    "HLS session %s (camera=%s, recorded=%s) produced no segments; "
                    "check camera connectivity and codec compatibility",
                    session_id,
                    meta.get("camera_id"),
                    meta.get("is_recorded"),
                )
        except Exception:  # pragma: no cover - diagnostics must never raise
            pass

        if os.path.isdir(output_dir):
            shutil.rmtree(output_dir, ignore_errors=True)

        self._sessions.pop(session_id, None)
        logger.info("Stopped HLS session %s (camera=%s)", session_id, meta.get("camera_id"))

    @staticmethod
    def _build_ffmpeg_args(
        rtsp_url: str,
        output_dir: str,
        source_codec: str,
        quality: str,
        is_recorded: bool = False,
        *,
        duration_s: int | None = None,
    ) -> list[str]:
        """Build FFmpeg command-line arguments.

        ``source`` quality preserves the original video codec and resolution.
        Every other quality transcodes to h264 and applies its configured
        scaling and bitrate limits, including when the input is already h264.

        ``is_recorded`` switches the HLS muxer from a small rolling live window
        to a growing, bounded VOD-style playlist (see the HLS section below) so
        recorded playback buffers ahead and plays smoothly even when a heavy
        4K-HEVC source only transcodes at ~real-time.

        ``duration_s`` (recorded only) ends the output after the window: go2rtc
        serves a finished recorded window again from its start, so FFmpeg alone
        never sees an end and the playlist never closes.
        """
        preset = HLSStreamService._QUALITY_PRESETS.get(quality, {})

        args: list[str] = [
            "ffmpeg",
            "-hide_banner",
            "-y",
            "-rtsp_transport",
            "tcp",
        ]
        if is_recorded:
            # A recorded window's source stays ended once the NVR ends it (go2rtc is
            # told to read it once): the socket timeout (us) then ends FFmpeg, which
            # closes the playlist. Live sources keep FFmpeg's default.
            args.extend(["-timeout", str(RECORDED_INPUT_TIMEOUT_US)])
        args.extend(["-i", rtsp_url])

        # Only explicit source quality bypasses encoding. HEVC source playback
        # still requires a client that supports the original codec. H.264 input
        # must also be encoded when a lower-bandwidth quality is requested.
        if quality == "source":
            args.extend(["-c:v", "copy"])
        else:
            # Recorded playback decodes a heavy 4K-HEVC source — use ultrafast to
            # spend the least CPU on encode and leave headroom for the decoder
            # (the real bottleneck), keeping output at ~real-time.
            args.extend(["-c:v", "libx264", "-preset", "ultrafast" if is_recorded else "veryfast"])
            # Force a keyframe every 2s (= hls_time) so HLS segments are ~2s and
            # the FIRST segment is ready in ~3-4s instead of ~15s. x264's default
            # keyint is 250 frames (~8s), which made the first segment land long
            # after the player gave up ("Network error: unable to load stream").
            # fps-independent expr keyframes + disabled scene-cut keep segment
            # boundaries aligned and independently decodable.
            args.extend(
                [
                    "-force_key_frames",
                    "expr:gte(t,n_forced*2)",
                    "-sc_threshold",
                    "0",
                ]
            )
            if preset.get("crf"):
                args.extend(["-crf", preset["crf"]])
            if preset.get("maxrate"):
                args.extend(
                    ["-maxrate", preset["maxrate"], "-bufsize", preset.get("bufsize", "3000k")]
                )
            if preset.get("scale"):
                args.extend(["-vf", f"scale={preset['scale']}"])

        args.extend(["-c:a", "aac", "-ac", "1", "-ar", "8000", "-f", "hls", "-hls_time", "2"])
        if is_recorded:
            # Recorded playback is a BOUNDED forward window (duration_s). Keep every
            # segment in the playlist (list_size 0, no delete_segments) and mark it
            # EVENT so hls.js treats it as growing VOD: it builds a buffer and plays
            # straight through instead of chasing a live edge. This is what makes
            # 4K-HEVC recorded playback smooth despite a ~1x transcode rate — the
            # previous live-style 6-segment rolling window + lowLatencyMode made the
            # player ride the edge and stall on every jitter.
            args.extend(
                [
                    "-hls_list_size",
                    "0",
                    "-hls_flags",
                    "append_list+independent_segments",
                    "-hls_playlist_type",
                    "event",
                ]
            )
            if duration_s is not None:
                # The window's own length; FFmpeg then closes the playlist (ENDLIST).
                args.extend(["-t", str(duration_s)])
        else:
            # Live: small rolling window, delete old segments.
            args.extend(
                [
                    "-hls_list_size",
                    "6",
                    "-hls_flags",
                    "delete_segments+append_list+independent_segments",
                ]
            )
        args.extend(
            [
                "-hls_segment_filename",
                os.path.join(output_dir, "%05d.ts"),
                os.path.join(output_dir, "stream.m3u8"),
            ]
        )

        return args


# =============================================================================
# Transcode Service
# =============================================================================


class TranscodeService:
    """FFmpeg-based codec detection and transcoding configuration."""

    PROBE_TIMEOUT_SECONDS = 15.0
    MAX_PROBE_OUTPUT_BYTES = 1024 * 1024

    RECORDED_PROBE_TIMEOUT_SECONDS = 10.0

    async def _probe_document(
        self, rtsp_url: str, *, recorded: bool = False
    ) -> dict[str, Any] | None:
        """Read bounded probe metadata; None means discovery was inconclusive."""
        if not re.match(r"^rtsps?://", rtsp_url):
            return None
        args = ["ffprobe", "-v", "quiet", "-print_format", "json", "-show_streams"]
        if recorded:
            args.extend(
                ["-rtsp_transport", "tcp", "-probesize", "2000000", "-analyzeduration", "3000000"]
            )
        args.append(rtsp_url)
        try:
            process = await asyncio.create_subprocess_exec(
                *owned_child_command(args),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
        except FileNotFoundError:
            raise StreamError("ffprobe is not installed or not on PATH") from None
        except OSError:
            raise StreamError("Unable to start camera codec probe") from None

        async def collect() -> bytes:
            if process.stdout is None:
                raise StreamError("Camera codec probe output is unavailable")
            output = bytearray()
            while chunk := await process.stdout.read(65536):
                if len(output) + len(chunk) > self.MAX_PROBE_OUTPUT_BYTES:
                    raise ValueError("Codec probe output exceeds limit")
                output.extend(chunk)
            await process.wait()
            return bytes(output)

        try:
            try:
                stdout = await asyncio.wait_for(
                    collect(),
                    timeout=self.RECORDED_PROBE_TIMEOUT_SECONDS
                    if recorded
                    else self.PROBE_TIMEOUT_SECONDS,
                )
            except TimeoutError:
                logger.warning("Camera codec probe timed out")
                return None
            except ValueError:
                logger.warning("Camera codec probe output exceeded its size limit")
                return None
        finally:
            # Cancellation must propagate, but only after the owned child is
            # killed and its pipe drained. Native stderr can contain credentials
            # and is discarded rather than retained or copied into application logs.
            if process.returncode is None:
                with contextlib.suppress(ProcessLookupError):
                    process.kill()
            if process.stdout is not None:
                while await process.stdout.read(65536):
                    pass
            await process.wait()

        if process.returncode != 0:
            logger.warning("Camera codec probe failed (exit=%s)", process.returncode)
            return None
        try:
            data = json.loads(stdout)
        except (ValueError, UnicodeDecodeError, RecursionError):
            return None
        if not isinstance(data, dict) or not isinstance(data.get("streams"), list):
            return None
        if not all(isinstance(item, dict) for item in data["streams"]):
            return None
        return data

    async def detect_codec(self, rtsp_url: str) -> dict[str, Any]:
        """Probe codec metadata with bounded output and owned-child cleanup."""
        if not re.match(r"^rtsps?://", rtsp_url):
            return {"error": "Invalid RTSP URL scheme"}

        unknown = {
            "codec": "unknown",
            "resolution": "unknown",
            "bitrate_kbps": 0,
            "needs_transcode": False,
        }
        data = await self._probe_document(rtsp_url)
        if data is None:
            return unknown
        video = next(
            (
                item
                for item in data["streams"]
                if isinstance(item, dict) and item.get("codec_type") == "video"
            ),
            None,
        )
        if video is None:
            return unknown
        codec = video.get("codec_name")
        if not isinstance(codec, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", codec):
            return unknown

        def bounded_integer(value: Any, maximum: int) -> int:
            if isinstance(value, bool) or not isinstance(value, (str, int)):
                return 0
            try:
                number = int(value)
            except ValueError:
                return 0
            return number if 0 <= number <= maximum else 0

        width = bounded_integer(video.get("width"), 65535)
        height = bounded_integer(video.get("height"), 65535)
        bitrate = bounded_integer(video.get("bit_rate"), 10**12)
        return {
            "codec": codec,
            "resolution": f"{width}x{height}" if width and height else "unknown",
            "bitrate_kbps": bitrate // 1000,
            "needs_transcode": self.needs_transcode(codec),
        }

    async def probe_recorded_stream(self, rtsp_url: str) -> dict[str, Any] | None:
        """Separate failed discovery from a definitive stream without video."""
        try:
            data = await self._probe_document(rtsp_url, recorded=True)
        except StreamError:
            return None
        if data is None:
            return None
        video = next((item for item in data["streams"] if item.get("codec_type") == "video"), None)
        if video is None:
            return {"playable": False, "codec": None, "width": 0, "height": 0}
        codec = video.get("codec_name")
        if codec is not None and (
            not isinstance(codec, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", codec)
        ):
            return None
        dimensions = []
        for name in ["width", "height"]:
            value = video.get(name)
            if value is None:
                value = 0
            if isinstance(value, bool) or not isinstance(value, (str, int)):
                return None
            try:
                dimension = int(value)
            except ValueError:
                return None
            if not 0 <= dimension <= 65535:
                return None
            dimensions.append(dimension)
        width, height = dimensions
        return {
            "playable": bool(width and height),
            "codec": codec,
            "width": width,
            "height": height,
        }

    @staticmethod
    def needs_transcode(codec: str) -> bool:
        """Return True if the codec requires transcoding for browser playback."""
        return codec.lower() in ("hevc", "h265", "h.265")


# =============================================================================
# Audio Service
# =============================================================================


class AudioService:
    """Two-way audio service for camera intercom via Hikvision ISAPI."""

    def __init__(self, db: AsyncSession):
        self.db = db

    async def _get_camera_and_adapter(
        self,
        camera_id: UUID,
        organization_id: UUID,
    ) -> tuple[Any, Any, int]:
        """Retrieve camera, create adapter, and return (camera, adapter, channel).

        The adapter is connected and ready to use.  The caller is responsible
        for disconnecting it when done (use a ``try/finally`` block).
        """
        from app.modules.cameras.models import NVR, Camera

        q = select(Camera).where(
            Camera.id == camera_id,
            Camera.deleted_at.is_(None),
            Camera.organization_id == organization_id,
        )
        result = await self.db.execute(q)
        camera = result.scalar_one_or_none()
        if camera is None:
            raise CameraNotFoundError(camera_id)

        # Resolve connection params — prefer NVR when attached
        nvr = None
        if camera.nvr_id:
            nvr_q = select(NVR).where(
                NVR.id == camera.nvr_id,
                NVR.deleted_at.is_(None),
                NVR.organization_id == organization_id,
            )
            nvr_result = await self.db.execute(nvr_q)
            nvr = nvr_result.scalar_one_or_none()

        host = nvr.ip_address if nvr else camera.ip_address
        port = camera_web_port(camera, nvr)
        username = nvr.username if nvr else camera.username
        password_enc = nvr.password_encrypted if nvr else camera.password_encrypted

        if not username or not password_enc:
            raise CameraError("Camera has no stored credentials")

        password = decrypt_credential(password_enc)
        channel = camera.channel_id or 1

        adapter = StreamService._create_camera_adapter(
            host=await _checked_camera_address(host),
            port=port,
            username=username,
            password=password,
            vendor=recorder_adapter_vendor(nvr) or getattr(camera, "vendor", None),
        )
        await adapter.connect()
        return camera, adapter, channel

    async def start_audio_session(
        self,
        camera_id: UUID,
        organization_id: UUID,
    ) -> dict[str, Any]:
        """Open a two-way audio channel on the camera.

        Returns:
            Dict with ``camera_id``, ``channel``, ``status``.
        """
        await refuse_live_action_now("two-way audio")
        camera, adapter, channel = await self._get_camera_and_adapter(camera_id, organization_id)
        try:
            result = await adapter.open_two_way_audio(channel=channel)
            _camera_took(result, "open the audio channel")
            return {
                "camera_id": str(camera_id),
                "channel": channel,
                "status": "open",
                "detail": result,
            }
        except (AdapterReadOnlyError, CameraError):
            raise
        except Exception as e:
            logger.error("Failed to start audio session for camera %s: %s", camera_id, e)
            raise CameraError("Failed to start audio session")
        finally:
            await adapter.disconnect()

    async def stop_audio_session(
        self,
        camera_id: UUID,
        organization_id: UUID,
    ) -> dict[str, Any]:
        """Close the two-way audio channel on the camera."""
        await refuse_live_action_now("two-way audio")
        camera, adapter, channel = await self._get_camera_and_adapter(camera_id, organization_id)
        try:
            result = await adapter.close_two_way_audio(channel=channel)
            _camera_took(result, "close the audio channel")
            return {
                "camera_id": str(camera_id),
                "channel": channel,
                "status": "closed",
                "detail": result,
            }
        except (AdapterReadOnlyError, CameraError):
            raise
        except Exception as e:
            logger.error("Failed to stop audio session for camera %s: %s", camera_id, e)
            raise CameraError("Failed to stop audio session")
        finally:
            await adapter.disconnect()

    async def send_audio_chunk(
        self,
        camera_id: UUID,
        audio_data: bytes,
        organization_id: UUID,
    ) -> dict[str, Any]:
        """Send an audio chunk to the camera's two-way audio channel.

        Args:
            camera_id: Camera identifier.
            audio_data: Raw audio bytes (typically G.711 or PCM).
            organization_id: Tenant scope.

        Returns:
            Dict with ``camera_id``, ``bytes_sent``, ``status``.
        """
        if len(audio_data) > 64 * 1024:
            raise CameraError("Audio chunk too large (max 64KB)")

        refuse_live_action_in_read_only("two-way audio")
        camera, adapter, channel = await self._get_camera_and_adapter(camera_id, organization_id)
        try:
            result = await adapter.send_audio_data(channel=channel, audio_data=audio_data)
            _camera_took(result, "take the audio data")
            return {
                "camera_id": str(camera_id),
                "bytes_sent": len(audio_data),
                "status": "sent",
            }
        except (AdapterReadOnlyError, CameraError):
            raise
        except Exception as e:
            logger.error("Failed to send audio chunk for camera %s: %s", camera_id, e)
            raise CameraError("Failed to send audio data")
        finally:
            await adapter.disconnect()


def _camera_took(result: Any, what: str) -> None:
    """Refuse an audio call the camera answered without success: the adapter answers a
    refused or failed call with ``success`` false, and every chunk was reported sent
    (12-17 evening logic review, Medium)."""
    if not (isinstance(result, dict) and result.get("success") is True):
        raise CameraError(f"The camera did not {what}")


# =============================================================================
# Thermal Service
# =============================================================================


class ThermalService:
    """Thermal camera data and alerting."""

    def __init__(self, db: AsyncSession):
        self.db = db

    async def get_thermal_data(
        self,
        camera_id: UUID,
        organization_id: UUID,
    ) -> dict[str, Any]:
        """Retrieve thermal configuration and current readings from a camera.

        Raises ``CameraError`` if the camera is not a thermal model.
        """
        from app.modules.cameras.models import NVR, Camera

        q = select(Camera).where(
            Camera.id == camera_id,
            Camera.deleted_at.is_(None),
            Camera.organization_id == organization_id,
        )
        result = await self.db.execute(q)
        camera = result.scalar_one_or_none()
        if camera is None:
            raise CameraNotFoundError(camera_id)

        # Verify this is a thermal camera
        camera_settings: dict[str, Any] = camera.settings or {}
        is_thermal = getattr(camera, "camera_type", None) == "thermal" or camera_settings.get(
            "thermal_enabled", False
        )
        if not is_thermal:
            raise CameraError(f"Camera {camera_id} is not a thermal camera")

        # Resolve connection params
        nvr = None
        if camera.nvr_id:
            nvr_q = select(NVR).where(
                NVR.id == camera.nvr_id,
                NVR.deleted_at.is_(None),
                NVR.organization_id == organization_id,
            )
            nvr_result = await self.db.execute(nvr_q)
            nvr = nvr_result.scalar_one_or_none()

        host = nvr.ip_address if nvr else camera.ip_address
        port = camera_web_port(camera, nvr)
        username = nvr.username if nvr else camera.username
        password_enc = nvr.password_encrypted if nvr else camera.password_encrypted

        if not username or not password_enc:
            raise CameraError("Camera has no stored credentials")

        password = decrypt_credential(password_enc)
        channel = camera.channel_id or 1

        adapter = StreamService._create_camera_adapter(
            host=await _checked_camera_address(host),
            port=port,
            username=username,
            password=password,
            vendor=recorder_adapter_vendor(nvr) or getattr(camera, "vendor", None),
        )
        try:
            await adapter.connect()
            thermal_config = await adapter.get_thermal_config(channel=channel)
            return {
                "camera_id": str(camera_id),
                "is_thermal": True,
                "channel": channel,
                "thermal_config": thermal_config,
                "threshold": camera_settings.get("thermal_threshold"),
            }
        except Exception as e:
            logger.error("Failed to get thermal data for camera %s: %s", camera_id, e)
            raise CameraError("Failed to get thermal data")
        finally:
            await adapter.disconnect()

    async def set_threshold_alert(
        self,
        camera_id: UUID,
        min_temp: float,
        max_temp: float,
        organization_id: UUID,
    ) -> dict[str, Any]:
        """Configure temperature threshold alerting on a thermal camera.

        Args:
            camera_id: Camera identifier.
            min_temp: Minimum temperature in Celsius (-40 to 550).
            max_temp: Maximum temperature in Celsius (-40 to 550).
            organization_id: Tenant scope.

        Returns:
            Dict with the stored threshold configuration.
        """
        from sqlalchemy.orm.attributes import flag_modified

        from app.modules.cameras.models import NVR, Camera

        # Validate temperature range
        if not (-40 <= min_temp <= 550):
            raise CameraError(f"min_temp must be between -40 and 550, got {min_temp}")
        if not (-40 <= max_temp <= 550):
            raise CameraError(f"max_temp must be between -40 and 550, got {max_temp}")
        if min_temp >= max_temp:
            raise CameraError("min_temp must be less than max_temp")

        q = select(Camera).where(
            Camera.id == camera_id,
            Camera.deleted_at.is_(None),
            Camera.organization_id == organization_id,
        )
        result = await self.db.execute(q)
        camera = result.scalar_one_or_none()
        if camera is None:
            raise CameraNotFoundError(camera_id)

        # Resolve connection params to push threshold to device
        nvr = None
        if camera.nvr_id:
            nvr_q = select(NVR).where(
                NVR.id == camera.nvr_id,
                NVR.deleted_at.is_(None),
                NVR.organization_id == organization_id,
            )
            nvr_result = await self.db.execute(nvr_q)
            nvr = nvr_result.scalar_one_or_none()

        host = nvr.ip_address if nvr else camera.ip_address
        port = camera_web_port(camera, nvr)
        username = nvr.username if nvr else camera.username
        password_enc = nvr.password_encrypted if nvr else camera.password_encrypted

        if not username or not password_enc:
            raise CameraError("Camera has no stored credentials")

        password = decrypt_credential(password_enc)
        channel = camera.channel_id or 1

        adapter = StreamService._create_camera_adapter(
            host=await _checked_camera_address(host),
            port=port,
            username=username,
            password=password,
            vendor=recorder_adapter_vendor(nvr) or getattr(camera, "vendor", None),
        )
        try:
            await adapter.connect()
            from app.services.device_writes import request_actor_id, write_through_staging

            await write_through_staging(
                self.db,
                organization_id=camera.organization_id,
                controller_id=None,
                site_id=camera.site_id,
                # No controller row: the turn of the device reached (camera or NVR).
                slot_key=host_slot_key(host, fallback=f"camera:{camera.id}"),
                feature="camera.thermal_threshold",
                operation="update",
                target_id=str(camera.id),
                payload={"min_temp": min_temp, "max_temp": max_temp},
                perform=lambda: adapter.set_thermal_threshold(
                    channel=channel,
                    min_temp=min_temp,
                    max_temp=max_temp,
                ),
                force=True,
                actor_id=request_actor_id(),
            )
        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to set thermal threshold for camera %s: %s", camera_id, e)
            raise CameraError("Failed to set thermal threshold on device")
        finally:
            await adapter.disconnect()

        # Persist threshold in camera settings
        threshold_config = {
            "min_temp": min_temp,
            "max_temp": max_temp,
            "updated_at": datetime.now(UTC).isoformat(),
        }
        # The settings as they are stored now: this copy was read before the camera was
        # contacted, and they are written back whole (E396).
        await self.db.refresh(camera, ["settings"], with_for_update={"key_share": True})
        if camera.settings is None:
            camera.settings = {}
        camera.settings["thermal_threshold"] = threshold_config
        flag_modified(camera, "settings")
        await self.db.commit()
        await self.db.refresh(camera)

        return {
            "camera_id": str(camera_id),
            "thermal_threshold": threshold_config,
        }


# =============================================================================
# LPR Service
# =============================================================================


def _lpr_request(
    config: Mapping[str, Any], snapshot: bytes, api_key: str | None
) -> tuple[str, dict[str, Any]]:
    """The address and the request of one plate reading, as its provider takes them (E1511).

    Plate Recognizer: the picture as the form's file ``upload``, ``regions`` beside it, and
    "Token" before the key. OpenALPR (Rekor): the picture in base64, everything else, the key
    included, in the address. "custom": the picture itself, and "Bearer" before the key.
    """
    url, provider = str(config["api_url"]), config.get("provider")
    regions = [str(r).strip().lower() for r in config.get("regions") or [] if str(r).strip()]
    if provider == "plate_recognizer":
        request: dict[str, Any] = {"files": {"upload": ("snapshot.jpg", snapshot, "image/jpeg")}}
        if regions:
            request["data"] = {"regions": regions}
        if api_key:
            request["headers"] = {"Authorization": f"Token {api_key}"}
        return url, request
    if provider == "openalpr":
        parts = urlsplit(url)
        query = {"recognize_vehicle": "1", "country": ",".join(regions) or "us"}
        query |= dict(parse_qsl(parts.query))
        if api_key:
            query["secret_key"] = api_key
        address = urlunsplit(parts._replace(query=urlencode(query)))
        return address, {
            "content": base64.b64encode(snapshot),
            "headers": {"Content-Type": "text/plain"},
        }
    headers = {"Content-Type": "application/octet-stream"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    return url, {"content": snapshot, "headers": headers}


def _lpr_share(value: Any, full: float = 1.0) -> float | None:
    """A confidence as 0..1; None when none was given."""
    try:
        return min(1.0, max(0.0, float(value) / full))
    except (ValueError, TypeError):
        return None


def _lpr_reading(provider: Any, answer: Any) -> tuple[str, float | None, str]:
    """The plate, its confidence and the kind of vehicle in a provider's answer.

    Plate Recognizer and OpenALPR list every plate in the picture: the surest one is taken.
    The first rates from 0 to 1, the second from 0 to 100.
    """
    row: Any = answer
    confidence: float | None = None
    kind: Any = None
    if provider in ("plate_recognizer", "openalpr"):
        rows = answer.get("results") if isinstance(answer, dict) else None
        rated, full = ("score", 1.0) if provider == "plate_recognizer" else ("confidence", 100.0)
        if isinstance(rows, list):
            read = [r for r in rows if isinstance(r, dict) and r.get("plate")]
            row = max(read, key=lambda r: _lpr_share(r.get(rated), full) or 0.0, default={})
            confidence = _lpr_share(row.get(rated), full)
            vehicle = row.get("vehicle")
            if isinstance(vehicle, dict):
                kind = vehicle.get("type")
                bodies = vehicle.get("body_type")
                if isinstance(bodies, list) and bodies and isinstance(bodies[0], dict):
                    kind = bodies[0].get("name")
        else:
            row = None
    elif isinstance(answer, dict):
        confidence, kind = _lpr_share(answer.get("confidence")), answer.get("vehicle_type")
    if not isinstance(row, dict):
        raise CameraError("The LPR API did not answer with a plate reading")
    said = row.get("plate")
    written = isinstance(said, str | int) and not isinstance(said, bool)
    return str(said).strip()[:20] if written else "", confidence, str(kind or "unknown")[:50]


class LPRService:
    """License plate recognition integration.

    Captures a snapshot from the camera and sends it to an external LPR API
    for plate detection.  Results are stored as ``CameraEvent`` records.
    """

    def __init__(self, db: AsyncSession):
        self.db = db

    async def recognize_plate(
        self,
        camera_id: UUID,
        organization_id: UUID,
    ) -> dict[str, Any]:
        """Take a snapshot and run LPR recognition.

        The LPR API endpoint and credentials are read from the camera's
        ``settings["lpr_config"]``.  Results are persisted as a
        ``CameraEvent`` of type ``license_plate``.

        Returns:
            Dict with ``plate``, ``confidence``, ``vehicle_type``, ``event_id``. The plate
            is "" when none was read. That, and one read with less confidence than the
            camera's ``confidence_threshold``, is not stored: ``event_id`` is None (E1476).
        """
        from app.modules.cameras.models import Camera, CameraEvent

        q = select(Camera).where(
            Camera.id == camera_id,
            Camera.deleted_at.is_(None),
            Camera.organization_id == organization_id,
        )
        result = await self.db.execute(q)
        camera = result.scalar_one_or_none()
        if camera is None:
            raise CameraNotFoundError(camera_id)

        # Validate LPR config
        camera_settings: dict[str, Any] = camera.settings or {}
        lpr_config: dict[str, Any] = camera_settings.get("lpr_config", {})
        if not lpr_config or not lpr_config.get("enabled"):
            raise CameraError("LPR is not configured or not enabled for this camera")

        api_url = lpr_config.get("api_url")
        if not api_url:
            raise CameraError("LPR API URL is not configured")

        # Get snapshot. The camera, and then the LPR service for up to 30 s, are waited for
        # without a database connection.
        stream_svc = StreamService(self.db)
        snapshot = await stream_svc.get_snapshot(
            camera_id, organization_id=organization_id, free_connection=True
        )
        if snapshot is None:
            raise CameraError("Failed to capture snapshot for LPR")

        # Decrypt API key if present
        api_key: str | None = None
        api_key_enc = lpr_config.get("api_key_encrypted")
        if api_key_enc:
            api_key = decrypt_credential(api_key_enc)

        # Call LPR API — safe_http_request resolves + IP-pins the hostname to
        # prevent DNS-rebinding (TOCTOU) attacks on the attacker-controllable URL.
        # LPR providers are public services; private ranges are blocked by default.
        address, request = _lpr_request(lpr_config, snapshot, api_key)
        try:
            from app.core.security_utils import safe_http_request

            response = await safe_http_request("POST", address, timeout=30.0, **request)
        except ValueError as e:
            logger.error("LPR API URL blocked (SSRF) for camera %s: %s", camera_id, e)
            raise CameraError(f"LPR API URL is not allowed: {e}")
        except Exception as e:
            # Its text may hold the address, and OpenALPR's holds the key.
            logger.error("LPR API request failed for camera %s: %s", camera_id, type(e).__name__)
            raise CameraError("LPR API request failed") from None
        if not 200 <= response.status_code < 300:
            logger.error("LPR API answered %s for camera %s", response.status_code, camera_id)
            raise CameraError(f"The LPR API answered with HTTP {response.status_code}")
        try:
            lpr_result = response.json()
        except ValueError:
            lpr_result = None
        plate, rating, vehicle_type = _lpr_reading(lpr_config.get("provider"), lpr_result)
        confidence = rating or 0.0
        # A reader that gave no confidence did not say that it is unsure.
        unsure = rating is not None and rating < float(lpr_config.get("confidence_threshold") or 0)
        if not plate or unsure:
            return {
                "plate": plate,
                "confidence": confidence,
                "vehicle_type": vehicle_type,
                "event_id": None,
                "camera_id": str(camera_id),
            }

        # Store as camera event
        event = CameraEvent(
            camera_id=camera_id,
            organization_id=camera.organization_id,
            event_type="license_plate",
            timestamp=datetime.now(UTC),
            metadata_json={
                "plate": plate,
                "confidence": confidence,
                "vehicle_type": vehicle_type,
            },
        )
        self.db.add(event)
        await self.db.commit()
        await self.db.refresh(event)

        return {
            "plate": plate,
            "confidence": confidence,
            "vehicle_type": vehicle_type,
            "event_id": str(event.id),
            "camera_id": str(camera_id),
        }

    async def get_config(
        self,
        camera_id: UUID,
        organization_id: UUID,
    ) -> dict[str, Any]:
        """Return the LPR configuration for a camera."""
        from app.modules.cameras.models import Camera

        q = select(Camera).where(
            Camera.id == camera_id,
            Camera.deleted_at.is_(None),
            Camera.organization_id == organization_id,
        )
        result = await self.db.execute(q)
        camera = result.scalar_one_or_none()
        if camera is None:
            raise CameraNotFoundError(camera_id)

        camera_settings: dict[str, Any] = camera.settings or {}
        config = dict(camera_settings.get("lpr_config", {}))
        # Strip encrypted key from response
        config.pop("api_key_encrypted", None)
        return config

    async def set_config(
        self,
        camera_id: UUID,
        config: dict[str, Any],
        organization_id: UUID,
    ) -> dict[str, Any]:
        """Update the LPR configuration for a camera.

        Accepted config keys: ``provider``, ``api_url``, ``api_key``,
        ``confidence_threshold``, ``enabled``.  The ``api_key`` is encrypted
        before storage.

        Returns:
            The stored config (without the encrypted key).
        """
        from sqlalchemy.orm.attributes import flag_modified

        from app.core.crypto import encrypt_credential
        from app.modules.cameras.models import Camera

        q = select(Camera).where(
            Camera.id == camera_id,
            Camera.deleted_at.is_(None),
            Camera.organization_id == organization_id,
        )
        result = await self.db.execute(q)
        camera = result.scalar_one_or_none()
        if camera is None:
            raise CameraNotFoundError(camera_id)

        # Validate required fields
        allowed_keys = {"provider", "api_url", "api_key", "confidence_threshold", "enabled"}
        sanitized: dict[str, Any] = {k: v for k, v in config.items() if k in allowed_keys}

        if "api_url" in sanitized and sanitized["api_url"]:
            url = str(sanitized["api_url"])
            if not url.startswith(("http://", "https://")):
                raise CameraError("LPR api_url must start with http:// or https://")

        if "confidence_threshold" in sanitized:
            threshold = float(sanitized["confidence_threshold"])
            if not (0.0 <= threshold <= 1.0):
                raise CameraError("confidence_threshold must be between 0.0 and 1.0")
            sanitized["confidence_threshold"] = threshold

        # Encrypt API key before storing
        if "api_key" in sanitized and sanitized["api_key"]:
            sanitized["api_key_encrypted"] = encrypt_credential(sanitized.pop("api_key"))
        else:
            sanitized.pop("api_key", None)

        # Merge with existing config
        await self.db.refresh(camera, ["settings"], with_for_update={"key_share": True})  # E1825
        if camera.settings is None:
            camera.settings = {}
        existing_lpr: dict[str, Any] = camera.settings.get("lpr_config", {})
        existing_lpr.update(sanitized)
        existing_lpr["updated_at"] = datetime.now(UTC).isoformat()
        camera.settings["lpr_config"] = existing_lpr
        flag_modified(camera, "settings")
        await self.db.commit()
        await self.db.refresh(camera)

        # Return config without encrypted key
        response = dict(existing_lpr)
        response.pop("api_key_encrypted", None)
        return response


# =============================================================================
# Scene Labeling Service
# =============================================================================


class SceneLabelingService:
    """AI scene analysis and auto-labeling.

    Uses a configured AI vision endpoint to analyze camera snapshots and
    generate descriptive tags (e.g. ``parking-lot``, ``indoor``,
    ``low-light``).

    A picture leaves for an AI model, so it goes through the gate of the chat and of the
    AI steps of rules: the server's switch, the organization's policy and its token budget,
    with a record of the call (E517).
    """

    #: Reserved from the month's budget before a picture is taken. What the endpoint
    #: reports counts in the end. One that reports nothing (some models on one's own
    #: network) counts as this again, an estimate for a picture and its question: counted
    #: as 0, any number of pictures fitted the budget.
    TOKENS_PER_PICTURE = 1500

    def __init__(self, db: AsyncSession):
        self.db = db

    @staticmethod
    def vision_url(camera: Any) -> str | None:
        """Where this camera's picture would be sent: its own setting, else the
        application's. None when neither is set; the camera is then not asked for one."""
        return (camera.settings or {}).get("ai_vision_url") or os.environ.get("AI_VISION_URL")

    @staticmethod
    async def _on_own_network(url: str) -> bool:
        """Whether every address the URL's host has is private or this host's own, judged
        as the AI providers judge theirs. One that has none now is an error of this call:
        a name server that is away for a moment is no answer of the policy."""
        from app.core.security_utils import _resolve_hostname, is_private_ip

        try:
            host = urlsplit(url).hostname
        except ValueError:
            host = None
        addresses = await asyncio.to_thread(_resolve_hostname, host) if host else []
        if not addresses:
            raise CameraError("The host of the AI vision address could not be resolved")
        return all(is_private_ip(ip) for ip in addresses)

    async def analyze_scene(
        self,
        camera_id: UUID,
        organization_id: UUID,
    ) -> dict[str, Any]:
        """Capture a snapshot and analyze the scene with an AI vision model.

        The AI endpoint URL is read from the camera's
        ``settings["ai_vision_url"]`` or from the application config
        (``AI_VISION_URL`` env var).

        Returns:
            Dict with ``labels`` (list of strings) and ``analyzed_at``.

        Raises:
            One of ``governance.LLM_REFUSALS`` when the AI gate says no. No picture has
            been taken then.
        """
        from app.modules.ai.governance import (
            LLMOrgPolicy,
            LLMProviderNotAllowedError,
            governance,
        )
        from app.modules.cameras.models import Camera

        q = select(Camera).where(
            Camera.id == camera_id,
            Camera.deleted_at.is_(None),
            Camera.organization_id == organization_id,
        )
        result = await self.db.execute(q)
        camera = result.scalar_one_or_none()
        if camera is None:
            raise CameraNotFoundError(camera_id)

        governance.check_global_kill_switch()
        policy = await governance.get_org_policy(self.db, organization_id)
        governance.check_org_policy(policy)

        # Resolve AI vision endpoint
        camera_settings: dict[str, Any] = camera.settings or {}
        ai_url_from_settings = camera_settings.get("ai_vision_url")
        ai_url = self.vision_url(camera)
        if not ai_url:
            raise CameraError("AI vision endpoint is not configured")
        if policy == LLMOrgPolicy.LOCAL_ONLY and not await self._on_own_network(ai_url):
            raise LLMProviderNotAllowedError(
                "The AI policy of this organization allows only a model on your own network, "
                "and this camera's vision address is not on it. Use AI_VISION_URL for one that is."
            )

        await governance.check_token_budget(self.db, organization_id, self.TOKENS_PER_PICTURE)
        booked: list[int] = []
        try:
            return await self._ask_about_scene(
                camera, organization_id, ai_url, booked, from_camera=bool(ai_url_from_settings)
            )
        finally:
            # What is booked stays counted, also when the labels cannot be stored after it.
            await governance._redis_budget_rollback(
                organization_id, self.TOKENS_PER_PICTURE - sum(booked)
            )

    @staticmethod
    def _scene_answer(result: Any) -> tuple[str, tuple[int, int]]:
        """The text of a model's answer and the tokens it reports. A model that says nothing
        useful (``content: null``, no choice, another form) gave an empty answer: its
        camera has no labels, and is not asked about again until its week is over."""

        def part(value: Any, key: Any) -> Any:
            try:
                return value[key]
            except (TypeError, KeyError, IndexError):
                return None

        def count(key: str) -> int:
            value = part(part(result, "usage"), key)
            return value if isinstance(value, int) and value > 0 else 0

        text = part(part(part(part(result, "choices"), 0), "message"), "content")
        tokens = (count("prompt_tokens"), count("completion_tokens"))
        return (text if isinstance(text, str) else ""), tokens

    async def _ask_about_scene(
        self,
        camera: Any,
        organization_id: UUID,
        ai_url: str,
        booked: list[int],
        *,
        from_camera: bool,
    ) -> dict[str, Any]:
        """Take the picture, send it, and store the labels. ``booked`` gets the tokens of
        the call once they are committed."""
        import base64
        import time

        from sqlalchemy.orm.attributes import flag_modified

        from app.modules.ai.governance import governance

        camera_id = camera.id
        camera_settings: dict[str, Any] = camera.settings or {}

        # Take snapshot. Nothing of this session is unsaved here, for the button and for the
        # daily run, and neither the camera nor the model is waited for with its connection.
        stream_svc = StreamService(self.db)
        snapshot = await stream_svc.get_snapshot(
            camera_id, organization_id=organization_id, free_connection=True
        )
        if snapshot is None:
            raise CameraError("Failed to capture snapshot for scene analysis")

        # SSRF: safe_http_request (below) resolves + IP-pins the hostname for
        # both URL sources, closing the DNS-rebind hole. The admin-configured
        # env-var endpoint (AI_VISION_URL — used only when the per-camera
        # setting is empty) may legitimately live on the LAN (on-prem vision
        # model), so that host is trusted to permit private ranges; the IP-pin
        # and the metadata block still apply. Per-camera (user-supplied)
        # ai_vision_url gets no such trust — internal/private targets stay blocked.

        # Build request payload (OpenAI-compatible vision API)
        image_b64 = base64.b64encode(snapshot).decode("ascii")
        prompt = (
            "Describe this camera scene in 3-5 tags: location type, activity, "
            "lighting conditions. Return only comma-separated tags."
        )
        payload: dict[str, Any] = {
            "model": camera_settings.get("ai_vision_model", "gpt-4o-mini"),
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": prompt},
                        {
                            "type": "image_url",
                            "image_url": {
                                "url": f"data:image/jpeg;base64,{image_b64}",
                            },
                        },
                    ],
                }
            ],
            "max_tokens": 100,
        }

        # Call AI vision API
        headers: dict[str, str] = {"Content-Type": "application/json"}
        encrypted_key = camera_settings.get("ai_api_key_encrypted")
        if encrypted_key:
            from app.core.crypto import decrypt_credential

            ai_api_key = decrypt_credential(encrypted_key)
            headers["Authorization"] = f"Bearer {ai_api_key}"

        started = time.monotonic()

        async def record(tokens: tuple[int, int], error: str | None) -> None:
            await governance.log_call(
                self.db,
                organization_id=organization_id,
                provider="vision",
                model=str(payload["model"])[:100],
                operation="scene_label",
                input_fields_sent=["snapshot"],
                prompt_tokens=tokens[0],
                completion_tokens=tokens[1],
                success=error is None,
                error=error,
                latency_ms=(time.monotonic() - started) * 1000,
            )

        try:
            from urllib.parse import urlparse

            from app.core.security_utils import safe_http_request

            # Trust the admin env-var endpoint's host (permit LAN/on-prem) only
            # when the URL did NOT come from per-camera settings; user-supplied
            # URLs are never host-trusted. The IP-pin/metadata block apply either way.
            _ai_host = urlparse(ai_url).hostname or ""
            _allow_hosts = frozenset({_ai_host}) if (not from_camera and _ai_host) else frozenset()
            response = await safe_http_request(
                "POST",
                ai_url,
                json=payload,
                headers=headers,
                timeout=30.0,
                allow_hosts=_allow_hosts,
            )
            response.raise_for_status()
            ai_result = response.json()
        except Exception as e:
            # An answer that is not JSON is a ValueError too, but the picture has been sent.
            if isinstance(e, ValueError) and not isinstance(e, json.JSONDecodeError):
                logger.error("AI vision URL blocked (SSRF) for camera %s: %s", camera_id, e)
                raise CameraError(f"AI vision URL is not allowed: {e}")
            logger.error("AI vision API request failed for camera %s: %s", camera_id, e)
            # Committed here: the caller's session ends without a commit when this raises.
            await record((0, 0), f"The request failed ({type(e).__name__})")
            await self.db.commit()
            raise CameraError("AI vision API request failed")

        raw_text, tokens = self._scene_answer(ai_result)
        if not sum(tokens):
            tokens = (self.TOKENS_PER_PICTURE, 0)
        await record(tokens, None)
        await governance.record_token_usage(self.db, organization_id, sum(tokens))
        # Committed before anything else can fail: the picture is paid for. It also lets go
        # of the organization's budget row, which every AI call of it updates.
        await self.db.commit()
        booked.extend(tokens)

        labels = [
            tag.strip().lower()[:50]
            for tag in raw_text.split(",")
            if tag.strip() and re.fullmatch(r"[a-z0-9 _-]+", tag.strip().lower())
        ]

        # Store in camera settings
        analyzed_at = datetime.now(UTC)
        # The settings as they are stored now: this copy was read before the camera was
        # contacted, and they are written back whole (E396).
        await self.db.refresh(camera, ["settings"], with_for_update={"key_share": True})
        if camera.settings is None:
            camera.settings = {}
        camera.settings["scene_labels"] = {
            "labels": labels,
            "analyzed_at": analyzed_at.isoformat(),
        }
        flag_modified(camera, "settings")
        await self.db.commit()
        await self.db.refresh(camera)

        return {
            "labels": labels,
            "analyzed_at": analyzed_at.isoformat(),
            "camera_id": str(camera_id),
        }

    async def get_labels(
        self,
        camera_id: UUID,
        organization_id: UUID,
    ) -> dict[str, Any]:
        """Return previously computed scene labels for a camera."""
        from app.modules.cameras.models import Camera

        q = select(Camera).where(
            Camera.id == camera_id,
            Camera.deleted_at.is_(None),
            Camera.organization_id == organization_id,
        )
        result = await self.db.execute(q)
        camera = result.scalar_one_or_none()
        if camera is None:
            raise CameraNotFoundError(camera_id)

        camera_settings: dict[str, Any] = camera.settings or {}
        scene_data: dict[str, Any] = camera_settings.get("scene_labels", {})

        return {
            "labels": scene_data.get("labels", []),
            "analyzed_at": scene_data.get("analyzed_at"),
            "camera_id": str(camera_id),
        }
