# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Hikvision ISAPI Adapter
=====================================

Full-featured adapter for Hikvision IP Cameras and NVRs using the
ISAPI protocol over HTTP with Digest authentication.

Supports
--------
- IP Cameras  (DS-2CD series, all fixed models)
- PTZ Cameras (DS-2DE / DS-2DF series)
- NVRs        (DS-76xx / DS-77xx / DS-86xx / DS-96xx series)
- DVRs        (DS-7200 / iDS-72 series)

Capabilities
------------
- Live streaming     (RTSP main + sub)
- Snapshots          (JPEG per channel)
- PTZ control        (continuous + presets)
- NVR channel disc.  (3-endpoint fallback)
- Recording search   (XML ContentMgmt/search)
- Storage info       (HDD capacity / health)
- Event subscription (HTTP host notifications)
- Alert stream       (long-poll event stream)
- Device reboot

Gold-standard hardening contract
--------------------------------
This adapter participates in the dual-gate contract shared with
Omada / Proxmox / OPNsense / pfSense / MikroTik:

  1. ``ADAPTER_READ_ONLY`` (default True) refuses every write method.
     ``force=True`` does not override it; only an approved staged apply
     runs while it is set (``apply_context.read_only_refuses_write``).
  2. All channel-bearing methods validate ``1 <= channel <= 256``
     before interpolating into ISAPI URLs (path-traversal guard).
  3. Host/callback URLs are SSRF-checked against loopback/metadata.
  4. A tagged CircuitBreaker emits the same Prometheus gauge series
     as every other adapter so dashboards work uniformly.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import ipaddress
import logging
import re
from collections.abc import AsyncIterator, Awaitable, Mapping
from datetime import UTC, datetime, timedelta
from time import monotonic as _monotonic
from typing import Any, ClassVar
from urllib.parse import urljoin, urlparse
from xml.etree import ElementTree as ET

import httpx

from app.adapters import io_policy
from app.adapters.apply_context import (
    FORCE_DOES_NOT_LIFT_READ_ONLY,
    WriteVerdict,
    count_device_read,
    count_device_write,
    http_answer_verdict,
    is_ptz_stop,
    read_only_refuses_write,
)
from app.adapters.base import (
    AdapterDevice,
    AdapterManifest,
    AdapterResult,
    BaseAdapter,
    DeviceTypeCapabilities,
    DiscoveredDevice,
)
from app.adapters.capabilities import Capability
from app.adapters.exceptions import (
    AdapterAuthenticationError,
    AdapterConnectionError,
    AdapterError,
    CapabilityNotSupportedError,
    FootageNotYetRecordedError,
)
from app.adapters.exceptions import (
    AdapterReadOnlyError as _BaseAdapterReadOnlyError,
)
from app.adapters.http_utils import CircuitBreaker
from app.adapters.recorder_clock import MAX_AGE_S as RECORDER_CLOCK_MAX_AGE_S
from app.adapters.recorder_clock import (
    DaylightRule,
    RecorderClock,
    has_fixed_zone,
    offset_text,
    read_device_time,
)
from app.core.http_client import build_async_client
from app.core.tls_errors import with_tls_reason
from app.core.url_host import url_host
from app.core.url_secrets import exception_text
from app.core.xml_utils import UnsafeXML, parse_untrusted_xml

logger = logging.getLogger(__name__)


# The previous version of this file
# had 19 write methods that executed unconditionally. Every other
# reference adapter (Omada / Proxmox / OPNsense / pfSense /
# MikroTik) defaults to read-only and requires explicit ``force=True``
# to mutate state. Restore that contract here: writes are refused
# unless the operator (a) clears the global ``ADAPTER_READ_ONLY``
# flag AND (b) the caller passes ``force=True``.
class AdapterReadOnlyError(_BaseAdapterReadOnlyError):
    """Write refused because ``ADAPTER_READ_ONLY`` is set.

    Subclasses the canonical AdapterReadOnlyError so the central handler maps a
    Hikvision write-refusal to 403 (policy refusal), not the 502 catch-all.
    """

    pass


def _is_adapter_read_only() -> bool:
    """True (default-safe) unless ``ADAPTER_READ_ONLY=false`` in env.

    Per-vendor isolation: only the global flag is consulted; Hikvision
    does NOT fall back to any legacy vendor-specific switch.
    """
    from app.core.runtime_flags import is_adapter_read_only

    return is_adapter_read_only()


# Live device actions: never part of a staged apply, so an apply window does not open
# them while read-only mode is on (a config write inside an approved apply finishes as
# staged). Must match the ``action`` strings exactly.
_LIVE_ACTIONS: frozenset[str] = frozenset(
    {
        "PTZ control",
        "goto preset",
        "start patrol",
        "open two-way audio",
        "close two-way audio",
        "send audio data",
    }
)


def _enforce_read_only(*, force: bool, action: str) -> None:
    """Raise ``AdapterReadOnlyError`` while read-only mode is on.

    Centralised so the message + behaviour stay in sync across the write methods on
    this adapter. Every device action is refused, live ones too (PTZ moves and
    presets, patrols, two-way audio: decided 2026-12-12); they used to pass with
    ``force=True``, which never lifts read-only mode.
    """
    if action in ("PTZ stop", "stop patrol"):
        # The live actions read-only mode lets through: a stop ends a move (decided
        # 2026-12-17 night) or a patrol (decided 2026-12-18) started before the switch,
        # and changes nothing lasting. Starting a patrol stays refused.
        return
    read_only = _is_adapter_read_only()
    if read_only if action in _LIVE_ACTIONS else read_only_refuses_write(read_only):
        raise AdapterReadOnlyError(
            f"ADAPTER_READ_ONLY is set — Hikvision {action} refused. "
            "Set ADAPTER_READ_ONLY=false in the environment AND pass "
            "force=true to override." + (FORCE_DOES_NOT_LIFT_READ_ONLY if force else ""),
            adapter_id="hikvision",
        )


# 25+ methods previously
# interpolated ``channel: int = 1`` straight into ISAPI URLs. A
# caller passing a non-int / out-of-range value could smuggle path
# segments (e.g. ``../../System/factoryReset``). Validate at every
# entry point with this single chokepoint.
def _validate_channel(channel: int) -> int:
    """Coerce to int and assert 1 <= channel <= 256, else raise."""
    try:
        ch = int(channel)
    except (TypeError, ValueError) as exc:
        raise AdapterError(
            f"invalid Hikvision channel: {channel!r}",
            adapter_id="hikvision",
        ) from exc
    if not (1 <= ch <= 256):
        raise AdapterError(
            f"Hikvision channel out of range (1..256): {ch}",
            adapter_id="hikvision",
        )
    return ch


@contextlib.asynccontextmanager
async def _through_go2rtc(rtsp_url: str, *, once: bool = False) -> AsyncIterator[str]:
    """go2rtc gets the NVR URL with its login; FFmpeg reads go2rtc's login-free copy.

    FFmpeg takes an RTSP login only in the URL on its command line, where any account
    on the host can read it (``/proc/<pid>/cmdline``) while it runs
    (``app/modules/cameras/restream.py``). The stream, and the login go2rtc held for
    it, is removed when the read ends.

    ``once``: a recorded window is read once (``restream.read_once``): go2rtc would
    otherwise start it again from its beginning when the NVR ends it.
    """
    from uuid import uuid4

    from app.modules.cameras import restream

    name = f"freesdn_hik_{uuid4().hex}"
    try:
        await restream.register(name, rtsp_url)
    except Exception as exc:
        # the exception type only: an HTTP error can carry the URL with the login
        logger.warning("go2rtc restream unavailable: %s", type(exc).__name__)
        raise AdapterError(restream.UNAVAILABLE, adapter_id="hikvision") from None
    hold = asyncio.create_task(restream.read_once(name)) if once else None
    try:
        yield restream.address(name)
    finally:
        if hold is not None:
            hold.cancel()
            await asyncio.gather(hold, return_exceptions=True)
        await restream.remove(name)


# the
# adapter previously accepted any host string and any callback URL
# without checking against loopback / metadata / link-local ranges.
# This is the same validator the cameras schemas use; we re-use it
# here to keep one source of truth.
def _validate_host_not_ssrf(host: str | None, *, resolve: bool = True) -> str:
    """Reject loopback / metadata / link-local hosts.

    Delegates to the cameras-schema validator so both layers share
    the same allow-list semantics (private RFC1918 ranges are
    allowed by default — FreeSDN manages on-prem hardware).
    """
    if not host:
        raise AdapterError("Hikvision host cannot be empty", adapter_id="hikvision")
    try:
        from app.modules.cameras.schemas import (
            _validate_host_not_ssrf as _schema_validator,
        )

        return _schema_validator(host, resolve=resolve)
    except ValueError as exc:
        raise AdapterError(str(exc), adapter_id="hikvision") from exc


# the
# read-modify-write block in ``set_recording_schedule`` (and similar
# config endpoints) races with itself when two operators (or a UI
# double-click) hit the same channel concurrently. The Hikvision
# device serialises writes internally, but the GET-then-PUT pattern
# is non-atomic — the second writer can clobber the first's edits.
# Keyed by ``(host, channel)`` so two different NVRs don't serialise
# against each other.
_HOST_CHANNEL_LOCKS: dict[tuple[str, int], asyncio.Lock] = {}


def _isapi_base_url(host: str, port: object) -> str:
    """The ISAPI base URL: ``http://`` plus the host and its web port (80 is left out).

    A host given as a full URL names its own port and is taken as it is. A missing
    port means 80; an IPv6 address gets its brackets.
    """
    if host.startswith("http"):
        return host
    number = 80 if port in (None, "", 0) else port
    if isinstance(number, bool) or not isinstance(number, int) or not 1 <= number <= 65535:
        raise ValueError(f"Invalid web port for {host}: {port!r}")
    name = url_host(host)
    return f"http://{name}" if number == 80 else f"http://{name}:{number}"


def _channel_lock(host: str, channel: int) -> asyncio.Lock:
    """Return (creating if needed) the per-(host, channel) write lock."""
    key = (host, channel)
    lk = _HOST_CHANNEL_LOCKS.get(key)
    if lk is None:
        lk = asyncio.Lock()
        _HOST_CHANNEL_LOCKS[key] = lk
    return lk


# ═══════════════════════════════════════════════════════════════════════════════
# XML Helpers
# ═══════════════════════════════════════════════════════════════════════════════

# ISAPI XML tags often carry an xmlns — strip it for easier element access.
_NS_RE = re.compile(r"\{[^}]+\}")


def _strip_ns(tag: str) -> str:
    """Remove XML namespace prefix from a tag name."""
    return _NS_RE.sub("", tag)


def _serialize_isapi(root: ET.Element) -> str:
    """Serialize a parsed ISAPI document for a PUT, PRESERVING the device's
    default namespace.

    ElementTree otherwise re-emits a default-namespaced document with ``ns0:``
    prefixes (``<ns0:LineDetection xmlns:ns0=...>``), which Hikvision's strict
    parser rejects with HTTP 400 — so every GET-modify-PUT smart-config write
    failed. Registering the root's namespace as the empty prefix makes tostring
    emit the clean ``<LineDetection xmlns="...">`` form the device sent.
    """
    m = _NS_RE.match(root.tag)
    if m:
        ET.register_namespace("", m.group()[1:-1])
    return ET.tostring(root, encoding="unicode")


# The editor/API speaks a fixed normalized coordinate space; the device uses its
# own <normalizedScreenSize> (e.g. 1000×1000 on LineDetection, 10000 elsewhere).
# Scale between them so the frontend RegionEditor is resolution/endpoint-agnostic.
_COORD_NORM = 10000


def _normalized_screen(root: ET.Element) -> tuple[int, int]:
    """Return the device's (width, height) normalizedScreenSize, or the fixed
    _COORD_NORM space when the element is absent."""
    nss = _find(root, "normalizedScreenSize")
    w = _safe_int(_findtext(nss, "normalizedScreenWidth", "")) if nss is not None else 0
    h = _safe_int(_findtext(nss, "normalizedScreenHeight", "")) if nss is not None else 0
    return (w or _COORD_NORM, h or _COORD_NORM)


def _scale_up(v: int, dim: int) -> int:
    """Device coordinate → fixed 0–_COORD_NORM editor space."""
    dim = dim or _COORD_NORM
    return max(0, min(_COORD_NORM, round(v * _COORD_NORM / dim)))


def _scale_down(v: int, dim: int) -> int:
    """Fixed 0–_COORD_NORM editor coordinate → device space."""
    dim = dim or _COORD_NORM
    return max(0, min(dim, round(v * dim / _COORD_NORM)))


def _find(element: ET.Element, tag: str) -> ET.Element | None:
    """Namespace-agnostic ``find`` — searches children by local name.

    ``A/b`` walks down one child per step. A path used to be compared with each
    child's name whole, so it never matched: the image settings read every WDR,
    noise reduction, day/night, exposure and backlight value as its default.
    """
    node = element
    for part in tag.split("/"):
        found = None
        for child in node:
            if _strip_ns(child.tag) == part:
                found = child
                break
        if found is None:
            return None
        node = found
    return node


def _findtext(element: ET.Element, tag: str, default: str = "") -> str:
    """Namespace-agnostic ``findtext`` — returns child text or *default*."""
    el = _find(element, tag)
    val = (el.text or default) if el is not None else default
    return val.strip() if isinstance(val, str) else val


def _find_first(element: ET.Element, *paths: str) -> ET.Element | None:
    """The first of ``paths`` the document has (``_find`` paths). Not ``a or b``: an
    element with no children is falsy, so ``or`` skipped a found leaf."""
    for path in paths:
        found = _find(element, path)
        if found is not None:
            return found
    return None


def _list_in(element: ET.Element, tag: str) -> ET.Element:
    """The ``tag`` list of ``element``, or ``element`` itself where the document has no
    such list. Not ``_find(...) or element``: a list without entries is falsy, so an area
    without points got its new ones beside its empty list (E1066)."""
    found = _find(element, tag)
    return element if found is None else found


# Where cameras keep motion detection's sensitivity and grid: both lab cameras
# (DS-2CD2183G0-I V5.6.821, DS-2CD2787G3T V5.8.40; 2026-12-09) inside
# MotionDetectionLayout, the grid one level further down under layout. The read looked
# for them at the top, so it reported a made-up 50 and no grid, and the write found no
# element, sent the document back unchanged and reported the camera's 200 as done.
_MOTION_SENSITIVITY_PATHS = ("MotionDetectionLayout/sensitivityLevel", "sensitivityLevel")
_MOTION_GRID_PATHS = (
    "MotionDetectionLayout/layout/gridMap",
    "MotionDetectionLayout/gridMap",
    "layout/gridMap",
)


def _findall(element: ET.Element, tag: str) -> list[ET.Element]:
    """Namespace-agnostic ``findall`` — returns matching children."""
    return [child for child in element if _strip_ns(child.tag) == tag]


# A time in a recorded track's address: the recorder's local time with a literal Z.
_TRACK_TIME = "%Y%m%dT%H%M%SZ"


def _aware_utc(iso: str) -> datetime:
    """An ISO instant as an aware datetime (a trailing Z or a naive time means UTC)."""
    dt = datetime.fromisoformat(str(iso).strip().replace("Z", "+00:00"))
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _not_yet_recorded(start: datetime, now: datetime, clock: RecorderClock) -> str:
    """What to tell a user whose window starts where the recorder has no footage yet."""
    error = clock.error_s or 0.0
    text = f"The recorder has no footage from {start.astimezone(UTC):%Y-%m-%d %H:%M:%S} UTC yet"
    if clock.shift_s:
        text += f": it is {now.astimezone(UTC):%Y-%m-%d %H:%M:%S} UTC now"
    else:
        recorder_now = now + timedelta(seconds=error)
        text += f": its clock reads {recorder_now.astimezone(UTC):%Y-%m-%d %H:%M:%S} UTC"
    if abs(error) >= 60:
        side = "behind" if error < 0 else "ahead of"
        text += (
            f". Its clock is {abs(error):.0f} s {side} FreeSDN's (allowed for); "
            "set the recorder's time (NTP)"
        )
    return text + "."


def _flag(value: str | None) -> bool | None:
    """An ISAPI ``true``/``false``; anything else (absent, empty) is unknown."""
    text = (value or "").strip().lower()
    return True if text == "true" else False if text == "false" else None


# A recording track's id is the channel then the stream: 101 = channel 1, main stream.
_TRACK_STREAMS = {"01": "main", "02": "sub", "03": "third"}


def _safe_int(value: str | None, default: int = 0) -> int:
    try:
        return int(value) if value else default
    except (ValueError, TypeError):
        return default


def _disk_id(hdd_el: ET.Element) -> int | None:
    """A disk's id; None when the recorder gives none (it read as disk 0)."""
    text = _findtext(hdd_el, "id")
    return int(text) if text.isascii() and text.isdigit() else None


#: What a recorder says of a disk (its status, or its S.M.A.R.T. result) that is good news,
#: and what is no news: a sleeping disk, a test still running.
_DISK_GOOD = frozenset({"ok", "good", "normal", "passed"})
_DISK_NO_NEWS = frozenset({"", "unknown", "idle", "testing"})


def _disk_health(disk: Mapping[str, Any]) -> bool | None:
    """Whether the recorder says this disk is healthy; None when it does not say.

    Bad news from either answer counts: a disk whose status was "error" and that had no
    S.M.A.R.T. answer was counted as healthy (E456)."""
    words = {str(disk.get(key) or "").strip().lower() for key in ("status", "smart_status")}
    words -= _DISK_NO_NEWS
    if not words:
        return None
    return words <= _DISK_GOOD


def _bounded(value: Any, low: int, high: int) -> int:
    number = int(value)
    if not low <= number <= high:
        raise ValueError(f"{number} is outside {low}-{high}")
    return number


_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


def _ntp_address_form(server: str) -> tuple[str, str]:
    """ISAPI's ``addressingFormatType`` and the element that holds the server."""
    try:
        address = ipaddress.ip_address(server)
    except ValueError:
        if not _HOSTNAME_RE.match(server):
            raise ValueError("The NTP server must be an IP address or a host name") from None
        return "hostname", "hostName"
    return "ipaddress", "ipAddress" if address.version == 4 else "ipv6Address"


# NTPServer's schema order: id, addressingFormatType, hostName, ipAddress, ipv6Address,
# portNo, synchronizeInterval. Where an address element goes when the camera has none.
_NTP_ADDRESS_AFTER: dict[str, tuple[str, ...]] = {
    "hostName": ("id", "addressingFormatType"),
    "ipAddress": ("id", "addressingFormatType", "hostName"),
    "ipv6Address": ("id", "addressingFormatType", "hostName", "ipAddress"),
}


_WDR_MODES = ("open", "close", "auto")

# The image write's levels and their ISAPI names in an image channel's Color.
_IMAGE_LEVEL_TAGS = {
    "brightness": "brightnessLevel",
    "contrast": "contrastLevel",
    "saturation": "saturationLevel",
    "sharpness": "sharpnessLevel",
    "hue": "hueLevel",
}


def _wdr_mode(enabled: str | None, mode: str | None) -> str | None:
    """ISAPI's WDR mode: open, close or auto (the lab DS-2CD2787G3T runs auto, which
    ``wdr_enabled`` cannot say). A camera that has only ``WDR/enabled`` is open or close."""
    if mode is not None and mode.strip().lower() in _WDR_MODES:
        return mode.strip().lower()
    if enabled is not None:
        return "open" if enabled.strip().lower() == "true" else "close"
    return None


def _set_isapi_text(root: ET.Element, tag: str, value: str, *, after: tuple[str, ...] = ()) -> None:
    """Set a direct child's text by local name. When the camera's document has none,
    add it in the document's namespace right after the last of ``after`` it has (ISAPI
    documents follow their schema's element order: an older camera's NTPServer has no
    ``ipAddress`` at all, and it belongs after ``hostName``, not at the end)."""
    node = _find(root, tag)
    if node is None:
        match = _NS_RE.match(root.tag)
        node = ET.Element(f"{match.group()}{tag}" if match else tag)
        names = [_strip_ns(child.tag) for child in root]
        slots = [i for i, name in enumerate(names) if name in after]
        root.insert(slots[-1] + 1 if slots else len(names), node)
    node.text = value


def _safe_float(value: str | None, default: float = 0.0) -> float:
    try:
        return float(value) if value else default
    except (ValueError, TypeError):
        return default


# hard ceiling on device-controlled XML before parsing. 8 MB is
# generous for any legitimate ISAPI response (deviceInfo/channels/health are
# KBs); a real NVR never approaches it.
_MAX_XML_BYTES = 8 * 1024 * 1024

# real Hikvision NVRs top out at 64-128 channels; cap channel
# enumeration so a hostile NVR can't flood cameras.cameras with millions of
# rows. Matches the 1..256 bound _validate_channel already enforces.
_MAX_CHANNELS = 256

#: A recording search reads page after page while the recorder says it has more; this
#: bounds one that never stops saying so.
_MAX_SEARCH_SEGMENTS = 10_000
#: And this one that takes its time: with a segment a page and half a minute for each it went
#: on for days, and nobody else had a turn at that recorder (E1561).
_SEARCH_SECONDS = 120.0

# Font for the burned-in export watermark (Alpine font-dejavu, installed by
# backend/Dockerfile).
WATERMARK_FONT = "/usr/share/fonts/dejavu/DejaVuSans.ttf"

# A watermarked export waits for FFmpeg at most twice its window plus this (seconds).
EXPORT_WAIT_EXTRA_S = 120.0


def _clamp_name(name: str | None, fallback: str) -> str:
    """Bound a device-reported channel name to the Camera.name column width
    (VARCHAR(255)) and strip control chars. A malicious NVR returning a
    multi-MB name would otherwise raise StringDataRightTruncation and abort the
    whole import/sync transaction."""
    s = (name or "").strip() or fallback
    s = "".join(c for c in s if c.isprintable())
    return s[:255] or fallback


# One alert in the alert stream, wherever it sits: each multipart part puts its own
# Content-Type and Content-Length lines before the XML, so a part is not XML as a whole.
_ALERT_ELEMENT_RE = re.compile(
    r"<(?:[A-Za-z_][\w.-]*:)?EventNotificationAlert\b"
    r".*?</(?:[A-Za-z_][\w.-]*:)?EventNotificationAlert>",
    re.S,
)


def _parse_xml(text: str) -> ET.Element | None:
    """Parse XML text safely, returning root element or None on failure."""
    try:
        return parse_untrusted_xml(text, max_bytes=_MAX_XML_BYTES)
    except UnsafeXML:
        logger.warning("Rejected unsafe, malformed or oversized XML response")
        return None


# A camera's own ways of saying it does not offer what was asked (ResponseStatus
# subStatusCode). Seen on the 27.01 lab cameras: notSupport (face detection on the
# DS-2CD2787G3T), invalidOperation (holidays on the DS-2CD2183G0, which has no storage),
# RequestUrlNotFound (holidays on V5.8 firmware); notSupported is the documented spelling.
_UNSUPPORTED_REASONS = frozenset(
    {"notsupport", "notsupported", "invalidoperation", "requesturlnotfound"}
)

#: Hikvision fixed cameras (bullets, turrets, domes, boxes: ``DS-2CD...``): their PTZ
#: document can describe a pan/tilt space they cannot use. Lab camera .22, a
#: DS-2CD2787G3T-LIZSY bullet whose only moving part is its motorized lens, answers one
#: next to its zoom space (2026-12-09). A zoom there is the lens; PTZ domes are
#: ``DS-2DE``/``2DF``/``2DY``/``2SE``.
_FIXED_CAMERA_MODEL = re.compile(r"^I?DS-2C[A-Z]", re.IGNORECASE)


def _isapi_unsupported(response: Any) -> str | None:
    """The camera's own reason when it refused a read because it does not offer the
    feature, else None: a refusal without one of those reasons is a failure."""
    if getattr(response, "status_code", 200) == 200:
        return None
    try:
        root = _parse_xml(response.text or "")
    except Exception:  # pragma: no cover - defensive; body already consumed
        return None
    if root is None or _strip_ns(root.tag) != "ResponseStatus":
        return None
    reason = (_findtext(root, "subStatusCode", "") or "").strip()
    return reason if reason.lower() in _UNSUPPORTED_REASONS else None


def _isapi_absent(response: Any) -> bool:
    """Whether a refusal says that the device has no such read at all: it gives that
    reason, or knows no such address. Any other refusal says nothing about the device."""
    return getattr(response, "status_code", 200) in (404, 405, 501) or bool(
        _isapi_unsupported(response)
    )


def _isapi_list(response: Any) -> ET.Element | None:
    """The document of a list read, None when the device has no such list. Raises when it
    gave neither: a refusal (ISAPI also puts one in a ResponseStatus with HTTP 200), or
    something that is not XML."""
    if _isapi_absent(response):
        return None
    root = _parse_xml(response.text) if response.status_code == 200 else None
    if root is None or _strip_ns(root.tag) == "ResponseStatus":
        raise AdapterError(f"answered HTTP {response.status_code} without a list")
    return root


def _isapi_read_error(response: Any) -> dict[str, Any]:
    """What a refused ISAPI read returns: the HTTP status, plus ``unsupported`` (the
    camera's reason) when the camera says it does not offer the feature. The API answers
    501 for that and 502 for any other failure."""
    error: dict[str, Any] = {"error": f"HTTP {getattr(response, 'status_code', 0)}"}
    reason = _isapi_unsupported(response)
    if reason:
        error["unsupported"] = reason
    return error


def _unknown_id_refusal(
    what: str, asked: list[dict[str, Any]], known: Mapping[int, Any]
) -> dict[str, Any] | None:
    """The refusal of a write that names a mask, rule or day the camera does not have.

    A camera has a fixed set of them, and one it did not list was skipped: the others
    were written back and success answered, so a new privacy mask read as saved while
    the area stayed in view (E166). Checked before anything is sent; the API tells it
    from the camera's own refusal by ``unknown_ids``.
    """
    unknown = [entry.get("id") for entry in asked if entry.get("id") not in known]
    if not unknown:
        return None
    has = ", ".join(str(i) for i in sorted(known)) or "none"
    named = ", ".join("without an id" if i is None else str(i) for i in unknown)
    return {
        "success": False,
        "unknown_ids": unknown,
        "error": f"The camera has no {what} {named} (it has: {has}). Nothing was changed.",
    }


# What FreeSDN writes a privacy mask with. Ours: no camera's answer seen so far names a
# smallest number.
_MASK_POINTS = 4


def _too_few_points_refusal(
    what: str,
    least: int,
    asked: list[dict[str, Any]],
    known: Mapping[int, ET.Element],
    point: str = "RegionCoordinates",
) -> dict[str, Any] | None:
    """The refusal of a mask, line or area with too few points, before anything is sent.

    The page draws a mask with three, and it was left out of the write while the save was
    answered as done: the area stayed in view (E1073). A line with one point and an area
    with one or two went the same way (E1087). As many as the camera itself holds are
    enough: the page sends every one back with each save. ``point`` names the element of
    one point; its list has the same name with "List".
    """
    for entry in asked:
        count = len(entry.get("coordinates") or ())
        held = len(_findall(_list_in(known[entry["id"]], f"{point}List"), point))
        if 0 < count < min(least, held or least):
            return {
                "success": False,
                "too_few_points": entry["id"],
                "error": (
                    f"{what} {entry['id']} needs at least {least} points, "
                    f"or none to clear it (it has {count}). Nothing was changed."
                ),
            }
    return None


# The words FreeSDN sends for a line's direction. "any" is what every camera recorded so far
# holds; the others were here before and are in no recording.
_LINE_DIRECTIONS = ("any", "both", "left-right", "right-left", "A-B", "B-A")


def _unknown_direction_refusal(
    asked: list[dict[str, Any]], known: Mapping[int, ET.Element]
) -> dict[str, Any] | None:
    """The refusal of a line with a direction that would not be sent, before anything is.

    It was left out of the write, and the save was answered as done (E1095). The camera's
    own word passes, whatever it is: the page sends every line back with each save. A line
    without a direction is read as "both", and there is nowhere to write another one.
    """
    for entry in asked:
        line, direction = known[entry["id"]], entry.get("direction")
        if direction is None or direction == _findtext(line, "directionSensitivity", "both"):
            continue
        if _find(line, "directionSensitivity") is None:
            error = f"The camera has no direction for line {entry['id']}."
        elif direction not in _LINE_DIRECTIONS:
            error = (
                f"Line {entry['id']} has a direction FreeSDN does not know "
                f"(it knows: {', '.join(_LINE_DIRECTIONS)})."
            )
        else:
            continue
        return {
            "success": False,
            "unknown_direction": entry["id"],
            "error": f"{error} Nothing was changed.",
        }
    return None


_HOLIDAY_DAYS = {
    "start_month": "startMonth",
    "start_day": "startDay",
    "end_month": "endMonth",
    "end_day": "endDay",
}


def _holiday_fields(h_el: ET.Element) -> dict[str, ET.Element | None]:
    """The elements of a ``<holiday>`` FreeSDN writes, by field; None for one this
    holiday does not have."""
    dates = _find_first(h_el, "holidayDate", "HolidayDate")
    return {
        "enabled": _find(h_el, "enabled"),
        "name": _find(h_el, "holidayName"),
        **{
            field: _find(dates, tag) if dates is not None else None
            for field, tag in _HOLIDAY_DAYS.items()
        },
    }


def _holiday_row(h_el: ET.Element) -> dict[str, Any]:
    """One ``<holiday>`` as FreeSDN shows it. ``id`` is 0 for one without an id."""
    texts = {
        field: (el.text or "").strip() if el is not None else ""
        for field, el in _holiday_fields(h_el).items()
    }
    return {
        "id": _safe_int(_findtext(h_el, "id", "0")),
        "enabled": texts["enabled"].lower() == "true",
        "name": texts["name"],
        "mode": _findtext(h_el, "holidayMode", "date"),  # date | week | month
        **{field: _safe_int(texts[field] or "1") for field in _HOLIDAY_DAYS},
    }


def _holiday_refusal(asked: list[dict[str, Any]], known: Mapping[int, Any]) -> str | None:
    """Why the recorder cannot store this list of holidays, or None when it can.

    FreeSDN changes the holidays the recorder has: whether one is on, its name and its
    dates. A row it does not have, one left out and another mode were skipped, the rest
    written back and success answered, so a holiday read as saved or removed while the
    recorder kept its own (E454). ``known`` has each holiday's element by its id.
    """

    def named(row: dict[str, Any]) -> str:
        number = f"id {row['id']}" if row.get("id") else "without an id"
        return f'"{row.get("name") or "unnamed"}" ({number})'

    left = dict(known)
    for row in asked:
        hid = row.get("id")
        h_el = left.pop(hid, None) if hid else None
        if hid is None or h_el is None:
            return (
                f"The recorder has no holiday {named(row)}, or it is in the list twice. "
                "FreeSDN cannot add one."
            )
        now = _holiday_row(h_el)
        if row.get("mode", now["mode"]) != now["mode"]:
            return (
                f"FreeSDN cannot change the type of the holiday {named(now)} "
                f"from {now['mode']} to {row['mode']}."
            )
        for field, el in _holiday_fields(h_el).items():
            if el is None and row.get(field, now[field]) != now[field]:
                what = field.replace("_", " ")
                return f"The recorder has no {what} to change on the holiday {named(now)}."
    if left:
        gone = _holiday_row(next(iter(left.values())))
        return f"The holiday {named(gone)} is not in the list, and FreeSDN cannot remove one."
    return None


def _isapi_write_result(response: Any, *, context: str = "") -> dict[str, Any]:
    """
    Decide whether an ISAPI write actually succeeded.

    Every write site in this adapter used to answer that question with
    ``status_code == 200`` alone. That is not sufficient on ISAPI: a Hikvision
    device answers a REJECTED write with **HTTP 200** and puts the refusal in
    the body::

        <ResponseStatus>
          <requestURL>/ISAPI/Image/channels/1/color</requestURL>
          <statusCode>4</statusCode>
          <statusString>Invalid Operation</statusString>
          <subStatusCode>notSupported</subStatusCode>
        </ResponseStatus>

    ``statusCode`` 1 (and its string form "OK") is the only success. Everything
    else -- 4 invalid operation, 6 invalid content, 7 reboot required -- means
    the camera did NOT apply the change. Reporting those as ``success: True``
    is the worst possible outcome for a staged-write product: the change is
    marked applied, the audit log records it, and the device is untouched. The
    operator learns about it the next time they need the footage.

    Deliberately fail-open on shape: a body that is empty, unparseable, or
    simply is not a ``ResponseStatus`` document is treated as success, exactly
    as before. Many ISAPI endpoints answer a good write with an empty body or
    with a domain document, and this adapter runs against the maintainer's live
    NVR fleet -- inventing failures there is worse than the bug being fixed.
    Only an explicit, well-formed refusal flips the result.
    """
    status_code = getattr(response, "status_code", 0)
    if status_code != 200:
        return {"success": False, "status_code": status_code, "error": f"HTTP {status_code}"}

    try:
        text = response.text or ""
    except Exception:  # pragma: no cover - defensive; body already consumed
        return {"success": True, "status_code": status_code}

    if not text.strip():
        return {"success": True, "status_code": status_code}

    root = _parse_xml(text)
    if root is None or _strip_ns(root.tag) != "ResponseStatus":
        return {"success": True, "status_code": status_code}

    isapi_status = _findtext(root, "statusCode", "")
    if isapi_status in ("", "1") or isapi_status.upper() == "OK":
        return {"success": True, "status_code": status_code}

    status_string = _findtext(root, "statusString", "") or "unknown error"
    sub_status = _findtext(root, "subStatusCode", "")
    detail = f"{status_string} ({sub_status})" if sub_status else status_string
    where = f"{context}: " if context else ""
    logger.warning(
        "%sISAPI write refused by device — statusCode=%s statusString=%s subStatusCode=%s",
        where,
        isapi_status,
        status_string,
        sub_status,
    )
    return {
        "success": False,
        "status_code": status_code,
        "isapi_status_code": isapi_status,
        "error": f"Device rejected the change: {detail}",
    }


# ═══════════════════════════════════════════════════════════════════════════════
# Digest Authentication
# ═══════════════════════════════════════════════════════════════════════════════
#
# the previous
# in-house ``DigestAuthHandler`` regex broke on commas-in-nonce-values
# (common with some firmware variants) and lacked ``MD5-sess`` /
# ``auth-int`` handling. ``httpx`` ships a battle-tested ``DigestAuth``
# implementation under ``httpx._auth.DigestAuth``; sub-classing it
# (rather than re-aliasing) preserves the public name for callers
# while delegating the protocol work to the canonical library.
#
# ``hashlib.md5()`` raises on
# FIPS-enabled Pythons unless ``usedforsecurity=False`` is passed.
# Digest auth uses MD5 strictly as a non-secret KDF transcript
# transform — the explicit kwarg keeps the adapter working on
# hardened hosts. We patch it on the class itself so any path that
# still touches the historical helpers (if any survived) is also
# safe.


class DigestAuthHandler(httpx.DigestAuth):
    """HTTP Digest Authentication handler for Hikvision ISAPI.

    Backwards-compatible subclass that delegates the entire Digest
    flow to ``httpx.DigestAuth``. Callers (``cameras.api.stream_mjpeg``,
    ``cameras.service._create_adapter``) continue importing
    ``DigestAuthHandler`` from this module.
    """

    pass


# Belt-and-braces FIPS shim: ``hashlib.md5`` callers that survive in
# any helper get the ``usedforsecurity=False`` kwarg automatically.
_ORIG_MD5 = hashlib.md5


def _md5_fips_safe(data: bytes = b"", *, usedforsecurity: bool = False) -> Any:
    return _ORIG_MD5(data, usedforsecurity=usedforsecurity)


#: The ``statusCode`` values of a ``ResponseStatus`` that say nothing was changed: an invalid
#: operation, format or content. Busy (2) and a device error (3) can come after a part of the
#: write, and "restart needed" (7) after all of it.
_NOTHING_CHANGED = frozenset({"4", "5", "6"})


def _write_verdict(response: Any) -> WriteVerdict:
    """How a camera's answer to a write counts. ISAPI refuses with HTTP 200 and a body
    that says so (``_isapi_write_result``): counted as taken, a plain refusal was recorded as
    a change whose outcome is unknown (E1562)."""
    verdict = http_answer_verdict(response.status_code)
    text = getattr(response, "text", "")
    if verdict != "accepted" or not isinstance(text, str) or not text.strip():
        return verdict
    root = _parse_xml(text)
    if root is None or _strip_ns(root.tag) != "ResponseStatus":
        return verdict
    return "refused" if _findtext(root, "statusCode", "") in _NOTHING_CHANGED else verdict


#: The ISAPI POSTs that read: a recording search and a clip download.
_READ_POSTS = ("/ISAPI/ContentMgmt/search", "/ISAPI/ContentMgmt/download")


class _CountedHttp:
    """The camera's HTTP client, each write counted for the staged apply that sends it
    (``count_device_write``, the camera's status read as the answer) and a read that
    fails before the apply sent any write marked as such (``count_device_read``).

    Camera writes were not counted (row 142). The adapter answers a failed write
    with a result, not an error, so a preset save whose answer was lost was recorded
    failed, and one the camera took before a later step failed was recorded as
    nothing made. Everything else (``stream``, ``aclose``) is the client's own."""

    def __init__(self, client: httpx.AsyncClient) -> None:
        self._client = client

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)

    @staticmethod
    async def _counted(method: str, url: Any, send: Awaitable[httpx.Response]) -> httpx.Response:
        verb = method.upper()
        if verb in ("GET", "HEAD", "OPTIONS") or (
            verb == "POST" and any(path in str(url) for path in _READ_POSTS)
        ):
            return await count_device_read(send)
        return await count_device_write(send, _write_verdict)

    async def request(self, method: str, url: Any, **kwargs: Any) -> httpx.Response:
        return await self._counted(method, url, self._client.request(method, url, **kwargs))

    async def get(self, url: Any, **kwargs: Any) -> httpx.Response:
        return await self._counted("GET", url, self._client.get(url, **kwargs))

    async def put(self, url: Any, **kwargs: Any) -> httpx.Response:
        return await self._counted("PUT", url, self._client.put(url, **kwargs))

    async def post(self, url: Any, **kwargs: Any) -> httpx.Response:
        return await self._counted("POST", url, self._client.post(url, **kwargs))

    async def delete(self, url: Any, **kwargs: Any) -> httpx.Response:
        return await self._counted("DELETE", url, self._client.delete(url, **kwargs))


class HikvisionAdapter(BaseAdapter):
    """
    Adapter for Hikvision IP cameras and NVRs using ISAPI protocol.

    Supports:
    - IP Cameras (DS-2CD series)
    - NVRs (DS-7600/7700/8600/9600 series)
    - PTZ cameras
    - Two-way audio
    - Motion detection events
    """

    # Adapter manifest
    manifest: ClassVar[AdapterManifest] = AdapterManifest(
        id="hikvision",
        name="Hikvision ISAPI",
        vendor="Hikvision",
        version="1.0.0",
        description="Hikvision IP cameras and NVRs using ISAPI protocol",
        controller_type=None,
        supports_controller=False,
        supports_direct=True,
        supported_versions=["2.0", "2.4", "2.6"],
        device_types={
            "camera": DeviceTypeCapabilities(
                module="cameras",
                capabilities=[
                    Capability.DEVICE_INFO,
                    Capability.DEVICE_REBOOT,
                    Capability.CAMERA_SNAPSHOT,
                    Capability.CAMERA_STREAM_RTSP,
                    Capability.CAMERA_MOTION_DETECTION,
                    Capability.CAMERA_PRIVACY_MASK,
                    Capability.CAMERA_OSD,
                    Capability.CAMERA_AUDIO,
                    Capability.CAMERA_TWO_WAY_AUDIO,
                ],
                models=["DS-2CD*", "*"],
            ),
            "camera_ptz": DeviceTypeCapabilities(
                module="cameras",
                capabilities=[
                    Capability.DEVICE_INFO,
                    Capability.DEVICE_REBOOT,
                    Capability.CAMERA_SNAPSHOT,
                    Capability.CAMERA_STREAM_RTSP,
                    Capability.CAMERA_PTZ,
                    Capability.CAMERA_PTZ_PRESETS,
                    Capability.CAMERA_MOTION_DETECTION,
                    Capability.CAMERA_PRIVACY_MASK,
                    Capability.CAMERA_OSD,
                    Capability.CAMERA_AUDIO,
                    Capability.CAMERA_TWO_WAY_AUDIO,
                ],
                models=["DS-2DE*", "DS-2DF*", "*PTZ*"],
            ),
            "nvr": DeviceTypeCapabilities(
                module="cameras",
                capabilities=[
                    Capability.DEVICE_INFO,
                    Capability.DEVICE_REBOOT,
                    Capability.NVR_RECORDING,
                    Capability.NVR_PLAYBACK,
                    Capability.NVR_SEARCH,
                    Capability.NVR_EXPORT,
                    Capability.NVR_STORAGE,
                    Capability.NVR_CHANNEL_MANAGEMENT,
                ],
                models=["DS-7600*", "DS-7700*", "DS-8600*", "DS-9600*", "*"],
            ),
        },
        auth_methods=["digest"],
        rate_limit_calls_per_minute=30,
        rate_limit_concurrent=2,
        default_sync_interval=60,
        min_sync_interval=30,
        supports_webhooks=False,
        supports_real_time_events=True,  # Via ISAPI event stream
        supports_bulk_operations=False,
    )

    def __init__(self, host: str, username: str, password: str, **kwargs: Any):
        # validate the host
        # **before** anything else so a poisoned credential row can't
        # cause us to construct a base_url targeting 169.254.169.254
        # (cloud metadata) or 127.0.0.1 (other services on the box).
        # The hostname extracted from a fully-qualified URL is what
        # we actually connect to, not the full URL string.
        host_to_check = host
        if host.startswith(("http://", "https://")):
            parsed_host = urlparse(host).hostname
            if parsed_host:
                host_to_check = parsed_host
        _validate_host_not_ssrf(host_to_check, resolve=False)  # the lookup: at the connect

        super().__init__(host, username, password, **kwargs)
        #: Where the RTSP addresses below point. ISAPI's port says nothing of it: the caller
        #: sets it where the device is known to have another one (``known_rtsp_port``).
        self.rtsp_port = 554
        self._checked_host = host_to_check
        # ``port`` is the device's web port (an NVR's ``port``; 80 for a standalone
        # camera, whose stored port is its RTSP port): it was ignored, so an NVR on
        # any other web port could not be reached.
        self.base_url = _isapi_base_url(host, kwargs.get("port"))
        self.auth = DigestAuthHandler(username, password)
        self.device_info: dict[str, str] = {}
        #: False once a channel list was asked for and no endpoint gave one: an NVR sync
        #: must not read that as an NVR without channels.
        self.channel_list_read = True
        self._client: httpx.AsyncClient | None = None
        self._channel: int = kwargs.get("channel", 1)
        # the previous ``_request``
        # had no fault isolator, so a slow/broken NVR would spin the
        # whole connection pool. The tagged breaker emits the shared
        # ``freesdn_adapter_circuit_state{adapter,host}`` metric so
        # Hikvision shows up on the same Grafana panel as the other
        # five reference adapters.
        self._breaker = CircuitBreaker(
            failure_threshold=5,
            reset_timeout=60.0,
            name="hikvision",
            host=self.base_url,
        )

    @property
    def _http(self) -> _CountedHttp:
        """Return the connected HTTP client, its writes counted (``_CountedHttp``),
        raising if not connected."""
        if self._client is None:
            raise AdapterConnectionError(
                "Not connected — call connect() first",
                adapter_id="hikvision",
            )
        return _CountedHttp(self._client)

    async def _refuse_a_blocked_name(self) -> None:
        """The cameras' own rules for where the name leads: BLOCK_PRIVATE_CAMERA_SUBNETS
        refuses addresses that the check of each connection allows."""
        await asyncio.to_thread(_validate_host_not_ssrf, self._checked_host)

    async def test_connection(self) -> AdapterResult:
        """Test if Hikvision device is reachable."""
        try:
            await self._refuse_a_blocked_name()
        except AdapterError as e:
            return AdapterResult.fail(e.message, error_code="CONN_FAILED")
        try:
            async with build_async_client(auth=self.auth, timeout=10.0) as client:
                response = await client.get(urljoin(self.base_url, "/ISAPI/System/deviceInfo"))
                if response.status_code == 200:
                    info = self._parse_device_info(response.text)
                    return AdapterResult.ok(
                        {
                            "model": info.get("model"),
                            "serial": info.get("serial"),
                            "firmware": info.get("firmware"),
                        }
                    )
                elif response.status_code == 401:
                    return AdapterResult.fail("Authentication failed", error_code="AUTH_FAILED")
                return AdapterResult.fail(f"HTTP {response.status_code}")
        except Exception as e:
            logger.error("Hikvision test_connection failed: %s", e)
            return AdapterResult.fail(with_tls_reason("Device communication error", e))

    async def connect(self) -> bool:
        """Connect to Hikvision device using Digest authentication."""
        await self._refuse_a_blocked_name()
        client = build_async_client(
            auth=self.auth,
            timeout=30.0,
            limits=httpx.Limits(
                max_connections=10,
                max_keepalive_connections=5,
            ),
        )
        try:
            response = await client.get(urljoin(self.base_url, "/ISAPI/System/deviceInfo"))

            if response.status_code == 401:
                raise AdapterAuthenticationError(
                    "Authentication failed",
                    adapter_id="hikvision",
                )

            if response.status_code != 200:
                raise AdapterConnectionError(
                    f"Connection failed: HTTP {response.status_code}",
                    adapter_id="hikvision",
                )

            self.device_info = self._parse_device_info(response.text)
            # Only assign after successful connection
            self._client = client
            self._connected = True
            logger.info("Connected to Hikvision device at %s", self.host)
            return True

        except (AdapterConnectionError, AdapterAuthenticationError):
            await client.aclose()
            raise
        except Exception as e:
            await client.aclose()
            self._connected = False
            logger.error("Hikvision connect failed: %s", e)
            raise AdapterConnectionError("Failed to connect to device", adapter_id="hikvision")

    async def disconnect(self) -> None:
        """Close connection."""
        if self._client:
            await self._http.aclose()
            self._client = None
            self._connected = False

    # ── Retry-on-transient helper ───────────────────────────────────────

    #: Transport failures this helper turns into ``AdapterConnectionError``.
    #: Whether one is REPLAYED is io_policy's call: only a dropped connection on
    #: a GET/HEAD. A timeout or a refused connection is never retried -- an NVR
    #: that did not answer in time is not helped by being asked twice more.
    _RETRYABLE_EXCEPTIONS = (
        httpx.ConnectError,
        httpx.ConnectTimeout,
        httpx.ReadTimeout,
        httpx.PoolTimeout,
        httpx.RemoteProtocolError,
        httpx.ReadError,
    )

    #: A dropped connection on a mutation is ambiguous (the camera may have
    #: acted); it propagates untouched, exactly as before, so the staged-write
    #: path can classify the outcome as unknown.
    _AMBIGUOUS_WRITE_EXCEPTIONS = (httpx.RemoteProtocolError, httpx.ReadError)

    #: Methods whose replay is harmless even when the request MAY have reached
    #: the camera (i.e. after a ReadTimeout).
    _IDEMPOTENT_METHODS: frozenset[str] = frozenset({"GET", "HEAD"})

    async def _request(
        self,
        method: str,
        url: str,
        *,
        retries: int = 2,
        retry_delay: float = 1.0,
        **kwargs: Any,
    ) -> httpx.Response:
        """
        Execute an HTTP request with automatic retry on transient network errors.

        Retries on connect errors, timeouts, and pool exhaustion. Does NOT
        retry on 4xx/5xx — those are legitimate app-layer responses.

        every call now passes through the tagged
        ``CircuitBreaker``. When the breaker is OPEN we fast-fail
        without burning the read budget, and every transient/timeout
        failure ticks the breaker towards OPEN so a degraded NVR
        doesn't pin every dashboard load.
        """
        if not self._client:
            raise AdapterConnectionError(
                "Adapter not connected — call connect() first",
                adapter_id="hikvision",
            )
        if not self._breaker.allow_request():
            raise AdapterConnectionError(
                "Circuit breaker OPEN — too many recent Hikvision failures",
                adapter_id="hikvision",
            )
        last_exc: Exception | None = None
        for attempt in range(1 + retries):
            try:
                resp = await self._http.request(method, url, **kwargs)
                # 5xx and 408/429 trip the breaker — those are the
                # codes that actually indicate the device is overwhelmed
                # rather than the caller having sent a bad payload.
                if resp.status_code >= 500 or resp.status_code in (408, 429):
                    self._breaker.record_failure()
                else:
                    self._breaker.record_success()
                return resp
            except self._RETRYABLE_EXCEPTIONS as exc:
                last_exc = exc
                self._breaker.record_failure()
                _is_read = method.upper() in self._IDEMPOTENT_METHODS
                if not _is_read and isinstance(exc, self._AMBIGUOUS_WRITE_EXCEPTIONS):
                    raise
                # A ReadTimeout on a MUTATION is ambiguous: the request is
                # already on the wire, so the camera may have applied it and only
                # the response was lost. Replaying it can reboot a camera twice
                # or re-apply a config write. And per io_policy nothing that
                # timed out or failed to connect is replayed at all, whatever
                # the method: only a dropped connection on a read.
                _replay_safe = io_policy.may_retry_exception(exc, idempotent=_is_read)
                if not _replay_safe:
                    # STOP. Not merely "skip the backoff" -- the earlier version of
                    # this guard only wrapped the log and the sleep, so the `for`
                    # advanced and re-sent the mutation anyway. It removed the
                    # delay for exactly the dangerous case, making a double-reboot
                    # faster rather than preventing it. The loop must be left.
                    break
                if attempt < retries:
                    logger.warning(
                        "Transient error on %s %s (attempt %d/%d): %s",
                        method,
                        url,
                        attempt + 1,
                        retries + 1,
                        exc,
                    )
                    await asyncio.sleep(retry_delay * (attempt + 1))
        raise AdapterConnectionError(
            f"Request failed after {retries + 1} attempts: {last_exc}",
            adapter_id="hikvision",
        )

    def _parse_device_info(self, xml_text: str) -> dict[str, str]:
        """Parse /ISAPI/System/deviceInfo XML into a normalised dict."""
        root = _parse_xml(xml_text)
        if root is None:
            return {}

        # Map ISAPI element names → our internal key names
        _MAP = {
            "deviceName": "deviceName",
            "deviceID": "deviceID",
            "deviceType": "deviceType",
            "model": "model",
            "serialNumber": "serial",
            "macAddress": "macAddress",
            "firmwareVersion": "firmware",
            "firmwareReleasedDate": "firmwareDate",
            "hardwareVersion": "hardwareVersion",
            "encoderVersion": "encoderVersion",
            "encoderReleasedDate": "encoderDate",
            "deviceDescription": "description",
            "telecontrolID": "telecontrolID",
        }

        info: dict[str, str] = {}
        for xml_tag, key in _MAP.items():
            val = _findtext(root, xml_tag)
            if val:
                info[key] = val
        return info

    # =========================================================================
    # Discovery Methods
    # =========================================================================

    async def discover_devices(self) -> list[DiscoveredDevice]:
        """
        Discover the device itself and, for NVRs, every connected camera channel.

        Returns
        -------
        list[DiscoveredDevice]
            First element is always the NVR/camera itself.
            Subsequent elements (NVR only) are per-channel camera entries.
        """
        if not self._connected:
            await self.connect()

        nvr_device = self._normalize_to_discovered(self.device_info)
        devices: list[DiscoveredDevice] = [nvr_device]

        # For NVRs/DVRs — also enumerate each camera channel
        if nvr_device.device_type == "nvr":
            channels = await self.get_channels()
            # The channel LIST (/InputProxy/channels) doesn't carry <online>, so
            # every channel rendered "offline". Overlay the real per-channel
            # status from /InputProxy/channels/status (best-effort).
            try:
                status_map = {
                    s.get("id"): bool(s.get("online"))
                    for s in await self.get_channel_status_list()
                    if s.get("id") is not None and s.get("online_reported", True)
                }
            except Exception:  # noqa: BLE001 — status is best-effort, never block discovery
                status_map = {}
            for ch in channels:
                if ch.get("id") in status_map:
                    ch["online"] = status_map[ch["id"]]
                    ch["online_reported"] = True
            for ch in channels:
                ch_id = ch.get("id", 0)
                caps = [
                    Capability.CAMERA_SNAPSHOT,
                    Capability.CAMERA_STREAM_RTSP,
                    Capability.CAMERA_MOTION_DETECTION,
                ]
                # If PTZ capabilities detected for this channel
                if ch.get("has_ptz", False):
                    caps.extend(
                        [
                            Capability.CAMERA_PTZ,
                            Capability.CAMERA_PTZ_PRESETS,
                        ]
                    )
                if ch.get("has_audio", False):
                    caps.append(Capability.CAMERA_AUDIO)

                cam_device = DiscoveredDevice(
                    mac_address=nvr_device.mac_address,
                    ip_address=ch.get("source_ip") or self.host,
                    name=ch.get("name", f"Channel {ch_id}"),
                    vendor="Hikvision",
                    model=ch.get("model", ""),
                    firmware_version=ch.get("firmware", ""),
                    device_type="camera_ptz" if ch.get("has_ptz") else "camera",
                    status="online" if ch.get("online", False) else "offline",
                    serial_number=nvr_device.serial_number,
                    capabilities=caps,
                    raw_data={
                        "channel_id": ch_id,
                        "enabled": ch.get("enabled", True),
                        "online": ch.get("online", False),
                        # False when neither the list nor the status said: a sync
                        # then keeps the status it has (E164).
                        "online_reported": ch.get("online_reported", True),
                        "source_ip": ch.get("source_ip", ""),
                        "source_port": ch.get("source_port", 0),
                        "protocol": ch.get("protocol", ""),
                        "parent_nvr_id": nvr_device.serial_number or "",
                    },
                )
                devices.append(cam_device)

            logger.info(
                "Discovered NVR %s with %d camera channels",
                nvr_device.name,
                len(devices) - 1,
            )

        return devices

    async def get_device_status(self, device_id: str) -> dict[str, Any]:
        """Get current status of the device."""
        if not self._connected:
            await self.connect()

        return {
            "status": "online",
            "ip_address": self.host,
            "model": self.device_info.get("model"),
            "firmware": self.device_info.get("firmware"),
            "serial": self.device_info.get("serial"),
            "device_type": self.device_info.get("deviceType"),
        }

    async def get_device_info(self, device_id: str) -> DiscoveredDevice | None:
        """Get device information."""
        devices = await self.discover_devices()
        return devices[0] if devices else None

    def _normalize_to_discovered(self, info: dict[str, str]) -> DiscoveredDevice:
        """Convert device info to DiscoveredDevice."""
        device_type = "camera"
        raw_type = info.get("deviceType", "").lower()
        model = info.get("model", "").upper()

        if "nvr" in raw_type or "dvr" in raw_type:
            device_type = "nvr"
        elif "ptz" in model or "de-" in model.lower() or "df-" in model.lower():
            device_type = "camera_ptz"

        caps = self.get_capabilities(device_type)

        return DiscoveredDevice(
            mac_address=info.get("macAddress", ""),
            ip_address=self.host,
            name=info.get("deviceName", self.host),
            vendor="Hikvision",
            model=info.get("model", "unknown"),
            firmware_version=info.get("firmware"),
            device_type=device_type,
            status="online",
            serial_number=info.get("serial"),
            capabilities=caps,
            raw_data=info,
        )

    # =========================================================================
    # Legacy Support
    # =========================================================================

    def _normalize_device(self, info: dict[str, str]) -> AdapterDevice:
        """Convert device info to AdapterDevice (legacy)."""
        device_type = "camera"
        if "nvr" in info.get("deviceType", "").lower():
            device_type = "nvr"

        capabilities: dict[str, Any] = {}
        if device_type == "camera":
            capabilities["camera"] = {
                "snapshot": True,
                "rtsp_stream": True,
                "motion_detection": True,
            }

        return AdapterDevice(
            vendor="Hikvision",
            model=info.get("model", "unknown"),
            device_type=device_type,
            serial=info.get("serial", "unknown"),
            mac=info.get("macAddress", ""),
            ip=self.host,
            name=info.get("deviceName", self.host),
            hostname=info.get("deviceName"),
            firmware_version=info.get("firmware"),
            status="online",
            capabilities=capabilities,
            vendor_data=info,
        )

    # =========================================================================
    # Camera Methods
    # =========================================================================

    async def get_snapshot(
        self,
        device_id: str = "",
        channel: int = 1,
        stream: str = "main",
    ) -> bytes:
        """
        Capture a JPEG snapshot from a camera or NVR channel.

        Args:
            device_id: Ignored for direct camera access.
            channel: Channel number (1-based; NVR channel index).
            stream: ``"main"`` or ``"sub"``.

        Returns:
            Raw JPEG bytes.
        """
        if not self._connected or not self._client:
            await self.connect()

        # single chokepoint guard.
        channel = _validate_channel(channel)

        isapi_ch = channel * 100 + (1 if stream == "main" else 2)
        url = urljoin(
            self.base_url,
            f"/ISAPI/Streaming/channels/{isapi_ch}/picture",
        )

        _MAX_SNAPSHOT_BYTES = 10 * 1024 * 1024  # 10 MB

        try:
            response = await self._request("GET", url, timeout=httpx.Timeout(15.0))
            if response.status_code == 200:
                if len(response.content) > _MAX_SNAPSHOT_BYTES:
                    raise AdapterConnectionError(
                        "Snapshot response too large",
                        adapter_id="hikvision",
                    )
                content_type = response.headers.get("content-type", "")
                if "image" not in content_type and not response.content[:3] == b"\xff\xd8\xff":
                    raise AdapterConnectionError(
                        "Snapshot response is not an image",
                        adapter_id="hikvision",
                    )
                return response.content
            raise AdapterConnectionError(
                "Snapshot request failed",
                adapter_id="hikvision",
            )
        except httpx.TimeoutException:
            raise AdapterConnectionError(
                "Snapshot timed out",
                adapter_id="hikvision",
            )

    # the
    # legacy implementation always returned ``rtsp://***:***@...``
    # which doesn't actually authenticate, so the URL was useless
    # for server-side proxying. Split into two methods:
    #
    #   * ``get_rtsp_url_internal()`` — embedded real credentials,
    #     for server-side use only (e.g. ffmpeg subprocess, internal
    #     proxy). NEVER return this in an API response body.
    #   * ``get_rtsp_url_safe()``     — credentials masked, suitable
    #     for display in the UI.
    #
    # The original ``get_rtsp_url`` is kept as an alias for the safe
    # variant to preserve the public surface.
    def get_rtsp_url_internal(
        self,
        device_id: str = "",
        channel: int = 1,
        stream: str = "main",
        encryption_key: str | None = None,
    ) -> str:
        """SERVER-SIDE ONLY — returns the working RTSP URL with creds.

        Do **not** surface this through the API; embed credentials
        only when proxying server-side.
        """
        channel = _validate_channel(channel)
        isapi_ch = channel * 100 + (1 if stream == "main" else 2)
        # URL-encode credentials so an "@" or ":" in the password
        # doesn't break URL parsing on consumers.
        from urllib.parse import quote

        user = quote(self.username or "", safe="")
        pwd = quote(self.password or "", safe="")
        url = (
            f"rtsp://{user}:{pwd}@{url_host(self.host)}:{self.rtsp_port}"
            f"/Streaming/channels/{isapi_ch}"
        )
        if encryption_key:
            url += f"?key={encryption_key}"
        return url

    def get_rtsp_url_safe(
        self,
        device_id: str = "",
        channel: int = 1,
        stream: str = "main",
        encryption_key: str | None = None,
    ) -> str:
        """Return a credential-masked RTSP URL safe for display."""
        channel = _validate_channel(channel)
        isapi_ch = channel * 100 + (1 if stream == "main" else 2)
        url = f"rtsp://***:***@{url_host(self.host)}:{self.rtsp_port}/Streaming/channels/{isapi_ch}"
        if encryption_key:
            url += f"?key={encryption_key}"
        return url

    def get_rtsp_url(  # type: ignore[override]
        self,
        device_id: str = "",
        channel: int = 1,
        stream: str = "main",
        encryption_key: str | None = None,
    ) -> str:
        """Backwards-compatible alias for :meth:`get_rtsp_url_safe`.

        Existing callers that surfaced this URL into responses
        (cameras list, sync) get the masked variant — exposing real
        creds via the response body was the bug. New callers that
        actually need to dial RTSP server-side must use
        :meth:`get_rtsp_url_internal` explicitly.
        """
        return self.get_rtsp_url_safe(
            device_id=device_id,
            channel=channel,
            stream=stream,
            encryption_key=encryption_key,
        )

    async def ptz_control(
        self,
        device_id: str,
        action: str,
        speed: int = 50,
        channel: int | None = None,
        *,
        force: bool = False,
    ) -> AdapterResult:
        """
        Continuous PTZ movement via ISAPI.

        Hikvision convention:
        - ``pan``:  positive = right, negative = left
        - ``tilt``: positive = up,    negative = down
        - ``zoom``: positive = in,    negative = out

        Send all-zero to **stop** movement.

        Args:
            device_id: Device identifier (unused for direct connection).
            action: One of ``up / down / left / right / zoom_in / zoom_out /
                    up_left / up_right / down_left / down_right / stop``.
            speed: Absolute speed 1–100.
            channel: Optional channel override (defaults to ``self._channel``).
        """
        # PTZ is a write — gate it.
        # validate channel before URL interpolation.
        if is_ptz_stop(action):
            _enforce_read_only(force=force, action="PTZ stop")
        else:
            _enforce_read_only(force=force, action="PTZ control")
        if not self._connected or not self._client:
            await self.connect()

        ch = _validate_channel(channel or self._channel)

        # Build signed pan / tilt / zoom values
        _ACTION_MAP: dict[str, tuple[int, int, int]] = {
            # action      (pan,    tilt,   zoom)
            "right": (1, 0, 0),
            "left": (-1, 0, 0),
            "up": (0, 1, 0),
            "down": (0, -1, 0),
            "up_right": (1, 1, 0),
            "up_left": (-1, 1, 0),
            "down_right": (1, -1, 0),
            "down_left": (-1, -1, 0),
            "zoom_in": (0, 0, 1),
            "zoom_out": (0, 0, -1),
            "stop": (0, 0, 0),
        }

        vec = _ACTION_MAP.get(action.lower())
        if vec is None:
            return AdapterResult.fail(f"Unknown PTZ action: {action}")

        pan = vec[0] * speed
        tilt = vec[1] * speed
        zoom = vec[2] * speed

        xml_data = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            "<PTZData>"
            f"<pan>{pan}</pan>"
            f"<tilt>{tilt}</tilt>"
            f"<zoom>{zoom}</zoom>"
            "</PTZData>"
        )

        try:
            url = urljoin(
                self.base_url,
                f"/ISAPI/PTZCtrl/channels/{ch}/continuous",
            )
            response = await self._http.put(
                url,
                content=xml_data,
                headers={"Content-Type": "application/xml"},
            )
            outcome = _isapi_write_result(response, context="ptz_control")
            if outcome["success"]:
                return AdapterResult.ok({"action": action, "speed": speed, "channel": ch})
            return AdapterResult.fail(f"PTZ control failed: {outcome['error']}")
        except Exception as exc:
            logger.error("PTZ control failed: %s", exc)
            return AdapterResult.fail("PTZ command failed")

    # =========================================================================
    # Device Control Methods
    # =========================================================================

    async def reboot_device(
        self,
        device_id: str,
        *,
        force: bool = False,
    ) -> AdapterResult:
        """Reboot the device.

        gated by ``ADAPTER_READ_ONLY`` + ``force``.
        Rebooting an NVR drops every active camera stream — never
        execute by accident.
        """
        _enforce_read_only(force=force, action="device reboot")
        if not self._connected or not self._client:
            await self.connect()

        try:
            url = urljoin(self.base_url, "/ISAPI/System/reboot")
            response = await self._request("PUT", url)

            outcome = _isapi_write_result(response, context="reboot_device")
            if outcome["success"]:
                return AdapterResult.ok({"action": "reboot"})
            return AdapterResult.fail(f"Reboot failed: {outcome['error']}")
        except Exception as e:
            logger.error("Hikvision reboot failed: %s", e)
            return AdapterResult.fail("Device reboot command failed")

    # =========================================================================
    # Deep NVR System Queries
    # =========================================================================

    async def get_system_status(self) -> dict[str, Any]:
        """
        Query ``/ISAPI/System/status`` for CPU/memory utilisation.

        Returns (a figure the device does not report is None, not 0)::

            {
                "cpu_usage": 32,              # percent, average of the CPUs
                "memory_usage": 95,           # percent of used + free
                "memory_used_mb": 2374.0,
                "memory_available_mb": 127.5,
                "memory_available": "127 MB",
                ...
            }
        """
        if not self._connected or not self._client:
            await self.connect()

        try:
            url = urljoin(self.base_url, "/ISAPI/System/status")
            response = await self._http.get(url, timeout=10.0)
            if response.status_code != 200:
                return {}

            root = _parse_xml(response.text)
            if root is None:
                return {}

            result: dict[str, Any] = {}
            for child in root:
                if len(child) == 0:  # leaves only; the lists are read below
                    result[_strip_ns(child.tag)] = (child.text or "").strip()

            # ISAPI nests these: CPUList/CPU/cpuUtilization (percent) and
            # MemoryList/Memory/memoryUsage + memoryAvailable (MB used and MB free).
            # Read as top-level fields they were always 0: the office NVR (no CPU
            # figure, 2374 MB used, 127 MB free) showed CPU 0% and memory 0%.
            def _numbers(tag: str) -> list[float]:
                found = []
                for el in root.iter():
                    if _strip_ns(el.tag) == tag:
                        value = _safe_float((el.text or "").strip(), default=-1.0)
                        if value >= 0:
                            found.append(value)
                return found

            cpus = _numbers("cpuUtilization")
            used, free = _numbers("memoryUsage")[:1], _numbers("memoryAvailable")[:1]
            result["cpu_usage"] = round(sum(cpus) / len(cpus)) if cpus else None
            if used and free and used[0] + free[0] > 0:
                result["memory_usage"] = round(used[0] / (used[0] + free[0]) * 100)
            else:
                result["memory_usage"] = None
            result["memory_used_mb"] = round(used[0], 1) if used else None
            result["memory_available_mb"] = round(free[0], 1) if free else None
            result["memory_available"] = f"{free[0]:.0f} MB" if free else ""
            return result
        except Exception as exc:
            logger.warning("Failed to get system status: %s", exc)
            return {}

    async def get_time_info(self) -> dict[str, Any]:
        """
        Query ``/ISAPI/System/time`` for the NVR's clock and NTP settings.

        Returns::

            {
                "device_time": "2024-01-15T10:30:00+08:00",
                "time_mode": "NTP",
                "time_zone": "CST-8:00:00",
            }
        """
        if not self._connected or not self._client:
            await self.connect()

        try:
            url = urljoin(self.base_url, "/ISAPI/System/time")
            response = await self._http.get(url, timeout=10.0)
            if response.status_code != 200:
                return {}

            root = _parse_xml(response.text)
            if root is None:
                return {}

            now = datetime.now(UTC)
            device_time, _ = self._time_in(root, now)
            result: dict[str, Any] = {
                "device_time": device_time.isoformat()
                if device_time is not None
                else _findtext(root, "localTime", ""),
                "time_mode": _findtext(root, "timeMode", ""),
                "time_zone": _findtext(root, "timeZone", ""),
                # the device's clock minus FreeSDN's, whole seconds (None: unknown);
                # a recorder labels its footage with its own clock
                "clock_offset_s": round((device_time - now).total_seconds())
                if device_time is not None
                else None,
            }

            # NTP sub-element
            ntp = _find(root, "NTPServer")
            if ntp is not None:
                result["ntp_server"] = _findtext(ntp, "hostName", "")
                result["ntp_port"] = _safe_int(_findtext(ntp, "portNo", "123"))

            return result
        except Exception as exc:
            logger.warning("Failed to get time info: %s", exc)
            return {}

    @staticmethod
    def _time_in(root: ET.Element, now: datetime) -> tuple[datetime | None, DaylightRule | None]:
        """The device's own time in ``/ISAPI/System/time``, with the UTC offset that its clock
        has, and its daylight-saving rule."""
        return read_device_time(
            _findtext(root, "localTime", ""), _findtext(root, "timeZone", ""), now
        )

    # The camera's clock source: /ISAPI/System/time (timeMode NTP or manual) and its
    # first NTP server, /ISAPI/System/time/ntpServers/1.
    _NTP_PATH: ClassVar[str] = "/ISAPI/System/time/ntpServers/1"
    _TIME_PATH: ClassVar[str] = "/ISAPI/System/time"

    async def _isapi_document(self, path: str) -> ET.Element:
        if not self._connected or not self._client:
            await self.connect()
        resp = await self._http.get(urljoin(self.base_url, path), timeout=10.0)
        if resp.status_code != 200:
            raise AdapterError(f"Hikvision {path} answered HTTP {resp.status_code}")
        root = _parse_xml(resp.text)
        if root is None:
            raise AdapterError(f"Hikvision {path} answered no readable XML")
        return root

    async def _put_isapi_document(self, path: str, root: ET.Element, *, context: str) -> None:
        """PUT a document; raise when the camera refuses it, including the refusal
        ISAPI sends with HTTP 200 (``_isapi_write_result``)."""
        resp = await self._http.put(
            urljoin(self.base_url, path),
            content=_serialize_isapi(root),
            headers={"Content-Type": "application/xml"},
            timeout=10.0,
        )
        outcome = _isapi_write_result(resp, context=context)
        if not outcome.get("success"):
            raise AdapterError(f"Hikvision refused {path}: {outcome.get('error')}")

    async def get_ntp_settings(self) -> dict[str, Any]:
        """The clock mode and the first NTP server. Raises when either part cannot be
        read (a write captures this first and must not mistake "unknown" for "none")."""
        clock = await self._isapi_document(self._TIME_PATH)
        ntp = await self._isapi_document(self._NTP_PATH)
        addressing = _findtext(ntp, "addressingFormatType")
        if addressing == "ipaddress":
            server = _findtext(ntp, "ipAddress") or _findtext(ntp, "ipv6Address")
        else:
            server = _findtext(ntp, "hostName")
        device_time, _ = self._time_in(clock, datetime.now(UTC))
        return {
            "time_mode": _findtext(clock, "timeMode"),
            "time_zone": _findtext(clock, "timeZone"),
            "device_time": device_time.isoformat()
            if device_time is not None
            else _findtext(clock, "localTime"),
            "server": server,
            "addressing": addressing,
            "port": _safe_int(_findtext(ntp, "portNo", "123")),
            "interval_minutes": _safe_int(_findtext(ntp, "synchronizeInterval", "0")),
        }

    async def set_ntp_settings(
        self, settings: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        """Point the camera's clock at an NTP server: GET-modify-PUT of
        ``/ISAPI/System/time/ntpServers/1`` (server, port, interval), then
        ``/ISAPI/System/time`` with ``timeMode`` (NTP unless ``time_mode`` says
        otherwise). Everything else in the camera's documents is kept as it sent them.

        ``settings``: ``server`` (an IPv4/IPv6 address or a host name; "" leaves the
        server as it is, which a rollback to a camera that had none needs), ``port``,
        ``interval_minutes`` and ``time_mode`` ("NTP" or "manual"). write — gated.
        """
        _enforce_read_only(force=force, action="set NTP")
        server = str(settings.get("server") or "").strip()
        if server:
            ntp = await self._isapi_document(self._NTP_PATH)
            addressing, tag = _ntp_address_form(server)
            _set_isapi_text(ntp, "addressingFormatType", addressing)
            _set_isapi_text(ntp, tag, server, after=_NTP_ADDRESS_AFTER[tag])
            if settings.get("port") is not None:
                _set_isapi_text(ntp, "portNo", str(_bounded(settings["port"], 1, 65535)))
            if settings.get("interval_minutes") is not None:
                minutes = _bounded(settings["interval_minutes"], 1, 10080)
                _set_isapi_text(ntp, "synchronizeInterval", str(minutes))
            await self._put_isapi_document(self._NTP_PATH, ntp, context="set_ntp_settings")
        mode = str(settings.get("time_mode") or "NTP")
        if mode not in {"NTP", "manual"}:
            raise ValueError("time_mode must be NTP or manual")
        clock = await self._isapi_document(self._TIME_PATH)
        if _findtext(clock, "timeMode") != mode:
            _set_isapi_text(clock, "timeMode", mode)
            await self._put_isapi_document(self._TIME_PATH, clock, context="set_ntp_settings")
        return {"success": True}

    async def get_network_interfaces(self) -> list[dict[str, Any]]:
        """
        Query ``/ISAPI/System/Network/interfaces`` for NIC configuration.

        Returns a list of interface dicts with IP, mask, gateway, DNS, etc.

        Raises:
            AdapterError: they could not be read (E1474, as for the recording tracks).
        """
        if not self._connected or not self._client:
            await self.connect()

        try:
            url = urljoin(self.base_url, "/ISAPI/System/Network/interfaces")
            root = _isapi_list(await self._http.get(url, timeout=10.0))
            if root is None:
                return []

            interfaces: list[dict[str, Any]] = []
            for iface_el in _findall(root, "NetworkInterface"):
                iface: dict[str, Any] = {
                    "id": _findtext(iface_el, "id", ""),
                }

                # IPAddress sub-element
                ip_el = _find(iface_el, "IPAddress")
                if ip_el is not None:
                    iface["ip_version"] = _findtext(ip_el, "ipVersion", "")
                    iface["addressing_type"] = _findtext(ip_el, "addressingType", "")
                    iface["ip_address"] = _findtext(ip_el, "ipAddress", "")
                    iface["subnet_mask"] = _findtext(ip_el, "subnetMask", "")
                    iface["gateway"] = _findtext(ip_el, "DefaultGateway", "")

                    # IPv6
                    ipv6 = _find(ip_el, "ipv6Address")
                    if ipv6 is not None:
                        iface["ipv6_address"] = _findtext(ipv6, "ipAddress", "")
                        iface["ipv6_prefix"] = _findtext(ipv6, "bitMask", "")

                    # DNS
                    dns = _find(ip_el, "PrimaryDNS")
                    if dns is not None:
                        iface["primary_dns"] = _findtext(dns, "ipAddress", "")
                    dns2 = _find(ip_el, "SecondaryDNS")
                    if dns2 is not None:
                        iface["secondary_dns"] = _findtext(dns2, "ipAddress", "")

                # Link element
                link = _find(iface_el, "Link")
                if link is not None:
                    iface["mac_address"] = _findtext(link, "MACAddress", "")
                    iface["mtu"] = _safe_int(_findtext(link, "MTU", "1500"))
                    iface["auto_negotiate"] = (
                        _findtext(link, "autoNegotiation", "true").lower() == "true"
                    )
                    iface["speed"] = _findtext(link, "speed", "")
                    iface["duplex"] = _findtext(link, "duplex", "")

                interfaces.append(iface)

            return interfaces
        except Exception as exc:
            logger.warning("Failed to get network interfaces: %s", exc)
            raise AdapterError(
                "The network interfaces could not be read", adapter_id="hikvision"
            ) from exc

    async def get_recording_tracks(self) -> list[dict[str, Any]]:
        """
        Query ``/ISAPI/ContentMgmt/record/tracks`` for per-channel recording status.

        Returns a list of track dicts with channel ID, recording status, codec, etc.
        ``enabled`` is the recording schedule switch, ``codec`` and ``resolution`` come
        from the track's own description; a flag the device does not report is None.
        Empty for a device that records nothing itself.

        Raises:
            AdapterError: the tracks could not be read. An empty list said that the
                recorder records nothing (E633).
        """
        if not self._connected or not self._client:
            await self.connect()

        try:
            url = urljoin(self.base_url, "/ISAPI/ContentMgmt/record/tracks")
            response = await self._http.get(url, timeout=15.0)
            if _isapi_unsupported(response):
                return []
            root = _parse_xml(response.text) if response.status_code == 200 else None
            # ISAPI also puts a refusal in a ResponseStatus with HTTP 200.
            if root is None or _strip_ns(root.tag) == "ResponseStatus":
                raise AdapterError(f"answered HTTP {response.status_code} without a list")

            tracks: list[dict[str, Any]] = []
            for track_el in _findall(root, "Track"):
                track_id = _findtext(track_el, "id", "")
                description = _findtext(track_el, "Description", "")
                # "trackType=standard,contentType=video,codecType=H.264-BP,resolution=..."
                summary = dict(part.split("=", 1) for part in description.split(",") if "=" in part)
                extension: dict[str, str] = {}
                ext_list = _find(track_el, "CustomExtensionList")
                for ext in [] if ext_list is None else _findall(ext_list, "CustomExtension"):
                    extension.update({_strip_ns(c.tag): (c.text or "").strip() for c in ext})
                # The office NVR (27.01) reports Enable=false on every track while it
                # records: the recording switch is the extension's enableSchedule.
                schedule = _flag(extension.get("enableSchedule"))
                resolution = summary.get("resolution", "").strip()
                track: dict[str, Any] = {
                    "id": track_id,
                    "channel": _safe_int(_findtext(track_el, "Channel", "")),
                    "stream": _TRACK_STREAMS.get(track_id[-2:]) if track_id.isdigit() else None,
                    "track_type": _findtext(track_el, "trackType", "")
                    or summary.get("trackType", "").strip()
                    or None,
                    "enabled": schedule
                    if schedule is not None
                    else _flag(
                        _findtext(track_el, "Enable", "") or _findtext(track_el, "Enabled", "")
                    ),
                    "recording_mode": _findtext(track_el, "DefaultRecordingMode", "") or None,
                    "description": description,
                    "codec": summary.get("codecType", "").strip() or None,
                    "resolution": resolution if resolution not in ("", "0x0") else None,
                    # Only what the device says; most NVRs keep overwrite elsewhere.
                    "loop_enable": _flag(_findtext(track_el, "LoopEnable", "")),
                    "src_descriptor": _findtext(track_el, "SrcDescriptor", ""),
                }

                # Try to extract source URL for the track
                src = _find(track_el, "SrcDescriptor")
                if src is not None:
                    track["src_url"] = _findtext(src, "SrcUrl", "")
                    track["src_type"] = _findtext(src, "SrcDescriptorType", "")

                # Duration descriptor for recording status
                dur = _find(track_el, "DurationDescriptor")
                if dur is not None:
                    track["duration_type"] = _findtext(dur, "DurationDescriptorType", "")

                tracks.append(track)

            return tracks
        except Exception as exc:
            logger.warning("Failed to get recording tracks: %s", exc)
            raise AdapterError(
                "The recording tracks could not be read", adapter_id="hikvision"
            ) from exc

    async def get_channel_capabilities(
        self,
        channel: int = 1,
    ) -> dict[str, Any]:
        """
        Query ``/ISAPI/Streaming/channels/{ch}01/capabilities`` for codec/resolution info.
        """
        if not self._connected or not self._client:
            await self.connect()

        channel = _validate_channel(channel)
        ch_id = channel * 100 + 1  # main stream

        try:
            url = urljoin(
                self.base_url,
                f"/ISAPI/Streaming/channels/{ch_id}/capabilities",
            )
            response = await self._http.get(url, timeout=10.0)
            if response.status_code != 200:
                return {}

            root = _parse_xml(response.text)
            if root is None:
                return {}

            caps: dict[str, Any] = {"channel": channel}

            video = _find(root, "Video")
            if video is not None:
                caps["video_codec"] = _findtext(video, "videoCodecType", "")
                caps["video_resolution_width"] = _safe_int(
                    _findtext(video, "videoResolutionWidth", "0")
                )
                caps["video_resolution_height"] = _safe_int(
                    _findtext(video, "videoResolutionHeight", "0")
                )
                caps["max_framerate"] = _safe_int(_findtext(video, "maxFrameRate", "0"))
                caps["video_quality"] = _findtext(video, "videoQualityControlType", "")
                caps["bitrate_type"] = _findtext(video, "constantBitRate", "")
                caps["max_bitrate"] = _safe_int(_findtext(video, "maxBitRate", "0"))

            audio = _find(root, "Audio")
            if audio is not None:
                caps["audio_codec"] = _findtext(audio, "audioCompressionType", "")
                caps["audio_enabled"] = _findtext(audio, "enabled", "false").lower() == "true"

            return caps
        except Exception as exc:
            logger.warning("Failed to get channel %d capabilities: %s", channel, exc)
            return {}

    async def get_full_system_info(self) -> dict[str, Any]:
        """
        Aggregate deep NVR information in a single call — combines device info,
        system status (CPU/memory), time/NTP, network interfaces, storage,
        and recording tracks.

        All sub-queries are launched concurrently via asyncio.gather for
        maximum throughput.  Each is wrapped so a single failure does not
        block the rest; ``recording_tracks`` is None when they could not be read.

        Designed to power a comprehensive NVR dashboard.
        """
        if not self._connected:
            await self.connect()

        # Device info is cached on connect
        info: dict[str, Any] = {
            "device": dict(self.device_info),
        }

        # --- run all sub-queries concurrently ---
        async def _safe(coro: Any, fallback: Any) -> Any:
            """Run *coro*; on any error return *fallback*."""
            try:
                return await coro
            except Exception:
                return fallback

        sys_status, time_info, net_ifaces, storage, rec_tracks = await asyncio.gather(
            _safe(self.get_system_status(), {}),
            _safe(self.get_time_info(), {}),
            _safe(self.get_network_interfaces(), []),
            _safe(self.get_storage_info(), {}),
            _safe(self.get_recording_tracks(), None),
        )

        info["system_status"] = sys_status
        info["time"] = time_info
        info["network_interfaces"] = net_ifaces
        storage.pop("unsupported", None)  # for the storage read's own 501
        info["storage"] = storage
        info["recording_tracks"] = rec_tracks

        return info

    # =========================================================================
    # NVR Methods
    # =========================================================================

    async def get_channels(self) -> list[dict[str, Any]]:
        """
        Discover all camera channels connected to the NVR.

        Tries three ISAPI endpoints in order of preference (same strategy
        used by the Home-Assistant *pyhik* library):

        1. ``/ISAPI/ContentMgmt/InputProxy/channels``  ← most NVRs
        2. ``/ISAPI/System/Video/inputs/channels``      ← some models
        3. ``/ISAPI/Streaming/channels``                ← fallback

        Returns a list of dicts, each describing one channel. The lists are not the
        same: the second names the recorder's own inputs, without the cameras on the
        network. ``channel_list_read`` is therefore False when a list before the one
        that answered failed, or when none answered: what is not in the list may be
        there all the same (E1471).
        """
        if not self._connected or not self._client:
            await self.connect()

        _ENDPOINTS = [
            ("/ISAPI/ContentMgmt/InputProxy/channels", self._parse_input_proxy_channels),
            ("/ISAPI/System/Video/inputs/channels", self._parse_video_input_channels),
            ("/ISAPI/Streaming/channels", self._parse_streaming_channels),
        ]

        self.channel_list_read = False
        answered = failed = False
        for path, parser in _ENDPOINTS:
            try:
                url = urljoin(self.base_url, path)
                resp = await self._http.get(url, timeout=15.0)
                root = _parse_xml(resp.text) if resp.status_code == 200 else None
                # ISAPI also puts a refusal in a ResponseStatus with HTTP 200.
                if root is None or _strip_ns(root.tag) == "ResponseStatus":
                    failed = failed or not _isapi_absent(resp)
                else:
                    answered = True
                    channels = parser(resp.text)
                    if channels:
                        self.channel_list_read = not failed
                        logger.info(
                            "Discovered %d channels via %s",
                            len(channels),
                            path,
                        )
                        return channels
            except Exception as exc:
                failed = True
                logger.debug("Channel discovery via %s failed: %s", path, exc)

        self.channel_list_read = answered and not failed
        logger.warning("No channel discovery endpoint succeeded for %s", self.host)
        return []

    # ── Channel XML parsers ──────────────────────────────────────────────

    @staticmethod
    def _parse_input_proxy_channels(xml_text: str) -> list[dict[str, Any]]:
        """/ISAPI/ContentMgmt/InputProxy/channels — NVR proxy format."""
        root = _parse_xml(xml_text)
        if root is None:
            return []

        channels: list[dict[str, Any]] = []
        for ch_el in _findall(root, "InputProxyChannel"):
            if len(channels) >= _MAX_CHANNELS:
                logger.warning("NVR reported > %d channels — truncating", _MAX_CHANNELS)
                break
            _cid = _findtext(ch_el, "id")
            state = _findtext(ch_el, "online", "").lower()
            ch: dict[str, Any] = {
                "id": _safe_int(_cid),
                "name": _clamp_name(_findtext(ch_el, "name"), f"Channel {_cid}"),
                "online": state == "true",
                "online_reported": state in ("true", "false"),
                "enabled": True,
            }

            # Source descriptor (the IP camera behind this channel)
            src = _find(ch_el, "sourceInputPortDescriptor")
            if src is not None:
                ch["source_ip"] = _findtext(src, "ipAddress")
                ch["source_port"] = _safe_int(_findtext(src, "managePortNo"), 8000)
                ch["protocol"] = _findtext(src, "proxyProtocol")
                ch["username"] = _findtext(src, "userName")

            channels.append(ch)
        return channels

    @staticmethod
    def _parse_video_input_channels(xml_text: str) -> list[dict[str, Any]]:
        """/ISAPI/System/Video/inputs/channels — video input format."""
        root = _parse_xml(xml_text)
        if root is None:
            return []

        channels: list[dict[str, Any]] = []
        for ch_el in _findall(root, "VideoInputChannel"):
            if len(channels) >= _MAX_CHANNELS:
                logger.warning("NVR reported > %d channels — truncating", _MAX_CHANNELS)
                break
            _cid = _findtext(ch_el, "id")
            ch: dict[str, Any] = {
                "id": _safe_int(_cid),
                "name": _clamp_name(_findtext(ch_el, "name"), f"Channel {_cid}"),
                "enabled": _findtext(ch_el, "videoInputEnabled", "true").lower() == "true",
                "online": True,  # if returned, presumed online
                "online_reported": False,  # presumed is not said: a sync keeps its own
            }

            res_el = _find(ch_el, "resDesc")
            if res_el is not None:
                ch["resolution_width"] = _safe_int(_findtext(res_el, "videoInputWidth"))
                ch["resolution_height"] = _safe_int(_findtext(res_el, "videoInputHeight"))

            channels.append(ch)
        return channels

    @staticmethod
    def _parse_streaming_channels(xml_text: str) -> list[dict[str, Any]]:
        """/ISAPI/Streaming/channels — streaming format (fallback).

        Each <StreamingChannel> has an <id> like 101 (ch1 main), 102 (ch1 sub).
        We only keep the main stream (suffix 01) and derive the channel number.
        """
        root = _parse_xml(xml_text)
        if root is None:
            return []

        seen: dict[int, dict[str, Any]] = {}
        for sc in _findall(root, "StreamingChannel"):
            raw_id = _safe_int(_findtext(sc, "id"))
            if raw_id == 0:
                continue

            # Channel math: 101 → ch 1, 201 → ch 2, etc.
            ch_num = raw_id // 100
            stream_type = raw_id % 100  # 01=main, 02=sub

            if ch_num not in seen:
                seen[ch_num] = {
                    "id": ch_num,
                    "name": _findtext(sc, "channelName", f"Channel {ch_num}"),
                    "enabled": _findtext(sc, "enabled", "true").lower() == "true",
                    "online": True,
                    "online_reported": False,
                }
            # Mark sub stream availability
            if stream_type == 2:
                seen[ch_num]["has_sub_stream"] = True

        return list(seen.values())

    # =========================================================================
    # PTZ Preset Methods
    # =========================================================================

    async def goto_preset(
        self,
        device_id: str,
        preset: int,
        channel: int | None = None,
        *,
        force: bool = False,
    ) -> AdapterResult:
        """Move to a saved PTZ preset position.

        writes physical motion — gated.
        """
        _enforce_read_only(force=force, action="goto preset")
        if not self._connected or not self._client:
            await self.connect()

        ch = _validate_channel(channel or self._channel)
        try:
            url = urljoin(
                self.base_url,
                f"/ISAPI/PTZCtrl/channels/{ch}/presets/{preset}/goto",
            )
            response = await self._http.put(url)
            outcome = _isapi_write_result(response, context="goto_preset")
            if outcome["success"]:
                return AdapterResult.ok({"preset": preset, "channel": ch})
            return AdapterResult.fail(f"Goto preset failed: {outcome['error']}")
        except Exception as exc:
            logger.error("Goto preset failed: %s", exc)
            return AdapterResult.fail("PTZ preset command failed")

    async def set_preset(
        self,
        device_id: str,
        preset: int,
        name: str = "",
        channel: int | None = None,
        *,
        force: bool = False,
    ) -> AdapterResult:
        """Save the current PTZ position as a preset.

        write to PTZ memory — gated.
        """
        _enforce_read_only(force=force, action="set preset")
        if not self._connected or not self._client:
            await self.connect()

        ch = _validate_channel(channel or self._channel)
        from xml.sax.saxutils import escape as _xml_escape

        safe_name = _xml_escape(name or f"Preset {preset}")
        xml_data = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            "<PTZPreset>"
            f"<id>{preset}</id>"
            f"<presetName>{safe_name}</presetName>"
            "</PTZPreset>"
        )

        try:
            url = urljoin(
                self.base_url,
                f"/ISAPI/PTZCtrl/channels/{ch}/presets/{preset}",
            )
            response = await self._http.put(
                url,
                content=xml_data,
                headers={"Content-Type": "application/xml"},
            )
            outcome = _isapi_write_result(response, context="set_preset")
            if outcome["success"]:
                return AdapterResult.ok({"preset": preset, "name": name, "channel": ch})
            return AdapterResult.fail(f"Set preset failed: {outcome['error']}")
        except Exception as exc:
            logger.error("Set preset failed: %s", exc)
            return AdapterResult.fail("PTZ preset save failed")

    async def delete_preset(
        self,
        device_id: str,
        preset: int,
        channel: int | None = None,
        *,
        force: bool = False,
    ) -> AdapterResult:
        """Delete a PTZ preset.

        destructive write — gated.
        """
        _enforce_read_only(force=force, action="delete preset")
        if not self._connected or not self._client:
            await self.connect()

        ch = _validate_channel(channel or self._channel)
        try:
            url = urljoin(
                self.base_url,
                f"/ISAPI/PTZCtrl/channels/{ch}/presets/{preset}",
            )
            response = await self._http.delete(url)
            outcome = _isapi_write_result(response, context="delete_preset")
            if outcome["success"]:
                return AdapterResult.ok({"deleted": preset, "channel": ch})
            return AdapterResult.fail(f"Delete preset failed: {outcome['error']}")
        except Exception as exc:
            logger.error("Delete preset failed: %s", exc)
            return AdapterResult.fail("PTZ preset delete failed")

    async def get_ptz_controls(
        self, model: str | None = None, channel: int | None = None
    ) -> dict[str, bool] | None:
        """Which PTZ controls the camera offers: ``pan_tilt``, ``zoom``, ``presets``.

        From ``/ISAPI/PTZCtrl/channels/{ch}/capabilities``: a zoom space means zoom, a
        pan/tilt space means pan and tilt unless ``model`` is a fixed camera (see
        ``_FIXED_CAMERA_MODEL``); presets when the presets list answers. A camera that
        says it has no PTZ (.21: 403 ``notSupport``) offers none. None when it could not
        be read, so a caller keeps what it knew.
        """
        if not self._connected or not self._client:
            await self.connect()
        ch = _validate_channel(channel or self._channel)
        none = {"pan_tilt": False, "zoom": False, "presets": False}
        response = await self._http.get(
            urljoin(self.base_url, f"/ISAPI/PTZCtrl/channels/{ch}/capabilities")
        )
        if response.status_code != 200:
            return none if _isapi_unsupported(response) else None
        root = _parse_xml(response.text)
        if root is None:
            return None
        zoom = any(
            _find(root, tag) is not None for tag in ("ContinuousZoomSpace", "AbsoluteZoomSpace")
        )
        pan_tilt = any(
            _find(root, tag) is not None
            for tag in ("ContinuousPanTiltSpace", "AbsolutePanTiltPositionSpace")
        ) and not (model and _FIXED_CAMERA_MODEL.match(model.strip()))
        presets = False
        if zoom or pan_tilt:
            listed = await self._http.get(
                urljoin(self.base_url, f"/ISAPI/PTZCtrl/channels/{ch}/presets")
            )
            presets = listed.status_code == 200 and _parse_xml(listed.text) is not None
        return {"pan_tilt": pan_tilt, "zoom": zoom, "presets": presets}

    async def get_presets(
        self,
        device_id: str = "",
        channel: int | None = None,
    ) -> list[dict[str, Any]]:
        """Get all PTZ presets with positions; empty for a camera without presets.

        Raises:
            AdapterError: they could not be read. An empty list said that there are none
                (E1474).
        """
        if not self._connected or not self._client:
            await self.connect()

        # channel validation on read path too.
        ch = _validate_channel(channel or self._channel)
        try:
            url = urljoin(
                self.base_url,
                f"/ISAPI/PTZCtrl/channels/{ch}/presets",
            )
            root = _isapi_list(await self._http.get(url))
            if root is None:
                return []

            presets: list[dict[str, Any]] = []
            for p_el in _findall(root, "PTZPreset"):
                p: dict[str, Any] = {
                    "id": _safe_int(_findtext(p_el, "id")),
                    "name": _findtext(p_el, "presetName", ""),
                    "enabled": _findtext(p_el, "enabled", "true").lower() == "true",
                }
                # Absolute position data (if available)
                abs_pos = _find(p_el, "AbsoluteHigh")
                if abs_pos is not None:
                    p["pan"] = _safe_int(_findtext(abs_pos, "azimuth"))
                    p["tilt"] = _safe_int(_findtext(abs_pos, "elevation"))
                    p["zoom"] = _safe_int(_findtext(abs_pos, "absoluteZoom"))
                presets.append(p)

            return presets
        except Exception as exc:
            logger.error("Failed to get presets: %s", exc)
            raise AdapterError("The PTZ presets could not be read", adapter_id="hikvision") from exc

    # =========================================================================
    # Recording & Playback Methods
    # =========================================================================

    async def recorder_clock(self) -> RecorderClock:
        """The NVR's UTC offset, its daylight-saving rule and how far its clock is from
        FreeSDN's.

        Read from ``/ISAPI/System/time`` ``<localTime>``. Hikvision's
        ContentMgmt/search matches recording windows against the device's
        LOCAL clock+offset, not UTC: sending ``Z`` times silently returns
        NO MATCHES (verified live on both lab NVRs). The same read measures the
        clock's error (recorder minus FreeSDN), which every recorded window here
        allows for (:mod:`app.adapters.recorder_clock`; project decision 2026-12-07).
        It is read when a window is asked for; a reading under
        ``RECORDER_CLOCK_MAX_AGE_S`` old is reused, so the windows of one request
        move by the same amount. Unreadable: offset ``+00:00``, error not measured.
        The rule is in ``<timeZone>``; one that does not explain the time it shows is not
        used (E1464, E1755).
        """
        cached: RecorderClock | None = getattr(self, "_recorder_clock", None)
        read_at: float = getattr(self, "_recorder_clock_read_at", 0.0)
        if cached is not None and _monotonic() - read_at < RECORDER_CLOCK_MAX_AGE_S:
            return cached
        offset = "+00:00"
        error: float | None = None
        measured_at: datetime | None = None
        daylight: DaylightRule | None = None
        daylight_unread = False
        try:
            url = urljoin(self.base_url, "/ISAPI/System/time")
            resp = await self._request("GET", url, timeout=httpx.Timeout(10.0))
            if resp.status_code == 200:
                m = re.search(r"<localTime>([^<]+)</localTime>", resp.text)
                if m:
                    lt = m.group(1).strip()
                    if lt.endswith("Z"):
                        offset = "+00:00"
                    elif len(lt) >= 6 and lt[-6] in "+-" and lt[-3] == ":":
                        offset = lt[-6:]
                    now = datetime.now(UTC)
                    zone = re.search(r"<timeZone>([^<]+)</timeZone>", resp.text)
                    rule_text = zone.group(1) if zone else ""
                    shown, daylight = read_device_time(lt, rule_text, now)
                    if shown is not None:
                        error = (shown - now).total_seconds()
                        measured_at = now
                        # Without a time zone it may change its clock all the same.
                        daylight_unread = daylight is None and not has_fixed_zone(rule_text)
                    if shown is not None and daylight is not None:
                        # Some devices write the offset of winter all year (E1755).
                        offset = offset_text(shown.utcoffset() or timedelta(0))
        except Exception:
            pass
        clock = RecorderClock(
            utc_offset=offset,
            error_s=error,
            measured_at=measured_at,
            daylight=daylight,
            daylight_unread=daylight_unread,
        )
        self._recorder_clock = clock
        self._recorder_clock_read_at = _monotonic()
        return clock

    async def ensure_recorded(self, start: str, end: str | None = None) -> dict[str, Any]:
        """Refuse a recorded window the recorder has no footage for yet, and say how the
        window allows for the recorder's clock.

        The NVR labels its footage with its own clock. Measured on the office NVR
        (27.01, read-only): a window that starts before the NVR's own now plays, even
        one that ends after it; one that starts after it is refused (RTSP 400 or 404),
        and FreeSDN said only that the stream failed to open. Windows move by the
        measured clock error (:meth:`recorder_clock`), so this refuses a start that has
        not happened yet, or on an unmoved clock one after the recorder's own now.
        ``start`` and ``end`` are ISO instants (naive means UTC; ``end`` defaults to
        ``start``); nothing is refused when the clock cannot be read.

        Returns:
            The window's clock details (:meth:`RecorderClock.details`) for an export's
            headers, its audit row or a legal hold.

        Raises:
            FootageNotYetRecordedError: the recorder has no footage at ``start`` yet.
        """
        start_dt = _aware_utc(start)
        end_dt = _aware_utc(end) if end else start_dt
        if not self._connected or not self._client:
            await self.connect()
        clock = await self.recorder_clock()
        self._refuse_unrecorded(start_dt, clock)
        return clock.details(start_dt, end_dt)

    @staticmethod
    def _refuse_unrecorded(start_dt: datetime, clock: RecorderClock) -> None:
        """Raise FootageNotYetRecordedError when the recorder's label for ``start_dt``
        (aware) is after the recorder's own now."""
        if clock.error_s is None:
            return
        now = datetime.now(UTC)
        if clock.to_recorder(start_dt) <= now + timedelta(seconds=clock.error_s):
            return
        raise FootageNotYetRecordedError(
            _not_yet_recorded(start_dt, now, clock), adapter_id="hikvision"
        )

    @staticmethod
    def _search_window(clock: RecorderClock, start: str, end: str) -> tuple[str, str]:
        """An ISO-8601 window as the recorder is asked for it: its own wall clock times.

        Hikvision ContentMgmt/search wants device-LOCAL times WITH the offset suffix (e.g.
        ``2026-05-31T04:00:00-05:00``), each with the offset the clock had at that time. A
        naive or ``Z`` input is UTC. Returns the input unchanged if it can't be parsed
        (graceful degrade).
        """
        start, end = (start or "").strip(), (end or "").strip()
        try:
            first, last = clock.label_window(_aware_utc(start), _aware_utc(end))
        except (ValueError, OverflowError):
            return start, end
        return first.isoformat(timespec="seconds"), last.isoformat(timespec="seconds")

    @staticmethod
    def _label_to_utc(label: str, clock: RecorderClock, *, last: bool = False) -> str:
        """The REAL UTC time of an NVR ``...Z`` timestamp (really device-LOCAL wall-clock).

        Hikvision search/playback report device-local wall-clock with a literal ``Z``
        suffix. The API speaks real UTC (:meth:`RecorderClock.real_of`). Returns the input
        unchanged if it can't be parsed.
        """
        s = (label or "").strip()
        try:
            wall = datetime.fromisoformat(s.replace("Z", "")).replace(tzinfo=None)
            return clock.real_of(wall, last=last).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, OverflowError):
            return s

    @staticmethod
    def _track_window(clock: RecorderClock, start: datetime, seconds: int) -> tuple[str, str]:
        """The labels to play from a real instant on: its own first, and a last one that is
        at least ``seconds`` later on the recorder's wall clock."""
        first = clock.label(start).replace(tzinfo=None)
        last = clock.label(start + timedelta(seconds=seconds)).replace(tzinfo=None)
        last = max(last, first + timedelta(seconds=seconds))
        return first.strftime(_TRACK_TIME), last.strftime(_TRACK_TIME)

    async def search_recordings(
        self,
        device_id: str = "",
        channel: int = 1,
        start_time: str = "",
        end_time: str = "",
        event_type: str = "",
        max_results: int = 100,
    ) -> list[dict[str, Any]]:
        """
        Search NVR recordings via ``/ISAPI/ContentMgmt/search``.

        Args:
            device_id: Ignored for direct connection.
            channel: 1-based channel number.
            start_time: ISO 8601 (``2024-01-15T00:00:00Z``).
            end_time: ISO 8601.
            event_type: Optional filter (``CMR`` = continuous, ``VMD`` = motion).
            max_results: Max items per response page. Every page is read: a recorder
                that has more says so, and only the first page used to be returned.

        Returns:
            List of recording segments with start/end times and playback URIs.

        Raises:
            CapabilityNotSupportedError: the device says it has no recording search.
            AdapterError: the search failed. It returned an empty list, which read as
                "no footage" (E167).
        """
        if not self._connected or not self._client:
            await self.connect()

        channel = _validate_channel(channel)
        track_id = channel * 100 + 1  # main stream track
        max_results = max(1, min(500, int(max_results)))

        from uuid import uuid4
        from xml.sax.saxutils import escape as _xml_esc

        # searchID MUST be a GUID — a literal "1" is rejected with statusCode 6
        # badXmlContent on these NVRs (verified live). And the search window must
        # be in the device's LOCAL clock+offset, not UTC ("Z" → silent NO MATCHES),
        # moved by the recorder clock's error like every recorded window.
        search_id = "{" + str(uuid4()) + "}"
        clock = await self.recorder_clock()
        start_local, end_local = self._search_window(clock, str(start_time), str(end_time))

        url = urljoin(self.base_url, "/ISAPI/ContentMgmt/search")
        # The NVR reports segment times as device-local wall-clock with a
        # literal Z; normalize to REAL UTC so the API/timeline/playback all
        # agree (offset was already fetched for the search window).
        recordings: list[dict[str, Any]] = []
        ends_at = _monotonic() + _SEARCH_SECONDS
        while True:
            position = len(recordings)
            xml_data = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<CMSearchDescription>"
                f"<searchID>{_xml_esc(search_id)}</searchID>"
                f"<trackIDList><trackID>{int(track_id)}</trackID></trackIDList>"
                "<timeSpanList><timeSpan>"
                f"<startTime>{_xml_esc(start_local)}</startTime>"
                f"<endTime>{_xml_esc(end_local)}</endTime>"
                "</timeSpan></timeSpanList>"
                f"<maxResults>{max_results}</maxResults>"
                f"<searchResultPostion>{position}</searchResultPostion>"
                "<metadataList><metadataDescriptor>//recordType.meta.std-cgi.com"
                "</metadataDescriptor></metadataList>"
                "</CMSearchDescription>"
            )
            try:
                async with asyncio.timeout(max(0.0, ends_at - _monotonic())):
                    response = await self._http.post(
                        url,
                        content=xml_data,
                        headers={"Content-Type": "application/xml"},
                        timeout=30.0,
                    )
            except TimeoutError as exc:
                raise AdapterError(
                    "The recorder took too long to list its recordings; ask for a shorter time",
                    adapter_id="hikvision",
                ) from exc
            if response.status_code != 200:
                reason = _isapi_unsupported(response)
                if reason:
                    raise CapabilityNotSupportedError(
                        f"The device has no recording search ({reason})", adapter_id="hikvision"
                    )
                raise AdapterError(
                    f"The recording search answered HTTP {response.status_code}",
                    adapter_id="hikvision",
                )

            root = _parse_xml(response.text)
            if root is None or _strip_ns(root.tag) == "ResponseStatus":
                # ISAPI also puts a refusal in a ResponseStatus with HTTP 200.
                raise AdapterError(
                    "The recording search was not answered with a result", adapter_id="hikvision"
                )

            # The CMSearchResult nests <searchMatchItem> under <matchList>;
            # _findall only matches DIRECT children, so search under matchList
            # (looking at root returned 0 — the third compounding search bug).
            match_list = _find(root, "matchList")
            if match_list is None:
                # A 200 with no <matchList> is normally "no footage in window",
                # but a buried error status looks identical — surface the status
                # string so a silent-empty timeline is diagnosable (not a warn:
                # genuinely-empty windows are common and shouldn't spam logs).
                status_str = _findtext(root, "responseStatusStrg", "") or _findtext(
                    root, "responseStatus", ""
                )
                logger.debug(
                    "Recording search ch=%d: no <matchList> (status=%r) — no recordings",
                    channel,
                    status_str,
                )
            for item in _findall(match_list, "searchMatchItem") if match_list is not None else []:
                time_span = _find(item, "timeSpan")
                media_uri = _find(item, "mediaSegmentDescriptor")

                rec: dict[str, Any] = {
                    "source_id": _findtext(item, "sourceID", ""),
                    "track_id": _findtext(item, "trackID", ""),
                }

                if time_span is not None:
                    rec["start_time"] = self._label_to_utc(
                        _findtext(time_span, "startTime", ""), clock
                    )
                    rec["end_time"] = self._label_to_utc(
                        _findtext(time_span, "endTime", ""), clock, last=True
                    )

                rec["playback_uri"] = _findtext(item, "playbackURI", "")

                if media_uri is not None:
                    rec["content_type"] = _findtext(media_uri, "contentType", "")
                    rec["codec"] = _findtext(media_uri, "codecType", "")

                # Metadata (recording type — continuous / motion / alarm)
                meta = _find(item, "metadataMatches")
                if meta is not None:
                    rec["recording_type"] = _findtext(meta, "metadataDescriptor", "")

                recordings.append(rec)

            if _findtext(root, "responseStatusStrg", "").upper() != "MORE":
                break
            if len(recordings) == position:
                raise AdapterError(
                    "The recording search said there was more and gave nothing",
                    adapter_id="hikvision",
                )
            if len(recordings) >= _MAX_SEARCH_SEGMENTS:
                logger.warning(
                    "Recording search ch=%d stopped at %d segments; the recorder has more",
                    channel,
                    len(recordings),
                )
                break

        logger.debug(
            "Recording search ch=%d returned %d segments",
            channel,
            len(recordings),
        )
        return recordings

    def get_playback_url(
        self,
        device_id: str = "",
        channel: int = 1,
        start_time: str = "",
        end_time: str = "",
    ) -> str:
        """
        Build playback RTSP URL for a time range.

        Uses the Hikvision track convention: ``{channel}01`` for main stream.

        Returns the credential-masked variant (safe for API response
        bodies). For an internal-only working URL use
        :meth:`get_playback_url_internal`.

        Args:
            device_id: Ignored.
            channel: 1-based channel.
            start_time: ``YYYYMMDDTHHmmssZ``.
            end_time: ``YYYYMMDDTHHmmssZ``.
        """
        channel = _validate_channel(channel)
        track_id = channel * 100 + 1
        # Defense in depth: scrub characters that might smuggle URL
        # query components from caller-controlled time strings.
        _safe_time = re.compile(r"[^0-9TZ:.+\-]")
        st = _safe_time.sub("", str(start_time))
        et = _safe_time.sub("", str(end_time))
        return (
            f"rtsp://***:***@{url_host(self.host)}:{self.rtsp_port}/"
            f"Streaming/tracks/{track_id}?starttime={st}&endtime={et}"
        )

    async def get_recorded_address(self, channel: int, start_time: str, end_time: str) -> str:
        """:meth:`get_playback_url` for an absolute window: the recorder reads the times in it
        on its own wall clock, whatever stands behind them (E1740). Times that cannot be
        parsed are passed on as they are."""
        clock = await self.recorder_clock()
        try:
            first, last = clock.label_window(_aware_utc(start_time), _aware_utc(end_time))
        except (ValueError, OverflowError):
            return self.get_playback_url(
                channel=channel,
                start_time=start_time.replace("-", "").replace(":", ""),
                end_time=end_time.replace("-", "").replace(":", ""),
            )
        return self.get_playback_url(
            channel=channel,
            start_time=first.strftime(_TRACK_TIME),
            end_time=last.strftime(_TRACK_TIME),
        )

    def get_playback_url_internal(
        self,
        device_id: str = "",
        channel: int = 1,
        start_time: str = "",
        end_time: str = "",
    ) -> str:
        """SERVER-SIDE ONLY — playback RTSP URL with real credentials.

        Mirrors :meth:`get_rtsp_url_internal` but targets the recording
        track (``Streaming/tracks/{channel}01``) with a ``starttime``/
        ``endtime`` window, which Hikvision NVRs honour to seek the
        stored recording to an absolute position.

        Do **NOT** surface this through the API; it embeds credentials
        and is intended only for ffmpeg / internal proxying.

        Args:
            device_id: Ignored.
            channel: 1-based channel.
            start_time: ``YYYYMMDDTHHmmssZ`` (UTC).
            end_time: ``YYYYMMDDTHHmmssZ`` (UTC).
        """
        from urllib.parse import quote

        channel = _validate_channel(channel)
        track_id = channel * 100 + 1
        _safe_time = re.compile(r"[^0-9TZ:.+\-]")
        st = _safe_time.sub("", str(start_time))
        et = _safe_time.sub("", str(end_time))
        user = quote(self.username or "", safe="")
        pwd = quote(self.password or "", safe="")
        return (
            f"rtsp://{user}:{pwd}@{url_host(self.host)}:{self.rtsp_port}/"
            f"Streaming/tracks/{track_id}?starttime={st}&endtime={et}"
        )

    async def get_playback_rtsp_url(
        self,
        channel: int = 1,
        start_time: str = "",
        duration_s: int = 600,
    ) -> str:
        """Authenticated recorded-track RTSP URL for an HLS playback session.

        SERVER-SIDE ONLY (embeds credentials). Converts the absolute UTC
        ``start_time`` to the NVR's LOCAL clock (Hikvision labels recorded
        windows local-with-a-Z-suffix — see :meth:`get_playback_frame`) and
        opens a forward window of ``duration_s`` seconds (clamped 10s..1h).
        The HLS layer transcodes/remuxes from this URL.
        """
        channel = _validate_channel(channel)
        raw = str(start_time).strip().replace("Z", "+00:00")
        start_dt = datetime.fromisoformat(raw)
        if start_dt.tzinfo is None:
            start_dt = start_dt.replace(tzinfo=UTC)

        clock = await self.recorder_clock()
        self._refuse_unrecorded(start_dt, clock)
        first, last = self._track_window(clock, start_dt, max(10, min(int(duration_s), 3600)))
        return self.get_playback_url_internal(channel=channel, start_time=first, end_time=last)

    async def get_playback_frame(
        self,
        device_id: str = "",
        channel: int = 1,
        playback_time: str = "",
    ) -> bytes:
        """Grab a single JPEG frame from the recording at an absolute time.

        Seeks the stored recording on the NVR track to ``playback_time``
        and extracts one decoded frame via an ffmpeg subprocess. This is
        a genuine *recording* frame — distinct from :meth:`get_snapshot`,
        which always returns the *live* image.

        Args:
            device_id: Ignored.
            channel: 1-based channel.
            playback_time: ISO 8601 instant (``2024-03-15T10:30:00Z``).

        Returns:
            Raw JPEG bytes for the recorded frame at ``playback_time``.

        Raises:
            AdapterError: if the time is malformed, ffmpeg is missing,
                or no frame could be decoded (e.g. a recording gap).
        """
        channel = _validate_channel(channel)

        # Parse the absolute instant; tolerate trailing Z and treat naive as UTC.
        try:
            raw = str(playback_time).strip().replace("Z", "+00:00")
            start_dt = datetime.fromisoformat(raw)
        except (ValueError, TypeError) as exc:
            raise AdapterError(
                f"get_playback_frame: invalid playback_time {playback_time!r}",
                adapter_id="hikvision",
            ) from exc
        if start_dt.tzinfo is None:
            start_dt = start_dt.replace(tzinfo=UTC)

        # Hikvision's RTSP playback track labels its window in the NVR's LOCAL
        # clock but with a literal 'Z' suffix (the search-result playback URIs
        # prove this — a "...Z" time that is really device-local). Convert the
        # absolute instant into the device's local clock first, otherwise we
        # seek ~offset hours away and find no footage → spurious 404. It is moved by
        # the recorder clock's error first, like every recorded window.
        clock = await self.recorder_clock()
        self._refuse_unrecorded(start_dt, clock)
        # 10s window (was 5s) so the seek reliably lands on a GOP head — HEVC
        # keyframes are sparse, and a too-narrow window can miss the IDR.
        first, last = self._track_window(clock, start_dt, 10)
        rtsp_url = self.get_playback_url_internal(channel=channel, start_time=first, end_time=last)

        async with _through_go2rtc(rtsp_url) as source:
            # ffmpeg: pull one frame, output a single JPEG to stdout.
            # ``-frames:v 1`` + ``image2pipe`` keeps it a still-frame grab.
            args = [
                "ffmpeg",
                "-hide_banner",
                "-loglevel",
                "error",
                "-rtsp_transport",
                "tcp",
                "-i",
                source,
                "-frames:v",
                "1",
                "-q:v",
                "3",
                "-f",
                "image2pipe",
                "-vcodec",
                "mjpeg",
                "pipe:1",
            ]

            try:
                proc = await asyncio.create_subprocess_exec(
                    *args,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
            except FileNotFoundError as exc:
                raise AdapterError(
                    "get_playback_frame: ffmpeg not available on host",
                    adapter_id="hikvision",
                ) from exc

            try:
                # 12s safety net (was 30s). A real recorded-frame grab — RTSP open +
                # seek + decode the first keyframe — completes in a few seconds; a
                # timestamp with no footage otherwise blocks the full timeout. The
                # frontend now pre-checks the timeline so gap requests rarely reach
                # here, but this bounds the worst case (e.g. a stale-timeline race).
                stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=12.0)
            except TimeoutError as exc:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                raise AdapterError(
                    "get_playback_frame: ffmpeg timed out reaching the NVR",
                    adapter_id="hikvision",
                ) from exc

        if proc.returncode != 0 or not stdout or stdout[:3] != b"\xff\xd8\xff":
            # FFmpeg only ever had go2rtc's address, so its error text holds no login.
            err = (stderr or b"").decode("utf-8", "ignore")[:200]
            logger.warning(
                "Playback frame grab failed ch=%d rc=%s: %s",
                channel,
                proc.returncode,
                err,
            )
            raise AdapterError(
                "get_playback_frame: no recorded frame at the requested time",
                adapter_id="hikvision",
            )
        return stdout

    # =========================================================================
    # Event Subscription Methods
    # =========================================================================

    async def subscribe_events(
        self,
        callback_url: str,
        event_types: list[str] | None = None,
        *,
        force: bool = False,
    ) -> AdapterResult:
        """
        Subscribe to camera events via HTTP callback.

        writes device config (gated by
        ``force``) AND the ``callback_url`` is operator-controlled —
        without SSRF validation the device would happily POST to
        ``169.254.169.254`` or other internal addresses. We validate
        the hostname against the FreeSDN ingress allow-list before
        the XML is even constructed.

        Args:
            callback_url: URL to receive event notifications
            event_types: List of event types to subscribe to
        """
        _enforce_read_only(force=force, action="subscribe events")
        # SSRF check on the destination — the NVR will fire HTTP
        # callbacks to whatever we hand it; reject anything that
        # would let the device probe our internal network.
        parsed = urlparse(callback_url)
        if parsed.scheme not in ("http", "https"):
            raise AdapterError(
                "subscribe_events: callback_url must be http(s)://",
                adapter_id="hikvision",
            )
        await asyncio.to_thread(_validate_host_not_ssrf, parsed.hostname)

        if not self._connected or not self._client:
            await self.connect()

        event_types = event_types or ["VMD", "linedetection", "fielddetection"]

        try:
            # Subscribe to notification host
            from xml.sax.saxutils import escape as _xml_esc

            xml_data = f"""<?xml version="1.0" encoding="UTF-8"?>
            <HttpHostNotification>
                <id>1</id>
                <url>{_xml_esc(callback_url)}</url>
                <protocolType>HTTP</protocolType>
                <parameterFormatType>XML</parameterFormatType>
                <addressingFormatType>ipaddress</addressingFormatType>
                <httpAuthenticationMethod>none</httpAuthenticationMethod>
            </HttpHostNotification>"""

            url = urljoin(self.base_url, "/ISAPI/Event/notification/httpHosts")
            response = await self._http.post(
                url,
                content=xml_data,
                headers={"Content-Type": "application/xml"},
            )

            if response.status_code not in [200, 201]:
                return AdapterResult.fail(f"Failed to subscribe: {response.status_code}")

            return AdapterResult.ok(
                {
                    "subscribed": True,
                    "callback_url": callback_url,
                    "event_types": event_types,
                }
            )
        except Exception as e:
            logger.error("Hikvision subscribe_events failed: %s", e)
            return AdapterResult.fail("Event subscription failed")

    async def unsubscribe_events(
        self,
        subscription_id: str = "1",
        *,
        force: bool = False,
    ) -> AdapterResult:
        """Unsubscribe from camera events.

        removes device config — gated.
        """
        _enforce_read_only(force=force, action="unsubscribe events")
        # Defense-in-depth: subscription_id is interpolated into the
        # URL path; restrict to digits so a hostile caller can't pivot
        # to other endpoints via path traversal.
        if not re.fullmatch(r"\d+", str(subscription_id)):
            raise AdapterError(
                f"invalid subscription_id: {subscription_id!r}",
                adapter_id="hikvision",
            )
        if not self._connected or not self._client:
            await self.connect()

        try:
            url = urljoin(self.base_url, f"/ISAPI/Event/notification/httpHosts/{subscription_id}")
            response = await self._http.delete(url)

            outcome = _isapi_write_result(response, context="unsubscribe_events")
            if outcome["success"]:
                return AdapterResult.ok({"unsubscribed": True})
            return AdapterResult.fail(f"Failed to unsubscribe: {outcome['error']}")
        except Exception as e:
            logger.error("Hikvision unsubscribe_events failed: %s", e)
            return AdapterResult.fail("Event unsubscription failed")

    async def get_event_triggers(self) -> list[dict[str, Any]]:
        """
        Discover which event types each channel supports.

        Queries ``/ISAPI/Event/triggers`` and returns a list of trigger
        definitions with channel IDs, event types, and notification methods.
        """
        if not self._connected or not self._client:
            await self.connect()

        try:
            url = urljoin(self.base_url, "/ISAPI/Event/triggers")
            response = await self._http.get(url, timeout=10.0)
            if response.status_code != 200:
                return []

            root = _parse_xml(response.text)
            if root is None:
                return []

            triggers: list[dict[str, Any]] = []
            for trig_el in _findall(root, "EventTrigger"):
                channel_id = _findtext(trig_el, "videoInputChannelID", "")
                event_type = _findtext(trig_el, "eventType", "")

                # Notification methods (center, HTTP, record, email, beep)
                notif = _find(trig_el, "EventTriggerNotificationList")
                methods: list[str] = []
                if notif is not None:
                    for n_el in _findall(notif, "EventTriggerNotification"):
                        ntype = _findtext(n_el, "notificationMethod", "")
                        if ntype:
                            methods.append(ntype)

                triggers.append(
                    {
                        "channel_id": _safe_int(channel_id),
                        "event_type": event_type,
                        "notification_methods": methods,
                    }
                )

            return triggers
        except Exception as exc:
            logger.debug("Failed to get event triggers: %s", exc)
            return []

    # the
    # ``alertStream`` endpoint is long-poll, so a misbehaving device
    # (or a hostile man-in-the-middle) could stream unbounded text
    # back into our process. Cap (a) the total response size to
    # 256 KB × 20 = 5 MB and (b) the number of alerts parsed. A device
    # repeats each alarm that goes on about once a second, for every
    # channel: a 64 channel recorder may send 64 × 5 posts of two kinds
    # in one window. The cap was 20, which four busy cameras filled, and
    # the line crossing of a fifth was dropped (E1468).
    _MAX_EVENT_STATE_ALERTS = 1000
    _MAX_EVENT_STATE_CHUNKS = 20
    _MAX_EVENT_STATE_CHUNK_BYTES = 256 * 1024  # 256 KB

    #: How long one read listens to the alert stream. The stream never ends on its own:
    #: a Hikvision camera or recorder holds it open and sends each alert as it happens,
    #: plus a ``videoloss`` ``inactive`` heartbeat every 10 seconds (both lab cameras).
    EVENT_STATE_WINDOW_S = 5.0

    async def get_event_state(self, window: float | None = None) -> dict[str, Any]:
        """
        Listen to the alert stream for a short window and return the alerts it sent.

        ``/ISAPI/Event/notification/alertStream`` is an open multipart stream that
        never completes. This read used to wait for the whole body with a 5 second
        timeout, so it always timed out and threw away what the device had already
        sent: both lab cameras sent their heartbeat 0.3 seconds in and the read
        returned no events (2026-12-09), so no alert ever reached FreeSDN from a real
        device. It now keeps what arrives within the window and parses each complete
        alert in it (each multipart part carries its own headers before the XML).

        Capped response size and chunk count so the endpoint can't be turned into a
        memory-pressure vector.
        """
        if not self._connected or not self._client:
            await self.connect()

        listen = self.EVENT_STATE_WINDOW_S if window is None else window
        max_total = self._MAX_EVENT_STATE_CHUNKS * self._MAX_EVENT_STATE_CHUNK_BYTES
        url = urljoin(self.base_url, "/ISAPI/Event/notification/alertStream")
        body = bytearray()
        try:
            async with self._http.stream(
                "GET", url, timeout=httpx.Timeout(10.0, read=listen)
            ) as response:
                if response.status_code != 200:
                    return {"error": f"HTTP {response.status_code}"}
                # The end of the window, or a quiet stream for as long: what arrived
                # so far is the answer.
                with contextlib.suppress(TimeoutError, httpx.ReadTimeout):
                    async with asyncio.timeout(listen):
                        async for chunk in response.aiter_bytes():
                            body += chunk
                            if len(body) >= max_total:
                                break
        except httpx.TimeoutException:
            # No answer at all within the window: nothing was heard.
            return {"events": []}
        except Exception as exc:
            logger.error("Failed to get event state: %s", exc)
            return {"error": "Device communication error"}
        text = bytes(body[:max_total]).decode("utf-8", errors="replace")
        return {"events": self._parse_alert_stream(text)}

    @classmethod
    def _parse_alert_stream(cls, text: str) -> list[dict[str, Any]]:
        """Every complete ``EventNotificationAlert`` in what the stream sent, at most
        ``_MAX_EVENT_STATE_ALERTS`` of them; a part cut off by the end of the window,
        an oversize one or one that does not parse is skipped."""
        events: list[dict[str, Any]] = []
        for seen, match in enumerate(_ALERT_ELEMENT_RE.finditer(text)):
            if seen >= cls._MAX_EVENT_STATE_ALERTS:
                logger.warning(
                    "get_event_state: reached the cap of %d alerts, truncating",
                    cls._MAX_EVENT_STATE_ALERTS,
                )
                break
            xml = match.group(0)
            if len(xml) > cls._MAX_EVENT_STATE_CHUNK_BYTES:
                logger.warning(
                    "get_event_state: chunk exceeds %d bytes, skipping",
                    cls._MAX_EVENT_STATE_CHUNK_BYTES,
                )
                continue
            root = _parse_xml(xml)
            if root is not None and _strip_ns(root.tag) == "EventNotificationAlert":
                events.append(cls._parse_alert(root))
        return events

    @staticmethod
    def _parse_alert(alert_el: ET.Element) -> dict[str, Any]:
        """Parse a single ``<EventNotificationAlert>`` into a dict."""
        # Best-effort object/target classification (AcuSense / DeepinMind smart
        # events nest it as <detectionTarget>/<targetType>/<objectType>, often
        # under DetectionRegionList). Absent on basic motion/tamper events — left
        # empty then. Captured so Person/Vehicle filtering works WHEN the NVR
        # actually classifies, without fabricating it when it doesn't.
        target_type = ""
        for el in alert_el.iter():
            if _strip_ns(el.tag).lower() in ("detectiontarget", "targettype", "objecttype"):
                val = (el.text or "").strip().lower()
                if val:
                    target_type = val
                    break
        return {
            "event_type": _findtext(alert_el, "eventType", ""),
            "event_state": _findtext(alert_el, "eventState", ""),
            "event_description": _findtext(alert_el, "eventDescription", ""),
            "channel_id": _safe_int(_findtext(alert_el, "channelID")),
            "date_time": _findtext(alert_el, "dateTime", ""),
            "active_post_count": _safe_int(_findtext(alert_el, "activePostCount")),
            "target_type": target_type,
        }

    # =========================================================================
    # Image Settings
    # =========================================================================

    async def get_image_settings(
        self,
        device_id: str = "",
        channel: int | None = None,
    ) -> dict[str, Any]:
        """
        Get image settings (brightness, contrast, saturation, sharpness, etc.)
        via ``/ISAPI/Image/channels/{ch}``.
        """
        if not self._connected or not self._client:
            await self.connect()

        # channel validation guards URL interpolation.
        ch = _validate_channel(channel or self._channel)
        url = urljoin(self.base_url, f"/ISAPI/Image/channels/{ch}")

        try:
            resp = await self._http.get(url, timeout=10.0)
            if resp.status_code != 200:
                return _isapi_read_error(resp)

            root = _parse_xml(resp.text)
            if root is None:
                return {"error": "Invalid XML"}

            # What the camera does not report is None, never a made-up default: the
            # nested values below always read as their defaults (see _find), and a
            # missing level read as 50. Each value is looked for under the names this
            # adapter used and under ISAPI's own (WDR/mode, BLC, NoiseReduce,
            # Sharpness/SharpnessLevel); a lab camera decides which models use which.
            def text(*paths: str) -> str | None:
                for p in paths:
                    el = _find(root, p)
                    if el is not None and el.text and el.text.strip():
                        return el.text.strip()
                return None

            def level(*paths: str) -> int | None:
                value = text(*paths)
                return int(value) if value is not None and value.isdigit() else None

            wdr = text("WDR/enabled")
            wdr_mode = text("WDR/mode")
            blc = text("BLC/enabled")
            return {
                "brightness": level("Color/brightnessLevel"),
                "contrast": level("Color/contrastLevel"),
                "saturation": level("Color/saturationLevel"),
                "sharpness": level("Color/sharpnessLevel", "Sharpness/SharpnessLevel"),
                "hue": level("Color/hueLevel"),
                "wdr_enabled": (
                    wdr.lower() == "true"
                    if wdr is not None
                    else {"open": True, "close": False}.get(wdr_mode or "")
                ),
                "wdr_mode": _wdr_mode(wdr, wdr_mode),
                "wdr_level": level("WDR/WDRLevel"),
                "noise_reduce_mode": text("noiseReduce/noiseReduceMode", "NoiseReduce/mode"),
                "noise_reduce_level": level(
                    "noiseReduce/NormalNoiseReduceLevel", "NoiseReduce/GeneralMode/generalLevel"
                ),
                "ir_cut_filter_type": text("IrcutFilter/IrcutFilterType"),
                "exposure_mode": text("Exposure/ExposureType"),
                "backlight_mode": text("BacklightCompensation/BacklightCompensationMode")
                or (text("BLC/BLCMode") if blc == "true" else "close" if blc == "false" else None),
            }
        except Exception as exc:
            logger.error("get_image_settings failed: %s", exc)
            return {"error": "Device communication error"}

    async def set_image_settings(
        self,
        settings: dict[str, Any],
        device_id: str = "",
        channel: int | None = None,
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        """
        Update image settings via PUT ``/ISAPI/Image/channels/{ch}``.

        write — gated; channel validated.

        Accepts a dict with keys like ``brightness``, ``contrast``,
        ``saturation``, ``sharpness``, ``hue`` (values 0-100).
        """
        _enforce_read_only(force=force, action="set image settings")
        wdr_mode = settings.get("wdr_mode")
        if wdr_mode is not None:
            wdr_mode = str(wdr_mode).strip().lower()
            if wdr_mode not in _WDR_MODES:
                raise ValueError("wdr_mode must be open, close or auto")
        if not self._connected or not self._client:
            await self.connect()

        ch = _validate_channel(channel or self._channel)
        url = urljoin(self.base_url, f"/ISAPI/Image/channels/{ch}")

        try:
            resp = await self._http.get(url, timeout=10.0)
            if resp.status_code != 200:
                return {"success": False, "error": f"HTTP {resp.status_code}"}
            root = _parse_xml(resp.text)
            if root is None:
                return {"success": False, "error": "Invalid XML"}

            # Only the levels given are sent: a level left out used to be sent as 50, so
            # changing one slider reset the other four on the camera, and a rollback from
            # a capture that lacked one failed outright.
            given = {
                key: max(0, min(100, int(settings[key])))
                for key in _IMAGE_LEVEL_TAGS
                if settings.get(key) is not None
            }
            if not given and wdr_mode is None:
                return {"success": True, "unchanged": True}

            # Each level goes where the read finds it, and every document is read and
            # checked before the first PUT, so a level the camera lacks changes nothing.
            # The lab cameras (2026-12-09) keep only brightness, contrast and saturation
            # in Color and sharpness in their own Sharpness document; FreeSDN put
            # sharpnessLevel and hueLevel in Color, and the camera answered 200 and kept
            # its sharpness.
            color = _find(root, "Color")
            in_color = {_strip_ns(child.tag) for child in color} if color is not None else set()
            levels: dict[str, str] = {}
            sharpness_doc: ET.Element | None = None
            sharpness_path = f"/ISAPI/Image/channels/{ch}/sharpness"
            for key, value in given.items():
                tag = _IMAGE_LEVEL_TAGS[key]
                if tag in in_color:
                    levels[tag] = str(value)
                elif key == "sharpness" and _find(root, "Sharpness/SharpnessLevel") is not None:
                    sharpness_doc = await self._isapi_document(sharpness_path)
                    if _find(sharpness_doc, "SharpnessLevel") is None:
                        return {"success": False, "error": "the camera reports no sharpness level"}
                    _set_isapi_text(sharpness_doc, "SharpnessLevel", str(value))
                else:
                    return {
                        "success": False,
                        "error": f"this camera has no {key} setting",
                        "unsupported": key,
                    }
            wdr_doc: ET.Element | None = None
            if wdr_mode is not None:
                wdr_doc, refusal = await self._wdr_document(ch, wdr_mode)
                if wdr_doc is None:
                    return {"success": False, "error": refusal, "unsupported": "wdr_mode"}

            # The levels go in the camera's own Color document, read before any PUT.
            # The newer lab camera (DS-2CD2787G3T, V5.8.40; 2026-12-09) refuses a partial
            # ImageChannel with 500 deviceError and takes its Color document; the older
            # one takes both. A camera with no Color document gets the partial one.
            color_path = f"/ISAPI/Image/channels/{ch}/color"
            color_doc: ET.Element | None = None
            if levels:
                try:
                    color_doc = await self._isapi_document(color_path)
                except AdapterError:
                    color_doc = None
                if color_doc is not None and any(_find(color_doc, t) is None for t in levels):
                    color_doc = None  # not the Color the image document showed
            result: dict[str, Any] = {"success": True}
            if color_doc is not None:
                for tag, level_text in levels.items():
                    _set_isapi_text(color_doc, tag, level_text)
                await self._put_isapi_document(color_path, color_doc, context="set_image_settings")
            elif levels:
                body = "".join(f"<{tag}>{value}</{tag}>\n" for tag, value in levels.items())
                xml_body = f"""<?xml version="1.0" encoding="UTF-8"?>
<ImageChannel xmlns="http://www.hikvision.com/ver20/XMLSchema">
<id>{int(ch)}</id>
<Color>
{body}</Color>
</ImageChannel>"""

                put_resp = await self._http.put(
                    url,
                    content=xml_body,
                    headers={"Content-Type": "application/xml"},
                    timeout=10.0,
                )
                result = _isapi_write_result(put_resp, context="set_image_settings")
                if not result.get("success"):
                    return result
            if sharpness_doc is not None:
                await self._put_isapi_document(
                    sharpness_path, sharpness_doc, context="set_image_settings"
                )
            if wdr_doc is not None:
                await self._put_isapi_document(
                    f"/ISAPI/Image/channels/{ch}/WDR", wdr_doc, context="set_image_settings"
                )
            return result
        except AdapterError as exc:
            # The camera's own refusal (``_put_isapi_document``), without credentials.
            logger.warning("set_image_settings refused: %s", exc)
            return {"success": False, "error": exception_text(exc)}
        except Exception as exc:
            logger.error("set_image_settings failed: %s", exc)
            return {"success": False, "error": "Device configuration update failed"}

    async def _wdr_document(self, channel: int, mode: str) -> tuple[ET.Element | None, str]:
        """The camera's own ``WDR`` document set to on, off or automatic, not yet sent:
        ISAPI's ``mode`` where the camera has one, else ``enabled``, which has no
        automatic. ``(None, why)`` when the camera cannot take the mode."""
        doc = await self._isapi_document(f"/ISAPI/Image/channels/{channel}/WDR")
        if _find(doc, "mode") is not None:
            _set_isapi_text(doc, "mode", mode)
        elif _find(doc, "enabled") is not None:
            if mode == "auto":
                return None, "this camera's WDR has no automatic mode"
            _set_isapi_text(doc, "enabled", "true" if mode == "open" else "false")
        else:
            return None, "the camera reports no WDR setting"
        return doc, ""

    # =========================================================================
    # OSD (On-Screen Display) Settings
    # =========================================================================

    async def get_osd_settings(
        self,
        device_id: str = "",
        channel: int | None = None,
    ) -> dict[str, Any]:
        """
        Get OSD overlay settings via ``/ISAPI/System/Video/inputs/channels/{ch}/overlays``.
        """
        if not self._connected or not self._client:
            await self.connect()

        ch = _validate_channel(channel or self._channel)
        url = urljoin(
            self.base_url,
            f"/ISAPI/System/Video/inputs/channels/{ch}/overlays",
        )

        try:
            resp = await self._http.get(url, timeout=10.0)
            if resp.status_code != 200:
                return _isapi_read_error(resp)

            root = _parse_xml(resp.text)
            if root is None:
                return {"error": "Invalid XML"}

            # Channel name OSD
            chan_name = _find(root, "channelNameOverlay")
            # Date/time OSD
            datetime_overlay = _find(root, "DateTimeOverlay")

            return {
                "channel_name_enabled": (
                    _findtext(chan_name, "enabled", "true").lower() == "true"
                    if chan_name is not None
                    else True
                ),
                "channel_name": _findtext(chan_name, "channelName", "") if chan_name else "",
                "datetime_enabled": (
                    _findtext(datetime_overlay, "enabled", "true").lower() == "true"
                    if datetime_overlay is not None
                    else True
                ),
                "datetime_format": (
                    _findtext(datetime_overlay, "dateStyle", "") if datetime_overlay else ""
                ),
            }
        except Exception as exc:
            logger.error("get_osd_settings failed: %s", exc)
            return {"error": "Device communication error"}

    # =========================================================================
    # Storage Management
    # =========================================================================

    async def get_storage_info(self) -> dict[str, Any]:
        """
        Query NVR HDD storage via multiple ISAPI endpoints for maximum detail.

        Fetches from:
        - ``/ISAPI/ContentMgmt/Storage`` — capacity, free space, status, type
        - ``/ISAPI/ContentMgmt/Storage/hdd/{id}/SMARTTest/status`` — S.M.A.R.T. health per disk
        - ``/ISAPI/System/Storage/hdd`` — extended info (model, serial, firmware, temperature)

        Returns a normalised dict with per-disk details including SMART health,
        temperature, model number, serial number, and power-on hours.
        """
        if not self._connected or not self._client:
            await self.connect()

        try:
            # ── 1. Primary storage info ──────────────────────────────────
            url = urljoin(self.base_url, "/ISAPI/ContentMgmt/Storage")
            response = await self._http.get(url, timeout=10.0)

            if response.status_code != 200:
                return _isapi_read_error(response)

            root = _parse_xml(response.text)
            if root is None:
                return {"error": "Invalid XML"}

            disks: list[dict[str, Any]] = []

            # May be wrapped in <storage> → <hddList> → <hdd>, or just <hdd> children
            hdd_list_el = _list_in(root, "hddList")
            for hdd_el in _findall(hdd_list_el, "hdd"):
                d: dict[str, Any] = {
                    "id": _disk_id(hdd_el),
                    "name": _findtext(hdd_el, "hddName", ""),
                    "capacity_mb": _safe_int(_findtext(hdd_el, "capacity")),
                    "free_mb": _safe_int(_findtext(hdd_el, "freeSpace")),
                    "status": _findtext(hdd_el, "status", "unknown"),
                    "hdd_type": _findtext(hdd_el, "hddType", ""),
                    "property": _findtext(hdd_el, "property", ""),
                    # Extended fields — populated below
                    "smart_status": None,
                    "temperature_c": None,
                    "power_on_hours": None,
                    "model": None,
                    "serial_number": None,
                    "firmware": None,
                    "smart_attributes": [],
                }
                disks.append(d)

            # ── 2. Extended HDD info (model, serial, firmware, temp) ─────
            await self._enrich_hdd_system_info(disks)

            # ── 3. S.M.A.R.T. health per disk ───────────────────────────
            await self._enrich_smart_status(disks)

            # ── Aggregate totals ─────────────────────────────────────────
            total_mb = sum(d["capacity_mb"] for d in disks)
            free_mb = sum(d["free_mb"] for d in disks)
            used_mb = total_mb - free_mb

            total_gb = round(total_mb / 1024, 1) if total_mb else 0.0
            free_gb = round(free_mb / 1024, 1) if free_mb else 0.0
            used_gb = round(used_mb / 1024, 1) if used_mb else 0.0
            pct = round((used_mb / total_mb) * 100, 1) if total_mb else 0.0

            # A disk the recorder says nothing about is in neither count.
            health = [_disk_health(d) for d in disks]
            healthy, unhealthy = health.count(True), health.count(False)

            return {
                "total_gb": total_gb,
                "used_gb": used_gb,
                "free_gb": free_gb,
                "percent_used": pct,
                "disk_count": len(disks),
                "healthy_count": healthy,
                "unhealthy_count": unhealthy,
                "disks": disks,
            }
        except Exception as exc:
            logger.error("Failed to get storage info: %s", exc)
            return {"error": "Device communication error"}

    async def _enrich_hdd_system_info(self, disks: list[dict[str, Any]]) -> None:
        """
        Fetch extended HDD details from ``/ISAPI/System/Storage/hdd``.

        Hikvision NVRs expose per-HDD metadata here including model name,
        serial number, firmware version, and optionally temperature.
        Falls back silently if the endpoint is unavailable.
        """
        try:
            url = urljoin(self.base_url, "/ISAPI/System/Storage/hdd")
            response = await self._http.get(url, timeout=8.0)
            if response.status_code != 200:
                return

            root = _parse_xml(response.text)
            if root is None:
                return

            # Build lookup by HDD id
            disk_map = {d["id"]: d for d in disks if d["id"] is not None}

            hdd_list_el = _list_in(root, "hddList")
            for hdd_el in _findall(hdd_list_el, "hdd"):
                hdd_id = _disk_id(hdd_el)
                disk = disk_map.get(hdd_id) if hdd_id is not None else None
                if not disk:
                    continue

                # Model / serial / firmware — various possible tag names
                for tag, key in [
                    ("hddName", "_sys_name"),
                    ("model", "model"),
                    ("modelName", "model"),
                    ("serialNumber", "serial_number"),
                    ("serial", "serial_number"),
                    ("firmwareVersion", "firmware"),
                    ("firmware", "firmware"),
                ]:
                    val = _findtext(hdd_el, tag, "")
                    if val and not disk.get(key):
                        disk[key] = val

                # Temperature — may be nested in <smartInfo> or direct
                temp_val = _findtext(hdd_el, "temperature", "")
                if not temp_val:
                    smart_el = _find_first(hdd_el, "smartInfo", "SMARTInfo")
                    if smart_el is not None:
                        temp_val = _findtext(smart_el, "temperature", "")
                if temp_val:
                    disk["temperature_c"] = _safe_int(temp_val)

                # Power-on hours — sometimes available directly
                poh = _findtext(hdd_el, "powerOnHours", "") or _findtext(hdd_el, "runningTime", "")
                if poh:
                    disk["power_on_hours"] = _safe_int(poh)

                # Capacity in bytes (more accurate than MB from ContentMgmt)
                cap_bytes = _findtext(hdd_el, "capacityBytes", "")
                if cap_bytes:
                    disk["capacity_bytes"] = _safe_int(cap_bytes)

        except Exception as exc:
            logger.debug("Extended HDD info unavailable: %s", exc)

    async def _enrich_smart_status(self, disks: list[dict[str, Any]]) -> None:
        """
        Fetch S.M.A.R.T. health for each disk from
        ``/ISAPI/ContentMgmt/Storage/hdd/{id}/SMARTTest/status``.

        Populates ``smart_status`` and ``smart_attributes`` on each disk dict.
        Uses concurrent requests for speed. Falls back silently per-disk.
        """

        async def _fetch_smart(disk: dict[str, Any]) -> None:
            hdd_id = disk["id"]
            try:
                url = urljoin(
                    self.base_url,
                    f"/ISAPI/ContentMgmt/Storage/hdd/{hdd_id}/SMARTTest/status",
                )
                resp = await self._http.get(url, timeout=8.0)
                if resp.status_code != 200:
                    return

                root = _parse_xml(resp.text)
                if root is None:
                    return

                # Overall SMART status
                overall = _findtext(root, "status", "") or _findtext(root, "testResult", "")
                if overall:
                    disk["smart_status"] = overall.lower()

                # Temperature from SMART (fallback if not already set)
                temp = _findtext(root, "temperature", "")
                if temp and not disk.get("temperature_c"):
                    disk["temperature_c"] = _safe_int(temp)

                # Power-on hours from SMART (fallback)
                poh = _findtext(root, "powerOnHours", "") or _findtext(root, "runTime", "")
                if poh and not disk.get("power_on_hours"):
                    disk["power_on_hours"] = _safe_int(poh)

                # Self-test progress
                progress = _findtext(root, "selfTestPercent", "") or _findtext(root, "percent", "")
                if progress:
                    disk["smart_self_test_percent"] = _safe_int(progress)

                # Parse S.M.A.R.T. attribute list if present
                attrs: list[dict[str, Any]] = []
                attr_list_el = _find_first(
                    root, "SMARTAttributeList", "smartAttributeList", "attributeList"
                )
                if attr_list_el is not None:
                    for attr_el in list(attr_list_el):
                        attr: dict[str, Any] = {
                            "id": _safe_int(
                                _findtext(attr_el, "id") or _findtext(attr_el, "attributeID")
                            ),
                            "name": _findtext(attr_el, "name")
                            or _findtext(attr_el, "attributeName", ""),
                            "current": _safe_int(
                                _findtext(attr_el, "current") or _findtext(attr_el, "currentValue")
                            ),
                            "worst": _safe_int(
                                _findtext(attr_el, "worst") or _findtext(attr_el, "worstValue")
                            ),
                            "threshold": _safe_int(
                                _findtext(attr_el, "threshold")
                                or _findtext(attr_el, "thresholdValue")
                            ),
                            "raw_value": _findtext(attr_el, "rawValue", "")
                            or _findtext(attr_el, "raw", ""),
                            "status": _findtext(attr_el, "statusString", "")
                            or _findtext(attr_el, "status", ""),
                        }
                        if attr["id"] or attr["name"]:
                            attrs.append(attr)
                if attrs:
                    disk["smart_attributes"] = attrs
            except Exception as exc:
                logger.debug("SMART status for HDD %s unavailable: %s", hdd_id, exc)

        # Fetch SMART for all disks concurrently (it is asked for by the disk's id)
        await asyncio.gather(
            *[_fetch_smart(d) for d in disks if d["id"] is not None], return_exceptions=True
        )

    # =========================================================================
    # Motion Detection
    # =========================================================================

    async def get_motion_detection(self, channel: int = 1) -> dict[str, Any]:
        """
        Read motion detection config from
        ``/ISAPI/System/Video/inputs/channels/{ch}/motionDetection``.
        """
        if not self._connected or not self._client:
            await self.connect()
        channel = _validate_channel(channel)
        try:
            url = urljoin(
                self.base_url,
                f"/ISAPI/System/Video/inputs/channels/{channel}/motionDetection",
            )
            resp = await self._http.get(url, timeout=10.0)
            if resp.status_code != 200:
                return _isapi_read_error(resp)
            root = _parse_xml(resp.text)
            if root is None:
                return {"error": "Invalid XML"}
            enabled = _findtext(root, "enabled", "false").lower() == "true"
            level_el = _find_first(root, *_MOTION_SENSITIVITY_PATHS)
            level_text = (level_el.text or "").strip() if level_el is not None else ""
            # None: the camera reports no level (not a made-up 50).
            sensitivity = int(level_text) if level_text.isdigit() else None
            # Grid layout (22×18 or 32×24 cells → bitstring)
            grid_el = _find_first(root, *_MOTION_GRID_PATHS)
            grid_map = (grid_el.text or "").strip() if grid_el is not None else ""
            return {
                "enabled": enabled,
                "sensitivity_level": sensitivity,
                "grid_map": grid_map,
            }
        except Exception as exc:
            logger.error("get_motion_detection failed: %s", exc)
            return {"error": "Device communication error"}

    async def set_motion_detection(
        self,
        config: dict[str, Any],
        channel: int = 1,
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        """
        Write motion detection config to
        ``/ISAPI/System/Video/inputs/channels/{ch}/motionDetection``.

        write — gated; channel validated.

        *config* keys: ``enabled`` (bool), ``sensitivity_level`` (0-100),
        ``grid_map`` (hex bitstring).
        """
        _enforce_read_only(force=force, action="set motion detection")
        if not self._connected or not self._client:
            await self.connect()
        channel = _validate_channel(channel)
        try:
            # Read existing XML first so we only overwrite the fields we want
            url = urljoin(
                self.base_url,
                f"/ISAPI/System/Video/inputs/channels/{channel}/motionDetection",
            )
            resp = await self._http.get(url, timeout=10.0)
            if resp.status_code != 200:
                return {"success": False, "error": f"HTTP {resp.status_code}"}
            root = _parse_xml(resp.text)
            if root is None:
                return {"success": False, "error": "Invalid XML"}

            # Patch fields. A field the camera's document lacks is refused, not left
            # out: the unchanged document came back 200 and the write read as done.
            targets: list[tuple[ET.Element, str]] = []
            if "enabled" in config:
                el = _find(root, "enabled")
                if el is None:
                    return {"success": False, "error": "the camera reports no motion switch"}
                targets.append((el, "true" if config["enabled"] else "false"))
            if config.get("sensitivity_level") is not None:
                el = _find_first(root, *_MOTION_SENSITIVITY_PATHS)
                if el is None:
                    return {
                        "success": False,
                        "error": "the camera reports no motion sensitivity",
                        "unsupported": "sensitivity_level",
                    }
                level = max(0, min(100, int(config["sensitivity_level"])))
                targets.append((el, str(level)))
            if config.get("grid_map"):
                grid_val = str(config["grid_map"])
                el = _find_first(root, *_MOTION_GRID_PATHS)
                if el is None or not re.fullmatch(r"[0-9a-fA-F]+", grid_val):
                    return {
                        "success": False,
                        "error": "the camera reports no motion grid, or the grid is not hex",
                        "unsupported": "grid_map",
                    }
                targets.append((el, grid_val))
            for el, text in targets:
                el.text = text

            xml_body = _serialize_isapi(root)
            put_resp = await self._http.put(
                url,
                content=xml_body,
                headers={"Content-Type": "application/xml"},
                timeout=10.0,
            )
            return _isapi_write_result(put_resp, context="set_motion_detection")
        except Exception as exc:
            logger.error("set_motion_detection failed: %s", exc)
            return {"success": False, "error": "Failed to update motion detection settings"}

    # =========================================================================
    # Privacy Mask
    # =========================================================================

    async def get_privacy_masks(self, channel: int = 1) -> dict[str, Any]:
        """
        Read privacy mask regions from
        ``/ISAPI/System/Video/inputs/channels/{ch}/privacyMask``.
        """
        if not self._connected or not self._client:
            await self.connect()
        channel = _validate_channel(channel)
        try:
            url = urljoin(
                self.base_url,
                f"/ISAPI/System/Video/inputs/channels/{channel}/privacyMask",
            )
            resp = await self._http.get(url, timeout=10.0)
            if resp.status_code != 200:
                return _isapi_read_error(resp)
            root = _parse_xml(resp.text)
            if root is None:
                return {"error": "Invalid XML"}
            enabled = _findtext(root, "enabled", "false").lower() == "true"
            sw, sh = _normalized_screen(root)
            regions: list[dict[str, Any]] = []
            region_list = _list_in(root, "PrivacyMaskRegionList")
            for region_el in _findall(region_list, "PrivacyMaskRegion"):
                rid = _safe_int(_findtext(region_el, "id", "0"))
                region_enabled = _findtext(region_el, "enabled", "true").lower() == "true"
                # Scale device coords → fixed 0–10000 editor space.
                rect_el = _list_in(region_el, "RegionCoordinatesList")
                coords = []
                for pt in _findall(rect_el, "RegionCoordinates"):
                    x = _safe_int(_findtext(pt, "positionX", "0"))
                    y = _safe_int(_findtext(pt, "positionY", "0"))
                    coords.append({"x": _scale_up(x, sw), "y": _scale_up(y, sh)})
                regions.append({"id": rid, "enabled": region_enabled, "coordinates": coords})
            return {"enabled": enabled, "regions": regions}
        except Exception as exc:
            logger.error("get_privacy_masks failed: %s", exc)
            return {"error": "Device communication error"}

    async def set_privacy_masks(
        self,
        config: dict[str, Any],
        channel: int = 1,
        *,
        force: bool = False,
        undo: bool = False,
    ) -> dict[str, Any]:
        """
        Write privacy mask config.  *config* keys: ``enabled``,
        ``regions`` (list of ``{id, enabled, coordinates: [{x,y}…]}``)

        ``undo``: *config* is what the camera held before a save, so it is written back as
        it is, also with fewer points than a save may have.

        write — gated; channel validated.
        """
        _enforce_read_only(force=force, action="set privacy masks")
        if not self._connected or not self._client:
            await self.connect()
        channel = _validate_channel(channel)
        # Serialise GET-modify-PUT per (host, channel) so two concurrent edits to
        # the same channel can't clobber each other (cf. set_recording_schedule).
        lock = _channel_lock(self.host, channel)
        await lock.acquire()
        try:
            url = urljoin(
                self.base_url,
                f"/ISAPI/System/Video/inputs/channels/{channel}/privacyMask",
            )
            resp = await self._http.get(url, timeout=10.0)
            if resp.status_code != 200:
                return {"success": False, "error": f"HTTP {resp.status_code}"}
            root = _parse_xml(resp.text)
            if root is None:
                return {"success": False, "error": "Invalid XML"}

            sw, sh = _normalized_screen(root)

            if "enabled" in config:
                el = _find(root, "enabled")
                if el is not None:
                    el.text = "true" if config["enabled"] else "false"

            # Patch privacy regions (nested under <PrivacyMaskRegionList>).
            if "regions" in config and config["regions"]:
                existing_regions = _findall(
                    _list_in(root, "PrivacyMaskRegionList"), "PrivacyMaskRegion"
                )
                region_map = {}
                for r_el in existing_regions:
                    rid = _safe_int(_findtext(r_el, "id", "0"))
                    region_map[rid] = r_el

                refusal = _unknown_id_refusal("privacy mask", config["regions"], region_map)
                if refusal is None and not undo:
                    refusal = _too_few_points_refusal(
                        "Privacy mask", _MASK_POINTS, config["regions"], region_map
                    )
                if refusal is not None:
                    return refusal

                for region_data in config["regions"]:
                    r_el = region_map[region_data["id"]]

                    # Patch enabled flag for region
                    if "enabled" in region_data:
                        en_el = _find(r_el, "enabled")
                        if en_el is not None:
                            en_el.text = "true" if region_data["enabled"] else "false"

                    # Patch region coordinates: an empty list clears them
                    coords = region_data.get("coordinates")
                    if coords is not None:
                        coord_list_el = _list_in(r_el, "RegionCoordinatesList")
                        # Remove existing coordinate children
                        for old_pt in _findall(coord_list_el, "RegionCoordinates"):
                            coord_list_el.remove(old_pt)
                        # Add new coordinate elements
                        for pt in coords:
                            pt_el = ET.SubElement(coord_list_el, "RegionCoordinates")
                            px = ET.SubElement(pt_el, "positionX")
                            px.text = str(_scale_down(int(pt.get("x", 0)), sw))
                            py = ET.SubElement(pt_el, "positionY")
                            py.text = str(_scale_down(int(pt.get("y", 0)), sh))

            xml_body = _serialize_isapi(root)
            put_resp = await self._http.put(
                url,
                content=xml_body,
                headers={"Content-Type": "application/xml"},
                timeout=10.0,
            )
            return _isapi_write_result(put_resp, context="set_privacy_masks")
        except Exception as exc:
            logger.error("set_privacy_masks failed: %s", exc)
            return {"success": False, "error": "Device configuration update failed"}
        finally:
            lock.release()

    # =========================================================================
    # Line Crossing Detection
    # =========================================================================

    async def get_line_crossing(self, channel: int = 1) -> dict[str, Any]:
        """
        Read line-crossing detection rules from
        ``/ISAPI/Smart/LineDetection/{ch}``.
        """
        if not self._connected or not self._client:
            await self.connect()
        channel = _validate_channel(channel)
        try:
            url = urljoin(self.base_url, f"/ISAPI/Smart/LineDetection/{channel}")
            resp = await self._http.get(url, timeout=10.0)
            if resp.status_code != 200:
                return _isapi_read_error(resp)
            root = _parse_xml(resp.text)
            if root is None:
                return {"error": "Invalid XML"}
            enabled = _findtext(root, "enabled", "false").lower() == "true"
            sw, sh = _normalized_screen(root)
            rules: list[dict[str, Any]] = []
            # LineItems are nested under <LineItemList> — _findall only matches
            # direct children, so look there (root-level returned nothing → the
            # editor saw zero slots even though the device exposes a fixed set).
            item_list = _list_in(root, "LineItemList")
            for rule_el in _findall(item_list, "LineItem"):
                rid = _safe_int(_findtext(rule_el, "id", "0"))
                rule_enabled = _findtext(rule_el, "enabled", "false").lower() == "true"
                sensitivity = _safe_int(_findtext(rule_el, "sensitivityLevel", "50"))
                direction = _findtext(rule_el, "directionSensitivity", "both")
                coords = []
                coord_list = _list_in(rule_el, "CoordinatesList")
                for pt in _findall(coord_list, "Coordinates"):
                    x = _safe_int(_findtext(pt, "positionX", "0"))
                    y = _safe_int(_findtext(pt, "positionY", "0"))
                    coords.append({"x": _scale_up(x, sw), "y": _scale_up(y, sh)})
                rules.append(
                    {
                        "id": rid,
                        "enabled": rule_enabled,
                        "sensitivity": sensitivity,
                        "direction": direction,
                        "coordinates": coords,
                    }
                )
            return {"enabled": enabled, "rules": rules}
        except Exception as exc:
            logger.error("get_line_crossing failed: %s", exc)
            return {"error": "Device communication error"}

    async def set_line_crossing(
        self,
        config: dict[str, Any],
        channel: int = 1,
        *,
        force: bool = False,
        undo: bool = False,
    ) -> dict[str, Any]:
        """
        Write line-crossing detection config.  *config* keys: ``enabled``,
        ``rules`` (list of ``{id, enabled, sensitivity, direction, coordinates}``)

        ``undo``: *config* is what the camera held before a save, so it is written back as
        it is, also with fewer points than a save may have.

        write — gated; channel validated.
        """
        _enforce_read_only(force=force, action="set line crossing")
        if not self._connected or not self._client:
            await self.connect()
        channel = _validate_channel(channel)
        # Serialise GET-modify-PUT per (host, channel) so two concurrent edits to
        # the same channel can't clobber each other (cf. set_recording_schedule).
        lock = _channel_lock(self.host, channel)
        await lock.acquire()
        try:
            url = urljoin(self.base_url, f"/ISAPI/Smart/LineDetection/{channel}")
            resp = await self._http.get(url, timeout=10.0)
            if resp.status_code != 200:
                return {"success": False, "error": f"HTTP {resp.status_code}"}
            root = _parse_xml(resp.text)
            if root is None:
                return {"success": False, "error": "Invalid XML"}

            sw, sh = _normalized_screen(root)

            if "enabled" in config:
                el = _find(root, "enabled")
                if el is not None:
                    el.text = "true" if config["enabled"] else "false"

            # Patch individual rules (LineItems live under <LineItemList>).
            if "rules" in config and config["rules"]:
                existing_rules = _findall(_list_in(root, "LineItemList"), "LineItem")
                rule_map = {}
                for r_el in existing_rules:
                    rid = _safe_int(_findtext(r_el, "id", "0"))
                    rule_map[rid] = r_el

                refusal = _unknown_id_refusal("line", config["rules"], rule_map)
                if refusal is None and not undo:
                    refusal = _too_few_points_refusal(
                        "Line", 2, config["rules"], rule_map, "Coordinates"
                    )
                if refusal is None and not undo:
                    refusal = _unknown_direction_refusal(config["rules"], rule_map)
                if refusal is not None:
                    return refusal

                for rule_data in config["rules"]:
                    rid = rule_data["id"]
                    r_el = rule_map[rid]

                    if "enabled" in rule_data:
                        en_el = _find(r_el, "enabled")
                        if en_el is not None:
                            en_el.text = "true" if rule_data["enabled"] else "false"

                    if "sensitivity" in rule_data:
                        sens_el = _find(r_el, "sensitivityLevel")
                        if sens_el is not None:
                            sens_el.text = str(max(0, min(100, int(rule_data["sensitivity"]))))

                    if rule_data.get("direction") is not None:
                        dir_el = _find(r_el, "directionSensitivity")
                        if dir_el is not None:
                            dir_el.text = str(rule_data["direction"])

                    # Patch line coordinates: an empty list clears them
                    coords = rule_data.get("coordinates")
                    if coords is not None:
                        coord_list_el = _list_in(r_el, "CoordinatesList")
                        for old_pt in _findall(coord_list_el, "Coordinates"):
                            coord_list_el.remove(old_pt)
                        for pt in coords[:2]:  # Lines have exactly 2 points
                            pt_el = ET.SubElement(coord_list_el, "Coordinates")
                            px = ET.SubElement(pt_el, "positionX")
                            px.text = str(_scale_down(int(pt.get("x", 0)), sw))
                            py = ET.SubElement(pt_el, "positionY")
                            py.text = str(_scale_down(int(pt.get("y", 0)), sh))

            xml_body = _serialize_isapi(root)
            put_resp = await self._http.put(
                url,
                content=xml_body,
                headers={"Content-Type": "application/xml"},
                timeout=10.0,
            )
            return _isapi_write_result(put_resp, context="set_line_crossing")
        except Exception as exc:
            logger.error("set_line_crossing failed: %s", exc)
            return {"success": False, "error": "Device configuration update failed"}
        finally:
            lock.release()

    # =========================================================================
    # Intrusion (Field) Detection
    # =========================================================================

    async def get_intrusion_detection(self, channel: int = 1) -> dict[str, Any]:
        """
        Read intrusion (field) detection rules from
        ``/ISAPI/Smart/FieldDetection/{ch}``.
        """
        if not self._connected or not self._client:
            await self.connect()
        channel = _validate_channel(channel)
        try:
            url = urljoin(self.base_url, f"/ISAPI/Smart/FieldDetection/{channel}")
            resp = await self._http.get(url, timeout=10.0)
            if resp.status_code != 200:
                return _isapi_read_error(resp)
            root = _parse_xml(resp.text)
            if root is None:
                return {"error": "Invalid XML"}
            enabled = _findtext(root, "enabled", "false").lower() == "true"
            sw, sh = _normalized_screen(root)
            rules: list[dict[str, Any]] = []
            region_list = _list_in(root, "FieldDetectionRegionList")
            for rule_el in _findall(region_list, "FieldDetectionRegion"):
                rid = _safe_int(_findtext(rule_el, "id", "0"))
                rule_enabled = _findtext(rule_el, "enabled", "false").lower() == "true"
                sensitivity = _safe_int(_findtext(rule_el, "sensitivityLevel", "50"))
                time_threshold = _safe_int(_findtext(rule_el, "timeThreshold", "0"))
                coords = []
                coord_list = _list_in(rule_el, "RegionCoordinatesList")
                for pt in _findall(coord_list, "RegionCoordinates"):
                    x = _safe_int(_findtext(pt, "positionX", "0"))
                    y = _safe_int(_findtext(pt, "positionY", "0"))
                    coords.append({"x": _scale_up(x, sw), "y": _scale_up(y, sh)})
                rules.append(
                    {
                        "id": rid,
                        "enabled": rule_enabled,
                        "sensitivity": sensitivity,
                        "time_threshold": time_threshold,
                        "coordinates": coords,
                    }
                )
            return {"enabled": enabled, "rules": rules}
        except Exception as exc:
            logger.error("get_intrusion_detection failed: %s", exc)
            return {"error": "Device communication error"}

    async def set_intrusion_detection(
        self,
        config: dict[str, Any],
        channel: int = 1,
        *,
        force: bool = False,
        undo: bool = False,
    ) -> dict[str, Any]:
        """
        Write intrusion (field) detection config.  *config* keys: ``enabled``,
        ``rules`` (list of ``{id, enabled, sensitivity, time_threshold, coordinates}``)

        ``undo``: *config* is what the camera held before a save, so it is written back as
        it is, also with fewer points than a save may have.

        write — gated; channel validated.
        """
        _enforce_read_only(force=force, action="set intrusion detection")
        if not self._connected or not self._client:
            await self.connect()
        channel = _validate_channel(channel)
        # Serialise GET-modify-PUT per (host, channel) so two concurrent edits to
        # the same channel can't clobber each other (cf. set_recording_schedule).
        lock = _channel_lock(self.host, channel)
        await lock.acquire()
        try:
            url = urljoin(self.base_url, f"/ISAPI/Smart/FieldDetection/{channel}")
            resp = await self._http.get(url, timeout=10.0)
            if resp.status_code != 200:
                return {"success": False, "error": f"HTTP {resp.status_code}"}
            root = _parse_xml(resp.text)
            if root is None:
                return {"success": False, "error": "Invalid XML"}

            sw, sh = _normalized_screen(root)

            if "enabled" in config:
                el = _find(root, "enabled")
                if el is not None:
                    el.text = "true" if config["enabled"] else "false"

            # Patch field-detection regions (nested under <FieldDetectionRegionList>).
            if "rules" in config and config["rules"]:
                existing_rules = _findall(
                    _list_in(root, "FieldDetectionRegionList"), "FieldDetectionRegion"
                )
                rule_map = {}
                for r_el in existing_rules:
                    rid = _safe_int(_findtext(r_el, "id", "0"))
                    rule_map[rid] = r_el

                refusal = _unknown_id_refusal("intrusion area", config["rules"], rule_map)
                if refusal is None and not undo:
                    refusal = _too_few_points_refusal(
                        "Intrusion area", 3, config["rules"], rule_map
                    )
                if refusal is not None:
                    return refusal

                for rule_data in config["rules"]:
                    r_el = rule_map[rule_data["id"]]

                    if "enabled" in rule_data:
                        en_el = _find(r_el, "enabled")
                        if en_el is not None:
                            en_el.text = "true" if rule_data["enabled"] else "false"

                    if "sensitivity" in rule_data:
                        sens_el = _find(r_el, "sensitivityLevel")
                        if sens_el is not None:
                            sens_el.text = str(max(0, min(100, int(rule_data["sensitivity"]))))

                    if "time_threshold" in rule_data:
                        tt_el = _find(r_el, "timeThreshold")
                        if tt_el is not None:
                            tt_el.text = str(max(0, min(10, int(rule_data["time_threshold"]))))

                    # Patch polygon coordinates: an empty list clears them
                    coords = rule_data.get("coordinates")
                    if coords is not None:
                        coord_list_el = _list_in(r_el, "RegionCoordinatesList")
                        for old_pt in _findall(coord_list_el, "RegionCoordinates"):
                            coord_list_el.remove(old_pt)
                        for pt in coords:
                            pt_el = ET.SubElement(coord_list_el, "RegionCoordinates")
                            px = ET.SubElement(pt_el, "positionX")
                            px.text = str(_scale_down(int(pt.get("x", 0)), sw))
                            py = ET.SubElement(pt_el, "positionY")
                            py.text = str(_scale_down(int(pt.get("y", 0)), sh))

            xml_body = _serialize_isapi(root)
            put_resp = await self._http.put(
                url,
                content=xml_body,
                headers={"Content-Type": "application/xml"},
                timeout=10.0,
            )
            return _isapi_write_result(put_resp, context="set_intrusion_detection")
        except Exception as exc:
            logger.error("set_intrusion_detection failed: %s", exc)
            return {"success": False, "error": "Device configuration update failed"}
        finally:
            lock.release()

    # =========================================================================
    # Recording Schedule
    # =========================================================================

    async def get_recording_schedule(self, channel: int = 1) -> dict[str, Any]:
        """
        Read the per-channel weekly recording schedule from
        ``/ISAPI/ContentMgmt/record/channels/{ch}/schedule``.
        """
        if not self._connected or not self._client:
            await self.connect()
        channel = _validate_channel(channel)
        try:
            url = urljoin(
                self.base_url,
                f"/ISAPI/ContentMgmt/record/channels/{channel}01/schedule",
            )
            resp = await self._http.get(url, timeout=10.0)
            if resp.status_code != 200:
                return _isapi_read_error(resp)
            root = _parse_xml(resp.text)
            if root is None:
                return {"error": "Invalid XML"}
            schedule_enabled = _findtext(root, "enabled", "false").lower() == "true"
            days: list[dict[str, Any]] = []
            for day_el in _findall(root, "ScheduleAction"):
                day_id = _safe_int(_findtext(day_el, "id", "0"))
                action_type = _findtext(day_el, "ScheduleActionType", "")
                time_blocks: list[dict[str, str]] = []
                for block_el in _findall(day_el, "TimeBlockList"):
                    for tb in _findall(block_el, "TimeBlock"):
                        begin = _findtext(tb, "beginTime", "")
                        end = _findtext(tb, "endTime", "")
                        rec_type = _findtext(tb, "recordType", "")
                        time_blocks.append(
                            {
                                "begin_time": begin,
                                "end_time": end,
                                "record_type": rec_type,
                            }
                        )
                days.append(
                    {
                        "id": day_id,
                        "action_type": action_type,
                        "time_blocks": time_blocks,
                    }
                )
            return {"enabled": schedule_enabled, "days": days}
        except Exception as exc:
            logger.error("get_recording_schedule failed: %s", exc)
            return {"error": "Device communication error"}

    async def set_recording_schedule(
        self,
        config: dict[str, Any],
        channel: int = 1,
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        """
        Write recording schedule config.  *config* keys: ``enabled``,
        ``days`` (list of ``{id, action_type, time_blocks: [{begin_time, end_time, record_type}]}``)

        write — gated; channel validated.
        the GET-then-PUT block is wrapped
        in a per-``(host, channel)`` asyncio.Lock so concurrent writes
        from two requests can't clobber each other's edits. Two
        different NVRs (or two different channels on the same NVR) do
        NOT contend.
        """
        _enforce_read_only(force=force, action="set recording schedule")
        if not self._connected or not self._client:
            await self.connect()
        channel = _validate_channel(channel)
        try:
            url = urljoin(
                self.base_url,
                f"/ISAPI/ContentMgmt/record/channels/{channel}01/schedule",
            )
            async with _channel_lock(self.host, channel):
                resp = await self._http.get(url, timeout=10.0)
                if resp.status_code != 200:
                    return {"success": False, "error": f"HTTP {resp.status_code}"}
                root = _parse_xml(resp.text)
                if root is None:
                    return {"success": False, "error": "Invalid XML"}

                if "enabled" in config:
                    el = _find(root, "enabled")
                    if el is not None:
                        el.text = "true" if config["enabled"] else "false"

                # Patch individual day schedule actions
                if "days" in config and config["days"]:
                    existing_days = _findall(root, "ScheduleAction")
                    day_map = {}
                    for d_el in existing_days:
                        did = _safe_int(_findtext(d_el, "id", "0"))
                        day_map[did] = d_el

                    refusal = _unknown_id_refusal("schedule day", config["days"], day_map)
                    if refusal is not None:
                        return refusal

                    for day_data in config["days"]:
                        d_el = day_map[day_data["id"]]

                        # Patch time blocks
                        time_blocks = day_data.get("time_blocks")
                        if time_blocks is not None:
                            tbl_el = _find(d_el, "TimeBlockList")
                            if tbl_el is not None:
                                # Remove existing TimeBlock children
                                for old_tb in _findall(tbl_el, "TimeBlock"):
                                    tbl_el.remove(old_tb)
                                # Add new time blocks
                                for tb in time_blocks:
                                    tb_el = ET.SubElement(tbl_el, "TimeBlock")
                                    bt = ET.SubElement(tb_el, "beginTime")
                                    bt.text = tb.get("begin_time", "00:00")
                                    et = ET.SubElement(tb_el, "endTime")
                                    et.text = tb.get("end_time", "23:59")
                                    rt = ET.SubElement(tb_el, "recordType")
                                    rt.text = tb.get("record_type", "continuous")

                xml_body = _serialize_isapi(root)
                put_resp = await self._http.put(
                    url,
                    content=xml_body,
                    headers={"Content-Type": "application/xml"},
                    timeout=10.0,
                )
                return _isapi_write_result(put_resp, context="set_recording_schedule")
        except Exception as exc:
            logger.error("set_recording_schedule failed: %s", exc)
            return {"success": False, "error": "Device configuration update failed"}

    # =========================================================================
    # Video Clip Export / Download
    # =========================================================================

    async def download_video_clip(
        self,
        playback_uri: str,
        start_time: str,
        end_time: str,
    ) -> bytes | None:
        """
        Download a video clip from the NVR via
        ``/ISAPI/ContentMgmt/download``.

        Returns raw bytes of the video file (MP4/AVI), or None on failure.
        For large clips, callers should stream this to disk in chunks.
        """
        if not self._connected or not self._client:
            await self.connect()
        try:
            from xml.sax.saxutils import escape as xml_escape

            # ContentMgmt/download matches the time window against the device's
            # LOCAL clock+offset (a literal Z/UTC silently returns NO MATCHES),
            # exactly like ContentMgmt/search. Convert UTC->device-local here so
            # this path is time-axis-consistent with search_recordings and the
            # watermarked export (the recorder clock's error included).
            # _search_window degrades gracefully (returns input unchanged) if
            # unparseable.
            clock = await self.recorder_clock()
            start_time, end_time = self._search_window(clock, start_time, end_time)

            url = urljoin(self.base_url, "/ISAPI/ContentMgmt/download")
            xml_body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<downloadRequest>"
                f"<playbackURI>{xml_escape(playback_uri)}</playbackURI>"
                f"<startTime>{xml_escape(start_time)}</startTime>"
                f"<endTime>{xml_escape(end_time)}</endTime>"
                "</downloadRequest>"
            )
            resp = await self._http.post(
                url,
                content=xml_body,
                headers={"Content-Type": "application/xml"},
                timeout=120.0,
            )
            if resp.status_code == 200:
                return resp.content
            logger.warning(
                "download_video_clip HTTP %d from %s",
                resp.status_code,
                self.host,
            )
            return None
        except Exception as exc:
            logger.error("download_video_clip failed: %s", exc)
            return None

    async def stream_video_clip(
        self,
        playback_uri: str,
        start_time: str,
        end_time: str,
    ) -> AsyncIterator[bytes]:
        """
        Async generator that yields video bytes in chunks.
        Use this for large clips to avoid loading entire file into RAM.

        the previous version
        held the shared ``self._http`` client open for the entire
        export, which (a) hogged the connection pool and (b) could
        block every other API call against the same NVR for the
        ~minutes a clip download takes. Spin up a one-off
        ``httpx.AsyncClient`` here and close it in ``finally`` so
        the shared client stays free for snapshot/PTZ traffic.

        Raises AdapterError when the recorder refuses the clip or sends nothing: a
        stream that only ended was a finished, empty clip to whoever read it (E1209).
        """
        if not self._connected or not self._client:
            await self.connect()
        from xml.sax.saxutils import escape as xml_escape

        # Convert UTC->device-local (see download_video_clip): the
        # ISAPI download window is matched against the NVR's local clock, so a
        # literal Z silently yields no footage on a non-UTC NVR. Moved by the
        # recorder clock's error like every recorded window.
        clock = await self.recorder_clock()
        start_time, end_time = self._search_window(clock, start_time, end_time)

        url = urljoin(self.base_url, "/ISAPI/ContentMgmt/download")
        xml_body = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            "<downloadRequest>"
            f"<playbackURI>{xml_escape(playback_uri)}</playbackURI>"
            f"<startTime>{xml_escape(start_time)}</startTime>"
            f"<endTime>{xml_escape(end_time)}</endTime>"
            "</downloadRequest>"
        )

        # Dedicated client — keeps the main pool unblocked.
        export_client = build_async_client(
            auth=self.auth,
            timeout=httpx.Timeout(600.0, connect=10.0),
            limits=httpx.Limits(max_connections=2, max_keepalive_connections=1),
        )
        try:
            async with export_client.stream(
                "POST",
                url,
                content=xml_body,
                headers={"Content-Type": "application/xml"},
            ) as resp:
                if resp.status_code != 200:
                    raise AdapterError(f"the recorder refused the export (HTTP {resp.status_code})")
                _MAX_STREAM_BYTES = 10 * 1024 * 1024 * 1024  # 10 GB safety cap
                _total = 0
                async for chunk in resp.aiter_bytes(chunk_size=65536):
                    _total += len(chunk)
                    if _total > _MAX_STREAM_BYTES:
                        # Raise, never return: a silent end looked like a
                        # complete clip, and a legal hold sealed it.
                        raise AdapterError(
                            f"the clip exceeded the {_MAX_STREAM_BYTES // 2**30} GiB "
                            "export limit and is incomplete"
                        )
                    yield chunk
                if not _total:
                    raise AdapterError("the recorder sent no footage for this time range")
        finally:
            await export_client.aclose()

    async def _recorded_rtsp_for_range(self, channel: int, start_iso: str, end_iso: str) -> str:
        """Credentialed recorded-track RTSP for an absolute UTC [start, end] window
        (moved by the recorder clock's error and converted to the NVR's local clock,
        like get_playback_rtsp_url)."""
        channel = _validate_channel(channel)
        clock = await self.recorder_clock()
        self._refuse_unrecorded(_aware_utc(start_iso), clock)
        first, last = clock.label_window(_aware_utc(start_iso), _aware_utc(end_iso))
        return self.get_playback_url_internal(
            channel=channel,
            start_time=first.strftime(_TRACK_TIME),
            end_time=last.strftime(_TRACK_TIME),
        )

    async def stream_clip_watermarked(
        self, channel: int, start_iso: str, end_iso: str, overlay_text: str = ""
    ) -> AsyncIterator[bytes]:
        """Export a recorded clip as MP4 with a burned-in chain-of-custody overlay
        (operator + export time), re-encoded via ffmpeg drawtext. Yields
        fragmented-MP4 bytes. The camera already burns in time + camera name; this
        adds the export provenance the camera can't know.
        """
        rtsp = await self._recorded_rtsp_for_range(channel, start_iso, end_iso)
        # Not the window's own length: over the night in which the clock is put back the
        # recorder is asked for more, and the export ran out of time (E1746).
        clock = await self.recorder_clock()
        window_s = clock.longest_answer(_aware_utc(start_iso), _aware_utc(end_iso)).total_seconds()
        # Sanitise for the drawtext filter — drop chars that break its parser.
        safe = re.sub(r"[:'\\%\n\r]", " ", overlay_text)[:120]
        # Alpine's font-dejavu path (backend/Dockerfile installs it); the Debian
        # path used before does not exist in the image.
        font = WATERMARK_FONT
        # Downscale to 720p: re-encoding a 4K-HEVC source at full res can't keep
        # up (the encoder stalls before emitting a frame). 720p libx264 ultrafast
        # sustains real-time, so the watermarked evidence copy is shareable and
        # fast; the full-res original is available via the no-watermark path.
        vf = (
            f"scale=-2:720,drawtext=fontfile={font}:text='{safe}':x=12:y=12:fontsize=16:"
            "fontcolor=white:box=1:boxcolor=black@0.5:boxborderw=6"
        )
        args = [
            "ffmpeg",
            "-hide_banner",
            "-loglevel",
            "error",
            # Bound a stalled RTSP source: the RTSP demuxer's socket timeout (us)
            # makes ffmpeg exit instead of blocking forever, which would leave
            # proc.stdout.read() (below) waiting with the ffmpeg child and its
            # sockets alive. FFmpeg 5 renamed it from -stimeout to -timeout, and
            # the RTSP demuxer has no -rw_timeout: FFmpeg 9 refuses to start
            # with either, so every watermarked export failed.
            "-rtsp_transport",
            "tcp",
            "-timeout",
            "15000000",
            "-i",
            "{source}",
            "-vf",
            vf,
            # Keep the recorder's timestamps. For MP4 FFmpeg's default is a
            # constant frame rate, which repeats the last frame across a gap in
            # the recording, so a clip with a hole would look complete to the
            # legal-hold coverage check (tasks/cameras.py).
            "-fps_mode",
            "vfr",
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-c:a",
            "aac",
            "-ac",
            "1",
            "-ar",
            "16000",
            "-movflags",
            "+frag_keyframe+empty_moov+default_base_moof",
            "-f",
            "mp4",
            "pipe:1",
        ]
        # FFmpeg reads go2rtc's login-free copy, once: go2rtc would start the window
        # again when the NVR ends it, and the export would never end, or hold some
        # footage twice. Once the NVR's stream ends, FFmpeg's input stops and the
        # socket timeout above ends the read.
        async with _through_go2rtc(rtsp, once=True) as source:
            args[args.index("{source}")] = source
            proc = await asyncio.create_subprocess_exec(
                *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL
            )
            try:
                assert proc.stdout is not None
                # Time spent waiting for FFmpeg (not for the reader of this export) is
                # bounded: twice what the recorder may send plus two minutes, whatever go2rtc
                # does.
                budget = 2 * window_s + EXPORT_WAIT_EXTRA_S
                loop = asyncio.get_running_loop()
                while True:
                    if budget <= 0:
                        raise AdapterError("Watermarked export did not end with its window")
                    began = loop.time()
                    try:
                        chunk = await asyncio.wait_for(proc.stdout.read(65536), timeout=budget)
                    except TimeoutError:
                        raise AdapterError(
                            "Watermarked export did not end with its window"
                        ) from None
                    budget -= loop.time() - began
                    if not chunk:
                        break
                    yield chunk
                # FFmpeg exits 0 when the recorder simply ends the stream early, so
                # a clean exit does not prove the clip is complete; the legal hold
                # also measures what it got (tasks/cameras.py). A non-zero exit is
                # at least a definite failure.
                if (returncode := await proc.wait()) != 0:
                    raise AdapterError(
                        f"Watermarked export failed (ffmpeg exit status {returncode})"
                    )
            finally:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                with contextlib.suppress(Exception):
                    await proc.wait()

    # =========================================================================
    # Camera Health / Bandwidth (Track Info)
    # =========================================================================

    async def get_channel_track_info(self, channel: int = 1) -> dict[str, Any]:
        """
        Read current stream track info (bitrate, codec, resolution) from
        ``/ISAPI/Streaming/channels/{ch}01/trackinfo``.
        """
        if not self._connected or not self._client:
            await self.connect()
        channel = _validate_channel(channel)
        try:
            isapi_ch = channel * 100 + 1
            url = urljoin(
                self.base_url,
                f"/ISAPI/Streaming/channels/{isapi_ch}/trackinfo",
            )
            resp = await self._http.get(url, timeout=10.0)
            if resp.status_code != 200:
                return _isapi_read_error(resp)
            root = _parse_xml(resp.text)
            if root is None:
                return {"error": "Invalid XML"}
            tracks: list[dict[str, Any]] = []
            for track_el in _findall(root, "StreamTrackInfo"):
                tracks.append(
                    {
                        "id": _safe_int(_findtext(track_el, "id")),
                        "codec": _findtext(track_el, "videoCodecType", ""),
                        "resolution_width": _safe_int(_findtext(track_el, "videoResolutionWidth")),
                        "resolution_height": _safe_int(
                            _findtext(track_el, "videoResolutionHeight")
                        ),
                        "bitrate_kbps": _safe_int(_findtext(track_el, "videoBitrate")),
                        "frame_rate": _safe_int(_findtext(track_el, "videoFrameRate")),
                    }
                )
            if not tracks:
                # Some firmware returns a flat structure
                tracks.append(
                    {
                        "id": 1,
                        "codec": _findtext(root, "videoCodecType", ""),
                        "resolution_width": _safe_int(_findtext(root, "videoResolutionWidth")),
                        "resolution_height": _safe_int(_findtext(root, "videoResolutionHeight")),
                        "bitrate_kbps": _safe_int(_findtext(root, "videoBitrate")),
                        "frame_rate": _safe_int(_findtext(root, "videoFrameRate")),
                    }
                )
            return {"channel": channel, "tracks": tracks}
        except Exception as exc:
            logger.error("get_channel_track_info failed: %s", exc)
            return {"error": "Device communication error"}

    async def get_channel_status_list(self) -> list[dict[str, Any]]:
        """
        Get the online/offline status of all NVR input channels via
        ``/ISAPI/ContentMgmt/InputProxy/channels/status``.

        ``online_reported`` is False for a channel whose entry carries no ``<online>``
        of true or false: its ``online`` reads False, but the recorder said nothing of
        it, and the health poll stores it as unknown, not offline (gate 08 follow-up).
        """
        if not self._connected or not self._client:
            await self.connect()
        try:
            url = urljoin(
                self.base_url,
                "/ISAPI/ContentMgmt/InputProxy/channels/status",
            )
            resp = await self._http.get(url, timeout=15.0)
            if resp.status_code != 200:
                return []
            root = _parse_xml(resp.text)
            if root is None:
                return []
            channels: list[dict[str, Any]] = []
            for ch_el in _findall(root, "InputProxyChannelStatus"):
                state = _findtext(ch_el, "online", "").lower()
                channels.append(
                    {
                        "id": _safe_int(_findtext(ch_el, "id")),
                        "name": _findtext(ch_el, "name", ""),
                        "online": state == "true",
                        "online_reported": state in ("true", "false"),
                        "ip_address": _findtext(ch_el, "sourceInputPortDescriptor", ""),
                    }
                )
            return channels
        except Exception as exc:
            logger.error("get_channel_status_list failed: %s", exc)
            return []

    async def get_smart_capabilities(self, channel: int = 1) -> dict[str, Any]:
        """
        Probe which smart features are available on a channel.
        Returns a dict of capability booleans.
        """
        if not self._connected or not self._client:
            await self.connect()
        channel = _validate_channel(channel)

        caps: dict[str, bool] = {
            "motion_detection": False,
            "line_crossing": False,
            "intrusion_detection": False,
            "privacy_mask": False,
        }

        async def _probe(path: str, key: str) -> None:
            try:
                url = urljoin(self.base_url, path)
                resp = await self._http.get(url, timeout=5.0)
                caps[key] = resp.status_code == 200
            except Exception:
                pass

        await asyncio.gather(
            _probe(
                f"/ISAPI/System/Video/inputs/channels/{channel}/motionDetection",
                "motion_detection",
            ),
            _probe(f"/ISAPI/Smart/LineDetection/{channel}", "line_crossing"),
            _probe(
                f"/ISAPI/Smart/FieldDetection/{channel}",
                "intrusion_detection",
            ),
            _probe(
                f"/ISAPI/System/Video/inputs/channels/{channel}/privacyMask",
                "privacy_mask",
            ),
            _probe(f"/ISAPI/Smart/FaceDetect/{channel}", "face_detection"),
        )
        return caps

    # =========================================================================
    # Face Detection
    # =========================================================================

    async def get_face_detection(self, channel: int = 1) -> dict[str, Any]:
        """
        Read face detection config from ``/ISAPI/Smart/FaceDetect/{ch}``.
        """
        if not self._connected or not self._client:
            await self.connect()
        channel = _validate_channel(channel)
        try:
            url = urljoin(self.base_url, f"/ISAPI/Smart/FaceDetect/{channel}")
            resp = await self._http.get(url, timeout=10.0)
            if resp.status_code != 200:
                return _isapi_read_error(resp)
            root = _parse_xml(resp.text)
            if root is None:
                return {"error": "Invalid XML"}
            enabled = _findtext(root, "enabled", "false").lower() == "true"
            sensitivity = _safe_int(_findtext(root, "sensitivityLevel", "50"))
            # Snap interval controls how often face snapshots are captured (0 = every frame)
            snap_interval = _safe_int(_findtext(root, "snapInterval", "0"))
            # Detection target filter
            generation_speed = _safe_int(_findtext(root, "generationSpeed", "3"))
            # Min/max face size (% of image or pixels, varies by firmware)
            min_w = _safe_int(_findtext(root, "minWidth", "0"))
            min_h = _safe_int(_findtext(root, "minHeight", "0"))
            max_w = _safe_int(_findtext(root, "maxWidth", "0"))
            max_h = _safe_int(_findtext(root, "maxHeight", "0"))
            return {
                "enabled": enabled,
                "sensitivity": sensitivity,
                "snap_interval": snap_interval,
                "generation_speed": generation_speed,
                "min_width": min_w,
                "min_height": min_h,
                "max_width": max_w,
                "max_height": max_h,
            }
        except Exception as exc:
            logger.error("get_face_detection failed: %s", exc)
            return {"error": "Device communication error"}

    async def set_face_detection(
        self,
        config: dict[str, Any],
        channel: int = 1,
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        """
        Write face detection config.  *config* keys: ``enabled``,
        ``sensitivity``, ``snap_interval``, etc.

        write — gated; channel validated.
        """
        _enforce_read_only(force=force, action="set face detection")
        if not self._connected or not self._client:
            await self.connect()
        channel = _validate_channel(channel)
        try:
            url = urljoin(self.base_url, f"/ISAPI/Smart/FaceDetect/{channel}")
            resp = await self._http.get(url, timeout=10.0)
            if resp.status_code != 200:
                return {"success": False, "error": f"HTTP {resp.status_code}"}
            root = _parse_xml(resp.text)
            if root is None:
                return {"success": False, "error": "Invalid XML"}

            _field_map: dict[str, tuple[str, Any]] = {
                "enabled": ("enabled", lambda v: "true" if v else "false"),
                "sensitivity": ("sensitivityLevel", lambda v: str(max(0, min(100, int(v))))),
                "snap_interval": ("snapInterval", lambda v: str(max(0, int(v)))),
                "generation_speed": ("generationSpeed", lambda v: str(max(1, min(5, int(v))))),
            }
            for key, (xml_tag, fmt) in _field_map.items():
                if key in config:
                    el = _find(root, xml_tag)
                    if el is not None:
                        el.text = fmt(config[key])

            xml_body = _serialize_isapi(root)
            put_resp = await self._http.put(
                url,
                content=xml_body,
                headers={"Content-Type": "application/xml"},
                timeout=10.0,
            )
            return _isapi_write_result(put_resp, context="set_face_detection")
        except Exception as exc:
            logger.error("set_face_detection failed: %s", exc)
            return {"success": False, "error": "Device configuration update failed"}

    # =========================================================================
    # Holiday Schedule
    # =========================================================================

    async def get_holidays(self) -> dict[str, Any]:
        """
        Read NVR-level holidays from ``/ISAPI/System/Holidays``.
        Returns list of holiday definitions.
        """
        if not self._connected or not self._client:
            await self.connect()
        try:
            url = urljoin(self.base_url, "/ISAPI/System/Holidays")
            resp = await self._http.get(url, timeout=10.0)
            if resp.status_code != 200:
                return _isapi_read_error(resp)
            root = _parse_xml(resp.text)
            if root is None:
                return {"error": "Invalid XML"}
            holidays: list[dict[str, Any]] = []
            for h_el in _findall(root, "holiday"):
                holidays.append(_holiday_row(h_el))
            return {"holidays": holidays}
        except Exception as exc:
            logger.error("get_holidays failed: %s", exc)
            return {"error": "Device communication error"}

    async def set_holidays(
        self,
        holidays: list[dict[str, Any]],
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        """
        Write holidays to ``/ISAPI/System/Holidays``.
        Reads existing XML, patches, PUTs back.

        write — gated.
        """
        _enforce_read_only(force=force, action="set holidays")
        if not self._connected or not self._client:
            await self.connect()
        try:
            url = urljoin(self.base_url, "/ISAPI/System/Holidays")
            resp = await self._http.get(url, timeout=10.0)
            if resp.status_code != 200:
                return {"success": False, "error": f"HTTP {resp.status_code}"}
            root = _parse_xml(resp.text)
            if root is None:
                return {"success": False, "error": "Invalid XML"}

            # Build map of existing holiday elements by id
            existing = {
                _safe_int(_findtext(h_el, "id", "0")): h_el for h_el in _findall(root, "holiday")
            }
            refusal = _holiday_refusal(holidays, existing)
            if refusal:
                return {
                    "success": False,
                    "refused": True,
                    "error": f"{refusal} Nothing was changed.",
                }

            for h_data in holidays:
                h_el = existing[h_data["id"]]
                now = _holiday_row(h_el)
                for field, el in _holiday_fields(h_el).items():
                    if el is None or h_data.get(field, now[field]) == now[field]:
                        continue
                    if field == "enabled":
                        el.text = "true" if h_data[field] else "false"
                    elif field == "name":
                        # Sanitize: strip non-alphanumeric/space/dash/underscore
                        el.text = re.sub(r"[^\w\s\-]", "", str(h_data[field]))[:64]
                    else:
                        el.text = str(int(h_data[field]))

            xml_body = _serialize_isapi(root)
            put_resp = await self._http.put(
                url,
                content=xml_body,
                headers={"Content-Type": "application/xml"},
                timeout=10.0,
            )
            return _isapi_write_result(put_resp, context="set_holidays")
        except Exception as exc:
            logger.error("set_holidays failed: %s", exc)
            return {"success": False, "error": "Device configuration update failed"}

    async def get_holiday_schedule(self, channel: int = 1) -> dict[str, Any]:
        """
        Read holiday recording schedule from
        ``/ISAPI/ContentMgmt/record/channels/{ch}/holidaySchedule``.
        """
        if not self._connected or not self._client:
            await self.connect()
        channel = _validate_channel(channel)
        try:
            url = urljoin(
                self.base_url,
                f"/ISAPI/ContentMgmt/record/channels/{channel}01/holidaySchedule",
            )
            resp = await self._http.get(url, timeout=10.0)
            if resp.status_code != 200:
                return _isapi_read_error(resp)
            root = _parse_xml(resp.text)
            if root is None:
                return {"error": "Invalid XML"}
            schedule_enabled = _findtext(root, "enabled", "false").lower() == "true"
            days: list[dict[str, Any]] = []
            for day_el in _findall(root, "ScheduleAction"):
                day_id = _safe_int(_findtext(day_el, "id", "0"))
                action_type = _findtext(day_el, "ScheduleActionType", "")
                time_blocks: list[dict[str, str]] = []
                for block_el in _findall(day_el, "TimeBlockList"):
                    for tb in _findall(block_el, "TimeBlock"):
                        begin = _findtext(tb, "beginTime", "")
                        end = _findtext(tb, "endTime", "")
                        rec_type = _findtext(tb, "recordType", "")
                        time_blocks.append(
                            {
                                "begin_time": begin,
                                "end_time": end,
                                "record_type": rec_type,
                            }
                        )
                days.append(
                    {
                        "id": day_id,
                        "action_type": action_type,
                        "time_blocks": time_blocks,
                    }
                )
            return {"enabled": schedule_enabled, "days": days}
        except Exception as exc:
            logger.error("get_holiday_schedule failed: %s", exc)
            return {"error": "Device communication error"}

    async def set_holiday_schedule(
        self,
        config: dict[str, Any],
        channel: int = 1,
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        """
        Write holiday recording schedule.
        Same XML shape as weekly schedule, just at the holidaySchedule path.

        write — gated; channel validated.
        """
        _enforce_read_only(force=force, action="set holiday schedule")
        if not self._connected or not self._client:
            await self.connect()
        channel = _validate_channel(channel)
        try:
            url = urljoin(
                self.base_url,
                f"/ISAPI/ContentMgmt/record/channels/{channel}01/holidaySchedule",
            )
            resp = await self._http.get(url, timeout=10.0)
            if resp.status_code != 200:
                return {"success": False, "error": f"HTTP {resp.status_code}"}
            root = _parse_xml(resp.text)
            if root is None:
                return {"success": False, "error": "Invalid XML"}

            if "enabled" in config:
                en_el = _find(root, "enabled")
                if en_el is not None:
                    en_el.text = "true" if config["enabled"] else "false"

            if "days" in config:
                existing_days = _findall(root, "ScheduleAction")
                day_map = {}
                for d_el in existing_days:
                    did = _safe_int(_findtext(d_el, "id", "0"))
                    day_map[did] = d_el

                refusal = _unknown_id_refusal("schedule day", config["days"], day_map)
                if refusal is not None:
                    return refusal

                for day_data in config["days"]:
                    d_el = day_map[day_data["id"]]
                    if day_data.get("time_blocks") is None:
                        continue  # not named: the day keeps its blocks
                    for block_list_el in _findall(d_el, "TimeBlockList"):
                        for old_tb in list(_findall(block_list_el, "TimeBlock")):
                            block_list_el.remove(old_tb)
                        for tb_data in day_data["time_blocks"]:
                            tb_el = ET.SubElement(block_list_el, "TimeBlock")
                            bt = ET.SubElement(tb_el, "beginTime")
                            bt.text = tb_data.get("begin_time", "00:00")
                            et = ET.SubElement(tb_el, "endTime")
                            et.text = tb_data.get("end_time", "23:59")
                            rt = ET.SubElement(tb_el, "recordType")
                            rt.text = tb_data.get("record_type", "continuous")

            xml_body = _serialize_isapi(root)
            put_resp = await self._http.put(
                url,
                content=xml_body,
                headers={"Content-Type": "application/xml"},
                timeout=10.0,
            )
            return _isapi_write_result(put_resp, context="set_holiday_schedule")
        except Exception as exc:
            logger.error("set_holiday_schedule failed: %s", exc)
            return {"success": False, "error": "Device configuration update failed"}

    # =========================================================================
    # PTZ Tours / Patrols
    # =========================================================================

    async def get_patrols(self, channel: int = 1) -> list[dict[str, Any]]:
        """
        List PTZ patrols from ``/ISAPI/PTZCtrl/channels/{ch}/patrols``; empty for a
        camera without patrols.

        Raises:
            AdapterError: they could not be read. The page said "no tours" for a camera
                that did not answer (E1474).
        """
        if not self._connected or not self._client:
            await self.connect()
        channel = _validate_channel(channel)
        try:
            url = urljoin(self.base_url, f"/ISAPI/PTZCtrl/channels/{channel}/patrols")
            root = _isapi_list(await self._http.get(url, timeout=10.0))
            if root is None:
                return []
            patrols: list[dict[str, Any]] = []
            for p_el in _findall(root, "PTZPatrol"):
                pid = _safe_int(_findtext(p_el, "id", "0"))
                name = _findtext(p_el, "patrolName", f"Patrol {pid}")
                enabled = _findtext(p_el, "enabled", "true").lower() == "true"
                actions: list[dict[str, Any]] = []
                for a_el in _findall(p_el, "PatrolAction"):
                    actions.append(
                        {
                            "id": _safe_int(_findtext(a_el, "id", "0")),
                            "preset_id": _safe_int(_findtext(a_el, "presetID", "0")),
                            "dwell": _safe_int(_findtext(a_el, "dwellTime", "10")),
                            "speed": _safe_int(_findtext(a_el, "speed", "50")),
                        }
                    )
                patrols.append(
                    {
                        "id": pid,
                        "name": name,
                        "enabled": enabled,
                        "actions": actions,
                    }
                )
            return patrols
        except Exception as exc:
            logger.error("get_patrols failed: %s", exc)
            raise AdapterError("The PTZ patrols could not be read", adapter_id="hikvision") from exc

    async def get_patrol(self, patrol_id: int, channel: int = 1) -> dict[str, Any]:
        """
        Get a single patrol's detail.
        """
        if not self._connected or not self._client:
            await self.connect()
        channel = _validate_channel(channel)
        try:
            url = urljoin(
                self.base_url,
                f"/ISAPI/PTZCtrl/channels/{channel}/patrols/{patrol_id}",
            )
            resp = await self._http.get(url, timeout=10.0)
            if resp.status_code != 200:
                return _isapi_read_error(resp)
            root = _parse_xml(resp.text)
            if root is None:
                return {"error": "Invalid XML"}
            pid = _safe_int(_findtext(root, "id", str(patrol_id)))
            name = _findtext(root, "patrolName", f"Patrol {pid}")
            enabled = _findtext(root, "enabled", "true").lower() == "true"
            actions: list[dict[str, Any]] = []
            for a_el in _findall(root, "PatrolAction"):
                actions.append(
                    {
                        "id": _safe_int(_findtext(a_el, "id", "0")),
                        "preset_id": _safe_int(_findtext(a_el, "presetID", "0")),
                        "dwell": _safe_int(_findtext(a_el, "dwellTime", "10")),
                        "speed": _safe_int(_findtext(a_el, "speed", "50")),
                    }
                )
            return {
                "id": pid,
                "name": name,
                "enabled": enabled,
                "actions": actions,
            }
        except Exception as exc:
            logger.error("get_patrol failed: %s", exc)
            return {"error": "Device communication error"}

    async def set_patrol(
        self,
        patrol_id: int,
        config: dict[str, Any],
        channel: int = 1,
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        """
        Create / update a PTZ patrol.

        write — gated; channel validated.
        """
        _enforce_read_only(force=force, action="set patrol")
        if not self._connected or not self._client:
            await self.connect()
        channel = _validate_channel(channel)
        try:
            from xml.sax.saxutils import escape as _xml_escape

            name = _xml_escape(config.get("name", f"Patrol {patrol_id}"))
            enabled = "true" if config.get("enabled", True) else "false"

            actions_xml = ""
            for i, act in enumerate(config.get("actions", []), start=1):
                preset_id = int(act.get("preset_id", 1))
                dwell = max(1, int(act.get("dwell", 10)))
                speed = max(1, min(100, int(act.get("speed", 50))))
                actions_xml += (
                    f"<PatrolAction>"
                    f"<id>{i}</id>"
                    f"<presetID>{preset_id}</presetID>"
                    f"<dwellTime>{dwell}</dwellTime>"
                    f"<speed>{speed}</speed>"
                    f"</PatrolAction>"
                )

            xml_body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                f"<PTZPatrol>"
                f"<id>{patrol_id}</id>"
                f"<patrolName>{name}</patrolName>"
                f"<enabled>{enabled}</enabled>"
                f"{actions_xml}"
                f"</PTZPatrol>"
            )

            url = urljoin(
                self.base_url,
                f"/ISAPI/PTZCtrl/channels/{channel}/patrols/{patrol_id}",
            )
            put_resp = await self._http.put(
                url,
                content=xml_body,
                headers={"Content-Type": "application/xml"},
                timeout=10.0,
            )
            return _isapi_write_result(put_resp, context="set_patrol")
        except Exception as exc:
            logger.error("set_patrol failed: %s", exc)
            return {"success": False, "error": "Device configuration update failed"}

    async def delete_patrol(
        self,
        patrol_id: int,
        channel: int = 1,
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        """Delete a PTZ patrol.

        destructive write — gated.
        """
        _enforce_read_only(force=force, action="delete patrol")
        if not self._connected or not self._client:
            await self.connect()
        channel = _validate_channel(channel)
        try:
            url = urljoin(
                self.base_url,
                f"/ISAPI/PTZCtrl/channels/{channel}/patrols/{patrol_id}",
            )
            resp = await self._http.delete(url, timeout=10.0)
            return _isapi_write_result(resp, context="delete_patrol")
        except Exception as exc:
            logger.error("delete_patrol failed: %s", exc)
            return {"success": False, "error": "Device configuration update failed"}

    async def start_patrol(
        self,
        patrol_id: int,
        channel: int = 1,
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        """Start a PTZ patrol.

        causes physical motion — gated.
        """
        _enforce_read_only(force=force, action="start patrol")
        if not self._connected or not self._client:
            await self.connect()
        channel = _validate_channel(channel)
        try:
            url = urljoin(
                self.base_url,
                f"/ISAPI/PTZCtrl/channels/{channel}/patrols/{patrol_id}/start",
            )
            resp = await self._http.put(url, timeout=10.0)
            return _isapi_write_result(resp, context="start_patrol")
        except Exception as exc:
            logger.error("start_patrol failed: %s", exc)
            return {"success": False, "error": "Device configuration update failed"}

    async def stop_patrol(
        self,
        patrol_id: int,
        channel: int = 1,
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        """Stop a PTZ patrol.

        Ends the camera's motion: let through in read-only mode, as a PTZ stop is
        (decided 2026-12-18); starting one is refused there.
        """
        _enforce_read_only(force=force, action="stop patrol")
        if not self._connected or not self._client:
            await self.connect()
        channel = _validate_channel(channel)
        try:
            url = urljoin(
                self.base_url,
                f"/ISAPI/PTZCtrl/channels/{channel}/patrols/{patrol_id}/stop",
            )
            resp = await self._http.put(url, timeout=10.0)
            return _isapi_write_result(resp, context="stop_patrol")
        except Exception as exc:
            logger.error("stop_patrol failed: %s", exc)
            return {"success": False, "error": "Device configuration update failed"}

    # ── Thermal ──────────────────────────────────────────────────────────

    async def get_thermal_capabilities(self, channel: int = 1) -> dict[str, Any]:
        """Get thermal camera capabilities and current readings via ISAPI."""
        try:
            channel = _validate_channel(channel)
        except AdapterError:
            return {"is_thermal": False, "supported": False, "error": "Invalid channel number"}
        if not self._connected or not self._client:
            await self.connect()

        url = urljoin(self.base_url, f"/ISAPI/Thermal/channels/{channel}/thermometry/capabilities")
        # A camera that is not thermal says so (its reason lands in "unsupported": the
        # API answers 501). A refusal without a reason, an unreadable answer or a
        # transport failure is a failure (502), no longer read as "not thermal".
        response = await self._request("GET", url, timeout=httpx.Timeout(10.0))
        if response.status_code != 200:
            error = _isapi_read_error(response)
            if "unsupported" not in error:
                # The lab DS-2CD2787G3T (V5.8.40) answers this path with "deviceError"
                # although it has no thermal module; ISAPI's thermal root says so plainly
                # (RequestUrlNotFound). A thermal camera answers that root, so a device
                # error on it stays a failure.
                thermal_root = await self._request(
                    "GET",
                    urljoin(self.base_url, "/ISAPI/Thermal/capabilities"),
                    timeout=httpx.Timeout(10.0),
                )
                reason = _isapi_unsupported(thermal_root)
                if reason:
                    error["unsupported"] = reason
            return {"is_thermal": False, "supported": False, **error}

        root = _parse_xml(response.text)
        if root is None:
            return {"is_thermal": False, "supported": False, "error": "Invalid XML"}

        return {
            "is_thermal": True,
            "supported": True,
            "min_temp": _safe_float(_findtext(root, "minTemperature"), -40.0),
            "max_temp": _safe_float(_findtext(root, "maxTemperature"), 550.0),
            "emissivity": _safe_float(_findtext(root, "emissivity"), 0.95),
            "palette": _findtext(root, "colorPalette") or "whitehot",
        }

    async def set_thermal_threshold(
        self,
        channel: int = 1,
        min_temp: float = 0.0,
        max_temp: float = 100.0,
        *,
        alert_enabled: bool = True,
        force: bool = False,
    ) -> AdapterResult:
        """Set temperature alert thresholds on a thermal camera. ``alert_enabled``
        False turns the camera's rule off (it was written as on whatever was asked).

        write — gated; channel validated.
        """
        _enforce_read_only(force=force, action="set thermal threshold")
        channel = _validate_channel(channel)
        if not self._connected or not self._client:
            await self.connect()

        xml_data = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            "<ThermometryAlarmRule>"
            f"<id>{channel}</id>"
            f"<enabled>{'true' if alert_enabled else 'false'}</enabled>"
            "<ThermometryAlarmRuleType>temperatureOverHighThreshold</ThermometryAlarmRuleType>"
            f"<highThreshold>{min(max_temp, 550)}</highThreshold>"
            f"<lowThreshold>{max(min_temp, -40)}</lowThreshold>"
            "</ThermometryAlarmRule>"
        )
        url = urljoin(self.base_url, f"/ISAPI/Thermal/channels/{channel}/thermometry/rules/1")
        try:
            response = await self._request(
                "PUT", url, content=xml_data, timeout=httpx.Timeout(10.0)
            )
            outcome = _isapi_write_result(response, context="set_thermal_threshold")
            if outcome["success"]:
                return AdapterResult.ok({"status": "threshold_set"})
            return AdapterResult.fail(f"Failed to set thermal threshold: {outcome['error']}")
        except Exception:
            logger.exception("Failed to set thermal threshold")
            return AdapterResult.fail("Device communication error")

    # ── Auto-tracking ────────────────────────────────────────────────────

    async def get_auto_tracking(self, channel: int = 1) -> dict[str, Any]:
        """Get PTZ auto-tracking configuration via ISAPI Smart tracking."""
        try:
            channel = _validate_channel(channel)
        except AdapterError:
            return {"supported": False, "enabled": False, "error": "Invalid channel number"}
        if not self._connected or not self._client:
            await self.connect()

        url = urljoin(self.base_url, f"/ISAPI/Smart/channels/{channel}/autoTracking")
        # As thermal: the camera's own "not offered" is "unsupported" (501); any other
        # refusal, an unreadable answer or a transport failure is a failure (502).
        response = await self._request("GET", url, timeout=httpx.Timeout(10.0))
        if response.status_code != 200:
            return {"supported": False, "enabled": False, **_isapi_read_error(response)}

        root = _parse_xml(response.text)
        if root is None:
            return {"supported": False, "enabled": False, "error": "Invalid XML"}

        enabled_text = _findtext(root, "enabled") or "false"
        return {
            "supported": True,
            "enabled": enabled_text.lower() == "true",
            "track_duration_sec": _safe_int(_findtext(root, "trackDuration"), 30),
            "sensitivity": _safe_int(_findtext(root, "sensitivity"), 50),
        }

    async def set_auto_tracking(
        self,
        channel: int = 1,
        enabled: bool = False,
        duration: int = 30,
        sensitivity: int = 50,
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        """Configure PTZ auto-tracking.

        write — gated; channel validated.
        """
        _enforce_read_only(force=force, action="set auto tracking")
        channel = _validate_channel(channel)
        if not self._connected or not self._client:
            await self.connect()

        duration = max(5, min(300, duration))
        sensitivity = max(1, min(100, sensitivity))

        xml_data = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            "<AutoTracking>"
            f"<enabled>{'true' if enabled else 'false'}</enabled>"
            f"<trackDuration>{duration}</trackDuration>"
            f"<sensitivity>{sensitivity}</sensitivity>"
            "</AutoTracking>"
        )
        url = urljoin(self.base_url, f"/ISAPI/Smart/channels/{channel}/autoTracking")
        try:
            response = await self._request(
                "PUT", url, content=xml_data, timeout=httpx.Timeout(10.0)
            )
            # ISAPI answers a REFUSED write with HTTP 200 and puts the refusal
            # in the body, so the status code alone cannot decide this. The
            # camera write envelope (modules/cameras/config_write.py) requires
            # the applier to RAISE on a device-reported failure; returning a
            # success dict made it write a success audit row for a change the
            # camera never made.
            _res = _isapi_write_result(response, context="set_auto_tracking")
            if _res.get("success"):
                return {
                    "supported": True,
                    "enabled": enabled,
                    "track_duration_sec": duration,
                    "sensitivity": sensitivity,
                }
            raise AdapterError(
                f"camera refused auto-tracking change: {_res.get('error') or 'unknown reason'}"
            )
        except AdapterError:
            # A DEVICE-REPORTED refusal must propagate. The camera write envelope
            # (modules/cameras/config_write.py) requires the applier to raise on
            # a device-reported failure -- swallowing it here is what let a
            # refused change be written to the audit log as a success. The
            # blanket ``except Exception`` below used to catch this raise, so the
            # fix that added it was inert.
            raise
        except Exception:
            logger.exception("Failed to set auto-tracking")
            return {
                "supported": False,
                "enabled": False,
                "track_duration_sec": 30,
                "sensitivity": 50,
            }

    # ── Two-way audio ────────────────────────────────────────────────────

    async def open_two_way_audio(
        self,
        channel: int = 1,
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        """Open a two-way audio session via ISAPI.

        opens a write-back channel — gated.
        """
        _enforce_read_only(force=force, action="open two-way audio")
        channel = _validate_channel(channel)
        if not self._connected or not self._client:
            await self.connect()

        url = urljoin(self.base_url, f"/ISAPI/System/TwoWayAudio/channels/{channel}/open")
        try:
            response = await self._request("PUT", url, timeout=httpx.Timeout(10.0))
            outcome = _isapi_write_result(response, context="open_two_way_audio")
            if outcome["success"]:
                return {"success": True, "channel": channel}
            return {"success": False, "error": outcome["error"]}
        except Exception:
            logger.exception("Failed to open two-way audio")
            return {"success": False, "error": "Device communication error"}

    async def close_two_way_audio(
        self,
        channel: int = 1,
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        """Close a two-way audio session.

        state change — gated, channel validated.
        """
        _enforce_read_only(force=force, action="close two-way audio")
        channel = _validate_channel(channel)
        if not self._connected or not self._client:
            await self.connect()

        url = urljoin(self.base_url, f"/ISAPI/System/TwoWayAudio/channels/{channel}/close")
        try:
            response = await self._request("PUT", url, timeout=httpx.Timeout(10.0))
            # HTTP 200 is not success on ISAPI -- see _isapi_write_result.
            return {
                "success": _isapi_write_result(response, context="close_two_way_audio")["success"]
            }
        except Exception:
            logger.exception("Failed to close two-way audio")
            return {"success": False}

    async def send_audio_data(
        self,
        channel: int = 1,
        audio_data: bytes = b"",
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        """Send audio data chunk to a two-way audio session (G.711u PCM).

        writes audio to remote speaker —
        gated. Channel validated.
        """
        _enforce_read_only(force=force, action="send audio data")
        channel = _validate_channel(channel)
        if not self._connected or not self._client:
            await self.connect()

        if len(audio_data) > 64 * 1024:  # 64KB max per chunk
            return {"success": False, "error": "Audio chunk too large"}

        url = urljoin(self.base_url, f"/ISAPI/System/TwoWayAudio/channels/{channel}/audioData")
        try:
            response = await self._request(
                "PUT",
                url,
                content=audio_data,
                headers={"Content-Type": "application/octet-stream"},
                timeout=httpx.Timeout(5.0),
            )
            # HTTP 200 is not success on ISAPI -- see _isapi_write_result.
            _res = _isapi_write_result(response, context="send_audio_data")
            return {
                "success": _res["success"],
                "bytes_sent": len(audio_data) if _res["success"] else 0,
            }
        except Exception:
            return {"success": False, "error": "Audio send failed"}
