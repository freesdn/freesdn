# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - ONVIF Camera Adapter
==================================

Multi-vendor ONVIF adapter supporting cameras from Hikvision, Dahua,
Axis, Reolink, Amcrest, Hanwha/Samsung, Bosch, Vivotek, Uniview,
and any other ONVIF-compliant device.

Capabilities
------------
- Live streaming     (RTSP main + sub via Profile S)
- Snapshots          (JPEG via GetSnapshotUri / Media2)
- PTZ control        (continuous + absolute + presets)
- Recording search   (Profile G / RecordingSearch)
- Event subscription (PullPoint / BasicNotification)
- Image settings     (brightness, contrast, saturation via Imaging service)
- Device info        (GetDeviceInformation)
- Network config     (GetNetworkInterfaces)
- Reboot             (SystemReboot)
- Profile detection  (S, G, T auto-discovery)
- WS-Discovery       (find cameras on the LAN)

Uses ``onvif-zeep`` (``python-onvif-zeep``) for ONVIF SOAP operations
and ``httpx`` for HTTP snapshot downloads.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import math
import re
from collections.abc import AsyncIterator, Collection
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any, ClassVar
from urllib.parse import quote, urljoin, urlparse, urlsplit, urlunparse, urlunsplit

import httpx

from app.adapters.apply_context import (
    FORCE_DOES_NOT_LIFT_READ_ONLY,
    count_device_read,
    count_device_write,
    is_ptz_stop,
    read_only_refuses_write,
)
from app.adapters.base import (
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
)
from app.adapters.exceptions import (
    AdapterReadOnlyError as _BaseAdapterReadOnlyError,
)
from app.adapters.onvif.profiles import (
    NS_RECORDING,
    NS_REPLAY,
    NS_SEARCH,
    ONVIFCapabilities,
    parse_legacy_capabilities,
    parse_services_response,
)
from app.core.http_client import build_async_client
from app.core.tls_errors import tls_verify_failure
from app.core.url_host import url_host

logger = logging.getLogger(__name__)

#: What a camera is stored with of the addresses its device reports.
ADDRESS_FIELDS = ("rtsp_main_stream", "rtsp_sub_stream", "snapshot_url")
#: How long a device is asked for those of one channel, in all calls together (E525).
_CHANNEL_ADDRESS_SECONDS = 5.0


# ── Read-only write gate (parity with the Hikvision camera adapter) ───────────
#
# ONVIF previously executed operational/config writes (PTZ move, goto/set/delete
# preset, image settings, reboot) unconditionally — the only camera adapter that
# did not honor ADAPTER_READ_ONLY. Restore parity with Hikvision: writes are
# refused unless the caller passes ``force=True`` AND the operator has cleared
# ADAPTER_READ_ONLY. The cameras API/service opt in for sanctioned operator
# actions (``_API_WRITE_FORCE`` / ``_with_force``), so the legitimate paths are
# unaffected; a direct, un-forced write under read-only is refused.
class AdapterReadOnlyError(_BaseAdapterReadOnlyError):
    """Write refused because ``ADAPTER_READ_ONLY`` is set.

    Subclasses the canonical AdapterReadOnlyError so the central handler maps an
    ONVIF write-refusal to 403 (policy refusal), not the 502 catch-all.
    """

    pass


def _is_adapter_read_only() -> bool:
    """True (default-safe) unless ``ADAPTER_READ_ONLY=false`` in env.

    Per-vendor isolation: only the global flag is consulted; ONVIF does
    NOT fall back to any legacy vendor-specific switch.
    """
    from app.core.runtime_flags import is_adapter_read_only

    return is_adapter_read_only()


# Live device actions: never part of a staged apply, so an apply window does not open
# them while read-only mode is on (a config write inside an approved apply finishes as
# staged). Must match the ``action`` strings exactly.
_LIVE_ACTIONS: frozenset[str] = frozenset({"PTZ control", "goto preset"})


def _enforce_read_only(*, force: bool, action: str) -> None:
    """Raise ``AdapterReadOnlyError`` while read-only mode is on.

    Centralised so the message + behaviour stay in sync across the ONVIF write
    methods, mirroring the Hikvision adapter's gate exactly: every device action is
    refused, PTZ moves and presets too (decided 2026-12-12); ``force=True`` never
    lifts read-only mode.
    """
    if action == "PTZ stop":
        # The one live action read-only mode lets through (decided 2026-12-17 night):
        # a stop ends a move started before the switch, and changes nothing lasting.
        return
    read_only = _is_adapter_read_only()
    if read_only if action in _LIVE_ACTIONS else read_only_refuses_write(read_only):
        raise AdapterReadOnlyError(
            f"ADAPTER_READ_ONLY is set — ONVIF {action} refused. "
            "Set ADAPTER_READ_ONLY=false in the environment AND pass "
            "force=true to override." + (FORCE_DOES_NOT_LIFT_READ_ONLY if force else ""),
            adapter_id="onvif",
        )


# ═══════════════════════════════════════════════════════════════════════════════
# Helpers
# ═══════════════════════════════════════════════════════════════════════════════

# ONVIF's cell motion detection: the rule (rule engine) and its module (analytics engine).
_CELL_RULE = "CellMotionDetector"
_CELL_ENGINE = "CellMotionEngine"


def _local_name(value: Any) -> str:
    """A QName's local part, however zeep hands it over (``tt:X``, ``{ns}X`` or ``X``)."""
    return str(value or "").rsplit("}", 1)[-1].rsplit(":", 1)[-1]


def _not_implemented(exc: BaseException) -> bool:
    """The device answered that it does not implement the operation (the ONVIF fault
    ``ter:ActionNotSupported``). A timeout, a refused login or another fault is no
    such answer."""
    try:
        from zeep.exceptions import Fault
    except ImportError:  # pragma: no cover - onvif-zeep is a dependency
        return False
    if not isinstance(exc, Fault):
        return False
    codes = [exc.code, *(exc.subcodes or [])]
    return any(_local_name(getattr(c, "localname", c)) == "ActionNotSupported" for c in codes)


def _simple_items(config: Any) -> dict[str, str]:
    """An analytics rule's or module's SimpleItem parameters, name -> value."""
    params = getattr(config, "Parameters", None)
    items = getattr(params, "SimpleItem", None) or []
    return {_safe_str(getattr(i, "Name", "")): _safe_str(getattr(i, "Value", "")) for i in items}


_ONVIF_SERVICES = frozenset(
    {
        "media",
        "media2",
        "ptz",
        "imaging",
        "events",
        "recording",
        "search",
        "replay",
        "analytics",
        "devicemgmt",
    }
)


def _extension_sections(capabilities: Any) -> dict[str, dict[str, str]]:
    """The services a GetCapabilities answer names under Extension, with their address.

    Its schema starts with "anything", and zeep puts every section there, as plain XML: the
    fields named Recording and Search stay empty whatever the device sends."""
    schema = "{http://www.onvif.org/ver10/schema}"
    sections: dict[str, dict[str, str]] = {}
    for section in getattr(getattr(capabilities, "Extension", None), "_value_1", None) or []:
        tag = getattr(section, "tag", None)
        if isinstance(tag, str) and tag.startswith(schema):
            address = section.findtext(f"{schema}XAddr") or ""
            sections[tag.removeprefix(schema)] = {"XAddr": address.strip()}
    return sections


def _safe_str(value: Any, default: str = "") -> str:
    """Convert zeep object / None to plain string."""
    if value is None:
        return default
    return str(value).strip() or default


def _profile_source_token(profile: Any) -> str:
    """The token of the video source a media profile shows (Media1 names it in the
    profile's VideoSourceConfiguration, Media2 in its Configurations), or ""."""
    vsc = getattr(profile, "VideoSourceConfiguration", None)
    if vsc is None:
        vsc = getattr(getattr(profile, "Configurations", None), "VideoSource", None)
    return _safe_str(getattr(vsc, "SourceToken", None)) if vsc is not None else ""


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value) if value is not None else default
    except (ValueError, TypeError):
        return default


def _extract_ip_from_uri(uri: str) -> str:
    """Pull the host portion out of an RTSP or HTTP URL."""
    parsed = urlparse(uri)
    return parsed.hostname or ""


def _rewrite_uri_credentials(uri: str, username: str, password: str) -> str:
    """Inject credentials into an RTSP/HTTP URI, stripping any existing ones."""
    parsed = urlparse(uri)
    safe_user = quote(username, safe="")
    safe_pass = quote(password, safe="")
    netloc = f"{safe_user}:{safe_pass}@{parsed.hostname}"
    if parsed.port:
        netloc += f":{parsed.port}"
    return urlunparse(parsed._replace(netloc=netloc))


def _rewrite_uri_host(uri: str, host: str, port: int | None = None) -> str:
    """Replace the host (and optionally port) in a URI, stripping any credentials."""
    parsed = urlparse(uri)
    # Validate scheme — only allow http/https/rtsp
    if not parsed.scheme or parsed.scheme.lower() not in ("http", "https", "rtsp"):
        return ""
    new_port = port or parsed.port
    # Strip credentials from camera-returned URIs for safety
    netloc = url_host(host)
    if new_port:
        netloc += f":{new_port}"
    return urlunparse(parsed._replace(netloc=netloc))


# ═══════════════════════════════════════════════════════════════════════════════
# ONVIFAdapter
# ═══════════════════════════════════════════════════════════════════════════════


class OnvifRedirectRefused(Exception):
    """A camera answered a SOAP call with a redirect to another host, scheme or port;
    it was not followed (S13-1). The call has no answer of its own."""


class OnvifNameRefused(ConnectionError):
    """A camera's name that FreeSDN does not connect to. Its text is one of two fixed
    sentences, so a reply may show it."""


_BLOCKED_NAME = "The camera's name leads to an address FreeSDN does not connect to."


def _name_refusal(exc: BaseException) -> str | None:
    """The words of the :class:`OnvifNameRefused` behind ``exc``, if there is one:
    onvif-zeep raises its own error for every failure of a call."""
    link: BaseException | None = exc
    for _ in range(20):
        if link is None or isinstance(link, OnvifNameRefused):
            break
        link = link.__cause__ or link.__context__
    return str(link) if isinstance(link, OnvifNameRefused) else None


def _says_login_refused(exc: BaseException, host: str) -> bool:
    """Whether onvif-zeep's error, which has no code of its own, words a refused login.

    Read without the camera's own name and without its port: a closed port 40193, or a
    camera called room-401, was told as a wrong password (E1787)."""
    said = str(exc).lower().replace(host.strip().lower(), "")
    return re.search(r"auth|credential|(?<![\d=:])401(?!\d)", said) is not None


def _on_camera_host(url: str, host: str) -> str:
    """``url`` on the camera's own ``host``: its scheme, port and path kept, any login
    dropped. The service addresses a camera reports (GetCapabilities' XAddrs, a pull
    point's address) are its own word, and onvif-zeep calls them as given: one naming
    another host sent FreeSDN's SOAP calls, their WS-Security login included, to that
    host (N4 of the 2026-12-12 security review)."""
    parts = urlsplit(url)
    own = host.strip().strip("[]").lower()
    if (parts.hostname or "").lower() == own and "@" not in parts.netloc:
        return url
    try:
        port = parts.port
    except ValueError:  # an unreadable port: the scheme's own
        port = None
    netloc = url_host(host.strip())
    if port:
        netloc += f":{port}"
    return urlunsplit(parts._replace(netloc=netloc))


def _drop_url_login(request: Any, own_login: bool) -> None:
    """Take off ``request`` the Basic login requests made of the userinfo in its URL.

    A service address the camera reports can carry a login; requests turns it into an
    Authorization header when the session has no login of its own, and the header
    stayed on the call once its URL was moved to the camera's host without it (12-17
    evening logic review, Medium). A header the session's own login (``own_login``)
    made is kept: told apart by its value, one equal to the URL's login went too, and a
    camera that needs it answered 401 (12-18 review, Medium)."""
    from requests.utils import get_auth_from_url

    if own_login or not any(get_auth_from_url(request.url)):
        return
    request.headers.pop("Authorization", None)


def _refuse_a_blocked_name(host: str, url: str, proxies: Any) -> None:
    """Before a SOAP call, in its thread: this library connects by itself, not through the
    shared clients that check each address, so the camera's name is looked up here.

    A name without an address is refused too: requests asks the name server again, and may
    then be told FreeSDN's own host. A proxy in between (``proxies``) looks it up itself."""
    from requests.utils import select_proxy

    from app.core.security_utils import _resolve_hostname, is_ssrf_blocked_ip

    name = host.strip().strip("[]")
    try:
        ipaddress.ip_address(name)
        addresses = [name]
    except ValueError:
        addresses = _resolve_hostname(name)
        if not addresses and not select_proxy(url, proxies):
            raise OnvifNameRefused("The camera's name has no address.") from None
    if any(is_ssrf_blocked_ip(address) for address in addresses):
        raise OnvifNameRefused(_BLOCKED_NAME)


def _checked_peers() -> Any:
    """The requests adapter of a camera's session: a connection that reached an address
    FreeSDN does not connect to is closed before anything is sent on it.

    requests asks the name server again after :func:`_refuse_a_blocked_name`, and a name
    server that alternates its answers can name another address then (E909). A proxy's
    connections are not checked: requests keeps those in a pool manager of their own."""
    from requests.adapters import HTTPAdapter
    from urllib3 import HTTPConnectionPool, HTTPSConnectionPool
    from urllib3.connection import HTTPConnection, HTTPSConnection

    from app.core.security_utils import is_ssrf_blocked_ip

    class _CheckedPeer:
        def _new_conn(self) -> Any:
            sock = super()._new_conn()  # type: ignore[misc]
            if is_ssrf_blocked_ip(str(sock.getpeername()[0]).split("%")[0]):
                sock.close()
                raise OnvifNameRefused(_BLOCKED_NAME)
            return sock

    class _HTTP(_CheckedPeer, HTTPConnection):
        pass

    class _HTTPS(_CheckedPeer, HTTPSConnection):
        pass

    class _HTTPPool(HTTPConnectionPool):
        ConnectionCls = _HTTP

    class _HTTPSPool(HTTPSConnectionPool):
        ConnectionCls = _HTTPS

    class _Adapter(HTTPAdapter):
        def init_poolmanager(self, *args: Any, **kwargs: Any) -> None:
            super().init_poolmanager(*args, **kwargs)
            self.poolmanager.pool_classes_by_scheme = {"http": _HTTPPool, "https": _HTTPSPool}

    return _Adapter()


def same_origin_soap_session(camera_host: str | None = None) -> Any:
    """A requests session for zeep that follows a redirect only on its own origin.

    zeep's own session follows a camera's redirect anywhere, so a camera, or whatever
    answers at its address, could send the next SOAP call, its WS-Security login
    included, to another host on FreeSDN's network and have that host's answer read as
    the camera's (S13-1). The rule is S13's for httpx and aiohttp
    (``app.core.http_client``): the same scheme, host and port, or the upgrade from
    HTTP to HTTPS on the same host. The host a refused redirect names is not logged or
    told: a location can carry credentials.

    With ``camera_host``, every call goes to that host (:func:`_on_camera_host`),
    whatever address the camera reported for the service.
    """
    import requests

    def port(url: Any) -> int | None:
        return url.port or {"http": 80, "https": 443}.get(url.scheme)

    class _SameOriginSession(requests.Session):
        _moved = False

        def send(self, request: Any, **kwargs: Any) -> Any:
            if camera_host is not None:
                pinned = _on_camera_host(request.url, camera_host)
                if pinned != request.url and not self._moved:
                    # Once per session, and quietly: a camera added by host name
                    # reports its address in every one. The address it named is
                    # not logged (a URL can carry a login).
                    self._moved = True
                    logger.debug(
                        "ONVIF: %s reported a service address on another host; its "
                        "own host is used",
                        camera_host,
                    )
                if pinned != request.url:
                    _drop_url_login(request, self.auth is not None)
                request.url = pinned
                _refuse_a_blocked_name(camera_host, request.url, kwargs.get("proxies"))
            return super().send(request, **kwargs)

        def get_redirect_target(self, resp: Any) -> Any:
            target = super().get_redirect_target(resp)
            if target is None:
                return None
            here = urlsplit(resp.url)
            try:
                there = urlsplit(urljoin(resp.url, target))
                same_host = (there.hostname or "").lower() == (here.hostname or "").lower()
                if same_host and (
                    (there.scheme, port(there)) == (here.scheme, port(here))
                    or (here.scheme == "http" and there.scheme == "https")
                ):
                    return target
            except ValueError:  # a location with no readable port is no place to go
                pass
            logger.warning(
                "ONVIF: a redirect from %s to another host, scheme or port was not followed",
                here.hostname,
            )
            raise OnvifRedirectRefused(
                f"{here.hostname} answered with a redirect to another host, scheme or port; "
                "it was not followed"
            )

    session = _SameOriginSession()
    if camera_host is not None:
        for scheme in ("http://", "https://"):
            session.mount(scheme, _checked_peers())
    return session


class ONVIFAdapter(BaseAdapter):
    """
    Multi-vendor ONVIF adapter for IP cameras and NVRs.

    Supports any camera implementing ONVIF Profile S (streaming).
    Optionally uses Profile G (recording), Profile T (analytics),
    and Media2 service for newer devices.

    Tested vendors: Hikvision, Dahua, Axis, Reolink, Amcrest,
    Hanwha/Samsung, Bosch, Vivotek, Uniview, Lorex, TP-Link VIGI.
    """

    #: ``ptz_control`` sends a Timeout with the move.
    ptz_move_ends_itself: ClassVar[bool] = True

    manifest: ClassVar[AdapterManifest] = AdapterManifest(
        id="onvif",
        name="ONVIF Generic",
        vendor="ONVIF",
        version="1.0.0",
        description=(
            "Multi-vendor ONVIF adapter for IP cameras and NVRs. "
            "Supports Profile S (streaming), G (recording), T (analytics)."
        ),
        controller_type=None,
        supports_controller=False,
        supports_direct=True,
        supported_versions=["2.0", "2.2", "2.4", "2.6", "21.06", "21.12", "23.06"],
        device_types={
            "camera": DeviceTypeCapabilities(
                module="cameras",
                capabilities=[
                    Capability.DEVICE_INFO,
                    Capability.DEVICE_REBOOT,
                    Capability.CAMERA_SNAPSHOT,
                    Capability.CAMERA_STREAM_RTSP,
                    Capability.CAMERA_MOTION_DETECTION,
                    Capability.CAMERA_AUDIO,
                    Capability.CAMERA_OSD,
                    Capability.CAMERA_PRIVACY_MASK,
                ],
                models=["*"],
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
                    Capability.CAMERA_AUDIO,
                    Capability.CAMERA_TWO_WAY_AUDIO,
                    Capability.CAMERA_OSD,
                    Capability.CAMERA_PRIVACY_MASK,
                ],
                models=["*PTZ*", "*SD*", "*"],
            ),
            "nvr": DeviceTypeCapabilities(
                module="cameras",
                capabilities=[
                    Capability.DEVICE_INFO,
                    Capability.DEVICE_REBOOT,
                    Capability.NVR_RECORDING,
                    Capability.NVR_PLAYBACK,
                    Capability.NVR_SEARCH,
                    Capability.NVR_CHANNEL_MANAGEMENT,
                ],
                models=["*"],
            ),
        },
        auth_methods=["wsse", "digest", "username_token"],
        rate_limit_calls_per_minute=30,
        rate_limit_concurrent=2,
        default_sync_interval=120,
        min_sync_interval=60,
        supports_webhooks=False,
        supports_real_time_events=True,
        supports_bulk_operations=False,
    )

    #: ``search_recordings`` lists what the device holds, not what lies in the window it is
    #: given, and its rows have no start or end: a recording timeline made of it was
    #: always empty and read as "no footage" (E455).
    searches_recordings_by_time: ClassVar[bool] = False

    def __init__(self, host: str, username: str, password: str, **kwargs: Any):
        super().__init__(host, username, password, **kwargs)
        self.port: int = int(kwargs.get("port", 80))
        self.use_ssl: bool = kwargs.get("use_ssl", False)
        # On-prem cameras typically use self-signed certs — verify=False is default
        # but can be enabled when proper CA certs are deployed
        self._ssl_verify: bool = kwargs.get("ssl_verify", False)
        # True only when ``host`` is an IP address the caller checked (the
        # stored-host guard). Basic auth sends the login in clear, so it is
        # never offered to a name that could resolve somewhere else.
        self._host_pinned: bool = bool(kwargs.get("host_pinned", False))
        self._channel: int = kwargs.get("channel", 1)
        self._wsdl_dir: str | None = kwargs.get("wsdl_dir")

        # ONVIF client (from onvif-zeep)
        self._cam: Any = None  # ONVIFCamera instance
        self._device_info: dict[str, str] = {}
        #: False when the channels were asked for and could not be read: an NVR sync must
        #: not read that as an NVR without channels.
        self.channel_list_read = True
        self._onvif_caps: ONVIFCapabilities = ONVIFCapabilities()

        # Service proxy cache — lazily created
        self._media_service: Any = None
        self._media2_service: Any = None
        self._ptz_service: Any = None
        self._imaging_service: Any = None
        self._events_service: Any = None
        self._recording_service: Any = None
        self._search_service: Any = None
        self._replay_service: Any = None
        self._analytics_service: Any = None
        # analytics.wsdl's rule engine binding (GetRules), which onvif-zeep never builds
        self._rule_engine_service: Any = None

        # Media profile cache
        self._profiles: list[Any] = []
        self._profile_token: str = ""
        self._sub_profile_token: str = ""
        # The video source tokens in GetVideoSources order, as get_channels numbers an
        # NVR's channels; None while unread.
        self._source_tokens: list[str] | None = None
        # The last source read failed: no channel is known until one succeeds.
        self._sources_unreadable = False
        # The device answered that it has no source list: channels are its profiles.
        self._no_source_list = False
        # profile token -> the stream address the camera reported (no login in it)
        self._stream_uris: dict[str, str] = {}
        #: Whether connect() asks for channel 1's. Off for a caller that shows no address,
        #: or asks for each channel's itself.
        self.asks_addresses = True
        # channel -> how long this connection has asked for its addresses, and the channels
        # that did not answer in that time (E525).
        self._address_seconds: dict[int, float] = {}
        self._silent_channels: set[int] = set()

        # httpx client for snapshot downloads
        self._http: httpx.AsyncClient | None = None

        # Subscription state
        self._pullpoint: Any = None

    # =========================================================================
    # Connection Management
    # =========================================================================

    async def test_connection(self) -> AdapterResult:
        """Test if the ONVIF device is reachable and credentials are valid."""
        cam = None
        try:
            cam = await self._create_onvif_camera()
            info = await self._run_in_executor(cam.devicemgmt.GetDeviceInformation)
            return AdapterResult.ok(
                {
                    "manufacturer": _safe_str(info.Manufacturer),
                    "model": _safe_str(info.Model),
                    "firmware": _safe_str(info.FirmwareVersion),
                    "serial": _safe_str(info.SerialNumber),
                    "hardware_id": _safe_str(info.HardwareId),
                }
            )
        except Exception as exc:
            logger.warning("ONVIF test_connection failed for %s:%d: %s", self.host, self.port, exc)
            # A refused certificate first: the HTTP library's error for it is an OSError,
            # which read "Connection timed out" (a camera may redirect to HTTPS).
            certificate = tls_verify_failure(exc)
            if certificate:
                return AdapterResult.fail(
                    f"Connection failed. {certificate}", error_code="CONN_FAILED"
                )
            refused = _name_refusal(exc)
            if refused:
                return AdapterResult.fail(f"Connection failed. {refused}", error_code="CONN_FAILED")
            # Classify by exception type first, message string as fallback
            if isinstance(exc, (PermissionError,)):
                return AdapterResult.fail("Authentication failed", error_code="AUTH_FAILED")
            if isinstance(exc, (TimeoutError, OSError, ConnectionError)):
                return AdapterResult.fail("Connection timed out", error_code="TIMEOUT")
            err_str = str(exc).lower()
            if _says_login_refused(exc, self.host):
                return AdapterResult.fail("Authentication failed", error_code="AUTH_FAILED")
            if "timeout" in err_str or "timed out" in err_str:
                return AdapterResult.fail("Connection timed out", error_code="TIMEOUT")
            return AdapterResult.fail("Connection test failed")
        finally:
            if cam:
                try:
                    cam.transport.session.close()
                except Exception:
                    logger.debug("Failed to close ONVIF test session")

    async def connect(self) -> bool:
        """
        Establish ONVIF session: create camera client, fetch device info,
        detect capabilities, and cache media profiles.
        """
        try:
            self._cam = await self._create_onvif_camera()

            # 1. Device information
            info = await self._run_in_executor(self._cam.devicemgmt.GetDeviceInformation)
            self._device_info = {
                "manufacturer": _safe_str(info.Manufacturer),
                "model": _safe_str(info.Model),
                "firmware": _safe_str(info.FirmwareVersion),
                "serial": _safe_str(info.SerialNumber),
                "hardware_id": _safe_str(info.HardwareId),
            }

            # 2. Detect capabilities / services
            await self._detect_capabilities()

            # 3. Cache media profiles, and the camera's own stream addresses
            await self._cache_media_profiles()
            if self.asks_addresses:
                await self._cache_stream_uris()

            # 4. Create httpx client for snapshots
            self._http = build_async_client(
                timeout=15.0,
                limits=httpx.Limits(max_connections=5, max_keepalive_connections=2),
                verify=self._ssl_verify,
            )

            self._connected = True
            logger.info(
                "Connected to ONVIF device %s (%s %s) at %s:%d — profiles: %s",
                self._device_info.get("serial", "?"),
                self._device_info.get("manufacturer", "?"),
                self._device_info.get("model", "?"),
                self.host,
                self.port,
                ", ".join(self._onvif_caps.profile_names()) or "none",
            )
            return True

        except AdapterAuthenticationError:
            self._connected = False
            await self._cleanup()
            raise
        except AdapterConnectionError:
            self._connected = False
            await self._cleanup()
            raise
        except Exception as exc:
            self._connected = False
            await self._cleanup()
            logger.error("ONVIF connect to %s:%d failed: %s", self.host, self.port, exc)
            refused = _name_refusal(exc)
            if refused:
                raise AdapterConnectionError(
                    f"ONVIF connection failed. {refused}", adapter_id="onvif"
                )
            # Detect auth failures by exception type first, then by message as fallback
            if isinstance(exc, (PermissionError,)):
                raise AdapterAuthenticationError(
                    "ONVIF authentication failed",
                    adapter_id="onvif",
                )
            if _says_login_refused(exc, self.host):
                raise AdapterAuthenticationError(
                    "ONVIF authentication failed",
                    adapter_id="onvif",
                )
            if isinstance(exc, (TimeoutError, OSError, ConnectionError)):
                raise AdapterConnectionError(
                    "ONVIF connection timed out",
                    adapter_id="onvif",
                )
            raise AdapterConnectionError(
                "ONVIF connection failed",
                adapter_id="onvif",
            )

    async def disconnect(self) -> None:
        """Close all connections and clean up resources."""
        await self._cleanup()
        self._connected = False

    async def _cleanup(self) -> None:
        """Release resources."""
        if self._pullpoint is not None:
            with contextlib.suppress(Exception):
                await self._run_in_executor(self._pullpoint.Unsubscribe)
            self._pullpoint = None

        if self._http:
            # Detach first so a failing aclose() can never leave a half-closed
            # client reachable: get_snapshot()'s `if not self._http` guard would
            # otherwise pass and reuse a broken transport.
            http, self._http = self._http, None
            with contextlib.suppress(Exception):
                await http.aclose()

        if self._cam:
            with contextlib.suppress(Exception):
                self._cam.transport.session.close()
        self._cam = None
        self._media_service = None
        self._media2_service = None
        self._ptz_service = None
        self._imaging_service = None
        self._events_service = None
        self._recording_service = None
        self._search_service = None
        self._replay_service = None
        self._analytics_service = None
        self._rule_engine_service = None
        self._profiles = []
        self._source_tokens = None
        self._sources_unreadable = False
        self._no_source_list = False
        self._address_seconds = {}
        self._silent_channels = set()

    # =========================================================================
    # ONVIF Client Helpers
    # =========================================================================

    def _soap_transport(self) -> Any:
        """zeep's transport for the camera: bounded connect and call times, one
        connection per call, and a session that follows a redirect only on its own
        origin and sends every call to the camera's host
        (:func:`same_origin_soap_session`)."""
        from zeep.transports import Transport

        transport = Transport(
            session=same_origin_soap_session(self.host), timeout=10, operation_timeout=30
        )
        # One TCP connection per SOAP call. The older lab camera (DS-2CD2183G0-I,
        # V5.6.821) drops a kept-alive connection without answering about once in
        # twelve connects (RemoteDisconnected), and requests does not retry a POST,
        # so the call failed; with "Connection: close" 0 of 36 failed (2026-12-09).
        transport.session.headers["Connection"] = "close"
        return transport

    async def _create_onvif_camera(self) -> Any:
        """Create and update an ONVIFCamera client."""
        try:
            from onvif import ONVIFCamera
        except ImportError:
            raise AdapterConnectionError(
                "onvif-zeep library is not installed. Install it with: pip install onvif-zeep",
                adapter_id="onvif",
            )

        kwargs: dict[str, Any] = {
            # The library makes the device's first address of it as it is, and one with a
            # bare IPv6 address cannot be read: such a camera never connected (E595).
            "host": url_host(self.host),
            "port": self.port,
            "user": self.username,
            "passwd": self.password,
        }
        if self._wsdl_dir:
            kwargs["wsdl_dir"] = self._wsdl_dir

        # SECURITY: harden the live ONVIF/zeep SOAP
        # transport against a malicious/compromised camera.
        #   - XXE / external-entity expansion is already blocked: zeep 4.3.2's
        #     loader parses with resolve_entities=False (verified), so a hostile
        #     SOAP body can't pull external entities / billion-laughs via DTD.
        #   - A slow-loris / hung-read DoS: the zeep Transport has explicit connect
        #     and operation timeouts (the default onvif-zeep client has none).
        #   - A redirect off the camera's origin is not followed (S13-1).
        # No fallback to zeep's default transport: that one follows a redirect
        # anywhere, so a transport that cannot be built fails the connect.
        kwargs["transport"] = self._soap_transport()

        # Both in a thread: the constructor calls update_xaddrs() as well, which asks the
        # device. One that never answers held up every other request until the timeouts
        # above (E830).
        cam = await self._run_in_executor(partial(ONVIFCamera, **kwargs))

        # ONVIFCamera.update_xaddrs() is a coroutine in newer versions,
        # but synchronous in older ones.  Handle both.
        update = await self._run_in_executor(cam.update_xaddrs)
        if asyncio.iscoroutine(update) or asyncio.isfuture(update):
            await update

        return cam

    async def _run_in_executor(self, func: Any, *args: Any) -> Any:
        """
        Run a blocking zeep/ONVIF call in the default executor so it
        does not block the event loop.

        onvif-zeep service methods are synchronous (zeep uses requests
        under the hood).  Wrapping them here keeps the adapter fully async.

        A read that fails before the staged apply it serves sent any write is marked
        as such (``count_device_read``): its timeout left nothing unknown.
        """
        loop = asyncio.get_running_loop()
        return await count_device_read(loop.run_in_executor(None, func, *args))

    async def _write_in_executor(self, func: Any, *args: Any) -> Any:
        """``_run_in_executor`` for a call that changes the camera, counted for the
        staged apply that sends it (``count_device_write``; a SOAP fault is the
        camera's refusal). Camera writes were not counted, and the adapter answers a
        failed one with a result, so a preset save whose answer timed out was recorded
        failed (row 142)."""
        loop = asyncio.get_running_loop()
        return await count_device_write(loop.run_in_executor(None, func, *args))

    async def _get_service(self, service_name: str) -> Any:
        """Get or create an ONVIF service proxy by name."""
        if not self._cam:
            raise AdapterConnectionError("Not connected — call connect() first", adapter_id="onvif")

        if service_name not in _ONVIF_SERVICES:
            logger.warning("Rejected unknown ONVIF service name: %s", service_name)
            return None

        attr = f"_{service_name}_service"
        cached = getattr(self, attr, None)
        if cached is not None:
            return cached

        try:
            svc = await self._run_in_executor(self._cam.create_onvif_service, service_name)
            setattr(self, attr, svc)
            return svc
        except Exception as exc:
            logger.debug("Failed to create ONVIF %s service: %s", service_name, exc)
            return None

    # =========================================================================
    # Capability Detection
    # =========================================================================

    async def _detect_capabilities(self) -> None:
        """Probe the device for supported ONVIF services and profiles."""
        caps = ONVIFCapabilities()

        # Try GetServices first (ONVIF 2.0+)
        try:
            params = self._cam.devicemgmt.create_type("GetServices")
            params.IncludeCapability = False
            services_raw = await self._run_in_executor(self._cam.devicemgmt.GetServices, params)
            svc_list = []
            for svc in services_raw:
                svc_list.append(
                    {
                        "Namespace": _safe_str(svc.Namespace),
                        "XAddr": _safe_str(svc.XAddr),
                    }
                )
            caps = parse_services_response(svc_list)
            self._learn_service_addresses(caps)
            logger.debug("Detected services via GetServices: %s", list(caps.services.keys()))
        except Exception:
            # Fallback to GetCapabilities (ONVIF 1.x)
            try:
                params = self._cam.devicemgmt.create_type("GetCapabilities")
                params.Category = "All"
                raw_caps = await self._run_in_executor(self._cam.devicemgmt.GetCapabilities, params)
                # Convert zeep object to dict-like access. Recording, search and replay
                # came after ONVIF 1.0, so they sit one level down, under Extension.
                extension = _extension_sections(raw_caps)
                cap_dict: dict[str, Any] = {}
                for attr_name in (
                    "Media",
                    "PTZ",
                    "Imaging",
                    "Events",
                    "Recording",
                    "Replay",
                    "Search",
                    "Analytics",
                ):
                    val = getattr(raw_caps, attr_name, None)
                    if val is None:
                        val = extension.get(attr_name)
                    if val is not None:
                        cap_dict[attr_name] = val
                caps = parse_legacy_capabilities(cap_dict)
                self._learn_service_addresses(caps)
                logger.debug("Detected capabilities via GetCapabilities (legacy)")
            except Exception as exc:
                logger.warning("Failed to detect capabilities: %s", exc)

        # Detect ONVIF profiles from scopes
        try:
            scopes = await self._run_in_executor(self._cam.devicemgmt.GetScopes)
            for scope in scopes:
                scope_str = (
                    _safe_str(scope.ScopeItem) if hasattr(scope, "ScopeItem") else _safe_str(scope)
                )
                scope_lower = scope_str.lower()
                if "/profile/" in scope_lower:
                    profile_name = scope_str.rsplit("/", 1)[-1].upper()
                    if profile_name in ("S", "G", "T", "C", "A", "Q"):
                        from app.adapters.onvif.profiles import ONVIFProfile

                        caps.profiles.append(ONVIFProfile(name=profile_name))
        except Exception:
            pass

        # Probe for PullPoint event support
        if caps.has_events:
            try:
                events_svc = await self._get_service("events")
                if events_svc:
                    await self._run_in_executor(events_svc.GetEventProperties)
                    caps.has_pull_point = True
            except Exception:
                pass

        self._onvif_caps = caps

    def _learn_service_addresses(self, caps: ONVIFCapabilities) -> None:
        """Give onvif-zeep the addresses of the recording, search and replay services.

        It keeps those at the top level of GetCapabilities only, and these three are
        under Extension: the services were never found, so every recording search and
        track list was empty (E533)."""
        known = getattr(self._cam, "xaddrs", None)
        if not isinstance(known, dict):
            return
        for suffix in (NS_RECORDING, NS_SEARCH, NS_REPLAY):
            for namespace, address in caps.services.items():
                if address and namespace.endswith(suffix):
                    known.setdefault(f"http://www.onvif.org/ver10/{suffix}", address)

    async def _cache_media_profiles(self) -> None:
        """Fetch and cache media profiles (main + sub stream)."""
        # Try Media2 first
        if self._onvif_caps.has_media2:
            try:
                media2 = await self._get_service("media2")
                if media2:
                    self._profiles = await self._run_in_executor(media2.GetProfiles)
                    if self._profiles:
                        self._profile_token = _safe_str(self._profiles[0].token)
                        if len(self._profiles) > 1:
                            self._sub_profile_token = _safe_str(self._profiles[1].token)
                        self._media2_service = media2
                        logger.debug(
                            "Cached %d Media2 profiles (main=%s)",
                            len(self._profiles),
                            self._profile_token,
                        )
                        return
            except Exception as exc:
                logger.debug("Media2 profile fetch failed, falling back: %s", exc)

        # Fallback to Media1
        try:
            media = await self._get_service("media")
            if media:
                self._profiles = await self._run_in_executor(media.GetProfiles)
                if self._profiles:
                    self._profile_token = _safe_str(self._profiles[0].token)
                    if len(self._profiles) > 1:
                        self._sub_profile_token = _safe_str(self._profiles[1].token)
                    self._media_service = media
                    logger.debug(
                        "Cached %d Media profiles (main=%s)",
                        len(self._profiles),
                        self._profile_token,
                    )
                    # Always: profiles that all name source A do not show a single
                    # camera. Sources B, A with no profile of B, get_channels shows B as
                    # channel 1, and a new adapter (a PTZ request's) that skipped the
                    # read sent channel 1's command to A.
                    await self._read_source_tokens()
                    # Detect PTZ support from profiles
                    for profile in self._profiles:
                        if hasattr(profile, "PTZConfiguration") and profile.PTZConfiguration:
                            self._onvif_caps.has_ptz = True
                            break
                    # Detect audio
                    for profile in self._profiles:
                        if (
                            hasattr(profile, "AudioSourceConfiguration")
                            and profile.AudioSourceConfiguration
                        ):
                            self._onvif_caps.has_audio = True
                            break
                        if (
                            hasattr(profile, "AudioEncoderConfiguration")
                            and profile.AudioEncoderConfiguration
                        ):
                            self._onvif_caps.has_audio = True
                            break
        except Exception as exc:
            logger.warning("Failed to get media profiles: %s", exc)

    def _get_profile_token(self, stream: str = "main") -> str:
        """Get the profile token for a given stream type."""
        if stream == "sub" and self._sub_profile_token:
            return self._sub_profile_token
        return self._profile_token

    # =========================================================================
    # Discovery Methods (BaseAdapter interface)
    # =========================================================================

    @property
    def offers_ptz(self) -> bool:
        """Whether a media profile read at connect names a PTZ configuration (E1811). Not
        whether the device has a PTZ service: a fixed camera can advertise one too (E1822)."""
        return any(getattr(profile, "PTZConfiguration", None) for profile in self._profiles)

    @property
    def device_info(self) -> dict[str, str]:
        """What the device said about itself at connect, under the names the camera import
        reads from every adapter (ONVIF has no device name, id or type of its own). The
        import found no such attribute here, so no ONVIF device could be added (E160)."""
        info = dict(self._device_info)
        if info.get("model"):
            info["deviceName"] = info["model"]
        return info

    async def discover_devices(self) -> list[DiscoveredDevice]:
        """Discover the device itself.  For NVRs, also enumerate channels."""
        if not self._connected:
            await self.connect()

        device = await self._build_discovered_device()
        devices: list[DiscoveredDevice] = [device]

        # If this is an NVR, try to enumerate video sources as channels
        if device.device_type == "nvr":
            self.channel_list_read = False
            try:
                channels = await self.get_channels()
                self.channel_list_read = True
                for ch in channels:
                    ch_caps = [Capability.CAMERA_SNAPSHOT, Capability.CAMERA_STREAM_RTSP]
                    if self._onvif_caps.has_ptz:
                        ch_caps.extend([Capability.CAMERA_PTZ, Capability.CAMERA_PTZ_PRESETS])
                    if self._onvif_caps.has_audio:
                        ch_caps.append(Capability.CAMERA_AUDIO)

                    cam_dev = DiscoveredDevice(
                        mac_address=device.mac_address,
                        ip_address=self.host,
                        name=ch.get("name", f"Channel {ch.get('id', '?')}"),
                        vendor=self._device_info.get("manufacturer", "ONVIF"),
                        model=ch.get("model", self._device_info.get("model", "")),
                        firmware_version=self._device_info.get("firmware"),
                        device_type="camera",
                        status="online" if ch.get("online", True) else "offline",
                        serial_number=device.serial_number,
                        capabilities=ch_caps,
                        raw_data={
                            "channel_id": ch.get("id", 0),
                            "online": ch.get("online", True),
                            "profile_token": ch.get("profile_token", ""),
                            "source_token": ch.get("source_token", ""),
                            "parent_nvr_serial": device.serial_number or "",
                        },
                    )
                    devices.append(cam_dev)
            except Exception as exc:
                logger.warning("Channel enumeration failed: %s", exc)

        return devices

    async def get_device_status(self, device_id: str) -> dict[str, Any]:
        """Get current device status."""
        if not self._connected:
            await self.connect()
        return {
            "status": "online",
            "ip_address": self.host,
            "port": self.port,
            "manufacturer": self._device_info.get("manufacturer"),
            "model": self._device_info.get("model"),
            "firmware": self._device_info.get("firmware"),
            "serial": self._device_info.get("serial"),
            "profiles": self._onvif_caps.profile_names(),
        }

    async def get_device_info(self, device_id: str) -> DiscoveredDevice | None:
        """Get detailed device information."""
        devices = await self.discover_devices()
        return devices[0] if devices else None

    async def mac_address(self) -> str:
        """The MAC address of its first network interface, "" when it names none."""
        # Try to get MAC address (async to avoid blocking event loop)
        mac = ""
        try:
            if self._cam:
                ifaces = await self._run_in_executor(self._cam.devicemgmt.GetNetworkInterfaces)
                if ifaces:
                    hw = getattr(ifaces[0], "Info", None)
                    if hw:
                        mac = _safe_str(getattr(hw, "HwAddress", ""))
        except Exception:
            pass
        return mac if len(mac) <= 17 else ""  # what the column holds

    async def _build_discovered_device(self) -> DiscoveredDevice:
        """Build a DiscoveredDevice from cached device info."""
        model = self._device_info.get("model", "").upper()

        device_type = "camera"
        if "nvr" in model.lower() or "dvr" in model.lower():
            device_type = "nvr"
        elif self._onvif_caps.has_ptz:
            device_type = "camera_ptz"

        caps = self._onvif_caps.to_freesdn_capabilities(device_type)

        return DiscoveredDevice(
            mac_address=await self.mac_address(),
            ip_address=self.host,
            name=self._device_info.get("model", self.host),
            vendor=self._device_info.get("manufacturer", "ONVIF"),
            model=self._device_info.get("model", "unknown"),
            firmware_version=self._device_info.get("firmware"),
            device_type=device_type,
            status="online",
            serial_number=self._device_info.get("serial"),
            capabilities=caps,
            raw_data=dict(self._device_info),
        )

    # =========================================================================
    # Device Info & System
    # =========================================================================

    async def get_full_system_info(self) -> dict[str, Any]:
        """
        Aggregate device information in a single call.
        Combines device info, capabilities, network interfaces, and time.
        """
        if not self._connected:
            await self.connect()

        async def _safe(coro: Any, fallback: Any) -> Any:
            try:
                return await coro
            except Exception:
                return fallback

        # One after the other: a client's calls share the object that signs them, which keeps
        # the time of the call it is signing.
        net_ifaces = await _safe(self.get_network_interfaces(), [])
        time_info = await _safe(self.get_time_info(), {})

        return {
            "device": dict(self._device_info),
            "capabilities": {
                "profiles": self._onvif_caps.profile_names(),
                "has_ptz": self._onvif_caps.has_ptz,
                "has_audio": self._onvif_caps.has_audio,
                "has_recording": self._onvif_caps.has_recording,
                "has_analytics": self._onvif_caps.has_analytics,
                "has_events": self._onvif_caps.has_events,
                "has_media2": self._onvif_caps.has_media2,
                "media_profiles": len(self._profiles),
            },
            "network_interfaces": net_ifaces,
            "time": time_info,
        }

    async def get_time_info(self) -> dict[str, Any]:
        """Get device date/time and NTP configuration."""
        if not self._connected or not self._cam:
            await self.connect()

        try:
            dt_info = await self._run_in_executor(self._cam.devicemgmt.GetSystemDateAndTime)

            result: dict[str, Any] = {
                "time_mode": _safe_str(dt_info.DateTimeType, "Manual"),
                "daylight_savings": getattr(dt_info, "DaylightSavings", False),
            }

            # UTC date/time
            utc = getattr(dt_info, "UTCDateTime", None)
            if utc:
                d = getattr(utc, "Date", None)
                t = getattr(utc, "Time", None)
                if d and t:
                    with contextlib.suppress(ValueError, TypeError):
                        result["device_time_utc"] = datetime(
                            _safe_int(d.Year),
                            _safe_int(d.Month),
                            _safe_int(d.Day),
                            _safe_int(t.Hour),
                            _safe_int(t.Minute),
                            _safe_int(t.Second),
                            tzinfo=UTC,
                        ).isoformat()

            # Timezone
            tz = getattr(dt_info, "TimeZone", None)
            if tz:
                result["time_zone"] = _safe_str(getattr(tz, "TZ", ""))

            # NTP info
            try:
                ntp_info = await self._run_in_executor(self._cam.devicemgmt.GetNTP)
                if ntp_info and hasattr(ntp_info, "NTPManual"):
                    servers = ntp_info.NTPManual or []
                    result["ntp_servers"] = [
                        _safe_str(getattr(s, "IPv4Address", "") or getattr(s, "DNSname", ""))
                        for s in servers
                    ]
                result["ntp_from_dhcp"] = getattr(ntp_info, "FromDHCP", False)
            except Exception:
                pass

            return result
        except Exception as exc:
            logger.warning("Failed to get time info: %s", exc)
            return {}

    async def get_network_interfaces(self) -> list[dict[str, Any]]:
        """Get network interface configuration.

        Raises:
            AdapterError: it could not be read (E1474).
        """
        if not self._connected or not self._cam:
            await self.connect()

        try:
            ifaces_raw = await self._run_in_executor(self._cam.devicemgmt.GetNetworkInterfaces)

            interfaces: list[dict[str, Any]] = []
            for iface in ifaces_raw or []:
                entry: dict[str, Any] = {
                    "token": _safe_str(getattr(iface, "token", "")),
                    "enabled": getattr(iface, "Enabled", True),
                }

                info = getattr(iface, "Info", None)
                if info:
                    entry["name"] = _safe_str(getattr(info, "Name", ""))
                    entry["mac_address"] = _safe_str(getattr(info, "HwAddress", ""))
                    entry["mtu"] = _safe_int(getattr(info, "MTU", 1500))

                ipv4 = getattr(iface, "IPv4", None)
                if ipv4:
                    entry["ipv4_enabled"] = getattr(ipv4, "Enabled", True)
                    cfg = getattr(ipv4, "Config", None)
                    if cfg:
                        entry["dhcp"] = getattr(cfg, "DHCP", False)
                        manual = getattr(cfg, "Manual", None)
                        if manual and len(manual) > 0:
                            addr_obj = manual[0]
                            entry["ip_address"] = _safe_str(getattr(addr_obj, "Address", ""))
                            entry["prefix_length"] = _safe_int(
                                getattr(addr_obj, "PrefixLength", 24)
                            )

                        from_dhcp = getattr(cfg, "FromDHCP", None)
                        if from_dhcp:
                            entry["dhcp_address"] = _safe_str(getattr(from_dhcp, "Address", ""))

                interfaces.append(entry)

            return interfaces
        except Exception as exc:
            if _not_implemented(exc):
                return []
            logger.warning("Failed to get network interfaces: %s", exc)
            raise AdapterError(
                "The network interfaces could not be read", adapter_id="onvif"
            ) from exc

    # =========================================================================
    # Snapshots
    # =========================================================================

    async def get_snapshot(
        self,
        device_id: str = "",
        channel: int = 1,
        stream: str = "main",
    ) -> bytes:
        """
        Capture a JPEG snapshot from the camera.

        Uses GetSnapshotUri from Media or Media2 service, then downloads
        the JPEG via HTTP with digest auth.
        """
        if not self._connected:
            await self.connect()

        snapshot_uri = await self._get_snapshot_uri(channel, stream)
        if not snapshot_uri:
            raise AdapterConnectionError("Camera did not return a snapshot URI", adapter_id="onvif")

        # The host is replaced in case the camera returned an internal IP. The port is the
        # one the camera named: its pictures are often on 80 while ONVIF answers on 8000,
        # and asking the ONVIF port got no picture (E1469). That port comes second, for a
        # camera behind a forwarded port, which cannot name the one it is reached on.
        try:
            named = urlparse(snapshot_uri)
            first = named.port or (443 if named.scheme == "https" else 80)
        except ValueError as exc:
            raise AdapterConnectionError(
                "Camera returned a snapshot URI that cannot be read", adapter_id="onvif"
            ) from exc
        ports = dict.fromkeys((first, self.port))
        failure: AdapterConnectionError | None = None
        for port in ports:
            try:
                return await self._fetch_snapshot(_rewrite_uri_host(snapshot_uri, self.host, port))
            except AdapterConnectionError as exc:
                failure = failure or exc
        assert failure is not None  # there is always a port to try
        raise failure

    async def _fetch_snapshot(self, snapshot_uri: str) -> bytes:
        """The picture at an address of the camera."""
        if not self._http:
            self._http = build_async_client(timeout=15.0, verify=self._ssl_verify)

        _MAX_SNAPSHOT_BYTES = 10 * 1024 * 1024  # 10 MB

        try:
            response = await self._http.get(
                snapshot_uri,
                auth=httpx.DigestAuth(self.username, self.password),
                timeout=15.0,
            )
            if response.status_code == 200:
                if len(response.content) > _MAX_SNAPSHOT_BYTES:
                    raise AdapterConnectionError("Snapshot response too large", adapter_id="onvif")
                content_type = response.headers.get("content-type", "")
                # Accept image/* content-type, or detect JPEG magic bytes if no content-type
                if "image" in content_type or response.content[:3] == b"\xff\xd8\xff":
                    return response.content

            # Some cameras need basic auth instead of digest. Only offered to a
            # checked address: Basic sends the stored login in clear.
            if response.status_code == 401 and self._host_pinned:
                response = await self._http.get(
                    snapshot_uri,
                    auth=httpx.BasicAuth(self.username, self.password),
                    timeout=15.0,
                )
                if response.status_code == 200:
                    if len(response.content) > _MAX_SNAPSHOT_BYTES:
                        raise AdapterConnectionError(
                            "Snapshot response too large", adapter_id="onvif"
                        )
                    ct = response.headers.get("content-type", "")
                    if "image" in ct or response.content[:3] == b"\xff\xd8\xff":
                        return response.content

            raise AdapterConnectionError(
                f"Snapshot failed: HTTP {response.status_code}",
                adapter_id="onvif",
            )
        except httpx.TimeoutException:
            raise AdapterConnectionError("Snapshot download timed out", adapter_id="onvif")
        except AdapterConnectionError:
            raise
        except Exception as exc:
            logger.error("Snapshot failed for %s: %s", self.host, exc)
            raise AdapterConnectionError("Snapshot failed", adapter_id="onvif")

    async def _get_snapshot_uri(self, channel: int = 1, stream: str = "main") -> str:
        """Get the snapshot URI from Media2 or Media1 service."""
        profile_token = self._resolve_profile_token(channel, stream)
        if not profile_token:
            return ""

        # Try Media2 first
        if self._media2_service:
            try:
                params = self._media2_service.create_type("GetSnapshotUri")
                params.ProfileToken = profile_token
                result = await self._run_in_executor(self._media2_service.GetSnapshotUri, params)
                uri = _safe_str(result)
                if uri:
                    return uri
            except Exception as exc:
                logger.debug("Media2 GetSnapshotUri failed: %s", exc)

        # Fallback to Media1
        if self._media_service:
            try:
                params = self._media_service.create_type("GetSnapshotUri")
                params.ProfileToken = profile_token
                result = await self._run_in_executor(self._media_service.GetSnapshotUri, params)
                uri = _safe_str(getattr(result, "Uri", result))
                if uri:
                    return uri
            except Exception as exc:
                logger.debug("Media GetSnapshotUri failed: %s", exc)

        return ""

    # =========================================================================
    # RTSP Streaming
    # =========================================================================

    def get_rtsp_url(  # type: ignore[override]
        self,
        device_id: str = "",
        channel: int = 1,
        stream: str = "main",
    ) -> str:
        """
        Build RTSP URL for live streaming.

        If a stream URI was cached during profile detection, rewrite it
        with correct host.  Otherwise build a standard ONVIF RTSP path.
        """
        # Try to get URI from cached profiles
        profile_token = self._resolve_profile_token(channel, stream)
        if not profile_token:
            # Fallback: generic RTSP path
            return f"rtsp://***:***@{url_host(self.host)}:554/stream{channel}"

        reported = self._stream_uris.get(profile_token)
        if reported:
            # The camera's own address (connect() asked for it), login masked.
            parts = urlsplit(reported)
            return urlunsplit(parts._replace(netloc=f"***:***@{parts.netloc}"))

        # The camera gave no address: a guess at the common ONVIF path.
        return f"rtsp://***:***@{url_host(self.host)}:554/onvif/profile/{profile_token}"

    async def get_stream_url(
        self,
        device_id: str = "",
        channel: int = 1,
        stream: str = "main",
    ) -> str:
        """
        Get the actual RTSP stream URI from the camera via ONVIF.

        This is the async version that queries the device.
        """
        if not self._connected:
            await self.connect()

        profile_token = self._resolve_profile_token(channel, stream)
        if not profile_token:
            return ""
        return await self._camera_stream_uri(profile_token) or self.get_rtsp_url(
            device_id, channel, stream
        )

    async def _camera_stream_uri(self, profile_token: str) -> str:
        """The RTSP address the camera reports for a profile, its host set to the one
        FreeSDN reaches it at and any login dropped; "" when it reports none."""
        uri = ""
        if self._media2_service:
            try:
                params = self._media2_service.create_type("GetStreamUri")
                params.Protocol = "RTSP"
                params.ProfileToken = profile_token
                result = await self._run_in_executor(self._media2_service.GetStreamUri, params)
                uri = _safe_str(result)
            except Exception as exc:
                logger.debug("Media2 GetStreamUri failed: %s", exc)
        if not uri and self._media_service:
            try:
                # StreamSetup and Transport are types of ONVIF's schema namespace, not of
                # the media service's, so they go as plain data (create_type("StreamSetup")
                # raised LookupError on every Media1 camera: the address was always a guess).
                params = {
                    "ProfileToken": profile_token,
                    "StreamSetup": {"Stream": "RTP-Unicast", "Transport": {"Protocol": "RTSP"}},
                }
                result = await self._run_in_executor(self._media_service.GetStreamUri, params)
                uri = _safe_str(getattr(result, "Uri", result))
            except Exception as exc:
                logger.debug("Media GetStreamUri failed: %s", exc)
        address = _rewrite_uri_host(uri, self.host) if uri else ""
        if address:
            self._stream_uris[profile_token] = address
        return address

    @contextlib.asynccontextmanager
    async def _address_time(self, channel: int, until: float | None = None) -> AsyncIterator[None]:
        """The time a channel is asked for its addresses in: 5 s for all calls of a connection
        together, and not past ``until`` (the event loop's clock). One call alone may hang for
        30 s, and there are up to six. What came in before stays; a channel that did not
        answer in time is not asked again."""
        clock = asyncio.get_running_loop().time
        began, asked = clock(), self._address_seconds.get(channel, 0.0)
        end = began + _CHANNEL_ADDRESS_SECONDS - asked
        try:
            async with asyncio.timeout_at(end if until is None else min(end, until)):
                yield
        except TimeoutError:
            self._silent_channels.add(channel)
        self._address_seconds[channel] = asked + clock() - began

    async def reported_addresses(
        self, channel: int, fields: Collection[str] = ADDRESS_FIELDS, *, until: float | None = None
    ) -> dict[str, str | None]:
        """The addresses the device itself reports for a channel's own profiles: main and
        sub stream and snapshot, on the host FreeSDN reaches it at and without a login.
        None for one it does not report: a stored guess would never be corrected (E525).

        It is asked for ``fields`` only, in the time ``_address_time`` gives it.

        Not named get_...: the base class answers those for every adapter, so a caller could
        not tell which adapters have it."""
        out: dict[str, str | None] = dict.fromkeys(ADDRESS_FIELDS)
        tokens = {
            "rtsp_main_stream": self._resolve_profile_token(channel, "main"),
            "rtsp_sub_stream": self._resolve_profile_token(channel, "sub"),
        }
        out.update({field: self._stream_uris.get(token) for field, token in tokens.items()})
        if channel in self._silent_channels:
            return out
        # An address that cannot be read (ValueError) counts as not reported: it must not
        # cost the recorder's other cameras their import.
        async with self._address_time(channel, until):
            for field, token in tokens.items():
                if field in fields and token and not out[field]:
                    with contextlib.suppress(ValueError):
                        out[field] = await self._camera_stream_uri(token) or None
            if "snapshot_url" in fields:
                snapshot = await self._get_snapshot_uri(channel)
                with contextlib.suppress(ValueError):
                    # On the port the device names, as get_snapshot fetches it.
                    out["snapshot_url"] = _rewrite_uri_host(snapshot, self.host) or None
        return out

    async def _cache_stream_uris(self) -> None:
        """Ask the camera for the main and sub stream addresses of channel 1 (best effort: a
        camera that will not say keeps the guessed path)."""
        async with self._address_time(1):
            for token in dict.fromkeys(self._resolve_profile_token(1, s) for s in ("main", "sub")):
                if token:
                    with contextlib.suppress(ValueError):  # an address that cannot be read
                        await self._camera_stream_uri(token)

    # =========================================================================
    # PTZ Control
    # =========================================================================

    async def ptz_control(
        self,
        device_id: str = "",
        action: str = "stop",
        speed: int = 50,
        channel: int | None = None,
        *,
        force: bool = False,
    ) -> AdapterResult:
        """
        Continuous PTZ movement via ONVIF PTZ service.

        Args:
            device_id: Device identifier (unused for direct connection).
            action: One of up / down / left / right / zoom_in / zoom_out /
                    up_left / up_right / down_left / down_right / stop.
            speed: Speed 1-100 (mapped to ONVIF 0.0-1.0 range).
            channel: Optional channel override.
            force: Opt in to the live write under ADAPTER_READ_ONLY.
        """
        if is_ptz_stop(action):
            _enforce_read_only(force=force, action="PTZ stop")
        else:
            _enforce_read_only(force=force, action="PTZ control")
        if not self._connected:
            await self.connect()

        if not self._onvif_caps.has_ptz:
            return AdapterResult.fail("Device does not support PTZ", error_code="NOT_SUPPORTED")

        ptz = await self._get_service("ptz")
        if not ptz:
            return AdapterResult.fail("PTZ service not available", error_code="NOT_SUPPORTED")

        profile_token = self._resolve_profile_token(channel or self._channel)
        if not profile_token:
            return AdapterResult.fail("No media profile available")

        # Normalise speed to 0.0-1.0
        norm_speed = max(0.01, min(1.0, speed / 100.0))

        # Action mapping: (pan, tilt, zoom) as sign multipliers
        _ACTION_MAP: dict[str, tuple[float, float, float]] = {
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

        try:
            if action.lower() == "stop":
                params = ptz.create_type("Stop")
                params.ProfileToken = profile_token
                params.PanTilt = True
                params.Zoom = True
                await self._write_in_executor(ptz.Stop, params)
            else:
                params = ptz.create_type("ContinuousMove")
                params.ProfileToken = profile_token
                # Plain dicts: PTZSpeed and its vectors are types of ONVIF's schema
                # namespace, not of the PTZ service's, so create_type raised LookupError
                # and no move was ever sent (E172; as StreamSetup above).
                params.Velocity = {
                    "PanTilt": {"x": vec[0] * norm_speed, "y": vec[1] * norm_speed},
                    "Zoom": {"x": vec[2] * norm_speed},
                }
                # Auto-stop after 5 seconds if client doesn't send stop
                params.Timeout = "PT5S"
                await self._write_in_executor(ptz.ContinuousMove, params)

            return AdapterResult.ok({"action": action, "speed": speed})
        except AdapterError:
            # Connection/auth/read-only refusals carry their own HTTP mapping
            # (conn->502, auth->401, read-only->403). Re-raise so the middleware
            # classifies them instead of collapsing every failure into a 500.
            raise
        except Exception as exc:
            logger.error("PTZ control failed for %s: %s", self.host, exc)
            return AdapterResult.fail("PTZ control failed", error_code="PTZ_FAILED")

    async def get_presets(
        self,
        device_id: str = "",
        channel: int | None = None,
    ) -> list[dict[str, Any]]:
        """Get all PTZ presets; empty for a camera without them.

        Raises:
            AdapterError: they could not be read (E1474).
        """
        if not self._connected:
            await self.connect()

        if not self._onvif_caps.has_ptz:
            return []

        ptz = await self._get_service("ptz")
        if not ptz:
            return []

        profile_token = self._resolve_profile_token(channel or self._channel)
        if not profile_token:
            return []

        try:
            presets_raw = await self._run_in_executor(ptz.GetPresets, profile_token)

            presets: list[dict[str, Any]] = []
            for p in presets_raw or []:
                preset: dict[str, Any] = {
                    "id": _safe_int(getattr(p, "token", "0")),
                    "token": _safe_str(getattr(p, "token", "")),
                    "name": _safe_str(getattr(p, "Name", "")),
                }

                pos = getattr(p, "PTZPosition", None)
                if pos:
                    pt = getattr(pos, "PanTilt", None)
                    z = getattr(pos, "Zoom", None)
                    if pt:
                        preset["pan"] = float(getattr(pt, "x", 0))
                        preset["tilt"] = float(getattr(pt, "y", 0))
                    if z:
                        preset["zoom"] = float(getattr(z, "x", 0))

                presets.append(preset)

            return presets
        except Exception as exc:
            if _not_implemented(exc):
                return []
            logger.error("Failed to get PTZ presets: %s", exc)
            raise AdapterError("The PTZ presets could not be read", adapter_id="onvif") from exc

    async def goto_preset(
        self,
        device_id: str = "",
        preset: int | str = 1,
        channel: int | None = None,
        *,
        force: bool = False,
    ) -> AdapterResult:
        """Move camera to a saved PTZ preset."""
        _enforce_read_only(force=force, action="goto preset")
        if not self._connected:
            await self.connect()

        ptz = await self._get_service("ptz")
        if not ptz:
            return AdapterResult.fail("PTZ service not available")

        profile_token = self._resolve_profile_token(channel or self._channel)
        if not profile_token:
            return AdapterResult.fail("No media profile available")

        try:
            params = ptz.create_type("GotoPreset")
            params.ProfileToken = profile_token
            params.PresetToken = str(preset)
            await self._write_in_executor(ptz.GotoPreset, params)
            return AdapterResult.ok({"preset": preset})
        except Exception as exc:
            logger.error("Goto preset failed for %s: %s", self.host, exc)
            return AdapterResult.fail("Goto preset failed")

    async def set_preset(
        self,
        device_id: str = "",
        preset: int | str = 1,
        name: str = "",
        channel: int | None = None,
        *,
        force: bool = False,
    ) -> AdapterResult:
        """Save the current PTZ position as a preset."""
        _enforce_read_only(force=force, action="set preset")
        if not self._connected:
            await self.connect()

        ptz = await self._get_service("ptz")
        if not ptz:
            return AdapterResult.fail("PTZ service not available")

        profile_token = self._resolve_profile_token(channel or self._channel)
        if not profile_token:
            return AdapterResult.fail("No media profile available")

        try:
            params = ptz.create_type("SetPreset")
            params.ProfileToken = profile_token
            params.PresetToken = str(preset)
            if name:
                params.PresetName = name
            result = await self._write_in_executor(ptz.SetPreset, params)
            return AdapterResult.ok(
                {
                    "preset": str(preset),
                    "name": name,
                    "token": _safe_str(result),
                }
            )
        except Exception as exc:
            logger.error("Set preset failed for %s: %s", self.host, exc)
            return AdapterResult.fail("Set preset failed")

    async def delete_preset(
        self,
        device_id: str = "",
        preset: int | str = 1,
        channel: int | None = None,
        *,
        force: bool = False,
    ) -> AdapterResult:
        """Delete a PTZ preset."""
        _enforce_read_only(force=force, action="delete preset")
        if not self._connected:
            await self.connect()

        ptz = await self._get_service("ptz")
        if not ptz:
            return AdapterResult.fail("PTZ service not available")

        profile_token = self._resolve_profile_token(channel or self._channel)
        if not profile_token:
            return AdapterResult.fail("No media profile available")

        try:
            params = ptz.create_type("RemovePreset")
            params.ProfileToken = profile_token
            params.PresetToken = str(preset)
            await self._write_in_executor(ptz.RemovePreset, params)
            return AdapterResult.ok({"deleted": str(preset)})
        except Exception as exc:
            logger.error("Delete preset failed for %s: %s", self.host, exc)
            return AdapterResult.fail("Delete preset failed")

    # =========================================================================
    # Image Settings
    # =========================================================================

    async def get_image_settings(
        self,
        device_id: str = "",
        channel: int | None = None,
    ) -> dict[str, Any]:
        """Get image settings (brightness, contrast, saturation, sharpness)."""
        if not self._connected:
            await self.connect()

        if not self._onvif_caps.has_imaging:
            return {"error": "Imaging service not available"}

        imaging = await self._get_service("imaging")
        if not imaging:
            return {"error": "Imaging service not available"}

        # Get video source token from profile
        source_token = self._get_video_source_token(channel or self._channel)
        if not source_token:
            return {"error": "No video source found"}

        try:
            params = imaging.create_type("GetImagingSettings")
            params.VideoSourceToken = source_token
            settings = await self._run_in_executor(imaging.GetImagingSettings, params)

            result: dict[str, Any] = {}

            # Standard settings
            result["brightness"] = _safe_int(getattr(settings, "Brightness", 50))
            result["contrast"] = _safe_int(getattr(settings, "Contrast", 50))
            result["saturation"] = _safe_int(getattr(settings, "ColorSaturation", 50))
            result["sharpness"] = _safe_int(getattr(settings, "Sharpness", 50))

            # Backlight compensation
            blc = getattr(settings, "BacklightCompensation", None)
            if blc:
                result["backlight_mode"] = _safe_str(getattr(blc, "Mode", "OFF"))
                result["backlight_level"] = _safe_int(getattr(blc, "Level", 0))

            # Exposure
            exposure = getattr(settings, "Exposure", None)
            if exposure:
                result["exposure_mode"] = _safe_str(getattr(exposure, "Mode", "AUTO"))
                result["exposure_min_gain"] = float(getattr(exposure, "MinGain", 0))
                result["exposure_max_gain"] = float(getattr(exposure, "MaxGain", 0))

            # White balance
            wb = getattr(settings, "WhiteBalance", None)
            if wb:
                result["white_balance_mode"] = _safe_str(getattr(wb, "Mode", "AUTO"))

            # Wide dynamic range
            wdr = getattr(settings, "WideDynamicRange", None)
            if wdr:
                result["wdr_mode"] = _safe_str(getattr(wdr, "Mode", "OFF"))
                result["wdr_level"] = _safe_int(getattr(wdr, "Level", 0))

            # IR cut filter (day/night)
            result["ir_cut_filter"] = _safe_str(getattr(settings, "IrCutFilter", "AUTO"))

            return result
        except Exception as exc:
            logger.error("get_image_settings failed for %s: %s", self.host, exc)
            return {"error": "Failed to retrieve image settings"}

    async def set_image_settings(
        self,
        settings: dict[str, Any],
        device_id: str = "",
        channel: int | None = None,
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        """Update image settings (brightness, contrast, saturation, sharpness)."""
        _enforce_read_only(force=force, action="set image settings")
        if not self._connected:
            await self.connect()

        imaging = await self._get_service("imaging")
        if not imaging:
            return {"success": False, "error": "Imaging service not available"}

        source_token = self._get_video_source_token(channel or self._channel)
        if not source_token:
            return {"success": False, "error": "No video source found"}

        try:

            def _clamp_img(val: Any, lo: float = 0.0, hi: float = 100.0) -> float:
                v = float(val)
                if not math.isfinite(v):
                    raise ValueError("non-finite imaging value")
                return max(lo, min(hi, v))

            # ImagingSettings20 is a type of ONVIF's schema namespace, not of the imaging
            # service's: create_type("ImagingSettings20") raised LookupError, so this write
            # never reached a camera (found on both lab cameras, 2026-12-09). Plain data
            # with only the levels asked for; the camera keeps the rest.
            img_settings: dict[str, float] = {}
            for key, element in (
                ("brightness", "Brightness"),
                ("contrast", "Contrast"),
                ("saturation", "ColorSaturation"),
                ("sharpness", "Sharpness"),
            ):
                if settings.get(key) is not None:
                    img_settings[element] = _clamp_img(settings[key])
            if not img_settings:
                return {"success": False, "error": "No image level to change"}
            params = {"VideoSourceToken": source_token, "ImagingSettings": img_settings}
            await self._write_in_executor(imaging.SetImagingSettings, params)
            return {"success": True}
        except Exception as exc:
            logger.error("set_image_settings failed for %s: %s", self.host, exc)
            return {"success": False, "error": "Failed to update image settings"}

    # =========================================================================
    # Recording & Playback (Profile G)
    # =========================================================================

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
        Search for recordings on an NVR via ONVIF RecordingSearch service.

        Args:
            device_id: Ignored for direct connection.
            channel: Channel number (used to filter by source).
            start_time: ISO 8601 start time.
            end_time: ISO 8601 end time.
            event_type: Optional filter.
            max_results: Maximum number of results.

        Raises:
            CapabilityNotSupportedError: the device has no recording search.
            AdapterError: the search failed. Both returned an empty list, which reads
                as "no recordings" (E533).
        """
        if not self._connected:
            await self.connect()

        search = await self._get_service("search") if self._onvif_caps.has_search else None
        if not search:
            raise CapabilityNotSupportedError(
                "The device offers no ONVIF recording search", adapter_id="onvif"
            )

        try:
            # Parse times
            if start_time:
                datetime.fromisoformat(start_time.replace("Z", "+00:00"))
            else:
                datetime.now(UTC) - timedelta(hours=24)

            if end_time:
                datetime.fromisoformat(end_time.replace("Z", "+00:00"))
            else:
                datetime.now(UTC)

            # FindRecordings
            params = search.create_type("FindRecordings")
            # An empty scope: every recording. SearchScope and SourceReference are types
            # of ONVIF's schema namespace, not of the search service's, so create_type
            # raised LookupError before anything was sent (E172).
            params.Scope = {}
            params.MaxMatches = max_results
            # KeepAliveTime must be a duration string
            params.KeepAliveTime = "PT60S"

            token = await self._run_in_executor(search.FindRecordings, params)

            # GetRecordingSearchResults
            results_params = search.create_type("GetRecordingSearchResults")
            results_params.SearchToken = _safe_str(token)
            results_params.MaxResults = max_results
            results_params.WaitTime = "PT5S"

            results = await self._run_in_executor(search.GetRecordingSearchResults, results_params)

            recordings: list[dict[str, Any]] = []
            result_list = getattr(results, "RecordingInformation", []) or []
            for rec in result_list:
                entry: dict[str, Any] = {
                    "recording_token": _safe_str(getattr(rec, "RecordingToken", "")),
                    "source": _safe_str(getattr(getattr(rec, "Source", None), "SourceId", "")),
                }

                # Earliest/latest recording time
                entry["earliest"] = _safe_str(getattr(rec, "EarliestRecording", ""))
                entry["latest"] = _safe_str(getattr(rec, "LatestRecording", ""))
                if entry["earliest"] and entry["earliest"] == entry["latest"]:
                    # Nothing is recorded: a camera without storage names one recording that
                    # begins and ends now (lab camera .21, 2026-12-22).
                    continue

                # Track information
                tracks = getattr(rec, "Track", []) or []
                entry["tracks"] = []
                for track in tracks:
                    entry["tracks"].append(
                        {
                            "token": _safe_str(getattr(track, "TrackToken", "")),
                            "track_type": _safe_str(getattr(track, "TrackType", "")),
                            "description": _safe_str(getattr(track, "Description", "")),
                        }
                    )

                recordings.append(entry)

            return recordings
        except Exception as exc:
            logger.error("search_recordings failed: %s", exc)
            raise AdapterError("The recording search failed", adapter_id="onvif") from exc

    async def get_recording_tracks(self) -> list[dict[str, Any]]:
        """Get recording track information from the device. Empty for one without the
        recording service.

        Raises:
            AdapterError: the tracks could not be read. An empty list said that the
                recorder has no recordings (E633).
        """
        if not self._connected:
            await self.connect()

        if not self._onvif_caps.has_recording:
            return []

        recording = await self._get_service("recording")
        if not recording:
            raise AdapterError("The recording service did not open", adapter_id="onvif")

        try:
            recs = await self._run_in_executor(recording.GetRecordings)

            tracks: list[dict[str, Any]] = []
            for rec in recs or []:
                rec_token = _safe_str(getattr(rec, "RecordingToken", ""))
                config = getattr(rec, "Configuration", None)
                source = getattr(config, "Source", None) if config else None

                track_entry: dict[str, Any] = {
                    "recording_token": rec_token,
                    "source_id": _safe_str(getattr(source, "SourceId", "")) if source else "",
                    "name": _safe_str(getattr(source, "Name", "")) if source else "",
                }

                # Track list
                track_list = getattr(rec, "Tracks", None)
                if track_list:
                    track_items = getattr(track_list, "Track", []) or []
                    # What a track is, is one level down, in its Configuration.
                    track_entry["tracks"] = [
                        {
                            "token": _safe_str(getattr(t, "TrackToken", "")),
                            "track_type": _safe_str(
                                getattr(getattr(t, "Configuration", None), "TrackType", "")
                            ),
                            "description": _safe_str(
                                getattr(getattr(t, "Configuration", None), "Description", "")
                            ),
                        }
                        for t in track_items
                    ]

                tracks.append(track_entry)

            return tracks
        except Exception as exc:
            logger.warning("get_recording_tracks failed: %s", exc)
            raise AdapterError(
                "The recording tracks could not be read", adapter_id="onvif"
            ) from exc

    def get_playback_url(
        self,
        device_id: str = "",
        channel: int = 1,
        start_time: str = "",
        end_time: str = "",
    ) -> str:
        """Build a playback RTSP URL (generic ONVIF pattern)."""
        profile_token = self._resolve_profile_token(channel)
        return (
            f"rtsp://***:***@{url_host(self.host)}:554/"
            f"onvif/replay?profile={profile_token}"
            f"&starttime={start_time}&endtime={end_time}"
        )

    # =========================================================================
    # Events (PullPoint Subscription)
    # =========================================================================

    async def subscribe_events(
        self,
        callback_url: str = "",
        event_types: list[str] | None = None,
    ) -> AdapterResult:
        """
        Subscribe to camera events via ONVIF PullPoint subscription.

        Unlike HTTP callback (Hikvision-style), ONVIF PullPoint works
        behind NAT since the client polls for events.
        """
        if not self._connected:
            await self.connect()

        if not self._onvif_caps.has_events:
            return AdapterResult.fail("Events not supported", error_code="NOT_SUPPORTED")

        events = await self._get_service("events")
        if not events:
            return AdapterResult.fail("Events service not available")

        try:
            # Create PullPoint subscription
            params = events.create_type("CreatePullPointSubscription")
            # InitialTerminationTime: how long the subscription lives
            params.InitialTerminationTime = "PT600S"  # 10 minutes

            result = await self._run_in_executor(events.CreatePullPointSubscription, params)

            self._pullpoint = result
            subscription_id = _safe_str(
                getattr(result, "SubscriptionReference", {}).get("Address", "")
                if isinstance(getattr(result, "SubscriptionReference", None), dict)
                else ""
            )

            return AdapterResult.ok(
                {
                    "subscribed": True,
                    "mode": "pullpoint",
                    "subscription_id": subscription_id,
                }
            )
        except Exception as exc:
            logger.error("Event subscription failed for %s: %s", self.host, exc)
            return AdapterResult.fail("Event subscription failed")

    async def pull_events(self, timeout: int = 10, max_events: int = 50) -> list[dict[str, Any]]:
        """
        Pull pending events from an active PullPoint subscription.

        Returns a list of event dicts with normalized keys.
        """
        if not self._pullpoint:
            return []

        try:
            # PullMessages is on the subscription manager, not the events service
            pull_svc = self._pullpoint
            if hasattr(pull_svc, "PullMessages"):
                result = await self._run_in_executor(
                    pull_svc.PullMessages,
                    {"Timeout": f"PT{timeout}S", "MessageLimit": max_events},
                )
            else:
                return []

            events: list[dict[str, Any]] = []
            messages = getattr(result, "NotificationMessage", []) or []
            for msg in messages:
                event: dict[str, Any] = {
                    "topic": _safe_str(getattr(msg, "Topic", "")),
                }

                message = getattr(msg, "Message", None)
                if message:
                    event["property_operation"] = _safe_str(
                        getattr(message, "_attr_1", {}).get("PropertyOperation", "")
                        if isinstance(getattr(message, "_attr_1", None), dict)
                        else ""
                    )
                    utc_time = getattr(message, "UtcTime", None)
                    if utc_time:
                        event["timestamp"] = str(utc_time)

                    # Source and data items
                    source = getattr(message, "Source", None)
                    if source:
                        items = getattr(source, "SimpleItem", []) or []
                        event["source"] = {
                            _safe_str(getattr(item, "Name", "")): _safe_str(
                                getattr(item, "Value", "")
                            )
                            for item in items
                        }

                    data = getattr(message, "Data", None)
                    if data:
                        items = getattr(data, "SimpleItem", []) or []
                        event["data"] = {
                            _safe_str(getattr(item, "Name", "")): _safe_str(
                                getattr(item, "Value", "")
                            )
                            for item in items
                        }

                events.append(event)

            return events
        except Exception as exc:
            logger.debug("pull_events failed: %s", exc)
            return []

    async def get_event_state(self) -> dict[str, Any]:
        """Get current event state by pulling recent events."""
        events = await self.pull_events(timeout=3, max_events=20)
        return {"events": events}

    # =========================================================================
    # NVR Channel Discovery
    # =========================================================================

    async def get_channels(self) -> list[dict[str, Any]]:
        """
        Enumerate video sources / media profiles as channels.

        Works for both standalone cameras (1 channel) and NVRs (N channels).
        """
        if not self._connected:
            await self.connect()

        channels: list[dict[str, Any]] = []

        # Use video sources to enumerate channels
        try:
            if self._media_service:
                sources = await self._run_in_executor(self._media_service.GetVideoSources)
                # The commands number channels from this same list.
                self._source_tokens = [
                    _safe_str(getattr(src, "token", "")) for src in sources or []
                ]
                self._sources_unreadable = False
                self._no_source_list = False
                for idx, src in enumerate(sources or []):
                    ch: dict[str, Any] = {
                        "id": idx + 1,
                        "source_token": _safe_str(getattr(src, "token", "")),
                        "name": f"Channel {idx + 1}",
                        "online": True,
                    }

                    resolution = getattr(src, "Resolution", None)
                    if resolution:
                        ch["resolution_width"] = _safe_int(getattr(resolution, "Width", 0))
                        ch["resolution_height"] = _safe_int(getattr(resolution, "Height", 0))

                    ch["framerate"] = _safe_int(getattr(src, "Framerate", 0))

                    # Find matching profile token
                    for profile in self._profiles:
                        vsc = getattr(profile, "VideoSourceConfiguration", None)
                        if vsc and _safe_str(getattr(vsc, "SourceToken", "")) == ch["source_token"]:
                            ch["profile_token"] = _safe_str(profile.token)
                            ch["name"] = _safe_str(getattr(profile, "Name", ch["name"]))
                            break

                    channels.append(ch)

                if channels:
                    return channels
        except Exception as exc:
            logger.debug("Video source enumeration failed: %s", exc)
            if self._media_service is not None and _not_implemented(exc):
                # No source list on this device: its channels are its profiles, for
                # this list and the commands alike (_number_by_profile).
                self._number_by_profile()
                return [self._profile_channel(i, p) for i, p in enumerate(self._profiles)]
            # The list below is numbered by profile, not by the source order an
            # earlier read cached: a command must not count channels that order, or
            # channel 1 shown here reaches another camera. No command has a
            # channel until the sources are read again, whatever the profiles name: on
            # an NVR listing B, A over profiles of A, channel 1 went to A.
            self._source_tokens = None
            self._sources_unreadable = self._media_service is not None
            self._no_source_list = False
            if self._sources_unreadable:
                # No list either. Numbered by profile here, channel 1 of profiles that
                # name A only was A, and a new adapter that read the sources B, A sent
                # that channel's command to B (High). A channel listed is
                # numbered as the commands number it, and with the sources unread they
                # number none: a list by profile could change with the next read.
                raise AdapterConnectionError(
                    "The video sources could not be read; no channel is listed until they can be",
                    adapter_id="onvif",
                ) from exc

        # Fallback: use media profiles directly
        return [self._profile_channel(idx, profile) for idx, profile in enumerate(self._profiles)]

    @staticmethod
    def _profile_channel(idx: int, profile: Any) -> dict[str, Any]:
        """The channel list's entry for a profile shown as channel ``idx + 1``."""
        ch: dict[str, Any] = {
            "id": idx + 1,
            "profile_token": _safe_str(profile.token),
            "name": _safe_str(getattr(profile, "Name", f"Profile {idx + 1}")),
            "online": True,
        }

        vsc = getattr(profile, "VideoSourceConfiguration", None)
        if vsc:
            ch["source_token"] = _safe_str(getattr(vsc, "SourceToken", ""))

        vec = getattr(profile, "VideoEncoderConfiguration", None)
        if vec:
            res = getattr(vec, "Resolution", None)
            if res:
                ch["resolution_width"] = _safe_int(getattr(res, "Width", 0))
                ch["resolution_height"] = _safe_int(getattr(res, "Height", 0))
            ch["encoding"] = _safe_str(getattr(vec, "Encoding", ""))
            ch["bitrate"] = _safe_int(getattr(getattr(vec, "RateControl", None), "BitrateLimit", 0))
        return ch

    async def get_channel_capabilities(
        self,
        channel: int = 1,
    ) -> dict[str, Any]:
        """Get encoding capabilities for a channel."""
        if not self._connected:
            await self.connect()

        profile_token = self._resolve_profile_token(channel)
        if not profile_token:
            return {}

        result: dict[str, Any] = {"channel": channel}

        # Find matching profile
        for profile in self._profiles:
            if _safe_str(profile.token) == profile_token:
                vec = getattr(profile, "VideoEncoderConfiguration", None)
                if vec:
                    result["encoding"] = _safe_str(getattr(vec, "Encoding", ""))
                    res = getattr(vec, "Resolution", None)
                    if res:
                        result["video_resolution_width"] = _safe_int(getattr(res, "Width", 0))
                        result["video_resolution_height"] = _safe_int(getattr(res, "Height", 0))
                    rate = getattr(vec, "RateControl", None)
                    if rate:
                        result["max_framerate"] = _safe_int(getattr(rate, "FrameRateLimit", 0))
                        result["max_bitrate"] = _safe_int(getattr(rate, "BitrateLimit", 0))
                    result["quality"] = float(getattr(vec, "Quality", 0))

                aec = getattr(profile, "AudioEncoderConfiguration", None)
                if aec:
                    result["audio_codec"] = _safe_str(getattr(aec, "Encoding", ""))
                    result["audio_enabled"] = True
                else:
                    result["audio_enabled"] = False

                break

        return result

    # =========================================================================
    # Device Control
    # =========================================================================

    async def reboot_device(self, device_id: str = "", *, force: bool = False) -> AdapterResult:
        """Reboot the device via ONVIF SystemReboot."""
        _enforce_read_only(force=force, action="reboot")
        if not self._connected or not self._cam:
            await self.connect()

        try:
            message = await self._write_in_executor(self._cam.devicemgmt.SystemReboot)
            return AdapterResult.ok(
                {
                    "action": "reboot",
                    "message": _safe_str(message, "Rebooting..."),
                }
            )
        except Exception as exc:
            logger.error("Reboot failed for %s: %s", self.host, exc)
            return AdapterResult.fail("Reboot failed")

    # =========================================================================
    # OSD Settings
    # =========================================================================

    async def get_osd_settings(
        self,
        device_id: str = "",
        channel: int | None = None,
    ) -> dict[str, Any]:
        """Get OSD (on-screen display) overlay settings."""
        if not self._connected:
            await self.connect()

        if not self._media_service and not self._media2_service:
            return {"error": "Media service not available"}

        try:
            if self._media2_service:
                osds = await self._run_in_executor(self._media2_service.GetOSDs, {})
            elif self._media_service:
                # Media1: GetOSDs takes the profile's video source CONFIGURATION token
                # (the profile token got "The requested configuration does not exist").
                try:
                    osds = await self._run_in_executor(
                        self._media_service.GetOSDs,
                        {"ConfigurationToken": self._video_source_config_token(channel or 1)},
                    )
                except Exception:
                    return {"error": "OSD query not supported by this camera"}
            else:
                return {"error": "No media service"}

            osd_list: list[dict[str, Any]] = []
            for osd in osds or []:
                entry: dict[str, Any] = {
                    "token": _safe_str(getattr(osd, "token", "")),
                    "type": _safe_str(getattr(osd, "Type", "")),
                }

                pos = getattr(osd, "Position", None)
                if pos:
                    entry["position_type"] = _safe_str(getattr(pos, "Type", ""))
                    pt = getattr(pos, "Pos", None)
                    if pt:
                        entry["position_x"] = float(getattr(pt, "x", 0))
                        entry["position_y"] = float(getattr(pt, "y", 0))

                text = getattr(osd, "TextString", None)
                if text:
                    entry["text_type"] = _safe_str(getattr(text, "Type", ""))
                    entry["text_content"] = _safe_str(getattr(text, "PlainText", ""))
                    entry["date_format"] = _safe_str(getattr(text, "DateFormat", ""))
                    entry["time_format"] = _safe_str(getattr(text, "TimeFormat", ""))

                osd_list.append(entry)

            return {"osds": osd_list}
        except Exception as exc:
            logger.error("get_osd_settings failed for %s: %s", self.host, exc)
            return {"error": "Failed to retrieve OSD settings"}

    # =========================================================================
    # Motion Detection (via Analytics / Events)
    # =========================================================================

    async def _rule_engine(self) -> Any:
        """The analytics service's rule engine (``GetRules``, ``ModifyRules``).

        analytics.wsdl defines two bindings at the same address, the analytics engine
        and the rule engine; onvif-zeep builds only the first. This builds the second
        from the library's own definition of the analytics service, with the camera's
        login, clock offset and transport (one connection per call, 7185f5b2e).
        """
        if not self._cam:
            raise AdapterConnectionError("Not connected — call connect() first", adapter_id="onvif")
        if self._rule_engine_service is not None:
            return self._rule_engine_service
        from onvif.client import ONVIFService

        cam = self._cam

        def _build() -> Any:
            xaddr, wsdl, binding = cam.get_definition("analytics")
            return ONVIFService(
                xaddr,
                cam.user,
                cam.passwd,
                wsdl,
                cam.encrypt,
                cam.daemon,
                no_cache=cam.no_cache,
                dt_diff=cam.dt_diff,
                binding_name=binding.replace("AnalyticsEngineBinding", "RuleEngineBinding"),
                transport=cam.transport,
            )

        self._rule_engine_service = await self._run_in_executor(_build)
        return self._rule_engine_service

    def _analytics_config_token(self, channel: int = 1) -> str:
        """The token of the VideoAnalyticsConfiguration in the channel's profile: what the
        analytics and rule engine calls take (the profile token is refused)."""
        profile_token = self._resolve_profile_token(channel)
        for profile in self._profiles:
            if _safe_str(getattr(profile, "token", "")) == profile_token:
                vac = getattr(profile, "VideoAnalyticsConfiguration", None)
                if vac is not None:
                    return _safe_str(getattr(vac, "token", ""))
        return ""

    async def get_motion_detection(self, channel: int = 1) -> dict[str, Any]:
        """Motion detection as the camera's ONVIF analytics hold it.

        The cell motion detector rule (``tt:CellMotionDetector``, rule engine) and the
        cell motion engine module (``tt:CellMotionEngine``, analytics engine) of the
        channel's analytics configuration. ONVIF has no on/off switch for it: on both lab
        Hikvision cameras the rule stays when motion detection is switched off and the
        module's sensitivity then reads 0 (2026-12-09), so ``enabled`` is the rule
        present with a sensitivity above 0, and ``sensitivity_level`` is the module's
        own value (it follows the camera's level). ``grid_map`` stays None: ONVIF's cell
        map is not the hex grid the cameras API carries.

        This used to ask the analytics engine for ``GetRules`` (a rule engine operation)
        with the profile token and swallow the error, so every ONVIF camera read "not
        supported" and the cameras API showed motion off with no level.
        """
        if not self._connected:
            await self.connect()
        what = "Motion detection is not offered by this camera over ONVIF"
        if not self._onvif_caps.has_analytics:
            return {"error": what, "unsupported": "no ONVIF analytics service"}
        token = self._analytics_config_token(channel)
        if not token:
            return {"error": what, "unsupported": "no video analytics configuration"}
        try:
            rule_engine = await self._rule_engine()
            rules = await self._run_in_executor(rule_engine.GetRules, token) or []
            analytics = await self._get_service("analytics")
            modules = (
                await self._run_in_executor(analytics.GetAnalyticsModules, token) or []
                if analytics
                else []
            )
        except Exception as exc:
            logger.error("get_motion_detection failed for %s: %s", self.host, exc)
            return {"error": "Failed to read the camera's motion rules"}

        rule = next((r for r in rules if _local_name(getattr(r, "Type", "")) == _CELL_RULE), None)
        module = next(
            (m for m in modules if _local_name(getattr(m, "Type", "")) == _CELL_ENGINE), None
        )
        if rule is None and module is None:
            return {"error": what, "unsupported": "no cell motion rule"}
        level = _simple_items(module).get("Sensitivity", "") if module is not None else ""
        sensitivity = int(level) if level.isdigit() else None
        result: dict[str, Any] = {
            "channel": channel,
            "supported": True,
            "enabled": rule is not None and (sensitivity is None or sensitivity > 0),
            "sensitivity_level": sensitivity,
            "grid_map": None,
        }
        if rule is not None:
            result["rule_name"] = _safe_str(getattr(rule, "Name", ""))
            result["rule_type"] = _safe_str(getattr(rule, "Type", ""))
            for name, value in _simple_items(rule).items():
                result[f"param_{name}"] = value
        return result

    async def set_motion_detection(
        self,
        config: dict[str, Any],
        channel: int = 1,
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        """Motion detection's sensitivity through the cell motion module. Write-gated.

        ``ModifyAnalyticsModules`` with the camera's own module, only its Sensitivity
        changed, then read back: a camera keeps its own steps (the newer lab camera stored
        50 as 40, over ONVIF and ISAPI alike, 2026-12-09), so the result carries the level
        the camera kept. ONVIF has no motion switch, so a change of ``enabled`` is refused
        rather than faked, and so is a level change while motion is off (what that does on
        a camera is unproven). ``grid_map`` is not written: ONVIF's cell map is not that
        grid. The cameras API's PUT had no ONVIF write to call before.
        """
        _enforce_read_only(force=force, action="set motion detection")
        current = await self.get_motion_detection(channel)
        if "error" in current:
            return {"success": False, "error": current["error"]}
        wanted = config.get("enabled")
        if wanted is not None and bool(wanted) != current["enabled"]:
            return {
                "success": False,
                "error": "ONVIF has no motion detection switch: turn it on or off in the "
                "camera's own settings",
            }
        level = config.get("sensitivity_level")
        if level is None or level == current["sensitivity_level"]:
            return {"success": True, "sensitivity_level": current["sensitivity_level"]}
        if not current["enabled"]:
            return {
                "success": False,
                "error": "Motion detection is off on the camera: turn it on in the camera's "
                "own settings before changing its sensitivity",
            }
        if isinstance(level, bool) or not isinstance(level, int) or not 0 <= level <= 100:
            return {"success": False, "error": "Sensitivity must be a whole number, 0 to 100"}
        token = self._analytics_config_token(channel)
        try:
            analytics = await self._get_service("analytics")
            if not analytics:
                return {"success": False, "error": "Analytics service not available"}
            modules = await self._run_in_executor(analytics.GetAnalyticsModules, token) or []
            module = next(
                (m for m in modules if _local_name(getattr(m, "Type", "")) == _CELL_ENGINE), None
            )
            params = getattr(module, "Parameters", None)
            items = getattr(params, "SimpleItem", None) or []
            item = next(
                (i for i in items if _safe_str(getattr(i, "Name", "")) == "Sensitivity"), None
            )
            if item is None:
                return {"success": False, "error": "The camera's motion module has no sensitivity"}
            item.Value = str(level)
            request = {"ConfigurationToken": token, "AnalyticsModule": [module]}
            await self._write_in_executor(analytics.ModifyAnalyticsModules, request)
        except Exception as exc:
            logger.error("set_motion_detection failed for %s: %s", self.host, exc)
            return {"success": False, "error": "Failed to update motion detection"}
        after = await self.get_motion_detection(channel)
        return {"success": True, "sensitivity_level": after.get("sensitivity_level")}

    # =========================================================================
    # Profile Token Resolution
    # =========================================================================

    def _may_have_several_sources(self) -> bool:
        """The cached profiles name more than one video source, or a profile names
        none: get_channels may then number channels by source (an NVR)."""
        named = [_profile_source_token(profile) for profile in self._profiles]
        return not all(named) or len(set(named)) > 1

    async def _read_source_tokens(self) -> None:
        """Read the video sources in the order get_channels numbers them."""
        try:
            sources = await self._run_in_executor(self._media_service.GetVideoSources)
        except Exception as exc:
            logger.debug("Video source enumeration failed: %s", exc)
            if _not_implemented(exc):
                self._number_by_profile()
                return
            self._source_tokens = None
            self._sources_unreadable = True
            self._no_source_list = False
            return
        self._source_tokens = [_safe_str(getattr(src, "token", "")) for src in sources or []]
        self._sources_unreadable = False
        self._no_source_list = False

    def _number_by_profile(self) -> None:
        """A device that implements no GetVideoSources: channel N is its Nth profile,
        for the channel list and the commands alike, as 26.12.0 listed and commanded
        it. Such a device had every per-channel command refused until a source read
        succeeded, which never comes (F41). Numbered by the sources its profiles name
        instead, a camera row 26.12.0 stored as channel 2 (camera 1's sub-stream)
        sent its commands to camera 2. A read that failed for another reason still
        numbers no channel."""
        self._source_tokens = None
        self._sources_unreadable = False
        self._no_source_list = True

    def _source_profiles(self) -> list[list[Any]] | None:
        """Each channel's profiles (main first) when get_channels numbers channels by
        video source; None when it numbers them by profile.

        get_channels numbers by GetVideoSources only through Media1: with Media2, or
        when the device lists no source, channel N is the Nth profile. A device whose
        profiles name one source is a single camera: its first profile is channel 1.
        An NVR whose sources could not be read has no channel known ([]): a channel
        counted in another order would reach another camera. A source list read with
        several sources numbers the channels even when the profiles name one: listed
        sources B, A over profiles of A, get_channels shows B as channel 1, and a
        command for it reached A.

        A device whose last source read failed has no channel known, whatever its
        profiles name: they cannot show that it has one source.
        """
        if self._media_service is None or self._no_source_list:
            return None
        if self._sources_unreadable:
            return []
        listed = self._source_tokens
        if not (listed is not None and len(listed) > 1) and not self._may_have_several_sources():
            return None
        if listed is None:
            return []
        if not listed:
            return None
        return [
            [p for p in self._profiles if _profile_source_token(p) == token] for token in listed
        ]

    def _resolve_profile_token(self, channel: int | None = None, stream: str = "main") -> str:
        """
        Resolve a channel number + stream type to an ONVIF profile token.

        For simple cameras with 2 profiles, channel 1 + main = first profile,
        channel 1 + sub = second profile.  For NVRs with many sources,
        channel N maps to the Nth video source's profile.
        """
        if not self._profiles:
            return self._profile_token or ""

        sources = self._source_profiles()
        if sources is not None:
            # Several video sources (an NVR): channel N is the Nth source, in the order
            # get_channels numbers them (GetVideoSources), and its main and sub profiles
            # are its own. Counted by profile, channel 2 was camera 1's sub-stream, and
            # a PTZ stop for it went to camera 1 (12-18 recheck); counted by the
            # profiles' order, a device listing its sources in another order moved
            # another camera. A channel past the last source, or a source
            # with no profile, has none: never another source's.
            index = (channel or 1) - 1
            if not 0 <= index < len(sources) or not sources[index]:
                return ""
            shown = sources[index]
            chosen = shown[1] if stream == "sub" and len(shown) > 1 else shown[0]
            return _safe_str(chosen.token)

        # Numbered by profile (Media2, a single camera, no source listed): channel N
        # is the Nth profile. A channel past the last profile has none; it fell back
        # to the first, so a PTZ command for a channel the device does not list moved
        # channel 1. Channel 1's sub-stream is the second profile; another
        # channel's is its own profile, not channel 1's.
        ch_idx = max(0, (channel or 1) - 1)
        if (
            stream == "sub"
            and ch_idx == 0
            and self._sub_profile_token
            and not self._may_have_several_sources()
        ):
            return self._sub_profile_token

        if ch_idx < len(self._profiles):
            return _safe_str(self._profiles[ch_idx].token)

        return ""

    def _video_source_config_token(self, channel: int = 1) -> str:
        """The token of the VideoSourceConfiguration in the channel's profile."""
        profile_token = self._resolve_profile_token(channel)
        for profile in self._profiles:
            if _safe_str(getattr(profile, "token", "")) == profile_token:
                vsc = getattr(profile, "VideoSourceConfiguration", None)
                if vsc is not None:
                    return _safe_str(getattr(vsc, "token", ""))
        return ""

    def _get_video_source_token(self, channel: int = 1) -> str:
        """Get the VideoSourceToken for a channel from cached profiles."""
        sources = self._source_profiles()
        if sources is not None:
            # Channel N is the Nth video source (see _resolve_profile_token).
            index = channel - 1
            if not 0 <= index < len(sources) or self._source_tokens is None:
                return ""
            return self._source_tokens[index]
        ch_idx = max(0, channel - 1)

        if ch_idx < len(self._profiles):
            # Media1 or Media2: through Media2 the source is in the profile's
            # Configurations, and imaging for every channel was refused.
            return _profile_source_token(self._profiles[ch_idx])

        # A channel past the last profile has no source: it fell back to the first
        # profile's, so an imaging write for it reached channel 1.
        return ""

    # =========================================================================
    # WS-Discovery Integration
    # =========================================================================

    @staticmethod
    async def discover_cameras(timeout: float = 4.0) -> list[dict[str, Any]]:
        """
        Discover ONVIF cameras on the local network via WS-Discovery.

        Returns a list of dicts with ip, vendor, model, xaddrs, etc.
        """
        from app.adapters.onvif.discovery import discover_onvif_devices

        return await discover_onvif_devices(timeout=timeout)
