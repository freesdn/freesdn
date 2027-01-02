# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - FreePBX Adapter
===============================

High-level adapter that orchestrates the three Asterisk/FreePBX communication
channels (AMI, ARI, FreePBX REST) through the standard BaseAdapter interface.

Hierarchy::

    FreePBXAdapter  (BaseAdapter)
        ├── AMIClient        (TCP:5038   — events, admin commands)
        ├── ARIClient        (HTTP:8088  — call control, WebSocket events)
        └── FreePBXRestClient(HTTPS:443  — config CRUD via FreePBX REST module)
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import re
from collections.abc import Sequence
from typing import Any

import aiohttp

from app.adapters.base import (
    AdapterManifest,
    AdapterResult,
    BaseAdapter,
    DeviceTypeCapabilities,
    DiscoveredDevice,
)
from app.adapters.capabilities import Capability
from app.adapters.exceptions import AdapterError
from app.adapters.http_utils import CircuitBreaker
from app.core.tls_errors import failure_name
from app.core.url_secrets import exception_text

from .ami_client import AMIClient
from .ari_client import ARIClient
from .constants import AMI_DEFAULT_PORT, ARI_DEFAULT_PORT, FREEPBX_WEB_PORT
from .exceptions import (
    FreePBXApiError,
    FreePBXAuthError,
    FreePBXConnectionError,
    FreePBXError,
    FreePBXNotChangedError,
    FreePBXRefusedChangeError,
    FreePBXUnsettledWriteError,
)
from .rest_client import FreePBXRestClient

logger = logging.getLogger("freesdn.adapters.freepbx")

#: FreePBX makes a User Manager account for a new extension, named after its number. Its API
#: deletes the extension without that account, and can only read the accounts (E589).
USER_MANAGER_ACCOUNT_STAYS = (
    "If FreePBX made a User Manager account for it, that account is still there: remove it in "
    "FreePBX under Admin, User Management."
)

#: The interfaces (host, name) that did not connect last time. The PBX page reads the calls
#: every few seconds: a PBX without AMI is logged once, and again when it answers.
_NOT_CONNECTED: set[tuple[str, str]] = set()


def _safe_error(exc: Exception) -> str:
    """Sanitize a FreePBX exception for client-facing ``AdapterResult.error``.

    ``FreePBXApiError`` carries the FreePBX/GraphQL *business-logic* message
    ("Extension 200 already exists", "Field destination of required type
    String! was not provided") — operator-useful for diagnosing a rejected
    apply, and free of credentials/internal URLs, so we surface it (bounded; long
    enough for the settings an operator has to set by hand, E587).

    Every other FreePBX error (connection / auth) can carry REST response
    bodies or AMI authentication strings in ``str(exc)``, so those stay
    sanitized to the class name; the full repr is preserved server-side via
    ``logger.exception`` upstream. A certificate that was not accepted is named
    after it in fixed words, which hold none of the error's text.
    """
    if isinstance(exc, FreePBXApiError):
        msg = exception_text(exc).strip()
        if msg:
            return msg[:900]
    return f"FreePBXError: {failure_name(exc)}"


def _failed(exc: AdapterError) -> AdapterResult:
    """A failed change. What is left to set by hand goes with it as a text of its own
    (``FreePBXUnsettledWriteError.by_hand``)."""
    failed = AdapterResult.fail(error=_safe_error(exc))
    if isinstance(exc, (FreePBXUnsettledWriteError, FreePBXNotChangedError)):
        failed.error_code = exc.error_code
    if isinstance(exc, FreePBXUnsettledWriteError) and exc.by_hand:
        failed.data = {"by_hand": exc.by_hand, "failure": exc.failure}
    return failed


# ── Gold-standard adapter contract ─────────────────────────────────────────
# Mirror the Omada / Proxmox / OPNsense / pfSense / MikroTik pattern:
#
#   * Read-only mode (``ADAPTER_READ_ONLY``, or the Settings switch) blocks
#     every write; ``force=True`` is the per-call apply (a staged change's
#     apply) and never lifts read-only mode. Live call control (originate,
#     hang up, transfer, queue members) is refused in read-only mode too.
#   * Tagged ``CircuitBreaker`` around every HTTP/AMI/ARI client so
#     dashboards can graph FreePBX alongside other adapters via the
#     ``freesdn_adapter_circuit_state{adapter,host}`` Prometheus gauge.
#
# ``ADAPTER_READ_ONLY`` defaults to True at module load — production
# deployments override it via env. (Same pattern the Omada adapter uses;
# see ``app/adapters/omada/adapter.py``.)


class FreePBXReadOnlyError(FreePBXError):
    """Raised when a write operation is attempted in read-only mode.

    Maps to HTTP 423 (Locked) at the API layer so the frontend can
    distinguish "adapter refused" from "PBX is broken".
    """


# ─── AMI Originate allowlist (toll-fraud + RCE hardening) ─────────────────
# AMI Originate accepts arbitrary applications including ``System``,
# ``Exec``, ``AGI`` and ``MixMonitor`` with caller-controlled paths.
# Restrict to a strict allowlist of safe dial-plan applications.
_SAFE_ORIGINATE_APPS: frozenset[str] = frozenset(
    {
        "Dial",
        "Playback",
        "Queue",
        "ConfBridge",
    }
)

# Toll-fraud guard: numbers that match these prefixes are rejected
# unless the tenant has explicitly added the prefix to
# ``pbx.settings.allowed_outbound_prefixes``. Premium-rate ranges,
# expensive international destinations, satellite ranges.
_PREMIUM_RATE_PREFIXES: tuple[str, ...] = (
    "1900",
    "1976",  # US/Canada premium rate
    "+1900",
    "+1976",
    "+883",
    "+882",
    "+870",  # Inmarsat / satellite
    "+999",
    "+979",  # Premium reserved
    "00",
    "011",  # Bare international prefixes — must be tenant-confirmed
)

# Written without a "+", these also begin a short internal extension (1900, 19765). A
# number to the outside that starts with them has more digits than that.
_NANP_PREMIUM_PREFIXES = ("1900", "1976")
_MAX_INTERNAL_DIGITS = 6

# Destination number sanitisation: only digits, +, *, # allowed.
_SAFE_DEST_RE = re.compile(r"^\+?[\d*#]{1,40}$")

# FreePBX writes every extension's hint into the ``ext-local`` context
# (``PJSIP/7913&Custom:DND7913,CustomPresence:7913``); Asterisk's ``default``
# context holds none, so an ExtensionState there reads -1 (unknown) for every
# extension (seen on the lab's FreePBX 17, 2026-12-08).
_HINT_CONTEXT = "ext-local"
# A dialable device in a hint: the phone's own channel driver and endpoint.
_HINT_DEVICE_RE = re.compile(r"^(PJSIP|SIP|IAX2|DAHDI)/[\w.+-]{1,64}$")
# ExtensionState ``Status``: -1 no hint, -2 hint removed, else a bit mask in
# which 4 means unavailable (not registered); 0 idle, 1 in use, 2 busy,
# 8 ringing, 16 on hold.
_EXT_STATE_UNAVAILABLE = 4
# PJSIP ``EndpointList`` ``DeviceState`` values of a phone that is not there.
_PJSIP_OFFLINE_STATES = frozenset({"", "Unavailable", "Invalid", "Unknown"})


# ``AdapterResult.error_code`` of an AMI action the PBX answered and refused
# (``Response: Error``): its ``error`` is Asterisk's own reason, safe to show.
AMI_REFUSED = "pbx_refused"
# A write refused by read-only mode (``error_code``): a refusal, never a PBX failure.
READ_ONLY_REFUSED = "read_only"
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def _not_reached(exc: BaseException) -> bool:
    """Whether AMI or ARI was not reached at an address, so that a saved PBX goes on to the
    next one of its name. AMI does not after a timeout: it has one for all of them."""
    why = exc.__cause__
    if isinstance(why, aiohttp.ConnectionTimeoutError):
        return True
    return isinstance(why, OSError) and not isinstance(why, TimeoutError)


def _ami_refused(resp: Any) -> AdapterResult:
    """A refused AMI action: Asterisk's reason ("Unable to add interface: Already
    there", "Interface not found", "No such channel"), bounded, as an
    ``AMI_REFUSED`` failure."""
    reason = _CONTROL_CHARS.sub(" ", getattr(resp, "message", "") or "").strip()[:200]
    return AdapterResult.fail(
        error=reason or "Asterisk refused the AMI action", error_code=AMI_REFUSED
    )


def _hint_device(hint: str) -> str | None:
    """The first dialable device of a hint, or None."""
    for part in re.split(r"[&,]", hint or ""):
        part = part.strip()
        if _HINT_DEVICE_RE.match(part):
            return part
    return None


def _extension_online(status: str) -> bool:
    try:
        value = int(status)
    except (TypeError, ValueError):
        return False
    return value >= 0 and not value & _EXT_STATE_UNAVAILABLE


class FreePBXAdapter(BaseAdapter):
    """
    FreePBX / Asterisk adapter for FreeSDN.

    Connects to a FreePBX server using three interfaces:
    - **AMI** – persistent TCP connection for events + admin commands
    - **ARI** – REST + WebSocket for real-time call control
    - **REST** – FreePBX admin REST API for extension/trunk/queue CRUD

    Usage::

        adapter = FreePBXAdapter(
            host="198.51.100.10",
            username="admin",
            password="<PASSWORD>",
            ami_username="freesdn",
            ami_secret="<AMI_SECRET>",
            ari_username="freesdn",
            ari_password="<ARI_PASSWORD>",
        )
        await adapter.connect()
        devices = await adapter.discover_devices()
    """

    manifest = AdapterManifest(
        id="freepbx",
        name="FreePBX / Asterisk",
        vendor="Sangoma / Asterisk",
        version="1.0.0",
        description=(
            "PBX adapter for FreePBX and Asterisk servers. "
            "Manages extensions, trunks, queues, ring groups, "
            "call logs, voicemail, and real-time call control."
        ),
        controller_type="pbx",
        supports_controller=True,
        supports_direct=False,
        supported_versions=["FreePBX 15+", "Asterisk 16+"],
        device_types={
            "pbx": DeviceTypeCapabilities(
                module="voip",
                capabilities=[
                    Capability.PBX_EXTENSIONS,
                    Capability.PBX_TRUNKS,
                    Capability.PBX_ROUTES,
                    Capability.PBX_IVR,
                    Capability.PBX_QUEUES,
                    Capability.PBX_RING_GROUPS,
                    Capability.PBX_VOICEMAIL,
                    Capability.PBX_CALL_LOGS,
                    Capability.PBX_RECORDINGS,
                    Capability.PBX_CONFERENCE,
                ],
                models=["FreePBX", "Asterisk"],
            ),
        },
        auth_methods=["username_password"],
        rate_limit_calls_per_minute=120,
        rate_limit_concurrent=10,
        default_sync_interval=300,
        min_sync_interval=60,
        supports_webhooks=False,
        supports_real_time_events=True,  # via AMI + ARI WebSocket
        supports_bulk_operations=False,
    )

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        *,
        # AMI credentials (may differ from web UI)
        ami_username: str | None = None,
        ami_secret: str | None = None,
        ami_port: int = AMI_DEFAULT_PORT,
        # ARI credentials
        ari_username: str | None = None,
        ari_password: str | None = None,
        ari_port: int = ARI_DEFAULT_PORT,
        # FreePBX web
        web_port: int = FREEPBX_WEB_PORT,
        use_ssl: bool = True,
        # NOTE: ``verify_ssl`` now defaults to True. Brownfield installs
        # with self-signed certs MUST pass ``verify_ssl=False`` AND set
        # ``tls_verify_disabled_acknowledged=True`` on the PBX row
        # before the service layer is allowed to relax this. The bare
        # adapter constructor still respects whatever is passed, but
        # the FreePBX `_adapter_from_pbx` factory in the service layer
        # enforces the acknowledgement gate.
        verify_ssl: bool = True,
        # Per-tenant override for toll-fraud guard. Caller passes the
        # decrypted ``allowed_outbound_prefixes`` list from
        # ``pbx.settings`` so AMI Originate can validate against it.
        allowed_outbound_prefixes: tuple[str, ...] = (),
        # Read-only / write-gate ─ see reference contract above.
        read_only: bool | None = None,
        # ── OAuth2 client_credentials (FreePBX 16+ Admin API → M2M app) ──
        # When BOTH are set, the REST client uses the sanctioned
        # ``/admin/api/api/token`` flow + ``/admin/api/api/rest/...`` +
        # ``/admin/api/api/gql`` (78 query fields, 105 mutations).
        # When omitted, falls back to web-session login + legacy AJAX
        # — works on every FreePBX 15-17 install but limited surface.
        api_client_id: str | None = None,
        api_client_secret: str | None = None,
        # An Asterisk without FreePBX: its files are the configuration, so an AMI reload
        # applies them.
        plain_asterisk: bool = False,
        # The checked addresses for AMI and ARI, where the web API keeps the name for its
        # certificate; both channels are plain. ``test_connection`` tries each.
        ami_ari_hosts: Sequence[str] = (),
        **kwargs: Any,
    ):
        super().__init__(host, username, password, **kwargs)

        # None ⇒ the write gate resolves the LIVE runtime flag per call (so the
        # Settings-UI toggle works); an explicit bool pins it (tests/back-compat).
        self._read_only = read_only
        self._plain_asterisk = plain_asterisk
        self._allowed_outbound_prefixes: tuple[str, ...] = tuple(
            p.strip() for p in (allowed_outbound_prefixes or ()) if p and p.strip()
        )

        self._ami_ari_hosts = tuple(ami_ari_hosts) or (host,)

        # AMI client. Without a login of its own it tries the web one, which many a PBX
        # refuses: AMI is not set up there, and what needs it does without (E1573).
        self._ami_set_up = bool(ami_username or ami_secret)
        self._ami = AMIClient(
            host=self._ami_ari_hosts[0],
            username=ami_username or username,
            secret=ami_secret or password,
            port=ami_port,
            auto_reconnect=True,
        )

        # ARI client
        self._ari = ARIClient(
            host=self._ami_ari_hosts[0],
            username=ari_username or username,
            password=ari_password or password,
            port=ari_port,
            use_ssl=False,  # ARI default is HTTP
        )

        # FreePBX REST client. Passes OAuth2 client_credentials when
        # configured — the client picks the active auth mode based on
        # whether both client_id + client_secret are supplied.
        self._rest = FreePBXRestClient(
            host=host,
            username=username,
            password=password,
            port=web_port,
            use_ssl=use_ssl,
            verify_ssl=verify_ssl,
            api_client_id=api_client_id,
            api_client_secret=api_client_secret,
        )

        # State
        self._asterisk_version: str | None = None
        self._freepbx_version: str | None = None

        # Tagged circuit breaker — wraps every cross-network call so
        # dashboards graph FreePBX alongside Omada / Proxmox /
        # OPNsense via the shared ``freesdn_adapter_circuit_state``
        # gauge. After 5 consecutive failures the breaker fails fast
        # for 60s before allowing a single probe.
        self._circuit = CircuitBreaker(
            failure_threshold=5,
            reset_timeout=60.0,
            name="freepbx",
            host=f"{host}:{web_port}",
        )

    # ── properties ─────────────────────────────────────────────────────

    @property
    def ami(self) -> AMIClient:
        """Direct access to the AMI client for advanced usage."""
        return self._ami

    @property
    def ari(self) -> ARIClient:
        """Direct access to the ARI client for advanced usage."""
        return self._ari

    @property
    def rest(self) -> FreePBXRestClient:
        """Direct access to the FreePBX REST client for advanced usage."""
        return self._rest

    @property
    def circuit(self) -> CircuitBreaker:
        """Tagged breaker used by the service layer for status pages."""
        return self._circuit

    # ── Write-gate (read-only mode + per-call force=True) ──────────────
    # Live call control and queue-agent state: never part of a staged apply, so an
    # apply window does not open them while read-only mode is on. Must match the
    # ``op`` strings passed to _check_write_allowed exactly.
    _LIVE_OPS: frozenset[str] = frozenset(
        {
            "AMI Originate",
            "AMI Hangup",
            "AMI Redirect",
            "queue add member",
            "queue remove member",
            "queue pause member",
        }
    )

    def _check_write_allowed(self, force: bool, op: str) -> None:
        """Raise ``FreePBXReadOnlyError`` when a write is blocked.

        ``ADAPTER_READ_ONLY=true`` blocks every PBX write (extensions, trunks,
        ring groups, queues, IVRs, routes, reload) except inside an approved staged
        apply, and live call control too (AMI originate, hang up, redirect, queue
        member add/remove/pause: decided 2026-12-12; they used to pass with
        ``force=True``). ``force=True`` never lifts read-only mode.
        """
        # Resolve the LIVE runtime read-only flag (Settings-UI/Redis override,
        # env default fallback) when the caller didn't pin it — parity with the
        # omada/unifi/proxmox clients + the staging service, so an operator's
        # live "freeze writes" toggle is honored without a worker restart.
        if self._read_only is None:
            from app.core.runtime_flags import is_adapter_read_only

            effective_ro = is_adapter_read_only()
        else:
            effective_ro = self._read_only
        from app.adapters.apply_context import (
            FORCE_DOES_NOT_LIFT_READ_ONLY,
            read_only_refuses_write,
        )

        if effective_ro if op in self._LIVE_OPS else read_only_refuses_write(effective_ro):
            raise FreePBXReadOnlyError(
                f"Refusing {op}: adapter is in read-only mode "
                "(set ADAPTER_READ_ONLY=false and pass force=True to override)"
                + (FORCE_DOES_NOT_LIFT_READ_ONLY if force else "")
            )

    def _track(self) -> None:
        """Wrap a call with circuit-breaker state tracking.

        Returns ``True`` if the call should proceed. Adapter methods
        call this BEFORE sending and call ``_track_success()`` /
        ``_track_failure()`` after to update the breaker.
        """
        # No-op when the breaker is closed; service-layer code checks
        # ``self._circuit.allow_request()`` explicitly when it wants
        # the fast-fail behaviour.

    def _track_success(self) -> None:
        self._circuit.record_success()

    def _track_failure(self) -> None:
        self._circuit.record_failure()

    # ── Toll-fraud guard ───────────────────────────────────────────────
    def _check_destination_safe(self, destination: str) -> None:
        """Validate a dial destination against the toll-fraud allowlist.

        Raises ``FreePBXError`` (mapped to 502 / 422 by the service
        layer) when the destination is unsafe. The checks are:

        1. **Shape validation** — only digits + ``+ * #`` (max 40 chars).
        2. **Premium-rate / international block** — destinations
           matching ``_PREMIUM_RATE_PREFIXES`` are rejected unless the
           prefix is in the tenant's ``allowed_outbound_prefixes``
           allowlist.
        """
        if not destination or not _SAFE_DEST_RE.match(destination):
            raise FreePBXError(
                f"Unsafe dial destination: {destination!r} contains disallowed characters"
            )
        for blocked in _PREMIUM_RATE_PREFIXES:
            if blocked in _NANP_PREMIUM_PREFIXES and len(destination) <= _MAX_INTERNAL_DIGITS:
                continue  # an extension of the PBX's own, such as 1900 (E200)
            if destination.startswith(blocked):
                # Allowed only if tenant has explicitly whitelisted the prefix
                if not any(
                    destination.startswith(allowed) for allowed in self._allowed_outbound_prefixes
                ):
                    raise FreePBXError(
                        f"Refusing to dial {destination!r}: prefix {blocked!r} "
                        "is in the premium-rate blocklist. Add it to "
                        "pbx.settings.allowed_outbound_prefixes to opt in."
                    )

    # ═══════════════════════════════════════════════════════════════════
    # BaseAdapter — Connection lifecycle
    # ═══════════════════════════════════════════════════════════════════

    #: False for a configuration write: ARI only controls calls, and waiting for one behind a
    #: firewall took eight seconds of the request (E587).
    needs_ari = True

    async def connect(self) -> bool:
        """
        Connect all three interfaces (AMI, ARI, REST).

        All interfaces use graceful degradation — the adapter succeeds as long
        as at least one interface connects.  Methods that need a specific
        interface already check availability before use.
        """
        if self._connected:
            return True

        # Tear down any already-connected interface if a LATER one fatally fails.
        # AMI.connect spawns _read_loop + _keepalive_loop tasks and a TCP socket;
        # if REST then raises FreePBXAuthError (or the all-failed check raises),
        # a bare `raise` would leak those AMI tasks/socket — and because
        # BaseAdapter.__aenter__ calls connect() but __aexit__ is NOT invoked when
        # __aenter__ raises, the documented `async with FreePBXAdapter(...)` usage
        # (live in 3 voip Celery tasks) leaked per failed connect.
        # disconnect() is idempotent, so calling it on a partial connect is safe.
        try:
            # Connect the three interfaces CONCURRENTLY. They are independent
            # endpoints, so a sequential connect made an OFFLINE PBX wait for AMI,
            # then ARI, then REST to each time out in turn (~20s). gather lets them
            # fail together (~one connect timeout). Graceful degradation is
            # preserved by the "at least one connected" check below; a REST auth
            # error is definitive (same creds everywhere) and still propagates.
            ami_res, ari_res, rest_res = await asyncio.gather(
                self._ami.connect(),
                self._ari.connect() if self.needs_ari else asyncio.sleep(0),
                self._rest.connect(),
                return_exceptions=True,
            )
            if isinstance(rest_res, FreePBXAuthError):
                raise rest_res
            for _name, _res, _why in (
                ("AMI", ami_res, "real-time call control disabled"),
                ("ARI", ari_res, "call-control features disabled"),
                ("REST", rest_res, "config CRUD via REST disabled"),
            ):
                _interface = (self.host, _name)
                if _name == "ARI" and not self.needs_ari:
                    continue
                if isinstance(_res, Exception):
                    if _interface not in _NOT_CONNECTED:
                        logger.warning("FreePBX %s connect failed (%s); %s", _name, _res, _why)
                    _NOT_CONNECTED.add(_interface)
                elif _interface in _NOT_CONNECTED:
                    logger.info("FreePBX %s connected again", _name)
                    _NOT_CONNECTED.discard(_interface)

            # At least one interface must be available
            if not (self._ami.connected or self._ari.connected or self._rest.api_available):
                rest_error = (
                    rest_res if isinstance(rest_res, Exception) else self._rest.last_connect_error
                )
                tried = "AMI, ARI, and REST are all" if self.needs_ari else "AMI and REST are both"
                raise FreePBXConnectionError(
                    f"All interfaces failed: {tried} unreachable"
                    + (f". FreePBX web or API login: {rest_error}" if rest_error else "")
                ) from rest_error

            # Gather version info
            try:
                if self._ami.connected:
                    self._asterisk_version = await self._ami.get_version()
                    logger.info("Asterisk version: %s", self._asterisk_version)
            except Exception:
                pass
        except BaseException:
            # A request cut off here too: AMI may be up already, and its tasks would keep
            # the session (E1496).
            with contextlib.suppress(Exception):
                await self.disconnect()
            raise

        self._connected = True
        logger.info(
            "FreePBX adapter connected — AMI:%s ARI:%s REST:%s",
            self._ami.connected,
            self._ari.connected,
            self._rest.api_available,
        )
        return True

    async def disconnect(self) -> None:
        """Disconnect all interfaces."""
        self._connected = False

        for client in (self._ami, self._ari, self._rest):
            try:
                await client.disconnect()
            except Exception as exc:
                logger.warning("Disconnect error: %s", exc)

        logger.info("FreePBX adapter disconnected from %s", self.host)

    async def test_connection(self) -> AdapterResult:
        """
        Non-destructive connection test.

        Tries AMI Ping, ARI /asterisk/info, and REST status endpoint.
        """
        results: dict[str, Any] = {}

        # Test AMI, at the addresses the adapter was made for: with the host's name here, it
        # was looked up once more, and the login went to what that said (E1149).
        for address in self._ami_ari_hosts:
            ami = AMIClient(
                host=address,
                username=self._ami.username,
                secret=self._ami.secret,
                port=self._ami.port,
                auto_reconnect=False,
            )
            try:
                await ami.connect()
                ok = await ami.ping()
                version = await ami.get_version()
                results["ami"] = {"connected": True, "ping": ok, "version": version}
                break
            except Exception as exc:
                results["ami"] = {"connected": False, "error": exception_text(exc)}
                if not _not_reached(exc):
                    break
            finally:
                with contextlib.suppress(Exception):
                    await ami.disconnect()

        # Test ARI
        for address in self._ami_ari_hosts:
            ari = ARIClient(
                host=address,
                username=self._ari.username,
                password=self._ari.password,
                port=self._ari.port,
            )
            try:
                await ari.connect()
                info = await ari.get_asterisk_info(only="build")
                results["ari"] = {"connected": True, "info": info}
                break
            except Exception as exc:
                results["ari"] = {"connected": False, "error": exception_text(exc)}
                if not _not_reached(exc):
                    break
            finally:
                with contextlib.suppress(Exception):
                    await ari.disconnect()

        # Test REST with the same auth the adapter's own client uses. The OAuth2
        # client credentials used to be left out here, so a PBX configured for
        # the Admin API (often with no web username at all) failed the test with
        # a web-session login it never uses, while its syncs worked.
        rest = FreePBXRestClient(
            host=self.host,
            username=self.username,
            password=self.password,
            port=self._rest.port,
            use_ssl=self._rest.use_ssl,
            verify_ssl=self._rest.verify_ssl,
            api_client_id=self._rest.api_client_id,
            api_client_secret=self._rest.api_client_secret,
        )
        try:
            await rest.connect()
            if not rest.api_available:
                # ``connect`` goes on without a login (AMI/ARI-only mode): in a test that
                # is the answer, not a success (E257).
                raise rest.last_connect_error or FreePBXConnectionError(
                    "FreePBX's API and web login are not available"
                )
            avail = await rest.check_availability()
            results["rest"] = {"connected": True, "modules": avail}
        except (FreePBXConnectionError, FreePBXAuthError) as exc:
            results["rest"] = {"connected": False, "error": exception_text(exc)}
        except Exception as exc:
            results["rest"] = {"connected": False, "error": exception_text(exc)}
        finally:
            with contextlib.suppress(Exception):
                await rest.disconnect()

        ami_ok = results.get("ami", {}).get("connected", False)
        rest_ok = results.get("rest", {}).get("connected", False)
        if ami_ok or rest_ok:
            return AdapterResult.ok(
                data=results,
                message="FreePBX connection successful",
            )
        rest_error = results.get("rest", {}).get("error")
        return AdapterResult.fail(
            error="All interfaces failed: at least AMI or REST must connect"
            + (f". FreePBX web or API login: {rest_error}" if rest_error else ""),
            message=str(results),
        )

    # ═══════════════════════════════════════════════════════════════════
    # BaseAdapter — Discovery
    # ═══════════════════════════════════════════════════════════════════

    async def discover_devices(self) -> list[DiscoveredDevice]:
        """
        Discover the PBX as a single "device".

        The FreePBX adapter treats the PBX server itself as the discovered
        device.  Individual extensions / phones are discovered by the
        Grandstream adapter or via future phone adapters.
        """
        devices: list[DiscoveredDevice] = []

        # The PBX itself
        pbx_device = DiscoveredDevice(
            mac_address="00:00:00:00:00:00",  # PBX has no MAC
            ip_address=self.host,
            name=f"FreePBX @ {self.host}",
            vendor="Sangoma / Asterisk",
            model="FreePBX",
            firmware_version=self._asterisk_version,
            device_type="pbx",
            status="online" if (self._ami.connected or self._rest.api_available) else "offline",
            serial_number=None,
            capabilities=[
                Capability.PBX_EXTENSIONS,
                Capability.PBX_TRUNKS,
                Capability.PBX_QUEUES,
                Capability.PBX_RING_GROUPS,
                Capability.PBX_VOICEMAIL,
                Capability.PBX_CALL_LOGS,
                Capability.PBX_RECORDINGS,
                Capability.PBX_CONFERENCE,
                Capability.PBX_IVR,
                Capability.PBX_ROUTES,
            ],
            raw_data={
                "asterisk_version": self._asterisk_version,
                "ami_connected": self._ami.connected,
                "ari_connected": self._ari.connected,
                "rest_available": self._rest.api_available,
            },
        )
        devices.append(pbx_device)

        # Optionally discover registered SIP endpoints as basic info
        if self._ami.connected:
            try:
                peers = await self._ami.get_sip_peers()
                for peer_msg in peers:
                    h = peer_msg.headers
                    name = h.get("ObjectName") or h.get("Endpoint") or "unknown"
                    if h.get("Event") == "EndpointList":
                        # PJSIP (every FreePBX 17 extension): no address in the
                        # list, and its state is DeviceState ("Not in use",
                        # "Unavailable", ...), not chan_sip's "OK (5 ms)".
                        tech, ip = "PJSIP", None
                        online = h.get("DeviceState", "") not in _PJSIP_OFFLINE_STATES
                    else:
                        address = h.get("IPaddress", "")
                        tech = "SIP"
                        ip = address if address and address not in ("-none-", "(null)") else None
                        online = h.get("Status", "").startswith("OK")
                    devices.append(
                        DiscoveredDevice(
                            mac_address="",
                            ip_address=ip,
                            name=f"{tech}/{name}",
                            vendor="SIP Endpoint",
                            model=h.get("UserAgent", "unknown"),
                            firmware_version=None,
                            device_type="phone",
                            status="online" if online else "offline",
                            raw_data=dict(h),
                        )
                    )
            except Exception as exc:
                logger.warning("Failed to discover SIP peers: %s", exc)

        return devices

    async def get_device_status(self, device_id: str) -> dict[str, Any]:
        """Get PBX or extension status."""
        # If device_id looks like an extension number, get extension state
        if device_id.isdigit():
            try:
                states = await self._ami.get_extension_states([device_id])
            except AdapterError:
                # AMI connection/auth/timeout/protocol errors are real
                # AdapterError subclasses — let them propagate so the
                # middleware maps them (conn → 502, timeout → 504) instead
                # of escaping as an opaque 500.
                raise
            except Exception as exc:
                # Truly unexpected AMI failure — degrade to a status dict
                # with an error field rather than a raw 500.
                logger.warning("AMI get_extension_states failed for %s: %s", device_id, exc)
                return {"extension": device_id, "state": "unknown", "error": exception_text(exc)}
            if states:
                s = states[0]
                return {
                    "extension": device_id,
                    "state": s.get("Status", "unknown"),
                    "state_text": s.get("StatusText", ""),
                    "online": _extension_online(s.get("Status")),
                    "hint": s.get("Hint", ""),
                }
            return {"extension": device_id, "state": "unknown"}

        # Otherwise return PBX-level status
        return {
            "host": self.host,
            "ami_connected": self._ami.connected,
            "ari_connected": self._ari.connected,
            "rest_available": self._rest.api_available,
            "asterisk_version": self._asterisk_version,
        }

    async def get_device_info(self, device_id: str) -> DiscoveredDevice | None:
        """Get device info for PBX or endpoint."""
        # If the device_id matches our PBX host, return PBX info directly
        if device_id == self.host or device_id == "pbx":
            return DiscoveredDevice(
                mac_address="00:00:00:00:00:00",
                ip_address=self.host,
                name=f"FreePBX @ {self.host}",
                vendor="Sangoma / Asterisk",
                model="FreePBX",
                firmware_version=self._asterisk_version,
                device_type="pbx",
                status="online" if (self._ami.connected or self._rest.api_available) else "offline",
            )

        # Try to look up a SIP endpoint by name
        if self._ami.connected:
            try:
                resp = await self._ami.send_action(
                    "ExtensionState",
                    {"Exten": device_id, "Context": _HINT_CONTEXT},
                )
                if resp.is_success:
                    return DiscoveredDevice(
                        mac_address="",
                        ip_address=None,
                        name=_hint_device(resp.get("Hint")) or f"PJSIP/{device_id}",
                        vendor="SIP Endpoint",
                        model="unknown",
                        firmware_version=None,
                        device_type="phone",
                        status="online" if _extension_online(resp.get("Status")) else "offline",
                    )
            except Exception:
                pass

        return None

    # ═══════════════════════════════════════════════════════════════════
    # PBX-specific high-level methods
    # ═══════════════════════════════════════════════════════════════════

    # ── Extensions ─────────────────────────────────────────────────────

    async def list_extensions(self) -> AdapterResult:
        """List all PBX extensions."""
        try:
            if self._rest.api_available:
                data = await self._rest.list_extensions()
                return AdapterResult.ok(data=data)
            # Fallback to AMI
            peers = await self._ami.get_sip_peers()
            return AdapterResult.ok(
                data=[p.headers for p in peers],
                message="Extensions fetched via AMI (REST unavailable)",
            )
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def get_extension(self, ext_number: str) -> AdapterResult:
        """Get extension details."""
        try:
            if self._rest.api_available:
                data = await self._rest.get_extension(ext_number)
                if data is None:
                    return AdapterResult.fail(
                        error=f"extension {ext_number!r} not found", error_code="NOT_FOUND"
                    )
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def create_extension(
        self, ext_number: str, data: dict[str, Any], *, force: bool = False
    ) -> AdapterResult:
        """Create a new extension (read-only + force dual-gated)."""
        try:
            self._check_write_allowed(force, "create extension")
            if not self._rest.api_available:
                return AdapterResult.fail(error="REST API required to create extensions")
            result = await self._rest.create_extension(ext_number, data)
            return AdapterResult.ok(data=result, message=f"Extension {ext_number} created")
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except FreePBXRefusedChangeError as exc:
            return AdapterResult.fail(error=_safe_error(exc), error_code=exc.error_code)
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def update_extension(
        self, ext_number: str, data: dict[str, Any], *, force: bool = False
    ) -> AdapterResult:
        """Update an extension (read-only + force dual-gated)."""
        try:
            self._check_write_allowed(force, "update extension")
            if not self._rest.api_available:
                return AdapterResult.fail(error="REST API required to update extensions")
            # AMI puts back what FreePBX resets in Asterisk's database (E587).
            astdb = self._ami if self._ami_set_up or self._ami.connected else None
            result = await self._rest.update_extension(ext_number, data, astdb=astdb)
            said = (result or {}).get("message") or f"Extension {ext_number} updated"
            return AdapterResult.ok(data=result, message=said)
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except FreePBXRefusedChangeError as exc:
            return AdapterResult.fail(error=_safe_error(exc), error_code=exc.error_code)
        except AdapterError as exc:
            return _failed(exc)

    async def delete_extension(self, ext_number: str, *, force: bool = False) -> AdapterResult:
        """Delete an extension (read-only + force dual-gated)."""
        try:
            self._check_write_allowed(force, "delete extension")
            if not self._rest.api_available:
                return AdapterResult.fail(error="REST API required to delete extensions")
            await self._rest.delete_extension(ext_number)
            return AdapterResult.ok(
                message=f"Extension {ext_number} deleted. {USER_MANAGER_ACCOUNT_STAYS}"
            )
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except FreePBXRefusedChangeError as exc:
            return AdapterResult.fail(error=_safe_error(exc), error_code=exc.error_code)
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def read_extension_secret(self, ext_number: str) -> str | None:
        """The extension's SIP secret as FreePBX holds it, or None if it has none.

        For a push to a phone only: FreePBX makes the secret and its API cannot set
        one, so a phone gets FreePBX's. Returned bare (not in an AdapterResult,
        which callers log and serialize); raises FreePBXApiError when the REST API
        is not available.
        """
        if not self._rest.api_available:
            raise FreePBXApiError("REST API required to read an extension's SIP secret")
        return await self._rest.get_extension_secret(ext_number)

    # ── Trunks ─────────────────────────────────────────────────────────

    async def list_trunks(self) -> AdapterResult:
        """List SIP trunks."""
        try:
            if self._rest.api_available:
                data = await self._rest.list_trunks()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available for trunk listing")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def list_trunks_with_details(self) -> AdapterResult:
        """List SIP trunks with full PJSIP configuration scraped from config pages."""
        try:
            if self._rest.api_available:
                data = await self._rest.list_trunks_with_details()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available for trunk listing")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def get_trunk(self, trunk_id: str) -> AdapterResult:
        """Get a specific trunk by ID."""
        try:
            if self._rest.api_available:
                data = await self._rest.get_trunk(trunk_id)
                if data is None:
                    return AdapterResult.fail(
                        error=f"trunk {trunk_id!r} not found", error_code="NOT_FOUND"
                    )
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def create_trunk(self, data: dict[str, Any], *, force: bool = False) -> AdapterResult:
        """Create a new SIP trunk (read-only + force dual-gated)."""
        try:
            self._check_write_allowed(force, "create trunk")
            if not self._rest.api_available:
                return AdapterResult.fail(error="REST API required to create trunks")
            result = await self._rest.create_trunk(data)
            return AdapterResult.ok(data=result, message="Trunk created")
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def update_trunk(
        self, trunk_id: str, data: dict[str, Any], *, force: bool = False
    ) -> AdapterResult:
        """Update a SIP trunk (read-only + force dual-gated)."""
        try:
            self._check_write_allowed(force, "update trunk")
            if not self._rest.api_available:
                return AdapterResult.fail(error="REST API required to update trunks")
            result = await self._rest.update_trunk(trunk_id, data)
            return AdapterResult.ok(data=result, message=f"Trunk {trunk_id} updated")
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def delete_trunk(self, trunk_id: str, *, force: bool = False) -> AdapterResult:
        """Delete a SIP trunk (read-only + force dual-gated)."""
        try:
            self._check_write_allowed(force, "delete trunk")
            if not self._rest.api_available:
                return AdapterResult.fail(error="REST API required to delete trunks")
            await self._rest.delete_trunk(trunk_id)
            return AdapterResult.ok(message=f"Trunk {trunk_id} deleted")
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── Ring Groups ────────────────────────────────────────────────────

    async def list_ring_groups(self) -> AdapterResult:
        """List ring groups."""
        try:
            if self._rest.api_available:
                data = await self._rest.list_ring_groups()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def get_ring_group(self, grpnum: str) -> AdapterResult:
        """Read one ring group.

        The gateway service calls ``client.get_ring_group(...)``, and
        ``_get_client`` returns the ADAPTER, not the inner REST client -- it is
        documented to, because FreePBX's write helpers live here behind
        ``_check_write_allowed``. Only the REST client had this method, so
        ``GET /gateway-freepbx-ring-groups/{id}/ring-groups/{grpnum}`` raised
        AttributeError on every call and the single-ring-group read could never
        succeed. The list endpoint beside it worked, which is what hid it.
        """
        try:
            if not self._rest.api_available:
                return AdapterResult.fail(error="REST API not available")
            data = await self._rest.get_ring_group(grpnum)
            if data is None:
                return AdapterResult.fail(
                    error=f"ring group {grpnum!r} not found", error_code="NOT_FOUND"
                )
            return AdapterResult.ok(data=data)
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def create_ring_group(
        self, data: dict[str, Any], *, force: bool = False
    ) -> AdapterResult:
        """Create a ring group (read-only + force dual-gated)."""
        try:
            self._check_write_allowed(force, "create ring group")
            if not self._rest.api_available:
                return AdapterResult.fail(error="REST API required")
            result = await self._rest.create_ring_group(data)
            return AdapterResult.ok(data=result, message="Ring group created")
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except FreePBXRefusedChangeError as exc:
            return AdapterResult.fail(error=_safe_error(exc), error_code=exc.error_code)
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def update_ring_group(
        self, grpnum: str, data: dict[str, Any], *, force: bool = False
    ) -> AdapterResult:
        """Update a ring group (read-only + force dual-gated)."""
        try:
            self._check_write_allowed(force, "update ring group")
            if not self._rest.api_available:
                return AdapterResult.fail(error="REST API required to update ring groups")
            result = await self._rest.update_ring_group(grpnum, data)
            return AdapterResult.ok(data=result, message=f"Ring group {grpnum} updated")
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except FreePBXRefusedChangeError as exc:
            return AdapterResult.fail(error=_safe_error(exc), error_code=exc.error_code)
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def delete_ring_group(self, grpnum: str, *, force: bool = False) -> AdapterResult:
        """Delete a ring group (read-only + force dual-gated)."""
        try:
            self._check_write_allowed(force, "delete ring group")
            if not self._rest.api_available:
                return AdapterResult.fail(error="REST API required to delete ring groups")
            await self._rest.delete_ring_group(grpnum)
            return AdapterResult.ok(message=f"Ring group {grpnum} deleted")
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── Queues ─────────────────────────────────────────────────────────

    async def list_queues(self) -> AdapterResult:
        """List call queues."""
        try:
            if self._rest.api_available:
                data = await self._rest.list_queues()
                return AdapterResult.ok(data=data)
            # Fallback: AMI QueueStatus
            queue_events = await self._ami.get_queue_summary()
            return AdapterResult.ok(
                data=[e.headers for e in queue_events],
                message="Queues fetched via AMI",
            )
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def get_queue(self, queue_ext: str) -> AdapterResult:
        """Read one call queue. Same gap as ``get_ring_group`` above."""
        try:
            if not self._rest.api_available:
                return AdapterResult.fail(error="REST API not available")
            data = await self._rest.get_queue(queue_ext)
            if data is None:
                return AdapterResult.fail(
                    error=f"queue {queue_ext!r} not found", error_code="NOT_FOUND"
                )
            return AdapterResult.ok(data=data)
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def create_queue(self, data: dict[str, Any], *, force: bool = False) -> AdapterResult:
        """Create a call queue (read-only + force dual-gated)."""
        try:
            self._check_write_allowed(force, "create queue")
            if not self._rest.api_available:
                return AdapterResult.fail(error="REST API required to create queues")
            result = await self._rest.create_queue(data)
            return AdapterResult.ok(data=result, message="Queue created")
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def update_queue(
        self, queue_id: str, data: dict[str, Any], *, force: bool = False
    ) -> AdapterResult:
        """Update a call queue (read-only + force dual-gated)."""
        try:
            self._check_write_allowed(force, "update queue")
            if not self._rest.api_available:
                return AdapterResult.fail(error="REST API required to update queues")
            result = await self._rest.update_queue(queue_id, data)
            return AdapterResult.ok(data=result, message=f"Queue {queue_id} updated")
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def delete_queue(self, queue_id: str, *, force: bool = False) -> AdapterResult:
        """Delete a call queue (read-only + force dual-gated)."""
        try:
            self._check_write_allowed(force, "delete queue")
            if not self._rest.api_available:
                return AdapterResult.fail(error="REST API required to delete queues")
            await self._rest.delete_queue(queue_id)
            return AdapterResult.ok(message=f"Queue {queue_id} deleted")
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── IVR ────────────────────────────────────────────────────────────

    async def list_ivrs(self) -> AdapterResult:
        """List IVR menus."""
        try:
            if self._rest.api_available:
                data = await self._rest.list_ivrs()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def create_ivr(self, data: dict[str, Any], *, force: bool = False) -> AdapterResult:
        """Create an IVR menu (read-only + force dual-gated)."""
        try:
            self._check_write_allowed(force, "create IVR")
            if not self._rest.api_available:
                return AdapterResult.fail(error="REST API required to create IVRs")
            result = await self._rest.create_ivr(data)
            return AdapterResult.ok(data=result, message="IVR created")
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def update_ivr(
        self, ivr_id: str, data: dict[str, Any], *, force: bool = False
    ) -> AdapterResult:
        """Update an IVR menu (read-only + force dual-gated)."""
        try:
            self._check_write_allowed(force, "update IVR")
            if not self._rest.api_available:
                return AdapterResult.fail(error="REST API required to update IVRs")
            result = await self._rest.update_ivr(ivr_id, data)
            return AdapterResult.ok(data=result, message=f"IVR {ivr_id} updated")
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def delete_ivr(self, ivr_id: str, *, force: bool = False) -> AdapterResult:
        """Delete an IVR menu (read-only + force dual-gated)."""
        try:
            self._check_write_allowed(force, "delete IVR")
            if not self._rest.api_available:
                return AdapterResult.fail(error="REST API required to delete IVRs")
            await self._rest.delete_ivr(ivr_id)
            return AdapterResult.ok(message=f"IVR {ivr_id} deleted")
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── DIDs ───────────────────────────────────────────────────────────

    async def list_dids(self) -> AdapterResult:
        """List DID / Inbound Routes."""
        try:
            if self._rest.api_available:
                data = await self._rest.list_dids()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def create_did(self, data: dict[str, Any], *, force: bool = False) -> AdapterResult:
        """Create a DID / inbound route (read-only + force dual-gated)."""
        try:
            self._check_write_allowed(force, "create inbound route")
            if not self._rest.api_available:
                return AdapterResult.fail(error="REST API required to create inbound routes")
            result = await self._rest.create_did(data)
            return AdapterResult.ok(data=result, message="Inbound route created")
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except FreePBXRefusedChangeError as exc:
            return AdapterResult.fail(error=_safe_error(exc), error_code=exc.error_code)
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def update_did(
        self, did_id: str, data: dict[str, Any], *, force: bool = False
    ) -> AdapterResult:
        """Update a DID / inbound route (read-only + force dual-gated)."""
        try:
            self._check_write_allowed(force, "update inbound route")
            if not self._rest.api_available:
                return AdapterResult.fail(error="REST API required to update inbound routes")
            result = await self._rest.update_did(did_id, data)
            said = (result or {}).get("message") or f"Inbound route {did_id} updated"
            return AdapterResult.ok(data=result, message=said)
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except FreePBXRefusedChangeError as exc:
            return AdapterResult.fail(error=_safe_error(exc), error_code=exc.error_code)
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    async def delete_did(self, did_id: str, *, force: bool = False) -> AdapterResult:
        """Delete a DID / inbound route (read-only + force dual-gated)."""
        try:
            self._check_write_allowed(force, "delete inbound route")
            if not self._rest.api_available:
                return AdapterResult.fail(error="REST API required to delete inbound routes")
            await self._rest.delete_did(did_id)
            return AdapterResult.ok(message=f"Inbound route {did_id} deleted")
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except FreePBXRefusedChangeError as exc:
            return AdapterResult.fail(error=_safe_error(exc), error_code=exc.error_code)
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── Outbound Routes ────────────────────────────────────────────────

    async def list_outbound_routes(self) -> AdapterResult:
        """List outbound dial routes."""
        try:
            if self._rest.api_available:
                data = await self._rest.list_outbound_routes()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── Follow Me ──────────────────────────────────────────────────────

    async def list_followme(self) -> AdapterResult:
        """List Follow-Me / Find-Me-Follow-Me configurations."""
        try:
            if self._rest.api_available:
                data = await self._rest.list_followme()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── Announcements ──────────────────────────────────────────────────

    async def list_announcements(self) -> AdapterResult:
        """List announcement recordings."""
        try:
            if self._rest.api_available:
                data = await self._rest.list_announcements()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── Paging Groups ─────────────────────────────────────────────────

    async def list_paging_groups(self) -> AdapterResult:
        """List paging / intercom groups."""
        try:
            if self._rest.api_available:
                data = await self._rest.list_paging_groups()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── Day/Night Controls ─────────────────────────────────────────────

    async def list_daynight(self) -> AdapterResult:
        """List day/night toggle controls."""
        try:
            if self._rest.api_available:
                data = await self._rest.list_daynight()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── Blacklist ──────────────────────────────────────────────────────

    async def list_blacklist(self) -> AdapterResult:
        """List blacklisted caller numbers."""
        try:
            if self._rest.api_available:
                data = await self._rest.list_blacklist()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── Certificates ───────────────────────────────────────────────────

    async def list_certificates(self) -> AdapterResult:
        """List TLS/SSL certificates."""
        try:
            if self._rest.api_available:
                data = await self._rest.list_certificates()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── Admin Users ────────────────────────────────────────────────────

    async def list_admin_users(self) -> AdapterResult:
        """List FreePBX admin / operator accounts."""
        try:
            if self._rest.api_available:
                data = await self._rest.list_admin_users()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── Time Conditions ──────────────────────────────────────────────

    async def list_time_conditions(self) -> AdapterResult:
        """List time-based routing rules."""
        try:
            if self._rest.api_available:
                data = await self._rest.list_time_conditions()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── Contact Manager ──────────────────────────────────────────────

    async def list_contacts(self) -> AdapterResult:
        """List contacts from the contact manager."""
        try:
            if self._rest.api_available:
                data = await self._rest.list_contacts()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── System Recordings ────────────────────────────────────────────

    async def list_system_recordings(self) -> AdapterResult:
        """List system recordings (prompts, greetings)."""
        try:
            if self._rest.api_available:
                data = await self._rest.list_system_recordings()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── Music on Hold ────────────────────────────────────────────────

    async def list_music_on_hold(self) -> AdapterResult:
        """List music-on-hold categories."""
        try:
            if self._rest.api_available:
                data = await self._rest.list_music_on_hold()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── AMI Managers ─────────────────────────────────────────────────

    async def list_ami_managers(self) -> AdapterResult:
        """List AMI manager accounts."""
        try:
            if self._rest.api_available:
                data = await self._rest.list_ami_managers()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── Backup Jobs ──────────────────────────────────────────────────

    async def list_backup_jobs(self) -> AdapterResult:
        """List configured backup jobs."""
        try:
            if self._rest.api_available:
                data = await self._rest.list_backup_jobs()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── SIP Settings ─────────────────────────────────────────────────

    async def get_sip_settings(self) -> AdapterResult:
        """Get SIP/PJSIP configuration settings."""
        try:
            if self._rest.api_available:
                data = await self._rest.get_sip_settings()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── Parking ──────────────────────────────────────────────────────

    async def get_parking_config(self) -> AdapterResult:
        """Get parking lot configuration."""
        try:
            if self._rest.api_available:
                data = await self._rest.get_parking_config()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── Feature Codes ────────────────────────────────────────────────

    async def get_feature_codes(self) -> AdapterResult:
        """Get configured feature (star) codes."""
        try:
            if self._rest.api_available:
                data = await self._rest.get_feature_codes()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── Installed Modules ────────────────────────────────────────────

    async def get_installed_modules(self) -> AdapterResult:
        """Get list of installed FreePBX modules."""
        try:
            if self._rest.api_available:
                data = await self._rest.get_installed_modules()
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── Call Logs / CDR ────────────────────────────────────────────────

    async def search_call_logs(
        self,
        *,
        start_date: str | None = None,
        end_date: str | None = None,
        src: str | None = None,
        dst: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> AdapterResult:
        """Search call detail records.

        ``error_code="NOT_SUPPORTED"`` when this connection cannot read CDR at
        all (web-session auth has no CDR endpoint), so a caller can tell "this
        PBX cannot provide call history" from "no calls" and from a failure.
        """
        if getattr(self._rest, "_auth_mode", None) != "oauth2":
            return AdapterResult.fail(
                error=(
                    "Call records are only available through the FreePBX Admin API: "
                    "add an OAuth2 API application to this PBX's connection"
                ),
                error_code="NOT_SUPPORTED",
            )
        try:
            if self._rest.api_available:
                data = await self._rest.search_cdr(
                    start_date=start_date,
                    end_date=end_date,
                    src=src,
                    dst=dst,
                    limit=limit,
                    offset=offset,
                )
                return AdapterResult.ok(data=data)
            return AdapterResult.fail(error="REST API not available for CDR")
        except AdapterError as exc:
            return AdapterResult.fail(error=_safe_error(exc))

    # ── Real-time call control ─────────────────────────────────────────

    async def extension_channel(self, extension: str) -> str:
        """The channel that rings an extension's phone, for Originate.

        The first device of the extension's own hint in ``ext-local``
        (``PJSIP/7913`` from ``PJSIP/7913&Custom:DND7913,...``), so an older PBX's
        chan_sip extension keeps ``SIP/``. Asterisk 21 and later have no chan_sip
        at all: a ``SIP/`` channel there is "successfully queued" by the async
        Originate and then never rings. Without a hint it is ``PJSIP/<extension>``,
        FreePBX's driver for new extensions since FreePBX 14.
        """
        hint = ""
        if self._ami.connected:
            states = await self._ami.get_extension_states([extension])
            if states and states[0].is_success:
                hint = states[0].get("Hint")
        return _hint_device(hint) or f"PJSIP/{extension}"

    async def originate_call(
        self,
        channel: str,
        exten: str,
        *,
        context: str = "from-internal",
        caller_id: str = "",
        application: str | None = None,
        force: bool = False,
    ) -> AdapterResult:
        """Originate a call via AMI.

        Now enforces three gates:
          1. Write-gate (read-only mode + per-call ``force=True``).
          2. Toll-fraud guard against the tenant's
             ``allowed_outbound_prefixes`` allowlist.
          3. AMI Originate application allowlist — if a caller passes
             ``application=``, it must be one of ``Dial``, ``Playback``,
             ``Queue``, ``ConfBridge``. ``System``/``Exec``/``AGI``/
             ``MixMonitor`` are rejected (RCE / arbitrary-write risk).
        """
        try:
            self._check_write_allowed(force, "AMI Originate")
            self._check_destination_safe(exten)
            if application and application not in _SAFE_ORIGINATE_APPS:
                raise FreePBXError(
                    f"AMI Originate application {application!r} is not in the "
                    f"safe allowlist {sorted(_SAFE_ORIGINATE_APPS)}"
                )
            if not self._circuit.allow_request():
                raise FreePBXConnectionError(f"FreePBX circuit breaker is open for {self.host}")
            resp = await self._ami.originate(
                channel=channel,
                exten=exten,
                context=context,
                caller_id=caller_id,
                application=application,
            )
            if resp.is_success:
                self._track_success()
                return AdapterResult.ok(
                    data=resp.headers,
                    message=f"Call originated to {exten}",
                )
            self._track_success()  # the PBX answered: a refusal is not an outage
            return _ami_refused(resp)
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except AdapterError as exc:
            self._track_failure()
            return AdapterResult.fail(error=exception_text(exc))
        except Exception as exc:
            self._track_failure()
            return AdapterResult.fail(error=exception_text(exc))

    async def hangup_call(self, channel: str, *, force: bool = False) -> AdapterResult:
        """Hang up a call via AMI.

        Gated by the read-only contract (hanging up someone else's
        call is a destructive op from the call participant's POV).
        """
        try:
            self._check_write_allowed(force, "AMI Hangup")
            if not self._circuit.allow_request():
                raise FreePBXConnectionError(f"FreePBX circuit breaker is open for {self.host}")
            resp = await self._ami.hangup(channel)
            if resp.is_success:
                self._track_success()
                return AdapterResult.ok(message="Channel hung up")
            self._track_success()  # the PBX answered: a refusal is not an outage
            return _ami_refused(resp)
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except Exception as exc:
            self._track_failure()
            return AdapterResult.fail(error=exception_text(exc))

    async def transfer_call(
        self,
        channel: str,
        dest_exten: str,
        context: str = "from-internal",
        *,
        force: bool = False,
    ) -> AdapterResult:
        """Transfer a call via AMI redirect.

        Same toll-fraud guard as ``originate_call`` — a transfer can dial
        a premium-rate number just as easily as an origination.
        """
        try:
            self._check_write_allowed(force, "AMI Redirect")
            self._check_destination_safe(dest_exten)
            if not self._circuit.allow_request():
                raise FreePBXConnectionError(f"FreePBX circuit breaker is open for {self.host}")
            resp = await self._ami.redirect(channel, dest_exten, context)
            if resp.is_success:
                self._track_success()
                return AdapterResult.ok(message=f"Call transferred to {dest_exten}")
            self._track_success()  # the PBX answered: a refusal is not an outage
            return _ami_refused(resp)
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except AdapterError as exc:
            self._track_failure()
            return AdapterResult.fail(error=exception_text(exc))
        except Exception as exc:
            self._track_failure()
            return AdapterResult.fail(error=exception_text(exc))

    async def get_active_calls(self) -> AdapterResult:
        """Get all active calls via AMI."""
        try:
            channels = await self._ami.get_active_channels()
            return AdapterResult.ok(
                data=[c.headers for c in channels],
                message=f"{len(channels)} active channels",
            )
        except Exception as exc:
            return AdapterResult.fail(error=exception_text(exc))

    # ── Queue management ───────────────────────────────────────────────

    @staticmethod
    def _ami_write_result(resp: Any, success_message: str) -> AdapterResult:
        """Turn an AMI response into an AdapterResult, honouring its verdict.

        AMI answers a refused action with ``Response: Error`` and a ``Message``
        header explaining why -- "Unable to add interface: Already there",
        "Interface not found", "No such queue" -- over a perfectly healthy
        connection. ``send_action`` returns that as an ordinary AMIMessage and
        raises nothing.

        ``AMIMessage.is_error`` has always existed, and ``login()`` and
        ``send_action_collect()`` both check it. The queue writes below did not:
        they returned ``AdapterResult.ok(data=resp.headers)`` unconditionally,
        so adding an agent to a queue that refused them reported success and the
        operator saw the agent in FreeSDN's own view while Asterisk had never
        accepted it.

        The three call-control writes (originate / hangup / transfer) already
        got this right, which is what made the queue ones look correct at a
        glance -- same file, same shape, three lines shorter.
        """
        if getattr(resp, "is_error", False):
            return _ami_refused(resp)
        return AdapterResult.ok(data=getattr(resp, "headers", {}), message=success_message)

    async def queue_add_member(
        self, queue: str, interface: str, member_name: str = "", *, force: bool = False
    ) -> AdapterResult:
        """Add a member to a queue. Live AMI write — read-only gated."""
        try:
            self._check_write_allowed(force, "queue add member")
            resp = await self._ami.queue_add(queue, interface, member_name=member_name)
            return self._ami_write_result(resp, f"{interface} added to queue {queue}")
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except Exception as exc:
            return AdapterResult.fail(error=exception_text(exc))

    async def queue_remove_member(
        self, queue: str, interface: str, *, force: bool = False
    ) -> AdapterResult:
        """Remove a member from a queue. Live AMI write — read-only gated."""
        try:
            self._check_write_allowed(force, "queue remove member")
            resp = await self._ami.queue_remove(queue, interface)
            return self._ami_write_result(resp, f"{interface} removed from queue {queue}")
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except Exception as exc:
            return AdapterResult.fail(error=exception_text(exc))

    async def queue_pause_member(
        self,
        queue: str,
        interface: str,
        paused: bool = True,
        reason: str = "",
        *,
        force: bool = False,
    ) -> AdapterResult:
        """Pause/unpause a queue member. Live AMI write — read-only gated."""
        try:
            self._check_write_allowed(force, "queue pause member")
            resp = await self._ami.queue_pause(queue, interface, paused, reason)
            return self._ami_write_result(
                resp,
                f"{interface} {'paused' if paused else 'unpaused'} in queue {queue}",
            )
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except Exception as exc:
            return AdapterResult.fail(error=exception_text(exc))

    # ── Voicemail ──────────────────────────────────────────────────────

    async def list_voicemail_boxes(self) -> AdapterResult:
        """List voicemail boxes.

        From AMI's VoicemailUsersList: FreePBX's web pages and GraphQL have no list of
        boxes (GraphQL reads one extension's box at a time). The REST client's
        ``list_voicemail_boxes`` always answered an empty list, which this used to pass
        on as "no voicemail boxes" whenever the web or API login worked.
        """
        if not self._ami.connected:
            return AdapterResult.fail(
                error="Voicemail boxes are listed through AMI, which is not connected for this PBX"
            )
        try:
            vms = await self._ami.get_voicemail_users()
            return AdapterResult.ok(
                data=[v.headers for v in vms],
                message="Voicemail fetched via AMI",
            )
        except Exception as exc:
            return AdapterResult.fail(error=exception_text(exc))

    # ── System ─────────────────────────────────────────────────────────

    async def reload_pbx_config(self, *, force: bool = False) -> AdapterResult:
        """Apply pending configuration changes.

        Reloading the PBX config potentially activates pending writes
        from elsewhere (the FreePBX web UI also writes to the same
        config files), so it's a write op subject to the read-only
        gate.
        """
        try:
            self._check_write_allowed(force, "PBX reload")
            if not self._rest.api_available and self._plain_asterisk:
                resp = await self._ami.reload_module()
                return self._ami_write_result(resp, "Asterisk modules reloaded via AMI")
            if not self._rest.api_available:
                # An AMI module reload makes Asterisk read its files again, but FreePBX
                # writes its pending changes to them only in its own reload: it was
                # reported as done and cleared "Apply Config" (E193).
                return AdapterResult.fail(
                    error=(
                        "A FreePBX configuration reload needs the FreePBX API (OAuth2), "
                        "which is not available on this connection. Nothing was applied."
                    ),
                    error_code="NOT_SUPPORTED",
                )
            result = await self._rest.apply_config()
            if result is None:
                # A web-session connection has no reload (``apply_config``): nothing
                # was applied, so it is not reported as done, and the PBX keeps its
                # "Apply Config" flag.
                # An AMI module reload would not apply FreePBX's pending changes.
                return AdapterResult.fail(
                    error=(
                        "A FreePBX configuration reload needs the FreePBX API (OAuth2); "
                        "this connection signed in with a web session. Apply the "
                        "configuration in FreePBX, or add API credentials."
                    ),
                    error_code="NOT_SUPPORTED",
                )
            return AdapterResult.ok(data=result, message="FreePBX config applied")
        except FreePBXReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=READ_ONLY_REFUSED)
        except Exception as exc:
            return AdapterResult.fail(error=exception_text(exc))

    async def get_system_info(self) -> AdapterResult:
        """Get combined PBX system information."""
        info: dict[str, Any] = {
            "host": self.host,
            "asterisk_version": self._asterisk_version,
            "ami_connected": self._ami.connected,
            "ari_connected": self._ari.connected,
            "rest_available": self._rest.api_available,
        }

        # ARI system info
        if self._ari.connected:
            try:
                ari_info = await self._ari.get_asterisk_info()
                info["ari_info"] = ari_info
            except Exception:
                pass

        # REST system status
        if self._rest.api_available:
            try:
                status = await self._rest.get_system_status()
                info["freepbx_status"] = status
                # Without AMI the version is known only from the Admin API.
                if not info["asterisk_version"] and isinstance(status, dict):
                    info["asterisk_version"] = status.get("asteriskVersion") or None
            except Exception:
                pass

        return AdapterResult.ok(data=info)
