# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Proxmox VE API Client
====================================

Low-level HTTP client for the Proxmox VE REST API.
Supports both API token and ticket-based authentication.

Usage:
    client = ProxmoxClient(host="192.168.1.100", token_id="user@pam!mytoken", token_secret="xxx")
    async with client:
        nodes = await client.get("/nodes")
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any, ClassVar

import httpx

from app.adapters import io_policy
from app.adapters.apply_context import (
    FORCE_DOES_NOT_LIFT_READ_ONLY,
    count_device_read,
    count_device_write,
    http_answer_verdict,
    read_only_refuses_write,
)
from app.adapters.exceptions import AdapterError, AdapterOutcomeUnknownError, AdapterReadOnlyError
from app.adapters.http_utils import CircuitBreaker
from app.adapters.proxmox.constants import (
    API_BASE,
    DEFAULT_PORT,
    DEFAULT_TIMEOUT,
    DEFAULT_VERIFY_SSL,
    RATE_LIMIT_CONCURRENT,
)
from app.core.http_client import build_async_client
from app.core.url_host import url_host

logger = logging.getLogger(__name__)


# ── Path safety ──────────────────────────────────────────────────────
# Proxmox API paths follow ``/api2/json/<section>/...`` (or are passed
# without the prefix and concatenated by the client). A misuse — for
# example a VM ID that contains ``..`` — would walk the controller
# API surface. Reject any path containing traversal segments or
# control characters before httpx sees it.
_SAFE_PATH_RE = re.compile(r"^/?[A-Za-z0-9_./@!:%\-]+/?$")

# percent-encoded traversal payloads (``%2e``, ``%2f``) and
# their uppercase variants must be rejected so a payload that bypasses
# the literal ``..`` / ``/`` filter via URL-encoding can't reach
# httpx — which decodes the path before sending it. Single-dot
# segments (``/foo/./bar``) and repeated slashes (``//``) are also
# rejected as path-normalization tells.
_ENCODED_TRAVERSAL_RE = re.compile(r"%2[eEfF]")
_DOT_SEGMENT_RE = re.compile(r"(^|/)\.(?=/|$)")
_DOUBLE_SLASH_RE = re.compile(r"//")


def _validate_path(path: str) -> None:
    """Reject paths that contain traversal payloads or control chars.

    Proxmox accepts user@realm in URL paths (e.g. ``/access/users/u@pam``)
    so ``@`` and ``%`` are permitted. ``..`` and whitespace / null
    bytes / query smuggling are not. Also rejects percent-encoded
    traversal sequences and dot-segment / repeated-slash normalization
    tells (Item 5).
    """
    if not path or not _SAFE_PATH_RE.fullmatch(path):
        raise AdapterError(
            f"unsafe Proxmox API path: {path!r}",
            adapter_id="proxmox",
        )
    if ".." in path:
        raise AdapterError(
            f"path traversal segment in Proxmox API path: {path!r}",
            adapter_id="proxmox",
        )
    if _ENCODED_TRAVERSAL_RE.search(path):
        raise AdapterError(
            f"percent-encoded traversal in Proxmox API path: {path!r}",
            adapter_id="proxmox",
        )
    if _DOUBLE_SLASH_RE.search(path):
        raise AdapterError(
            f"repeated slashes in Proxmox API path: {path!r}",
            adapter_id="proxmox",
        )
    if _DOT_SEGMENT_RE.search(path):
        raise AdapterError(
            f"dot segment in Proxmox API path: {path!r}",
            adapter_id="proxmox",
        )


# ── Read-only gate ───────────────────────────────────────────────────
# Same dual-gate Omada and OPNsense use. A Proxmox cluster has the
# most catastrophic writes in the platform (VM destroy, node shutdown,
# storage volume delete, certificate replace, guest-agent code exec).
# Default-on means every write is refused unless an operator
# explicitly sets ``ADAPTER_READ_ONLY=false`` AND the call passes
# ``force=True`` — same shape as Omada's apply-path.
_WRITE_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _is_adapter_read_only() -> bool:
    """Returns True (default-safe) unless ``ADAPTER_READ_ONLY=false``.

    Per-vendor isolation: Proxmox reads ONLY ``ADAPTER_READ_ONLY``, not the
    legacy ``OMADA_READ_ONLY``. A previous version OR'd both flags, so an
    operator who set ``ADAPTER_READ_ONLY=false`` to enable Proxmox writes was
    still blocked because ``OMADA_READ_ONLY`` defaults True — and the refusal
    message never mentioned it. This matches the OPNsense/pfSense/MikroTik
    gates, which already dropped the cross-vendor OR; Proxmox was missed.
    """
    from app.core.runtime_flags import is_adapter_read_only

    return is_adapter_read_only()


# ── Metric emitters (all best-effort, never raise) ──────────────────


def _record_request_metric(method: str, outcome: str) -> None:
    try:
        from app.core.metrics import adapter_requests_total

        adapter_requests_total.labels(adapter="proxmox", method=method, outcome=outcome).inc()
    except Exception:
        pass


def _record_latency(method: str, latency_seconds: float) -> None:
    try:
        from app.core.metrics import adapter_request_duration

        adapter_request_duration.labels(adapter="proxmox", method=method).observe(latency_seconds)
    except Exception:
        pass


def _record_error(error_type: str) -> None:
    try:
        from app.core.metrics import adapter_errors_total

        adapter_errors_total.labels(adapter="proxmox", error_type=error_type).inc()
    except Exception:
        pass


# ── Connection cache & reachability ───────────────────────────────────────


class _ConnectionCache:
    """Cache authenticated Proxmox clients by (host, port, username) key.

    Entries expire after `ttl` seconds. Thread-safe.
    PDM uses 30s TTL with automatic cleanup.
    """

    def __init__(self, ttl: int = 30, size_threshold: int = 32):
        self._ttl = ttl
        self._size_threshold = size_threshold
        self._cache: dict[str, tuple[float, ProxmoxClient]] = {}
        # threading.Lock is correct here: operations inside the lock are fast
        # dict lookups only (no awaits), and this is called from both sync
        # (Celery tasks) and async (FastAPI) contexts.
        self._lock = threading.Lock()

    def get(self, key: str) -> ProxmoxClient | None:
        with self._lock:
            entry = self._cache.get(key)
            if entry and (time.monotonic() - entry[0]) < self._ttl:
                return entry[1]
            if entry:
                del self._cache[key]
            return None

    def put(self, key: str, client: ProxmoxClient) -> None:
        with self._lock:
            self._cache[key] = (time.monotonic(), client)
            # lazy prune. Walking the entire cache on every
            # put is fine at ~10 hosts; only sweep when we cross the
            # threshold so the common path is O(1).
            if len(self._cache) > self._size_threshold:
                now = time.monotonic()
                expired = [k for k, (ts, _) in self._cache.items() if now - ts >= self._ttl]
                for k in expired:
                    del self._cache[k]

    def invalidate(self, key: str, client: ProxmoxClient) -> None:
        with self._lock:
            entry = self._cache.get(key)
            if entry is not None and entry[1] is client:
                self._cache.pop(key, None)


# ticket cache lives separately from the connection cache.
# Every gateway service calls ``adapter.disconnect()`` in a
# ``finally:`` block, which invalidates the per-instance httpx client
# (and used to invalidate the connection cache too) — so the
# connection cache was effectively never reused. The ticket cache is
# a bounded per-process, ephemeral memo of (ticket, csrf_token, expires_at)
# keyed by a process-local credential/endpoint/routing digest; ``connect()`` checks it
# before making a full ``/access/ticket`` round-trip, and
# ``close()`` does NOT invalidate it. Useful for high-frequency
# bursts of independent service calls against the same controller.
#
# Proxmox tickets are valid for 2 hours per the docs; we cache for
# 90 minutes so we never serve a ticket that's about to expire.
_TICKET_CACHE_TTL_SECONDS = 90 * 60


@dataclass
class _CachedTicket:
    ticket: str
    csrf_token: str
    cached_at: float

    def is_fresh(self) -> bool:
        return (time.monotonic() - self.cached_at) < _TICKET_CACHE_TTL_SECONDS


class _TicketCache:
    """Per-process ticket memo, decoupled from connection lifetime.

    The cache is intentionally ephemeral (no persistence, no eviction
    beyond TTL + manual invalidation). Useful only for high-frequency
    request bursts where the same operator hits the same Proxmox
    cluster across many independent service calls.
    """

    def __init__(self) -> None:
        self._cache: dict[str, _CachedTicket] = {}
        self._lock = threading.Lock()

    def get(self, key: str | None) -> _CachedTicket | None:
        if key is None:
            return None
        with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                return None
            if not entry.is_fresh():
                self._cache.pop(key, None)
                return None
            return entry

    def put(
        self,
        key: str | None,
        ticket: str,
        csrf_token: str,
    ) -> None:
        if key is None or not ticket:
            return
        with self._lock:
            # Credentials/routes can change often; expired identities must not accumulate.
            for stale in [k for k, entry in self._cache.items() if not entry.is_fresh()]:
                del self._cache[stale]
            if key not in self._cache and len(self._cache) >= 256:
                oldest = min(self._cache, key=lambda k: self._cache[k].cached_at)
                del self._cache[oldest]
            self._cache[key] = _CachedTicket(
                ticket=ticket,
                csrf_token=csrf_token or "",
                cached_at=time.monotonic(),
            )

    def invalidate(self, key: str | None, expected_ticket: str | None) -> None:
        if key is None:
            return
        with self._lock:
            entry = self._cache.get(key)
            if entry is not None and entry.ticket == expected_ticket:
                self._cache.pop(key, None)


class _ReachabilityTracker:
    """Track which hosts are reachable. Skip unreachable hosts for cooldown_seconds."""

    def __init__(self, cooldown: int = 10):
        self._cooldown = cooldown
        self._failures: dict[tuple[str, str], float] = {}
        self._lock = threading.Lock()

    def is_reachable(self, host: str, context: str = "") -> bool:
        with self._lock:
            key = (host, context)
            fail_time = self._failures.get(key)
            if fail_time is not None and time.monotonic() - fail_time < self._cooldown:
                return False
            self._failures.pop(key, None)
            return True

    def mark_unreachable(self, host: str, context: str = "") -> None:
        with self._lock:
            now = time.monotonic()
            expired = [key for key, at in self._failures.items() if now - at >= self._cooldown]
            for key in expired:
                del self._failures[key]
            key = (host, context)
            if key not in self._failures and len(self._failures) >= 256:
                oldest = min(self._failures, key=self._failures.__getitem__)
                del self._failures[oldest]
            self._failures[key] = now

    def mark_reachable(self, host: str, context: str | None = None) -> None:
        with self._lock:
            if context is not None:
                self._failures.pop((host, context), None)
            else:
                for key in [key for key in self._failures if key[0] == host]:
                    del self._failures[key]


# Items 2/3: idempotent HTTP methods can be safely retried after a
# transient 5xx, a Timeout, or a 401 (re-login then replay). Anything
# else surfaces the failure to the caller — re-staging is the right
# UX for non-idempotent writes that fail.
_IDEMPOTENT_METHODS: frozenset[str] = frozenset({"GET", "HEAD"})
_TRANSIENT_RETRY_CODES: frozenset[int] = frozenset({502, 503, 504})
# The codes Proxmox's API server itself answers a refused call with (its JSON
# envelope says why). 502-504 come from proxies and always count as failures.
_PROXMOX_REFUSAL_CODES: frozenset[int] = frozenset({500, 501})
_MAX_TRANSIENT_RETRIES = 3
_RETRY_BASE_DELAY = 0.25  # seconds; jittered exponential

# Proxmox names a refused permission in its HTTP status line, as "403 Permission check
# failed (/nodes/pve1, Sys.Syslog)"; a check any one of several privileges passes lists
# them with "|" ("Sys.Audit|Sys.Modify"). Other refusals ("(user != root@pam)") name none.
_PERMISSION_CHECK_RE = re.compile(r"^Permission check failed \((?P<detail>.*)\)\s*$")
_PRIVILEGES_RE = re.compile(r"^[A-Z][A-Za-z]*\.[A-Za-z.]+(?:\|[A-Z][A-Za-z]*\.[A-Za-z.]+)*$")


def _missing_privilege(resp: httpx.Response) -> tuple[str, str] | None:
    """``(acl_path, privileges)`` from Proxmox's 403 status line, when it names them."""
    if resp.status_code != 403:
        return None
    match = _PERMISSION_CHECK_RE.match(resp.reason_phrase or "")
    if match is None:
        return None
    acl_path, sep, privileges = match.group("detail").rpartition(", ")
    if not sep or not acl_path.startswith("/") or not _PRIVILEGES_RE.match(privileges):
        return None
    return acl_path, privileges


# Proxmox's own optimistic lock: a write carrying a ``digest`` that no longer matches the
# stored configuration is refused under the configuration lock, before anything is written,
# with HTTP 500 and one of these messages. A definite refusal, not a server failure after
# dispatch.
_DIGEST_REFUSALS = frozenset(
    {
        # PVE::Tools::assert_if_modified. Seen on the lab: a firewall rule deletion with a
        # stale digest (PVE 9.3.1, 2026-12-08). By Proxmox's public source (pve-container)
        # a container's configuration and disk resize answer it as well.
        "detected modified configuration - file changed by other user? Try again.",
        # A VM's configuration, by the public source (qemu-server, PVE/API2/Qemu.pm); not
        # seen on the lab yet. Proxmox VE 7 spells it "missmatch", and answers a disk resize
        # with it too: from VE 8 on that is checked in the resize's task, which then fails.
        "checksum mismatch (file change by other user?)",
        "checksum missmatch (file change by other user?)",
    }
)


def _digest_refused(resp: httpx.Response, body: Any) -> bool:
    message = body.get("message") if isinstance(body, dict) else None
    return (
        resp.status_code == 500 and isinstance(message, str) and message.strip() in _DIGEST_REFUSALS
    )


# Why Proxmox answers no guest agent call of a VM (PVE::QemuServer::Agent,
# assert_agent_available), with HTTP 500 and before it asks the guest: in its JSON message,
# from a version without that in the status line. The names are what the pages go by (E732).
_GUEST_AGENT_REFUSALS = {
    "qemu guest agent is not running": "GUEST_AGENT_NOT_RUNNING",
    "no qemu guest agent configured": "GUEST_AGENT_NOT_ENABLED",
}
_VM_NOT_RUNNING_RE = re.compile(r"vm \d+ is not running")


def _guest_agent_refusal(path: str, resp: httpx.Response, body: Any) -> str | None:
    if resp.status_code != 500 or "/agent/" not in path:
        return None
    message = body.get("message") if isinstance(body, dict) else None
    said = (message if isinstance(message, str) else resp.reason_phrase).strip().lower()
    if _VM_NOT_RUNNING_RE.fullmatch(said):
        return "GUEST_AGENT_VM_STOPPED"
    return _GUEST_AGENT_REFUSALS.get(said)


# Why Proxmox does not delete a guest: what it checks before it starts the task of the
# deletion (``early_checks`` in PVE/API2/Qemu.pm and LXC.pm), with HTTP 500 and the reason in
# its JSON message, from a version without that in the status line. Nothing is deleted then.
# The first was seen on the lab (PVE 9.3.1, 12-29), and was "outcome unknown" here (E1659).
_GUEST_PATH_RE = re.compile(r"/nodes/[^/]+/(?:qemu|lxc)/\d+")
_DELETE_REFUSALS = (
    (
        re.compile(
            r"unable to remove (?:VM|CT) \d+ - used in HA resources and purge parameter not set\."
        ),
        "HA",
    ),
    (
        re.compile(
            r"There is a replication job '[^']+' for guest '\d+' - Please remove that first\."
        ),
        "REPLICATION",
    ),
    (re.compile(r"can't remove (?:VM|CT) \d+ - protection mode enabled"), "PROTECTED"),
    (re.compile(r"VM \d+ is running - destroy failed"), "RUNNING"),
    (re.compile(r"(?:VM|CT) is locked \([\w-]+\)"), "LOCKED"),
)


def _delete_refusal(method: str, path: str, resp: httpx.Response, body: Any) -> str | None:
    if method != "DELETE" or resp.status_code != 500 or not _GUEST_PATH_RE.fullmatch(path):
        return None
    message = body.get("message") if isinstance(body, dict) else None
    said = (message if isinstance(message, str) else resp.reason_phrase).strip()
    return next((why for text, why in _DELETE_REFUSALS if text.fullmatch(said)), None)


# How Proxmox says that what a read names does not exist (E945): a guest has no
# configuration file on that node (PVE::AbstractConfig), a task no log (PVE::API2::Tasks),
# a disk no device (PVE::Diskmanage). With any other text the read has failed.
_NO_GUEST_CONFIG_RE = re.compile(r"Configuration file '[^']+' does not exist")


def _object_missing(path: str, resp: httpx.Response, body: Any) -> bool:
    answer = body if isinstance(body, dict) else {}
    if "/tasks/" in path:
        errors = answer.get("errors")
        said = errors.get("upid") if isinstance(errors, dict) else None
        return resp.status_code == 400 and isinstance(said, str) and said.strip() == "no such task"
    if resp.status_code != 500:
        return False
    message = answer.get("message")
    said = (message if isinstance(message, str) else resp.reason_phrase).strip()
    if path.endswith("/config"):
        return _NO_GUEST_CONFIG_RE.fullmatch(said) is not None
    return path.endswith("/disks/smart") and said == "not a valid block device"


def _guest_was_not_asked(path: str, refusal: str | None) -> bool:
    """Whether a refused guest agent write reached nothing (E779). Proxmox checks before each
    command it gives the guest: one for exec, three for file-write (open, which empties the
    file, write and close). Only the VM's options, read once, are the same for all three."""
    if refusal is None:
        return False
    return path.endswith("/agent/exec") or refusal == "GUEST_AGENT_NOT_ENABLED"


_connection_cache = _ConnectionCache(ttl=30)
# cooldown reduced from 60s to 10s so a transient packet
# loss / NIC bounce / DHCP renewal doesn't lock out an operator for
# a full minute. Test-connection callers can still trigger the
# cooldown but recovery is fast.
_reachability = _ReachabilityTracker(cooldown=10)
_ticket_cache = _TicketCache()


def reset_host_reachability(host: str) -> None:
    """Manual override — drop a host from the unreachable list.

    Exposed so the controller test-connection endpoint can clear a
    cooldown after the operator has fixed connectivity, rather than
    forcing them to wait the full ``cooldown`` window.
    """
    _reachability.mark_reachable(host)


@dataclass
class ProxmoxClientConfig:
    """Connection configuration for a Proxmox VE host."""

    host: str
    port: int = DEFAULT_PORT
    use_ssl: bool = True
    verify_ssl: bool = DEFAULT_VERIFY_SSL
    timeout: float = DEFAULT_TIMEOUT

    # API token auth (preferred)
    token_id: str = ""  # e.g. "user@pam!tokenname"
    token_secret: str = ""

    # Ticket auth (fallback)
    username: str = ""
    password: str = ""
    realm: str = "pam"  # pam, pve, ldap, ad


_AUTH_CACHE_KEY = secrets.token_bytes(32)


def _authentication_cache_key(config: ProxmoxClientConfig) -> str:
    """Bind shared authentication to credentials, endpoint, TLS and direct routing.

    Only a process-local keyed digest is stored as the identity. Explicit transports
    bypass shared caches because their destination/authorization may change in place.
    """
    from app.core.http_client import overlay_socks_proxy

    route_environment = [
        os.environ.get(name)
        for name in (
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "no_proxy",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "FREESDN_DEVICE_CA_BUNDLE",
        )
    ]
    identity = [
        config.host,
        config.port,
        config.use_ssl,
        repr(config.verify_ssl),
        config.timeout,
        config.username,
        config.password,
        config.realm,
        config.token_id,
        config.token_secret,
        overlay_socks_proxy(),
        route_environment,
    ]
    return hmac.new(_AUTH_CACHE_KEY, json.dumps(identity).encode(), hashlib.sha256).hexdigest()


# httpx exception messages embed full URLs ("Connection
# failed for https://192.168.1.10:8006/api2/json/access/ticket") and
# sometimes header fragments. We don't want any of that bleeding into
# user-facing error responses or logs that ship to a SaaS aggregator.
# Strip URLs (anything that looks like ``scheme://host[:port]/...``)
# and percent-encoded query fragments in ProxmoxApiError.__str__.
_URL_LIKE_RE = re.compile(r"https?://[^\s'\"]+", re.IGNORECASE)
_TICKET_LIKE_RE = re.compile(r"PVE:[^\s'\"]+", re.IGNORECASE)


def _redact_error_text(text: str) -> str:
    """Strip URLs and ticket fragments from an error message string."""
    if not text:
        return text
    text = _URL_LIKE_RE.sub("<url>", text)
    text = _TICKET_LIKE_RE.sub("<ticket>", text)
    return text


class ProxmoxApiError(Exception):
    """Raised when the Proxmox API returns an error.

    ``__str__`` strips URLs / ticket fragments embedded by
    httpx so a logged error or an HTTPException detail doesn't leak
    the controller's internal address or auth material.

    The client's own error for an answer it read or a request it never sent
    (``client_error``): a write it ends is refused in the staged apply's ledger. A
    write that may have been made raises ``AdapterOutcomeUnknownError`` instead.
    """

    client_error: ClassVar[bool] = True

    def __init__(
        self,
        message: str,
        status_code: int = 0,
        errors: dict | None = None,
        *,
        missing_privilege: str | None = None,
        acl_path: str | None = None,
        digest_mismatch: bool = False,
        guest_agent: str | None = None,
        not_found: bool = False,
        delete_refused: str | None = None,
    ):
        super().__init__(message)
        self.status_code = status_code
        self.errors = errors or {}
        # Set when Proxmox refused for want of a privilege (``Sys.Syslog``, or
        # ``Sys.Audit|Sys.Modify`` when any one would do) on ``acl_path``.
        self.missing_privilege = missing_privilege
        self.acl_path = acl_path
        # Set when Proxmox refused a write whose digest no longer matched: nothing
        # was written.
        self.digest_mismatch = digest_mismatch
        # Set when the VM's guest agent cannot be asked (``_GUEST_AGENT_REFUSALS``).
        self.guest_agent = guest_agent
        # Set when Proxmox said that what a read names does not exist (``_object_missing``).
        self.not_found = not_found
        # Set when Proxmox did not begin to delete a guest (``_DELETE_REFUSALS``).
        self.delete_refused = delete_refused

    def __str__(self) -> str:
        return _redact_error_text(super().__str__())

    @property
    def refusal_words(self) -> str | None:
        """Why Proxmox said no, for the page: the privilege that is missing, or what it says
        of each parameter; else its HTTP status. "ProxmoxApiError" told nobody (E1723).
        Never the text of a request that got no answer, nor an answer that is no refusal."""
        if self.errors or self.missing_privilege or self.digest_mismatch:
            return f"Proxmox refused it: {str(self).partition(': ')[2]}"
        if 400 <= self.status_code < 500:
            return f"Proxmox refused it with HTTP {self.status_code}"
        return None


class ProxmoxClient:
    """Async HTTP client for Proxmox VE API."""

    def __init__(
        self,
        config: ProxmoxClientConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ):
        self.config = config
        # Optional transport — pass an AgentHTTPTransport to route this client's
        # requests through the site's agent (appliance/agent-only sites the
        # controller can't reach directly). None = direct (overlay-aware) reach.
        self._transport = transport
        # A custom transport can reach a different site at the same private IP.
        # Its failures are local to this client; direct clients share only an
        # exact credential/endpoint/trust/routing context.
        self._transport_reachability = _ReachabilityTracker() if transport is not None else None
        self._http: httpx.AsyncClient | None = None
        self._ticket: str | None = None
        self._csrf_token: str | None = None
        self._semaphore = asyncio.Semaphore(RATE_LIMIT_CONCURRENT)
        # uploads (4GB+ ISOs) hold a slot for minutes. If they
        # share the API semaphore, normal API calls starve. A dedicated
        # 2-slot upload semaphore lets uploads run concurrently with
        # the 10-slot API queue without cross-blocking.
        self._upload_semaphore = asyncio.Semaphore(2)
        self._authenticated = False
        self._authentication_mode: str | None = None
        self._cache_identity: str | None = None
        # Tagged breaker so dashboards graph Proxmox alongside other
        # adapters via ``freesdn_adapter_circuit_state``. After 5
        # consecutive failures the breaker fails-fast for 60s before
        # probing again.
        self._circuit = CircuitBreaker(
            failure_threshold=5,
            reset_timeout=60.0,
            name="proxmox",
            host=f"{config.host}:{config.port}",
        )

    # ── Context manager ────────────────────────────────────────────────────

    async def __aenter__(self) -> ProxmoxClient:
        await self.connect()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    # ── Connection lifecycle ───────────────────────────────────────────────

    @property
    def base_url(self) -> str:
        scheme = "https" if self.config.use_ssl else "http"
        return f"{scheme}://{url_host(self.config.host)}:{self.config.port}{API_BASE}"

    @classmethod
    def get_cached(
        cls,
        host: str,
        port: int = DEFAULT_PORT,
        username: str = "",
        password: str = "",
        *,
        use_ssl: bool = True,
        verify_ssl: bool = DEFAULT_VERIFY_SSL,
        timeout: float = DEFAULT_TIMEOUT,
        token_id: str = "",
        token_secret: str = "",
        realm: str = "pam",
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> ProxmoxClient | None:
        """Return a cached client if one exists and is still valid, else None.

        The caller should fall back to creating a new client and calling connect().
        """
        if transport is not None:
            return None
        cache_key = _authentication_cache_key(
            ProxmoxClientConfig(
                host=host,
                port=port,
                username=username,
                password=password,
                use_ssl=use_ssl,
                verify_ssl=verify_ssl,
                timeout=timeout,
                token_id=token_id,
                token_secret=token_secret,
                realm=realm,
            )
        )
        cached = _connection_cache.get(cache_key)
        if cached and cached.is_connected and cached._cache_key() == cache_key:
            return cached
        return None

    def _cache_key(self) -> str | None:
        """Build cache key from config."""
        if self._transport is not None:
            return None
        return _authentication_cache_key(self.config)

    async def connect(self) -> None:
        """Create HTTP client and authenticate.

        Reuses cached auth tokens (ticket + CSRF) when available to avoid
        redundant authentication round-trips for the same host/user.
        """
        if self.is_connected:
            return
        if self._http is not None:
            await self.close()

        host = self.config.host
        self._cache_identity = self._cache_key()
        cooldown_identity = self._cache_identity or _authentication_cache_key(self.config)
        reachability = self._transport_reachability or _reachability
        if not reachability.is_reachable(host, cooldown_identity):
            raise ProxmoxApiError(f"Host {host} is in cooldown after a recent connection failure")

        self._http = build_async_client(
            base_url=self.base_url,
            verify=self.config.verify_ssl,
            timeout=httpx.Timeout(self.config.timeout, connect=10.0),
            follow_redirects=True,
            # route via the site's agent when one was injected; else direct
            **({"transport": self._transport} if self._transport is not None else {}),
        )

        try:
            # Authenticate
            if self.config.token_id or self.config.token_secret:
                if not (self.config.token_id and self.config.token_secret):
                    raise ProxmoxApiError("Incomplete API token credentials")
                # The HTTP library refuses such a header, and quotes it in its error.
                if re.search(r"[\s\0]", self.config.token_id + self.config.token_secret):
                    raise ProxmoxApiError("The API token holds a line break or a space")
                # API token — no login needed, just set header
                self._authentication_mode = "token"
                self._http.headers["Authorization"] = (
                    f"PVEAPIToken={self.config.token_id}={self.config.token_secret}"
                )
                self._authenticated = True
                logger.debug("Proxmox: using API token auth for %s", host)
            elif self.config.username and self.config.password:
                self._authentication_mode = "password"
                # check the ticket cache first. The ticket
                # cache outlives the per-instance httpx client (which
                # gets closed in every service's ``finally:`` block)
                # so high-frequency bursts skip the auth round-trip.
                cached_ticket = _ticket_cache.get(self._cache_identity)
                if cached_ticket is not None:
                    self._ticket = cached_ticket.ticket
                    self._csrf_token = cached_ticket.csrf_token
                    self._http.cookies.set("PVEAuthCookie", self._ticket)
                    self._http.headers["CSRFPreventionToken"] = self._csrf_token or ""
                    self._authenticated = True
                    logger.debug(
                        "Proxmox: reusing cached ticket for %s@%s",
                        self.config.username,
                        host,
                    )
                else:
                    await self._ticket_login()
            else:
                raise ProxmoxApiError("No authentication credentials provided")

            reachability.mark_reachable(host, cooldown_identity)
            if self._cache_identity is not None:
                _connection_cache.put(self._cache_identity, self)
        except BaseException as exc:
            # Failed __aenter__ calls never reach __aexit__. Release the pool
            # for malformed responses, transport failures and cancellation too.
            if isinstance(exc, (httpx.ConnectError, httpx.TimeoutException)):
                reachability.mark_unreachable(host, cooldown_identity)
            try:
                await self.close()
            except Exception:
                # close() clears identity/auth state even if transport cleanup
                # fails. Do not replace the original error or log raw details.
                logger.warning("Proxmox authentication transport cleanup failed")
            if isinstance(exc, (ProxmoxApiError, httpx.ConnectError, httpx.TimeoutException)):
                raise ProxmoxApiError(
                    f"Connection to {host} failed: {_redact_error_text(str(exc))}"
                ) from exc
            raise

    async def _ticket_login(self) -> None:
        """Authenticate with username/password to get a ticket + CSRF token."""
        assert self._http is not None
        resp = await self._http.post(
            "/access/ticket",
            data={
                "username": f"{self.config.username}@{self.config.realm}",
                "password": self.config.password,
            },
        )
        if resp.status_code != 200:
            raise ProxmoxApiError(
                "Authentication failed",
                status_code=resp.status_code,
            )

        try:
            body = resp.json()
            data = body.get("data") if isinstance(body, dict) else None
            if not isinstance(data, dict):
                raise ValueError("Invalid authentication envelope")
            ticket = data.get("ticket")
            csrf = data.get("CSRFPreventionToken")
            if (
                not isinstance(ticket, str)
                or not ticket.strip()
                or any(char in ticket for char in "\r\n\x00")
                or (
                    csrf is not None
                    and (not isinstance(csrf, str) or any(char in csrf for char in "\r\n\x00"))
                )
            ):
                raise ValueError("Invalid authentication fields")
        except ValueError:
            raise ProxmoxApiError("Invalid authentication response") from None
        if data.get("NeedTFA"):
            # Half a ticket: it opens nothing, and every read failed without a reason (E1392).
            raise ProxmoxApiError(
                "This Proxmox account asks for a second factor at sign-in, which FreeSDN cannot "
                "answer. Use an API token, or an account without one",
                status_code=401,
            )
        self._ticket = ticket
        self._csrf_token = csrf

        # Set cookie and CSRF header for subsequent requests
        self._http.cookies.set("PVEAuthCookie", self._ticket)
        self._http.headers["CSRFPreventionToken"] = self._csrf_token or ""
        self._authenticated = True
        # persist the freshly-issued ticket in the
        # cross-instance cache so the next call from a different
        # service skips the auth round-trip.
        _ticket_cache.put(
            self._cache_identity,
            self._ticket or "",
            self._csrf_token or "",
        )
        logger.debug("Proxmox: ticket auth successful for %s", self.config.host)

    async def close(self) -> None:
        """Close the HTTP client.

        ``close()`` clears the per-instance httpx state but
        does NOT invalidate the ticket cache. The ticket is still
        valid (Proxmox doesn't revoke it on client disconnect) so a
        subsequent ``connect()`` from a fresh instance can reuse it.
        """
        try:
            if self._http and not self._http.is_closed:
                await self._http.aclose()
        finally:
            self._http = None
            if self._cache_identity is not None:
                _connection_cache.invalidate(self._cache_identity, self)
            self._authenticated = False
            self._authentication_mode = None
            self._cache_identity = None
            self._ticket = None
            self._csrf_token = None

    # ── HTTP methods ───────────────────────────────────────────────────────

    async def get_with_peer(self, path: str) -> tuple[Any, str | None]:
        data, fingerprint = await self._request("GET", path, include_peer=True)
        return data, fingerprint

    async def get_with_total(self, path: str, params: dict[str, Any]) -> tuple[Any, Any]:
        """A part of a list, and how many entries the whole one has (``total``)."""
        data, total = await self._request("GET", path, params=params, include_total=True)
        return data, total

    async def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        """GET request. Returns the 'data' field from response."""
        return await self._request("GET", path, params=params)

    async def post(
        self,
        path: str,
        data: dict[str, Any] | None = None,
        *,
        force: bool = False,
    ) -> Any:
        """POST request. ``force`` propagates to the read-only gate;
        the staging applier on the apply path passes ``force=True``."""
        return await self._request("POST", path, data=data, force=force)

    async def put(
        self,
        path: str,
        data: dict[str, Any] | None = None,
        *,
        force: bool = False,
    ) -> Any:
        return await self._request("PUT", path, data=data, force=force)

    async def delete(
        self,
        path: str,
        *,
        force: bool = False,
        params: dict[str, Any] | None = None,
    ) -> Any:
        return await self._request("DELETE", path, params=params, force=force)

    async def _request(
        self,
        method: str,
        path: str,
        params: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        *,
        force: bool = False,
        include_peer: bool = False,
        include_total: bool = False,
    ) -> Any:
        """``_request_uncounted``, each write counted for the staged apply that sends
        it (``count_device_write``), and a read that fails before the apply sent any
        write marked as such (``count_device_read``): Proxmox writes were not counted,
        so an apply that failed after the node took one of its writes was recorded
        failed (row 142)."""
        send = self._request_uncounted(
            method,
            path,
            params,
            data,
            force=force,
            include_peer=include_peer,
            include_total=include_total,
        )
        if method.upper() in _WRITE_METHODS:
            return await count_device_write(send)
        return await count_device_read(send)

    def refuses_writes(self) -> bool:
        """Whether read-only mode refuses a write now."""
        return read_only_refuses_write(_is_adapter_read_only())

    async def _request_uncounted(
        self,
        method: str,
        path: str,
        params: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        *,
        force: bool = False,
        include_peer: bool = False,
        include_total: bool = False,
    ) -> Any:
        """Execute an API request with concurrency limiting + safety gates."""
        method_upper = method.upper()

        # Path-traversal guard — single chokepoint covers every
        # interpolation site in the adapter.
        _validate_path(path)

        # Universal read-only gate: while ADAPTER_READ_ONLY is set, refuse
        # every mutation except an approved staged apply. ``force=True`` does
        # not lift it (the hypervisor UI sends force on power/clone/migrate/
        # delete, which made "writes disabled" a label rather than a lock).
        if method_upper in _WRITE_METHODS and self.refuses_writes():
            _record_request_metric(method_upper, "read_only_blocked")
            raise AdapterReadOnlyError(
                "ADAPTER_READ_ONLY is set — Proxmox write refused. Set "
                "ADAPTER_READ_ONLY=false in the environment AND pass "
                "force=true to override. Both safeties must be down "
                "before a write reaches the cluster."
                + (FORCE_DOES_NOT_LIFT_READ_ONLY if force else ""),
                adapter_id="proxmox",
            )

        # Circuit breaker: fail-fast after consecutive failures so a
        # downed node doesn't burn the timeout budget on every queued
        # request.
        if not self._circuit.allow_request():
            _record_request_metric(method_upper, "circuit_open")
            raise ProxmoxApiError(
                f"Circuit breaker OPEN for {self.config.host}:{self.config.port} — "
                "too many recent failures, backing off",
                status_code=503,
            )

        if not self._http or self._http.is_closed:
            raise ProxmoxApiError("Client not connected. Call connect() first.")
        if not self._authenticated:
            raise ProxmoxApiError("Client not authenticated.")

        is_idempotent = method_upper in _IDEMPOTENT_METHODS
        request_start = time.monotonic()
        attempts = _MAX_TRANSIENT_RETRIES if is_idempotent else 1
        retried_after_401 = False

        for attempt in range(attempts):
            async with self._semaphore:
                try:
                    resp = await self._http.request(
                        method_upper,
                        path,
                        params=params,
                        data=data,
                    )
                except httpx.ConnectError as e:
                    self._circuit.record_failure()
                    _record_request_metric(method_upper, "connection")
                    _record_error("connection")
                    raise ProxmoxApiError(
                        f"Connection failed to {self.config.host}:{self.config.port}: "
                        f"{_redact_error_text(str(e))}"
                    ) from e
                except httpx.TimeoutException as e:
                    # io_policy: a timeout is never retried, even for a GET. A
                    # node that did not answer in time is slow or gone; asking
                    # again only multiplies the wait and the node's load.
                    self._circuit.record_failure()
                    _record_request_metric(method_upper, "timeout")
                    _record_error("timeout")
                    if method_upper in _WRITE_METHODS and not isinstance(
                        e, (httpx.ConnectTimeout, httpx.PoolTimeout)
                    ):
                        raise AdapterOutcomeUnknownError(
                            "Proxmox write acknowledgement timed out; reconcile before retrying",
                            adapter_id="proxmox",
                        ) from e
                    raise ProxmoxApiError(f"Request timed out: {method_upper} {path}") from e
                except (
                    httpx.ReadError,
                    httpx.WriteError,
                    httpx.RemoteProtocolError,
                    httpx.DecodingError,
                ) as e:
                    # A connection dropped mid-read (keep-alive race, pveproxy
                    # restart) is the one transport failure a replay fixes, and
                    # only for an idempotent method.
                    if (
                        is_idempotent
                        and attempt < attempts - 1
                        and io_policy.may_retry_exception(e, idempotent=True)
                    ):
                        _record_request_metric(method_upper, "reset_retry")
                        await self._retry_backoff(attempt)
                        continue
                    self._circuit.record_failure()
                    _record_request_metric(method_upper, "transport")
                    _record_error("transport")
                    if method_upper in _WRITE_METHODS:
                        raise AdapterOutcomeUnknownError(
                            "Proxmox write acknowledgement lost; reconcile before retrying",
                            adapter_id="proxmox",
                        ) from e
                    raise ProxmoxApiError("Proxmox response transport failed") from e

            from app.adapters._response_limits import ResponseTooLargeError, check_response_size

            try:
                check_response_size(resp)
            except ResponseTooLargeError as e:
                if method_upper in _WRITE_METHODS:
                    raise AdapterOutcomeUnknownError(
                        "Proxmox write response exceeded the safety limit; reconcile before retrying",
                        adapter_id="proxmox",
                    ) from e
                raise

            # 401 → drop the cached ticket and retry once
            # after re-login. Idempotent methods only — POST/PUT/PATCH/
            # DELETE bubble the 401 to the caller (they re-stage).
            if resp.status_code == 401:
                if (
                    is_idempotent
                    and not retried_after_401
                    and self._authentication_mode == "password"
                    and (self.config.username and self.config.password)
                ):
                    retried_after_401 = True
                    _ticket_cache.invalidate(
                        self._cache_identity,
                        self._ticket,
                    )
                    self._authenticated = False
                    self._ticket = None
                    self._csrf_token = None
                    _record_request_metric(method_upper, "http_401_retry")
                    try:
                        await self._ticket_login()
                    except ProxmoxApiError:
                        # re-login failure surfaces the original 401.
                        pass
                    if self._authenticated:
                        # Don't count this as an attempt — try again.
                        continue

                self._circuit.record_failure()
                _record_request_metric(method_upper, "http_401")
                _record_error("auth")
                raise ProxmoxApiError("Authentication expired or invalid", status_code=401)

            # transient 5xx on idempotent methods → backoff +
            # retry up to MAX_TRANSIENT_RETRIES.
            if (
                resp.status_code in _TRANSIENT_RETRY_CODES
                and is_idempotent
                and attempt < attempts - 1
            ):
                _record_request_metric(method_upper, f"http_{resp.status_code}_retry")
                await self._retry_backoff(attempt)
                continue

            break

        if resp.status_code >= 400:
            # Application-level error — controller is reachable, just
            # rejected. Don't trip the breaker on 4xx (only 5xx counts
            # as a controller-health failure).
            errors: dict = {}
            # Proxmox answers a refused call (Ceph not installed, an endpoint
            # PVE 9 removed, a guest that does not exist) with HTTP 500 and its
            # own JSON envelope, at once. That is the API working: counting it
            # opened the breaker after five such reads (a dashboard asking a
            # cluster without Ceph for its Ceph state) and every read of the
            # cluster then failed for 60 s (lab PVE 9.3.1, 2026-12-07).
            proxmox_answered = False
            body: Any = None
            try:
                body = resp.json()
                proxmox_answered = isinstance(body, dict) and bool(
                    {"data", "message", "errors"} & body.keys()
                )
                errors = body.get("errors", {})
                msg = (
                    ", ".join(f"{k}: {v}" for k, v in errors.items()) if errors else resp.text[:200]
                )
            except Exception:
                msg = resp.text[:200]
            if resp.status_code >= 500 and not (
                proxmox_answered and resp.status_code in _PROXMOX_REFUSAL_CODES
            ):
                self._circuit.record_failure()
            _record_request_metric(method_upper, f"http_{resp.status_code}")
            _record_error(f"http_{resp.status_code}")
            # A server/proxy failure may occur after dispatch. It is not proof
            # that a mutation was rejected, and must never invite a blind replay.
            # Three refusals of Proxmox's own are: see _DIGEST_REFUSALS,
            # _guest_was_not_asked and _DELETE_REFUSALS.
            digest_mismatch = _digest_refused(resp, body)
            guest_agent = _guest_agent_refusal(path, resp, body)
            delete_refused = _delete_refusal(method_upper, path, resp, body)
            refused = (
                digest_mismatch
                or _guest_was_not_asked(path, guest_agent)
                or delete_refused is not None
            )
            if method_upper in _WRITE_METHODS and resp.status_code >= 500 and not refused:
                raise AdapterOutcomeUnknownError(
                    "Proxmox server failed after write dispatch; reconcile before retrying",
                    adapter_id="proxmox",
                )
            denied = _missing_privilege(resp)
            if denied is not None:
                msg = f"Permission check failed ({denied[0]}, {denied[1]})"
            if digest_mismatch:
                msg = "configuration changed since it was read (digest check)"
            raise ProxmoxApiError(
                f"API error {resp.status_code}: {_redact_error_text(msg)}",
                status_code=resp.status_code,
                errors=errors,
                acl_path=denied[0] if denied else None,
                missing_privilege=denied[1] if denied else None,
                digest_mismatch=digest_mismatch,
                guest_agent=guest_agent,
                not_found=method_upper not in _WRITE_METHODS and _object_missing(path, resp, body),
                delete_refused=delete_refused,
            )

        # A successful HTTP status without a valid API envelope is not an
        # acknowledgement. Legitimate synchronous endpoints return data: null.
        try:
            body = resp.json()
            if (
                not 200 <= resp.status_code < 300
                or not isinstance(body, dict)
                or "data" not in body
            ):
                raise ValueError("invalid API acknowledgement")
        except (ValueError, UnicodeError) as e:
            self._circuit.record_failure()
            _record_request_metric(method_upper, "invalid_response")
            _record_error("invalid_response")
            if method_upper in _WRITE_METHODS:
                raise AdapterOutcomeUnknownError(
                    "Proxmox write returned an invalid acknowledgement; reconcile before retrying",
                    adapter_id="proxmox",
                ) from e
            raise ProxmoxApiError("Invalid Proxmox API response") from e

        self._circuit.record_success()
        _record_request_metric(method_upper, "success")
        _record_latency(method_upper, time.monotonic() - request_start)
        if include_peer:
            # Read the peer of this exact response, never a cached certificate
            # from another pooled connection. Closed/unsupported streams remain
            # unverified. This does not change TLS verification or trust stores.
            import hashlib

            fingerprint = None
            try:
                stream = resp.extensions.get("network_stream")
                tls = stream.get_extra_info("ssl_object") if stream is not None else None
                der = tls.getpeercert(binary_form=True) if tls is not None else None
                if isinstance(der, bytes) and der:
                    fingerprint = hashlib.sha256(der).hexdigest()
            except (AttributeError, ValueError, OSError):
                pass
            return body["data"], fingerprint
        if include_total:
            return body["data"], body.get("total")
        return body["data"]

    async def _retry_backoff(self, attempt: int) -> None:
        """Jittered exponential backoff between retry attempts."""
        # 0.25s, 0.5s, 1.0s … with a small random jitter so a thundering
        # herd of stuck callers doesn't all retry on the same tick.
        import random

        delay = _RETRY_BASE_DELAY * (2**attempt)
        jitter = random.uniform(0, delay * 0.25)
        await asyncio.sleep(delay + jitter)

    async def post_multipart(
        self,
        path: str,
        *,
        files: dict[str, Any],
        data: dict[str, Any] | None = None,
        force: bool = False,
    ) -> httpx.Response:
        """``_post_multipart_uncounted``, counted for the staged apply that sends it
        (``count_device_write``): a 4xx it returns is a refusal (row 142)."""
        return await count_device_write(
            self._post_multipart_uncounted(path, files=files, data=data, force=force),
            lambda resp: http_answer_verdict(resp.status_code),
        )

    async def _post_multipart_uncounted(
        self,
        path: str,
        *,
        files: dict[str, Any],
        data: dict[str, Any] | None = None,
        force: bool = False,
    ) -> httpx.Response:
        """Multipart POST that respects the same safety gates as ``_request``.

        The Proxmox storage-upload path needs ``files=...`` semantics
        (httpx multipart) which ``_request`` does not support. Without
        this helper the adapter would call ``self._http.post`` directly
        and bypass:

          - the ADAPTER_READ_ONLY gate
          - the path-traversal guard
          - the circuit breaker
          - the request-metric / latency / error-counter emitters

        Returns the raw ``httpx.Response`` so the adapter can inspect
        the status code (the upload endpoint returns text / non-JSON
        on some error paths). Mirrors the existing ``_request`` flow
        for everything else.
        """
        method = "POST"
        _validate_path(path)

        if method in _WRITE_METHODS and read_only_refuses_write(_is_adapter_read_only()):
            _record_request_metric(method, "read_only_blocked")
            raise AdapterError(
                "ADAPTER_READ_ONLY is set — Proxmox upload refused. Set "
                "ADAPTER_READ_ONLY=false in the environment AND pass "
                "force=true to override." + (FORCE_DOES_NOT_LIFT_READ_ONLY if force else ""),
                adapter_id="proxmox",
            )

        if not self._circuit.allow_request():
            _record_request_metric(method, "circuit_open")
            raise ProxmoxApiError(
                f"Circuit breaker OPEN for {self.config.host}:{self.config.port} — "
                "too many recent failures, backing off",
                status_code=503,
            )

        if not self._http or self._http.is_closed:
            raise ProxmoxApiError("Client not connected. Call connect() first.")
        if not self._authenticated:
            raise ProxmoxApiError("Client not authenticated.")

        request_start = time.monotonic()
        # upload-only semaphore. ISO/template uploads can run
        # for minutes and would otherwise starve normal API calls if
        # they shared the 10-slot API queue. 2-slot upload semaphore
        # caps concurrent uploads-per-host without cross-blocking.
        async with self._upload_semaphore:
            try:
                resp = await self._http.post(
                    path,
                    files=files,
                    data=data,
                )
            except httpx.ConnectError as e:
                self._circuit.record_failure()
                _record_request_metric(method, "connection")
                _record_error("connection")
                raise ProxmoxApiError(
                    f"Connection failed to {self.config.host}:{self.config.port}: "
                    f"{_redact_error_text(str(e))}"
                ) from e
            except httpx.TimeoutException as e:
                self._circuit.record_failure()
                _record_request_metric(method, "timeout")
                _record_error("timeout")
                if not isinstance(e, (httpx.ConnectTimeout, httpx.PoolTimeout)):
                    raise AdapterOutcomeUnknownError(
                        "Proxmox upload acknowledgement timed out; reconcile before retrying",
                        adapter_id="proxmox",
                    ) from e
                raise ProxmoxApiError(f"Request timed out: {method} {path}") from e
            except (
                httpx.ReadError,
                httpx.WriteError,
                httpx.RemoteProtocolError,
                httpx.DecodingError,
            ) as e:
                self._circuit.record_failure()
                _record_request_metric(method, "transport")
                _record_error("transport")
                raise AdapterOutcomeUnknownError(
                    "Proxmox upload acknowledgement lost; reconcile before retrying",
                    adapter_id="proxmox",
                ) from e

        if resp.status_code < 400:
            from app.adapters._response_limits import ResponseTooLargeError, check_response_size

            try:
                check_response_size(resp)
                body = resp.json()
                if (
                    not 200 <= resp.status_code < 300
                    or not isinstance(body, dict)
                    or "data" not in body
                ):
                    raise ValueError("invalid upload acknowledgement")
            except (ValueError, UnicodeError, ResponseTooLargeError) as e:
                self._circuit.record_failure()
                _record_request_metric(method, "invalid_response")
                _record_error("invalid_response")
                raise AdapterOutcomeUnknownError(
                    "Proxmox upload returned an invalid acknowledgement; reconcile before retrying",
                    adapter_id="proxmox",
                ) from e

        if resp.status_code >= 500:
            self._circuit.record_failure()
            _record_request_metric(method, f"http_{resp.status_code}")
            _record_error(f"http_{resp.status_code}")
            raise AdapterOutcomeUnknownError(
                "Proxmox server failed after upload dispatch; reconcile before retrying",
                adapter_id="proxmox",
            )

        if resp.status_code >= 400:
            if resp.status_code >= 500:
                self._circuit.record_failure()
            _record_request_metric(method, f"http_{resp.status_code}")
            _record_error(f"http_{resp.status_code}")
        else:
            self._circuit.record_success()
            _record_request_metric(method, "success")
            _record_latency(method, time.monotonic() - request_start)

        return resp

    # ── Convenience ────────────────────────────────────────────────────────

    @property
    def is_connected(self) -> bool:
        return self._http is not None and not self._http.is_closed and self._authenticated
